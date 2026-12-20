//! The client data plane: a UDP socket, the handshake, and the session, for
//! carrying IP packets both ways (the "tunnel"). The Android host plugs a
//! VpnService TUN fd in where the CLI plugs its own socket loop.

use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use crate::crypto::Session;
use crate::frame::{self, Frame};
use crate::mimic::{chrome_quic, chrome_quic_params, ClientHandshake, DataShaper, Shape};

/// The largest IP packet a DATA frame may carry (payload only).
pub const MAX_IP_PACKET: usize = 1500;

pub struct Tunnel {
    sock: UdpSocket,
    pub session: Session,
    shaper: Option<DataShaper>,
    seq: u32,
    pub sent: u64,
    pub recv: u64,
    last_out: Instant,
}

impl Tunnel {
    /// QUIC-look handshake against a server started with `-look quic`; returns
    /// a tunnel sealed under the new session. No socket timeout is left set.
    pub fn connect_look(
        sock: UdpSocket,
        psk: [u8; 32],
        sni: &str,
        timeout: Duration,
    ) -> Result<Tunnel, String> {
        let tmpl = chrome_quic().map_err(|e| format!("chrome template: {e}"))?;
        let (mut hs, flight) =
            ClientHandshake::start(&tmpl, psk, sni, chrome_quic_params(), Shape::default())
                .map_err(|e| format!("start look handshake: {e}"))?;
        for d in &flight {
            sock.send(d).map_err(|e| format!("send hello: {e}"))?;
        }
        let start = Instant::now();
        let mut wait = Duration::from_millis(300);
        let mut buf = [0u8; 4096];
        loop {
            if start.elapsed() >= timeout {
                return Err("look handshake: no answer".into());
            }
            let to = wait.min(timeout.saturating_sub(start.elapsed()));
            sock.set_read_timeout(Some(to.max(Duration::from_millis(1))))
                .ok();
            match sock.recv(&mut buf) {
                Ok(n) => match hs.receive(&buf[..n]) {
                    Ok(Some(sess)) => {
                        if let Ok(sec) = hs.second_flight() {
                            for d in sec {
                                let _ = sock.send(&d);
                            }
                        }
                        sock.set_read_timeout(None).ok();
                        return Ok(Tunnel {
                            sock,
                            session: sess,
                            shaper: Some(DataShaper::new(&psk, true)),
                            seq: 0,
                            sent: 0,
                            recv: 0,
                            last_out: Instant::now(),
                        });
                    }
                    Ok(None) => {}
                    Err(e) => return Err(format!("look handshake: {e}")),
                },
                Err(_) => {
                    if let Ok(f) = hs.resend() {
                        for d in f {
                            let _ = sock.send(&d);
                        }
                    }
                    wait = (wait * 2).min(Duration::from_secs(2));
                }
            }
        }
    }

    /// Seal one IP packet into a DATA frame and send it.
    pub fn send_ip(&mut self, ip: &[u8]) -> io::Result<()> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let f = frame::build_data(ip, seq, 0).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        let mut wire = self
            .session
            .seal(&f)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
        if let Some(s) = &self.shaper {
            wire = s.wrap(&wire);
        }
        self.sock.send(&wire)?;
        self.sent += 1;
        self.last_out = Instant::now();
        Ok(())
    }

    /// The UDP socket's descriptor, for a host that polls it beside a TUN fd.
    pub fn raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    /// Seal one STREAM-channel packet (`build_stream`, type 0x0f) and send it.
    pub fn send_stream(&mut self, token: u32, pkt: &[u8]) -> io::Result<()> {
        let f = frame::build_stream(token, pkt, 0)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        let mut wire = self
            .session
            .seal(&f)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
        if let Some(s) = &self.shaper {
            wire = s.wrap(&wire);
        }
        self.sock.send(&wire)?;
        self.last_out = Instant::now();
        Ok(())
    }

    /// Send a bare KEEPALIVE under the session (sealed and shaped like DATA).
    pub fn keepalive(&mut self) {
        if let Ok(k) = self.session.seal(&frame::build_keepalive(0)) {
            let mut wire = k;
            if let Some(s) = &self.shaper {
                wire = s.wrap(&wire);
            }
            let _ = self.sock.send(&wire);
            self.last_out = Instant::now();
        }
    }

    /// Call once a round: keeps the NAT binding of an idle tunnel alive by
    /// sending a KEEPALIVE when nothing has gone out for a second.
    pub fn idle_tick(&mut self, _wait: Duration) {
        if self.last_out.elapsed() >= Duration::from_secs(1) {
            self.keepalive();
        }
    }

    /// Wait up to `wait` for the next wire datagram; return the IP packets it
    /// carried (a DATA frame, or a FEC source datagram wrapping one).
    pub fn poll_ip(&mut self, wait: Duration) -> Vec<Vec<u8>> {
        self.poll_mixed(wait).0
    }

    /// Like `poll_ip`, and also the STREAM-channel packets (`0x0f`) that
    /// arrived: (token, stream-layer packet) for the `stream::Conn`.
    pub fn poll_mixed(&mut self, wait: Duration) -> (Vec<Vec<u8>>, Vec<(u32, Vec<u8>)>) {
        let mut ips = Vec::new();
        let mut streams = Vec::new();
        let mut buf = [0u8; 4096];
        self.sock.set_read_timeout(Some(wait)).ok();
        match self.sock.recv(&mut buf) {
            Ok(n) => {
                self.handle_wire(&buf[..n], &mut ips, &mut streams);
                // Drain whatever else is ready right now.
                while self.sock.set_nonblocking(true).is_ok() {
                    match self.sock.recv(&mut buf) {
                        Ok(m) => self.handle_wire(&buf[..m], &mut ips, &mut streams),
                        Err(_) => break,
                    }
                }
                self.sock.set_nonblocking(false).ok();
            }
            Err(_) => {}
        }
        (ips, streams)
    }

    fn handle_wire(&mut self, wire: &[u8], ips: &mut Vec<Vec<u8>>, streams: &mut Vec<(u32, Vec<u8>)>) {
        let pkt: Vec<u8> = match &self.shaper {
            Some(s) => match s.unwrap(wire) {
                Some(v) => v,
                None => return,
            },
            None => wire.to_vec(),
        };
        let Ok((pt, _)) = self.session.open(&pkt) else {
            return;
        };
        if let Ok(f) = Frame::parse(&pt) {
            self.handle_frame(f, ips, streams, 0);
        }
    }

    fn handle_frame(
        &mut self,
        f: Frame,
        out: &mut Vec<Vec<u8>>,
        streams: &mut Vec<(u32, Vec<u8>)>,
        depth: u8,
    ) {
        match f {
            Frame::Data { data, .. } => {
                self.recv += 1;
                out.push(data);
            }
            Frame::FecData { inner, .. } if depth < 2 => {
                if let Ok(f) = Frame::parse(&inner) {
                    self.handle_frame(f, out, streams, depth + 1);
                }
            }
            Frame::Stream { token, data } => {
                streams.push((token, data));
            }
            Frame::Keepalive { .. } => {
                // answer with a bare keepalive so the far end keeps the session alive
                if let Ok(k) = self.session.seal(&frame::build_keepalive(0)) {
                    let mut wire = k;
                    if let Some(s) = &self.shaper {
                        wire = s.wrap(&wire);
                    }
                    let _ = self.sock.send(&wire);
                }
            }
            _ => {}
        }
    }
}

/// Split a packet's IPv4 header length (minimum 20) for callers that need it.
pub fn ipv4_len(ip: &[u8]) -> Option<usize> {
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return None;
    }
    let n = ((ip[2] as usize) << 8) | ip[3] as usize;
    if n < 20 || n > ip.len() {
        return None;
    }
    Some(n)
}
