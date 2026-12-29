//! The client data plane: UDP sockets, the handshake, and the session, for
//! carrying IP packets both ways (the "tunnel"). The Android host plugs a
//! VpnService TUN fd in where the CLI plugs its own socket loop.
//!
//! Several paths: `connect_look_paths` opens one UDP socket per path (a flow
//! of its own) and makes the extra paths known to the server with the QUIC
//! look's path handshake (`crypto.PathJoin`).  Frames are sealed with the
//! path's id in the session counter (`Session::seal_path`) and rotate over the
//! sockets; per-path reports come back as ACK frames, which feed the path
//! cards (`path_stats`).

use std::collections::VecDeque;
use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use crate::crypto::{self, Session};
use crate::frame::{self, Frame};
use crate::mimic::{chrome_quic, chrome_quic_params, ClientHandshake, DataShaper, Shape};

/// The largest IP packet a DATA frame may carry (payload only).
pub const MAX_IP_PACKET: usize = 1500;
/// The most paths one session may open (crypto::MAX_PATHS is 16; the app's
/// parallel-connection setting stops at 8).
pub const MAX_PATHS: usize = 8;
const SEND_KEEP: usize = 16384;
const LOSS_TAU_S: f64 = 15.0;

/// One chain segment's status (frame 0x0b), as propagated downstream.
#[derive(Clone, Debug)]
pub struct HopStat {
    pub hop: u8,
    pub rtt_ms: u16,
    pub loss_q: u16,
    pub kbps: u32,
    pub low: u16,
    pub high: u16,
}

/// What one path looks like to the UI (trial's PathStat JSON).
#[derive(Clone, Debug)]
pub struct PathStat {
    pub id: u8,
    pub active: bool,
    pub dead: bool,
    pub rtt_ms: u64,
    pub loss: Option<f64>,
    pub sent: u64,
    pub received: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

struct PathState {
    sent: u64,
    sent_bytes: u64,
    recv: u64,
    recv_bytes: u64,
    high_ctr: u64,
    high_at: Option<Instant>,
    recv_owed: bool,
    /// Recent sends as (counter, when) for matching ACK reports to a round trip.
    sends: VecDeque<(u64, Instant)>,
    rtt_us: u64,
    min_rtt_us: u64,
    /// Which of the last 128 numbers have come (CapProbed), newest at bit 0 of came[0].
    came: [u64; 2],
    /// A PROBE came since the last report: the next one says which came.
    coded: bool,
    last_ack_number: Option<u64>,
    last_ack_packets: u64,
    last_ack_bytes: u64,
    /// For a short report (CapBrief): what the last one said of packets and
    /// of bytes the far end has had.
    missing: u64,
    reached: u64,
    loss_sent: f64,
    loss_recv: f64,
    loss_at: Option<Instant>,
    loss: Option<f64>,
    last_send: Option<Instant>,
    last_heard: Option<Instant>,
    last_report: Option<Instant>,
}

impl PathState {
    fn new() -> Self {
        PathState {
            sent: 0,
            sent_bytes: 0,
            recv: 0,
            recv_bytes: 0,
            high_ctr: 0,
            high_at: None,
            recv_owed: false,
            sends: VecDeque::new(),
            rtt_us: 0,
            min_rtt_us: 0,
            came: [0; 2],
            coded: false,
            last_ack_number: None,
            missing: 0,
            reached: 0,
            last_ack_packets: 0,
            last_ack_bytes: 0,
            loss_sent: 0.0,
            loss_recv: 0.0,
            loss_at: None,
            loss: None,
            last_send: None,
            last_heard: None,
            last_report: None,
        }
    }

    fn note_send(&mut self, ctr: u64, now: Instant) {
        self.sent += 1;
        self.last_send = Some(now);
        if self.sends.len() >= SEND_KEEP {
            self.sends.pop_front();
        }
        self.sends.push_back((ctr, now));
    }

    /// The newest number moved on by `by`, and is there.
    fn come(&mut self, by: u64) {
        if by < 64 {
            self.came = [
                self.came[0] << by,
                (self.came[1] << by) | (self.came[0] >> (64 - by)),
            ];
        } else if by < 128 {
            self.came = [0, self.came[0] << (by - 64)];
        } else {
            self.came = [0, 0];
        }
        self.came[0] |= 1;
    }

    fn on_ack(&mut self, counter: u64, packets: u64, bytes: u64, held_us: u32, now: Instant) {
        let number = crypto::parse_counter(counter).number;
        let mut sent_at = None;
        for &(c, t) in self.sends.iter().rev() {
            if c == counter {
                sent_at = Some(t);
                break;
            }
        }
        if let Some(at) = sent_at {
            let elapsed = now.saturating_duration_since(at);
            let hold = Duration::from_micros(held_us as u64);
            let rtt = elapsed.saturating_sub(hold).max(Duration::from_micros(1));
            let us = rtt.as_micros().min(u64::MAX as u128) as u64;
            self.rtt_us = us;
            if self.min_rtt_us == 0 || us < self.min_rtt_us {
                self.min_rtt_us = us;
            }
        }
        let reordered = self
            .last_ack_number
            .map(|n| number < n)
            .unwrap_or(false)
            || packets < self.last_ack_packets
            || bytes < self.last_ack_bytes;
        if !reordered {
            if let Some(prev) = self.last_ack_number {
                if let Some(at) = self.loss_at {
                    let decay = (-now.saturating_duration_since(at).as_secs_f64() / LOSS_TAU_S).exp();
                    self.loss_sent *= decay;
                    self.loss_recv *= decay;
                }
                if number > prev {
                    self.loss_sent += (number - prev) as f64;
                    self.loss_recv += packets.saturating_sub(self.last_ack_packets) as f64;
                }
                if self.loss_sent >= 8.0 {
                    let loss = 1.0 - self.loss_recv / self.loss_sent;
                    self.loss = Some(loss.clamp(0.0, 1.0));
                }
            }
            self.loss_at = Some(now);
            self.last_ack_number = Some(number);
            self.last_ack_packets = packets;
            self.last_ack_bytes = bytes;
        }
        self.last_heard = Some(now);
    }
}

/// One version-2 declaration this end makes (5.2): sent until the peer names
/// its version in a FieldSeen.
#[derive(Default)]
struct Decl {
    tag: u8,
    val: Vec<u8>,
    ver: u16,
    sent: bool,
    seen: bool,
}

/// Version-2 side channel state: declarations, reports owed and the peer's
/// `reports wanted` interval.
#[derive(Default)]
struct Fields {
    decls: Vec<Decl>,
    seen_out: Vec<u8>,
    every_us: u32,
    want_hops: bool,
}

pub struct Tunnel {
    /// Fixed slots for the session's path ids. A slot is `None` while its
    /// background handshake is pending; extra paths attach as they succeed.
    socks: Vec<Option<UdpSocket>>,
    pending_paths: Option<std::sync::mpsc::Receiver<(u8, UdpSocket)>>,
    pub session: Session,
    shaper: Option<DataShaper>,
    seq: u32,
    pub sent: u64,
    pub recv: u64,
    last_out: Instant,
    last_heard: Instant,
    psk: [u8; 32],
    sni: String,
    epoch: Instant,
    rr: usize,
    paths: Vec<PathState>,
    hops: Vec<HopStat>,
    fields: Fields,
    /// Tokens this end has sent a STREAM with: a short STREAM names one of
    /// them by its last byte (PROTOCOL.md 5.11).
    said_tokens: Vec<u32>,
    /// The newest DATA sequence seen, from which a short DATA's last 24 bits
    /// are made whole.
    recv_seq_high: u32,
    /// Buffer sizes the kernel granted the primary UDP socket.
    pub udp_rcv_buf: i32,
    pub udp_snd_buf: i32,
}

impl Tunnel {
    /// Ask the kernel for deep UDP queues. At 1 Gbps a default 128–208 KB
    /// socket buffer holds only a few milliseconds of bursts; the tunnel
    /// otherwise drops packets in the kernel before BBR/FEC can see them.
    #[cfg(unix)]
    fn tune_udp(sock: &UdpSocket) -> (i32, i32) {
        use std::os::fd::AsRawFd;
        let size: libc::c_int = 4 * 1024 * 1024;
        let len = std::mem::size_of_val(&size) as libc::socklen_t;
        let fd = sock.as_raw_fd();
        for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            // Ignore failures: the OS may cap the request, and the tunnel
            // still works with the default size.
            unsafe {
                libc::setsockopt(fd, libc::SOL_SOCKET, opt, &size as *const libc::c_int as *const libc::c_void, len);
            }
        }
        // Read back what the kernel granted: Linux doubles the request and
        // caps it by net.core.rmem_max/wmem_max, so 4 MiB asked for may be
        // much less. Stats carry the real values (upstream 313.05 does the
        // same in its buffer report).
        let mut got = [0i32; 2];
        for (i, opt) in [libc::SO_RCVBUF, libc::SO_SNDBUF].iter().enumerate() {
            let mut v: libc::c_int = 0;
            let mut l = std::mem::size_of_val(&v) as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(fd, libc::SOL_SOCKET, *opt, &mut v as *mut libc::c_int as *mut libc::c_void, &mut l)
            };
            if rc == 0 { got[i] = v; }
        }
        (got[0], got[1])
    }

    #[cfg(not(unix))]
    fn tune_udp(_sock: &UdpSocket) -> (i32, i32) { (0, 0) }

    /// QUIC-look handshake against a server started with `-look quic`; returns
    /// a tunnel sealed under the new session. No socket timeout is left set.
    pub fn connect_look(
        sock: UdpSocket,
        psk: [u8; 32],
        sni: &str,
        timeout: Duration,
    ) -> Result<Tunnel, String> {
        Self::connect_look_paths(sock, psk, sni, timeout, 1)
    }

    /// Like `connect_look`, with `paths` UDP flows to the same server: path 0
    /// is the handshake socket, paths 1.. open with a path-join handshake on a
    /// socket of their own (the server learns a path from the first packet it
    /// authenticates on it either way; the handshake is what makes the look
    /// front accept a new flow at once).
    pub fn connect_look_paths(
        sock: UdpSocket,
        psk: [u8; 32],
        sni: &str,
        timeout: Duration,
        paths: usize,
    ) -> Result<Tunnel, String> {
        let (udp_rcv_buf, udp_snd_buf) = Self::tune_udp(&sock);
        let n = paths.clamp(1, MAX_PATHS);
        let sni = { let s = sni.trim(); if s.is_empty() { "www.cloudflare.com" } else { s } };
        let tmpl = chrome_quic().map_err(|e| format!("chrome template: {e}"))?;
        let (mut hs, flight) =
            ClientHandshake::start(&tmpl, psk, sni, chrome_quic_params(), Shape::default(), true)
                .map_err(|e| format!("start look handshake: {e}"))?;
        for d in &flight {
            sock.send(d).map_err(|e| format!("send hello: {e}"))?;
        }
        let start = Instant::now();
        let mut wait = Duration::from_millis(300);
        let mut buf = [0u8; 4096];
        let session = loop {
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
                        break sess;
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
        };
        let handshake_rtt = start.elapsed();
        sock.set_read_timeout(None).ok();
        sock.set_nonblocking(true).ok();

        let mut socks = vec![Some(sock)];
        let mut states = vec![PathState::new()];
        let mut pending_paths = None;
        if n > 1 {
            let peer = socks[0]
                .as_ref()
                .and_then(|s| s.peer_addr().ok())
                .ok_or_else(|| "peer addr: unknown".to_string())?;
            let extra_wait = (handshake_rtt * 2 + Duration::from_millis(400))
                .clamp(Duration::from_millis(600), Duration::from_secs(2));
            let (tx, rx) = std::sync::mpsc::channel::<(u8, UdpSocket)>();
            for i in 1..n {
                let bind = if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                let s = match UdpSocket::bind(bind) {
                    Ok(s) => s,
                    Err(_) => {
                        socks.push(None);
                        states.push(PathState::new());
                        continue;
                    }
                };
                if s.connect(peer).is_err() {
                    socks.push(None);
                    states.push(PathState::new());
                    continue;
                }
                let _ = Self::tune_udp(&s);
                socks.push(None);
                states.push(PathState::new());
                let tx = tx.clone();
                let sni_owned = sni.to_string();
                let sid = session.id();
                let path_id = i as u8;
                // A path joins in its own thread. The main route is usable
                // immediately; only successful joins ever enter `socks`.
                let _ = std::thread::Builder::new()
                    .name(format!("tsubasa-path-{i}"))
                    .spawn(move || {
                        if extra_path_handshake(&s, psk, &sni_owned, sid, path_id, extra_wait) {
                            s.set_read_timeout(None).ok();
                            s.set_nonblocking(true).ok();
                            let _ = tx.send((path_id, s));
                        }
                    });
            }
            drop(tx);
            pending_paths = Some(rx);
        }
        let now = Instant::now();
        let mut fields = Fields::default();
        // Ask the server for a path report every 250 ms (path cards / RTT) and
        // for its hop status once when it is a relay that has hops.
        fields.decls.push(Decl {
            tag: frame::FIELD_EVERY,
            val: 250_000u32.to_be_bytes().to_vec(),
            ver: 1,
            sent: false,
            seen: false,
        });
        fields.want_hops = session.peer_caps() & (1 << 6) != 0;
        let shaper = if session.has(crypto::CAP_312) {
            DataShaper::new_short(&psk, true)
        } else {
            DataShaper::new(&psk, true)
        };
        Ok(Tunnel {
            socks,
            pending_paths,
            session,
            shaper: Some(shaper),
            seq: 0,
            sent: 0,
            recv: 0,
            last_out: now,
            last_heard: now,
            psk,
            sni: sni.to_string(),
            epoch: now,
            rr: 0,
            paths: states,
            hops: Vec::new(),
            fields,
            said_tokens: Vec::new(),
            recv_seq_high: 0,
            udp_rcv_buf,
            udp_snd_buf,
        })
    }

    pub fn path_count(&self) -> usize {
        self.socks.iter().filter(|s| s.is_some()).count()
    }

    fn path_dead(st: &PathState) -> bool {
        st.sent > 0
            && st
                .last_heard
                .map(|t| t.elapsed() > Duration::from_secs(15))
                .unwrap_or_else(|| {
                    st.last_send
                        .map(|t| t.elapsed() > Duration::from_secs(15))
                        .unwrap_or(false)
                })
    }

    /// What each path of this session looks like now (for the tracks card).
    pub fn path_stats(&self) -> Vec<PathStat> {
        let mut out = Vec::with_capacity(self.paths.len());
        for (i, st) in self.paths.iter().enumerate() {
            if self.socks.get(i).and_then(|s| s.as_ref()).is_none() {
                continue;
            }
            let dead = Self::path_dead(st);
            out.push(PathStat {
                id: i as u8,
                active: st.sent > 0 && !dead,
                dead,
                rtt_ms: st.min_rtt_us / 1000,
                loss: st.loss,
                sent: st.sent,
                received: st.recv,
                tx_bytes: st.sent_bytes,
                rx_bytes: st.recv_bytes,
            });
        }
        out
    }

    /// The `hops` array (chain segments, frame 0x0b), as the stats JSON
    /// carries it (same field names as the Go core's hops).
    pub fn hops_json(&self) -> String {
        let mut out = String::from("[");
        for (i, h) in self.hops.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!(
                "{{\"hop\":{},\"rtt_ms\":{},\"loss_pct\":{:.2},\"btlbw_mbps\":{:.2}}}",
                h.hop,
                h.rtt_ms,
                h.loss_q as f64 / 65535.0 * 100.0,
                h.kbps as f64 / 1000.0,
            ));
        }
        out.push(']');
        out
    }

    pub fn paths_json(&self) -> String {
        let mut s = String::from("[");
        for (i, p) in self.path_stats().iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"id\":{},\"active\":{},\"dead\":{},\"rtt_ms\":{},\"sent\":{},\"received\":{},\"tx_bytes\":{},\"rx_bytes\":{}",
                p.id, p.active, p.dead, p.rtt_ms, p.sent, p.received, p.tx_bytes, p.rx_bytes
            ));
            if let Some(loss) = p.loss {
                s.push_str(&format!(",\"loss\":{:.4}", loss));
            }
            s.push('}');
        }
        s.push(']');
        s
    }

    fn next_path(&mut self) -> usize {
        choose_path(&self.socks, &self.paths, &mut self.rr)
    }

    /// Seal one version-2 plaintext on `path`, shape it, write it and remember
    /// the send by its counter for round-trip reports.
    fn write_plain_on(&mut self, path: usize, plain: Vec<u8>, want: bool) -> io::Result<()> {
        let (mut wire, ctr) = self
            .session
            .seal_path_ctr(path as u8, &plain)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;
        if want {
            // seal_path returns the sealed datagram; the flag is inside the
            // plaintext, so nothing to set here.
        }
        if let Some(s) = &self.shaper {
            wire = s.wrap(&wire);
        }
        let now = Instant::now();
        let sock = match self.socks.get(path).and_then(|s| s.as_ref()) {
            Some(s) => s,
            None => return Ok(()),
        };
        match sock.send(&wire) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // A full UDP send buffer: let the caller carry on; the next
                // frame keeps the path warm.
                return Ok(());
            }
            Err(e) => return Err(e),
        }
        self.paths[path].note_send(ctr, now);
        self.paths[path].sent_bytes += wire.len() as u64;
        Ok(())
    }

    /// Seal one frame on `path`, attaching whatever declaration/report fields
    /// are due and fit, then write it.
    fn write_frame_on(&mut self, path: usize, frame: Vec<u8>) -> io::Result<()> {
        let room = 1380usize.saturating_sub(frame.len() + 2);
        let fields = self.take_fields(path, room);
        let plain = frame::join_fields(&frame, &fields, false);
        self.write_plain_on(path, plain, false)
    }

    /// Fields that are due on `path`: a report this path is owed, unseen
    /// declarations, versions of the peer's to acknowledge and one hop ask.
    fn take_fields(&mut self, path: usize, room: usize) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.fields.seen_out.is_empty() && out.len() + 2 + self.fields.seen_out.len() <= room {
            frame::append_field(&mut out, frame::FIELD_SEEN, &self.fields.seen_out);
            self.fields.seen_out.clear();
        }
        for d in self.fields.decls.iter_mut() {
            if d.seen || out.len() + 4 + d.val.len() > room {
                continue;
            }
            let mut v = Vec::with_capacity(2 + d.val.len());
            v.extend_from_slice(&d.ver.to_be_bytes());
            v.extend_from_slice(&d.val);
            frame::append_field(&mut out, d.tag, &v);
            d.sent = true;
        }
        if self.fields.want_hops && out.len() + 2 <= room {
            frame::append_field(&mut out, frame::FIELD_WANT_HOPS, &[]);
            self.fields.want_hops = false;
        }
        let owed = self.paths.get(path).map(|p| p.recv_owed).unwrap_or(false);
        let with_came = self
            .paths
            .get(path)
            .map(|p| p.coded && p.came != [0u64; 2])
            .unwrap_or(false);
        let needed = frame::FIELD_ACK_LEN
            + if with_came { frame::FIELD_CAME_LEN } else { 0 }
            + 2;
        if owed && out.len() + needed <= room {
            if with_came {
                self.paths[path].coded = false;
            }
            let now = Instant::now();
            let p = &mut self.paths[path];
            p.recv_owed = false;
            p.last_report = Some(now);
            let (recv_at, held) = match p.high_at {
                Some(at) => (
                    at.saturating_duration_since(self.epoch).as_micros() as u64,
                    now.saturating_duration_since(at)
                        .as_micros()
                        .min(u32::MAX as u128) as u32,
                ),
                None => (0, 0),
            };
            let came = if with_came { Some(p.came) } else { None };
            out.extend_from_slice(&frame::build_field_report(
                path as u8,
                p.high_ctr,
                p.recv,
                p.recv_bytes,
                recv_at,
                held,
                came,
            ));
        }
        out
    }

    /// A datagram of fields and no frame (TypeNone), for a report that has
    /// nothing to ride on.
    fn send_fields_on(&mut self, path: usize, _want: bool) {
        let fields = self.take_fields(path, 1300);
        if fields.is_empty() {
            return;
        }
        let body = [0u8];
        let plain = frame::join_fields(&body, &fields, false);
        let _ = self.write_plain_on(path, plain, false);
        self.last_out = Instant::now();
    }

    /// Seal one IP packet into a DATA frame and send it on the next path.
    pub fn send_ip(&mut self, ip: &[u8]) -> io::Result<()> {
        let path = self.next_path();
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let f = frame::build_data(ip, seq, 0).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        self.write_frame_on(path, f)?;
        self.sent += 1;
        self.last_out = Instant::now();
        Ok(())
    }

    /// The UDP socket's descriptor, for a host that polls it beside a TUN fd.
    pub fn raw_fd(&self) -> RawFd {
        self.socks
            .iter()
            .flatten()
            .next()
            .map(|s| s.as_raw_fd())
            .unwrap_or(-1)
    }

    /// Every connected path's socket descriptor, in path-id order.
    pub fn raw_fds(&self) -> Vec<RawFd> {
        self.socks
            .iter()
            .flatten()
            .map(|s| s.as_raw_fd())
            .collect()
    }

    /// Mark every path with receipts newer than its last report as owed, the
    /// way tsubasa's `ReportNow` does when the stream layer sends an
    /// acknowledgement: the peer hears of its packets on all paths at once,
    /// not only on the one this send happens to take. Reports ride the next
    /// datagram each path carries (or a fields-only datagram via `idle_tick`).
    pub fn report_now(&mut self) {
        if self.fields.every_us == 0 {
            return;
        }
        for p in &mut self.paths {
            if p.high_at.is_some() && p.last_report.map_or(true, |t| p.high_at.unwrap() > t) {
                p.recv_owed = true;
            }
        }
    }

    /// Seal one STREAM-channel packet (`build_stream`, type 0x0f) and send it.
    pub fn send_stream(&mut self, token: u32, pkt: &[u8]) -> io::Result<()> {
        self.report_now();
        if !self.said_tokens.contains(&token) {
            self.said_tokens.push(token);
            if self.said_tokens.len() > 64 {
                self.said_tokens.remove(0);
            }
        }
        let path = self.next_path();
        let f = frame::build_stream(token, pkt, 0)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        self.write_frame_on(path, f)?;
        self.last_out = Instant::now();
        Ok(())
    }

    fn send_keepalive_on(&mut self, path: usize) {
        let _ = self.write_frame_on(path, frame::build_keepalive_want(0));
        self.last_out = Instant::now();
    }

    /// Send a bare KEEPALIVE under the session (sealed and shaped like DATA).
    pub fn keepalive(&mut self) {
        self.send_keepalive_on(0);
    }

    /// How long ago the last packet from the server was decrypted.
    pub fn quiet_for(&self) -> Duration {
        self.last_heard.elapsed()
    }

    /// True when something has gone out since the last packet heard and
    /// nothing has come back for long enough that the session must be assumed
    /// gone. A live server answers keepalives, so an idle tunnel that asks is
    /// heard.
    pub fn needs_reconnect(&self) -> bool {
        self.last_out > self.last_heard
            && self.last_heard.elapsed() > Duration::from_secs(8)
    }

    /// Peer address the primary path is connected to.
    pub fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.socks.iter().flatten().next().and_then(|s| s.peer_addr().ok())
    }

    /// The PSK this tunnel was made with.
    pub fn psk(&self) -> [u8; 32] {
        self.psk
    }

    /// The look's SNI this tunnel was made with.
    pub fn sni(&self) -> String {
        self.sni.clone()
    }

    /// Open a fresh session to `peer` without touching `self`: a background
    /// thread can build it while the old session still carries flows.
    pub fn connect_look_peer(
        peer: std::net::SocketAddr,
        psk: [u8; 32],
        sni: &str,
        timeout: Duration,
        paths: usize,
    ) -> Result<Tunnel, String> {
        let bind = if peer.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = UdpSocket::bind(bind).map_err(|e| format!("reconnect bind: {e}"))?;
        sock.connect(peer).map_err(|e| format!("reconnect connect: {e}"))?;
        Self::connect_look_paths(sock, psk, sni, timeout, paths)
    }

    /// Make a fresh session to the same server, keeping the stream layer's
    /// token: the server's stream connection belongs to the token, not the
    /// session, so flows survive a re-handshake (`streams.go` in tsubasa).
    pub fn reconnect(&mut self, timeout: Duration) -> Result<(), String> {
        let peer = self.peer_addr().ok_or_else(|| "reconnect: no peer".to_string())?;
        let fresh = Self::connect_look_peer(peer, self.psk, &self.sni, timeout, self.path_count())?;
        *self = fresh;
        Ok(())
    }

    /// Attach extra path sockets whose background handshake has completed.
    fn poll_pending_paths(&mut self) {
        let mut incoming = Vec::new();
        let mut disconnected = false;
        if let Some(rx) = self.pending_paths.as_ref() {
            loop {
                match rx.try_recv() {
                    Ok(item) => incoming.push(item),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        for (id, sock) in incoming {
            let idx = id as usize;
            if let Some(slot) = self.socks.get_mut(idx) {
                if slot.is_none() {
                    *slot = Some(sock);
                    if let Some(st) = self.paths.get_mut(idx) {
                        st.last_heard = Some(Instant::now());
                    }
                }
            }
        }
        if disconnected {
            self.pending_paths = None;
        }
    }

    /// One round of the version-2 side channel: when this path has a report
    /// owed and nothing else went, send it as a datagram of fields alone.
    pub fn idle_tick(&mut self, _wait: Duration) {
        self.poll_pending_paths();
        if self.last_out.elapsed() >= Duration::from_secs(15) {
            for i in 0..self.socks.len() {
                if self.socks[i].is_some() {
                    self.send_keepalive_on(i);
                }
            }
        }
        for i in 0..self.socks.len() {
            if self.socks[i].is_none() {
                continue;
            }
            let owed = self.paths[i].recv_owed && self.fields.every_us > 0;
            if owed {
                self.send_fields_on(i, false);
            }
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
        self.poll_pending_paths();
        let mut ips = Vec::new();
        let mut streams = Vec::new();
        let ms = wait.as_millis().min(60_000) as i32;
        let mut fds: [libc::pollfd; MAX_PATHS] = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; MAX_PATHS];
        let active: Vec<usize> = self
            .socks
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|_| i))
            .take(MAX_PATHS)
            .collect();
        let count = active.len();
        if count == 0 {
            return (ips, streams);
        }
        for (slot, &i) in active.iter().enumerate() {
            if let Some(s) = self.socks[i].as_ref() {
                fds[slot] = libc::pollfd {
                    fd: s.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
            }
        }
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), count as libc::nfds_t, ms) };
        if rc <= 0 {
            return (ips, streams);
        }
        let mut buf = [0u8; 4096];
        for (slot, pfd) in fds.iter().take(count).enumerate() {
            if pfd.revents & libc::POLLIN == 0 {
                continue;
            }
            let slot_index = active[slot];
            loop {
                let n = {
                    let Some(sock) = self.socks[slot_index].as_ref() else {
                        break;
                    };
                    match sock.recv(&mut buf) {
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                };
                self.handle_wire(&buf[..n], &mut ips, &mut streams);
            }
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
        if pkt.len() < self.session.header_size() + crypto::TAG_SIZE {
            return;
        }
        let Ok((pt, pk)) = self.session.open(&pkt) else {
            return;
        };
        let raw_ctr = pk.number;
        self.last_heard = Instant::now();
        let path = pk.path as usize;
        if path < self.paths.len() {
            let now = Instant::now();
            let every = self.fields.every_us as u64;
            let st = &mut self.paths[path];
            st.recv += 1;
            st.recv_bytes += pkt.len() as u64;
            {
                let num = pk.number;
                let high_num = crypto::parse_counter(st.high_ctr).number;
                if st.recv == 1 || num > high_num {
                    let ahead = if st.recv == 1 { 1 } else { num - high_num };
                    st.come(ahead);
                    st.high_ctr = raw_ctr;
                    st.high_at = Some(now);
                } else {
                    let d = high_num.saturating_sub(num);
                    if d < 128 {
                        st.came[(d / 64) as usize] |= 1 << (d % 64);
                    }
                }
            }
            let due = st
                .last_report
                .map(|t| every > 0 && now.saturating_duration_since(t) >= Duration::from_micros(every))
                .unwrap_or(every > 0);
            if due {
                st.recv_owed = true;
            }
            st.last_heard = Some(now);
        } else {
            return;
        }
        let Ok((body, fields, want)) = frame::split_plain(&pt) else {
            return;
        };
        for (tag, value) in frame::FieldIter::new(fields) {
            self.handle_field(path, tag, value);
        }
        if want {
            self.paths[path].recv_owed = true;
            self.send_fields_on(path, true);
        }
        if let Ok(mut f) = Frame::parse(body) {
            if !self.expand(&mut f) {
                return;
            }
            self.handle_frame(path, f, ips, streams, 0);
        }
    }

    /// Find the whole of the numbers that a frame in its short form carries
    /// the last bytes of (PROTOCOL.md 5.11): the one nearest to the latest
    /// there has been, or of a token the one this end has said. False where
    /// nothing of this end said ends so.
    fn expand(&mut self, f: &mut Frame) -> bool {
        match f {
            Frame::Stream { token, short: true, .. } => {
                let b = *token as u8;
                match self.said_tokens.iter().rev().find(|t| **t as u8 == b) {
                    Some(t) => {
                        *token = *t;
                        true
                    }
                    None => false,
                }
            }
            Frame::Data { seq, short: true, .. } => {
                let at = self.recv_seq_high;
                let diff = seq.wrapping_sub(at) << 8;
                *seq = at.wrapping_add((diff as i32 >> 8) as u32);
                self.recv_seq_high = *seq;
                true
            }
            _ => true,
        }
    }

    /// Take one version-2 field that arrived on `path`.
    fn handle_field(&mut self, path: usize, tag: u8, v: &[u8]) {
        if (frame::FIELD_FEC..=frame::FIELD_EVERY).contains(&tag) && v.len() >= 2 {
            let mut named = false;
            let mut i = 0;
            while i + 3 <= self.fields.seen_out.len() {
                if self.fields.seen_out[i] == tag {
                    self.fields.seen_out[i + 1] = v[0];
                    self.fields.seen_out[i + 2] = v[1];
                    named = true;
                }
                i += 3;
            }
            if !named {
                self.fields.seen_out.extend_from_slice(&[tag, v[0], v[1]]);
            }
        }
        match tag {
            frame::FIELD_REPORT => {
                if v.len() >= frame::FIELD_ACK_LEN {
                    let p = v[0] as usize;
                    let counter = u64::from_be_bytes(v[1..9].try_into().unwrap());
                    let packets = u64::from_be_bytes(v[9..17].try_into().unwrap());
                    let bytes = u64::from_be_bytes(v[17..25].try_into().unwrap());
                    let held = u32::from_be_bytes(v[33..37].try_into().unwrap());
                    if p < self.paths.len() {
                        let now = Instant::now();
                        self.paths[p].on_ack(counter, packets, bytes, held, now);
                    }
                }
            }
            frame::FIELD_BRIEF => {
                if v.len() >= frame::FIELD_BRIEF_LEN {
                    let p = v[0] as usize;
                    let ctr_low =
                        (v[1] as u64) << 16 | (v[2] as u64) << 8 | v[3] as u64;
                    let packets_low = (v[4] as u64) << 16 | (v[5] as u64) << 8 | v[6] as u64;
                    let bytes_low = u32::from_be_bytes(v[7..11].try_into().unwrap()) as u64;
                    let mut held = (v[14] as u32) << 16 | (v[15] as u32) << 8 | v[16] as u32;
                    if held == 0x00ff_ffff {
                        held = u32::MAX;
                    }
                    if p < self.paths.len() {
                        let now = Instant::now();
                        let st = &mut self.paths[p];
                        // The whole of the counter: one this end sent, by its last 24 bits.
                        let counter = st
                            .sends
                            .iter()
                            .rev()
                            .find(|(c, _)| (*c & 0x00ff_ffff) == ctr_low)
                            .map(|(c, _)| *c);
                        if let Some(counter) = counter {
                            let num = crypto::parse_counter(counter).number;
                            let packets = frame::near(
                                num.wrapping_sub(st.missing.min(num)),
                                packets_low,
                                24,
                            );
                            let bytes = frame::near(st.reached, bytes_low, 32);
                            st.missing = num.saturating_sub(packets);
                            st.reached = std::cmp::max(st.reached, bytes);
                            st.on_ack(counter, packets, bytes, held, now);
                        }
                    }
                }
            }
            frame::FIELD_SEEN => {
                for chunk in v.chunks_exact(3) {
                    let tag = chunk[0];
                    let ver = u16::from_be_bytes([chunk[1], chunk[2]]);
                    for d in self.fields.decls.iter_mut() {
                        if d.tag == tag && d.ver == ver {
                            d.seen = true;
                        }
                    }
                }
            }
            frame::FIELD_HOPS => {
                for chunk in v.chunks_exact(frame::FIELD_HOP_LEN) {
                    let h = HopStat {
                        hop: chunk[0],
                        rtt_ms: u16::from_be_bytes([chunk[1], chunk[2]]),
                        loss_q: u16::from_be_bytes([chunk[3], chunk[4]]),
                        kbps: u32::from_be_bytes([chunk[5], chunk[6], chunk[7], chunk[8]]),
                        low: u16::from_be_bytes([chunk[9], chunk[10]]),
                        high: u16::from_be_bytes([chunk[11], chunk[12]]),
                    };
                    if let Some(slot) = self.hops.iter_mut().find(|x| x.hop == h.hop) {
                        *slot = h;
                    } else {
                        self.hops.push(h);
                    }
                }
                self.hops.sort_by_key(|x| x.hop);
            }
            frame::FIELD_EVERY => {
                if v.len() >= 6 {
                    self.fields.every_us =
                        u32::from_be_bytes([v[2], v[3], v[4], v[5]]);
                }
            }
            frame::FIELD_WANT_HOPS | frame::FIELD_FEC
            | frame::FIELD_SHAPE | frame::FIELD_CARRY | frame::FIELD_PORTS
            | frame::FIELD_ADDRS4 | frame::FIELD_ADDRS6 | frame::FIELD_PLACE => {
                let _ = path;
            }
            _ => {}
        }
    }


    fn handle_frame(
        &mut self,
        rx_path: usize,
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
                if let Ok(mut f) = Frame::parse(&inner) {
                    if self.expand(&mut f) {
                        self.handle_frame(rx_path, f, out, streams, depth + 1);
                    }
                }
            }
            Frame::Stream { token, data, .. } => {
                streams.push((token, data));
            }
            Frame::Probe { .. } => {
                if self.session.has(crypto::CAP_PROBED) {
                    self.paths[rx_path].coded = true;
                }
            }
            Frame::ProbeReq { .. } => {}
            Frame::Ack {
                path,
                counter,
                packets,
                bytes,
                held,
                ..
            } => {
                let p = path as usize;
                if p < self.paths.len() {
                    let now = Instant::now();
                    self.paths[p].on_ack(counter, packets, bytes, held, now);
                }
            }
            Frame::Status {
                hop,
                rtt_ms,
                loss,
                rate_kbps,
                low,
                high,
            } => {
                let h = HopStat { hop, rtt_ms, loss_q: loss, kbps: rate_kbps, low, high };
                if let Some(slot) = self.hops.iter_mut().find(|x| x.hop == hop) {
                    *slot = h;
                } else {
                    self.hops.push(h);
                }
                self.hops.sort_by_key(|x| x.hop);
            }
            Frame::Keepalive { .. } => {
                // Version 2: a keepalive's FlagWant (bit 6) asks for a report,
                // which handle_wire answered above. A plain keepalive asks
                // nothing and must not be answered with another keepalive.
            }
            _ => {}
        }
    }
}

/// Pick a connected, live path. Avoid paths with >=20% measured loss while
/// a healthier path exists; if every path is dead, return any socket so the
/// reconnect timer can run instead of panicking on an empty vector.
fn choose_path(socks: &[Option<UdpSocket>], paths: &[PathState], rr: &mut usize) -> usize {
    let n = socks.len().min(paths.len());
    if n == 0 {
        return 0;
    }
    let mut live = Vec::with_capacity(n);
    let mut healthy = Vec::with_capacity(n);
    for i in 0..n {
        if socks[i].is_none() || Tunnel::path_dead(&paths[i]) {
            continue;
        }
        live.push(i);
        if paths[i].loss.unwrap_or(0.0) < 0.20 {
            healthy.push(i);
        }
    }
    let pool: &[usize] = if !healthy.is_empty() {
        &healthy
    } else if !live.is_empty() {
        &live
    } else {
        return socks.iter().position(|s| s.is_some()).unwrap_or(0);
    };
    let p = pool[*rr % pool.len()];
    *rr = (*rr).wrapping_add(1);
    p
}

/// A further path's look handshake: same ClientHello, with this session's id
/// and `path` in the hybrid fields.  Returns true once the server answered.
fn extra_path_handshake(
    sock: &UdpSocket,
    psk: [u8; 32],
    sni: &str,
    sid: u32,
    path: u8,
    wait: Duration,
) -> bool {
    let tmpl = match chrome_quic() {
        Ok(t) => t,
        Err(_) => return false,
    };
    let (mut hs, flight) = match ClientHandshake::start_path(
        &tmpl,
        psk,
        sni,
        chrome_quic_params(),
        Shape::default(),
        sid,
        path,
        true,
    ) {
        Ok(v) => v,
        Err(_) => return false,
    };
    for d in &flight {
        if sock.send(d).is_err() {
            return false;
        }
    }
    let start = Instant::now();
    let mut backoff = Duration::from_millis(150);
    let mut buf = [0u8; 4096];
    loop {
        if start.elapsed() >= wait {
            return false;
        }
        let to = backoff.min(wait.saturating_sub(start.elapsed()));
        sock.set_read_timeout(Some(to.max(Duration::from_millis(1)))).ok();
        match sock.recv(&mut buf) {
            Ok(n) => match hs.receive(&buf[..n]) {
                Ok(Some(_sess)) => {
                    if let Ok(sec) = hs.second_flight() {
                        for d in sec {
                            let _ = sock.send(&d);
                        }
                    }
                    return true;
                }
                Ok(None) => {}
                Err(_) => return false,
            },
            Err(_) => {
                if let Ok(f) = hs.resend() {
                    for d in f {
                        let _ = sock.send(&d);
                    }
                }
                backoff = (backoff * 2).min(Duration::from_millis(800));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn socket() -> Option<UdpSocket> {
        Some(UdpSocket::bind("127.0.0.1:0").unwrap())
    }

    #[test]
    fn path_picker_skips_dead_pending_and_lossy_paths() {
        let socks = vec![socket(), None, socket(), socket()];
        let mut paths: Vec<PathState> = (0..4).map(|_| PathState::new()).collect();
        paths[0].sent = 1;
        paths[0].last_heard = Some(Instant::now() - Duration::from_secs(20));
        paths[2].loss = Some(0.50);
        paths[3].loss = Some(0.01);
        let mut rr = 0;
        for _ in 0..4 {
            assert_eq!(choose_path(&socks, &paths, &mut rr), 3);
        }
    }

    #[test]
    fn path_picker_never_picks_an_unsettled_slot() {
        let socks = vec![socket(), None];
        let paths: Vec<PathState> = (0..2).map(|_| PathState::new()).collect();
        let mut rr = 0;
        for _ in 0..6 {
            assert_eq!(choose_path(&socks, &paths, &mut rr), 0);
        }
    }
}
