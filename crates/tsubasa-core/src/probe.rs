//! A protocol-level latency probe: one QUIC-look handshake against a node
//! (the same ClientHello the tunnel uses), timed until the server's answer is
//! read.  The TCP connect probe the app started with is meaningless for a
//! node that only listens on UDP; this measures the real handshake path.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use crate::mimic::{chrome_quic, chrome_quic_params, ClientHandshake, Shape};

/// Milliseconds for the look handshake against `server`, or None on timeout
/// / error.  At most `timeout` is spent.
pub fn look_rtt(server: &str, psk: [u8; 32], sni: &str, timeout: Duration) -> Option<u64> {
    let sock = UdpSocket::bind(if server.trim_start().starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .ok()?;
    sock.connect(server).ok()?;
    let tmpl = chrome_quic().ok()?;
    let (mut hs, flight) =
        ClientHandshake::start(&tmpl, psk, sni, chrome_quic_params(), Shape::default(), true).ok()?;
    let start = Instant::now();
    for d in &flight {
        sock.send(d).ok()?;
    }
    let mut wait = Duration::from_millis(250);
    let mut buf = [0u8; 4096];
    loop {
        if start.elapsed() >= timeout {
            return None;
        }
        let to = wait.min(timeout.saturating_sub(start.elapsed()));
        sock.set_read_timeout(Some(to.max(Duration::from_millis(1)))).ok()?;
        match sock.recv(&mut buf) {
            Ok(n) => match hs.receive(&buf[..n]) {
                Ok(Some(_sess)) => {
                    let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u64;
                    if let Ok(sec) = hs.second_flight() {
                        for d in sec {
                            let _ = sock.send(&d);
                        }
                    }
                    return Some(ms);
                }
                Ok(None) => {}
                Err(_) => return None,
            },
            Err(_) => {
                if let Ok(f) = hs.resend() {
                    for d in f {
                        let _ = sock.send(&d);
                    }
                }
                wait = (wait * 2).min(Duration::from_secs(1));
            }
        }
    }
}
