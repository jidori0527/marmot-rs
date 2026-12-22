//! Direct (outside the tunnel) TCP for the split route: a flow the names desk
//! keeps local dials its destination from this process — the app is left out
//! of the VPN, so a plain socket here leaves by the phone's own network.
//!
//! One `Direct` is two small threads around a `TcpStream`: a writer that
//! blocks on the app's chunks, and the dialer/reader on the same thread as
//! the connect. The netstack loop never blocks on either — it only pushes and
//! drains channels.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Duration;

/// Direct flows are rare (rules send only selected destinations outside the
/// tunnel), but each still needs blocking reader/writer threads. Keep a hard
/// ceiling so a rule matching many destinations cannot spawn hundreds.
const MAX_DIRECT_FLOWS: usize = 32;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Slot;

impl Slot {
    fn acquire() -> Option<Slot> {
        let mut n = ACTIVE.load(Ordering::Relaxed);
        loop {
            if n >= MAX_DIRECT_FLOWS {
                return None;
            }
            match ACTIVE.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(Slot),
                Err(cur) => n = cur,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Number of direct flows currently holding a thread pair.
pub fn active() -> usize {
    ACTIVE.load(Ordering::Relaxed)
}

pub struct Direct {
    /// App bytes → the socket's writer thread (None once the app's FIN is in).
    pub to_net: Option<Sender<Vec<u8>>>,
    /// The socket's bytes → the app.
    pub from_net: Receiver<Vec<u8>>,
}

fn resolve(target: &str) -> Option<SocketAddr> {
    if let Ok(a) = target.parse::<SocketAddr>() {
        return Some(a);
    }
    target.to_socket_addrs().ok()?.find(|a| a.is_ipv4())
}

/// Dial `target` ("ip:port") outside the tunnel. A failed dial closes both
/// sides at once: the app sees its stream end.
pub fn dial(target: &str) -> Direct {
    let (to_net, from_app) = channel::<Vec<u8>>();
    let (to_app, from_net) = channel::<Vec<u8>>();
    let Some(slot) = Slot::acquire() else {
        drop(to_net);
        drop(to_app);
        return Direct { to_net: None, from_net };
    };
    let t = target.to_string();
    std::thread::spawn(move || {
        let _slot = slot;
        let Some(addr) = resolve(&t) else {
            return;
        };
        let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(8)) else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let Ok(mut w) = stream.try_clone() else {
            return;
        };
        let mut r = stream;
        let writer = std::thread::spawn(move || {
            for chunk in from_app {
                if w.write_all(&chunk).is_err() {
                    break;
                }
            }
            let _ = w.shutdown(Shutdown::Write);
        });
        let mut buf = [0u8; 16 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if to_app.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        // Reader done: dropping `to_app` tells the loop the far end is over;
        // the writer stops when the loop drops the sender (or the app's FIN).
        drop(to_app);
        let _ = writer.join();
    });
    Direct {
        to_net: Some(to_net),
        from_net,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn direct_round_trip() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 16];
            let n = s.read(&mut b).unwrap();
            s.write_all(&b[..n]).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
        });
        let mut d = dial(&addr.to_string());
        d.to_net.as_ref().unwrap().send(b"ping".to_vec()).unwrap();
        let got = d.from_net.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(&got, b"ping");
        d.to_net = None;
        srv.join().unwrap();
    }
}
