//! The Android side of the Rust core: a VpnService TUN fd in, a UDP
//! connection out, the tunnel loop in between. Kotlin calls `nativeStart`
//! with the fd the VpnService built and the server settings; the loop runs
//! on its own thread until `nativeStop`.

use std::net::UdpSocket;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use tsubasa_core::tunnel::Tunnel;

pub struct Session {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

#[cfg(target_os = "android")]
fn log(msg: &str) {
    use std::ffi::CString;
    extern "C" {
        fn __android_log_write(prio: i32, tag: *const i8, text: *const i8) -> i32;
    }
    if let (Ok(t), Ok(m)) = (CString::new("YamabikoRust"), CString::new(msg)) {
        unsafe {
            __android_log_write(4, t.as_ptr() as *const i8, m.as_ptr() as *const i8);
        }
    }
}

#[cfg(not(target_os = "android"))]
fn log(msg: &str) {
    eprintln!("yamabiko-rust: {msg}");
}

fn run_tun(fd: RawFd, server: &str, password: &str, sni: &str, stop: Arc<AtomicBool>) {
    use std::time::Instant as StdInstant;
    use tsubasa_core::netstack::NetStack;
    use tsubasa_core::stream::{Config as StreamConfig, Conn};

    let psk = tsubasa_core::crypto::derive_psk(password.as_bytes());
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            log(&format!("bind: {e}"));
            return;
        }
    };
    if let Err(e) = sock.connect(server) {
        log(&format!("connect {server}: {e}"));
        return;
    }
    let mut tunnel = match Tunnel::connect_look(sock, psk, sni, Duration::from_secs(15)) {
        Ok(t) => t,
        Err(e) => {
            log(&format!("handshake: {e}"));
            return;
        }
    };
    log(&format!(
        "tunnel up: session {:08x} caps {:x}",
        tunnel.session.id(),
        tunnel.session.caps()
    ));
    let sock_fd = tunnel.raw_fd();

    // The stream layer: TCP connections end in smoltcp and ride as streams;
    // everything else is carried as plain IP packets in DATA frames.
    let mut conn = Conn::new(StreamConfig {
        client: true,
        max_packet: 1150,
        tail_repair: true,
        keepalive: Some(Duration::from_secs(5)),
        ..StreamConfig::default()
    });
    let token: u32 = {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
            | 0xa500_0000
    };
    let mut net = NetStack::new([10, 9, 0, 2]);

    let mut buf = [0u8; 4096];
    let mut last_report = StdInstant::now();
    let mut in_pkts = 0u64;
    let mut out_pkts = 0u64;
    let mut v6_skipped = 0u64;
    let mut tcp_in = 0u64;
    let mut sfx = 0u64;
    let mut sfrx = 0u64;
    loop {
        if last_report.elapsed() >= Duration::from_secs(5) {
            last_report = StdInstant::now();
            log(&format!(
                "stats: tun_in={} tun_out={} v6_skipped={} tcp_in={} flows={} sfx={} sfrx={} sent={} recv={}",
                in_pkts,
                out_pkts,
                v6_skipped,
                tcp_in,
                net.flows(),
                sfx,
                sfrx,
                tunnel.sent,
                tunnel.recv
            ));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let wait_ms = if net.flows() > 0 { 10 } else { 50 };
        let mut fds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: sock_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, wait_ms) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                let p = &buf[..n as usize];
                let ver = p[0] >> 4;
                if ver == 6 {
                    // The server's TUN is IPv4-only: IPv6 stays here.
                    v6_skipped += 1;
                } else if ver == 4 && p.len() >= 20 && p[9] == 6 {
                    tcp_in += 1;
                    net.input(p);
                } else {
                    in_pkts += 1;
                    if let Err(e) = tunnel.send_ip(p) {
                        log(&format!("send_ip: {e}"));
                    }
                }
            } else if n == 0 {
                break; // the TUN is gone
            }
        }

        // smoltcp: answer the app, take what it wrote, hand it to the streams.
        let now = StdInstant::now();
        for ip in net.poll(now, &mut conn) {
            out_pkts += 1;
            unsafe {
                let _ = libc::write(fd, ip.as_ptr() as *const libc::c_void, ip.len());
            }
        }

        // Stream layer turn: timers, sends, and the wire.
        let now = StdInstant::now();
        conn.on_timers(now);
        conn.send_all(now);
        for p in conn.take_out() {
            sfx += 1;
            if let Err(e) = tunnel.send_stream(token, &p) {
                log(&format!("send_stream: {e}"));
            }
        }

        if fds[1].revents & libc::POLLIN != 0 {
            let (ips, streams) = tunnel.poll_mixed(Duration::from_millis(1));
            for ip in ips {
                out_pkts += 1;
                unsafe {
                    let _ = libc::write(fd, ip.as_ptr() as *const libc::c_void, ip.len());
                }
            }
            for (t, data) in streams {
                if t == token {
                    sfrx += 1;
                    conn.receive(&data, StdInstant::now());
                }
            }
            // Same turn: flush whatever the streams just freed up.
            let now = StdInstant::now();
            conn.on_timers(now);
            conn.send_all(now);
            for p in conn.take_out() {
                sfx += 1;
                if let Err(e) = tunnel.send_stream(token, &p) {
                    log(&format!("send_stream: {e}"));
                }
            }
            for ip in net.poll(now, &mut conn) {
                out_pkts += 1;
                unsafe {
                    let _ = libc::write(fd, ip.as_ptr() as *const libc::c_void, ip.len());
                }
            }
        }
        tunnel.idle_tick(Duration::from_millis(0));
    }
    log("tunnel stopped");
}

#[cfg(target_os = "android")]
mod jni_api {
    use super::*;
    use jni::objects::{JClass, JString};
    use jni::sys::{jint, jlong};
    use jni::JNIEnv;

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeStart(
        mut env: JNIEnv,
        _class: JClass,
        fd: jint,
        server: JString,
        password: JString,
        sni: JString,
    ) -> jlong {
        let server: String = env
            .get_string(&server)
            .map(|s| s.into())
            .unwrap_or_default();
        let password: String = env
            .get_string(&password)
            .map(|s| s.into())
            .unwrap_or_default();
        let sni: String = env.get_string(&sni).map(|s| s.into()).unwrap_or_default();
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let join = std::thread::spawn(move || run_tun(fd, &server, &password, &sni, st));
        let h = Box::new(Session {
            stop,
            join: Some(join),
        });
        Box::into_raw(h) as jlong
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeStop(
        _env: JNIEnv,
        _class: JClass,
        handle: jlong,
    ) {
        if handle == 0 {
            return;
        }
        let mut h = unsafe { Box::from_raw(handle as *mut Session) };
        h.stop.store(true, Ordering::SeqCst);
        if let Some(j) = h.join.take() {
            let _ = j.join();
        }
    }
}
