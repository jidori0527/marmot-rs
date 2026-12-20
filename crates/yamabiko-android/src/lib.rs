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
    let mut buf = [0u8; 4096];
    let mut last_report = std::time::Instant::now();
    let mut in_pkts = 0u64;
    let mut out_pkts = 0u64;
    let mut v6_skipped = 0u64;
    loop {
        if last_report.elapsed() >= Duration::from_secs(5) {
            last_report = std::time::Instant::now();
            log(&format!(
                "stats: tun_in={} tun_out={} v6_skipped={} sent={} recv={}",
                in_pkts, out_pkts, v6_skipped, tunnel.sent, tunnel.recv
            ));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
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
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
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
                // The server's TUN is IPv4-only: IPv6 (neighbour discovery and
                // the like) stays here rather than becoming DATA.
                if p[0] >> 4 == 6 {
                    v6_skipped += 1;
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
        if fds[1].revents & libc::POLLIN != 0 {
            for ip in tunnel.poll_ip(Duration::from_millis(1)) {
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
