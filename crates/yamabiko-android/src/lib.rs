//! The Android side of the Rust core: a VpnService TUN fd in, a UDP
//! connection out, the tunnel loop in between. Kotlin calls `nativeStart`
//! with the fd the VpnService built and the server settings; the loop runs
//! on its own thread until `nativeStop`.

use std::collections::VecDeque;
use std::net::UdpSocket;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use tsubasa_core::tunnel::Tunnel;

mod fetch;

// The service's counters, readable from Kotlin at any time (nativeStats).
static S_UP: AtomicBool = AtomicBool::new(false);
static S_SESSION: AtomicU32 = AtomicU32::new(0);
static S_TUN_IN: AtomicU64 = AtomicU64::new(0);
static S_TUN_OUT: AtomicU64 = AtomicU64::new(0);
static S_V6: AtomicU64 = AtomicU64::new(0);
static S_SIX: AtomicU64 = AtomicU64::new(0);
static S_TCP_IN: AtomicU64 = AtomicU64::new(0);
static S_FLOWS: AtomicU64 = AtomicU64::new(0);
static S_SFX: AtomicU64 = AtomicU64::new(0);
static S_SFRX: AtomicU64 = AtomicU64::new(0);
static S_SENT: AtomicU64 = AtomicU64::new(0);
static S_UDP_RCVBUF: AtomicU64 = AtomicU64::new(0);
static S_UDP_SNDBUF: AtomicU64 = AtomicU64::new(0);
static S_RECV: AtomicU64 = AtomicU64::new(0);
static S_TX_BYTES: AtomicU64 = AtomicU64::new(0);
static S_RX_BYTES: AtomicU64 = AtomicU64::new(0);
static S_SFX_BYTES: AtomicU64 = AtomicU64::new(0);
static S_SFRX_BYTES: AtomicU64 = AtomicU64::new(0);
static S_RAW_TX_BYTES: AtomicU64 = AtomicU64::new(0);
static S_RAW_RX_BYTES: AtomicU64 = AtomicU64::new(0);
static S_RTT_US: AtomicU64 = AtomicU64::new(0);
static S_MIN_RTT_US: AtomicU64 = AtomicU64::new(0);
static S_LOSS_PM: AtomicU64 = AtomicU64::new(0);
static S_CWND: AtomicU64 = AtomicU64::new(0);
static S_SENT_PKTS: AtomicU64 = AtomicU64::new(0);
static S_DELIVERED: AtomicU64 = AtomicU64::new(0);
static S_LOST: AtomicU64 = AtomicU64::new(0);
static S_REBUILT: AtomicU64 = AtomicU64::new(0);
static S_REPAIRED: AtomicU64 = AtomicU64::new(0);
static S_REPAIRS: AtomicU64 = AtomicU64::new(0);
static S_BW: AtomicU64 = AtomicU64::new(0);
static S_CC_MODE: AtomicU64 = AtomicU64::new(0);
static S_DIRECTS: AtomicU64 = AtomicU64::new(0);
static S_DIRECT_TX: AtomicU64 = AtomicU64::new(0);
static S_DIRECT_RX: AtomicU64 = AtomicU64::new(0);
static S_PATHS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_HOPS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_DNS_STATS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_DNS_DECISIONS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_FLOWS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_DECISIONS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_HOSTS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_APPS_JSON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_OWNERS_PENDING: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static S_OWNERS_UPDATE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static S_FOREGROUND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
/// True while a hot switch is handshaking; the old tunnel keeps carrying
/// traffic, and the app waits on `switching` instead of trusting `up`.
static S_SWITCHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Wakeup descriptors for the poll loop: a fetch request or a hot-switch
/// result arrives from another thread while the loop sleeps (up to one second
/// when idle). Writing a byte makes poll return at once. A self-pipe works on
/// Linux/Android and on the macOS host where CI runs the unit tests.
static WAKE_R: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static WAKE_W: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn wake_init() {
    if WAKE_R.load(Ordering::Relaxed) >= 0 { return; }
    let mut fds = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc != 0 { return; }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        for fd in fds {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            let cfl = libc::fcntl(fd, libc::F_GETFD);
            libc::fcntl(fd, libc::F_SETFD, cfl | libc::FD_CLOEXEC);
        }
    }
    WAKE_R.store(fds[0], Ordering::Relaxed);
    WAKE_W.store(fds[1], Ordering::Relaxed);
}

fn wake() {
    let fd = WAKE_W.load(Ordering::Relaxed);
    if fd >= 0 {
        let b: u8 = 1;
        unsafe { libc::write(fd, &b as *const u8 as *const libc::c_void, 1); }
    }
}

fn wake_drain() {
    let fd = WAKE_R.load(Ordering::Relaxed);
    if fd >= 0 {
        let mut b = [0u8; 64];
        loop {
            let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, b.len()) };
            if n <= 0 { break; }
        }
    }
}
static S_SWITCH_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
/// Pending hot-switch request written by JNI and picked up by the tunnel loop.
static HOT: std::sync::Mutex<Option<HotCfg>> = std::sync::Mutex::new(None);
static S_ERR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static LOGS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn set_err(e: String) {
    if let Ok(mut g) = S_ERR.lock() {
        *g = Some(e);
    }
}

fn reset_stats() {
    for a in [
        &S_TUN_IN, &S_TUN_OUT, &S_V6, &S_SIX, &S_TCP_IN, &S_FLOWS, &S_SFX, &S_SFRX, &S_SENT, &S_RECV,
        &S_TX_BYTES, &S_RX_BYTES, &S_SFX_BYTES, &S_SFRX_BYTES,
        &S_RAW_TX_BYTES, &S_RAW_RX_BYTES,
        &S_RTT_US, &S_MIN_RTT_US, &S_LOSS_PM, &S_CWND, &S_SENT_PKTS, &S_DELIVERED,
        &S_LOST, &S_REBUILT, &S_REPAIRED, &S_REPAIRS, &S_BW, &S_CC_MODE,
        &S_DIRECTS, &S_DIRECT_TX, &S_DIRECT_RX,
        &S_UDP_RCVBUF, &S_UDP_SNDBUF,
    ] {
        a.store(0, Ordering::Relaxed);
    }
    S_SESSION.store(0, Ordering::Relaxed);
    S_UP.store(false, Ordering::Relaxed);
    if let Ok(mut g) = S_ERR.lock() {
        *g = None;
    }
    if let Ok(mut g) = LOGS.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_FLOWS_JSON.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_DECISIONS_JSON.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_HOSTS_JSON.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_APPS_JSON.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_OWNERS_PENDING.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_HOPS_JSON.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_DNS_STATS_JSON.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_DNS_DECISIONS_JSON.lock() {
        g.clear();
    }
    if let Ok(mut g) = S_OWNERS_UPDATE.lock() {
        *g = None;
    }
    if let Ok(mut g) = S_PATHS_JSON.lock() {
        g.clear();
    }
    S_SWITCHING.store(false, Ordering::Relaxed);
    if let Ok(mut g) = S_SWITCH_ERROR.lock() {
        *g = None;
    }
}

fn json_escape(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

pub fn stats_json() -> String {
    let paths = S_PATHS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
    let paths = if paths.is_empty() { "[]".to_string() } else { paths };
    let hops = S_HOPS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
    let hops = if hops.is_empty() { "[]".to_string() } else { hops };
    let dns = S_DNS_STATS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
    let dns = if dns.is_empty() { "{}".to_string() } else { dns };
    let dns_decisions = S_DNS_DECISIONS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
    let dns_decisions = if dns_decisions.is_empty() { "[]".to_string() } else { dns_decisions };
    let err = S_ERR
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default();
    let switch_err = S_SWITCH_ERROR
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default();
    format!(
        "{{\"up\":{},\"switching\":{},\"switch_err\":\"{}\",\"session\":\"{:08x}\",\"paths\":{},\"tun_in\":{},\"tun_out\":{},\"v6\":{},\"six_flows\":{},\"tcp_in\":{},\"flows\":{},\"sfx\":{},\"sfrx\":{},\"sent\":{},\"recv\":{},\"tx_bytes\":{},\"rx_bytes\":{},\"sfx_bytes\":{},\"sfrx_bytes\":{},\"raw_tx_bytes\":{},\"raw_rx_bytes\":{},\"rtt_us\":{},\"min_rtt_us\":{},\"loss_pm\":{},\"cwnd\":{},\"sent_pkts\":{},\"delivered\":{},\"lost\":{},\"rebuilt\":{},\"repaired\":{},\"repairs\":{},\"bw\":{},\"cc\":\"{}\",\"direct_flows\":{},\"direct_tx\":{},\"direct_rx\":{},\"hops\":{},\"dns\":{},\"dns_decisions\":{},\"udp_rcvbuf\":{},\"udp_sndbuf\":{},\"err\":\"{}\"}}",
        S_UP.load(Ordering::Relaxed),
        S_SWITCHING.load(Ordering::Relaxed),
        json_escape(&switch_err),
        S_SESSION.load(Ordering::Relaxed),
        paths,
        S_TUN_IN.load(Ordering::Relaxed),
        S_TUN_OUT.load(Ordering::Relaxed),
        S_V6.load(Ordering::Relaxed),
        S_SIX.load(Ordering::Relaxed),
        S_TCP_IN.load(Ordering::Relaxed),
        S_FLOWS.load(Ordering::Relaxed),
        S_SFX.load(Ordering::Relaxed),
        S_SFRX.load(Ordering::Relaxed),
        S_SENT.load(Ordering::Relaxed),
        S_RECV.load(Ordering::Relaxed),
        S_TX_BYTES.load(Ordering::Relaxed),
        S_RX_BYTES.load(Ordering::Relaxed),
        S_SFX_BYTES.load(Ordering::Relaxed),
        S_SFRX_BYTES.load(Ordering::Relaxed),
        S_RAW_TX_BYTES.load(Ordering::Relaxed),
        S_RAW_RX_BYTES.load(Ordering::Relaxed),
        S_RTT_US.load(Ordering::Relaxed),
        S_MIN_RTT_US.load(Ordering::Relaxed),
        S_LOSS_PM.load(Ordering::Relaxed),
        S_CWND.load(Ordering::Relaxed),
        S_SENT_PKTS.load(Ordering::Relaxed),
        S_DELIVERED.load(Ordering::Relaxed),
        S_LOST.load(Ordering::Relaxed),
        S_REBUILT.load(Ordering::Relaxed),
        S_REPAIRED.load(Ordering::Relaxed),
        S_REPAIRS.load(Ordering::Relaxed),
        S_BW.load(Ordering::Relaxed),
        cc_name(S_CC_MODE.load(Ordering::Relaxed)),
        S_DIRECTS.load(Ordering::Relaxed),
        S_DIRECT_TX.load(Ordering::Relaxed),
        S_DIRECT_RX.load(Ordering::Relaxed),
        hops,
        dns,
        dns_decisions,
        S_UDP_RCVBUF.load(Ordering::Relaxed),
        S_UDP_SNDBUF.load(Ordering::Relaxed),
        json_escape(&err)
    )
}

fn cc_name(v: u64) -> &'static str {
    match v {
        1 => "drain",
        2 => "probeBW",
        3 => "probeRTT",
        _ => "startup",
    }
}

pub fn logs_text() -> String {
    match LOGS.lock() {
        Ok(g) => g.join("\n"),
        Err(_) => String::new(),
    }
}

fn log_push(msg: &str) {
    if let Ok(mut g) = LOGS.lock() {
        if g.len() >= 400 {
            g.remove(0);
        }
        g.push(msg.to_string());
    }
}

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
    log_push(msg);
    if let (Ok(t), Ok(m)) = (CString::new("YamabikoRust"), CString::new(msg)) {
        unsafe {
            __android_log_write(4, t.as_ptr() as *const i8, m.as_ptr() as *const i8);
        }
    }
}

#[cfg(not(target_os = "android"))]
fn log(msg: &str) {
    log_push(msg);
    eprintln!("yamabiko-rust: {msg}");
}

/// "10.9.0.2/24" (or a bare IPv4) -> the TUN's own IPv4 address; a comma
/// separated tun-addr may carry an IPv6 address too. Anything else leaves
/// the default 10.9.0.2.
fn tun_local(s: &str) -> [u8; 4] {
    for entry in s.split(',') {
        let ip = entry.trim().split('/').next().unwrap_or("").trim();
        if ip.is_empty() || ip.contains(':') {
            continue;
        }
        let mut out = [10u8, 9, 0, 2];
        let mut n = 0;
        let mut ok = true;
        for part in ip.split('.') {
            if n >= 4 {
                ok = false;
                break;
            }
            match part.parse::<u8>() {
                Ok(v) => {
                    out[n] = v;
                    n += 1;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && n == 4 {
            return out;
        }
    }
    [10, 9, 0, 2]
}

/// "…,fd09::2/64" -> the IPv6 address the stack carries IPv6 on. None when
/// tun_addr names no IPv6 address: route.ipv6 stays refused (the default).
fn tun_local6(s: &str) -> Option<[u8; 16]> {
    for entry in s.split(',') {
        let ip = entry.trim().split('/').next().unwrap_or("").trim();
        if !ip.contains(':') {
            continue;
        }
        if let Ok(a) = ip.parse::<std::net::Ipv6Addr>() {
            return Some(a.octets());
        }
    }
    None
}

/// The home country for `route.domestic`: blank or "none" -> None, a
/// two-letter code the registries table has -> Some(lowercase pair), any
/// other value -> None (the caller logs it).
fn route_domestic(s: &str) -> Option<[u8; 2]> {
    let n = tsubasa_core::countries::normalize(s)?;
    let b = n.as_bytes();
    Some([b[0], b[1]])
}

/// Read the rules text for the core: inline `kind|value|action` lines plus
/// any `@path` lines (the downloaded rule pack in the app's files dir).
fn collect_rules(rules_text: &str) -> String {
    let mut all = String::from(rules_text);
    for line in rules_text.lines() {
        if let Some(path) = line.trim().strip_prefix('@') {
            match std::fs::read_to_string(path) {
                Ok(t) => {
                    all.push('\n');
                    all.push_str(&t);
                }
                Err(e) => log(&format!("rules pack {path}: {e}")),
            }
        }
    }
    all
}

/// The node listens on a small range (15300-15307). If the configured port
/// gets no answer, probe the other ports in parallel and connect to whichever
/// answers first. Cheap (0.9s) and only runs after a real no-answer.
///
/// Always probe the standard range: hop ranges and hand-entered nodes can use
/// any port, and feedback showed failures on 50087/20638 that never reached
/// the old 15000-15999-only fallback.
fn fallback_ports(base: u16) -> Vec<u16> {
    (15300..=15307).filter(|p| *p != base).collect()
}

fn scan_adjacent_port(server: &str, psk: [u8; 32], sni: &str) -> Option<String> {
    let i = server.rfind(':')?;
    let base: u16 = server[i + 1..].parse().ok()?;
    let candidate_ports = fallback_ports(base);
    if candidate_ports.is_empty() {
        return None;
    }
    let host = &server[..i];
    let results: Vec<(u64, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = candidate_ports
            .into_iter()
            .filter_map(|port| {
                let candidate = format!("{host}:{port}");
                Some(scope.spawn(move || {
                    match tsubasa_core::probe::look_rtt(
                        &candidate,
                        psk,
                        sni,
                        Duration::from_millis(900),
                    ) {
                        Some(ms) => (ms, candidate),
                        None => (u64::MAX, candidate),
                    }
                }))
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });
    results
        .into_iter()
        .filter(|(ms, _)| *ms < u64::MAX)
        .min_by_key(|(ms, _)| *ms)
        .map(|(_, c)| c)
}

#[derive(Clone)]
struct LaneCfg {
    name: String,
    server: String,
    password: String,
    sni: String,
    paths: usize,
}

/// A switch requested while the tunnel is up. The primary handshake and any
/// new lane handshakes happen on a worker thread; the old default/lane
/// tunnels stay alive for the TCP flows already bound to them.
#[derive(Clone)]
struct HotCfg {
    server: String,
    psk: [u8; 32],
    sni: String,
    split: String,
    domestic: String,
    paths: usize,
    rules_text: String,
    lanes_text: String,
    lanes: Vec<LaneCfg>,
    fallback: String,
    look: String,
    transport: String,
    fec: bool,
}

struct HotDone {
    cfg: HotCfg,
    result: Result<HotUp, String>,
}

struct HotUp {
    primary: Tunnel,
    lanes: Vec<(String, Tunnel)>,
}

fn parse_lanes(text: &str) -> Vec<LaneCfg> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.splitn(5, '\u{1f}');
        let (Some(name), Some(server), Some(password), Some(sni), Some(paths)) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        if name.trim().is_empty() || server.trim().is_empty() || password.is_empty() {
            continue;
        }
        out.push(LaneCfg {
            name: name.trim().to_string(),
            server: server.trim().to_string(),
            password: password.to_string(),
            sni: if sni.trim().is_empty() { "www.cloudflare.com".into() } else { sni.trim().to_string() },
            paths: paths.trim().parse().unwrap_or(1).clamp(1, tsubasa_core::tunnel::MAX_PATHS),
        });
    }
    out
}

fn bind_udp_for(target: &str) -> std::io::Result<UdpSocket> {
    if target.trim_start().starts_with('[') {
        UdpSocket::bind("[::]:0")
    } else {
        UdpSocket::bind("0.0.0.0:0")
    }
}

/// Queue a packet for the TUN when a non-blocking write is short or gets
/// EAGAIN. A full queue drops the newest packet rather than growing without
/// bound; once POLLOUT is reported, `flush_tun` drains in order.
fn tun_write(fd: RawFd, pending: &mut VecDeque<Vec<u8>>, data: &[u8]) {
    if !pending.is_empty() {
        if pending.len() < 512 { pending.push_back(data.to_vec()); }
        return;
    }
    let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
    if n >= 0 && n as usize == data.len() {
        return;
    }
    if n > 0 {
        pending.push_back(data[n as usize..].to_vec());
        return;
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) {
        pending.push_back(data.to_vec());
    }
}

fn flush_tun(fd: RawFd, pending: &mut VecDeque<Vec<u8>>) {
    while let Some(front) = pending.front() {
        let n = unsafe { libc::write(fd, front.as_ptr() as *const libc::c_void, front.len()) };
        if n > 0 {
            let done = n as usize;
            if done >= front.len() {
                pending.pop_front();
            } else if let Some(f) = pending.front_mut() {
                f.drain(..done);
            }
            continue;
        }
        let err = std::io::Error::last_os_error();
        if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) {
            break;
        }
        pending.pop_front();
    }
}

/// Connect one tunnel for a hot switch, using the same UDP -> optional TLS
/// relay -> standard-port scan ladder as the initial start. Kept free of the
/// main loop's state so it can run on a worker thread.
fn connect_for_hot(
    server: &str,
    psk: [u8; 32],
    sni: &str,
    paths: usize,
    fallback: &str,
    look: &str,
    transport: &str,
) -> Result<Tunnel, String> {
    let transport = transport.trim().to_ascii_lowercase();
    let look = look.trim().to_ascii_lowercase();
    let force_tls = transport == "tcp" || look == "tls";
    if force_tls {
        if fallback.is_empty() {
            return Err("TLS transport selected but the node relay is unavailable".into());
        }
        let fs = bind_udp_for(fallback).map_err(|e| format!("TLS relay bind: {e}"))?;
        fs.connect(fallback)
            .map_err(|e| format!("TLS relay connect: {e}"))?;
        return Tunnel::connect_look_paths(fs, psk, sni, Duration::from_secs(8), paths.max(1));
    }
    let mut target = server.to_string();
    let mut last_err = String::new();
    for attempt in 0..2 {
        let sock = bind_udp_for(&target).map_err(|e| format!("bind: {e}"))?;
        sock.connect(&target)
            .map_err(|e| format!("connect: {e}"))?;
        match Tunnel::connect_look_paths(
            sock,
            psk,
            sni,
            Duration::from_secs(if attempt == 0 { 6 } else { 8 }),
            paths.max(1),
        ) {
            Ok(t) => return Ok(t),
            Err(e) => {
                last_err = e.clone();
                if attempt == 0 && e.contains("no answer") {
                    if transport != "udp" && !fallback.is_empty() {
                        if let Ok(fs) = bind_udp_for(fallback) {
                            if fs.connect(fallback).is_ok() {
                                if let Ok(t) = Tunnel::connect_look_paths(
                                    fs,
                                    psk,
                                    sni,
                                    Duration::from_secs(4),
                                    paths.max(1),
                                ) {
                                    return Ok(t);
                                }
                            }
                        }
                    }
                    if let Some(alt) = scan_adjacent_port(server, psk, sni) {
                        target = alt;
                    }
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err)
}

fn run_tun(
    fd: RawFd,
    server: &str,
    password: &str,
    sni: &str,
    split: &str,
    tun_addr: &str,
    domestic: &str,
    paths: usize,
    rules_text: &str,
    fallback: &str,
    lanes_text: &str,
    mtu: usize,
    fec: bool,
    look: &str,
    transport: &str,
    stop: Arc<AtomicBool>,
) {
    use std::time::Instant as StdInstant;
    use tsubasa_core::names;
    use tsubasa_core::netstack::{NetStack, RouteCfg};
    use tsubasa_core::rules::RuleSet;
    use tsubasa_core::stream::{Config as StreamConfig, Conn};

    reset_stats();
    S_SWITCHING.store(false, Ordering::Relaxed);
    if let Ok(mut g) = S_SWITCH_ERROR.lock() {
        *g = None;
    }
    if let Ok(mut g) = HOT.lock() {
        *g = None;
    }
    let psk = tsubasa_core::crypto::derive_psk(password.as_bytes());
    let paths = paths.clamp(1, tsubasa_core::tunnel::MAX_PATHS);
    // UDP 15300 is sometimes black-holed for a few seconds (carrier Wi-Fi /
    // mobile handover, node restart, NAT dropping the first mapping). Try a
    // fresh socket once before giving up; if the node is reachable through
    // the local TCP/TLS relay, ride that instead of failing.
    let transport = transport.trim().to_ascii_lowercase();
    let look = look.trim().to_ascii_lowercase();
    let force_tls = transport == "tcp" || look == "tls";
    let mut tunnel = None;
    let mut last_err = String::new();
    if force_tls {
        if fallback.is_empty() {
            last_err = "TLS transport selected but the node relay is unavailable".to_string();
        } else {
            log(&format!("handshake: transport={transport} look={look}, using TLS relay {fallback}"));
            match bind_udp_for(fallback) {
                Ok(fs) if fs.connect(fallback).is_ok() => {
                    match Tunnel::connect_look_paths(fs, psk, sni, Duration::from_secs(8), paths) {
                        Ok(t) => {
                            log("handshake: TLS transport succeeded");
                            tunnel = Some(t);
                        }
                        Err(e) => {
                            last_err = e.clone();
                            log(&format!("handshake: TLS transport failed: {e}"));
                        }
                    }
                }
                Ok(_) => last_err = format!("TLS relay connect failed: {fallback}"),
                Err(e) => last_err = format!("TLS relay bind: {e}"),
            }
        }
    } else {
        let mut target = server.to_string();
        for attempt in 0..2 {
            let sock = match bind_udp_for(&target) {
                Ok(s) => s,
                Err(e) => {
                    last_err = format!("bind: {e}");
                    break;
                }
            };
            if let Err(e) = sock.connect(&target) {
                last_err = format!("connect: {e}");
                break;
            }
            let wait = if attempt == 0 { 6 } else { 8 };
            match Tunnel::connect_look_paths(sock, psk, sni, Duration::from_secs(wait), paths) {
                Ok(t) => {
                    tunnel = Some(t);
                    break;
                }
                Err(e) => {
                    last_err = e.clone();
                    log(&format!("handshake attempt {}: {e}", attempt + 1));
                    if attempt == 0 && e.contains("no answer") {
                        // A retry with a new UDP source port is cheap and often
                        // recovers from a transient NAT / node handshake drop.
                        // Auto mode may also try the TCP/TLS relay once.
                        if transport != "udp" && !fallback.is_empty() {
                            log(&format!("handshake: UDP no answer, trying TLS fallback {fallback}"));
                            if let Ok(fs) = bind_udp_for(fallback) {
                                if fs.connect(fallback).is_ok() {
                                    match Tunnel::connect_look_paths(
                                        fs,
                                        psk,
                                        sni,
                                        Duration::from_secs(4),
                                        paths,
                                    ) {
                                        Ok(t) => {
                                            log("handshake: TLS fallback succeeded");
                                            tunnel = Some(t);
                                            break;
                                        }
                                        Err(fe) => {
                                            log(&format!("handshake: TLS fallback failed: {fe}"));
                                            last_err = fe;
                                        }
                                    }
                                }
                            }
                        }
                        // If the node's port is filtered, try its other ports too.
                        if let Some(alt) = scan_adjacent_port(server, psk, sni) {
                            log(&format!("handshake: no answer on {target}, trying {alt}"));
                            target = alt;
                        }
                        continue;
                    }
                    break;
                }
            }
        }
    }
    let mut tunnel = match tunnel {
        Some(t) => t,
        None => {
            log(&format!("handshake: {last_err}"));
            let hint = if last_err.contains("no answer") {
                "（节点无应答：可能离线、端口被屏蔽，或仍是 310 之前版本；请确认节点在线后重试）"
            } else {
                ""
            };
            set_err(format!("handshake: {last_err}{hint}"));
            return;
        }
    };
    // Lanes: additional nodes, each with its own session and stream relay.
    let mut lane_tunnels: Vec<Tunnel> = Vec::new();
    let mut lane_map: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
    for cfg in parse_lanes(lanes_text) {
        let lpsk = tsubasa_core::crypto::derive_psk(cfg.password.as_bytes());
        let sock = match bind_udp_for(&cfg.server) {
            Ok(s) => s,
            Err(e) => {
                log(&format!("lane {}: bind: {e}", cfg.name));
                continue;
            }
        };
        if let Err(e) = sock.connect(&cfg.server) {
            log(&format!("lane {}: connect: {e}", cfg.name));
            continue;
        }
        match Tunnel::connect_look_paths(sock, lpsk, &cfg.sni, Duration::from_secs(8), cfg.paths) {
            Ok(t) => {
                let idx = (lane_tunnels.len() + 1) as u8;
                log(&format!(
                    "lane {}: tunnel up: session {:08x} paths {}",
                    cfg.name, t.session.id(), t.path_count()
                ));
                lane_map.insert(cfg.name, idx);
                lane_tunnels.push(t);
            }
            Err(e) => log(&format!("lane {}: handshake: {e}", cfg.name)),
        }
    }
    S_SESSION.store(tunnel.session.id(), Ordering::Relaxed);
    S_UP.store(true, Ordering::Relaxed);
    wake_init();
    log(&format!(
        "tunnel up: session {:08x} caps {:x} paths {}",
        tunnel.session.id(),
        tunnel.session.caps(),
        tunnel.path_count()
    ));
    if let Ok(mut g) = S_PATHS_JSON.lock() {
        *g = tunnel.paths_json();
    }

    // The stream layer: TCP connections end in smoltcp and ride as streams;
    // everything else is carried as plain IP packets in DATA frames.
    let make_conn = |fec: bool| Conn::new(StreamConfig {
        client: true,
        max_packet: 1200,
        stream_window: 16 << 20,
        conn_window: 64 << 20,
        tail_repair: fec,
        fec,
        keepalive: Some(Duration::from_secs(5)),
        ..StreamConfig::default()
    });
    let mut conns: Vec<Conn> = vec![make_conn(fec)];
    for _ in 0..lane_tunnels.len() {
        conns.push(make_conn(fec));
    }
    let mut token: u32 = {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
            | 0xa500_0000
    };
    let lane_count = conns.len();
    let mut tokens: Vec<u32> = vec![token];
    for i in 0..lane_tunnels.len() {
        tokens.push(token.wrapping_add((i + 1) as u32));
    }
    let local = tun_local(tun_addr);
    let local6 = tun_local6(tun_addr);
    if local != [10, 9, 0, 2] || local6.is_some() {
        let a6 = local6
            .map(|a| format!(" + {}", std::net::Ipv6Addr::from(a)))
            .unwrap_or_default();
        log(&format!(
            "tun addr: {}.{}.{}.{}{}",
            local[0], local[1], local[2], local[3], a6
        ));
    }
    let mut net = NetStack::with_tuning(local, local6, 256 * 1024, 64, mtu);
    let rule_mode = split != "global";
    let dom = route_domestic(domestic);
    if rule_mode
        && dom.is_none()
        && !domestic.trim().is_empty()
        && domestic.trim() != "none"
    {
        log(&format!("domestic: {domestic} 不在登记表里，全部经隧道"));
    }
    net.set_route(RouteCfg {
        rule_mode,
        domestic: dom,
    });
    // Inline manual rules, plus any `@file` lines (the downloaded rule pack,
    // kept in the app's files dir): read here so a 360k-line pack never
    // travels over the method channel.
    let rules_all = collect_rules(rules_text);
    let parse_at = StdInstant::now();
    let rules = RuleSet::parse_with_lanes(&rules_all, &lane_map);
    let rule_count = rules.len();
    net.set_lanes(lane_count);
    net.set_rules(rules.clone());
    let mut dns_desk = names::DnsDesk::new(rules);
    if rule_count > 0 {
        log(&format!(
            "rules: 域名/网段规则 / 规则包 {rule_count} 条（解析 {} ms）",
            parse_at.elapsed().as_millis()
        ));
    }
    let route_msg = if rule_mode {
        match dom {
            Some(cc) => {
                let code = std::str::from_utf8(&cc).unwrap_or("?");
                format!(
                    "route: 规则模式（{} 登记网段直连 {} 条，其余经隧道）",
                    code,
                    tsubasa_core::countries::count(code)
                )
            }
            None => "route: 规则模式（无直连国家，全部经隧道）".to_string(),
        }
    } else {
        "route: 全局模式（全部经隧道）".to_string()
    };
    log(&route_msg);
    let mut fetch_job: Option<fetch::FetchDrive> = None;
    let mut tun_pending: VecDeque<Vec<u8>> = VecDeque::new();
    let mut lanes_now = lanes_text.to_string();
    let mut hot_rx: Option<std::sync::mpsc::Receiver<HotDone>> = None;
    let mut reconnect_rx: Option<std::sync::mpsc::Receiver<Result<Tunnel, String>>> = None;

    let mut buf = [0u8; 4096];
    // Drain the adapter in batches. One read per poll round was the old
    // loop, and the poll + stats + smoltcp poll round cost more than the
    // packet itself on a fast link. The fd is made non-blocking so the
    // draining read stops at EAGAIN instead of sleeping on an empty queue.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    let nonblock = flags >= 0
        && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0;
    let mut last_report = StdInstant::now();
    let mut last_paths_at = StdInstant::now() - Duration::from_secs(10);
    let mut in_pkts = 0u64;
    let mut out_pkts = 0u64;
    let mut v6_skipped = 0u64;
    let mut tcp_in = 0u64;
    let mut sfx = 0u64;
    let mut sfrx = 0u64;
    let mut tx_bytes = 0u64;
    let mut rx_bytes = 0u64;
    let mut sfx_bytes = 0u64;
    let mut sfrx_bytes = 0u64;
    let mut raw_tx_bytes = 0u64;
    let mut raw_rx_bytes = 0u64;
    loop {
        if last_report.elapsed()
            >= if S_FOREGROUND.load(std::sync::atomic::Ordering::Relaxed) {
                Duration::from_secs(5)
            } else {
                Duration::from_secs(30)
            }
        {
            last_report = StdInstant::now();
            log(&format!(
                "stats: tun_in={} tun_out={} v6_skipped={} v6_flows={} tcp_in={} flows={} direct={} sfx={} sfrx={} sent={} recv={}",
                in_pkts,
                out_pkts,
                v6_skipped,
                net.six_flows(),
                tcp_in,
                net.flows(),
                net.directs(),
                sfx,
                sfrx,
                tunnel.sent,
                tunnel.recv
            ));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // Pick up a switch requested by the Android service and start its
        // handshakes on a worker thread. The current tunnel keeps running
        // until the new primary (and any new lanes) are all up.
        if hot_rx.is_none() {
            let pending = HOT.lock().ok().and_then(|mut g| g.take());
            if let Some(mut cfg) = pending {
                if cfg.lanes_text == lanes_now {
                    cfg.lanes.clear();
                }
                S_SWITCHING.store(true, Ordering::Relaxed);
                if let Ok(mut g) = S_SWITCH_ERROR.lock() {
                    *g = None;
                }
                log(&format!(
                    "hot switch: starting {} paths {} lane-configs {}",
                    cfg.server, cfg.paths, cfg.lanes.len()
                ));
                let (tx, rx) = std::sync::mpsc::channel::<HotDone>();
                hot_rx = Some(rx);
                let work = cfg.clone();
                let _ = std::thread::Builder::new()
                    .name("tsubasa-hot-switch".into())
                    .spawn(move || {
                        let result = connect_for_hot(
                            &work.server,
                            work.psk,
                            &work.sni,
                            work.paths,
                            &work.fallback,
                            &work.look,
                            &work.transport,
                        )
                        .and_then(|primary| {
                            let mut lanes = Vec::new();
                            for lc in &work.lanes {
                                let lpsk = tsubasa_core::crypto::derive_psk(
                                    lc.password.as_bytes(),
                                );
                                let sock = bind_udp_for(&lc.server)
                                    .map_err(|e| format!("lane {}: bind: {e}", lc.name))?;
                                sock.connect(&lc.server)
                                    .map_err(|e| format!("lane {}: connect: {e}", lc.name))?;
                                let t = Tunnel::connect_look_paths(
                                    sock,
                                    lpsk,
                                    &lc.sni,
                                    Duration::from_secs(8),
                                    lc.paths,
                                )
                                .map_err(|e| format!("lane {}: {e}", lc.name))?;
                                lanes.push((lc.name.clone(), t));
                            }
                            Ok(HotUp { primary, lanes })
                        });
                        let _ = tx.send(HotDone { cfg: work, result });
                        wake();
                    });
            }
        }
        if let Some(rx) = hot_rx.as_ref() {
            match rx.try_recv() {
                Ok(done) => {
                    hot_rx = None;
                    match done.result {
                        Err(e) => {
                            log(&format!("hot switch failed; keeping old tunnel: {e}"));
                            S_SWITCHING.store(false, Ordering::Relaxed);
                            if let Ok(mut g) = S_SWITCH_ERROR.lock() {
                                *g = Some(format!("切换失败，当前连接保持：{e}"));
                            }
                        }
                        Ok(up) => {
                            if let Some(f) = fetch_job.take() {
                                f.job.deliver(
                                    "{\"ok\":false,\"error\":\"hot switch\"}".to_string(),
                                );
                            }
                            let old_lane_count = lane_tunnels.len();
                            let old_idx = conns.len() as u8;
                            let old_token = tokens[0];
                            let old_conn = std::mem::replace(
                                &mut conns[0],
                                make_conn(done.cfg.fec),
                            );
                            let old_tunnel = std::mem::replace(&mut tunnel, up.primary);
                            net.remap_lane(0, old_idx);
                            conns.push(old_conn);
                            lane_tunnels.push(old_tunnel);
                            tokens.push(old_token);

                            let fresh_token = {
                                use std::time::{SystemTime, UNIX_EPOCH};
                                let n = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.subsec_nanos())
                                    .unwrap_or(0);
                                (n ^ 0x9e37_0000) | 0xa500_0000
                            };
                            token = fresh_token;
                            tokens[0] = fresh_token;

                            let lanes_changed = done.cfg.lanes_text != lanes_now;
                            let mut fresh_map = std::collections::HashMap::new();
                            if lanes_changed {
                                for (name, t) in up.lanes {
                                    let idx = conns.len() as u8;
                                    log(&format!(
                                        "lane {}: hot tunnel up: session {:08x} paths {}",
                                        name,
                                        t.session.id(),
                                        t.path_count()
                                    ));
                                    fresh_map.insert(name, idx);
                                    lane_tunnels.push(t);
                                    conns.push(make_conn(done.cfg.fec));
                                    tokens.push(
                                        fresh_token.wrapping_add((idx as u32) + 0x100),
                                    );
                                }
                                lane_map = fresh_map;
                            }
                            let rules_all = collect_rules(&done.cfg.rules_text);
                            let fresh_rules = RuleSet::parse_with_lanes(&rules_all, &lane_map);
                            net.set_rules(fresh_rules.clone());
                            dns_desk = names::DnsDesk::new(fresh_rules);
                            net.set_lanes(conns.len());
                            net.set_route(RouteCfg {
                                rule_mode: done.cfg.split != "global",
                                domestic: route_domestic(&done.cfg.domestic),
                            });
                            lanes_now = done.cfg.lanes_text;
                            S_SESSION.store(tunnel.session.id(), Ordering::Relaxed);
                            S_UP.store(true, Ordering::Relaxed);
                            S_SWITCHING.store(false, Ordering::Relaxed);
                            if let Ok(mut g) = S_SWITCH_ERROR.lock() {
                                *g = None;
                            }
                            if let Ok(mut g) = S_PATHS_JSON.lock() {
                                *g = tunnel.paths_json();
                            }
                            if let Ok(mut g) = S_HOPS_JSON.lock() {
                                *g = tunnel.hops_json();
                            }
                            log(&format!(
                                "hot switch complete: session {:08x} paths {} drained_lanes {} new_lanes {}",
                                tunnel.session.id(),
                                tunnel.path_count(),
                                old_lane_count,
                                lane_tunnels.len()
                            ));
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    hot_rx = None;
                    S_SWITCHING.store(false, Ordering::Relaxed);
                }
            }
        }
        // Retire drained lanes: after a hot switch the old default tunnel (and
        // any lane replaced by the new config) stays as a draining lane until
        // its TCP flows end. Once it has no streams, no flows and has been
        // quiet for a while, take it out of the arrays. When it is not the last
        // slot the last lane is moved into its place (flows and lane_map entries
        // follow), so the arrays do not keep growing with every switch.
        {
            let mut i = 1usize;
            while i < conns.len() {
                let in_map = lane_map.values().any(|&v| v as usize == i);
                if !in_map
                    && conns[i].open_streams() == 0
                    && !net.lane_live(i as u8)
                    && lane_tunnels[i - 1].quiet_for() >= Duration::from_secs(15)
                {
                    let last = conns.len() - 1;
                    if i != last {
                        let moved = lane_map
                            .iter()
                            .find(|(_, v)| **v as usize == last)
                            .map(|(k, _)| k.clone());
                        net.remap_lane(last as u8, i as u8);
                        conns.swap(i, last);
                        lane_tunnels.swap(i - 1, last - 1);
                        tokens.swap(i, last);
                        if let Some(k) = moved {
                            lane_map.insert(k, i as u8);
                        }
                    }
                    conns.pop();
                    lane_tunnels.pop();
                    tokens.pop();
                    net.set_lanes(conns.len().max(1));
                    log(&format!("retired lane reaped; lanes now {}", conns.len() - 1));
                    continue;
                }
                i += 1;
            }
        }
        if let Ok(mut g) = S_OWNERS_UPDATE.lock() {
            if let Some(text) = g.take() {
                net.set_owners(&text);
            }
        }
        if fetch_job.is_none() {
            if let Ok(mut q) = fetch::QUEUE.lock() {
                if !q.is_empty() {
                    let j = q.remove(0);
                    fetch_job = Some(fetch::FetchDrive::new(j, StdInstant::now()));
                }
            }
        }
        let mut wait_ms = if net.flows() > 0 || fetch_job.is_some() || dns_desk.has_pending() {
            10
        } else {
            1000
        };
        // Wake for the stream layer's next timer instead of rounding up to a
        // fixed 10 ms tick; this trims retransmit and pacing latency.
        let dl_now = StdInstant::now();
        for c in conns.iter_mut() {
            if let Some(dl) = c.next_deadline(dl_now) {
                let due = dl.saturating_duration_since(dl_now).as_millis().min(1000) as i32;
                wait_ms = wait_ms.min(due.max(1));
            }
        }
        let mut fds: Vec<libc::pollfd> = Vec::with_capacity(2 + tunnel.path_count() + 4 * lane_tunnels.len());
        let mut tun_events = libc::POLLIN;
        if !tun_pending.is_empty() {
            tun_events |= libc::POLLOUT;
        }
        fds.push(libc::pollfd {
            fd,
            events: tun_events,
            revents: 0,
        });
        for sfd in tunnel.raw_fds() {
            fds.push(libc::pollfd {
                fd: sfd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // Every lane tunnel's sockets take part in the poll too: a channel that
        // is downloading while the main path is quiet used to wait for the next
        // timer tick, because lanes were only looked at with a zero timeout
        // after something else woke the loop.
        for lt in lane_tunnels.iter() {
            for sfd in lt.raw_fds() {
                fds.push(libc::pollfd {
                    fd: sfd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
        }
        let wfd = WAKE_R.load(Ordering::Relaxed);
        let wake_idx = if wfd >= 0 {
            fds.push(libc::pollfd { fd: wfd, events: libc::POLLIN, revents: 0 });
            Some(fds.len() - 1)
        } else { None };
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait_ms) };
        if let Some(i) = wake_idx {
            if fds[i].revents & libc::POLLIN != 0 { wake_drain(); }
        }
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[0].revents & libc::POLLOUT != 0 && !tun_pending.is_empty() {
            flush_tun(fd, &mut tun_pending);
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let mut tun_gone = false;
            let mut batch = 0usize;
            let mut read_more = true;
            while read_more && batch < 128 {
                let n = unsafe {
                    libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n > 0 {
                    batch += 1;
                    tx_bytes += n as u64;
                    let p = &buf[..n as usize];
                    let ver = p[0] >> 4;
                    let mut raw = false;
                    if ver == 6 {
                        if local6.is_none() {
                            // route.ipv6 at its default: IPv6 stays here.
                            v6_skipped += 1;
                        } else if net.input(p) {
                            // Plain IPv6 TCP: the stack answers the app.
                            tcp_in += 1;
                        } else {
                            // Extension headers, UDP, ICMPv6: to the exit's gateway.
                            raw = true;
                        }
                    } else if ver == 4 && p.len() >= 20 && p[9] == 6 {
                        tcp_in += 1;
                        net.input(p);
                    } else {
                        raw = true;
                    }
                    if raw {
                        match dns_desk.intercept_async(p) {
                            names::Intercept::Reply(resp) => {
                                out_pkts += 1;
                                rx_bytes += resp.len() as u64;
                                raw_rx_bytes += resp.len() as u64;
                                tun_write(fd, &mut tun_pending, &resp);
                            }
                            names::Intercept::Pending => {}
                            names::Intercept::Pass => {
                                in_pkts += 1;
                                raw_tx_bytes += p.len() as u64;
                                if let Err(e) = tunnel.send_ip(p) {
                                    log(&format!("send_ip: {e}"));
                                }
                            }
                        }
                    }
                    read_more = nonblock;
                } else if n == 0 {
                    tun_gone = true; // the TUN is gone
                    break;
                } else {
                    let e = std::io::Error::last_os_error();
                    match e.kind() {
                        std::io::ErrorKind::WouldBlock => read_more = false,
                        std::io::ErrorKind::Interrupted => {}
                        _ => read_more = false,
                    }
                }
            }
            if tun_gone {
                break;
            }
        }

        // Finish any domestic DNS lookups without waiting inside the TUN read.
        // Replies go back to the app; failures become normal tunnel packets.
        let mut dns_changed = false;
        for item in dns_desk.poll_async() {
            dns_changed = true;
            match item {
                names::DnsPoll::Reply(resp) => {
                    out_pkts += 1;
                    rx_bytes += resp.len() as u64;
                    raw_rx_bytes += resp.len() as u64;
                    tun_write(fd, &mut tun_pending, &resp);
                }
                names::DnsPoll::Forward(pkt) => {
                    in_pkts += 1;
                    raw_tx_bytes += pkt.len() as u64;
                    if let Err(e) = tunnel.send_ip(&pkt) {
                        log(&format!("dns fallback send_ip: {e}"));
                    }
                }
            }
        }
        if dns_changed {
            net.set_ip_rules(dns_desk.answer_routes().clone());
        }

        // smoltcp: answer the app, take what it wrote, hand it to the streams.
        let now = StdInstant::now();
        for ip in net.poll(now, &mut conns) {
            out_pkts += 1;
            rx_bytes += ip.len() as u64;
            tun_write(fd, &mut tun_pending, &ip);
        }

        // Stream layer turn: timers, sends, and the wire.
        let now = StdInstant::now();
        conns[0].on_timers(now);
        conns[0].send_all(now);
        for p in conns[0].take_out() {
            sfx += 1;
            sfx_bytes += p.len() as u64;
            if let Err(e) = tunnel.send_stream(token, &p) {
                log(&format!("send_stream: {e}"));
            }
        }

        let net_ready = fds[1..].iter().any(|p| p.revents & libc::POLLIN != 0);
        if net_ready {
            let (ips, streams) = tunnel.poll_mixed(Duration::from_millis(0));
            for ip in ips {
                out_pkts += 1;
                rx_bytes += ip.len() as u64;
                raw_rx_bytes += ip.len() as u64;
                net.note_udp_in(&ip);
                tun_write(fd, &mut tun_pending, &ip);
            }
            for (t, data) in streams {
                if t == token {
                    sfrx += 1;
                    sfrx_bytes += data.len() as u64;
                    conns[0].receive(&data, StdInstant::now());
                }
            }
            // Same turn: flush whatever the streams just freed up.
            let now = StdInstant::now();
            conns[0].on_timers(now);
            conns[0].send_all(now);
            for p in conns[0].take_out() {
                sfx += 1;
                sfx_bytes += p.len() as u64;
                if let Err(e) = tunnel.send_stream(token, &p) {
                    log(&format!("send_stream: {e}"));
                }
            }
            for ip in net.poll(now, &mut conns) {
                out_pkts += 1;
                rx_bytes += ip.len() as u64;
                tun_write(fd, &mut tun_pending, &ip);
            }
        }
        // Lane sessions: poll each lane's UDP socket and stream relay.
        for li in 0..lane_tunnels.len() {
            let (ips, streams) = lane_tunnels[li].poll_mixed(Duration::from_millis(0));
            for ip in ips {
                out_pkts += 1;
                rx_bytes += ip.len() as u64;
                raw_rx_bytes += ip.len() as u64;
                net.note_udp_in(&ip);
                tun_write(fd, &mut tun_pending, &ip);
            }
            for (t, data) in streams {
                if t == tokens[li + 1] {
                    sfrx += 1;
                    sfrx_bytes += data.len() as u64;
                    conns[li + 1].receive(&data, StdInstant::now());
                }
            }
            let now = StdInstant::now();
            conns[li + 1].on_timers(now);
            conns[li + 1].send_all(now);
            for p in conns[li + 1].take_out() {
                sfx += 1;
                sfx_bytes += p.len() as u64;
                if let Err(e) = lane_tunnels[li].send_stream(tokens[li + 1], &p) {
                    log(&format!("lane {} send_stream: {e}", li + 1));
                }
            }
            for ip in net.poll(now, &mut conns) {
                out_pkts += 1;
                rx_bytes += ip.len() as u64;
                tun_write(fd, &mut tun_pending, &ip);
            }
        }
        // A fetch job (speed test) rides the same streams as the flows.
        let mut fetch_done: Option<String> = None;
        if let Some(f) = fetch_job.as_mut() {
            let now = StdInstant::now();
            fetch_done = f.step(&mut conns[0], now);
        }
        if fetch_job.is_some() {
            let now = StdInstant::now();
            conns[0].on_timers(now);
            conns[0].send_all(now);
            for p in conns[0].take_out() {
                sfx += 1;
                sfx_bytes += p.len() as u64;
                if let Err(e) = tunnel.send_stream(token, &p) {
                    log(&format!("send_stream: {e}"));
                }
            }
            for ip in net.poll(now, &mut conns) {
                out_pkts += 1;
                rx_bytes += ip.len() as u64;
                tun_write(fd, &mut tun_pending, &ip);
            }
            if let Some(json) = fetch_done {
                if let Some(f) = fetch_job.take() {
                    f.job.deliver(json);
                }
            }
        }

        S_TUN_IN.store(in_pkts, Ordering::Relaxed);
        S_TUN_OUT.store(out_pkts, Ordering::Relaxed);
        S_V6.store(v6_skipped, Ordering::Relaxed);
        S_SIX.store(net.six_flows(), Ordering::Relaxed);
        S_TCP_IN.store(tcp_in, Ordering::Relaxed);
        S_FLOWS.store(net.flows() as u64, Ordering::Relaxed);
        S_DIRECTS.store(net.directs(), Ordering::Relaxed);
        S_DIRECT_TX.store(net.direct_tx(), Ordering::Relaxed);
        S_DIRECT_RX.store(net.direct_rx(), Ordering::Relaxed);
        S_SFX.store(sfx, Ordering::Relaxed);
        S_SFRX.store(sfrx, Ordering::Relaxed);
        S_SENT.store(tunnel.sent, Ordering::Relaxed);
        S_RECV.store(tunnel.recv, Ordering::Relaxed);
        S_TX_BYTES.store(tx_bytes, Ordering::Relaxed);
        S_RX_BYTES.store(rx_bytes, Ordering::Relaxed);
        S_SFX_BYTES.store(sfx_bytes, Ordering::Relaxed);
        S_SFRX_BYTES.store(sfrx_bytes, Ordering::Relaxed);
        S_RAW_TX_BYTES.store(raw_tx_bytes, Ordering::Relaxed);
        S_RAW_RX_BYTES.store(raw_rx_bytes, Ordering::Relaxed);
        S_UDP_RCVBUF.store(tunnel.udp_rcv_buf.max(0) as u64, Ordering::Relaxed);
        S_UDP_SNDBUF.store(tunnel.udp_snd_buf.max(0) as u64, Ordering::Relaxed);
        let json_ms = if S_FOREGROUND.load(std::sync::atomic::Ordering::Relaxed) {
            500
        } else {
            2000
        };
        if last_paths_at.elapsed() >= Duration::from_millis(json_ms) {
            last_paths_at = StdInstant::now();
            if let Ok(mut g) = S_PATHS_JSON.lock() {
                *g = tunnel.paths_json();
            }
            if let Ok(mut g) = S_HOPS_JSON.lock() {
                *g = tunnel.hops_json();
            }
            if let Ok(mut g) = S_FLOWS_JSON.lock() {
                *g = net.flow_json();
            }
            if let Ok(mut g) = S_DECISIONS_JSON.lock() {
                *g = net.decisions_json();
            }
            if let Ok(mut g) = S_DNS_STATS_JSON.lock() {
                *g = dns_desk.stats_json();
            }
            if let Ok(mut g) = S_DNS_DECISIONS_JSON.lock() {
                *g = dns_desk.decisions_json();
            }
            net.set_ip_rules(dns_desk.answer_routes().clone());
            if let Ok(mut g) = S_HOSTS_JSON.lock() {
                *g = net.hosts_json();
            }
            if let Ok(mut g) = S_APPS_JSON.lock() {
                *g = net.apps_json();
            }
            if let Ok(mut g) = S_OWNERS_PENDING.lock() {
                *g = net.pending_owners();
            }
        }
        {
            let st = conns[0].stats();
            S_RTT_US.store(st.srtt.as_micros() as u64, Ordering::Relaxed);
            S_MIN_RTT_US.store(st.min_rtt.as_micros() as u64, Ordering::Relaxed);
            let loss = if st.loss.is_finite() && st.loss > 0.0 { st.loss } else { 0.0 };
            S_LOSS_PM.store((loss * 1000.0) as u64, Ordering::Relaxed);
            S_CWND.store(st.cwnd as u64, Ordering::Relaxed);
            S_SENT_PKTS.store(st.sent_packets, Ordering::Relaxed);
            S_DELIVERED.store(st.delivered_bytes, Ordering::Relaxed);
            S_LOST.store(st.lost, Ordering::Relaxed);
            S_REBUILT.store(st.rebuilt, Ordering::Relaxed);
            S_REPAIRED.store(st.repaired, Ordering::Relaxed);
            S_REPAIRS.store(st.repairs, Ordering::Relaxed);
            let bw = if st.bandwidth.is_finite() && st.bandwidth > 0.0 { st.bandwidth } else { 0.0 };
            S_BW.store(bw as u64, Ordering::Relaxed);
            let m = match st.mode { "drain" => 1, "probeBW" => 2, "probeRTT" => 3, _ => 0 };
            S_CC_MODE.store(m, Ordering::Relaxed);
        }
        for t in lane_tunnels.iter_mut() {
            t.idle_tick(Duration::from_millis(0));
        }
        if reconnect_rx.is_some() {
            let res = reconnect_rx.as_ref().unwrap().try_recv();
            match res {
                Ok(Ok(fresh)) => {
                    reconnect_rx = None;
                    let quiet = tunnel.quiet_for();
                    let sid = fresh.session.id();
                    tunnel = fresh;
                    log(&format!(
                        "session reconnected in background after {}s of silence (session {:08x})",
                        quiet.as_secs(), sid
                    ));
                    for c in conns.iter_mut() { c.ping(); }
                    S_SESSION.store(sid, Ordering::Relaxed);
                }
                Ok(Err(e)) => {
                    reconnect_rx = None;
                    log(&format!("reconnect: {e}"));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => reconnect_rx = None,
            }
        }
        if tunnel.needs_reconnect() && reconnect_rx.is_none() {
            if let Some(peer) = tunnel.peer_addr() {
                let psk = tunnel.psk();
                let sni = tunnel.sni();
                let paths = tunnel.path_count().max(1);
                let quiet = tunnel.quiet_for();
                let (tx, rx) = std::sync::mpsc::channel();
                reconnect_rx = Some(rx);
                log(&format!(
                    "session silent for {}s; dialing a fresh one in the background",
                    quiet.as_secs()
                ));
                let _ = std::thread::Builder::new()
                    .name("tsubasa-reconnect".into())
                    .spawn(move || {
                        let r = Tunnel::connect_look_peer(peer, psk, &sni, Duration::from_secs(6), paths);
                        let _ = tx.send(r);
                        wake();
                    });
            }
        }
        tunnel.idle_tick(Duration::from_millis(0));
    }
    if let Some(f) = fetch_job.take() {
        f.job.deliver("{\"ok\":false,\"error\":\"tunnel stopped\"}".to_string());
    }
    fetch::fail_queue("tunnel stopped");
    S_UP.store(false, Ordering::Relaxed);
    log("tunnel stopped");
}

#[cfg(target_os = "android")]
mod jni_api {
    use super::*;
    use jni::objects::{JClass, JString};
    use jni::sys::{jboolean, jint, jlong, jstring};
    use jni::JNIEnv;

    /// Check one host against the rule set (manual rules + downloaded pack):
    /// returns {"verdict":"direct|proxy|block"} or {"verdict":""} when no
    /// domain rule matches (the flow would fall to the address / country set).
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeTryName(
        mut env: JNIEnv,
        _class: JClass,
        rules: JString,
        host: JString,
    ) -> jstring {
        let rules_text: String = env
            .get_string(&rules)
            .map(|s| s.into())
            .unwrap_or_default();
        let host: String = env
            .get_string(&host)
            .map(|s| s.into())
            .unwrap_or_default();
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let all = collect_rules(&rules_text);
        let set = tsubasa_core::rules::RuleSet::parse(&all);
        let verdict = match if host.is_empty() { None } else { set.domain(&host) } {
            Some(tsubasa_core::rules::Action::Direct) => "direct",
            Some(tsubasa_core::rules::Action::Tunnel) => "proxy",
            Some(tsubasa_core::rules::Action::Block) => "block",
            Some(tsubasa_core::rules::Action::Lane(_)) => "",
            None => "",
        };
        let out = format!("{{\"verdict\":\"{verdict}\"}}");
        env.new_string(out)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }

    /// `names.probe`: ask the domestic resolver what address this name gets
    /// and whether that address is in the CN registry (domestic).
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeProbeName(
        mut env: JNIEnv,
        _class: JClass,
        host: JString,
    ) -> jstring {
        let host: String = env
            .get_string(&host)
            .map(|s| s.into())
            .unwrap_or_default();
        let out = tsubasa_core::names::probe(host.trim());
        env.new_string(out)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }

    /// One QUIC-look handshake against a node: handshake ms, or -1. The app's
    /// node list latency badge uses this instead of a TCP connect (the node
    /// listens on UDP only).
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeProbe(
        mut env: JNIEnv,
        _class: JClass,
        server: JString,
        password: JString,
        sni: JString,
    ) -> jint {
        let server: String = env
            .get_string(&server)
            .map(|s| s.into())
            .unwrap_or_default();
        let password: String = env
            .get_string(&password)
            .map(|s| s.into())
            .unwrap_or_default();
        let sni: String = env
            .get_string(&sni)
            .map(|s| s.into())
            .unwrap_or_else(|_| "www.cloudflare.com".to_string());
        if server.is_empty() || password.is_empty() {
            return -1;
        }
        let psk = tsubasa_core::crypto::derive_psk(password.as_bytes());
        match tsubasa_core::probe::look_rtt(&server, psk, &sni, Duration::from_millis(1800)) {
            Some(ms) => ms.min(i32::MAX as u64) as jint,
            None => -1,
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeStart(
        mut env: JNIEnv,
        _class: JClass,
        fd: jint,
        server: JString,
        password: JString,
        sni: JString,
        split: JString,
        tun_addr: JString,
        domestic: JString,
        paths: jint,
        rules: JString,
        fallback: JString,
        lanes: JString,
        mtu: jint,
        fec: jboolean,
        look: JString,
        transport: JString,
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
        let split: String = env
            .get_string(&split)
            .map(|s| s.into())
            .unwrap_or_else(|_| "rule".to_string());
        let tun_addr: String = env
            .get_string(&tun_addr)
            .map(|s| s.into())
            .unwrap_or_default();
        let rules: String = env
            .get_string(&rules)
            .map(|s| s.into())
            .unwrap_or_default();
        let fallback: String = env
            .get_string(&fallback)
            .map(|s| s.into())
            .unwrap_or_default();
        let lanes: String = env
            .get_string(&lanes)
            .map(|s| s.into())
            .unwrap_or_default();
        let domestic: String = env
            .get_string(&domestic)
            .map(|s| s.into())
            .unwrap_or_else(|_| "cn".to_string());
        let look: String = env
            .get_string(&look)
            .map(|s| s.into())
            .unwrap_or_else(|_| "quic".to_string());
        let transport: String = env
            .get_string(&transport)
            .map(|s| s.into())
            .unwrap_or_else(|_| "auto".to_string());
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let join = std::thread::spawn(move || {
            run_tun(
                fd, &server, &password, &sni, &split, &tun_addr, &domestic,
                paths.max(1) as usize, &rules, &fallback, &lanes,
                mtu.max(576) as usize, fec != 0, &look, &transport, st,
            )
        });
        let h = Box::new(Session {
            stop,
            join: Some(join),
        });
        Box::into_raw(h) as jlong
    }

    /// Queue a switch on the live tunnel loop. Returns false when there is no
    /// live handle (the service then falls back to stop/start). Existing TCP
    /// flows stay on the old tunnel while the new primary/lanes handshake.
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeHotSwitch(
        mut env: JNIEnv,
        _class: JClass,
        handle: jlong,
        server: JString,
        password: JString,
        sni: JString,
        split: JString,
        domestic: JString,
        paths: jint,
        rules: JString,
        fallback: JString,
        lanes: JString,
        fec: jboolean,
        look: JString,
        transport: JString,
    ) -> jboolean {
        if handle == 0 {
            return 0;
        }
        let server: String = env.get_string(&server).map(|s| s.into()).unwrap_or_default();
        let pw: String = env
            .get_string(&password)
            .map(|s| s.into())
            .unwrap_or_default();
        if server.is_empty() || pw.is_empty() {
            return 0;
        }
        let sni: String = env
            .get_string(&sni)
            .map(|s| s.into())
            .unwrap_or_else(|_| "www.cloudflare.com".to_string());
        let split: String = env
            .get_string(&split)
            .map(|s| s.into())
            .unwrap_or_else(|_| "rule".to_string());
        let domestic: String = env
            .get_string(&domestic)
            .map(|s| s.into())
            .unwrap_or_else(|_| "cn".to_string());
        let rules_text: String = env.get_string(&rules).map(|s| s.into()).unwrap_or_default();
        let fallback: String = env.get_string(&fallback).map(|s| s.into()).unwrap_or_default();
        let lanes_text: String = env.get_string(&lanes).map(|s| s.into()).unwrap_or_default();
        let look: String = env
            .get_string(&look)
            .map(|s| s.into())
            .unwrap_or_else(|_| "quic".to_string());
        let transport: String = env
            .get_string(&transport)
            .map(|s| s.into())
            .unwrap_or_else(|_| "auto".to_string());
        let cfg = HotCfg {
            server,
            psk: tsubasa_core::crypto::derive_psk(pw.as_bytes()),
            sni: if sni.trim().is_empty() {
                "www.cloudflare.com".into()
            } else {
                sni
            },
            split,
            domestic,
            paths: paths.max(1) as usize,
            rules_text,
            lanes: parse_lanes(&lanes_text),
            lanes_text,
            fallback,
            look,
            transport,
            fec: fec != 0,
        };
        if let Ok(mut g) = HOT.lock() {
            *g = Some(cfg);
        }
        S_SWITCHING.store(true, Ordering::Relaxed);
        if let Ok(mut g) = S_SWITCH_ERROR.lock() {
            *g = None;
        }
        1
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeStats(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        match env.new_string(super::stats_json()) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeFlows(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        let s = super::S_FLOWS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
        match env.new_string(if s.is_empty() { "[]".to_string() } else { s }) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeDecisions(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        let s = super::S_DECISIONS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
        match env.new_string(if s.is_empty() { "[]".to_string() } else { s }) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeSetForeground(
        _env: JNIEnv,
        _class: JClass,
        on: jni::sys::jboolean,
    ) {
        super::S_FOREGROUND.store(on != 0, std::sync::atomic::Ordering::Relaxed);
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeHosts(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        let s = super::S_HOSTS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
        match env.new_string(if s.is_empty() { "[]".to_string() } else { s }) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeApps(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        let s = super::S_APPS_JSON.lock().map(|g| g.clone()).unwrap_or_default();
        match env.new_string(if s.is_empty() { "[]".to_string() } else { s }) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeOwners(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        let s = super::S_OWNERS_PENDING.lock().map(|g| g.clone()).unwrap_or_default();
        match env.new_string(s) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeSetOwners(
        mut env: JNIEnv,
        _class: JClass,
        text: JString,
    ) {
        let t: String = env.get_string(&text).map(|s| s.into()).unwrap_or_default();
        if let Ok(mut g) = super::S_OWNERS_UPDATE.lock() {
            *g = Some(t);
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeLogs(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        match env.new_string(super::logs_text()) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    /// The embedded China CIDR set's date and size for the split page.
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeChnrouteInfo(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        let json = format!(
            "{{\"date\":\"{}\",\"count\":{}}}",
            tsubasa_core::chnroute::date(),
            tsubasa_core::chnroute::cidrs()
        );
        match env.new_string(json) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    /// `{"cc":"cn","count":5515}` for the split page's home-country line.
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeDomesticInfo(
        mut env: JNIEnv,
        _class: JClass,
        cc: JString,
    ) -> jni::sys::jstring {
        let cc: String = env.get_string(&cc).map(|s| s.into()).unwrap_or_default();
        let cc = cc.trim().to_ascii_lowercase();
        let json = match tsubasa_core::countries::normalize(&cc) {
            Some(code) => format!(
                "{{\"cc\":\"{}\",\"count\":{}}}",
                code,
                tsubasa_core::countries::count(&code)
            ),
            None => format!("{{\"cc\":\"{}\",\"count\":0}}", json_escape(&cc)),
        };
        match env.new_string(json) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    /// Every country code the registries table has, for the picker.
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeCountries(
        env: JNIEnv,
        _class: JClass,
    ) -> jni::sys::jstring {
        let mut out = String::from("[");
        for (i, c) in tsubasa_core::countries::codes().iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(c);
            out.push('"');
        }
        out.push(']');
        match env.new_string(out) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    fn to_jstring(env: &mut JNIEnv, s: &str) -> jni::sys::jstring {
        match env.new_string(s) {
            Ok(js) => js.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    /// One HTTP/1.1 GET over a stream (`fetch.rs`): addr is "ip:port", the
    /// request is the raw HTTP request text. Returns the result JSON.
    #[no_mangle]
    pub extern "system" fn Java_dev_yamabiko_rust_RustTunnel_nativeFetch(
        mut env: JNIEnv,
        _class: JClass,
        addr: JString,
        request: JString,
        max_bytes: jint,
        timeout_ms: jlong,
        tls_host: JString,
    ) -> jni::sys::jstring {
        let addr: String = env.get_string(&addr).map(|s| s.into()).unwrap_or_default();
        let request: String = env
            .get_string(&request)
            .map(|s| s.into())
            .unwrap_or_default();
        let tls_host: String = env
            .get_string(&tls_host)
            .map(|s| s.into())
            .unwrap_or_default();
        if !S_UP.load(Ordering::Relaxed) {
            return to_jstring(&mut env, "{\"ok\":false,\"error\":\"tunnel not running\"}");
        }
        if addr.is_empty() || request.is_empty() {
            return to_jstring(&mut env, "{\"ok\":false,\"error\":\"bad fetch request\"}");
        }
        let mb = if max_bytes <= 0 { 1 << 20 } else { max_bytes as usize };
        let to = if timeout_ms <= 0 { 30_000 } else { timeout_ms as u64 };
        let job = Arc::new(fetch::FetchJob::new(
            addr,
            request.into_bytes(),
            mb,
            to,
            if tls_host.is_empty() { None } else { Some(tls_host) },
        ));
        fetch::submit(job.clone());
        wake();
        let json = job.wait(to + 4_000);
        to_jstring(&mut env, &json)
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
        reset_stats();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_addr_splits_v4_and_v6() {
        assert_eq!(tun_local(""), [10, 9, 0, 2]);
        assert_eq!(tun_local("10.9.2.2/24,fd09::2/64"), [10, 9, 2, 2]);
        assert_eq!(tun_local("fd09::2/64,10.9.2.3/24"), [10, 9, 2, 3]);
        assert_eq!(tun_local6("10.9.2.2/24"), None);
        let mut want = [0u8; 16];
        want[0] = 0xfd;
        want[1] = 0x09;
        want[15] = 2;
        assert_eq!(tun_local6("10.9.2.2/24,fd09::2/64"), Some(want));
        assert_eq!(tun_local6("10.9.2.2/24,not-an-ip"), None);
    }

    #[test]
    fn domestic_only_known_countries() {
        assert_eq!(route_domestic("CN"), Some(*b"cn"));
        assert_eq!(route_domestic(" jp "), Some(*b"jp"));
        assert_eq!(route_domestic(""), None);
        assert_eq!(route_domestic("none"), None);
        assert_eq!(route_domestic("zz"), None);
        assert_eq!(route_domestic("cnn"), None);
    }

    #[test]
    fn fallback_ports_always_scan_standard_range() {
        let custom = fallback_ports(20638);
        assert_eq!(custom.len(), 8);
        assert!(custom.contains(&15300));
        assert!(custom.contains(&15307));

        let standard = fallback_ports(15303);
        assert_eq!(standard.len(), 7);
        assert!(!standard.contains(&15303));
        assert!(standard.contains(&15300));
    }

    #[test]
    fn reset_stats_drops_stale_path_snapshot() {
        S_PATHS_JSON
            .lock()
            .unwrap()
            .push_str("[{\"id\":0,\"active\":true,\"tx_bytes\":123}]");
        S_SESSION.store(7, Ordering::Relaxed);
        reset_stats();
        assert!(S_PATHS_JSON.lock().unwrap().is_empty());
        assert_eq!(S_SESSION.load(Ordering::Relaxed), 0);
        assert!(!S_UP.load(Ordering::Relaxed));
    }
}
