//! iOS packet-tunnel engine for the Rust core. NetworkExtension owns the
//! adapter; Swift feeds packets through `ym_input` and drains `ym_take`.
//! The tunnel, netstack and streams are the same tsubasa-core code as Android.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::net::UdpSocket;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tsubasa_core::netstack::{NetStack, RouteCfg};
use tsubasa_core::rules::RuleSet;
use tsubasa_core::stream::conn::{Config as StreamConfig, Conn};
use tsubasa_core::tunnel::Tunnel;

static STOP: AtomicBool = AtomicBool::new(false);
static READY: AtomicI32 = AtomicI32::new(0);
static IN_Q: OnceLock<Mutex<VecDeque<Vec<u8>>>> = OnceLock::new();
static OUT_Q: OnceLock<Mutex<VecDeque<Vec<u8>>>> = OnceLock::new();
static LOGS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
static STATS: OnceLock<Mutex<String>> = OnceLock::new();
static ERR: OnceLock<Mutex<String>> = OnceLock::new();
static ERR_C: OnceLock<Mutex<CString>> = OnceLock::new();
static LOGS_C: OnceLock<Mutex<CString>> = OnceLock::new();
static STATS_C: OnceLock<Mutex<CString>> = OnceLock::new();

fn in_q() -> &'static Mutex<VecDeque<Vec<u8>>> { IN_Q.get_or_init(|| Mutex::new(VecDeque::new())) }
fn out_q() -> &'static Mutex<VecDeque<Vec<u8>>> { OUT_Q.get_or_init(|| Mutex::new(VecDeque::new())) }
fn logs() -> &'static Mutex<Vec<String>> { LOGS.get_or_init(|| Mutex::new(Vec::new())) }
fn stats() -> &'static Mutex<String> { STATS.get_or_init(|| Mutex::new(String::new())) }
fn err() -> &'static Mutex<String> { ERR.get_or_init(|| Mutex::new(String::new())) }

fn log(s: &str) {
    if let Ok(mut g) = logs().lock() {
        g.push(s.to_string());
        if g.len() > 400 { let n = g.len() - 400; g.drain(0..n); }
    }
}

fn set_err(s: String) {
    log(&s);
    if let Ok(mut g) = err().lock() { *g = s; }
    READY.store(-1, Ordering::SeqCst);
}

fn cstr(p: *const c_char) -> String {
    if p.is_null() { return String::new(); }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

fn run_engine(server: String, password: String, sni: String, rules_text: String, paths: usize) {
    let psk = tsubasa_core::crypto::derive_psk(password.as_bytes());
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => { set_err(format!("bind: {e}")); return; }
    };
    if let Err(e) = sock.connect(&server) { set_err(format!("connect: {e}")); return; }
    let mut tunnel = match Tunnel::connect_look_paths(sock, psk, &sni, Duration::from_secs(25), paths.max(1)) {
        Ok(t) => t,
        Err(e) => { set_err(format!("handshake: {e}")); return; }
    };
    log(&format!("tunnel up: session {:08x} paths {}", tunnel.session.id(), tunnel.path_count()));
    let mut net = NetStack::new([10, 9, 0, 2], None);
    net.set_route(RouteCfg { rule_mode: true, domestic: None });
    net.set_rules(RuleSet::parse(&rules_text));
    net.set_lanes(1);
    let mut conn = Conn::new(StreamConfig {
        client: true,
        max_packet: 1150,
        tail_repair: true,
        keepalive: Some(Duration::from_secs(5)),
        ..StreamConfig::default()
    });
    let token: u32 = {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) | 0xa500_0000
    };
    READY.store(1, Ordering::SeqCst);
    let mut tun_in = 0u64; let mut tun_out = 0u64; let mut sfx = 0u64; let mut sfrx = 0u64;
    let mut last = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        let mut batch = Vec::new();
        if let Ok(mut q) = in_q().lock() {
            while let Some(p) = q.pop_front() { batch.push(p); }
        }
        for p in batch {
            tun_in += 1;
            net.input(&p);
        }
        let (ips, streams) = tunnel.poll_mixed(Duration::from_millis(0));
        if let Ok(mut q) = out_q().lock() {
            for ip in ips { tun_out += 1; q.push_back(ip); }
            if q.len() > 4096 { let n = q.len() - 4096; q.drain(0..n); }
        }
        for (t, data) in streams {
            if t == token { sfrx += 1; conn.receive(&data, Instant::now()); }
        }
        let now = Instant::now();
        conn.on_timers(now);
        conn.send_all(now);
        for p in conn.take_out() {
            sfx += 1;
            if let Err(e) = tunnel.send_stream(token, &p) { log(&format!("send_stream: {e}")); }
        }
        for ip in net.poll(now, std::slice::from_mut(&mut conn)) {
            tun_out += 1;
            if let Ok(mut q) = out_q().lock() {
                q.push_back(ip);
                if q.len() > 4096 { let n = q.len() - 4096; q.drain(0..n); }
            }
        }
        if last.elapsed() >= Duration::from_millis(500) {
            last = Instant::now();
            let st = conn.stats();
            let loss = if st.loss.is_finite() && st.loss > 0.0 { st.loss * 100.0 } else { 0.0 };
            let bw = if st.bandwidth.is_finite() && st.bandwidth > 0.0 { st.bandwidth / 1e6 } else { 0.0 };
            let j = format!(
                "{{\"tun_in\":{},\"tun_out\":{},\"flows\":{},\"directs\":{},\"sfx\":{},\"sfrx\":{},\"sent\":{},\"recv\":{},\"rtt_ms\":{:.1},\"loss_pct\":{:.2},\"btlbw_mbps\":{:.2}}}",
                tun_in, tun_out, net.flows(), net.directs(), sfx, sfrx,
                tunnel.sent, tunnel.recv,
                st.srtt.as_secs_f64() * 1000.0, loss, bw
            );
            if let Ok(mut g) = stats().lock() { *g = j; }
        }
        thread::sleep(Duration::from_millis(2));
    }
    log("stopped");
    READY.store(0, Ordering::SeqCst);
}

#[no_mangle]
pub extern "C" fn ym_start(server: *const c_char, password: *const c_char, sni: *const c_char,
                           rules: *const c_char, paths: i32) -> i32 {
    STOP.store(false, Ordering::SeqCst);
    READY.store(0, Ordering::SeqCst);
    if let Ok(mut g) = err().lock() { g.clear(); }
    if let Ok(mut q) = in_q().lock() { q.clear(); }
    if let Ok(mut q) = out_q().lock() { q.clear(); }
    let server = cstr(server); let password = cstr(password); let sni = cstr(sni); let rules_text = cstr(rules);
    if server.is_empty() || password.is_empty() {
        set_err("server and password are required".into());
        return -1;
    }
    let paths = paths.max(1) as usize;
    thread::spawn(move || run_engine(server, password, sni, rules_text, paths));
    0
}

#[no_mangle]
pub extern "C" fn ym_wait_ready(ms: i32) -> i32 {
    let end = Instant::now() + Duration::from_millis(ms.max(0) as u64);
    loop {
        let r = READY.load(Ordering::SeqCst);
        if r != 0 { return r; }
        if Instant::now() >= end { return 0; }
        thread::sleep(Duration::from_millis(10));
    }
}

#[no_mangle]
pub extern "C" fn ym_input(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 || len > 65535 { return -1; }
    let p = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
    if let Ok(mut q) = in_q().lock() {
        if q.len() > 4096 { return -1; }
        q.push_back(p);
        0
    } else { -1 }
}

#[no_mangle]
pub extern "C" fn ym_take(buf: *mut u8, cap: usize) -> i32 {
    if buf.is_null() { return -1; }
    let p = match out_q().lock() { Ok(mut q) => q.pop_front(), Err(_) => None };
    match p {
        None => 0,
        Some(p) => {
            if p.len() > cap { return -1; }
            unsafe { std::ptr::copy_nonoverlapping(p.as_ptr(), buf, p.len()); }
            p.len() as i32
        }
    }
}

#[no_mangle]
pub extern "C" fn ym_stop() { STOP.store(true, Ordering::SeqCst); }

#[no_mangle]
pub extern "C" fn ym_version() -> *const c_char { b"0.9.0-ios\0".as_ptr() as *const c_char }

#[no_mangle]
pub extern "C" fn ym_error() -> *const c_char {
    let s = err().lock().map(|g| g.clone()).unwrap_or_default();
    let c = CString::new(s).unwrap_or_else(|_| CString::new("error").unwrap());
    let g = ERR_C.get_or_init(|| Mutex::new(CString::new("").unwrap()));
    if let Ok(mut slot) = g.lock() { *slot = c; return slot.as_ptr(); }
    b"\0".as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn ym_logs() -> *const c_char {
    let text = logs().lock().map(|g| g.join("\n")).unwrap_or_default();
    let c = CString::new(text).unwrap_or_else(|_| CString::new("").unwrap());
    let g = LOGS_C.get_or_init(|| Mutex::new(CString::new("").unwrap()));
    if let Ok(mut slot) = g.lock() { *slot = c; return slot.as_ptr(); }
    b"\0".as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn ym_stats() -> *const c_char {
    let text = stats().lock().map(|g| g.clone()).unwrap_or_default();
    let c = CString::new(if text.is_empty() { "{}".into() } else { text }).unwrap_or_else(|_| CString::new("{}").unwrap());
    let g = STATS_C.get_or_init(|| Mutex::new(CString::new("{}").unwrap()));
    if let Ok(mut slot) = g.lock() { *slot = c; return slot.as_ptr(); }
    b"\0".as_ptr() as *const c_char
}
