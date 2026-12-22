//! iOS packet-tunnel engine for the Rust core. NetworkExtension owns the
//! adapter; Swift feeds packets through `ym_input` and drains `ym_take`.
//! The tunnel, netstack, streams, lanes and DNS desk are the same
//! tsubasa-core code as Android.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::net::UdpSocket;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tsubasa_core::names;
use tsubasa_core::netstack::{NetStack, RouteCfg};
use tsubasa_core::rules::RuleSet;
use tsubasa_core::stream::conn::{Config as StreamConfig, Conn};
use tsubasa_core::tunnel::Tunnel;

static STOP: AtomicBool = AtomicBool::new(false);
static ENGINE: OnceLock<Mutex<Option<thread::JoinHandle<()>>>> = OnceLock::new();
static READY: AtomicI32 = AtomicI32::new(0);
static IN_Q: OnceLock<Mutex<VecDeque<Vec<u8>>>> = OnceLock::new();
static IN_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static OUT_Q: OnceLock<Mutex<VecDeque<Vec<u8>>>> = OnceLock::new();
static LOGS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
static STATS: OnceLock<Mutex<String>> = OnceLock::new();
static ERR: OnceLock<Mutex<String>> = OnceLock::new();
thread_local! {
    static ERR_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static LOGS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static STATS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static PROBE_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static DERIVE_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
}

/// Hand a string to Swift without a dangling pointer: each thread keeps its
/// own buffer, so the pointer stays valid until that thread asks again.
fn tls_c(key: &'static std::thread::LocalKey<RefCell<CString>>, text: &str) -> *const c_char {
    key.with(|slot| {
        let c = CString::new(text).unwrap_or_else(|_| CString::new("error").unwrap());
        *slot.borrow_mut() = c;
        slot.borrow().as_ptr()
    })
}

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

fn route_domestic(s: &str) -> Option<[u8; 2]> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() || s == "none" { return None; }
    let b = s.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic() {
        return Some([b[0], b[1]]);
    }
    None
}

struct LaneCfg {
    name: String,
    server: String,
    password: String,
    sni: String,
    paths: usize,
}

fn parse_lanes(text: &str) -> Vec<LaneCfg> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.splitn(5, '\u{1f}');
        let (Some(name), Some(server), Some(password), Some(sni), Some(paths)) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else { continue; };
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

/// Password is normally Argon2id-derived here. NetworkExtension gives a
/// 15 MB process, which is below Argon2's 64 MiB: the application derives the
/// key and passes `psk:<hex>`. Derive only as a fallback for direct callers.
fn psk_for(password: &[u8]) -> [u8; tsubasa_core::crypto::PSK_SIZE] {
    let mut out = [0u8; tsubasa_core::crypto::PSK_SIZE];
    if password.starts_with(b"psk:") {
        let hex = &password[4..];
        if hex.len() == out.len() * 2 {
            let mut ok = true;
            for i in 0..out.len() {
                let h = |b: u8| -> Option<u8> {
                    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
                };
                match (h(hex[i * 2]), h(hex[i * 2 + 1])) {
                    (Some(a), Some(b)) => out[i] = (a << 4) | b,
                    _ => { ok = false; break; }
                }
            }
            if ok { return out; }
        }
    }
    tsubasa_core::crypto::derive_psk(password)
}

fn run_engine(server: String, password: String, sni: String, rules_text: String,
              paths: usize, domestic: String, lanes_text: String, fallback: String) {
    let psk = psk_for(password.as_bytes());
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => { set_err(format!("bind: {e}")); return; }
    };
    if let Err(e) = sock.connect(&server) { set_err(format!("connect: {e}")); return; }
    let mut tunnel = match Tunnel::connect_look_paths(sock, psk, &sni, Duration::from_secs(20), paths.max(1)) {
        Ok(t) => t,
        Err(e) => {
            if !fallback.is_empty() {
                log(&format!("handshake: UDP no answer, trying TLS fallback {fallback}"));
                let fs = match UdpSocket::bind("127.0.0.1:0") { Ok(s) => s, Err(fe) => { set_err(format!("fallback bind: {fe}")); return; } };
                if let Err(fe) = fs.connect(&fallback) { set_err(format!("fallback connect: {fe}")); return; }
                match Tunnel::connect_look_paths(fs, psk, &sni, Duration::from_secs(15), paths.max(1)) {
                    Ok(t) => { log("handshake: TLS fallback succeeded"); t }
                    Err(fe) => { set_err(format!("handshake: {e}; TLS fallback: {fe}")); return; }
                }
            } else { set_err(format!("handshake: {e}")); return; }
        }
    };
    log(&format!("tunnel up: session {:08x} paths {}", tunnel.session.id(), tunnel.path_count()));

    let mut lane_tunnels: Vec<Tunnel> = Vec::new();
    let mut lane_map: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
    for cfg in parse_lanes(&lanes_text) {
        let lpsk = psk_for(cfg.password.as_bytes());
        let sock = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => { log(&format!("lane {}: bind: {e}", cfg.name)); continue; }
        };
        if let Err(e) = sock.connect(&cfg.server) { log(&format!("lane {}: connect: {e}", cfg.name)); continue; }
        match Tunnel::connect_look_paths(sock, lpsk, &cfg.sni, Duration::from_secs(8), cfg.paths) {
            Ok(t) => {
                let idx = (lane_tunnels.len() + 1) as u8;
                log(&format!("lane {}: tunnel up: session {:08x} paths {}", cfg.name, t.session.id(), t.path_count()));
                lane_map.insert(cfg.name, idx);
                lane_tunnels.push(t);
            }
            Err(e) => log(&format!("lane {}: handshake: {e}", cfg.name)),
        }
    }

    let mut net = NetStack::with_limits([10, 9, 0, 2], None, 128 * 1024, 32);
    net.set_route(RouteCfg { rule_mode: true, domestic: route_domestic(&domestic) });
    let rules = RuleSet::parse_with_lanes(&rules_text, &lane_map);
    net.set_rules(rules.clone());
    net.set_lanes(1 + lane_tunnels.len());
    let rules_base = rules.clone();
    let mut dns_desk = names::DnsDesk::new(rules);

    let make_conn = || Conn::new(StreamConfig {
        client: true,
        max_packet: 1200,
        stream_window: 16 << 20,
        conn_window: 64 << 20,
        tail_repair: true,
        keepalive: Some(Duration::from_secs(5)),
        ..StreamConfig::default()
    });
    let mut conns: Vec<Conn> = vec![make_conn()];
    for _ in 0..lane_tunnels.len() { conns.push(make_conn()); }
    let mut token: u32 = {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) | 0xa500_0000
    };
    let mut tokens: Vec<u32> = vec![token];
    for i in 0..lane_tunnels.len() { tokens.push(token.wrapping_add((i + 1) as u32)); }

    READY.store(1, Ordering::SeqCst);
    let mut tun_in = 0u64; let mut tun_out = 0u64; let mut sfx = 0u64; let mut sfrx = 0u64;
    let mut last = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        let mut batch = Vec::new();
        if let Ok(mut q) = in_q().lock() {
            let mut popped = 0usize;
            while let Some(p) = q.pop_front() { popped += p.len(); batch.push(p); }
            IN_BYTES.fetch_sub(popped, Ordering::Relaxed);
        }
        for p in batch {
            tun_in += 1;
            if let Some(resp) = dns_desk.intercept(&p) {
                if let Ok(mut q) = out_q().lock() { q.push_back(resp); }
            } else {
                net.input(&p);
            }
        }
        let (ips, streams) = tunnel.poll_mixed(Duration::from_millis(0));
        if let Ok(mut q) = out_q().lock() {
            for ip in ips { tun_out += 1; q.push_back(ip); }
            if q.len() > 4096 { let n = q.len() - 4096; q.drain(0..n); }
        }
        for (t, data) in streams {
            if t == tokens[0] { sfrx += 1; conns[0].receive(&data, Instant::now()); }
        }
        for li in 0..lane_tunnels.len() {
            let (ips, streams) = lane_tunnels[li].poll_mixed(Duration::from_millis(0));
            if let Ok(mut q) = out_q().lock() {
                for ip in ips { tun_out += 1; q.push_back(ip); }
                if q.len() > 4096 { let n = q.len() - 4096; q.drain(0..n); }
            }
            for (t, data) in streams {
                if t == tokens[li + 1] { sfrx += 1; conns[li + 1].receive(&data, Instant::now()); }
            }
        }
        let now = Instant::now();
        for i in 0..conns.len() {
            conns[i].on_timers(now);
            conns[i].send_all(now);
            for p in conns[i].take_out() {
                sfx += 1;
                let sent = if i == 0 { tunnel.send_stream(tokens[0], &p) }
                    else { lane_tunnels[i - 1].send_stream(tokens[i], &p) };
                if let Err(e) = sent { log(&format!("lane {i} send_stream: {e}")); }
            }
        }
        net.set_ip_rules(dns_desk.answer_routes().clone());
        for ip in net.poll(now, &mut conns) {
            tun_out += 1;
            if let Ok(mut q) = out_q().lock() {
                q.push_back(ip);
                if q.len() > 4096 { let n = q.len() - 4096; q.drain(0..n); }
            }
        }
        if last.elapsed() >= Duration::from_millis(500) {
            last = Instant::now();
            let st = conns[0].stats();
            let loss = if st.loss.is_finite() && st.loss > 0.0 { st.loss * 100.0 } else { 0.0 };
            let bw = if st.bandwidth.is_finite() && st.bandwidth > 0.0 { st.bandwidth / 1e6 } else { 0.0 };
            let j = format!(
                "{{\"up\":true,\"session\":\"ios\",\"tun_in\":{},\"tun_out\":{},\"flows\":{},\"directs\":{},\"sfx\":{},\"sfrx\":{},\"sent\":{},\"recv\":{},\"rtt_ms\":{:.1},\"loss_pct\":{:.2},\"btlbw_mbps\":{:.2},\"paths\":{},\"lanes\":{},\"dns\":{},\"dns_decisions\":{},\"err\":\"\"}}",
                tun_in, tun_out, net.flows(), net.directs(), sfx, sfrx,
                tunnel.sent, tunnel.recv,
                st.srtt.as_secs_f64() * 1000.0, loss, bw,
                tunnel.path_count(), lane_tunnels.len(),
                dns_desk.stats_json(), dns_desk.decisions_json()
            );
            if let Ok(mut g) = stats().lock() { *g = j; }
        }
        tunnel.idle_tick(Duration::from_millis(0));
        for t in lane_tunnels.iter_mut() {
            t.idle_tick(Duration::from_millis(0));
        }
        if tunnel.needs_reconnect() {
            let quiet = tunnel.quiet_for();
            match tunnel.reconnect(Duration::from_secs(6)) {
                Ok(()) => {
                    log(&format!("session reconnected after {}s of silence", quiet.as_secs()));
                    if quiet > Duration::from_secs(120) {
                        // The server drops a stream connection after two minutes
                        // with nothing on it. Past that a late re-handshake
                        // cannot resume the old streams; start new ones and
                        // fresh stack state so new connections work again.
                        net = NetStack::with_limits([10, 9, 0, 2], None, 128 * 1024, 32);
                        net.set_route(RouteCfg { rule_mode: true, domestic: route_domestic(&domestic) });
                        net.set_rules(rules_base.clone());
                        net.set_lanes(1 + lane_tunnels.len());
                        dns_desk = names::DnsDesk::new(rules_base.clone());
                        token = {
                            use std::time::{SystemTime, UNIX_EPOCH};
                            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) | 0xa500_0000
                        };
                        tokens[0] = token;
                        for i in 1..tokens.len() {
                            tokens[i] = token.wrapping_add(i as u32);
                        }
                        for c in conns.iter_mut() { *c = make_conn(); }
                        log("stream layer and netstack reset after long silence");
                    }
                    for c in conns.iter_mut() { c.ping(); }
                }
                Err(e) => log(&format!("reconnect: {e}")),
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    log("stopped");
    READY.store(0, Ordering::SeqCst);
}

#[no_mangle]
pub extern "C" fn ym_start(server: *const c_char, password: *const c_char, sni: *const c_char,
                           rules: *const c_char, paths: i32) -> i32 {
    ym_start_ex(server, password, sni, rules, paths, b"".as_ptr() as *const c_char,
                b"".as_ptr() as *const c_char, b"".as_ptr() as *const c_char)
}

#[no_mangle]
pub extern "C" fn ym_start_ex(server: *const c_char, password: *const c_char, sni: *const c_char,
                              rules: *const c_char, paths: i32, domestic: *const c_char,
                              lanes: *const c_char, fallback: *const c_char) -> i32 {
    // One engine at a time: stop the old one and wait for it to leave its
    // queues and globals before the new one clears the stop flag.
    STOP.store(true, Ordering::SeqCst);
    if let Some(slot) = ENGINE.get() {
        let old = slot.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = old { let _ = h.join(); }
    }
    STOP.store(false, Ordering::SeqCst);
    READY.store(0, Ordering::SeqCst);
    if let Ok(mut g) = err().lock() { g.clear(); }
    if let Ok(mut q) = in_q().lock() { q.clear(); }
    IN_BYTES.store(0, Ordering::Relaxed);
    if let Ok(mut q) = out_q().lock() { q.clear(); }
    let server = cstr(server); let password = cstr(password); let sni = cstr(sni); let rules_text = cstr(rules);
    let domestic = cstr(domestic); let lanes = cstr(lanes); let fallback = cstr(fallback);
    if server.is_empty() || password.is_empty() {
        set_err("server and password are required".into());
        return -1;
    }
    let paths = paths.max(1) as usize;
    let h = thread::spawn(move || run_engine(server, password, sni, rules_text, paths, domestic, lanes, fallback));
    if let Some(slot) = ENGINE.get() { if let Ok(mut g) = slot.lock() { *g = Some(h); } }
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
        let bytes = IN_BYTES.load(Ordering::Relaxed);
        if q.len() > 4096 || bytes + p.len() > 8 * 1024 * 1024 { return -1; }
        IN_BYTES.fetch_add(p.len(), Ordering::Relaxed);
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
pub extern "C" fn ym_probe_name(host: *const c_char) -> *const c_char {
    let h = cstr(host);
    let out = names::probe(h.trim());
    tls_c(&PROBE_C, &out)
}

#[no_mangle]
pub extern "C" fn ym_derive_psk(password: *const c_char) -> *const c_char {
    let p = cstr(password);
    let key = tsubasa_core::crypto::derive_psk(p.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in key { hex.push_str(&format!("{:02x}", b)); }
    let owned = hex;
    tls_c(&DERIVE_C, &owned)
}

#[no_mangle]
pub extern "C" fn ym_running() -> i32 {
    if READY.load(Ordering::SeqCst) == 1 { 1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn ym_stop() { STOP.store(true, Ordering::SeqCst); }

#[no_mangle]
pub extern "C" fn ym_version() -> *const c_char { b"0.20.12-ios\0".as_ptr() as *const c_char }

#[no_mangle]
pub extern "C" fn ym_error() -> *const c_char {
    let s = err().lock().map(|g| g.clone()).unwrap_or_default();
    let owned = s;
    tls_c(&ERR_C, &owned)
}

#[no_mangle]
pub extern "C" fn ym_logs() -> *const c_char {
    let text = logs().lock().map(|g| g.join("\n")).unwrap_or_default();
    let owned = text;
    tls_c(&LOGS_C, &owned)
}

#[no_mangle]
pub extern "C" fn ym_stats() -> *const c_char {
    let text = stats().lock().map(|g| g.clone()).unwrap_or_default();
    let owned = if text.is_empty() { "{}".to_string() } else { text };
    tls_c(&STATS_C, &owned)
}
