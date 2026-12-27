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
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tsubasa_core::fetch::{self, FetchDrive};
use tsubasa_core::names;
use tsubasa_core::netstack::{NetStack, RouteCfg};
use tsubasa_core::probe;
use tsubasa_core::rules::RuleSet;
use tsubasa_core::stream::conn::{Config as StreamConfig, Conn};
use tsubasa_core::tunnel::Tunnel;

static PATH_CHANGED: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
static ENGINE: OnceLock<Mutex<Option<thread::JoinHandle<()>>>> = OnceLock::new();
static READY: AtomicI32 = AtomicI32::new(0);
static IN_Q: OnceLock<Mutex<VecDeque<Vec<u8>>>> = OnceLock::new();
static IN_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static OUT_Q: OnceLock<Mutex<VecDeque<Vec<u8>>>> = OnceLock::new();
static LOGS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
static STATS: OnceLock<Mutex<String>> = OnceLock::new();
static ERR: OnceLock<Mutex<String>> = OnceLock::new();
static FLOWS_JSON: OnceLock<Mutex<String>> = OnceLock::new();
static DECISIONS_JSON: OnceLock<Mutex<String>> = OnceLock::new();
static HOSTS_JSON: OnceLock<Mutex<String>> = OnceLock::new();
static APPS_JSON: OnceLock<Mutex<String>> = OnceLock::new();
thread_local! {
    static ERR_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static LOGS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static STATS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static PROBE_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static DERIVE_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static TRY_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static COUNTRIES_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static DOMESTIC_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static FLOWS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static DECISIONS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static HOSTS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static APPS_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
    static FETCH_C: RefCell<CString> = RefCell::new(CString::new("").unwrap());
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
fn flows_json() -> &'static Mutex<String> { FLOWS_JSON.get_or_init(|| Mutex::new(String::new())) }
fn decisions_json() -> &'static Mutex<String> { DECISIONS_JSON.get_or_init(|| Mutex::new(String::new())) }
fn hosts_json() -> &'static Mutex<String> { HOSTS_JSON.get_or_init(|| Mutex::new(String::new())) }
fn apps_json() -> &'static Mutex<String> { APPS_JSON.get_or_init(|| Mutex::new(String::new())) }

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

fn bind_udp_for(server: &str) -> std::io::Result<UdpSocket> {
    let bind = if server.trim_start().starts_with('[') { "[::]:0" } else { "0.0.0.0:0" };
    UdpSocket::bind(bind)
}

/// Expand the app's `@rules-pack` lines before parsing. The app also copies
/// its Documents pack into the shared App Group, where this process can read
/// it; resolving a missing file is logged and leaves the line untouched.
fn collect_rules(rules_text: &str) -> String {
    let mut all = String::with_capacity(rules_text.len());
    for line in rules_text.lines() {
        let trimmed = line.trim();
        if let Some(path) = trimmed.strip_prefix('@') {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    all.push_str(&text);
                    all.push('\n');
                }
                Err(e) => log(&format!("rules pack {path}: {e}")),
            }
        } else {
            all.push_str(line);
            all.push('\n');
        }
    }
    all
}

fn new_net(mtu: usize) -> NetStack {
    // Matches the address given to NetworkExtension: fd09::2/64. The stack
    // handles IPv6 TCP and carries UDP/ICMPv6/extension headers as raw IP.
    NetStack::with_tuning([10, 9, 0, 2], Some([0xfd, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]), 128 * 1024, 32, mtu)
}

fn run_engine(server: String, password: String, sni: String, rules_text: String,
              paths: usize, domestic: String, lanes_text: String, fallback: String,
              mtu: usize, fec: bool, look: String, transport: String) {
    let psk = psk_for(password.as_bytes());
    let look = look.trim().to_ascii_lowercase();
    let transport = transport.trim().to_ascii_lowercase();
    // The app's node editor offers transport udp / tcp and look quic / tls.
    // tcp or look tls goes straight to the server's TLS relay; anything else
    // tries UDP first and keeps the relay as fallback, as yamabiko does.
    let force_tls = transport == "tcp" || look == "tls";
    let udp_handshake = |psk: [u8; 32]| -> Result<Tunnel, String> {
        let sock = bind_udp_for(&server).map_err(|e| format!("bind: {e}"))?;
        sock.connect(&server).map_err(|e| format!("connect: {e}"))?;
        // Main path + fallback must fit inside Swift's 20 s wait. Extra paths no
        // longer extend this handshake: tunnel.rs attaches them in the background.
        Tunnel::connect_look_paths(sock, psk, &sni, Duration::from_secs(11), paths.max(1)).map_err(|e| format!("handshake: {e}"))
    };
    let relay_handshake = |psk: [u8; 32]| -> Result<Tunnel, String> {
        if fallback.is_empty() { return Err("TLS transport selected but the node relay is unavailable".to_string()); }
        let fs = UdpSocket::bind("127.0.0.1:0").map_err(|fe| format!("fallback bind: {fe}"))?;
        fs.connect(&fallback).map_err(|fe| format!("fallback connect: {fe}"))?;
        Tunnel::connect_look_paths(fs, psk, &sni, Duration::from_secs(6), paths.max(1))
            .map_err(|fe| format!("TLS relay: {fe}"))
    };
    let mut tunnel = if force_tls {
        log(&format!("handshake: transport={transport} look={look}, using TLS relay {fallback}"));
        match relay_handshake(psk) {
            Ok(t) => { log("handshake: TLS transport succeeded"); t }
            Err(e) => { set_err(e); return; }
        }
    } else {
        match udp_handshake(psk) {
            Ok(t) => t,
            Err(e) => {
                if transport != "udp" && !fallback.is_empty() {
                    log(&format!("handshake: UDP no answer, trying TLS fallback {fallback}"));
                    match relay_handshake(psk) {
                        Ok(t) => { log("handshake: TLS fallback succeeded"); t }
                        Err(fe) => { set_err(format!("{e}; TLS fallback: {fe}")); return; }
                    }
                } else { set_err(e); return; }
            }
        }
    };
    log(&format!("tunnel up: session {:08x} paths {}", tunnel.session.id(), tunnel.path_count()));

    // Connect configured lanes concurrently: each waits at most 8 s, but N
    // lanes no longer add N * 8 s to startup.
    let lane_cfgs = parse_lanes(&lanes_text);
    let mut lane_handles = Vec::new();
    for cfg in lane_cfgs {
        let psk_text = cfg.password.clone();
        let name = cfg.name.clone();
        lane_handles.push((name, std::thread::spawn(move || {
            let lpsk = psk_for(psk_text.as_bytes());
            let sock = bind_udp_for(&cfg.server).ok()?;
            sock.connect(&cfg.server).ok()?;
            Tunnel::connect_look_paths(sock, lpsk, &cfg.sni, Duration::from_secs(8), cfg.paths).ok()
        })));
    }
    let mut lane_tunnels: Vec<Tunnel> = Vec::new();
    let mut lane_map: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
    for (name, handle) in lane_handles {
        match handle.join().ok().flatten() {
            Some(t) => {
                let idx = (lane_tunnels.len() + 1) as u8;
                log(&format!("lane {}: tunnel up: session {:08x} paths {}", name, t.session.id(), t.path_count()));
                lane_map.insert(name, idx);
                lane_tunnels.push(t);
            }
            None => log(&format!("lane {}: handshake failed", name)),
        }
    }

    let all_rules = collect_rules(&rules_text);
    let rule_count = all_rules.lines().count();
    let mut net = new_net(mtu);
    net.set_route(RouteCfg { rule_mode: true, domestic: route_domestic(&domestic) });
    let rules = RuleSet::parse_with_lanes(&all_rules, &lane_map);
    net.set_rules(rules.clone());
    net.set_lanes(1 + lane_tunnels.len());
    let rules_base = rules.clone();
    let mut dns_desk = names::DnsDesk::new(rules);
    log(&format!("rules loaded: {} lines, {} parsed", rule_count, rules_base.len()));

    let make_conn = || Conn::new(StreamConfig {
        client: true,
        max_packet: 1200,
        stream_window: 16 << 20,
        conn_window: 64 << 20,
        tail_repair: fec,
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
    let mut fetch_job: Option<FetchDrive> = None;
    let mut reconnect_rx: Option<std::sync::mpsc::Receiver<Result<Tunnel, String>>> = None;

    READY.store(1, Ordering::SeqCst);
    let mut tun_in = 0u64; let mut tun_out = 0u64; let mut sfx = 0u64; let mut sfrx = 0u64;
    let mut tx_bytes = 0u64; let mut rx_bytes = 0u64;
    let mut sfx_bytes = 0u64; let mut sfrx_bytes = 0u64;
    let mut raw_tx_bytes = 0u64; let mut raw_rx_bytes = 0u64;
    let mut tcp_in = 0u64; let v6_skipped = 0u64;
    let mut last = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        if fetch_job.is_none() {
            if let Ok(mut q) = fetch::QUEUE.lock() {
                if !q.is_empty() {
                    let j = q.remove(0);
                    fetch_job = Some(FetchDrive::new(j, Instant::now()));
                }
            }
        }
        let mut batch = Vec::new();
        if let Ok(mut q) = in_q().lock() {
            let mut popped = 0usize;
            while let Some(p) = q.pop_front() { popped += p.len(); batch.push(p); }
            IN_BYTES.fetch_sub(popped, Ordering::Relaxed);
        }
        let mut did_work = !batch.is_empty();
        let mut outbound: Vec<Vec<u8>> = Vec::new();
        let mut dns_changed = false;

        for p in batch {
            tun_in += 1;
            tx_bytes += p.len() as u64;
            match dns_desk.intercept_async(&p) {
                names::Intercept::Reply(resp) => {
                    tun_out += 1;
                    rx_bytes += resp.len() as u64;
                    raw_rx_bytes += resp.len() as u64;
                    outbound.push(resp);
                }
                names::Intercept::Pending => { did_work = true; }
                names::Intercept::Pass => {
                    if net.input(&p) {
                        tcp_in += 1;
                    } else {
                        raw_tx_bytes += p.len() as u64;
                        if let Err(e) = tunnel.send_ip(&p) { log(&format!("send_ip: {e}")); }
                    }
                }
            }
        }

        for item in dns_desk.poll_async() {
            dns_changed = true;
            did_work = true;
            match item {
                names::DnsPoll::Reply(resp) => {
                    tun_out += 1;
                    rx_bytes += resp.len() as u64;
                    raw_rx_bytes += resp.len() as u64;
                    outbound.push(resp);
                }
                names::DnsPoll::Forward(pkt) => {
                    raw_tx_bytes += pkt.len() as u64;
                    if let Err(e) = tunnel.send_ip(&pkt) { log(&format!("dns fallback send_ip: {e}")); }
                }
            }
        }
        if dns_changed {
            net.set_ip_rules(dns_desk.answer_routes().clone());
        }

        let (ips, streams) = tunnel.poll_mixed(Duration::from_millis(0));
        for ip in ips {
            tun_out += 1;
            rx_bytes += ip.len() as u64;
            raw_rx_bytes += ip.len() as u64;
            did_work = true;
            net.note_udp_in(&ip);
            outbound.push(ip);
        }
        for (t, data) in streams {
            if t == tokens[0] {
                sfrx += 1;
                sfrx_bytes += data.len() as u64;
                conns[0].receive(&data, Instant::now());
            }
        }
        for li in 0..lane_tunnels.len() {
            let (ips, streams) = lane_tunnels[li].poll_mixed(Duration::from_millis(0));
            for ip in ips {
                tun_out += 1;
                rx_bytes += ip.len() as u64;
                raw_rx_bytes += ip.len() as u64;
                did_work = true;
                net.note_udp_in(&ip);
                outbound.push(ip);
            }
            for (t, data) in streams {
                if t == tokens[li + 1] {
                    sfrx += 1;
                    sfrx_bytes += data.len() as u64;
                    conns[li + 1].receive(&data, Instant::now());
                }
            }
        }
        let now = Instant::now();
        for i in 0..conns.len() {
            conns[i].on_timers(now);
            conns[i].send_all(now);
            for p in conns[i].take_out() {
                sfx += 1;
                sfx_bytes += p.len() as u64;
                let sent = if i == 0 { tunnel.send_stream(tokens[0], &p) }
                    else { lane_tunnels[i - 1].send_stream(tokens[i], &p) };
                if let Err(e) = sent { log(&format!("lane {i} send_stream: {e}")); }
            }
        }
        for ip in net.poll(now, &mut conns) {
            tun_out += 1;
            rx_bytes += ip.len() as u64;
            outbound.push(ip);
        }

        // Speed-test / HTTP fetch work rides conns[0] exactly like the
        // Android tunnel loop. The requester blocks on its own thread; this
        // engine thread only advances the state machine each turn.
        let mut fetch_done: Option<String> = None;
        if let Some(f) = fetch_job.as_mut() {
            did_work = true;
            let now = Instant::now();
            fetch_done = f.step(&mut conns[0], now);
        }
        if fetch_job.is_some() {
            let now = Instant::now();
            conns[0].on_timers(now);
            conns[0].send_all(now);
            for p in conns[0].take_out() {
                sfx += 1;
                sfx_bytes += p.len() as u64;
                if let Err(e) = tunnel.send_stream(tokens[0], &p) {
                    log(&format!("fetch send_stream: {e}"));
                }
            }
        }
        if let Some(json) = fetch_done {
            if let Some(f) = fetch_job.take() {
                f.job.deliver(json);
            }
        }
        if !outbound.is_empty() {
            if let Ok(mut q) = out_q().lock() {
                q.extend(outbound);
                if q.len() > 4096 { let n = q.len() - 4096; q.drain(0..n); }
            }
        }
        if last.elapsed() >= Duration::from_millis(500) {
            last = Instant::now();
            let st = conns[0].stats();
            let loss = if st.loss.is_finite() && st.loss > 0.0 { st.loss } else { 0.0 };
            let bw = if st.bandwidth.is_finite() && st.bandwidth > 0.0 { st.bandwidth } else { 0.0 };
            let cc = match st.mode { "drain" => "drain", "probeBW" => "probeBW", "probeRTT" => "probeRTT", _ => "startup" };
            let paths = tunnel.paths_json();
            let hops = tunnel.hops_json();
            let dns = dns_desk.stats_json();
            let dns_decisions = dns_desk.decisions_json();
            let j = format!(
                "{{\"up\":true,\"session\":\"{:08x}\",\"paths\":{paths},\"tun_in\":{tun_in},\"tun_out\":{tun_out},\"v6\":{v6_skipped},\"six_flows\":{},\"tcp_in\":{tcp_in},\"flows\":{},\"sfx\":{sfx},\"sfrx\":{sfrx},\"sent\":{},\"recv\":{},\"tx_bytes\":{tx_bytes},\"rx_bytes\":{rx_bytes},\"sfx_bytes\":{sfx_bytes},\"sfrx_bytes\":{sfrx_bytes},\"raw_tx_bytes\":{raw_tx_bytes},\"raw_rx_bytes\":{raw_rx_bytes},\"rtt_us\":{},\"min_rtt_us\":{},\"loss_pm\":{},\"cwnd\":{},\"sent_pkts\":{},\"delivered\":{},\"lost\":{},\"rebuilt\":{},\"repaired\":{},\"repairs\":{},\"bw\":{},\"cc\":\"{cc}\",\"direct_flows\":{},\"direct_tx\":{},\"direct_rx\":{},\"hops\":{hops},\"dns\":{dns},\"dns_decisions\":{dns_decisions},\"udp_rcvbuf\":{},\"udp_sndbuf\":{},\"err\":\"\"}}",
                tunnel.session.id(), net.six_flows(), net.flows(),
                tunnel.sent, tunnel.recv,
                st.srtt.as_micros(), st.min_rtt.as_micros(), (loss * 1000.0) as u64,
                st.cwnd, st.sent_packets, st.delivered_bytes,
                st.lost, st.rebuilt, st.repaired, st.repairs, bw as u64,
                net.directs(), net.direct_tx(), net.direct_rx(),
                tunnel.udp_rcv_buf, tunnel.udp_snd_buf
            );
            if let Ok(mut g) = stats().lock() { *g = j; }
            if let Ok(mut g) = flows_json().lock() { *g = net.flow_json(); }
            if let Ok(mut g) = decisions_json().lock() { *g = net.decisions_json(); }
            if let Ok(mut g) = hosts_json().lock() { *g = net.hosts_json(); }
            if let Ok(mut g) = apps_json().lock() { *g = net.apps_json(); }
        }
        tunnel.idle_tick(Duration::from_millis(0));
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
                    if quiet > Duration::from_secs(120) {
                        // The server drops a stream connection after two minutes
                        // with nothing on it. Past that a late re-handshake
                        // cannot resume the old streams; start new ones and
                        // fresh stack state so new connections work again.
                        net = new_net(mtu);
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
                        if let Some(f) = fetch_job.take() {
                            f.job.deliver("{\"ok\":false,\"error\":\"session reset\"}".to_string());
                        }
                        log("stream layer and netstack reset after long silence");
                    }
                    for c in conns.iter_mut() { c.ping(); }
                }
                Ok(Err(e)) => {
                    reconnect_rx = None;
                    log(&format!("reconnect: {e}"));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => reconnect_rx = None,
            }
        }
        let path_changed = PATH_CHANGED.swap(false, Ordering::SeqCst);
        if (tunnel.needs_reconnect() || path_changed) && reconnect_rx.is_none() {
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
                    });
            }
        }
        // Keep timers responsive without spinning a full core: work gets a
        // short yield so bursts keep flowing, idle waits one millisecond.
        thread::sleep(Duration::from_micros(if did_work { 250 } else { 1000 }));
    }
    log("stopped");
    if let Some(f) = fetch_job.take() {
        f.job.deliver("{\"ok\":false,\"error\":\"tunnel stopped\"}".to_string());
    }
    fetch::fail_queue("tunnel stopped");
    READY.store(0, Ordering::SeqCst);
}

/// Called from the extension's path monitor when the system's network path
/// changes: the engine then dials a fresh session at once instead of waiting
/// for its eight-second silence timer.
#[no_mangle]
pub extern "C" fn ym_path_changed() {
    PATH_CHANGED.store(true, Ordering::SeqCst);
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
    ym_start_cfg(server, password, sni, rules, paths, domestic, lanes, fallback, 1400, 1,
                 b"quic".as_ptr() as *const c_char, b"udp".as_ptr() as *const c_char)
}

#[no_mangle]
pub extern "C" fn ym_start_cfg(server: *const c_char, password: *const c_char, sni: *const c_char,
                              rules: *const c_char, paths: i32, domestic: *const c_char,
                              lanes: *const c_char, fallback: *const c_char,
                              mtu: i32, fec: i32, look: *const c_char, transport: *const c_char) -> i32 {
    // One engine at a time: stop the old one and wait for it to leave its
    // queues and globals before the new one clears the stop flag.
    STOP.store(true, Ordering::SeqCst);
    let slot = ENGINE.get_or_init(|| Mutex::new(None));
    let old = slot.lock().ok().and_then(|mut g| g.take());
    if let Some(h) = old { let _ = h.join(); }
    STOP.store(false, Ordering::SeqCst);
    READY.store(0, Ordering::SeqCst);
    if let Ok(mut g) = err().lock() { g.clear(); }
    for slot in [stats(), flows_json(), decisions_json(), hosts_json(), apps_json()] {
        if let Ok(mut g) = slot.lock() { g.clear(); }
    }
    if let Ok(mut q) = in_q().lock() { q.clear(); }
    IN_BYTES.store(0, Ordering::Relaxed);
    if let Ok(mut q) = out_q().lock() { q.clear(); }
    let server = cstr(server); let password = cstr(password); let sni = cstr(sni); let rules_text = cstr(rules);
    let domestic = cstr(domestic); let lanes = cstr(lanes); let fallback = cstr(fallback);
    let mtu = (mtu.clamp(576, 1500)) as usize;
    let fec = fec != 0;
    let look = cstr(look); let transport = cstr(transport);
    if server.is_empty() || password.is_empty() {
        set_err("server and password are required".into());
        return -1;
    }
    let paths = paths.max(1) as usize;
    let h = thread::spawn(move || run_engine(server, password, sni, rules_text, paths, domestic, lanes, fallback, mtu, fec, look, transport));
    if let Ok(mut g) = slot.lock() { *g = Some(h); }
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
pub extern "C" fn ym_probe(server: *const c_char, password: *const c_char, sni: *const c_char) -> i32 {
    let server = cstr(server);
    let password = cstr(password);
    let sni = cstr(sni);
    if server.is_empty() || password.is_empty() { return -1; }
    let sni = if sni.trim().is_empty() { "www.cloudflare.com".to_string() } else { sni };
    let psk = psk_for(password.as_bytes());
    match probe::look_rtt(&server, psk, &sni, Duration::from_millis(1800)) {
        Some(ms) => ms.min(i32::MAX as u64) as i32,
        None => -1,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[no_mangle]
pub extern "C" fn ym_try_name(rules: *const c_char, host: *const c_char) -> *const c_char {
    let rules_text = cstr(rules);
    let host = cstr(host).trim().trim_end_matches('.').to_ascii_lowercase();
    let all = collect_rules(&rules_text);
    let set = RuleSet::parse(&all);
    let verdict = match if host.is_empty() { None } else { set.domain(&host) } {
        Some(tsubasa_core::rules::Action::Direct) => "direct",
        Some(tsubasa_core::rules::Action::Tunnel) => "proxy",
        Some(tsubasa_core::rules::Action::Block) => "block",
        _ => "",
    };
    let out = format!("{{\"verdict\":\"{verdict}\"}}");
    tls_c(&TRY_C, &out)
}

#[no_mangle]
pub extern "C" fn ym_countries() -> *const c_char {
    let codes = tsubasa_core::countries::codes();
    let mut out = String::from("[");
    for (i, code) in codes.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('"'); out.push_str(code); out.push('"');
    }
    out.push(']');
    tls_c(&COUNTRIES_C, &out)
}

#[no_mangle]
pub extern "C" fn ym_domestic_info(cc: *const c_char) -> *const c_char {
    let cc = cstr(cc).trim().to_lowercase();
    let normalized = tsubasa_core::countries::normalize(&cc);
    let code = normalized.as_deref().unwrap_or(cc.as_str());
    let count = normalized.as_deref().map(tsubasa_core::countries::count).unwrap_or(0);
    let out = format!("{{\"cc\":\"{}\",\"count\":{count}}}", json_escape(code));
    tls_c(&DOMESTIC_C, &out)
}

#[no_mangle]
pub extern "C" fn ym_flows() -> *const c_char {
    let text = flows_json().lock().map(|g| g.clone()).unwrap_or_default();
    let owned = if text.is_empty() { "[]".to_string() } else { text };
    tls_c(&FLOWS_C, &owned)
}

#[no_mangle]
pub extern "C" fn ym_decisions() -> *const c_char {
    let text = decisions_json().lock().map(|g| g.clone()).unwrap_or_default();
    let owned = if text.is_empty() { "[]".to_string() } else { text };
    tls_c(&DECISIONS_C, &owned)
}

#[no_mangle]
pub extern "C" fn ym_hosts() -> *const c_char {
    let text = hosts_json().lock().map(|g| g.clone()).unwrap_or_default();
    let owned = if text.is_empty() { "[]".to_string() } else { text };
    tls_c(&HOSTS_C, &owned)
}

#[no_mangle]
pub extern "C" fn ym_apps() -> *const c_char {
    let text = apps_json().lock().map(|g| g.clone()).unwrap_or_default();
    let owned = if text.is_empty() { "[]".to_string() } else { text };
    tls_c(&APPS_C, &owned)
}

#[no_mangle]
pub extern "C" fn ym_fetch(
    addr: *const c_char,
    request: *const c_char,
    max_bytes: i32,
    timeout_ms: i32,
    tls_host: *const c_char,
) -> *const c_char {
    if READY.load(Ordering::SeqCst) != 1 {
        let out = "{\"ok\":false,\"error\":\"tunnel not running\"}";
        return tls_c(&FETCH_C, out);
    }
    let addr = cstr(addr);
    let request = cstr(request);
    let tls_host = cstr(tls_host);
    if addr.is_empty() || request.is_empty() {
        return tls_c(&FETCH_C, "{\"ok\":false,\"error\":\"bad fetch request\"}");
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
    let json = job.wait(to + 4_000);
    tls_c(&FETCH_C, &json)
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
pub extern "C" fn ym_version() -> *const c_char { b"0.20.15-ios\0".as_ptr() as *const c_char }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_pack_file_is_expanded_for_the_ios_core() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("marmot-rules-{}.txt", std::process::id()));
        std::fs::write(&path, "suffix|example.com|direct\n").unwrap();
        let rules = format!("keyword|ads|block\n@{}\n", path.display());
        let expanded = collect_rules(&rules);
        assert!(expanded.contains("keyword|ads|block"));
        assert!(expanded.contains("suffix|example.com|direct"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn ffi_try_name_countries_and_domestic_info() {
        let rules = CString::new("suffix|example.com|direct\nkeyword|ads|block\n").unwrap();
        let host = CString::new("www.example.com").unwrap();
        let verdict = unsafe { CStr::from_ptr(ym_try_name(rules.as_ptr(), host.as_ptr())) }
            .to_string_lossy()
            .into_owned();
        assert_eq!(verdict, "{\"verdict\":\"direct\"}");

        let codes = unsafe { CStr::from_ptr(ym_countries()) }
            .to_string_lossy()
            .into_owned();
        assert!(codes.starts_with('['));
        assert!(codes.contains("\"cn\""));

        let cc = CString::new("CN").unwrap();
        let info = unsafe { CStr::from_ptr(ym_domestic_info(cc.as_ptr())) }
            .to_string_lossy()
            .into_owned();
        assert!(info.starts_with("{\"cc\":\"cn\",\"count\":"));
        assert!(!info.ends_with("\"count\":0}"));
    }
}
