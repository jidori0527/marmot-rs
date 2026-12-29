//! M1 probe for the Rust tsubasa implementation.
//!
//!   tsubasa-cli --server 127.0.0.1:25300 --password pw --target 10.9.1.1
//!
//! Performs a Handshake-Init against a tsubasa server, derives the session,
//! sends an ICMP echo request inside a DATA frame, and prints whatever comes
//! back (frames, then the echo reply with its round-trip time).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use tsubasa_core::crypto::{self, Initiator, Session, CAP_DATAGRAM, CAP_STREAM};
use tsubasa_core::frame::{self, Frame};

struct Args {
    server: String,
    password: String,
    target: Ipv4Addr,
    source: Ipv4Addr,
    count: u32,
    caps: u64,
    look_quic: bool,
    look_name: String,
    stream: String,
    stream_echo: usize,
    tunnel: bool,
    paths: usize,
    two_keys: bool,
}

fn parse_args() -> Args {
    let mut a = Args {
        server: "127.0.0.1:25300".into(),
        password: std::env::var("TSUBASA_PASSWORD").unwrap_or_default(),
        target: Ipv4Addr::new(10, 9, 1, 1),
        source: Ipv4Addr::new(10, 9, 1, 2),
        count: 4,
        caps: CAP_STREAM | CAP_DATAGRAM,
        look_quic: false,
        look_name: "www.cloudflare.com".into(),
        stream: String::new(),
        stream_echo: 0,
        tunnel: false,
        paths: 1,
        two_keys: false,
    };
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < argv.len() {
        let k = argv[i].as_str();
        if k == "--tunnel" {
            a.tunnel = true;
            i += 1;
            continue;
        }
        if k == "--two-keys" {
            a.two_keys = true;
            i += 1;
            continue;
        }
        let v = argv.get(i + 1).cloned().unwrap_or_default();
        match k {
            "--server" => a.server = v,
            "--password" => a.password = v,
            "--target" => a.target = v.parse().expect("target ip"),
            "--source" => a.source = v.parse().expect("source ip"),
            "--count" => a.count = v.parse().expect("count"),
            "--look" => a.look_quic = v == "quic",
            "--look-name" => a.look_name = v,
            "--stream" => a.stream = v,
            "--stream-echo" => a.stream_echo = v.parse().expect("echo bytes"),
            "--paths" => a.paths = v.parse().expect("paths"),
            "--caps" => {
                a.caps = 0;
                for p in v.split(',') {
                    match p {
                        "stream" => a.caps |= CAP_STREAM,
                        "datagram" => a.caps |= CAP_DATAGRAM,
                        "pq" => a.caps |= crypto::CAP_PQ,
                        "312" => a.caps |= crypto::CAP_310 | crypto::CAP_312,
                        _ => {}
                    }
                }
            }
            "-h" | "--help" => {
                println!(
                    "usage: tsubasa-cli --server HOST:PORT --password PW [--target IP] [--source IP] [--count N] [--caps stream,datagram] [--look quic --look-name SNI] [--stream HOST:PORT [--stream-echo N]] [--tunnel] [--paths N]"
                );
                std::process::exit(0);
            }
            _ => {}
        }
        i += 2;
    }
    a
}

fn main() {
    let args = parse_args();
    if args.password.is_empty() {
        eprintln!("password is empty (use --password or TSUBASA_PASSWORD)");
        std::process::exit(2);
    }
    let server: SocketAddr = args.server.parse().expect("server address");
    let sock = UdpSocket::bind("0.0.0.0:0").expect("bind");
    sock.connect(server).expect("connect");

    let psk = crypto::derive_psk(args.password.as_bytes());
    if args.tunnel {
        tunnel_test(sock, psk, &args);
        return;
    }
    let (session, shaper) = if args.look_quic {
        look_handshake(&sock, psk, &args.look_name, !args.two_keys)
    } else {
        (handshake(&sock, psk, args.caps), None)
    };

    if !args.stream.is_empty() {
        stream_probe(&sock, &session, shaper.as_ref(), &args.stream, args.stream_echo);
        return;
    }

    // ICMP echo request to the server's TUN address, inside a DATA frame.
    let mut sent_at: HashMap<u16, Instant> = HashMap::new();
    let mut replies = 0u32;
    let mut seq_no: u16 = 0;
    let ident: u16 = (std::process::id() & 0xffff) as u16;

    let mut next_send = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut buf = [0u8; 4096];
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();

    loop {
        let now = Instant::now();
        if now >= deadline || (replies >= args.count && now >= next_send) {
            break;
        }
        if now >= next_send && seq_no < args.count as u16 {
            let pkt = build_echo(args.source, args.target, ident, seq_no, b"tsubasa-rs");
            let f = frame::build_data(&pkt, seq_no as u32, 0).expect("build data");
            let mut wire = session.seal(&f).expect("seal");
            if let Some(s) = &shaper {
                wire = s.wrap(&wire);
            }
            sock.send(&wire).expect("send");
            sent_at.insert(seq_no, Instant::now());
            seq_no += 1;
            next_send = Instant::now() + Duration::from_millis(500);
        }
        match sock.recv(&mut buf) {
            Ok(n) => {
                let pkt: Vec<u8> = match &shaper {
                    Some(s) => match s.unwrap(&buf[..n]) {
                        Some(v) => v,
                        None => continue,
                    },
                    None => buf[..n].to_vec(),
                };
                match session.open(&pkt) {
                    Ok((pt, _pk)) => match unwrap_fec(Frame::parse(&pt)) {
                        Ok(Frame::Data { seq, data, .. }) => {
                            if let Some((_rtt, echo_seq)) = check_echo_reply(&data, ident) {
                                if let Some(t) = sent_at.get(&echo_seq) {
                                    println!(
                                        "echo reply seq={echo_seq} rtt={:.1}ms (data frame seq={seq}, {} bytes)",
                                        t.elapsed().as_secs_f64() * 1000.0,
                                        data.len()
                                    );
                                    replies += 1;
                                }
                            } else {
                                println!("data frame seq={seq} payload={}B (not our echo)", data.len());
                            }
                        }
                        Ok(Frame::Ack {
                            path,
                            counter,
                            packets,
                            bytes,
                            ..
                        }) => {
                            println!(
                                "ack path={path} counter={counter} packets={packets} bytes={bytes}"
                            );
                        }
                        Ok(Frame::Keepalive { .. }) => println!("keepalive"),
                        Ok(Frame::FecCfg { .. }) | Ok(Frame::FecRepair { .. }) => {}
                        Ok(f) => println!("frame {:?}", std::mem::discriminant(&f)),
                        Err(e) => println!("frame parse error: {e}"),
                    },
                    Err(e) => println!("open failed: {e} ({} bytes)", n),
                }
            }
            Err(_) => {} // timeout tick
        }
    }
    println!(
        "done: {replies}/{} replies, session {:08x}, caps {:x}",
        args.count,
        session.id(),
        session.caps()
    );
}

/// A FEC source datagram wraps an inner frame; unwrap it to reach the DATA.
fn unwrap_fec(r: Result<Frame, frame::FrameError>) -> Result<Frame, frame::FrameError> {
    match r {
        Ok(Frame::FecData { inner, .. }) => Frame::parse(&inner),
        other => other,
    }
}

/// The QUIC-look handshake against a server started with `-look quic`.
fn look_handshake(
    sock: &UdpSocket,
    psk: [u8; 32],
    sni: &str,
    one_key: bool,
) -> (Session, Option<tsubasa_core::mimic::DataShaper>) {
    use tsubasa_core::mimic::{chrome_quic, chrome_quic_params, ClientHandshake, DataShaper, Shape};
    let tmpl = chrome_quic().expect("chrome template");
    let (mut hs, flight) =
        ClientHandshake::start(&tmpl, psk, sni, chrome_quic_params(), Shape::default(), one_key)
            .expect("start look handshake");
    for d in &flight {
        sock.send(d).expect("send");
    }
    let start = Instant::now();
    let mut wait = Duration::from_millis(300);
    let deadline = start + Duration::from_secs(15);
    let mut buf = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            eprintln!("look handshake: no answer in 15s");
            std::process::exit(1);
        }
        let to = wait.min(deadline - now);
        sock.set_read_timeout(Some(to)).unwrap();
        match sock.recv(&mut buf) {
            Ok(n) => match hs.receive(&buf[..n]) {
                Ok(Some(sess)) => {
                    println!(
                        "look handshake ok after {}ms: session {:08x} ({}B hello, got {}B)",
                        start.elapsed().as_millis(),
                        sess.id(),
                        flight[0].len(),
                        n
                    );
                    if let Ok(sec) = hs.second_flight() {
                        for d in sec {
                            let _ = sock.send(&d);
                        }
                    }
                    let shaper = if sess.has(tsubasa_core::crypto::CAP_312) {
                        DataShaper::new_short(&psk, true)
                    } else {
                        DataShaper::new(&psk, true)
                    };
                    return (sess, Some(shaper));
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("look handshake: {e}");
                    std::process::exit(1);
                }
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

fn handshake(sock: &UdpSocket, psk: [u8; 32], caps: u64) -> Session {
    let mut wait = Duration::from_millis(250);
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    for attempt in 0..8 {
        let mut init = Initiator::new(psk);
        init.announce(caps);
        let hello = init.hello();
        sock.send(&hello).expect("send hello");
        let t0 = Instant::now();
        sock.set_read_timeout(Some(wait)).unwrap();
        loop {
            match sock.recv(&mut buf) {
                Ok(n) => match init.finish(&buf[..n]) {
                    Ok(s) => {
                        println!(
                            "handshake ok after {}ms (attempt {}, resp {}B): session {:08x} version {} caps {:x}",
                            t0.elapsed().as_millis(),
                            attempt,
                            n,
                            s.id(),
                            s.version(),
                            s.caps()
                        );
                        return s;
                    }
                    Err(_) => continue, // not ours; keep waiting for the rest of the window
                },
                Err(_) => break, // timed out: send a new hello (new ephemeral key)
            }
        }
        wait = (wait * 2).min(Duration::from_secs(2));
        if start.elapsed() > Duration::from_secs(15) {
            eprintln!("handshake: no response after 15s");
            std::process::exit(1);
        }
    }
    eprintln!("handshake failed");
    std::process::exit(1);
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_echo(src: Ipv4Addr, dst: Ipv4Addr, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + payload.len());
    icmp.extend_from_slice(&[8, 0, 0, 0]);
    icmp.extend_from_slice(&ident.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let ck = checksum(&icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());

    let total = 20 + icmp.len();
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ident.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 1; // ICMP
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ipck = checksum(&ip);
    ip[10..12].copy_from_slice(&ipck.to_be_bytes());

    let mut pkt = ip;
    pkt.extend_from_slice(&icmp);
    pkt
}

/// If `data` is an IPv4 ICMP echo reply to our probe, return (rtt unknown here,
/// icmp sequence).
fn check_echo_reply(data: &[u8], ident: u16) -> Option<(u16, u16)> {
    if data.len() < 28 {
        return None;
    }
    let ihl = (data[0] & 0x0f) as usize * 4;
    if data[0] >> 4 != 4 || ihl < 20 || data[9] != 1 {
        return None;
    }
    let icmp = &data[ihl..];
    if icmp.len() < 8 || icmp[0] != 0 {
        return None; // 0 = echo reply
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    if id != ident {
        return None;
    }
    Some((0, seq))
}

/// Open one reliable stream through the far end to `addr` (HOST:PORT), send a
/// small HTTP/1.0 request, and print what comes back. Exercises the STREAM
/// layer against the Go server.
fn stream_probe(
    sock: &UdpSocket,
    session: &Session,
    shaper: Option<&tsubasa_core::mimic::DataShaper>,
    addr: &str,
    echo: usize,
) {
    use std::time::{SystemTime, UNIX_EPOCH};
    use tsubasa_core::stream::{Config, Conn};

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u32;
    let token: u32 = ns | 0xa500_0000;
    let host = addr.rsplit_once(':').map(|x| x.0).unwrap_or(addr);
    let mut conn = Conn::new(Config {
        client: true,
        max_packet: 1150,
        tail_repair: true,
        ..Config::default()
    });
    let id = conn.open(addr);
    let req = format!("GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: tsubasa-rs\r\n\r\n");
    let payload: Vec<u8> = if echo > 0 {
        (0..echo).map(|i| (i % 251) as u8).collect()
    } else {
        req.into_bytes()
    };
    println!(
        "stream {id}: token {token:08x}, asking the far end for {addr} ({})",
        if echo > 0 { format!("echo {echo}B") } else { "HTTP/1.0 GET".into() }
    );
    let mut written = 0usize;
    let mut got: Vec<u8> = Vec::new();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(12);
    let mut buf = [0u8; 4096];
    sock.set_read_timeout(Some(Duration::from_millis(2))).unwrap();
    let mut last_progress = Instant::now();
    while Instant::now() < deadline {
        let now = Instant::now();
        conn.on_timers(now);
        conn.send_all(now);
        if written < payload.len() {
            let n = conn.write(id, &payload[written..], false);
            written += n;
            if written == payload.len() && echo == 0 {
                println!("stream {id}: sent request ({}B)", n);
            }
        }
        for p in conn.take_out() {
            if let Ok(f) = frame::build_stream(token, &p, 0) {
                if let Ok(mut wire) = session.seal(&f) {
                    if let Some(s) = shaper {
                        wire = s.wrap(&wire);
                    }
                    let _ = sock.send(&wire);
                }
            }
        }
        match sock.recv(&mut buf) {
            Ok(n) => {
                let pkt: Vec<u8> = match shaper {
                    Some(s) => match s.unwrap(&buf[..n]) {
                        Some(v) => v,
                        None => continue,
                    },
                    None => buf[..n].to_vec(),
                };
                if let Ok((pt, _)) = session.open(&pkt) {
                    if let Ok(Frame::Stream { token: t, data, .. }) = unwrap_fec(Frame::parse(&pt)) {
                        // A short STREAM (0x13) names the token by its last byte.
                        if t == token || t as u8 == token as u8 {
                            conn.receive(&data, Instant::now());
                        }
                    }
                }
            }
            Err(_) => {}
        }
        while let Some(b) = conn.read(id) {
            got.extend_from_slice(&b);
            last_progress = Instant::now();
        }
        if echo > 0 {
            if got.len() >= echo {
                break;
            }
        } else {
            if conn.stream_finished(id) {
                break;
            }
            if !got.is_empty() && last_progress.elapsed() > Duration::from_millis(500) {
                break;
            }
        }
    }
    let st = conn.stats();
    println!(
        "stream {id}: got {}B in {}ms, srtt {:?}, bw {:.0} B/s, sent {} pkts, delivered {}B, repairs {} rebuilt {} (loss {:.3})",
        got.len(),
        start.elapsed().as_millis(),
        st.srtt,
        st.bandwidth,
        st.sent_packets,
        st.delivered_bytes,
        st.repairs,
        st.rebuilt,
        st.loss
    );
    if echo > 0 {
        let ok = got.len() == echo && got == payload;
        println!(
            "echo: sent {written}B, got {}B, {}",
            got.len(),
            if ok { "MATCH" } else { "MISMATCH" }
        );
        return;
    }
    let text = String::from_utf8_lossy(&got);
    for line in text.lines().take(12) {
        println!("  | {line}");
    }
}

/// The core tunnel API: look handshake, then IP packets in DATA frames, via
/// `tsubasa_core::tunnel::Tunnel` (what the Android VpnService will drive).
fn tunnel_test(sock: UdpSocket, psk: [u8; 32], args: &Args) {
    use tsubasa_core::tunnel::Tunnel;
    let mut t = match Tunnel::connect_look_paths(sock, psk, &args.look_name, Duration::from_secs(15), args.paths) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    println!(
        "tunnel up: session {:08x} caps {:x} paths {}",
        t.session.id(),
        t.session.caps(),
        t.path_count()
    );
    let ident = (std::process::id() & 0xffff) as u16;
    let mut sent_at: HashMap<u16, Instant> = HashMap::new();
    let mut replies = 0u32;
    let mut seq: u16 = 0;
    let mut next = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline && !(replies >= args.count && seq >= args.count as u16) {
        let now = Instant::now();
        if now >= next && seq < args.count as u16 {
            let ip = build_echo(args.source, args.target, ident, seq, b"tsubasa-rs");
            if let Err(e) = t.send_ip(&ip) {
                eprintln!("send_ip: {e}");
            }
            sent_at.insert(seq, Instant::now());
            seq += 1;
            next = Instant::now() + Duration::from_millis(500);
        }
        for ip in t.poll_ip(Duration::from_millis(100)) {
            if let Some((_rtt, es)) = check_echo_reply(&ip, ident) {
                if let Some(at) = sent_at.get(&es) {
                    println!(
                        "tunnel echo reply seq={es} rtt={:.1}ms ({}B)",
                        at.elapsed().as_secs_f64() * 1000.0,
                        ip.len()
                    );
                    replies += 1;
                }
            }
        }
    }
    for p in t.path_stats() {
        println!(
            "path {} active={} dead={} rtt={}ms loss={:?} sent={} recv={}",
            p.id, p.active, p.dead, p.rtt_ms, p.loss, p.sent, p.received
        );
    }
    println!(
        "tunnel: {replies}/{} replies, sent {} recv {}",
        args.count, t.sent, t.recv
    );
}
