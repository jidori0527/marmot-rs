//! DNS desk: classify DNS questions before they enter the tunnel.
//!
//! The desk sits on the IPv4 UDP path of the client.  For a name ruled
//! `direct` it asks the domestic resolvers outside the tunnel and answers the
//! application itself; a `block` name is answered NXDOMAIN; everything else
//! is left to the tunnel exactly as before.  It also exposes `probe`, which
//! asks the domestic resolver what address a client here would be given and
//! checks whether that address is served domestically (the `names.probe`
//! control-plane view).
//!
//! Only IPv4 DNS is intercepted here.  IPv6 DNS continues to ride the tunnel
//! untouched, as the Rust client has always done.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::rules::{Action, RuleSet};

pub const DOMESTIC_DNS: &[&str] = &["223.5.5.5:53", "119.29.29.29:53"];
const MAX_DECISIONS: usize = 64;

#[derive(Clone, Debug)]
pub struct DnsDecision {
    pub at: Instant,
    pub name: String,
    pub verdict: String,
    pub addrs: Vec<String>,
}

#[derive(Default)]
struct Counters {
    questions: u64,
    direct: u64,
    blocked: u64,
    passed: u64,
    failed: u64,
}

pub struct DnsDesk {
    rules: RuleSet,
    counters: Counters,
    decisions: VecDeque<DnsDecision>,
    answers: HashMap<Ipv4Addr, Action>,
}

impl DnsDesk {
    pub fn new(rules: RuleSet) -> Self {
        DnsDesk {
            rules,
            counters: Counters::default(),
            decisions: VecDeque::new(),
            answers: HashMap::new(),
        }
    }

    pub fn stats_json(&self) -> String {
        format!(
            "{{\"questions\":{},\"direct\":{},\"blocked\":{},\"passed\":{},\"failed\":{},\"routes\":{}}}",
            self.counters.questions,
            self.counters.direct,
            self.counters.blocked,
            self.counters.passed,
            self.counters.failed,
            self.answers.len()
        )
    }

    pub fn decisions_json(&self) -> String {
        let mut out = String::from("[");
        for (i, d) in self.decisions.iter().rev().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"verdict\":\"{}\",\"addrs\":[{}]}}",
                esc(&d.name),
                esc(&d.verdict),
                d.addrs
                    .iter()
                    .map(|a| format!("\"{a}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        out.push(']');
        out
    }

    pub fn note(&mut self, name: &str, verdict: &str, addrs: &[Ipv4Addr]) {
        if self.decisions.len() >= MAX_DECISIONS {
            self.decisions.pop_front();
        }
        self.decisions.push_back(DnsDecision {
            at: Instant::now(),
            name: name.to_string(),
            verdict: verdict.to_string(),
            addrs: addrs.iter().map(|a| a.to_string()).collect(),
        });
    }

    /// Inspect one IPv4 packet from the TUN.  Returns a packet to write back
    /// to the TUN, or `None` when the packet should continue to the tunnel.
    pub fn intercept(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        let q = parse_udp4(pkt)?;
        if q.dst_port != 53 || q.payload.len() < 12 || q.payload[2] & 0x80 != 0 {
            return None;
        }
        let (name, q_end) = parse_question(q.payload)?;
        self.counters.questions += 1;
        let action = self.rules.domain(&name);
        match action {
            Some(Action::Block) => {
                self.counters.blocked += 1;
                self.note(&name, "block", &[]);
                let payload = nxdomain(q.payload, q_end);
                build_udp4(q.dst, q.src, &payload)
            }
            Some(Action::Direct) => {
                self.counters.direct += 1;
                match query_domestic(q.payload) {
                    Some(resp) => {
                        let addrs = answer_addrs(&resp);
                        for a in &addrs {
                            self.answers.insert(*a, Action::Direct);
                        }
                        self.note(&name, "direct", &addrs);
                        build_udp4(q.dst, q.src, &resp)
                    }
                    None => {
                        self.counters.failed += 1;
                        self.note(&name, "direct-failed", &[]);
                        None // fall back to the tunnel rather than drop
                    }
                }
            }
            _ => {
                self.counters.passed += 1;
                None
            }
        }
    }

    /// Address overrides learned from DNS answers (the IPv4 address of a
    /// directly resolved name).
    pub fn answer_routes(&self) -> &HashMap<Ipv4Addr, Action> {
        &self.answers
    }
}

/// Ask the domestic resolvers; returns the first well-formed answer.
pub fn query_domestic(msg: &[u8]) -> Option<Vec<u8>> {
    for server in DOMESTIC_DNS {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(server).is_ok() {
                let _ = sock.set_read_timeout(Some(Duration::from_millis(1800)));
                if sock.send(msg).is_ok() {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = sock.recv(&mut buf) {
                        if n >= 12 && buf[0] == msg[0] && buf[1] == msg[1] {
                            return Some(buf[..n].to_vec());
                        }
                    }
                }
            }
        }
    }
    None
}

/// `names.probe`: what does the domestic resolver answer for this name, and
/// would that address (or any of its A records) be routed domestically?
pub fn probe(name: &str) -> String {
    let Some(query) = build_query(name, 1) else {
        return "{\"name\":\"\",\"ok\":false,\"error\":\"bad-name\"}".to_string();
    };
    let Some(resp) = query_domestic(&query) else {
        return format!(
            "{{\"name\":\"{}\",\"ok\":false,\"error\":\"no-answer\"}}",
            esc(name)
        );
    };
    let addrs = answer_addrs(&resp);
    let domestic = addrs
        .iter()
        .any(|a| crate::countries::contains("cn", a.octets()));
    let list = addrs
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"name\":\"{}\",\"ok\":true,\"domestic\":{},\"addrs\":[{}]}}",
        esc(name),
        domestic,
        list
    )
}

fn rcode(resp: &[u8]) -> u8 {
    resp.get(3).map(|b| b & 0x0f).unwrap_or(3)
}

/// All A-record IPv4 addresses in a DNS response (ignores CNAME chains being
/// followed — the resolver already returns the final A records).
pub fn answer_addrs(resp: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if resp.len() < 12 || rcode(resp) != 0 {
        return out;
    }
    let qd = be16(resp, 4) as usize;
    let an = be16(resp, 6) as usize;
    let mut p = 12;
    for _ in 0..qd {
        let Some((_, e)) = parse_question_at(resp, p) else {
            return out;
        };
        p = e;
    }
    for _ in 0..an {
        let Some(name_end) = skip_name(resp, p) else {
            break;
        };
        p = name_end;
        if p + 10 > resp.len() {
            break;
        }
        let typ = be16(resp, p);
        let class = be16(resp, p + 2);
        let rdlen = be16(resp, p + 8) as usize;
        p += 10;
        if p + rdlen > resp.len() {
            break;
        }
        if typ == 1 && class == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                resp[p],
                resp[p + 1],
                resp[p + 2],
                resp[p + 3],
            ));
        }
        p += rdlen;
    }
    out
}

fn nxdomain(query: &[u8], q_end: usize) -> Vec<u8> {
    let mut r = Vec::with_capacity(q_end);
    r.extend_from_slice(&query[..q_end.min(query.len())]);
    if r.len() < 12 {
        r.resize(12, 0);
    }
    r[2] = 0x81; // QR + RD
    r[3] = 0x83; // RA + NXDOMAIN
    w16(&mut r, 6, 0); // ANCOUNT
    w16(&mut r, 8, 0);
    w16(&mut r, 10, 0);
    r
}

fn build_query(name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Some(q)
}

struct UdpQuery<'a> {
    src: SocketAddr,
    dst: SocketAddr,
    payload: &'a [u8],
    dst_port: u16,
}

fn parse_udp4(pkt: &[u8]) -> Option<UdpQuery<'_>> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    if be16(pkt, 6) & 0x3fff != 0 {
        return None; // fragmented
    }
    let total = be16(pkt, 2) as usize;
    if total != pkt.len() {
        return None;
    }
    let udp = &pkt[ihl..];
    if be16(udp, 4) as usize != udp.len() {
        return None;
    }
    let src = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])), be16(udp, 0));
    let dst = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])), be16(udp, 2));
    Some(UdpQuery {
        src,
        dst,
        payload: &udp[8..],
        dst_port: be16(udp, 2),
    })
}

fn parse_question(msg: &[u8]) -> Option<(String, usize)> {
    parse_question_at(msg, 12)
}

fn parse_question_at(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut p = start;
    let mut labels = Vec::new();
    loop {
        if p >= msg.len() {
            return None;
        }
        let l = msg[p] as usize;
        p += 1;
        if l == 0 {
            break;
        }
        if l & 0xc0 != 0 || p + l > msg.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&msg[p..p + l]).ok()?.to_ascii_lowercase());
        p += l;
    }
    if p + 4 > msg.len() {
        return None;
    }
    Some((labels.join("."), p + 4))
}

fn skip_name(msg: &[u8], mut p: usize) -> Option<usize> {
    loop {
        if p >= msg.len() {
            return None;
        }
        let l = msg[p];
        if l == 0 {
            return Some(p + 1);
        }
        if l & 0xc0 == 0xc0 {
            return Some(p + 2);
        }
        if l & 0xc0 != 0 {
            return None;
        }
        p += 1 + l as usize;
        if p > msg.len() {
            return None;
        }
    }
}

fn build_udp4(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
        return None;
    };
    let total = 28 + payload.len();
    if total > 65535 {
        return None;
    }
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&s.octets());
    p[16..20].copy_from_slice(&d.octets());
    let c = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&src.port().to_be_bytes());
    p[22..24].copy_from_slice(&dst.port().to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let mut sum = 17u32 + (8 + payload.len()) as u32;
    sum = sum_hi(&p[12..20], sum);
    let c = checksum(&p[20..], sum);
    let c = if c == 0 { 0xffff } else { c };
    p[26..28].copy_from_slice(&c.to_be_bytes());
    Some(p)
}

fn checksum(data: &[u8], mut sum: u32) -> u16 {
    sum = sum_hi(data, sum);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_hi(data: &[u8], mut s: u32) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        s += ((data[i] as u32) << 8) | data[i + 1] as u32;
        i += 2;
    }
    if i < data.len() {
        s += (data[i] as u32) << 8;
    }
    s
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn w16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_be_bytes());
}

fn esc(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect(),
            '\n' | '\r' | '\t' => vec![' '],
            c => vec![c],
        })
        .collect()
}
