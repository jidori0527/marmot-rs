//! The stream layer's wire format: `internal/stream/wire.go`.
//!
//! A packet is `[ 0x00 uvarint(len) reports ] | uvarint(pn) | uvarint(pn - mark)
//! | frames...`. Reports (TALLY, SEEN, GONE) come only before the pn; every
//! other frame only after it.

use super::tally::Tally;

pub const F_STREAM: u8 = 0x01;
pub const F_MAXDATA: u8 = 0x03;
pub const F_RESET: u8 = 0x04;
pub const F_OPEN: u8 = 0x05;
pub const F_PING: u8 = 0x06;
pub const F_REPAIR: u8 = 0x07;
pub const F_ACKFREQ: u8 = 0x09;
pub const F_DATAGRAM: u8 = 0x0A;
pub const F_MEMBER: u8 = 0x0B;
pub const F_SEEN: u8 = 0x0C;
pub const F_TALLY: u8 = 0x0D;
pub const F_WINDOWS: u8 = 0x0E;
pub const F_GONE: u8 = 0x0F;

pub const FLAG_FIN: u8 = 0x01;

pub const STREAM_FRAME_OVERHEAD: usize = 1 + 1 + 10 + 10 + 10;
pub const MEMBER_ROOM: usize = 1 + 2 + 3;

#[derive(Debug, Clone, Default)]
pub struct Frame {
    pub typ: u8,
    pub id: u64,
    pub off: u64,
    pub fin: bool,
    pub data: Vec<u8>,
    pub max: u64,
    pub code: u8,
    pub addr: String,
    pub seed: u32,
    pub tally: Option<Tally>,
}

pub struct Reader<'a> {
    pub b: &'a [u8],
    pub err: bool,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, err: false }
    }
    pub fn uv(&mut self) -> u64 {
        if self.err {
            return 0;
        }
        match uvarint(self.b) {
            Some((v, n)) => {
                self.b = &self.b[n..];
                v
            }
            None => {
                self.err = true;
                0
            }
        }
    }
    pub fn byte(&mut self) -> u8 {
        if self.err || self.b.is_empty() {
            self.err = true;
            return 0;
        }
        let v = self.b[0];
        self.b = &self.b[1..];
        v
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        if self.err || self.b.len() < n {
            self.err = true;
            return Vec::new();
        }
        let v = self.b[..n].to_vec();
        self.b = &self.b[n..];
        v
    }
}

pub fn put_uv(b: &mut Vec<u8>, v: u64) {
    let mut x = v;
    loop {
        let byte = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            b.push(byte);
            return;
        }
        b.push(byte | 0x80);
    }
}

pub fn uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    for (i, &c) in b.iter().enumerate() {
        if i > 9 || (i == 9 && c > 1) {
            return None;
        }
        v |= ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 {
            return Some((v, i + 1));
        }
        shift += 7;
    }
    None
}

pub fn uv_len(v: u64) -> usize {
    let mut n = 1;
    let mut x = v >> 7;
    while x > 0 {
        n += 1;
        x >>= 7;
    }
    n
}

pub fn append_stream_header(b: &mut Vec<u8>, id: u64, off: u64, n: u64, fin: bool) {
    let mut flags = 0u8;
    if fin {
        flags |= FLAG_FIN;
    }
    b.push(F_STREAM);
    b.push(flags);
    put_uv(b, id);
    put_uv(b, off);
    put_uv(b, n);
}

pub fn append_stream(b: &mut Vec<u8>, id: u64, off: u64, data: &[u8], fin: bool) {
    append_stream_header(b, id, off, data.len() as u64, fin);
    b.extend_from_slice(data);
}

pub fn append_repair(b: &mut Vec<u8>, first: u64, span: u64, k: u64, seed: u32, coded: &[u8]) {
    b.push(F_REPAIR);
    put_uv(b, first);
    put_uv(b, span);
    put_uv(b, k);
    b.extend_from_slice(&seed.to_be_bytes());
    put_uv(b, coded.len() as u64);
    b.extend_from_slice(coded);
}

pub fn append_seen(b: &mut Vec<u8>, lost: u64, of: u64) {
    b.push(F_SEEN);
    put_uv(b, lost);
    put_uv(b, of);
}

pub fn append_member(b: &mut Vec<u8>, index: usize, off: u64) {
    b.push(F_MEMBER);
    put_uv(b, index as u64);
    put_uv(b, off);
}

pub fn append_datagram(b: &mut Vec<u8>, id: u64, p: &[u8]) {
    b.push(F_DATAGRAM);
    put_uv(b, id);
    put_uv(b, p.len() as u64);
    b.extend_from_slice(p);
}

pub fn append_open(b: &mut Vec<u8>, id: u64, addr: &str) {
    b.push(F_OPEN);
    put_uv(b, id);
    b.push(addr.len() as u8);
    b.extend_from_slice(addr.as_bytes());
}

pub fn append_windows(b: &mut Vec<u8>, stream: u64, conn: u64) {
    b.push(F_WINDOWS);
    put_uv(b, stream);
    put_uv(b, conn);
}

pub fn append_max_data(b: &mut Vec<u8>, id: u64, max: u64) {
    b.push(F_MAXDATA);
    put_uv(b, id);
    put_uv(b, max);
}

pub fn append_ack_freq(b: &mut Vec<u8>, seq: u64, every: u64, delay_us: u64) {
    b.push(F_ACKFREQ);
    put_uv(b, seq);
    put_uv(b, every);
    put_uv(b, delay_us);
}

pub fn append_reset(b: &mut Vec<u8>, id: u64, code: u8) {
    b.push(F_RESET);
    put_uv(b, id);
    b.push(code);
}

/// `[0x00 uvarint(len) reports]` in front of a packet, or `b` if empty.
pub fn report_part(b: Vec<u8>, reports: &[u8]) -> Vec<u8> {
    if reports.is_empty() {
        return b;
    }
    let mut out = Vec::with_capacity(1 + 10 + reports.len() + b.len());
    out.push(0);
    put_uv(&mut out, reports.len() as u64);
    out.extend_from_slice(reports);
    out.extend_from_slice(&b);
    out
}

/// A packet without its report part.
pub fn own_part(p: &[u8]) -> Vec<u8> {
    if p.is_empty() || p[0] != 0 {
        return p.to_vec();
    }
    match uvarint(&p[1..]) {
        Some((n, l)) if n <= (p.len() - 1 - l) as u64 => p[1 + l + n as usize..].to_vec(),
        _ => Vec::new(),
    }
}

pub fn is_report(typ: u8) -> bool {
    matches!(typ, F_TALLY | F_SEEN | F_GONE)
}

/// Parse one packet: (pn, below, frames). pn == 0 means reports alone.
pub fn parse_packet(p: &[u8]) -> Result<(u64, u64, Vec<Frame>), &'static str> {
    let mut r = Reader::new(p);
    let mut out: Vec<Frame> = Vec::with_capacity(4);
    if !p.is_empty() && p[0] == 0 {
        r.byte();
        let n = r.uv() as usize;
        if r.err || n > r.b.len() {
            return Err("short");
        }
        out = parse_frames(&mut Reader::new(&r.b[..n]), out, true)?;
        r.b = &r.b[n..];
        if r.b.is_empty() {
            return Ok((0, 0, out));
        }
    }
    let pn = r.uv();
    let below = r.uv();
    if r.err || pn == 0 {
        return Err("short");
    }
    out = parse_frames(&mut r, out, false)?;
    Ok((pn, below, out))
}

pub fn parse_frames(r: &mut Reader, mut out: Vec<Frame>, reports: bool) -> Result<Vec<Frame>, &'static str> {
    while !r.b.is_empty() && !r.err {
        let mut f = Frame {
            typ: r.byte(),
            ..Default::default()
        };
        if is_report(f.typ) != reports {
            return Err("frame in the wrong part of its packet");
        }
        match f.typ {
            F_STREAM => {
                let flags = r.byte();
                f.fin = flags & FLAG_FIN != 0;
                f.id = r.uv();
                f.off = r.uv();
                let n = r.uv() as usize;
                if n > r.b.len() {
                    return Err("short");
                }
                f.data = r.bytes(n);
            }
            F_MAXDATA | F_WINDOWS => {
                f.id = r.uv();
                f.max = r.uv();
            }
            F_RESET => {
                f.id = r.uv();
                f.code = r.byte();
            }
            F_OPEN => {
                f.id = r.uv();
                let n = r.byte() as usize;
                f.addr = String::from_utf8_lossy(&r.bytes(n)).into_owned();
            }
            F_PING | F_GONE => {}
            F_TALLY => match super::tally::read_tally(r) {
                Some(t) => f.tally = Some(t),
                None => return Err("short"),
            },
            F_SEEN => {
                f.off = r.uv();
                f.max = r.uv();
                if f.off > f.max {
                    return Err("short");
                }
            }
            F_ACKFREQ => {
                f.id = r.uv();
                f.max = r.uv();
                f.off = r.uv();
            }
            F_DATAGRAM => {
                f.id = r.uv();
                let n = r.uv() as usize;
                if n > r.b.len() {
                    r.err = true;
                    break;
                }
                f.data = r.bytes(n);
            }
            F_MEMBER => {
                f.id = r.uv();
                f.off = r.uv();
            }
            F_REPAIR => {
                f.off = r.uv();
                f.max = r.uv();
                f.id = r.uv();
                let sb = r.bytes(4);
                if sb.len() == 4 {
                    f.seed = u32::from_be_bytes([sb[0], sb[1], sb[2], sb[3]]);
                }
                let n = r.uv().min(1 << 16) as usize;
                f.data = r.bytes(n);
            }
            _ => return Err("unknown frame type"),
        }
        if r.err {
            return Err("short");
        }
        out.push(f);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::tally::{arrivals_test, Tally};

    #[test]
    fn packet_roundtrip() {
        let mut reports = Vec::new();
        crate::stream::tally::append_tally(
            &mut reports,
            &Tally {
                largest: 10,
                delay: 3,
                settled: 8,
                next: 9,
                missing: 2,
                bytes: 300,
                ahead: 50,
                stripes: vec![crate::stream::tally::HeldStripe {
                    first: 4,
                    whole: false,
                    packets: 3,
                    repairs: 1,
                }],
                more: true,
            },
        );
        append_seen(&mut reports, 1, 50);
        let mut body = Vec::new();
        put_uv(&mut body, 5);
        put_uv(&mut body, 2);
        append_stream(&mut body, 1, 0, b"hello", true);
        append_open(&mut body, 3, "example.com:443");
        append_max_data(&mut body, 3, 1000);
        append_reset(&mut body, 1, 1);
        append_windows(&mut body, 1 << 20, 4 << 20);
        append_ack_freq(&mut body, 1, 8, 2000);
        body.push(F_PING);
        append_datagram(&mut body, 3, b"dg");
        append_member(&mut body, 2, 5);
        append_repair(&mut body, 7, 9, 5, 42, b"xyz");
        let pkt = report_part(body, &reports);
        let (pn, below, frames) = parse_packet(&pkt).unwrap();
        assert_eq!((pn, below), (5, 2));
        assert_eq!(frames.len(), 12);
        assert_eq!(frames[0].typ, F_TALLY);
        assert_eq!(frames[0].tally.as_ref().unwrap().largest, 10);
        assert_eq!(frames[0].tally.as_ref().unwrap().stripes[0].first, 4);
        assert_eq!(frames[1].typ, F_SEEN);
        assert_eq!((frames[1].off, frames[1].max), (1, 50));
        assert_eq!(frames[2].typ, F_STREAM);
        assert!(frames[2].fin);
        assert_eq!(frames[2].data, b"hello");
        assert_eq!(frames[3].addr, "example.com:443");
        assert_eq!(frames[4].max, 1000);
        assert_eq!(frames[5].code, 1);
        assert_eq!((frames[6].id, frames[6].max), (1 << 20, 4 << 20));
        assert_eq!((frames[7].max, frames[7].off), (8, 2000));
        assert_eq!(frames[8].typ, F_PING);
        assert_eq!(frames[9].data, b"dg");
        assert_eq!((frames[10].id, frames[10].off), (2, 5));
        assert_eq!((frames[11].seed, frames[11].data.as_slice()), (42, b"xyz".as_slice()));
        // reports alone
        let (pn0, _, rf) = parse_packet(&report_part(Vec::new(), &reports)).unwrap();
        assert_eq!(pn0, 0);
        assert_eq!(rf.len(), 2);
    }

    #[test]
    fn arrivals_roundtrip() {
        arrivals_test();
    }
}
