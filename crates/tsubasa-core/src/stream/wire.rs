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
// To a peer that announces Cap312 only (PROTOCOL.md 5.8, wire.go 313).
pub const F_BMEMBER: u8 = 0x10;
pub const F_BREPAIR: u8 = 0x11;
pub const F_AGAIN: u8 = 0x12;
pub const F_WAYS: u8 = 0x13;
pub const F_WREPAIR: u8 = 0x14;
pub const F_COPY: u8 = 0x15;
pub const F_LAST: u8 = 0x18;
pub const F_LREPAIR: u8 = 0x1C;
pub const LAST_TAIL: usize = 3;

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
    /// A stripe of datagrams, or of what goes beside a download (5.8).
    pub brief: bool,
    /// A repair of a stripe whose packets are coded whole (5.8).
    pub uncut: bool,
}

pub struct Reader<'a> {
    pub b: &'a [u8],
    pub err: bool,
    /// The packet's number: a LASTREPAIR says how far back its stripe begins.
    pub pn: u64,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, err: false, pn: 0 }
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
    matches!(typ, F_TALLY | F_SEEN | F_GONE | F_AGAIN | F_WAYS | F_COPY)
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
    r.pn = pn;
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
            F_PING | F_GONE | F_COPY => {}
            F_AGAIN => {
                f.id = r.uv();
            }
            F_WAYS => {
                let from = r.b.to_vec();
                let mut n = r.uv();
                while n > 0 && !r.err {
                    r.byte();
                    r.uv();
                    n -= 1;
                }
                f.data = from[..from.len() - r.b.len()].to_vec();
            }
            // A LAST is a STREAM whose MEMBER is its last three bytes (5.8).
            t if (t & 0xfc) == F_LAST => {
                f.fin = t & 0x01 != 0;
                f.typ = F_STREAM;
                f.id = r.uv();
                f.off = r.uv();
                if r.b.len() < LAST_TAIL {
                    return Err("short");
                }
                let n = r.b.len() - LAST_TAIL;
                f.data = r.bytes(n);
                let tail = r.bytes(LAST_TAIL);
                if r.err {
                    return Err("short");
                }
                let brief = t & 0x02 != 0;
                out.push(f);
                out.push(Frame {
                    typ: F_MEMBER,
                    brief,
                    id: tail[0] as u64,
                    off: ((tail[1] as u64) << 8 | tail[2] as u64),
                    ..Default::default()
                });
                continue;
            }

            // A LASTREPAIR is a REPAIR that says its stripe's first packet by
            // how far back it is, and which repair it is instead of a seed.
            t if (t & 0xfc) == F_LREPAIR => {
                f.brief = t & 0x02 != 0;
                f.uncut = t & 0x01 != 0;
                f.typ = F_REPAIR;
                let h = r.bytes(8);
                if h.len() == 8 {
                    let back = (h[0] as u64) << 16 | (h[1] as u64) << 8 | h[2] as u64;
                    f.off = r.pn - back.min(r.pn);
                    f.max = (h[3] as u64) << 8 | h[4] as u64;
                    f.id = h[5] as u64 + 1;
                    f.seed = super::fec::repair_seed(0, ((h[6] as u16) << 8 | h[7] as u16) as i32);
                    f.data = r.b.to_vec();
                    r.b = &r.b[..0];
                }
            }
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
            F_MEMBER | F_BMEMBER => {
                f.brief = f.typ == F_BMEMBER;
                f.typ = F_MEMBER;
                f.id = r.uv();
                f.off = r.uv();
            }
            F_REPAIR | F_BREPAIR | F_WREPAIR => {
                f.brief = f.typ == F_BREPAIR;
                f.uncut = f.typ == F_WREPAIR;
                f.typ = F_REPAIR;
                f.off = r.uv();
                f.max = r.uv();
                f.id = r.uv();
                if f.brief {
                    f.uncut = f.id & 1 != 0;
                    f.id >>= 1;
                }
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

    #[test]
    fn frames_312_parse() {
        // BMEMBER 0x10: as MEMBER, brief.
        let mut b = Vec::new();
        put_uv(&mut b, 1);
        put_uv(&mut b, 0);
        b.push(F_BMEMBER);
        put_uv(&mut b, 3);
        put_uv(&mut b, 44);
        let (_, _, fs) = parse_packet(&b).unwrap();
        assert_eq!((fs[0].typ, fs[0].brief, fs[0].id, fs[0].off), (F_MEMBER, true, 3, 44));

        // BREPAIR 0x11: 2k+uncut in the k spot, brief set; id becomes k.
        let mut b = Vec::new();
        put_uv(&mut b, 1);
        put_uv(&mut b, 0);
        b.extend_from_slice(&[F_BREPAIR]);
        put_uv(&mut b, 5);
        put_uv(&mut b, 9);
        put_uv(&mut b, (2 * 7) | 1);
        b.extend_from_slice(&42u32.to_be_bytes());
        put_uv(&mut b, 2);
        b.extend_from_slice(b"xy");
        let (_, _, fs) = parse_packet(&b).unwrap();
        assert_eq!((fs[0].typ, fs[0].brief, fs[0].uncut), (F_REPAIR, true, true));
        assert_eq!((fs[0].off, fs[0].max, fs[0].id, fs[0].seed), (5, 9, 7, 42));
        assert_eq!(fs[0].data, b"xy");

        // WREPAIR 0x14 and COPY 0x15 / AGAIN 0x12 / WAYS 0x13 in the report part.
        let mut reports = Vec::new();
        reports.push(F_AGAIN);
        put_uv(&mut reports, 250);
        reports.push(F_COPY);
        reports.push(F_WAYS);
        put_uv(&mut reports, 1);
        reports.push(2);
        put_uv(&mut reports, 99);
        let mut own = Vec::new();
        put_uv(&mut own, 2);
        put_uv(&mut own, 1);
        own.push(F_WREPAIR);
        put_uv(&mut own, 1);
        put_uv(&mut own, 2);
        put_uv(&mut own, 2);
        own.extend_from_slice(&7u32.to_be_bytes());
        put_uv(&mut own, 1);
        own.push(9);
        let pkt = report_part(own, &reports);
        let (pn, _, fs) = parse_packet(&pkt).unwrap();
        assert_eq!(pn, 2);
        assert_eq!(fs[0].typ, F_AGAIN);
        assert_eq!(fs[0].id, 250);
        assert_eq!(fs[1].typ, F_COPY);
        assert_eq!(fs[2].typ, F_WAYS);
        assert_eq!(fs[2].data, &[1, 2, 99][..]);
        assert_eq!((fs[3].typ, fs[3].uncut), (F_REPAIR, true));

        // LAST 0x18+flags: a STREAM whose last three bytes are its MEMBER.
        let mut b = Vec::new();
        put_uv(&mut b, 100);
        put_uv(&mut b, 1);
        b.extend_from_slice(&[F_LAST | 0x01, 5, 0]);
        b.extend_from_slice(b"abc");
        b.extend_from_slice(&[9, 0x01, 0x02]);
        let (pn, _, fs) = parse_packet(&b).unwrap();
        assert_eq!(pn, 100);
        assert_eq!((fs[0].typ, fs[0].fin, fs[0].data.as_slice()), (F_STREAM, true, &b"abc"[..]));
        assert_eq!((fs[1].typ, fs[1].id, fs[1].off, fs[1].brief), (F_MEMBER, 9, 0x0102, false));

        // LREPAIR 0x1C: how far back its stripe starts, which repair instead of seed.
        let mut b = Vec::new();
        put_uv(&mut b, 100);
        put_uv(&mut b, 1);
        b.push(F_LREPAIR | 0x01);
        b.extend_from_slice(&[0, 0, 10]); // back = 10
        b.extend_from_slice(&[0, 5]); // span = 5
        b.push(3); // k-1 = 3 -> k = 4
        b.extend_from_slice(&[0, 1]); // r = 1
        b.extend_from_slice(b"coded");
        let (_, _, fs) = parse_packet(&b).unwrap();
        assert_eq!((fs[0].typ, fs[0].uncut, fs[0].off, fs[0].max, fs[0].id), (F_REPAIR, true, 90, 5, 4));
        assert_eq!(fs[0].seed, super::super::fec::repair_seed(0, 1));
        assert_eq!(fs[0].data, b"coded");
    }
}
