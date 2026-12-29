//! Inner (encrypted) wire format of tsubasa: one frame per data packet.
//! Port of `internal/frame/frame.go` (tsubasa 1.0.0-rc.3), layouts in
//! PROTOCOL.md section 5.  A frame is a type byte, its fields, then zero
//! padding to whatever length the sender wants.

use crate::crypto::Error as CryptoError;

pub const DATA_HDR: usize = 7;
pub const FRAG_HDR: usize = 13;

/// Wire protocol 2: the frame's type is in the low six bits of its first byte.
/// Bit 7 says fields follow the frame and its padding; bit 6 asks for a report.
pub const FLAG_FIELDS: u8 = 0x80;
pub const FLAG_WANT: u8 = 0x40;
pub const TYPE_BITS: u8 = 0x3f;

pub const FIELD_REPORT: u8 = 0x01;
pub const FIELD_SEEN: u8 = 0x02;
pub const FIELD_WANT_HOPS: u8 = 0x03;
pub const FIELD_HOPS: u8 = 0x04;
pub const FIELD_FEC: u8 = 0x10;
pub const FIELD_SHAPE: u8 = 0x11;
pub const FIELD_CARRY: u8 = 0x12;
pub const FIELD_PORTS: u8 = 0x13;
pub const FIELD_ADDRS4: u8 = 0x14;
pub const FIELD_ADDRS6: u8 = 0x15;
pub const FIELD_PLACE: u8 = 0x16;
pub const FIELD_EVERY: u8 = 0x17;
/// A report written short (PROTOCOL.md 3.8, CapBrief).
pub const FIELD_BRIEF: u8 = 0x05;
pub const FIELD_ACK_LEN: usize = 37;
pub const FIELD_BRIEF_LEN: usize = 17;
pub const FIELD_CAME_LEN: usize = 16;

/// The number nearest to `by` whose last `bits` are those of `low`.
pub fn near(by: u64, low: u64, bits: u32) -> u64 {
    let half = 1u64 << (bits - 1);
    by.wrapping_sub(half)
        .wrapping_add(low.wrapping_sub(by).wrapping_add(half) & ((1u64 << bits) - 1))
}
pub const FIELD_HOP_LEN: usize = 13;
const ACK_LEN: usize = 38;
const STATUS_LEN: usize = 14;
const FEC_CFG_LEN: usize = 5;
const FEC_CFG_FLAGS_LEN: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// No frame: a datagram that carries only fields.
    None,
    Data {
        seq: u32,
        data: Vec<u8>,
        short: bool,
    },
    Frag {
        msg_id: u16,
        seq: u32,
        off: u16,
        total: u16,
        data: Vec<u8>,
    },
    Keepalive {
        kind: Option<u8>,
        data: Vec<u8>,
    },
    ProbeReq {
        round: u32,
        specs: Vec<(u16, u8)>,
    },
    Probe {
        round: u32,
        size: u16,
    },
    ShapeCfg {
        low: u16,
        high: u16,
        largest: u16,
    },
    FecData {
        generation: u32,
        index: u16,
        inner: Vec<u8>,
        short: bool,
    },
    FecRepair {
        generation: u32,
        k: u16,
        e: u16,
        seed: u32,
        coded: Vec<u8>,
        short: bool,
    },
    FecCfg {
        repairs: u16,
        loss: u16,
        flags: u8,
    },
    Ack {
        path: u8,
        counter: u64,
        packets: u64,
        bytes: u64,
        received_at: u64,
        held: u32,
    },
    Status {
        hop: u8,
        rtt_ms: u16,
        loss: u16,
        rate_kbps: u32,
        low: u16,
        high: u16,
    },
    Nack {
        items: Vec<(u32, u16, u8)>,
    },
    Kem {
        kind: u8,
        n: u8,
        index: u8,
        seed: u32,
        data: Vec<u8>,
    },
    Stream {
        token: u32,
        data: Vec<u8>,
        short: bool,
    },
    Ports {
        ask: bool,
        carry: u8,
        ports: Vec<u16>,
    },
    Unknown(u8),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("short frame")]
    Short,
    #[error("frame bounds")]
    Bounds,
}

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

impl Frame {
    pub fn parse(plain: &[u8]) -> Result<Frame, FrameError> {
        if plain.is_empty() {
            return Err(FrameError::Short);
        }
        match plain[0] & TYPE_BITS {
            0x00 => Ok(Frame::None),
            0x01 => {
                if plain.len() < DATA_HDR {
                    return Err(FrameError::Short);
                }
                let n = be16(plain, 1) as usize;
                if DATA_HDR + n > plain.len() {
                    return Err(FrameError::Bounds);
                }
                Ok(Frame::Data {
                    seq: be32(plain, 3),
                    data: plain[DATA_HDR..DATA_HDR + n].to_vec(),
                    short: false,
                })
            }
            0x02 => {
                if plain.len() < FRAG_HDR {
                    return Err(FrameError::Short);
                }
                let msg_id = be16(plain, 1);
                let seq = be32(plain, 3);
                let off = be16(plain, 7);
                let total = be16(plain, 9);
                let n = be16(plain, 11) as usize;
                if FRAG_HDR + n > plain.len() || off as usize + n > total as usize {
                    return Err(FrameError::Bounds);
                }
                Ok(Frame::Frag {
                    msg_id,
                    seq,
                    off,
                    total,
                    data: plain[FRAG_HDR..FRAG_HDR + n].to_vec(),
                })
            }
            0x03 => {
                // KeepMoved: type | 1 | sid u32 ; KeepInPlace: type | 2 | n u16 | datagram[n]
                let (kind, data) = if plain.len() >= 6 && plain[1] == 1 {
                    (Some(1u8), plain[2..6].to_vec())
                } else if plain.len() >= 4 && plain[1] == 2 {
                    let n = be16(plain, 2) as usize;
                    if 4 + n <= plain.len() {
                        (Some(2u8), plain[4..4 + n].to_vec())
                    } else {
                        (None, Vec::new())
                    }
                } else {
                    (None, Vec::new())
                };
                Ok(Frame::Keepalive { kind, data })
            }
            0x04 => {
                if plain.len() < 6 {
                    return Err(FrameError::Short);
                }
                let round = be32(plain, 1);
                let n = plain[5] as usize;
                if 6 + 3 * n > plain.len() {
                    return Err(FrameError::Bounds);
                }
                let mut specs = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 6 + 3 * i;
                    specs.push((be16(plain, off), plain[off + 2]));
                }
                Ok(Frame::ProbeReq { round, specs })
            }
            0x05 => {
                if plain.len() < 7 {
                    return Err(FrameError::Short);
                }
                Ok(Frame::Probe {
                    round: be32(plain, 1),
                    size: be16(plain, 5),
                })
            }
            0x06 => {
                if plain.len() < 7 {
                    return Err(FrameError::Short);
                }
                Ok(Frame::ShapeCfg {
                    low: be16(plain, 1),
                    high: be16(plain, 3),
                    largest: be16(plain, 5),
                })
            }
            0x07 => {
                if plain.len() < 7 {
                    return Err(FrameError::Short);
                }
                Ok(Frame::FecData {
                    generation: be32(plain, 1),
                    index: be16(plain, 5),
                    inner: plain[7..].to_vec(),
                    short: false,
                })
            }
            0x08 => {
                if plain.len() < 13 {
                    return Err(FrameError::Short);
                }
                let e = be16(plain, 7) as usize;
                if 13 + e > plain.len() {
                    return Err(FrameError::Bounds);
                }
                Ok(Frame::FecRepair {
                    generation: be32(plain, 1),
                    k: be16(plain, 5),
                    e: be16(plain, 7),
                    seed: be32(plain, 9),
                    coded: plain[13..13 + e].to_vec(),
                    short: false,
                })
            }
            0x09 => {
                if plain.len() < FEC_CFG_LEN {
                    return Err(FrameError::Short);
                }
                Ok(Frame::FecCfg {
                    repairs: be16(plain, 1),
                    loss: be16(plain, 3),
                    flags: if plain.len() >= FEC_CFG_FLAGS_LEN {
                        plain[5]
                    } else {
                        0
                    },
                })
            }
            0x0a => {
                if plain.len() < ACK_LEN {
                    return Err(FrameError::Short);
                }
                Ok(Frame::Ack {
                    path: plain[1],
                    counter: be64(plain, 2),
                    packets: be64(plain, 10),
                    bytes: be64(plain, 18),
                    received_at: be64(plain, 26),
                    held: be32(plain, 34),
                })
            }
            0x0b => {
                if plain.len() < STATUS_LEN {
                    return Err(FrameError::Short);
                }
                Ok(Frame::Status {
                    hop: plain[1],
                    rtt_ms: be16(plain, 2),
                    loss: be16(plain, 4),
                    rate_kbps: be32(plain, 6),
                    low: be16(plain, 10),
                    high: be16(plain, 12),
                })
            }
            0x0c => Ok(Frame::Unknown(0x0c)), // FECDATAR: parsed by the FEC layer
            0x0d => {
                if plain.len() < 2 {
                    return Err(FrameError::Short);
                }
                let n = plain[1] as usize;
                if 2 + 7 * n > plain.len() {
                    return Err(FrameError::Bounds);
                }
                let mut items = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 2 + 7 * i;
                    items.push((be32(plain, off), be16(plain, off + 4), plain[off + 6]));
                }
                Ok(Frame::Nack { items })
            }
            0x0e => {
                if plain.len() < 9 {
                    return Err(FrameError::Short);
                }
                let n = plain[8] as usize;
                if 9 + n > plain.len() {
                    return Err(FrameError::Bounds);
                }
                Ok(Frame::Kem {
                    kind: plain[1],
                    n: plain[2],
                    index: plain[3],
                    seed: be32(plain, 4),
                    data: plain[9..9 + n].to_vec(),
                })
            }
            0x0f => {
                if plain.len() < 7 {
                    return Err(FrameError::Short);
                }
                let n = be16(plain, 1) as usize;
                if 7 + n > plain.len() {
                    return Err(FrameError::Bounds);
                }
                Ok(Frame::Stream {
                    token: be32(plain, 3),
                    data: plain[7..7 + n].to_vec(),
                    short: false,
                })
            }
            // Short forms, to a peer that announced CAP_312 (PROTOCOL.md 5.11).
            0x13 => {
                if plain.len() < 2 {
                    return Err(FrameError::Short);
                }
                Ok(Frame::Stream {
                    token: plain[1] as u32,
                    data: plain[2..].to_vec(),
                    short: true,
                })
            }
            0x14 => {
                if plain.len() < 4 {
                    return Err(FrameError::Short);
                }
                Ok(Frame::Data {
                    seq: (plain[1] as u32) << 16 | (plain[2] as u32) << 8 | plain[3] as u32,
                    data: plain[4..].to_vec(),
                    short: true,
                })
            }
            0x15 => {
                if plain.len() < 4 {
                    return Err(FrameError::Short);
                }
                Ok(Frame::FecData {
                    generation: be16(plain, 1) as u32,
                    index: plain[3] as u16,
                    inner: plain[4..].to_vec(),
                    short: true,
                })
            }
            0x16 => {
                if plain.len() < 5 {
                    return Err(FrameError::Short);
                }
                Ok(Frame::FecRepair {
                    generation: be16(plain, 1) as u32,
                    k: plain[3] as u16 + 1,
                    e: (plain.len() - 5) as u16,
                    seed: 0,
                    coded: plain[5..].to_vec(),
                    short: true,
                })
            }
            0x10 => {
                if plain.len() < 3 {
                    return Err(FrameError::Short);
                }
                let n = plain[1] as usize;
                if n == 0 {
                    return Ok(Frame::Ports {
                        ask: true,
                        carry: plain[2],
                        ports: Vec::new(),
                    });
                }
                if n > 64 || 2 + 2 * n > plain.len() {
                    return Err(FrameError::Bounds);
                }
                let mut ports = Vec::with_capacity(n);
                for i in 0..n {
                    ports.push(be16(plain, 2 + 2 * i));
                }
                Ok(Frame::Ports {
                    ask: false,
                    carry: 0,
                    ports,
                })
            }
            t => Ok(Frame::Unknown(t)),
        }
    }
}

/// Split a version-2 plaintext into the frame (with its padding), the fields
/// behind it, and the "report now" bit. The frame slice keeps its first byte's
/// flags; `Frame::parse` masks them off.
pub fn split_plain(plain: &[u8]) -> Result<(&[u8], &[u8], bool), FrameError> {
    if plain.is_empty() {
        return Err(FrameError::Short);
    }
    let first = plain[0];
    let want = first & FLAG_WANT != 0;
    if first & FLAG_FIELDS == 0 {
        return Ok((plain, &[], want));
    }
    if plain.len() < 3 {
        return Err(FrameError::Short);
    }
    let n = be16(plain, plain.len() - 2) as usize;
    if n > plain.len() - 3 {
        return Err(FrameError::Bounds);
    }
    let end = plain.len() - 2;
    Ok((&plain[..end - n], &plain[end - n..end], want))
}

/// Put fields behind a frame, setting the flags in its first byte.
pub fn join_fields(body: &[u8], fields: &[u8], want: bool) -> Vec<u8> {
    if fields.is_empty() && !want {
        return body.to_vec();
    }
    let mut out = Vec::with_capacity(body.len() + fields.len() + 2);
    out.extend_from_slice(body);
    out.extend_from_slice(fields);
    out.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    out[0] |= FLAG_FIELDS;
    if want {
        out[0] |= FLAG_WANT;
    }
    out
}

/// Append one field: tag, length, value. A value of more than 255 bytes is
/// not one.
pub fn append_field(b: &mut Vec<u8>, tag: u8, value: &[u8]) {
    debug_assert!(value.len() <= 255);
    b.push(tag);
    b.push(value.len() as u8);
    b.extend_from_slice(value);
}

/// Iterate fields as (tag, value).
pub struct FieldIter<'a> {
    b: &'a [u8],
}

impl<'a> FieldIter<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        FieldIter { b }
    }
}

impl<'a> Iterator for FieldIter<'a> {
    type Item = (u8, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        if self.b.len() < 2 {
            return None;
        }
        let n = self.b[1] as usize;
        if self.b.len() < 2 + n {
            return None;
        }
        let tag = self.b[0];
        let value = &self.b[2..2 + n];
        self.b = &self.b[2 + n..];
        Some((tag, value))
    }
}

/// The value of one report field.
pub fn build_field_report(
    path: u8,
    counter: u64,
    packets: u64,
    bytes: u64,
    received_at: u64,
    held: u32,
    came: Option<[u64; 2]>,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(FIELD_ACK_LEN + FIELD_CAME_LEN + 2);
    v.push(FIELD_REPORT);
    let len = if came.is_some() {
        FIELD_ACK_LEN + FIELD_CAME_LEN
    } else {
        FIELD_ACK_LEN
    };
    v.push(len as u8);
    v.push(path);
    v.extend_from_slice(&counter.to_be_bytes());
    v.extend_from_slice(&packets.to_be_bytes());
    v.extend_from_slice(&bytes.to_be_bytes());
    v.extend_from_slice(&received_at.to_be_bytes());
    v.extend_from_slice(&held.to_be_bytes());
    if let Some(c) = came {
        if c != [0u64; 2] {
            v.extend_from_slice(&c[0].to_be_bytes());
            v.extend_from_slice(&c[1].to_be_bytes());
        } else {
            v[1] = FIELD_ACK_LEN as u8;
        }
    }
    v
}

/// A keepalive that asks for a report (flag bit 6).
pub fn build_keepalive_want(pad_to: usize) -> Vec<u8> {
    let mut v = build_keepalive(pad_to);
    v[0] |= FLAG_WANT;
    v
}

/// Encode one DATA frame, zero-padded to at least `pad_to` bytes.
pub fn build_data(data: &[u8], seq: u32, pad_to: usize) -> Result<Vec<u8>, FrameError> {
    if data.len() > 0xffff {
        return Err(FrameError::Bounds);
    }
    let need = DATA_HDR + data.len();
    let len = pad_to.max(need);
    let mut b = vec![0u8; len];
    b[0] = 0x01;
    b[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
    b[3..7].copy_from_slice(&seq.to_be_bytes());
    b[DATA_HDR..need].copy_from_slice(data);
    Ok(b)
}

/// Encode one STREAM frame: a stream-layer packet under its token, zero-padded
/// to at least `pad_to` bytes.
pub fn build_stream(token: u32, data: &[u8], pad_to: usize) -> Result<Vec<u8>, FrameError> {
    if data.len() > 0xffff {
        return Err(FrameError::Bounds);
    }
    let need = 7 + data.len();
    let len = pad_to.max(need);
    let mut b = vec![0u8; len];
    b[0] = 0x0f;
    b[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
    b[3..7].copy_from_slice(&token.to_be_bytes());
    b[7..need].copy_from_slice(data);
    Ok(b)
}

pub fn build_keepalive(pad_to: usize) -> Vec<u8> {
    vec![0x03; 1].into_iter().chain(std::iter::repeat(0).take(pad_to.saturating_sub(1))).collect()
}

/// Encode one ACK frame: one path's receipt report (type 0x0A).
pub fn build_ack(
    path: u8,
    counter: u64,
    packets: u64,
    bytes: u64,
    received_at: u64,
    held: u32,
    pad_to: usize,
) -> Vec<u8> {
    let len = pad_to.max(ACK_LEN);
    let mut b = vec![0u8; len];
    b[0] = 0x0a;
    b[1] = path;
    b[2..10].copy_from_slice(&counter.to_be_bytes());
    b[10..18].copy_from_slice(&packets.to_be_bytes());
    b[18..26].copy_from_slice(&bytes.to_be_bytes());
    b[26..34].copy_from_slice(&received_at.to_be_bytes());
    b[34..38].copy_from_slice(&held.to_be_bytes());
    b
}

/// Encode one FRAG frame.
pub fn build_frag(
    msg_id: u16,
    seq: u32,
    off: u16,
    total: u16,
    data: &[u8],
    pad_to: usize,
) -> Result<Vec<u8>, FrameError> {
    if data.len() > 0xffff || off as usize + data.len() > total as usize {
        return Err(FrameError::Bounds);
    }
    let need = FRAG_HDR + data.len();
    let len = pad_to.max(need);
    let mut b = vec![0u8; len];
    b[0] = 0x02;
    b[1..3].copy_from_slice(&msg_id.to_be_bytes());
    b[3..7].copy_from_slice(&seq.to_be_bytes());
    b[7..9].copy_from_slice(&off.to_be_bytes());
    b[9..11].copy_from_slice(&total.to_be_bytes());
    b[11..13].copy_from_slice(&(data.len() as u16).to_be_bytes());
    b[FRAG_HDR..need].copy_from_slice(data);
    Ok(b)
}

impl From<FrameError> for CryptoError {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Short => CryptoError::Short,
            FrameError::Bounds => CryptoError::Malformed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_roundtrip() {
        let f = build_data(b"hello", 7, 32).unwrap();
        assert_eq!(f.len(), 32);
        match Frame::parse(&f).unwrap() {
            Frame::Data { seq, data, .. } => {
                assert_eq!(seq, 7);
                assert_eq!(data, b"hello");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn keepalive_parses() {
        let f = build_keepalive(16);
        assert_eq!(Frame::parse(&f).unwrap(), Frame::Keepalive { kind: None, data: vec![] });
    }
}

#[cfg(test)]
mod stream_frame_tests {
    use super::*;

    #[test]
    fn stream_frame_roundtrip() {
        let f = build_stream(0x1234abcd, b"hello stream", 0).unwrap();
        assert_eq!(f.len(), 7 + 12);
        match Frame::parse(&f).unwrap() {
            Frame::Stream { token, data, .. } => {
                assert_eq!(token, 0x1234abcd);
                assert_eq!(data, b"hello stream");
            }
            other => panic!("{other:?}"),
        }
        let padded = build_stream(7, b"x", 100).unwrap();
        assert_eq!(padded.len(), 100);
    }

    #[test]
    fn short_forms_parse() {
        // 5.11: the four the most datagrams are, without the lengths the
        // peer knows.
        match Frame::parse(b"\x13\x2ahello").unwrap() {
            Frame::Stream { token, data, short } => {
                assert_eq!(token, 0x2a);
                assert_eq!(data, b"hello");
                assert!(short);
            }
            other => panic!("{other:?}"),
        }
        match Frame::parse(b"\x14\x01\x02\x03data").unwrap() {
            Frame::Data { seq, data, short } => {
                assert_eq!(seq, 0x010203);
                assert_eq!(data, b"data");
                assert!(short);
            }
            other => panic!("{other:?}"),
        }
        match Frame::parse(b"\x15\x00\x21\x07inner").unwrap() {
            Frame::FecData { generation, index, inner, short } => {
                assert_eq!(generation, 0x21);
                assert_eq!(index, 7);
                assert_eq!(inner, b"inner");
                assert!(short);
            }
            other => panic!("{other:?}"),
        }
        match Frame::parse(b"\x16\x00\x02\x04\x05codedbytes").unwrap() {
            Frame::FecRepair { generation, k, e, coded, short, .. } => {
                assert_eq!(generation, 2);
                assert_eq!(k, 5);
                assert_eq!(e, 10);
                assert_eq!(coded, b"codedbytes");
                assert!(short);
            }
            other => panic!("{other:?}"),
        }
    }
}
