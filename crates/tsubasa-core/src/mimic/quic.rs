//! QUIC v1 Initial-packet carrier (PROTOCOL.md 7, `internal/mimic/quicinitial.go`).
//!
//! RFC 9001 Initial keys from the Destination Connection ID, packet protection
//! with header protection, framing, and the client's Initial flight assembly.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;

const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QuicError {
    #[error("mimic: packet too short")]
    Short,
    #[error("mimic: not a QUIC version 1 packet of the expected type")]
    NotOurs,
    #[error("mimic: packet protection does not verify")]
    Protection,
    #[error("mimic: malformed or unexpected QUIC frame")]
    BadFrame,
    #[error("mimic: bad parameters")]
    Bad,
    #[error("mimic: wire protocol mismatch (node {peer_min}-{peer_max}, client {min}-{max})")]
    Version { peer_min: u8, peer_max: u8, min: u8, max: u8 },
}

pub struct InitialKeys {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

pub struct InitialSecrets {
    pub client: InitialKeys,
    pub server: InitialKeys,
}

pub fn derive_initial_secrets(dcid: &[u8]) -> Result<InitialSecrets, QuicError> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT_V1), dcid);
    let initial_secret: [u8; 32] = prk.into();
    Ok(InitialSecrets {
        client: initial_keys_for(&initial_secret, "client in")?,
        server: initial_keys_for(&initial_secret, "server in")?,
    })
}

fn expand_label(secret: &[u8], label: &str, length: usize) -> Result<Vec<u8>, QuicError> {
    let full = format!("tls13 {}", label);
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| QuicError::Bad)?;
    let mut out = vec![0u8; length];
    hk.expand(&info, &mut out).map_err(|_| QuicError::Bad)?;
    Ok(out)
}

fn initial_keys_for(initial_secret: &[u8], label: &str) -> Result<InitialKeys, QuicError> {
    let secret = expand_label(initial_secret, label, 32)?;
    let key = expand_label(&secret, "quic key", 16)?;
    let iv = expand_label(&secret, "quic iv", 12)?;
    let hp = expand_label(&secret, "quic hp", 16)?;
    let aead = Aes128Gcm::new_from_slice(&key).map_err(|_| QuicError::Bad)?;
    let hp = Aes128::new_from_slice(&hp).map_err(|_| QuicError::Bad)?;
    let mut iv_arr = [0u8; 12];
    iv_arr.copy_from_slice(&iv);
    Ok(InitialKeys {
        aead,
        iv: iv_arr,
        hp,
    })
}

fn block16(cipher: &Aes128, sample: &[u8]) -> [u8; 16] {
    let mut b = aes::Block::default();
    b.copy_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    out
}

impl InitialKeys {
    pub fn header_mask(&self, sample: &[u8]) -> [u8; 5] {
        let out = block16(&self.hp, sample);
        let mut mask = [0u8; 5];
        mask.copy_from_slice(&out[..5]);
        mask
    }

    pub fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        let pb = pn.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= pb[i];
        }
        n
    }

    pub fn seal(
        &self,
        hdr: &[u8],
        pn_len: usize,
        pn: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, QuicError> {
        if pn_len < 1 || pn_len > 4 || hdr.len() < 1 + pn_len {
            return Err(QuicError::Bad);
        }
        if pn_len + payload.len() + 16 < 4 + 16 {
            return Err(QuicError::Short);
        }
        let nonce = self.nonce(pn);
        let mut out = hdr.to_vec();
        let ct = self
            .aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: payload,
                    aad: hdr,
                },
            )
            .map_err(|_| QuicError::Protection)?;
        out.extend_from_slice(&ct);
        let pn_off = hdr.len() - pn_len;
        let mask = self.header_mask(&out[pn_off + 4..pn_off + 4 + 16]);
        if out[0] & 0x80 != 0 {
            out[0] ^= mask[0] & 0x0f;
        } else {
            out[0] ^= mask[0] & 0x1f;
        }
        for i in 0..pn_len {
            out[pn_off + i] ^= mask[1 + i];
        }
        Ok(out)
    }

    /// Open one packet. `pn_off` is where its packet number begins;
    /// `largest` is the largest number seen before (-1 for none).
    pub fn open(
        &self,
        pkt: &[u8],
        pn_off: usize,
        largest: i64,
    ) -> Result<(Vec<u8>, u64, Vec<u8>), QuicError> {
        if pn_off < 1 || pkt.len() < pn_off + 4 + 16 {
            return Err(QuicError::Short);
        }
        let mask = self.header_mask(&pkt[pn_off + 4..pn_off + 4 + 16]);
        let mut first = pkt[0];
        if first & 0x80 != 0 {
            first ^= mask[0] & 0x0f;
        } else {
            first ^= mask[0] & 0x1f;
        }
        let pn_len = (first & 0x03) as usize + 1;
        let mut hdr = pkt[..pn_off + pn_len].to_vec();
        hdr[0] = first;
        let mut truncated: u64 = 0;
        for i in 0..pn_len {
            hdr[pn_off + i] ^= mask[1 + i];
            truncated = truncated << 8 | hdr[pn_off + i] as u64;
        }
        let pn = decode_packet_number(largest, truncated, pn_len * 8);
        let nonce = self.nonce(pn);
        let payload = self
            .aead
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &pkt[pn_off + pn_len..],
                    aad: &hdr,
                },
            )
            .map_err(|_| QuicError::Protection)?;
        Ok((hdr, pn, payload))
    }
}

pub fn decode_packet_number(largest: i64, truncated: u64, bits: usize) -> u64 {
    let expected = (largest + 1) as u64;
    let win = 1u64 << bits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1u64 << 62) - win {
        return candidate + win;
    }
    if candidate > expected + hwin && candidate >= win {
        return candidate - win;
    }
    candidate
}

// ---- varints ---------------------------------------------------------------

pub fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    if b.is_empty() {
        return None;
    }
    let n = 1usize << (b[0] >> 6);
    if b.len() < n {
        return None;
    }
    let mut v = (b[0] & 0x3f) as u64;
    for i in 1..n {
        v = v << 8 | b[i] as u64;
    }
    Some((v, n))
}

pub fn append_varint(b: &mut Vec<u8>, v: u64, size: usize) {
    let size = if size == 0 {
        if v < 1 << 6 {
            1
        } else if v < 1 << 14 {
            2
        } else if v < 1 << 30 {
            4
        } else {
            8
        }
    } else {
        size
    };
    match size {
        1 => b.push(v as u8),
        2 => {
            b.push(0x40 | (v >> 8) as u8);
            b.push(v as u8);
        }
        4 => {
            b.push(0x80 | (v >> 24) as u8);
            b.push((v >> 16) as u8);
            b.push((v >> 8) as u8);
            b.push(v as u8);
        }
        _ => {
            b.push(0xc0 | (v >> 56) as u8);
            for s in [48, 40, 32, 24, 16, 8, 0] {
                b.push((v >> s) as u8);
            }
        }
    }
}

pub fn varint_len(v: u64) -> usize {
    if v < 1 << 6 {
        1
    } else if v < 1 << 14 {
        2
    } else if v < 1 << 30 {
        4
    } else {
        8
    }
}

// ---- frames ----------------------------------------------------------------

pub const FRAME_PADDING: u64 = 0x00;
pub const FRAME_PING: u64 = 0x01;
pub const FRAME_ACK: u64 = 0x02;
pub const FRAME_ACK_ECN: u64 = 0x03;
pub const FRAME_CRYPTO: u64 = 0x06;
pub const FRAME_CONNECTION_CLOSE: u64 = 0x1c;

#[derive(Debug, Clone)]
pub enum QuicFrame {
    Padding(usize),
    Ping,
    Ack,
    Crypto { offset: u64, data: Vec<u8> },
    ConnectionClose,
}

pub fn parse_frames(p: &[u8]) -> Result<Vec<QuicFrame>, QuicError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let varint = |p: &[u8], i: &mut usize| -> Option<u64> {
        let (v, n) = read_varint(&p[*i..])?;
        *i += n;
        Some(v)
    };
    while i < p.len() {
        let t = varint(p, &mut i).ok_or(QuicError::BadFrame)?;
        match t {
            FRAME_PADDING => {
                while i < p.len() && p[i] == 0 {
                    i += 1;
                }
                out.push(QuicFrame::Padding(0));
            }
            FRAME_PING => out.push(QuicFrame::Ping),
            FRAME_ACK | FRAME_ACK_ECN => {
                let _largest = varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                let _delay = varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                let count = varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                if count > p.len() as u64 {
                    return Err(QuicError::BadFrame);
                }
                let _first = varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                for _ in 0..count {
                    varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                    varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                }
                if t == FRAME_ACK_ECN {
                    for _ in 0..3 {
                        varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                    }
                }
                out.push(QuicFrame::Ack);
            }
            FRAME_CRYPTO => {
                let offset = varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                let length = varint(p, &mut i).ok_or(QuicError::BadFrame)? as usize;
                if length > p.len() - i {
                    return Err(QuicError::BadFrame);
                }
                out.push(QuicFrame::Crypto {
                    offset,
                    data: p[i..i + length].to_vec(),
                });
                i += length;
            }
            FRAME_CONNECTION_CLOSE => {
                varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                varint(p, &mut i).ok_or(QuicError::BadFrame)?;
                let length = varint(p, &mut i).ok_or(QuicError::BadFrame)? as usize;
                if length > p.len() - i {
                    return Err(QuicError::BadFrame);
                }
                i += length;
                out.push(QuicFrame::ConnectionClose);
            }
            _ => return Err(QuicError::BadFrame),
        }
    }
    Ok(out)
}

pub fn append_crypto_frame(
    b: &mut Vec<u8>,
    off: u64,
    data: &[u8],
    off_size: usize,
    len_size: usize,
) {
    b.push(FRAME_CRYPTO as u8);
    append_varint(b, off, off_size);
    append_varint(b, data.len() as u64, len_size);
    b.extend_from_slice(data);
}

/// The CRYPTO stream: parts may arrive out of order.
#[derive(Default)]
pub struct CryptoStream {
    parts: Vec<(u64, Vec<u8>)>,
}

pub const MAX_CRYPTO_STREAM: usize = 64 << 10;

impl CryptoStream {
    pub fn add(&mut self, off: u64, data: &[u8]) -> bool {
        if off > MAX_CRYPTO_STREAM as u64 || data.len() as u64 > MAX_CRYPTO_STREAM as u64 - off {
            return false;
        }
        self.parts.push((off, data.to_vec()));
        true
    }

    pub fn contiguous(&self) -> Vec<u8> {
        let mut parts: Vec<&(u64, Vec<u8>)> = self.parts.iter().collect();
        parts.sort_by_key(|p| p.0);
        let mut out: Vec<u8> = Vec::new();
        for (off, data) in parts {
            if *off > out.len() as u64 {
                break;
            }
            let end = *off + data.len() as u64;
            if end > out.len() as u64 {
                let from = out.len() as u64 - *off;
                out.extend_from_slice(&data[from as usize..]);
            }
        }
        out
    }
}

// ---- headers and flight assembly -------------------------------------------

#[derive(Debug)]
pub struct InitialHeader {
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub pn_offset: usize,
    pub end: usize,
}

pub fn parse_initial_header(b: &[u8]) -> Result<InitialHeader, QuicError> {
    if b.len() < 7 {
        return Err(QuicError::Short);
    }
    if b[0] & 0xf0 != 0xc0 || u32::from_be_bytes(b[1..5].try_into().unwrap()) != 1 {
        return Err(QuicError::NotOurs);
    }
    let mut p = 5usize;
    if b[p] > 20 {
        return Err(QuicError::NotOurs);
    }
    let dl = b[p] as usize;
    p += 1;
    if p + dl > b.len() {
        return Err(QuicError::Short);
    }
    let dcid = b[p..p + dl].to_vec();
    p += dl;
    if p >= b.len() || b[p] > 20 {
        return Err(QuicError::Short);
    }
    let sl = b[p] as usize;
    p += 1;
    if p + sl > b.len() {
        return Err(QuicError::Short);
    }
    let scid = b[p..p + sl].to_vec();
    p += sl;
    let (tok_len, n) = read_varint(&b[p..]).ok_or(QuicError::Short)?;
    if tok_len > b.len() as u64 {
        return Err(QuicError::Short);
    }
    p += n;
    if p + tok_len as usize > b.len() {
        return Err(QuicError::Short);
    }
    p += tok_len as usize;
    let (length, n) = read_varint(&b[p..]).ok_or(QuicError::Short)?;
    if length > b.len() as u64 {
        return Err(QuicError::Short);
    }
    p += n;
    let end = p + length as usize;
    if end > b.len() || length < 4 + 16 {
        return Err(QuicError::Short);
    }
    Ok(InitialHeader {
        dcid,
        scid,
        pn_offset: p,
        end,
    })
}

fn initial_header_overhead(dcid: &[u8], scid: &[u8]) -> usize {
    1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2 + 1
}

pub(crate) fn build_initial_header(dcid: &[u8], scid: &[u8], payload_len: usize, pn: u64) -> Vec<u8> {
    let mut h = vec![0xc0u8];
    h.extend_from_slice(&[0, 0, 0, 1]);
    h.push(dcid.len() as u8);
    h.extend_from_slice(dcid);
    h.push(scid.len() as u8);
    h.extend_from_slice(scid);
    h.push(0); // token length 0
    append_varint(&mut h, payload_len as u64, 2);
    h.push(pn as u8);
    h
}

pub struct FlightParams<'a> {
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub datagram_size: usize,
    pub first_packet: u64,
}

const CHAFF_RESERVE: usize = 64;

fn chaff_share(room: usize) -> usize {
    room.saturating_sub(CHAFF_RESERVE)
}

fn chaff_payload<R: Rng>(rng: &mut R, piece: &[u8], off: usize, room: usize) -> Vec<u8> {
    use rand::seq::SliceRandom;
    let share = chaff_share(room);
    let piece = if piece.len() > share {
        &piece[..share]
    } else {
        piece
    };
    let n_frames = std::cmp::min(3 + rng.gen_range(0..8usize), piece.len());
    let n_pings = 2 + rng.gen_range(0..7usize);
    let mut cuts: Vec<usize> = Vec::new();
    while cuts.len() < n_frames.saturating_sub(1) && piece.len() > 1 {
        let c = 1 + rng.gen_range(0..piece.len() - 1);
        if !cuts.contains(&c) {
            cuts.push(c);
        }
    }
    cuts.sort_unstable();
    let mut at = vec![0usize];
    at.extend_from_slice(&cuts);
    at.push(piece.len());
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut used = 0usize;
    for i in 0..at.len() - 1 {
        if at[i] == at[i + 1] {
            continue;
        }
        let mut f = Vec::new();
        append_crypto_frame(&mut f, (off + at[i]) as u64, &piece[at[i]..at[i + 1]], 0, 2);
        used += f.len();
        frames.push(f);
    }
    for _ in 0..n_pings {
        frames.push(vec![FRAME_PING as u8]);
        used += 1;
    }
    frames.shuffle(rng);
    let mut payload = Vec::with_capacity(room);
    let mut pad_left = room.saturating_sub(used);
    for (i, f) in frames.iter().enumerate() {
        if pad_left > 0 && i > 0 && rng.gen_range(0..2) == 0 {
            let run = rng.gen_range(0..=pad_left);
            payload.extend(std::iter::repeat(0u8).take(run));
            pad_left -= run;
        }
        payload.extend_from_slice(f);
    }
    payload.extend(std::iter::repeat(0u8).take(pad_left));
    payload
}

/// Assemble the client's Initial flight carrying `stream` (a ClientHello).
pub fn assemble_client_initial<R: Rng>(
    keys: &InitialKeys,
    stream: &[u8],
    p: &FlightParams,
    mut rng: Option<&mut R>,
) -> Result<Vec<Vec<u8>>, QuicError> {
    if p.datagram_size < 1200 {
        return Err(QuicError::Bad);
    }
    if p.dcid.len() > 20 || p.scid.len() > 20 || stream.len() > MAX_CRYPTO_STREAM {
        return Err(QuicError::Bad);
    }
    let overhead = initial_header_overhead(p.dcid, p.scid);
    let room = p.datagram_size
        .checked_sub(overhead + 16)
        .ok_or(QuicError::Bad)?;
    if room < 64 {
        return Err(QuicError::Bad);
    }
    let max_datagrams = stream.len() / (room - 16) + 2;
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut pn = p.first_packet;
    let mut first = true;
    while first || off < stream.len() {
        first = false;
        if out.len() >= max_datagrams {
            return Err(QuicError::Bad);
        }
        let mut frames: Vec<u8> = Vec::new();
        match rng.as_deref_mut() {
            Some(rng) => {
                let take = std::cmp::min(chaff_share(room), stream.len() - off);
                let piece = &stream[off..off + take];
                frames.extend_from_slice(&chaff_payload(rng, piece, off, room));
                off += take;
            }
            None => {
                let crypto_hdr = 1 + varint_len(off as u64) + 2;
                let mut take = room.saturating_sub(frames.len() + crypto_hdr);
                if take > stream.len() - off {
                    take = stream.len() - off;
                }
                if take > 0 {
                    append_crypto_frame(&mut frames, off as u64, &stream[off..off + take], 0, 2);
                    off += take;
                }
                let pad = room - frames.len();
                frames.extend(std::iter::repeat(0u8).take(pad));
            }
        }
        let hdr = build_initial_header(
            p.dcid,
            p.scid,
            1 + frames.len() + 16,
            pn,
        );
        let pkt = keys.seal(&hdr, 1, pn, &frames)?;
        if pkt.len() != p.datagram_size {
            return Err(QuicError::Bad);
        }
        out.push(pkt);
        pn += 1;
    }
    Ok(out)
}

/// Open a series of Initial datagrams (using one direction's keys) and return
/// the contiguous CRYPTO stream.
pub fn open_initial(
    datagrams: &[Vec<u8>],
    dcid: Option<&[u8]>,
    use_client: bool,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, u64), QuicError> {
    let mut cs = CryptoStream::default();
    let mut keys: Option<InitialKeys> = None;
    let mut hdr_dcid = Vec::new();
    let mut hdr_scid = Vec::new();
    let mut largest: i64 = -1;
    for d in datagrams {
        let mut off = 0usize;
        while off < d.len() {
            let h = parse_initial_header(&d[off..])?;
            if keys.is_none() {
                hdr_dcid = h.dcid.clone();
                hdr_scid = h.scid.clone();
                let from: &[u8] = dcid.unwrap_or(&h.dcid);
                let secrets = derive_initial_secrets(from)?;
                keys = Some(if use_client {
                    secrets.client
                } else {
                    secrets.server
                });
            }
            let k = keys.as_ref().unwrap();
            let (_hdr, pn, payload) =
                k.open(&d[off..off + h.end], h.pn_offset, largest)?;
            if pn as i64 > largest {
                largest = pn as i64;
            }
            for f in parse_frames(&payload)? {
                if let QuicFrame::Crypto { offset, data } = f {
                    cs.add(offset, &data);
                }
            }
            off += h.end;
        }
    }
    Ok((cs.contiguous(), hdr_dcid, hdr_scid, largest.max(0) as u64))
}
