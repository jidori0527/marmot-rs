//! TLS 1.3 ClientHello / ServerHello shaping (PROTOCOL.md 7, `mimic/template.go`,
//! `mimic/clienthello.go`, `mimic/serverhello.go`, `mimic/chrome.go`).

use rand::seq::SliceRandom;
use rand::Rng;

use super::quic::{append_varint, QuicError};

pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_ALPN: u16 = 16;
pub const EXT_PADDING: u16 = 21;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_KEY_SHARE: u16 = 51;
pub const EXT_QUIC_TRANSPORT_PARAMS: u16 = 57;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
pub const EXT_PRE_SHARED_KEY: u16 = 41;

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

pub const SUITE_AES128_GCM_SHA256: u16 = 0x1301;
pub const SUITE_AES256_GCM_SHA384: u16 = 0x1302;
pub const SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
pub const VERSION_TLS13: u16 = 0x0304;
const LEGACY_VERSION: u16 = 0x0303;

pub const X25519_SHARE_LEN: usize = 32;
pub const HYBRID_CLIENT_SHARE_LEN: usize = 1184 + X25519_SHARE_LEN; // 1216
pub const HYBRID_SERVER_SHARE_LEN: usize = 1088 + X25519_SHARE_LEN; // 1120

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

#[derive(Debug, Clone)]
pub struct Extension {
    pub typ: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct ClientHello {
    pub version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<Extension>,
}

struct Reader<'a> {
    b: &'a [u8],
    bad: bool,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, bad: false }
    }
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        if self.bad || n > self.b.len() {
            self.bad = true;
            return &[];
        }
        let (a, rest) = self.b.split_at(n);
        self.b = rest;
        a
    }
    fn u8(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }
    fn u16(&mut self) -> u16 {
        let v = self.bytes(2);
        if v.len() == 2 {
            u16::from_be_bytes([v[0], v[1]])
        } else {
            0
        }
    }
    fn vec8(&mut self) -> &'a [u8] {
        let n = self.u8() as usize;
        self.bytes(n)
    }
    fn vec16(&mut self) -> &'a [u8] {
        let n = self.u16() as usize;
        self.bytes(n)
    }
}

pub fn parse_client_hello(b: &[u8]) -> Result<(ClientHello, usize), QuicError> {
    if b.len() < 4 || b[0] != 1 {
        return Err(QuicError::Bad);
    }
    let n = (b[1] as usize) << 16 | (b[2] as usize) << 8 | b[3] as usize;
    if n > b.len() - 4 {
        return Err(QuicError::Bad);
    }
    let mut r = Reader::new(&b[4..4 + n]);
    let version = r.u16();
    let rnd = r.bytes(32);
    if rnd.len() != 32 {
        return Err(QuicError::Bad);
    }
    let session_id = r.vec8().to_vec();
    let suites = r.vec16();
    let compression = r.vec8().to_vec();
    let exts = r.vec16();
    if r.bad || !r.b.is_empty() || suites.len() % 2 != 0 {
        return Err(QuicError::Bad);
    }
    let mut cipher_suites = Vec::new();
    for i in (0..suites.len()).step_by(2) {
        cipher_suites.push(u16::from_be_bytes([suites[i], suites[i + 1]]));
    }
    let mut er = Reader::new(exts);
    let mut extensions = Vec::new();
    while !er.b.is_empty() {
        let t = er.u16();
        let d = er.vec16().to_vec();
        if er.bad {
            return Err(QuicError::Bad);
        }
        extensions.push(Extension { typ: t, data: d });
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(rnd);
    Ok((
        ClientHello {
            version,
            random,
            session_id,
            cipher_suites,
            compression,
            extensions,
        },
        4 + n,
    ))
}

impl ClientHello {
    pub fn extension(&self, t: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|e| e.typ == t)
            .map(|e| e.data.as_slice())
    }

    pub fn server_name(&self) -> String {
        let d = match self.extension(EXT_SERVER_NAME) {
            Some(d) => d,
            None => return String::new(),
        };
        let mut r = Reader::new(d);
        let list = r.vec16();
        let mut l = Reader::new(list);
        while !l.b.is_empty() && !l.bad {
            let kind = l.u8();
            let name = l.vec16();
            if kind == 0 && !l.bad {
                return String::from_utf8_lossy(name).into_owned();
            }
        }
        String::new()
    }

    pub fn key_shares(&self) -> Vec<(u16, Vec<u8>)> {
        let d = match self.extension(EXT_KEY_SHARE) {
            Some(d) => d,
            None => return Vec::new(),
        };
        let mut r = Reader::new(d);
        let list = r.vec16();
        let mut l = Reader::new(list);
        let mut out = Vec::new();
        while !l.b.is_empty() {
            let g = l.u16();
            let k = l.vec16().to_vec();
            if l.bad {
                return Vec::new();
            }
            out.push((g, k));
        }
        out
    }

    pub fn supported_versions(&self) -> Vec<u16> {
        let d = match self.extension(EXT_SUPPORTED_VERSIONS) {
            Some(d) => d,
            None => return Vec::new(),
        };
        if d.is_empty() || d[0] as usize != d.len() - 1 || (d.len() - 1) % 2 != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in (1..d.len()).step_by(2) {
            out.push(u16::from_be_bytes([d[i], d[i + 1]]));
        }
        out
    }

    pub fn marshal(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(&self.random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&((self.cipher_suites.len() * 2) as u16).to_be_bytes());
        for s in &self.cipher_suites {
            body.extend_from_slice(&s.to_be_bytes());
        }
        body.push(self.compression.len() as u8);
        body.extend_from_slice(&self.compression);
        let mut exts = Vec::new();
        for e in &self.extensions {
            exts.extend_from_slice(&e.typ.to_be_bytes());
            exts.extend_from_slice(&(e.data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&e.data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut out = vec![1u8];
        out.push((body.len() >> 16) as u8);
        out.push((body.len() >> 8) as u8);
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
        out
    }
}

// ---- ServerHello -----------------------------------------------------------

pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suite: u16,
    pub extensions: Vec<Extension>,
}

pub fn parse_server_hello(b: &[u8]) -> Result<(ServerHello, usize), QuicError> {
    if b.len() < 4 || b[0] != 2 {
        return Err(QuicError::Bad);
    }
    let n = (b[1] as usize) << 16 | (b[2] as usize) << 8 | b[3] as usize;
    if n > b.len() - 4 {
        return Err(QuicError::Bad);
    }
    let mut r = Reader::new(&b[4..4 + n]);
    let ver = r.u16();
    let rnd = r.bytes(32);
    if rnd.len() != 32 {
        return Err(QuicError::Bad);
    }
    let sid = r.vec8().to_vec();
    let suite = r.u16();
    let comp = r.u8();
    let exts = r.vec16();
    if r.bad || !r.b.is_empty() || ver != LEGACY_VERSION || comp != 0 {
        return Err(QuicError::Bad);
    }
    if rnd == HRR_RANDOM {
        return Err(QuicError::Bad);
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(rnd);
    let mut sh = ServerHello {
        random,
        session_id: sid,
        suite,
        extensions: Vec::new(),
    };
    let mut er = Reader::new(exts);
    while !er.b.is_empty() {
        let t = er.u16();
        let d = er.vec16().to_vec();
        if er.bad {
            return Err(QuicError::Bad);
        }
        sh.extensions.push(Extension { typ: t, data: d });
    }
    Ok((sh, 4 + n))
}

impl ServerHello {
    pub fn extension(&self, t: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|e| e.typ == t)
            .map(|e| e.data.as_slice())
    }

    pub fn selected_version(&self) -> Option<u16> {
        let d = self.extension(EXT_SUPPORTED_VERSIONS)?;
        if d.len() != 2 {
            return None;
        }
        Some(u16::from_be_bytes([d[0], d[1]]))
    }

    pub fn server_key_share(&self) -> Option<(u16, Vec<u8>)> {
        let d = self.extension(EXT_KEY_SHARE)?;
        if d.len() < 4 || u16::from_be_bytes([d[2], d[3]]) as usize != d.len() - 4 {
            return None;
        }
        Some((
            u16::from_be_bytes([d[0], d[1]]),
            d[4..].to_vec(),
        ))
    }
}

pub fn check_server_hello(ch: &ClientHello, sh: &ServerHello) -> Result<(), QuicError> {
    if sh.session_id != ch.session_id {
        return Err(QuicError::Bad);
    }
    if !ch.cipher_suites.contains(&sh.suite) {
        return Err(QuicError::Bad);
    }
    if sh.selected_version() != Some(VERSION_TLS13) {
        return Err(QuicError::Bad);
    }
    if !ch.supported_versions().contains(&VERSION_TLS13) {
        return Err(QuicError::Bad);
    }
    let (group, key) = sh.server_key_share().ok_or(QuicError::Bad)?;
    if !ch.key_shares().iter().any(|(g, _)| *g == group) {
        return Err(QuicError::Bad);
    }
    check_share(group, &key, false)?;
    let mut seen = Vec::new();
    for e in &sh.extensions {
        if seen.contains(&e.typ) {
            return Err(QuicError::Bad);
        }
        seen.push(e.typ);
        if ch.extension(e.typ).is_none() {
            return Err(QuicError::Bad);
        }
    }
    Ok(())
}

pub fn check_share(group: u16, key: &[u8], from_client: bool) -> Result<(), QuicError> {
    match group {
        GROUP_X25519_MLKEM768 => {
            let want = if from_client {
                HYBRID_CLIENT_SHARE_LEN
            } else {
                HYBRID_SERVER_SHARE_LEN
            };
            if key.len() != want {
                return Err(QuicError::Bad);
            }
        }
        GROUP_X25519 => {
            if key.len() != X25519_SHARE_LEN {
                return Err(QuicError::Bad);
            }
        }
        _ => return Err(QuicError::Bad),
    }
    Ok(())
}

pub fn choose_suite(offered: &[u16]) -> Option<u16> {
    [
        SUITE_AES128_GCM_SHA256,
        SUITE_AES256_GCM_SHA384,
        SUITE_CHACHA20_POLY1305_SHA256,
    ]
    .iter()
    .copied()
    .find(|s| offered.contains(s))
}

// ---- Template --------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Slot {
    None,
    KeyShare,
    Sni,
    QuicParams,
    Ech,
}

const RESERVED_SUITE: usize = 1;
const RESERVED_GROUP: usize = 2;
const RESERVED_VERSION: usize = 3;
const RESERVED_SIG_ALG: usize = 4;
const RESERVED_EXT_FIRST: usize = 5;
const RESERVED_EXT_LAST: usize = 6;
const RESERVED_USES: usize = 7;

struct TmplExt {
    typ: u16,
    slot: Slot,
    fixed: Vec<u8>,
    reserved_at: Vec<usize>,
    reserved: usize,
    pin: i8,
}

pub struct Template {
    version: u16,
    session_id_len: usize,
    cipher_suites: Vec<u16>,
    compression: Vec<u8>,
    exts: Vec<TmplExt>,
    hybrid_group: u16,
    hybrid_len: usize,
    x25519_len: usize,
    reserved_key: Option<Vec<u8>>,
}

pub struct Fill {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub server_name: String,
    pub hybrid_key: Vec<u8>,
    pub x25519_key: Vec<u8>,
    pub quic_params: Vec<u8>,
    pub ech_payload: Vec<u8>,
}

fn draw_reserved<R: Rng>(rng: &mut R) -> [u16; RESERVED_USES] {
    let mut v = [0u16; RESERVED_USES];
    for slot in v.iter_mut() {
        let b = ((rng.gen_range(0..16u16)) << 4) | 0x0a;
        *slot = (b << 8) | b;
    }
    if v[RESERVED_EXT_LAST] == v[RESERVED_EXT_FIRST] {
        v[RESERVED_EXT_LAST] ^= 0x1010;
    }
    v
}

fn reserved_in(body: &[u8], from: usize) -> Vec<usize> {
    let mut at = Vec::new();
    let mut i = from;
    while i + 1 < body.len() {
        let v = u16::from_be_bytes([body[i], body[i + 1]]);
        if is_grease(v) {
            at.push(i);
        }
        i += 2;
    }
    at
}

const CHROME_QUIC_HELLO_HEX: &str = include_str!("chrome_quic_hello.hex");

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if s.len() % 2 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(val(s[i])? << 4 | val(s[i + 1])?);
    }
    Some(out)
}

/// The template of Chrome 158's QUIC ClientHello, as captured.
pub fn chrome_quic() -> Result<Template, QuicError> {
    let raw = hex_decode(CHROME_QUIC_HELLO_HEX).ok_or(QuicError::Bad)?;
    Template::new(&raw)
}

impl Template {
    pub fn new(raw: &[u8]) -> Result<Template, QuicError> {
        let (h, n) = parse_client_hello(raw)?;
        if n != raw.len() {
            return Err(QuicError::Bad);
        }
        let mut t = Template {
            version: h.version,
            session_id_len: h.session_id.len(),
            cipher_suites: h.cipher_suites.clone(),
            compression: h.compression.clone(),
            exts: Vec::new(),
            hybrid_group: 0,
            hybrid_len: 0,
            x25519_len: 0,
            reserved_key: None,
        };
        for (i, (group, key)) in h.key_shares().iter().enumerate() {
            if *group == GROUP_X25519_MLKEM768 {
                t.hybrid_group = *group;
                t.hybrid_len = key.len();
            } else if *group == GROUP_X25519 {
                t.x25519_len = key.len();
            } else if is_grease(*group) && i == 0 {
                t.reserved_key = Some(key.clone());
            } else {
                return Err(QuicError::Bad);
            }
        }
        if t.hybrid_group == 0 {
            return Err(QuicError::Bad);
        }
        for (i, e) in h.extensions.iter().enumerate() {
            let mut te = TmplExt {
                typ: e.typ,
                slot: Slot::None,
                fixed: Vec::new(),
                reserved_at: Vec::new(),
                reserved: 0,
                pin: 0,
            };
            if e.typ == EXT_KEY_SHARE {
                te.slot = Slot::KeyShare;
            } else if e.typ == EXT_SERVER_NAME {
                te.slot = Slot::Sni;
            } else if e.typ == EXT_QUIC_TRANSPORT_PARAMS {
                te.slot = Slot::QuicParams;
            } else if e.typ == EXT_ENCRYPTED_CLIENT_HELLO {
                te.slot = Slot::Ech;
            } else if is_grease(e.typ) {
                te.fixed = e.data.clone();
                if i == 0 {
                    te.reserved = RESERVED_EXT_FIRST;
                    te.pin = -1;
                } else if i == h.extensions.len() - 1 {
                    te.reserved = RESERVED_EXT_LAST;
                    te.pin = 1;
                } else {
                    return Err(QuicError::Bad);
                }
            } else {
                te.fixed = e.data.clone();
                match e.typ {
                    EXT_SUPPORTED_GROUPS => {
                        te.reserved = RESERVED_GROUP;
                        te.reserved_at = reserved_in(&e.data, 2);
                    }
                    EXT_SUPPORTED_VERSIONS => {
                        te.reserved = RESERVED_VERSION;
                        te.reserved_at = reserved_in(&e.data, 1);
                    }
                    EXT_SIGNATURE_ALGORITHMS => {
                        te.reserved = RESERVED_SIG_ALG;
                        te.reserved_at = reserved_in(&e.data, 2);
                    }
                    _ => {}
                }
            }
            t.exts.push(te);
        }
        Ok(t)
    }

    pub fn hybrid_key_len(&self) -> usize {
        self.hybrid_len
    }
    pub fn x25519_key_len(&self) -> usize {
        self.x25519_len
    }

    fn draw_order<R: Rng>(&self, rng: &mut R) -> Vec<usize> {
        let mut first = Vec::new();
        let mut last = Vec::new();
        let mut free = Vec::new();
        let mut psk = Vec::new();
        for (i, e) in self.exts.iter().enumerate() {
            if e.typ == EXT_PRE_SHARED_KEY {
                psk.push(i);
            } else if e.pin < 0 {
                first.push(i);
            } else if e.pin > 0 {
                last.push(i);
            } else {
                free.push(i);
            }
        }
        free.shuffle(rng);
        let mut out = first;
        out.extend(free);
        out.extend(last);
        out.extend(psk);
        out
    }

    pub fn build<R: Rng>(&self, f: &Fill, rng: &mut R) -> Result<Vec<u8>, QuicError> {
        if f.hybrid_key.len() != self.hybrid_len
            || f.session_id.len() != self.session_id_len
            || f.x25519_key.len() != self.x25519_len
        {
            return Err(QuicError::Bad);
        }
        let order = self.draw_order(rng);
        let rv = draw_reserved(rng);
        let mut suites = self.cipher_suites.clone();
        for s in suites.iter_mut() {
            if is_grease(*s) {
                *s = rv[RESERVED_SUITE];
            }
        }
        let mut extensions = Vec::new();
        for i in order {
            let te = &self.exts[i];
            let mut typ = te.typ;
            let body: Vec<u8> = match te.slot {
                Slot::Sni => build_sni(&f.server_name),
                Slot::KeyShare => self.build_key_share(f, rv[RESERVED_GROUP]),
                Slot::QuicParams => f.quic_params.clone(),
                Slot::Ech => f.ech_payload.clone(),
                Slot::None => {
                    let mut b = te.fixed.clone();
                    if te.pin != 0 {
                        typ = rv[te.reserved];
                    }
                    for at in &te.reserved_at {
                        b[*at] = (rv[te.reserved] >> 8) as u8;
                        b[*at + 1] = rv[te.reserved] as u8;
                    }
                    b
                }
            };
            extensions.push(Extension { typ, data: body });
        }
        let h = ClientHello {
            version: self.version,
            random: f.random,
            session_id: f.session_id.clone(),
            cipher_suites: suites,
            compression: self.compression.clone(),
            extensions,
        };
        Ok(h.marshal())
    }

    fn build_key_share(&self, f: &Fill, reserved_group: u16) -> Vec<u8> {
        let mut list = Vec::new();
        let mut add = |group: u16, key: &[u8]| {
            list.extend_from_slice(&group.to_be_bytes());
            list.extend_from_slice(&(key.len() as u16).to_be_bytes());
            list.extend_from_slice(key);
        };
        if let Some(rk) = &self.reserved_key {
            add(reserved_group, rk);
        }
        add(self.hybrid_group, &f.hybrid_key);
        if self.x25519_len > 0 {
            add(GROUP_X25519, &f.x25519_key);
        }
        let mut out = Vec::with_capacity(2 + list.len());
        out.extend_from_slice(&(list.len() as u16).to_be_bytes());
        out.extend_from_slice(&list);
        out
    }
}

fn build_sni(name: &str) -> Vec<u8> {
    let n = name.len();
    let mut entry = vec![0u8, (n >> 8) as u8, n as u8];
    entry.extend_from_slice(name.as_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    out.extend_from_slice(&entry);
    out
}

// ---- Chrome's QUIC transport parameters ------------------------------------

const CHROME_PARAMS: &[(u64, &[u8])] = &[
    (0x01, &[0x80, 0x00, 0x75, 0x30]),
    (0x03, &[0x45, 0xc0]),
    (0x04, &[0x80, 0xf0, 0x00, 0x00]),
    (0x05, &[0x80, 0x60, 0x00, 0x00]),
    (0x06, &[0x80, 0x60, 0x00, 0x00]),
    (0x07, &[0x80, 0x60, 0x00, 0x00]),
    (0x08, &[0x40, 0x64]),
    (0x09, &[0x40, 0x67]),
    (0x0f, &[]),
    (0x20, &[0x80, 0x01, 0x00, 0x00]),
    (0x3128, b"ORIG"),
];

pub fn chrome_transport_params<R: Rng>(rng: &mut R) -> Vec<u8> {
    let mut params: Vec<(u64, Vec<u8>)> = CHROME_PARAMS
        .iter()
        .map(|(id, v)| (*id, v.to_vec()))
        .collect();
    let grease: u32 = 0x0a0a_0a0a | (rng.next_u32() & 0xf0f0_f0f0);
    let mut vi = Vec::new();
    vi.extend_from_slice(&1u32.to_be_bytes());
    if rng.gen_range(0..2) == 0 {
        vi.extend_from_slice(&1u32.to_be_bytes());
        vi.extend_from_slice(&grease.to_be_bytes());
    } else {
        vi.extend_from_slice(&grease.to_be_bytes());
        vi.extend_from_slice(&1u32.to_be_bytes());
    }
    params.push((0x11, vi));
    let max_n: u64 = ((1u64 << 62) - 1 - 27) / 31;
    let val_len = rng.gen_range(0..16usize);
    let mut val = Vec::with_capacity(val_len);
    for _ in 0..val_len {
        val.push(rng.next_u32() as u8);
    }
    let id = 31 * rng.gen_range(0..=max_n) + 27;
    params.push((id, val));
    params.shuffle(rng);
    let mut out = Vec::new();
    for (id, v) in params {
        append_varint(&mut out, id, 0);
        append_varint(&mut out, v.len() as u64, 0);
        out.extend_from_slice(&v);
    }
    out
}

/// The TLS `finished` message length the QUIC look's second flight pads with.
pub fn tls_finished_len(suite: u16) -> usize {
    if suite == SUITE_AES256_GCM_SHA384 {
        4 + 48 + 1 + 16
    } else {
        4 + 32 + 1 + 16
    }
}
