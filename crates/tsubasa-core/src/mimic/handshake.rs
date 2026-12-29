//! The QUIC-look handshake and the short-header data shaper
//! (`internal/mimic/carrier.go`, `shortheader.go`).

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use hkdf::Hkdf;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use sha2::Sha256;

use super::hello::{
    check_server_hello, chrome_transport_params, parse_client_hello, parse_server_hello,
    tls_finished_len, ClientHello, Template, GROUP_X25519_MLKEM768, HYBRID_SERVER_SHARE_LEN,
};
use super::quic::{
    append_varint, assemble_client_initial, build_initial_header, derive_initial_secrets,
    open_initial, parse_initial_header, read_varint, InitialKeys, QuicError, FRAME_ACK,
};
use crate::hybrid::{HybridInitiator, HybridReply};
use crate::crypto::Session;

pub const ECH_NONCE_LEN: usize = 12;
const ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];
const HELLO_TAIL: usize = 64;
const MAX_HELD_INITIALS: usize = 8;
const MAX_HELD_HANDSHAKE: usize = 16;

#[derive(Clone, Copy)]
pub struct Shape {
    pub datagram: usize,
}

impl Default for Shape {
    fn default() -> Self {
        Shape { datagram: 1250 }
    }
}

fn random_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

fn mask_with(cipher: &Aes128, sample: &[u8]) -> [u8; 5] {
    let mut b = aes::Block::default();
    b.copy_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut b);
    let mut m = [0u8; 5];
    m.copy_from_slice(&b[..5]);
    m
}

pub fn ech_body(config: u8, enc: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8]; // outer
    b.extend_from_slice(&0x0001u16.to_be_bytes());
    b.extend_from_slice(&0x0001u16.to_be_bytes());
    b.push(config);
    b.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    b.extend_from_slice(enc);
    b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    b.extend_from_slice(payload);
    b
}

fn handshake_hp(psk: &[u8; 32], eph_c: &[u8], eph_s: &[u8]) -> Aes128 {
    let mut info = b"tsubasa handshake hp|".to_vec();
    info.extend_from_slice(eph_c);
    info.extend_from_slice(eph_s);
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("prk");
    let mut k = [0u8; 16];
    hk.expand(&info, &mut k).expect("expand");
    Aes128::new_from_slice(&k).expect("aes key")
}

fn parse_handshake_header(b: &[u8]) -> Result<(Vec<u8>, Vec<u8>, usize, usize), QuicError> {
    if b.len() < 7 || b[0] & 0xf0 != 0xe0 || u32::from_be_bytes(b[1..5].try_into().unwrap()) != 1 {
        return Err(QuicError::NotOurs);
    }
    let mut p = 5usize;
    if p >= b.len() {
        return Err(QuicError::Short);
    }
    let dl = b[p] as usize;
    p += 1;
    if dl > 20 || dl > b.len() - p {
        return Err(QuicError::Short);
    }
    let dcid = b[p..p + dl].to_vec();
    p += dl;
    if p >= b.len() {
        return Err(QuicError::Short);
    }
    let sl = b[p] as usize;
    p += 1;
    if sl > 20 || sl > b.len() - p {
        return Err(QuicError::Short);
    }
    let scid = b[p..p + sl].to_vec();
    p += sl;
    let (length, n) = read_varint(&b[p..]).ok_or(QuicError::Short)?;
    p += n;
    if length < 4 + 16 || length > (b.len() - p) as u64 {
        return Err(QuicError::Short);
    }
    Ok((dcid, scid, p, p + length as usize))
}

fn handshake_header_len(dcid: &[u8], scid: &[u8]) -> usize {
    1 + 4 + 1 + dcid.len() + 1 + scid.len() + 2 + 4
}

fn handshake_packet(
    hp: &Aes128,
    dcid: &[u8],
    scid: &[u8],
    pn: u32,
    payload: &[u8],
    size: usize,
) -> Result<Vec<u8>, QuicError> {
    let hdr = handshake_header_len(dcid, scid);
    if payload.len() != size.saturating_sub(hdr) || payload.len() < 16 {
        return Err(QuicError::Bad);
    }
    let mut pkt = vec![0xe3u8, 0, 0, 0, 1, dcid.len() as u8];
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    append_varint(&mut pkt, (4 + payload.len()) as u64, 2);
    pkt.extend_from_slice(&pn.to_be_bytes());
    pkt.extend_from_slice(payload);
    let pn_off = hdr - 4;
    let mask = mask_with(hp, &pkt[pn_off + 4..pn_off + 20]);
    pkt[0] ^= mask[0] & 0x0f;
    for k in 0..4 {
        pkt[pn_off + k] ^= mask[1 + k];
    }
    Ok(pkt)
}

fn open_handshake_packet(hp: &Aes128, d: &[u8]) -> Result<(u32, Vec<u8>), QuicError> {
    let (_dcid, _scid, pn_off, end) = parse_handshake_header(d)?;
    if end != d.len() || pn_off + 20 > d.len() {
        return Err(QuicError::Short);
    }
    let mask = mask_with(hp, &d[pn_off + 4..pn_off + 20]);
    let first = d[0] ^ (mask[0] & 0x0f);
    if first & 0x03 != 3 {
        return Err(QuicError::Bad);
    }
    let mut pnb = [0u8; 4];
    for k in 0..4 {
        pnb[k] = d[pn_off + k] ^ mask[1 + k];
    }
    Ok((u32::from_be_bytes(pnb), d[pn_off + 4..end].to_vec()))
}

fn hello_tail_mask(psk: &[u8; 32], eph_c: &[u8]) -> [u8; HELLO_TAIL] {
    let mut info = b"tsubasa hello tail|".to_vec();
    info.extend_from_slice(eph_c);
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("prk");
    let mut out = [0u8; HELLO_TAIL];
    hk.expand(&info, &mut out).expect("expand");
    out
}

fn initial_packet(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    frames: &[u8],
    size: usize,
) -> Result<Vec<u8>, QuicError> {
    let overhead = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2 + 1;
    let room = size
        .checked_sub(overhead + 16)
        .ok_or(QuicError::Bad)?;
    if room < frames.len() || room < 4 {
        return Err(QuicError::Bad);
    }
    let mut f = frames.to_vec();
    f.extend(std::iter::repeat(0u8).take(room - frames.len()));
    let hdr = build_initial_header(dcid, scid, 1 + f.len() + 16, pn);
    let pkt = keys.seal(&hdr, 1, pn, &f)?;
    if pkt.len() != size {
        return Err(QuicError::Bad);
    }
    Ok(pkt)
}

/// The client's QUIC-look handshake.
pub struct ClientHandshake {
    psk: [u8; 32],
    shape: Shape,
    dcid: Vec<u8>,
    hello: Vec<u8>,
    ch: ClientHello,
    x25519: [u8; 32],
    hybrid: HybridInitiator,
    rng: StdRng,
    next_pn: u64,
    server_scid: Vec<u8>,
    server_pn: u64,
    suite: u16,
    hp: Option<Aes128>,
    inits: Vec<Vec<u8>>,
    hs: Vec<Vec<u8>>,
}

fn held(list: &mut Vec<Vec<u8>>, d: &[u8], bound: usize) {
    if list.iter().any(|h| h.as_slice() == d) {
        return;
    }
    if list.len() >= bound {
        list.remove(0);
    }
    list.push(d.to_vec());
}

impl ClientHandshake {
    /// Start a handshake: build the ClientHello and the Initial flight.
    pub fn start(
        tmpl: &Template,
        psk: [u8; 32],
        server_name: &str,
        quic_params: Vec<u8>,
        shape: Shape,
        one_key: bool,
    ) -> Result<(ClientHandshake, Vec<Vec<u8>>), QuicError> {
        Self::start_with_path(tmpl, psk, server_name, quic_params, shape, None, one_key)
    }

    /// Start the handshake of a further path of an existing session: the
    /// same ClientHello, with the session id and path in the hybrid init's
    /// fields (`crypto.PathJoin`), so the server opens path `path` for it.
    pub fn start_path(
        tmpl: &Template,
        psk: [u8; 32],
        server_name: &str,
        quic_params: Vec<u8>,
        shape: Shape,
        sid: u32,
        path: u8,
        one_key: bool,
    ) -> Result<(ClientHandshake, Vec<Vec<u8>>), QuicError> {
        Self::start_with_path(
            tmpl,
            psk,
            server_name,
            quic_params,
            shape,
            Some((sid, path)),
            one_key,
        )
    }

    fn start_with_path(
        tmpl: &Template,
        psk: [u8; 32],
        server_name: &str,
        quic_params: Vec<u8>,
        shape: Shape,
        join: Option<(u32, u8)>,
        one_key: bool,
    ) -> Result<(ClientHandshake, Vec<Vec<u8>>), QuicError> {
        let mut rng = StdRng::from_entropy();
        let mut hybrid = HybridInitiator::new(psk);
        if let Some((sid, path)) = join {
            hybrid.for_path(sid, path);
        }
        let payload_len = ECH_PAYLOAD_LENS[rng.gen_range(0..4)];
        let init = hybrid
            .init(payload_len - ECH_NONCE_LEN)
            .map_err(|_| QuicError::Bad)?;
        let mut random = [0u8; 32];
        let mut enc = [0u8; 32];
        let cfg = [0u8; 1];
        let mut dcid = [0u8; 8];
        rng.fill_bytes(&mut random);
        rng.fill_bytes(&mut enc);
        rng.fill_bytes(&mut dcid);
        let mut payload = init.nonce.to_vec();
        payload.extend_from_slice(&init.sealed);
        let mut hybrid_key = init.kem_key.clone();
        hybrid_key.extend_from_slice(&init.x25519);
        // With CapTwoKeys the X25519 share is a key of its own, as a
        // browser's is, which nothing uses (PROTOCOL.md 8.2).
        let x25519_share: Vec<u8> = if one_key {
            init.x25519.to_vec()
        } else {
            use x25519_dalek::{PublicKey, StaticSecret};
            let mut sk = [0u8; 32];
            rng.fill_bytes(&mut sk);
            PublicKey::from(&StaticSecret::from(sk)).to_bytes().to_vec()
        };
        let hello = tmpl
            .build(
                &super::hello::Fill {
                    random,
                    session_id: Vec::new(),
                    server_name: server_name.to_string(),
                    hybrid_key,
                    x25519_key: x25519_share,
                    quic_params,
                    ech_payload: ech_body(cfg[0], &enc, &payload),
                },
                &mut rng,
            )
            .map_err(|_| QuicError::Bad)?;
        let (ch, _) = parse_client_hello(&hello)?;
        let mut c = ClientHandshake {
            psk,
            shape,
            dcid: dcid.to_vec(),
            hello,
            ch,
            x25519: init.x25519,
            hybrid,
            rng,
            next_pn: 1,
            server_scid: Vec::new(),
            server_pn: 0,
            suite: 0,
            hp: None,
            inits: Vec::new(),
            hs: Vec::new(),
        };
        let flight = c.resend()?;
        Ok((c, flight))
    }

    /// The Initial flight again, the same ClientHello under fresh packet
    /// numbers (and fresh CHAFF framing).
    pub fn resend(&mut self) -> Result<Vec<Vec<u8>>, QuicError> {
        let secrets = derive_initial_secrets(&self.dcid)?;
        let p = super::quic::FlightParams {
            dcid: &self.dcid,
            scid: &[],
            datagram_size: self.shape.datagram,
            first_packet: self.next_pn,
        };
        let flight = assemble_client_initial(
            &secrets.client,
            &self.hello,
            &p,
            Some(&mut self.rng),
        )?;
        self.next_pn += flight.len() as u64;
        Ok(flight)
    }

    /// Feed one datagram from the server. Returns the session once it is up.
    pub fn receive(&mut self, d: &[u8]) -> Result<Option<Session>, QuicError> {
        let mut added = false;
        let mut rest = d;
        while !rest.is_empty() {
            let mut end = 0usize;
            match rest[0] & 0xf0 {
                0xc0 => {
                    if let Ok(h) = parse_initial_header(rest) {
                        end = h.end;
                        held(&mut self.inits, &rest[..end], MAX_HELD_INITIALS);
                    }
                }
                0xe0 => {
                    if let Ok((_, _, _, e)) = parse_handshake_header(rest) {
                        end = e;
                        held(&mut self.hs, &rest[..end], MAX_HELD_HANDSHAKE);
                    }
                }
                _ => {}
            }
            if end == 0 {
                break;
            }
            added = true;
            rest = &rest[end..];
        }
        if !added {
            return Ok(None);
        }
        let inits = std::mem::take(&mut self.inits);
        let mut kept = Vec::new();
        for ini in inits {
            let (sess, keep) = self.try_initial(&ini)?;
            if let Some(s) = sess {
                self.inits = Vec::new();
                return Ok(Some(s));
            }
            if keep {
                kept.push(ini);
            }
        }
        self.inits = kept;
        Ok(None)
    }

    fn try_initial(&mut self, init: &[u8]) -> Result<(Option<Session>, bool), QuicError> {
        let one = vec![init.to_vec()];
        let (stream, _d, scid, largest) = match open_initial(&one, Some(&self.dcid), false) {
            Ok(v) => v,
            Err(_) => return Ok((None, false)),
        };
        if stream.len() < 4 || stream[0] != 2 {
            return Ok((None, false));
        }
        let need = 4 + ((stream[1] as usize) << 16 | (stream[2] as usize) << 8 | stream[3] as usize);
        if need < stream.len() {
            return Ok((None, false));
        }
        let missing = need - stream.len();
        if missing > HELLO_TAIL {
            return Ok((None, false));
        }
        let mask = hello_tail_mask(&self.psk, &self.x25519);
        for idx in 0..self.hs.len() {
            let d = self.hs[idx].clone();
            if d.len() < HELLO_TAIL {
                continue;
            }
            let mut hello = stream.clone();
            for k in (HELLO_TAIL - missing)..HELLO_TAIL {
                hello.push(d[d.len() - HELLO_TAIL + k] ^ mask[k]);
            }
            let (sh, n) = match parse_server_hello(&hello) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if n != hello.len() || check_server_hello(&self.ch, &sh).is_err() {
                continue;
            }
            let (group, key) = match sh.server_key_share() {
                Some(v) => v,
                None => continue,
            };
            if group != GROUP_X25519_MLKEM768 || key.len() != HYBRID_SERVER_SHARE_LEN {
                continue;
            }
            let ct = key[..1088].to_vec();
            let eph_s: [u8; 32] = key[1088..].try_into().unwrap();
            let hp = handshake_hp(&self.psk, &self.x25519, &eph_s);
            let (pn, body) = match open_handshake_packet(&hp, &d) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if pn != 0 || body.len() < ECH_NONCE_LEN + crate::hybrid::HYBRID_REPLY_MIN + HELLO_TAIL
            {
                continue;
            }
            let body = &body[..body.len() - HELLO_TAIL];
            let reply = HybridReply {
                x25519: eph_s,
                kem_cipher: ct,
                nonce: body[..ECH_NONCE_LEN].try_into().unwrap(),
                sealed: body[ECH_NONCE_LEN..].to_vec(),
            };
            match self.hybrid.finish(&reply) {
                Ok(sess) => {
                    self.server_scid = scid;
                    self.server_pn = largest;
                    self.suite = sh.suite;
                    self.hp = Some(hp);
                    return Ok((Some(sess), true));
                }
                Err(e) => {
                    if let crate::crypto::Error::Version { peer_min, peer_max, .. } = e {
                        return Err(QuicError::Version {
                            peer_min, peer_max,
                            min: crate::crypto::MIN_VERSION,
                            max: crate::crypto::VERSION,
                        });
                    }
                    if !matches!(e, crate::crypto::Error::Auth | crate::crypto::Error::Short) {
                        return Err(QuicError::Bad);
                    }
                    continue;
                }
            }
        }
        Ok((None, true))
    }

    /// What a browser sends on having the answer: ACK packets and a
    /// Finished-shaped packet.
    pub fn second_flight(&mut self) -> Result<Vec<Vec<u8>>, QuicError> {
        let hp = match &self.hp {
            Some(h) => h.clone(),
            None => return Ok(Vec::new()),
        };
        let secrets = derive_initial_secrets(&self.dcid)?;
        let mut ack = vec![FRAME_ACK as u8];
        append_varint(&mut ack, self.server_pn, 0);
        ack.extend_from_slice(&[0, 0, 0]);
        let hdr = handshake_header_len(&self.server_scid, &[]);
        let ack_body_len = 8 + self.rng.gen_range(0..12usize) + 16;
        let ack_body = random_vec(ack_body_len);
        let hs_ack = handshake_packet(&hp, &self.server_scid, &[], 0, &ack_body, hdr + ack_body_len)?;
        let init_size = self.shape.datagram - hs_ack.len();
        let initial = initial_packet(
            &secrets.client,
            &self.server_scid,
            &[],
            self.next_pn,
            &ack,
            init_size,
        )?;
        self.next_pn += 1;
        let fin_body_len = 4 + tls_finished_len(self.suite) - 1;
        let fin_body = random_vec(fin_body_len);
        let fin = handshake_packet(&hp, &self.server_scid, &[], 1, &fin_body, hdr + fin_body_len)?;
        let mut first = initial;
        first.extend_from_slice(&hs_ack);
        Ok(vec![first, fin])
    }
}

/// The handshake's QUIC parameters for a Chrome-shaped ClientHello.
pub fn chrome_quic_params() -> Vec<u8> {
    let mut rng = StdRng::from_entropy();
    chrome_transport_params(&mut rng)
}

// ---- Data packets: QUIC short-header shape --------------------------------

pub const CONN_ID_LEN: usize = 8;
pub const DATA_OVERHEAD_CLIENT: usize = 1 + CONN_ID_LEN;
/// Bytes of the packet's header that the QUIC look masks: 12, or 8 for a
/// session with CAP_312 (PROTOCOL.md 8.4).
const HDR_INNER: usize = 12;
const HDR_INNER_SHORT: usize = 8;

pub struct DataShaper {
    hp: Aes128,
    cid: Aes128,
    client: bool,
    inner: usize,
}

impl DataShaper {
    pub fn new(psk: &[u8; 32], client: bool) -> Self {
        let key = |label: &[u8]| -> Aes128 {
            let hk = Hkdf::<Sha256>::from_prk(psk).expect("prk");
            let mut k = [0u8; 16];
            hk.expand(label, &mut k).expect("expand");
            Aes128::new_from_slice(&k).expect("aes")
        };
        DataShaper {
            hp: key(b"tsubasa quic data hp v1"),
            cid: key(b"tsubasa quic data cid v1"),
            client,
            inner: HDR_INNER,
        }
    }

    /// The shaper for the packets of a session with short headers (CAP_312).
    pub fn new_short(psk: &[u8; 32], client: bool) -> Self {
        let mut d = Self::new(psk, client);
        d.inner = HDR_INNER_SHORT;
        d
    }

    pub fn overhead(&self) -> usize {
        if self.client {
            DATA_OVERHEAD_CLIENT
        } else {
            1
        }
    }

    fn conn_id(&self, hdr: &[u8]) -> [u8; CONN_ID_LEN] {
        let mut b = aes::Block::default();
        b[..4].copy_from_slice(&hdr[..4]);
        b[4] = hdr[4] & 0x7f;
        self.cid.encrypt_block(&mut b);
        let mut id = [0u8; CONN_ID_LEN];
        id.copy_from_slice(&b[..CONN_ID_LEN]);
        id
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut m = aes::Block::default();
        m.copy_from_slice(&sample[..16]);
        self.hp.encrypt_block(&mut m);
        let mut out = [0u8; 16];
        out.copy_from_slice(&m);
        out
    }

    pub fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        assert!(pkt.len() >= self.inner + 16, "data packet too short");
        let mut first = [0u8; 1];
        rand::rngs::OsRng.fill_bytes(&mut first);
        let mut out = Vec::with_capacity(DATA_OVERHEAD_CLIENT + pkt.len());
        out.push(0x40 | (first[0] & 0x3f));
        if self.client {
            let id = self.conn_id(pkt);
            out.extend_from_slice(&id);
        }
        let at = out.len();
        out.extend_from_slice(pkt);
        let m = self.mask(&out[at + self.inner..]);
        for i in 0..self.inner {
            out[at + i] ^= m[i];
        }
        out
    }

    fn header_at(&self) -> usize {
        if self.client {
            1
        } else {
            1 + CONN_ID_LEN
        }
    }

    pub fn unwrap(&self, b: &[u8]) -> Option<Vec<u8>> {
        let at = self.header_at();
        if b.len() < at + self.inner + 16 || b[0] & 0xc0 != 0x40 {
            return None;
        }
        let mut out = b[at..].to_vec();
        let m = self.mask(&out[self.inner..]);
        for i in 0..self.inner {
            out[i] ^= m[i];
        }
        if !self.client {
            let id = self.conn_id(&out);
            if id[..] != b[1..1 + CONN_ID_LEN] {
                return None;
            }
        }
        Some(out)
    }

    pub fn peek_sid(&self, b: &[u8]) -> Option<u32> {
        let at = self.header_at();
        if b.len() < at + self.inner + 16 || b[0] & 0xc0 != 0x40 {
            return None;
        }
        let m = self.mask(&b[at + self.inner..]);
        let mut hdr = [0u8; 5];
        for i in 0..5 {
            hdr[i] = b[at + i] ^ m[i];
        }
        if !self.client {
            let id = self.conn_id(&hdr);
            if id[..] != b[1..1 + CONN_ID_LEN] {
                return None;
            }
        }
        Some(u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]))
    }
}

/// The connection ID a client writes for a session on a path.
pub fn conn_id(psk: &[u8; 32], sid: u32, path: u8) -> [u8; CONN_ID_LEN] {
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&sid.to_be_bytes());
    hdr[4] = path;
    DataShaper::new(psk, false).conn_id(&hdr)
}
