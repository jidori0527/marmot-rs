//! The hybrid (post-quantum) handshake: PROTOCOL.md 6 / crypto/hybrid.go.
//!
//! One round trip carries both the X25519 handshake and the ML-KEM-768
//! exchange: the session it gives starts out upgraded, under the second
//! phase's keys derived by the same steps as `Session::upgrade`.

use ml_kem::kem::{Decapsulate, Encapsulate, DecapsulationKey, EncapsulationKey};
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::rngs::OsRng;
use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::{
    gcm, handshake_key, now_unix, open_gcm, parse_fields, put_fields, random_u32_nonzero, seal_gcm,
    Session, CAP_PQ, Error, MAX_SKEW_S, NONCE_SIZE, PSK_SIZE, TAG_SIZE,
};

pub const HYBRID_KEM_KEY_SIZE: usize = 1184;
pub const HYBRID_KEM_CIPHER_SIZE: usize = 1088;
pub const HYBRID_INIT_MIN: usize = 8 + 16 + TAG_SIZE;
pub const HYBRID_REPLY_MIN: usize = 8 + 4 + 16 + TAG_SIZE;
const HYBRID_LABEL: &[u8] = b"tsubasa-hybrid-v1|";

const FIELD_PATH: u8 = 3;

fn hybrid_init_key(psk: &[u8; PSK_SIZE], eph_c: &[u8]) -> [u8; PSK_SIZE] {
    let mut bind = HYBRID_LABEL.to_vec();
    bind.extend_from_slice(b"init|");
    bind.extend_from_slice(eph_c);
    handshake_key(psk, &bind)
}

fn hybrid_reply_key(psk: &[u8; PSK_SIZE], eph_c: &[u8], eph_s: &[u8]) -> [u8; PSK_SIZE] {
    let mut bind = HYBRID_LABEL.to_vec();
    bind.extend_from_slice(b"reply|");
    bind.extend_from_slice(eph_c);
    bind.extend_from_slice(eph_s);
    handshake_key(psk, &bind)
}

pub struct HybridInit {
    pub x25519: [u8; 32],
    pub kem_key: Vec<u8>,
    pub nonce: [u8; NONCE_SIZE],
    pub sealed: Vec<u8>,
}

pub struct HybridReply {
    pub x25519: [u8; 32],
    pub kem_cipher: Vec<u8>,
    pub nonce: [u8; NONCE_SIZE],
    pub sealed: Vec<u8>,
}

pub struct HybridInitiator {
    psk: [u8; PSK_SIZE],
    secret: StaticSecret,
    public: [u8; 32],
    dk: DecapsulationKey<MlKem768Params>,
    ek: Vec<u8>,
    min: u8,
    max: u8,
    caps: u64,
    path: Option<(u32, u8)>,
}

impl HybridInitiator {
    pub fn new(psk: [u8; PSK_SIZE]) -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret).to_bytes();
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let ek = ek.as_bytes().as_slice().to_vec();
        HybridInitiator {
            psk,
            secret,
            public,
            dk,
            ek,
            min: crate::crypto::MIN_VERSION,
            max: crate::crypto::VERSION,
            caps: crate::crypto::CAPABILITIES,
            path: None,
        }
    }

    pub fn offer(&mut self, min: u8, max: u8) {
        self.min = min;
        self.max = max;
    }
    pub fn announce(&mut self, caps: u64) {
        self.caps = caps;
    }
    pub fn for_path(&mut self, sid: u32, path: u8) {
        self.path = Some((sid, path));
    }

    /// The client's first flight: ephC, ek, nonce, sealed(timestamp|fields).
    pub fn init(&self, sealed_len: usize) -> Result<HybridInit, Error> {
        if sealed_len < HYBRID_INIT_MIN {
            return Err(Error::Short);
        }
        let eph_c = self.public;
        let aead = gcm(&hybrid_init_key(&self.psk, &eph_c));
        let mut nonce = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);
        let mut pt = vec![0u8; sealed_len - TAG_SIZE];
        pt[..8].copy_from_slice(&(now_unix() as u64).to_be_bytes());
        put_fields(&mut pt[8..], &[self.min, self.max], self.caps);
        if let Some((sid, path)) = self.path {
            let at = 8 + 4 + 10;
            if pt.len() < at + 7 {
                return Err(Error::Short);
            }
            pt[at] = FIELD_PATH;
            pt[at + 1] = 5;
            pt[at + 2..at + 6].copy_from_slice(&sid.to_be_bytes());
            pt[at + 6] = path;
        }
        let mut aad = Vec::with_capacity(32 + self.ek.len());
        aad.extend_from_slice(&eph_c);
        aad.extend_from_slice(&self.ek);
        let sealed = seal_gcm(&aead, &nonce, &pt, &aad);
        Ok(HybridInit {
            x25519: eph_c,
            kem_key: self.ek.clone(),
            nonce,
            sealed,
        })
    }

    /// Take the responder's reply; the session comes back already upgraded.
    pub fn finish(&self, r: &HybridReply) -> Result<Session, Error> {
        if r.kem_cipher.len() != HYBRID_KEM_CIPHER_SIZE || r.sealed.len() < HYBRID_REPLY_MIN {
            return Err(Error::Short);
        }
        let eph_c = self.public;
        let aead = gcm(&hybrid_reply_key(&self.psk, &eph_c, &r.x25519));
        let mut aad = Vec::with_capacity(32 + r.kem_cipher.len());
        aad.extend_from_slice(&r.x25519);
        aad.extend_from_slice(&r.kem_cipher);
        let pt = open_gcm(&aead, &r.nonce, &r.sealed, &aad)?;
        let raw_ts = u64::from_be_bytes(pt[0..8].try_into().unwrap());
        if raw_ts > i64::MAX as u64 {
            return Err(Error::Stale);
        }
        let ts = raw_ts as i64;
        let now = now_unix();
        if ts < now - MAX_SKEW_S || ts > now + MAX_SKEW_S {
            return Err(Error::Stale);
        }
        let sid = u32::from_be_bytes(pt[8..12].try_into().unwrap());
        let (versions, peer_caps) = parse_fields(&pt[12..])?;
        if sid == 0 {
            if versions.len() == 2 {
                return Err(Error::Version {
                    peer_min: versions[0], peer_max: versions[1],
                    min: self.min, max: self.max,
                });
            }
            return Err(Error::Malformed);
        }
        if versions.len() != 1 || versions[0] < self.min || versions[0] > self.max {
            return Err(Error::Version {
                peer_min: versions.first().copied().unwrap_or(0),
                peer_max: versions.last().copied().unwrap_or(0),
                min: self.min, max: self.max,
            });
        }
        let peer = PublicKey::from(r.x25519);
        let dh = self.secret.diffie_hellman(&peer);
        let ct = Ciphertext::<MlKem768>::try_from(r.kem_cipher.as_slice())
            .map_err(|_| Error::Malformed)?;
        let shared = self.dk.decapsulate(&ct).map_err(|_| Error::Auth)?;
        let session = Session::new(
            &self.psk,
            dh.as_bytes(),
            &eph_c,
            &r.x25519,
            sid,
            true,
            versions[0],
            self.caps | CAP_PQ,
            peer_caps | CAP_PQ,
        )?;
        if peer_caps & crate::crypto::CAP_ELSEWHERE != 0 {
            let spare = crate::crypto::field_spare(&pt[12..]);
            if !spare.is_empty() {
                session.set_spare(&spare);
            }
        }
        let mut transcript = HYBRID_LABEL.to_vec();
        transcript.extend_from_slice(&self.ek);
        transcript.extend_from_slice(&r.kem_cipher);
        session.upgrade(shared.as_slice(), &transcript)?;
        session.drop_first_phase();
        Ok(session)
    }
}

impl crate::crypto::Responder {
    /// Accept a hybrid init, sealing a reply of `reply_len` bytes. The session
    /// starts out upgraded, like the initiator's.
    pub fn accept_hybrid(
        &self,
        i: &HybridInit,
        reply_len: usize,
    ) -> Result<(HybridReply, Session), Error> {
        if i.kem_key.len() != HYBRID_KEM_KEY_SIZE || i.sealed.len() < HYBRID_INIT_MIN {
            return Err(Error::Short);
        }
        if reply_len < HYBRID_REPLY_MIN {
            return Err(Error::Short);
        }
        let aead = gcm(&hybrid_init_key(&self.psk, &i.x25519));
        let mut aad = Vec::with_capacity(32 + i.kem_key.len());
        aad.extend_from_slice(&i.x25519);
        aad.extend_from_slice(&i.kem_key);
        let pt = open_gcm(&aead, &i.nonce, &i.sealed, &aad)?;
        if pt.len() < 8 {
            return Err(Error::Malformed);
        }
        let raw_ts = u64::from_be_bytes(pt[0..8].try_into().unwrap());
        if raw_ts > i64::MAX as u64 {
            return Err(Error::Stale);
        }
        let ts = raw_ts as i64;
        let now = now_unix();
        if ts < now - MAX_SKEW_S || ts > now + MAX_SKEW_S {
            return Err(Error::Stale);
        }
        let (versions, peer_caps) = parse_fields(&pt[8..])?;
        if versions.len() != 2 || versions[0] > versions[1] {
            return Err(Error::Malformed);
        }
        let version = versions[1].min(self.max);
        if version < versions[0] || version < self.min {
            return Err(Error::Malformed);
        }
        let ek_bytes = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(
            i.kem_key.as_slice(),
        )
        .map_err(|_| Error::Malformed)?;
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_bytes);
        let (ct, shared) = ek.encapsulate(&mut OsRng).map_err(|_| Error::Malformed)?;
        let secret = StaticSecret::random_from_rng(OsRng);
        let eph_s = PublicKey::from(&secret).to_bytes();
        let peer = PublicKey::from(i.x25519);
        let dh = secret.diffie_hellman(&peer);
        let sid = random_u32_nonzero();
        let session = Session::new(
            &self.psk,
            dh.as_bytes(),
            &i.x25519,
            &eph_s,
            sid,
            false,
            version,
            self.caps | CAP_PQ,
            peer_caps | CAP_PQ,
        )?;
        let ct_bytes = ct.as_slice().to_vec();
        let mut transcript = HYBRID_LABEL.to_vec();
        transcript.extend_from_slice(&i.kem_key);
        transcript.extend_from_slice(&ct_bytes);
        session.upgrade(shared.as_slice(), &transcript)?;
        session.drop_first_phase();

        let mut nonce = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);
        let mut rpt = vec![0u8; reply_len - TAG_SIZE];
        rpt[..8].copy_from_slice(&(now as u64).to_be_bytes());
        rpt[8..12].copy_from_slice(&sid.to_be_bytes());
        put_fields(&mut rpt[12..], &[version], self.caps);
        let raead = gcm(&hybrid_reply_key(&self.psk, &i.x25519, &eph_s));
        let mut raad = Vec::with_capacity(32 + ct_bytes.len());
        raad.extend_from_slice(&eph_s);
        raad.extend_from_slice(&ct_bytes);
        let sealed = seal_gcm(&raead, &nonce, &rpt, &raad);
        Ok((
            HybridReply {
                x25519: eph_s,
                kem_cipher: ct_bytes,
                nonce,
                sealed,
            },
            session,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{derive_psk, CAP_STREAM};

    #[test]
    fn hybrid_roundtrip() {
        let psk = derive_psk(b"test-password");
        let mut init = HybridInitiator::new(psk);
        init.announce(CAP_STREAM | CAP_PQ);
        let hi = init.init(80).expect("init");

        let resp = crate::crypto::Responder::new(psk);
        let (hr, server) = resp.accept_hybrid(&hi, 80).expect("accept_hybrid");
        let client = init.finish(&hr).expect("finish");

        assert_eq!(client.id(), server.id());
        assert!(client.is_upgraded() && server.is_upgraded());
        assert_eq!(client.caps(), CAP_STREAM | CAP_PQ);

        let wire = client.seal(b"post-quantum").unwrap();
        let (pt, pk) = server.open(&wire).unwrap();
        assert_eq!(pt, b"post-quantum");
        assert!(pk.upgraded);
        assert_eq!(pk.number, 0);

        let back = server.seal(b"reply").unwrap();
        let (pt2, _) = client.open(&back).unwrap();
        assert_eq!(pt2, b"reply");
    }
}
