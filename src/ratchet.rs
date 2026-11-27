//! Double Ratchet (Signal spec) with X25519 DH ratchet, HKDF-SHA256 root KDF,
//! HMAC-SHA256 chain KDF and ChaCha20-Poly1305 message encryption.
//!
//! Properties:
//! * forward secrecy: message keys are deleted after use, chain keys only move forward
//! * post-compromise security: every reply performs a fresh DH ratchet step
//! * out-of-order delivery: skipped message keys are cached (bounded by `MAX_SKIP`)
//! * failed decryptions never change session state (atomic rollback)

use std::collections::HashMap;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::hexser;

/// Max number of messages we are willing to skip in one chain (DoS bound).
pub const MAX_SKIP: u32 = 1000;
/// Max cached skipped keys overall.
pub const MAX_STORED_KEYS: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RatchetError {
    /// Authentication failed (tampered, wrong session, or wrong associated data).
    Decrypt,
    /// Too many messages skipped in one chain.
    TooManySkipped,
    /// Message number already consumed (replay) or too old.
    ReplayOrOld,
    /// We have no sending chain yet (responder must receive first).
    NoSendChain,
}

impl fmt::Display for RatchetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            RatchetError::Decrypt => "decryption failed",
            RatchetError::TooManySkipped => "too many skipped messages",
            RatchetError::ReplayOrOld => "replayed or already-consumed message",
            RatchetError::NoSendChain => "no sending chain yet; receive a message first",
        };
        write!(f, "{s}")
    }
}
impl std::error::Error for RatchetError {}

/// Message header: sender's current ratchet public key, length of the previous
/// sending chain, and the message number in the current chain.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    #[serde(with = "hexser")]
    pub dh: [u8; 32],
    pub pn: u32,
    pub n: u32,
}

impl Header {
    fn to_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[..32].copy_from_slice(&self.dh);
        out[32..36].copy_from_slice(&self.pn.to_be_bytes());
        out[36..].copy_from_slice(&self.n.to_be_bytes());
        out
    }
}

#[derive(Clone)]
pub struct Ratchet {
    dhs: StaticSecret,
    dhr: Option<[u8; 32]>,
    rk: [u8; 32],
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: HashMap<([u8; 32], u32), [u8; 32]>,
}

impl Drop for Ratchet {
    fn drop(&mut self) {
        self.rk.zeroize();
        if let Some(k) = self.cks.as_mut() {
            k.zeroize();
        }
        if let Some(k) = self.ckr.as_mut() {
            k.zeroize();
        }
        for v in self.skipped.values_mut() {
            v.zeroize();
        }
    }
}

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(rk), dh_out);
    let mut okm = [0u8; 64];
    hk.expand(b"ratchet-chat/v1/root", &mut okm)
        .expect("64 bytes is a valid HKDF output length");
    let mut new_rk = [0u8; 32];
    let mut ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    ck.copy_from_slice(&okm[32..]);
    okm.zeroize();
    (new_rk, ck)
}

/// Returns (next chain key, message key).
fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mk = {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(ck).expect("hmac accepts any key length");
        m.update(&[0x01]);
        m.finalize().into_bytes()
    };
    let next = {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(ck).expect("hmac accepts any key length");
        m.update(&[0x02]);
        m.finalize().into_bytes()
    };
    (next.into(), mk.into())
}

fn cipher_for(mk: &[u8; 32]) -> (ChaCha20Poly1305, [u8; 12]) {
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), mk);
    let mut okm = [0u8; 44];
    hk.expand(b"ratchet-chat/v1/msg", &mut okm)
        .expect("44 bytes is a valid HKDF output length");
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&okm[..32]));
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&okm[32..]);
    okm.zeroize();
    (cipher, nonce)
}

fn aad(ad: &[u8], header: &Header) -> Vec<u8> {
    let mut v = Vec::with_capacity(ad.len() + 40);
    v.extend_from_slice(ad);
    v.extend_from_slice(&header.to_bytes());
    v
}

impl Ratchet {
    /// Initiator (Alice): knows the responder's signed prekey and can send immediately.
    pub fn init_initiator(sk: [u8; 32], remote_spk: [u8; 32]) -> Self {
        let dhs = StaticSecret::random_from_rng(OsRng);
        let dh_out = dhs.diffie_hellman(&PublicKey::from(remote_spk)).to_bytes();
        let (rk, cks) = kdf_rk(&sk, &dh_out);
        Self {
            dhs,
            dhr: Some(remote_spk),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
        }
    }

    /// Responder (Bob): uses its signed prekey as the first ratchet key, must receive first.
    pub fn init_responder(sk: [u8; 32], spk_secret: StaticSecret) -> Self {
        Self {
            dhs: spk_secret,
            dhr: None,
            rk: sk,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
        }
    }

    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        ad: &[u8],
    ) -> Result<(Header, Vec<u8>), RatchetError> {
        let cks = self.cks.ok_or(RatchetError::NoSendChain)?;
        let (next, mut mk) = kdf_ck(&cks);
        self.cks = Some(next);
        let header = Header {
            dh: PublicKey::from(&self.dhs).to_bytes(),
            pn: self.pn,
            n: self.ns,
        };
        self.ns += 1;
        let (cipher, nonce) = cipher_for(&mk);
        mk.zeroize();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad(ad, &header),
                },
            )
            .map_err(|_| RatchetError::Decrypt)?;
        Ok((header, ct))
    }

    /// Decrypt a message. On any error the session state is left untouched.
    pub fn decrypt(
        &mut self,
        header: &Header,
        ct: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        let snapshot = self.clone();
        match self.try_decrypt(header, ct, ad) {
            Ok(pt) => Ok(pt),
            Err(e) => {
                *self = snapshot;
                Err(e)
            }
        }
    }

    fn try_decrypt(
        &mut self,
        header: &Header,
        ct: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        if let Some(mut mk) = self.skipped.remove(&(header.dh, header.n)) {
            let out = open(&mk, header, ct, ad);
            mk.zeroize();
            return out;
        }

        let new_chain = self.dhr != Some(header.dh);
        if new_chain {
            if self.ckr.is_some() {
                // Stash the unread tail of the previous receiving chain.
                self.skip_message_keys(header.pn)?;
            }
            self.dh_ratchet(header.dh);
        }
        if header.n < self.nr {
            return Err(RatchetError::ReplayOrOld);
        }
        self.skip_message_keys(header.n)?;

        let ckr = self.ckr.ok_or(RatchetError::Decrypt)?;
        let (next, mut mk) = kdf_ck(&ckr);
        self.ckr = Some(next);
        self.nr += 1;
        let out = open(&mk, header, ct, ad);
        mk.zeroize();
        out
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), RatchetError> {
        if until.saturating_sub(self.nr) > MAX_SKIP {
            return Err(RatchetError::TooManySkipped);
        }
        let (Some(mut ckr), Some(dhr)) = (self.ckr, self.dhr) else {
            return Ok(());
        };
        while self.nr < until {
            if self.skipped.len() >= MAX_STORED_KEYS {
                return Err(RatchetError::TooManySkipped);
            }
            let (next, mk) = kdf_ck(&ckr);
            ckr = next;
            self.skipped.insert((dhr, self.nr), mk);
            self.nr += 1;
        }
        self.ckr = Some(ckr);
        Ok(())
    }

    fn dh_ratchet(&mut self, remote: [u8; 32]) {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(remote);
        let dh_out = self.dhs.diffie_hellman(&PublicKey::from(remote)).to_bytes();
        let (rk, ckr) = kdf_rk(&self.rk, &dh_out);
        self.rk = rk;
        self.ckr = Some(ckr);
        self.dhs = StaticSecret::random_from_rng(OsRng);
        let dh_out = self.dhs.diffie_hellman(&PublicKey::from(remote)).to_bytes();
        let (rk, cks) = kdf_rk(&self.rk, &dh_out);
        self.rk = rk;
        self.cks = Some(cks);
    }

    /// Our current ratchet public key (changes on every DH ratchet step).
    pub fn current_public(&self) -> [u8; 32] {
        PublicKey::from(&self.dhs).to_bytes()
    }
}

fn open(mk: &[u8; 32], header: &Header, ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, RatchetError> {
    let (cipher, nonce) = cipher_for(mk);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ct,
                aad: &aad(ad, header),
            },
        )
        .map_err(|_| RatchetError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x3dh::{create_bundle, initiate, respond, Identity};

    const MSG: &[u8] = b"hello";

    fn pair() -> (Ratchet, Ratchet, Vec<u8>) {
        let a = Identity::generate();
        let b = Identity::generate();
        let (spk, bundle) = create_bundle(&b);
        let i = initiate(&a, &bundle).unwrap();
        let (sk, ad) = respond(&b, &spk, &i.init).unwrap();
        (
            Ratchet::init_initiator(i.sk, i.remote_spk),
            Ratchet::init_responder(sk, spk.secret()),
            ad,
        )
    }

    #[test]
    fn ping_pong_roundtrip() {
        let (mut a, mut b, ad) = pair();
        for i in 0..20u32 {
            let m = format!("a->b {i}");
            let (h, c) = a.encrypt(m.as_bytes(), &ad).unwrap();
            assert_eq!(b.decrypt(&h, &c, &ad).unwrap(), m.as_bytes());
            let m = format!("b->a {i}");
            let (h, c) = b.encrypt(m.as_bytes(), &ad).unwrap();
            assert_eq!(a.decrypt(&h, &c, &ad).unwrap(), m.as_bytes());
        }
    }

    #[test]
    fn responder_cannot_send_before_receiving() {
        let (_a, mut b, ad) = pair();
        assert_eq!(b.encrypt(MSG, &ad).err(), Some(RatchetError::NoSendChain));
    }

    #[test]
    fn many_messages_one_direction() {
        let (mut a, mut b, ad) = pair();
        for i in 0..50u32 {
            let (h, c) = a.encrypt(&i.to_be_bytes(), &ad).unwrap();
            assert_eq!(b.decrypt(&h, &c, &ad).unwrap(), i.to_be_bytes());
        }
    }

    #[test]
    fn out_of_order_within_a_chain() {
        let (mut a, mut b, ad) = pair();
        let msgs: Vec<_> = (0..5u8).map(|i| a.encrypt(&[i], &ad).unwrap()).collect();
        for &i in &[3usize, 0, 4, 2, 1] {
            let (h, c) = &msgs[i];
            assert_eq!(b.decrypt(h, c, &ad).unwrap(), vec![i as u8]);
        }
        assert!(b.skipped.is_empty(), "all cached keys must be consumed");
    }

    #[test]
    fn late_messages_from_previous_chain_after_dh_ratchet() {
        let (mut a, mut b, ad) = pair();
        let m0 = a.encrypt(b"m0", &ad).unwrap();
        let m1 = a.encrypt(b"m1", &ad).unwrap();
        let m2 = a.encrypt(b"m2", &ad).unwrap();
        // Bob only sees m0, replies; Alice ratchets and sends on a new chain.
        assert_eq!(b.decrypt(&m0.0, &m0.1, &ad).unwrap(), b"m0");
        let r = b.encrypt(b"reply", &ad).unwrap();
        assert_eq!(a.decrypt(&r.0, &r.1, &ad).unwrap(), b"reply");
        let m3 = a.encrypt(b"m3", &ad).unwrap();
        assert_ne!(m3.0.dh, m2.0.dh, "new chain must use a new ratchet key");
        // m3 arrives before m1 and m2.
        assert_eq!(b.decrypt(&m3.0, &m3.1, &ad).unwrap(), b"m3");
        assert_eq!(b.decrypt(&m2.0, &m2.1, &ad).unwrap(), b"m2");
        assert_eq!(b.decrypt(&m1.0, &m1.1, &ad).unwrap(), b"m1");
    }

    #[test]
    fn replay_is_rejected() {
        let (mut a, mut b, ad) = pair();
        let (h, c) = a.encrypt(MSG, &ad).unwrap();
        assert!(b.decrypt(&h, &c, &ad).is_ok());
        assert_eq!(
            b.decrypt(&h, &c, &ad).err(),
            Some(RatchetError::ReplayOrOld)
        );
    }

    #[test]
    fn tampered_ciphertext_fails_and_leaves_state_intact() {
        let (mut a, mut b, ad) = pair();
        let (h1, c1) = a.encrypt(b"one", &ad).unwrap();
        let (h2, c2) = a.encrypt(b"two", &ad).unwrap();
        let mut bad = c2.clone();
        bad[0] ^= 0x80;
        assert_eq!(b.decrypt(&h2, &bad, &ad).err(), Some(RatchetError::Decrypt));
        // The forged message must not have advanced or poisoned the session.
        assert_eq!(b.decrypt(&h1, &c1, &ad).unwrap(), b"one");
        assert_eq!(b.decrypt(&h2, &c2, &ad).unwrap(), b"two");
    }

    #[test]
    fn tampered_header_fails() {
        let (mut a, mut b, ad) = pair();
        let (mut h, c) = a.encrypt(MSG, &ad).unwrap();
        h.pn += 1;
        assert_eq!(b.decrypt(&h, &c, &ad).err(), Some(RatchetError::Decrypt));
        h.pn -= 1;
        assert!(b.decrypt(&h, &c, &ad).is_ok());
    }

    #[test]
    fn wrong_associated_data_fails() {
        let (mut a, mut b, ad) = pair();
        let (h, c) = a.encrypt(MSG, &ad).unwrap();
        assert_eq!(
            b.decrypt(&h, &c, b"other ad").err(),
            Some(RatchetError::Decrypt)
        );
        assert!(b.decrypt(&h, &c, &ad).is_ok());
    }

    #[test]
    fn skip_limit_is_enforced_without_corrupting_state() {
        let (mut a, mut b, ad) = pair();
        let first = a.encrypt(b"first", &ad).unwrap();
        for _ in 0..(MAX_SKIP + 1) {
            a.encrypt(b"x", &ad).unwrap();
        }
        let far = a.encrypt(b"far", &ad).unwrap();
        assert_eq!(
            b.decrypt(&far.0, &far.1, &ad).err(),
            Some(RatchetError::TooManySkipped)
        );
        assert!(b.skipped.is_empty());
        assert_eq!(b.decrypt(&first.0, &first.1, &ad).unwrap(), b"first");
    }

    #[test]
    fn ratchet_key_rotates_on_every_reply() {
        let (mut a, mut b, ad) = pair();
        let (h, c) = a.encrypt(MSG, &ad).unwrap();
        let a1 = h.dh;
        b.decrypt(&h, &c, &ad).unwrap();
        let (h, c) = b.encrypt(MSG, &ad).unwrap();
        let b1 = h.dh;
        a.decrypt(&h, &c, &ad).unwrap();
        let (h, _c) = a.encrypt(MSG, &ad).unwrap();
        assert_ne!(h.dh, a1);
        assert_ne!(b1, a1);
        assert_eq!(a.current_public(), h.dh);
    }

    #[test]
    fn same_plaintext_never_produces_same_ciphertext() {
        let (mut a, _b, ad) = pair();
        let (_, c1) = a.encrypt(MSG, &ad).unwrap();
        let (_, c2) = a.encrypt(MSG, &ad).unwrap();
        assert_ne!(c1, c2);
    }

    #[test]
    fn post_compromise_security_heals_after_fresh_dh_exchange() {
        let (mut a, mut b, ad) = pair();
        let (h, c) = a.encrypt(b"hi", &ad).unwrap();
        b.decrypt(&h, &c, &ad).unwrap();
        let (h, c) = b.encrypt(b"hey", &ad).unwrap();
        a.decrypt(&h, &c, &ad).unwrap();

        // Attacker steals Alice's complete state here (including her ratchet secret).
        let stolen = a.clone();

        // Round 2: Bob answers Alice's *stolen* ratchet key. The attacker can still follow.
        let (h, c) = a.encrypt(b"after compromise", &ad).unwrap();
        b.decrypt(&h, &c, &ad).unwrap();
        let (h_in_window, c_in_window) = b.encrypt(b"inside the window", &ad).unwrap();
        a.decrypt(&h_in_window, &c_in_window, &ad).unwrap();
        let mut attacker = stolen.clone();
        assert_eq!(
            attacker.decrypt(&h_in_window, &c_in_window, &ad).unwrap(),
            b"inside the window",
            "documented limitation: the compromise window lasts until the next fresh DH key"
        );

        // Round 3: Alice sends a brand-new ratchet key the attacker never saw the secret of,
        // and Bob answers it. Everything from here on is out of the attacker's reach.
        let (h, c) = a.encrypt(b"healing step", &ad).unwrap();
        b.decrypt(&h, &c, &ad).unwrap();
        let (h_after, c_after) = b.encrypt(b"after healing", &ad).unwrap();

        let mut locked_out = stolen.clone();
        assert!(
            locked_out.decrypt(&h_after, &c_after, &ad).is_err(),
            "stolen state must not be able to follow after a fresh DH exchange"
        );
        assert_eq!(
            a.decrypt(&h_after, &c_after, &ad).unwrap(),
            b"after healing"
        );
    }

    #[test]
    fn forward_secrecy_old_ciphertext_not_decryptable_by_later_state() {
        let (mut a, mut b, ad) = pair();
        let (h, c) = a.encrypt(b"old", &ad).unwrap();
        b.decrypt(&h, &c, &ad).unwrap();
        // Attacker steals Bob's state *after* delivery: the key for `old` is gone.
        let mut stolen = b.clone();
        assert!(stolen.skipped.is_empty());
        assert_eq!(
            stolen.decrypt(&h, &c, &ad).err(),
            Some(RatchetError::ReplayOrOld)
        );
    }
}
