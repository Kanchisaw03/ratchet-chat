//! X3DH-style authenticated key agreement.
//!
//! Each user has a long-term identity (Ed25519 signing key + X25519 DH key)
//! and a signed prekey (X25519). The initiator computes
//!
//!   DH1 = DH(IK_a, SPK_b)   DH2 = DH(EK_a, IK_b)   DH3 = DH(EK_a, SPK_b)
//!   SK  = HKDF(0xFF*32 || DH1 || DH2 || DH3)
//!
//! Simplification vs. the Signal spec: there are no one-time prekeys, so the
//! handshake itself has no replay protection and the first flight has weaker
//! forward secrecy (see README).

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::hexser;

#[derive(Debug, PartialEq, Eq)]
pub enum X3dhError {
    BadSignature,
    BadKey,
    NonContributory,
}

impl fmt::Display for X3dhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            X3dhError::BadSignature => write!(f, "prekey signature does not verify"),
            X3dhError::BadKey => write!(f, "malformed public key"),
            X3dhError::NonContributory => write!(f, "degenerate Diffie-Hellman output"),
        }
    }
}
impl std::error::Error for X3dhError {}

/// Public half of a long-term identity.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct IdentityPublic {
    #[serde(with = "hexser")]
    pub sign: [u8; 32],
    #[serde(with = "hexser")]
    pub dh: [u8; 32],
}

impl IdentityPublic {
    fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.sign);
        out[32..].copy_from_slice(&self.dh);
        out
    }
}

/// Long-term identity (secret).
pub struct Identity {
    sign: SigningKey,
    dh: StaticSecret,
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            sign: SigningKey::generate(&mut OsRng),
            dh: StaticSecret::random_from_rng(OsRng),
        }
    }

    pub fn public(&self) -> IdentityPublic {
        IdentityPublic {
            sign: self.sign.verifying_key().to_bytes(),
            dh: PublicKey::from(&self.dh).to_bytes(),
        }
    }
}

/// Signed prekey (secret half kept locally).
pub struct SignedPreKey {
    secret: StaticSecret,
}

impl SignedPreKey {
    pub fn secret(&self) -> StaticSecret {
        self.secret.clone()
    }
}

/// What a user publishes to the relay so others can start a session.
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct PreKeyBundle {
    pub identity: IdentityPublic,
    #[serde(with = "hexser")]
    pub spk: [u8; 32],
    #[serde(with = "hexser")]
    pub spk_sig: [u8; 64],
}

/// Sent by the initiator alongside its first message(s).
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct InitHeader {
    pub identity: IdentityPublic,
    #[serde(with = "hexser")]
    pub ek: [u8; 32],
}

fn spk_sig_msg(ik_dh: &[u8; 32], spk: &[u8; 32]) -> Vec<u8> {
    let mut m = b"ratchet-chat/v1/spk".to_vec();
    m.extend_from_slice(ik_dh);
    m.extend_from_slice(spk);
    m
}

pub fn create_bundle(id: &Identity) -> (SignedPreKey, PreKeyBundle) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let spk = PublicKey::from(&secret).to_bytes();
    let public = id.public();
    let sig = id.sign.sign(&spk_sig_msg(&public.dh, &spk));
    (
        SignedPreKey { secret },
        PreKeyBundle {
            identity: public,
            spk,
            spk_sig: sig.to_bytes(),
        },
    )
}

fn dh(secret: &StaticSecret, public: &[u8; 32]) -> Result<[u8; 32], X3dhError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    if !shared.was_contributory() {
        return Err(X3dhError::NonContributory);
    }
    Ok(shared.to_bytes())
}

fn derive_sk(dh1: [u8; 32], dh2: [u8; 32], dh3: [u8; 32]) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(32 * 4);
    ikm.extend_from_slice(&[0xFF; 32]);
    ikm.extend_from_slice(&dh1);
    ikm.extend_from_slice(&dh2);
    ikm.extend_from_slice(&dh3);
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &ikm);
    let mut sk = [0u8; 32];
    hk.expand(b"ratchet-chat/v1/x3dh", &mut sk)
        .expect("32 bytes is a valid HKDF output length");
    sk
}

/// Output of the initiator side of the handshake.
pub struct Initiated {
    pub init: InitHeader,
    pub sk: [u8; 32],
    /// Associated data bound into every ratchet message: IK_a || IK_b (DH keys).
    pub ad: Vec<u8>,
    /// The responder's signed prekey, used as its first ratchet key.
    pub remote_spk: [u8; 32],
}

pub fn initiate(id: &Identity, bundle: &PreKeyBundle) -> Result<Initiated, X3dhError> {
    let vk = VerifyingKey::from_bytes(&bundle.identity.sign).map_err(|_| X3dhError::BadKey)?;
    let sig = Signature::from_bytes(&bundle.spk_sig);
    vk.verify(&spk_sig_msg(&bundle.identity.dh, &bundle.spk), &sig)
        .map_err(|_| X3dhError::BadSignature)?;

    let ek = StaticSecret::random_from_rng(OsRng);
    let ek_pub = PublicKey::from(&ek).to_bytes();

    let dh1 = dh(&id.dh, &bundle.spk)?;
    let dh2 = dh(&ek, &bundle.identity.dh)?;
    let dh3 = dh(&ek, &bundle.spk)?;

    let me = id.public();
    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(&me.dh);
    ad.extend_from_slice(&bundle.identity.dh);

    Ok(Initiated {
        init: InitHeader {
            identity: me,
            ek: ek_pub,
        },
        sk: derive_sk(dh1, dh2, dh3),
        ad,
        remote_spk: bundle.spk,
    })
}

/// Responder side. Returns (shared key, associated data).
pub fn respond(
    id: &Identity,
    spk: &SignedPreKey,
    init: &InitHeader,
) -> Result<([u8; 32], Vec<u8>), X3dhError> {
    let dh1 = dh(&spk.secret, &init.identity.dh)?;
    let dh2 = dh(&id.dh, &init.ek)?;
    let dh3 = dh(&spk.secret, &init.ek)?;

    let me = id.public();
    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(&init.identity.dh);
    ad.extend_from_slice(&me.dh);
    Ok((derive_sk(dh1, dh2, dh3), ad))
}

/// Human-comparable fingerprint of two identities (same on both sides).
/// Users compare it out-of-band to detect a malicious relay.
pub fn safety_number(a: &IdentityPublic, b: &IdentityPublic) -> String {
    let mut ids = [a.to_bytes(), b.to_bytes()];
    ids.sort();
    let mut h = Sha256::new();
    h.update(b"ratchet-chat/v1/safety");
    h.update(ids[0]);
    h.update(ids[1]);
    let d = h.finalize();
    let groups: Vec<String> = (0..6)
        .map(|i| {
            let mut buf = [0u8; 8];
            buf[3..].copy_from_slice(&d[i * 5..i * 5 + 5]);
            format!("{:05}", u64::from_be_bytes(buf) % 100_000)
        })
        .collect();
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_same_key_and_ad() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let (spk, bundle) = create_bundle(&bob);
        let i = initiate(&alice, &bundle).unwrap();
        let (sk, ad) = respond(&bob, &spk, &i.init).unwrap();
        assert_eq!(sk, i.sk);
        assert_eq!(ad, i.ad);
    }

    #[test]
    fn tampered_prekey_is_rejected() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let (_spk, mut bundle) = create_bundle(&bob);
        bundle.spk[0] ^= 1;
        assert_eq!(
            initiate(&alice, &bundle).err(),
            Some(X3dhError::BadSignature)
        );
    }

    #[test]
    fn bundle_with_swapped_identity_is_rejected() {
        // A relay substituting its own identity key but keeping Bob's signed prekey.
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let (_spk, mut bundle) = create_bundle(&bob);
        bundle.identity = mallory.public();
        assert!(initiate(&alice, &bundle).is_err());
    }

    #[test]
    fn different_peers_get_different_keys() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let carol = Identity::generate();
        let (_s1, b1) = create_bundle(&bob);
        let (_s2, b2) = create_bundle(&carol);
        assert_ne!(
            initiate(&alice, &b1).unwrap().sk,
            initiate(&alice, &b2).unwrap().sk
        );
    }

    #[test]
    fn safety_number_is_symmetric_and_identity_specific() {
        let a = Identity::generate().public();
        let b = Identity::generate().public();
        let c = Identity::generate().public();
        assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
        assert_ne!(safety_number(&a, &b), safety_number(&a, &c));
    }
}
