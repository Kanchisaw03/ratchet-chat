//! JSON messages exchanged between clients and the relay.
//!
//! The relay never sees plaintext: an `Envelope` carries only ratchet headers
//! and AEAD ciphertext (plus the public handshake header for first flights).

use serde::{Deserialize, Serialize};

use crate::hexser;
use crate::ratchet::Header;
use crate::x3dh::{InitHeader, PreKeyBundle};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    /// Present on first-flight messages until the peer has replied.
    pub init: Option<InitHeader>,
    pub header: Header,
    #[serde(with = "hexser")]
    pub ct: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Register { user: String, bundle: PreKeyBundle },
    Fetch { user: String },
    Send { to: String, envelope: Envelope },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Registered,
    Bundle {
        user: String,
        bundle: PreKeyBundle,
    },
    /// `from` is set by the relay from the sender's registered connection.
    Deliver {
        from: String,
        envelope: Envelope,
    },
    Error {
        message: String,
    },
}

pub fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 32
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
