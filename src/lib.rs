//! ratchet-chat: end-to-end encrypted messaging over an untrusted relay.
//!
//! * `x3dh`    - authenticated key agreement (X3DH-style, no one-time prekeys)
//! * `ratchet` - Double Ratchet (X25519 + HKDF-SHA256 + ChaCha20-Poly1305)
//! * `wire`    - JSON messages exchanged with the relay
//! * `relay`   - WebSocket relay that only ever sees ciphertext
//! * `client`  - session management on top of the above

pub mod client;
pub mod hexser;
pub mod ratchet;
pub mod relay;
pub mod wire;
pub mod x3dh;
