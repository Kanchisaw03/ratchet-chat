# ratchet-chat

End-to-end encrypted chat in Rust. Two users establish a session with an
X3DH-style handshake and then talk over a **Double Ratchet** through a WebSocket
relay that only ever sees ciphertext.

Built to practice (and show) secure-messaging fundamentals: key agreement,
forward secrecy, post-compromise security, authenticated encryption, threat
modelling, and security-focused tests. **It is a learning project and has not been
audited. Do not use it to protect anything that matters.**

## Quick start

```bash
cargo test                                   # 19 unit tests + 9 end-to-end tests
cargo run --release --bin relay              # ws://127.0.0.1:9000

# two more terminals
cargo run --release --bin chat -- alice
cargo run --release --bin chat -- bob
# in alice's terminal:
/msg bob hello
/safety bob          # compare this number with bob's /safety alice, out of band
```

Commands: `/msg <user> <text>`, `/safety <user>`, `/quit`.

## Design

| Layer | What it does | Primitives |
|---|---|---|
| `x3dh` | Authenticated key agreement from a published prekey bundle | X25519, Ed25519 (signed prekey), HKDF-SHA256 |
| `ratchet` | Per-message keys, DH ratchet, skipped-key cache | X25519, HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305 |
| `relay` | Stores public bundles, forwards opaque envelopes | tokio, tokio-tungstenite |
| `client` | Session table, TOFU key pinning, safety numbers | |

Handshake (initiator Alice, responder Bob):

```
DH1 = DH(IK_a, SPK_b)   DH2 = DH(EK_a, IK_b)   DH3 = DH(EK_a, SPK_b)
SK  = HKDF(0xFF*32 || DH1 || DH2 || DH3)
AD  = IK_a || IK_b            (bound into every message's AEAD tag)
```

Bob's signed prekey doubles as his first ratchet key. Every message header
(`ratchet pubkey, previous chain length, message number`) is authenticated as
AEAD associated data together with `AD`.

## Security properties and where they are tested

| Property | Test |
|---|---|
| Both sides derive the same session key | `x3dh::both_sides_derive_same_key_and_ad` |
| Forged / swapped prekey bundles are rejected | `tampered_prekey_is_rejected`, `bundle_with_swapped_identity_is_rejected` |
| Forward secrecy (used message keys are gone) | `forward_secrecy_old_ciphertext_not_decryptable_by_later_state`, `replay_is_rejected` |
| Post-compromise security | `post_compromise_security_heals_after_fresh_dh_exchange` |
| Out-of-order and late messages | `out_of_order_within_a_chain`, `late_messages_from_previous_chain_after_dh_ratchet` |
| Tampering with ciphertext, header or AD | `tampered_ciphertext_...`, `tampered_header_fails`, `wrong_associated_data_fails` |
| Forged input cannot corrupt a session | same tests assert the session still works afterwards (atomic rollback) |
| DoS bound on skipped keys | `skip_limit_is_enforced_without_corrupting_state` |
| Relay never sees plaintext | `relay_only_ever_sees_ciphertext` |
| Name squatting / impersonation by a new key | `impersonator_reusing_a_name_...`, `duplicate_username_is_refused` |
| Both users get the same safety number | `safety_numbers_match_on_both_sides` |

## Threat model

* **Network attacker / honest-but-curious relay:** sees metadata (who talks to
  whom, when, message sizes) but not content.
* **Malicious relay:** can drop, delay or reorder messages, and can hand out
  attacker-controlled bundles on first contact. Clients verify the prekey
  signature, pin identities on first use (TOFU) and expose a safety number to
  compare out of band; a changed identity is refused.
* **Device compromise:** an attacker who copies a client's state can read
  messages until the next fresh DH exchange (see the "inside the window"
  assertion in the PCS test); earlier messages stay safe.

## Known limitations (by design, for scope)

* **No one-time prekeys.** The handshake has no replay protection and the first
  flight has weaker forward secrecy than full Signal X3DH.
* **No persistence.** Keys and sessions live in memory; restarting a client
  creates a new identity, and peers will refuse it (pinning) until they restart.
* **No TLS in the demo.** Use `wss://` behind a TLS terminator for anything real.
  Message content is still end-to-end encrypted, but metadata is not hidden.
* **No offline queue, group chat, or key rotation for the signed prekey.**
* **Metadata is visible to the relay.** No padding or sealed sender.
* Secrets are zeroized on drop where the crates support it, but this is not a
  hardened implementation (no `mlock`, no side-channel review).

## Roadmap

1. One-time prekeys + signed-prekey rotation
2. On-disk encrypted state (Argon2id-derived key) and session resumption
3. Offline message queue on the relay (still ciphertext-only)
4. Fuzz targets for `wire` parsing and `Ratchet::decrypt` (`cargo-fuzz`)
5. Property tests (`proptest`) for arbitrary reorder / drop / duplicate schedules

Tested with Rust 1.91.
