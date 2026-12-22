# DarkTerm

An experiment in end-to-end encrypted, peer-to-peer chat in the terminal, written in Rust.

> **Do not use this for real conversations.** It is unfinished, unaudited, and does not build yet. See [Status](#status).

## Design

| Layer | Approach | Path |
|---|---|---|
| Identity | Ed25519 keys, with peer fingerprints pinned on first use | `src/identity/` |
| Key agreement | X3DH-style handshake | `src/crypto/handshake.rs` |
| Messages | Double Ratchet through `vodozemac`, the Matrix project's library | `src/crypto/ratchet.rs` |
| Network | libp2p over QUIC, with mDNS, Kademlia and relay discovery | `src/network/` |
| Storage | Session state and message log on disk | `src/state/` |
| Interface | Ratatui terminal UI | `src/ui/` |

## Status

Written: identity and trust storage, the handshake and ratchet modules, state storage, the discovery setup and the terminal UI.

Not finished:

- **Known issue:** it does not compile. The network code does not match the libp2p 0.54 API.
- The network and encryption layers are not connected, so messages typed in the UI are not sent.
- Saved session state is encrypted with a fixed all-zero key. It must be derived from a passphrase.
- The handshake uses a simplified Ed25519 to X25519 key conversion.
- There is no test suite and there has been no security audit.

## Threat model it aims for

Should protect against: someone reading traffic, a tampering relay, and a later key theft exposing old messages.

Does not try to protect against: a compromised device, or someone observing who talks to whom.

## Build

```bash
cargo check      # currently reports the libp2p errors above
```
