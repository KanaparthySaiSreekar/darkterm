# DarkTerm

An experiment in end-to-end encrypted, peer-to-peer chat in the terminal, written in Rust.

> **Do not use this for real conversations.** It is unfinished and unaudited, and it cannot send messages yet. See [Status](#status).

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

It builds and runs. Starting it creates your identity, opens the terminal UI and starts listening for peers. Tests cover the handshake, trust-on-first-use, encrypted storage, and two nodes connecting over QUIC on one machine.

Not finished:

- **Messages are not sent.** The encryption layer is not connected to the network layer, and typing a message says so.
- Setting up a Double Ratchet session from the handshake returns an error; it still has to be written.
- The key that encrypts saved session state is derived from the identity key, and the identity key itself is stored unencrypted. It should be protected by a passphrase.
- There has been no security audit.

## Threat model it aims for

Should protect against: someone reading traffic, a tampering relay, and a later key theft exposing old messages.

Does not try to protect against: a compromised device, or someone observing who talks to whom.

## Build

```bash
cargo test
cargo run        # Ctrl+C quits; the log is darkterm.log in the data folder
```
