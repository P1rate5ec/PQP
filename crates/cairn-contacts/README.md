# cairn-contacts

> **Built against the oracle (plan unit P2-BUILD, 2026-11-30). AI-written, no human
> review; nothing here is reviewed or claimed secure.** The public API and constants are
> the oracle's; the tests under `tests/` pass. The `Unbuilt` error of the oracle stage is
> gone. X-Wing decapsulation never fails (ML-KEM implicit rejection): a changed
> ciphertext gives an unrelated secret and no tag opens, so there is no separate KEM
> failure path.

Phase 2 contacts (plan unit P2-ORACLE, 2026-11-30): device certificates and radio cards in
use with a platform time, revocation by a 32-byte preimage, the rotating medium-term key,
introductions ("introducer can read" until a KEM handshake with the seed mixed in, then
"introduced by"), cold contact (X-Wing to a medium-term key, replay cache, three-frame
handshake) and small sender-key groups. The normative text is
`docs/spec-drafts/v0.4/contacts.md` (draft §17). `no_std` with `alloc`,
`forbid(unsafe_code)`, builds for `riscv32imac-unknown-none-elf`.

## Oracle

| File | Covers |
|---|---|
| `tests/kat.rs` | Every §17 key-schedule formula against `tests/kat/kat_values.txt`, written by `tests/kat/gen_kat.py` (python3.11 standard library; HKDF self-checked against RFC 5869; method in the script) |
| `tests/certs.rs` | §17.3 time, §17.4.1 certificate and card rows CT-01 to CT-10, contact limit |
| `tests/revocation.rs` | §17.5 frame, outcomes, records FIFO, own-device revocation (CT-11), RV-01 at every length |
| `tests/introduction.rs` | §17.7 round trip checked byte for byte with the test's own keys, every IN row, forged introductions, the introducer unable to complete, revocation of the introducer |
| `tests/cold.rs` | §17.6 medium-term key rows MK-01 to MK-09 and rotation overlap; §17.8 round trip checked byte for byte, every CC row, replay cache and its stated outcome after eviction, no repeated ciphertext |
| `tests/groups.rs` | §17.9 layout and frames checked with the distributed chain key, every GR row, a removed member cannot read the next message, nothing delivered twice; review C-M1 (the distribution names the admin, proposed ruling P2S-2) |
| `tests/node_wiring.rs` | P2-SESSION (proposed rulings P2S-1, P2S-3): the session seed from an Established, cold contact, introduction and a group carried between nodes to working sessions, revocation deleting the session, registering a paired peer |

## Wiring into the node (P2-SESSION, 2026-12-22; AI-written, no human review)

`node::ContactNode` holds a `cairn_core::node::Node` booted with `NodeConfig::contacts`
(off by default) and this crate's state: frames 0x21 to 0x28 go to §17 before any tag
lookup, application types 0x03 and 0x04 come from the node's sessions
(`Node::take_contact_messages`), and every completed handshake saves a session from
`session::session_seed` (I Paired, R Pending, as a pairing). No session is made from an
introduction's early root. These are proposals P2S-1 and P2S-3, not adopted by the owner.
Not done: chunking of contact frames and of the session channel (a three-member group
distribution does not fit a Meshtastic session body), persistence of §17 state (RAM
only), a phone-side flow for the medium-term key. Review C-M2: every table element that
holds a secret is boxed; the heap scan is in `conformance/tests/m2_heap_scan.rs`.

Regenerate the known answers with
`python3.11 -I crates/cairn-contacts/tests/kat/gen_kat.py crates/cairn-contacts/tests/kat/kat_values.txt`.

## Dependencies

| Dependency | Why |
|---|---|
| `cairn-core` =0.0.0 | Certificate parsing and checks (v0.3 §5), the §4.2 combiner, `Fingerprint`, `Role` and the label registry the new labels must not collide with. |
| `cairn-primitives` =0.0.0 | X-Wing, AES-256-GCM-SIV, HKDF-SHA-256, SHA-256, Ed25519 and ML-DSA-65 verification, `Entropy`, `SecretBytes`. No new cryptographic dependency. |
| `cairn-store` =0.0.0 | The `Medium` trait of the node that `node::ContactNode` wraps (a workspace crate, already under `cairn-core`). |
| `subtle` 2 | Constant-time comparison of fingerprints, keys, tags and hashes; already in the tree through `cairn-primitives`, same requirement. |
| `zeroize` =1.9.2 | Wipes derived keys and seeds in the built crate; the version the core uses. |
| `ed25519-dalek` =3.0.0 (dev only, BSD-3-Clause) | Test identity signs certificates and medium-term key objects; already in the lock file. |
| `ml-dsa` =0.1.2 (dev only, Apache-2.0 OR MIT) | Deterministic ML-DSA-65 signing for the test identity; already in the lock file. |
