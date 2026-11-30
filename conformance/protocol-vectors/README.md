# Protocol test vectors (spec §16), candidates

AI-written, no human review. No security claim.

Test vectors in the format of `docs/spec/cairn-wire-v0.3.md` §16, made for the Stage 0 exit gate (plan U11, unit U11-EXIT-PREP, 2026-11-30). They live here, not under `tests/vectors/`, so that the owner can review them and promote them; once promoted they are protected (§16, `constraints.md`). Until then nothing here is protected, and no file here is a frozen oracle.

## How the values were computed

`gen_vectors.py` computes every value without the Cairn crates:

- SHA-256, HMAC-SHA-256 and HKDF (RFC 5869): the Python standard library (`hashlib`, `hmac`), Python 3.11.15.
- AES-256-GCM-SIV (RFC 8452) and X25519 (RFC 7748): the `cryptography` package 44.0.0, which uses OpenSSL (3.4.0 in its wheel). The Cairn crates use RustCrypto `aes-gcm-siv` and `x25519-dalek`, so the two sides share no code.
- Before writing, the program checks these against the RFC files the repository already holds: every non-empty case of `crates/cairn-primitives/tests/vectors/aes_256_gcm_siv_rfc8452.json` (SHA-256 `c8beca719fcb903382450f166f89b43a9654198a1f454676b3e06843d848142b`; `cryptography` refuses an empty plaintext, and every Cairn frame here has one), the Diffie-Hellman case of `x25519_rfc7748.json` (`5fce9de6c409da7fdcc94053b5d52a2a836b1bb0f625ee2e861da30a48f1360b`) and every case of `hkdf_sha256_rfc5869.json`. Their primary sources are in `crates/cairn-primitives/tests/vectors/SOURCE.md`.
- The derivations (§4.2 Combine, §5 fingerprints, §7.2 chain and entries, §7.1 frame and AAD, §7.6 resync entry and RESYNC plaintext, §9.1 step and epoch keys) were written from the spec text, not from the crate.
- Inputs are pseudorandom bytes, SHAKE-256 of `cairn-protocol-vectors/<vector>/<field>`, so a second run writes byte-identical files (checked once).
- Each file is validated against the §16 JSON Schema, which the program reads from the frozen spec itself (`jsonschema` 4.23.0, Draft 2020-12). `spec_sha256` in each file is the SHA-256 of the spec file, `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`.

To run it again (it needs no network once installed; the versions above are the ones used):

```
python3.11 -m venv <dir>
<dir>/bin/pip install cryptography==44.0.0 jsonschema==4.23.0
<dir>/bin/python conformance/protocol-vectors/gen_vectors.py
```

The cross-check is `crates/cairn-core/tests/protocol_vectors.rs` (in `make verify` through `cargo test --workspace`): it reads these files and checks each kind through the crate's public functions. All 7 tests passed on the first run against the crate; with one value changed in each file, all 7 failed.

## What is here

| File | §16 kind | Vectors | Notes |
|---|---|---|---|
| `s4_combine.json` | combine | 2 | One and three components; outputs ikm, prk, out. Component names are the hex of their ASCII bytes, because the §16 value type admits no other string. |
| `s5_fingerprint.json` | fingerprint | 2 | Identity key and radio card; key bytes are pseudorandom (not valid keys), which a fingerprint does not check. |
| `s7_message_entry.json` | message_entry | 4 | (j, i) = (0, 0), (0, 31), (1, 0), (5, 17); outputs bk_j, bk_next (BK_(j+1)) and the entry. |
| `s7_frame_seal.json` | frame_seal | 3 | DATA, DATA_RK, ACK. |
| `s7_frame_open.json` | frame_open | 7 | One accepted frame and the rejects M-01 to M-06 (input `held` lists the held entries; `resync` 1 marks a resync entry). |
| `s7_resync.json` | resync | 2 | Block 1 uncapped; block 300 capped. |
| `s9_ratchet_step.json` | ratchet_step | 3 | Step to epoch 1 without absorption, to epoch 4 with a Braid key (e_abs 2), and R-03 (an all-zero dh). |

One file per kind, not one per section as §16's first sentence says: §16's schema holds one `kind` per file, and §7 has four kinds.

## Not done (U11 still needs them, or the owner's word that they are not needed)

- **pairing** (§6): needs ML-KEM-1024, FrodoKEM-1344-SHAKE and X-Wing. None is in the Python standard library or `cryptography` 44.0.0, so no independent computation was available here; generated from the crate they would be "self-generated, not independent". Not made.
- **certificate** (§5): needs Ed25519 and ML-DSA-65 signatures; `cryptography` has Ed25519 but not ML-DSA-65. Not made.
- **braid_transition** (§10): incremental ML-KEM-768; no independent implementation here. Not made.
- **store_record** (§8) and **chunk** (§11): computable here (AES-256-GCM-SIV, HKDF, and the chunk code), not made in this pass.
- **"Every reject row of §13 has at least one vector"**: only M-01 to M-06 and R-03 have one.
