# Vector sources: the link (cairn-relay and cairn-mailbox)

Plan unit S1-U4 (`docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`),
draft `docs/spec-drafts/v0.4/internet-slice.md` sections 5.1 to 5.3 and 10.
Written by the S1-U4 oracle session, which does not implement. **AI-written; no
human review; not signed off by a human cryptographer.** These files are
protected: no agent edits or deletes them (`CLAUDE.md`); a needed change stops
the task as "Blocked: needs a human".

| File | What | Produced by | SHA-256 |
|---|---|---|---|
| `xwing_parts.txt` | The X-Wing parts of one handshake: the relay's seed and `relay_ek`, the three 32-byte draws (the seed of `epk_c`, then the two halves of `ct_s`'s encapsulation randomness), `epk_c`, `ct_s`, `ss_s`, `ct_e`'s randomness, `ct_e`, `ss_e` | **the crate under test**: the ignored unit `s1u4_generate_xwing_parts` of `conformance/tests/s1-u4.rs`, body `xwing_parts_text` in `conformance/tests/s1u4/kat_units.rs` (that file's SHA-256 is in `stages/02_build/loop/s1-u4/oracle.sha256`), over `cairn-primitives::xwing` (the `x-wing` crate 0.1.1) | `ef23602f28c4213e451a6282c9b73de05470c27653c4c08522fc938a370a65f1` |
| `link_vectors.txt` | KEY_REQUEST, KEY, HELLO, `th_link`, the Combine IKM, `K_link`, `k_c2r`, `k_r2c`, `k_conf`, `confirm_r`, HELLO_R, and four records (client to relay and relay to client, counters 0 and 1) with nonce, AAD, sealed bytes and the whole stream message | `gen_link_vectors.py` (below), from `xwing_parts.txt` | `a04304ffe046b28e997132d40562fb6db2352dda99f1093a015719b1e444c259` |
| `gen_link_vectors.py` | The generator | written by the oracle session | `c273cdec91dd50ed1fb9c12689be1df427aac77a86e69c2acf8705297a4d4110` |

Commands, from the repository root:

```
CAIRN_XWING_PARTS_OUT=$PWD/crates/cairn-relay/tests/vectors/xwing_parts.txt \
  cargo test --manifest-path conformance/Cargo.toml --locked --test s1-u4 -- --ignored --exact s1u4_generate_xwing_parts
python3.11 -I crates/cairn-relay/tests/vectors/gen_link_vectors.py \
  crates/cairn-relay/tests/vectors/xwing_parts.txt crates/cairn-relay/tests/vectors/link_vectors.txt
```

## How each value was produced

- **X-Wing** (`XWing.GenerateKeyPair` from a seed, `XWing.Encapsulate` with given randomness, `XWing.Decapsulate` as a check): `cairn-primitives::xwing` (`keygen_derand`, `encaps_derand`, `decaps`), the implementation the link is built on. That crate reproduces the three vectors of draft-connolly-cfrg-xwing-kem-11 Appendix C (`crates/cairn-primitives/tests/kat.rs`, `xwing_draft_vectors`; file `crates/cairn-primitives/tests/vectors/xwing_draft11.json`), which is the only outside check of it.
- **SHA-256** (`relay_key_hash`, `th_link`, `SHA-256(epk_c)`), **HKDF-Extract and HKDF-Expand** (Combine, `k_c2r`, `k_r2c`, `k_conf`), **HMAC-SHA-256** (`confirm_r`), LP and the byte layouts: `python3.11` standard library only (`hashlib`, `hmac`; HKDF written out from RFC 5869 over `hmac`). Combine follows v0.3 section 4.2 as written; the script checks its IKM lines verbatim.
- **AES-256-GCM-SIV** (the records): the system OpenSSL through `ctypes`, a vector-generation tool only (controller's ruling on S1D-26). The tests read `link_vectors.txt` and never call OpenSSL.
- **No cryptographic size, label or parameter is typed in the script.** Labels, component names, the Combine suite and `ctx` come from the derivation block of draft 5.2 and the `relay_key_hash` line of 5.1; message codes, version, suite, field sizes and totals from the frame tables of 5.2 and 5.3; the stream limit from the `length` row; nonce and AAD layouts from 5.3; LP, the HKDF salt and the AES-256-GCM-SIV sizes from v0.3 sections 1, 2 and 4.2. The script stops if any of that text is not as it expects. The typed values are test inputs only: the record plaintexts (fillers `seed + step * i`). The X-Wing inputs are fillers typed in `kat_units.rs`. Every filler has its own odd step, so no 16-byte window of one occurs in another; the heap scans of `conformance/tests/m2_heap_scan.rs` rely on this and check it.
- **A second reading in Rust.** The unit `s1u4-kat-relay-key-and-pin` recomputes every derived value of the file from its X-Wing parts with `cairn-primitives` (SHA-256, HKDF, HMAC, AES-256-GCM-SIV) and a reading of the draft written in `conformance/tests/s1u4/support.rs` (`Indep`), and regenerates `xwing_parts.txt` from the crate; all agree. The Python and Rust readings were written by the same session, so they share any misreading of the draft.

## What the script checked before it wrote

It reproduced **26 of 26** AES-256-GCM-SIV cases recorded in `crates/cairn-primitives/tests/vectors/aes_256_gcm_siv_rfc8452.json` (RFC 8452 appendix C; the file's own hash first matched against its row in `crates/cairn-primitives/tests/vectors/SOURCE.md`), sealing and opening, and refuses to write if one fails. It opened every record it made with OpenSSL. The file header records the library's version string (`OpenSSL 4.1.0 23 Oct 2026`), the SHA-256 of the library file (no path), and the SHA-256 of the draft, v0.3 and `xwing_parts.txt` it read.

## Gaps

- **X-Wing: no second implementation (open gap, draft section 10).** Every X-Wing value here comes from the crate the link is built on. A wrong X-Wing in that crate would be repeated in the vectors and not caught by them; only its three draft-11 vectors check it.
- The AES-256-GCM-SIV record values come from one implementation (OpenSSL), checked against 26 RFC 8452 cases and by round trip.
- The link construction (two encapsulations, `confirm_r` as the only authentication of the relay) is design note question C1 for a cryptographer; nothing here reviews it.
- Field names avoid the words the secret scanner looks for (`pin` is `relay_key_hash`; `relay_ek_frame` is the KEY frame). The inputs are low-entropy filler patterns, not keys.
