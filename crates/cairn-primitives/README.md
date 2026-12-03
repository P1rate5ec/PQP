# cairn-primitives

Fail-closed wrappers over pinned third-party cryptographic libraries. This crate
implements no primitive: every operation is a call into a library, behind
an interface where a failure returns a `PrimError` and delivers no output.
None of the libraries has been audited for this project, one is a 0.0.x release
(`libcrux-ml-kem` 0.0.11) and one is a vendored copy modified in this repository
(`frodo-kem-rs` 0.9.2, see `vendor/README.md`). The tests here show that the
wrappers call the libraries correctly; see "What this does not claim".
`no_std` with `alloc`, no `unsafe`, no operating-system random source (all
randomness enters through the `Entropy` trait, so it builds for
`riscv32imac-unknown-none-elf`).

## Interface

| Item | What it is |
|---|---|
| `PrimError` | `Entropy`, `InvalidLength`, `InvalidPublicKey`, `InvalidSecretKey`, `AuthenticationFailed`, `OutputTooLong`. Unit variants only, so an error cannot carry plaintext or key material. `InvalidSecretKey` is a decapsulation key that fails its FIPS 203 hash check. |
| `SecretBytes<N>` | Secret bytes, zeroized on drop; `Debug` prints `SecretBytes(..)`; equality is constant-time; no `Clone`. |
| `Entropy`, `CheckedEntropy` | The platform supplies an `Entropy`. `CheckedEntropy` wraps one and refuses (and wipes) a draw of 16 or more bytes whose bytes are all equal, or that repeats one of the last eight draws. It is a sanity check against a stuck source, not a randomness test. |
| `hkdf_sha256`, `hkdf_extract_sha256`, `hkdf_expand_sha256` | HKDF (RFC 5869) with SHA-256, the KDF the specification uses everywhere: one call, or Extract (returns the PRK as `SecretBytes<32>`) and Expand separately. More than 255 * 32 = 8160 bytes of output is `OutputTooLong` and `out` is wiped. |
| `hmac_sha256`, `hmac_sha256_verify` | HMAC-SHA-256 for any key length. `hmac_sha256_verify` accepts a full 32-byte tag only (`InvalidLength` otherwise) and compares in constant time with `subtle` (`AuthenticationFailed`). The tag is returned as a plain array because a MAC tag is public once sent; a caller that uses a tag as a key wraps it in `SecretBytes`. |
| `aead` | AES-256-GCM-SIV (RFC 8452): `try_seal` returns `Result<ciphertext \|\| tag>`; `open` returns `InvalidLength` below 16 bytes and `AuthenticationFailed` for any bad tag, ciphertext, nonce or AAD. |
| `x25519` | `keygen`, `public_key` (the public key of a given secret, for the pairing draw `x_0` of §6.5, checked against RFC 7748 §6.1 in `tests/x25519_public.rs`), `dh`. An all-zero shared secret (a low-order public key) is `InvalidPublicKey`, compared in constant time. |
| `mlkem768`, `mlkem1024`, `xwing` | `keygen`, `encaps`, `decaps` with fixed-size arrays, plus `keygen_derand` and `encaps_derand` that take the seed as `SecretBytes` and draw nothing (`keygen` and `encaps` draw, then call them), and `KEYGEN_SEED_LEN` and `ENCAPS_SEED_LEN`. `encaps` rejects a public key that fails the FIPS 203 encapsulation-key check with `InvalidPublicKey`. The ML-KEM modules also have `check_ek`, that check alone (no encapsulation, no entropy), which the C1a rekey runs when an EK object completes (draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8 T5). `decaps` of a modified ciphertext returns a different secret (implicit rejection), never an error. The ML-KEM modules also have `DecapsKey::from_expanded_bytes` (`#[doc(hidden)]`, used for the NIST decapsulation vectors; a failed key check is `InvalidSecretKey`). |
| `hash` | `sha256(parts)` and `sha3_256(parts)` over the concatenation of a list of parts. |
| `sig` | Verification only (no signing key and no signing code path): `ed25519_verify` (strict verification, see below) and `mldsa65_verify` (FIPS 204 `ML-DSA.Verify`, empty context string, specification section 5). Fixed-size array arguments; lengths from the libraries' own types. |
| `mlkem768_inc` | Incremental ML-KEM-768 for the Braid (specification section 10): `keygen_derand`, `validate_ek`, `encaps1_derand`, `encaps2` (takes the header and refuses a vector that does not match it, `InvalidPublicKey`; the caller must pass the header given to `encaps1_derand` and must not use that call's shared secret before `encaps2` returns `Ok`), `decaps`, with the key in the standard 2400-byte form and the state saved between the two encapsulation parts. `DecapsKey` and `EncapsState` are wiped on drop, never `Clone`, and print `(..)`. |
| `frodo1344` (feature `pairing-frodo`) | FrodoKEM-1344-SHAKE: `keygen`, `keygen_derand`, `encaps`, `encaps_derand`, `decaps`. `decaps` returns the shared secret only and wipes the decrypted message (advisory `GHSA-9p4m-92ff-mw8p`); the test `frodo_wrapper_exposes_no_message` pins the type of `decaps`, and `compile_fail` doc tests try to take a second value from it and to read the key field. Public keys and ciphertexts are `Vec<u8>` (21,520 and 21,696 bytes) so they stay off a small stack. |

Draw sizes: ML-KEM key generation draws 64 bytes (`d || z`), encapsulation 32;
X-Wing key generation draws 32 bytes, encapsulation 64; X25519 draws 32; FrodoKEM-1344-SHAKE key generation draws 112 bytes and encapsulation 96 (message, then the public salt), the values taken by the pinned implementation (specification section 6.5 "UNSOURCED", recorded in `tests/phase1_frodo.rs` and to be recorded in the Task 16 pairing vectors).
Lengths of the ML-KEM-1024 and X-Wing items come from the libraries' type-level
constants and are asserted in `tests/kat.rs` against the quoted tables in FIPS 203
and the X-Wing draft.

The generic combiner of specification section 4 is not here; it is `combine.rs` in `cairn-core`.

## Dependencies

Each is pinned exactly (`=`) because a primitive's version is a security decision.

| Dependency | Why |
|---|---|
| `aes-gcm-siv` 0.12.1 | RustCrypto's AES-256-GCM-SIV (RFC 8452); nonce-misuse-resistant AEAD for the payload. |
| `aes` 0.9.4, `polyval` 0.7.3 | Listed directly only to switch on their `zeroize` feature, so the AES key schedule and POLYVAL state that `aes-gcm-siv` builds are wiped on drop (both are already in the tree). |
| `x25519-dalek` 3.0.0 | The widely used X25519 (RFC 7748) implementation, for the classical half of the hybrid and for plain DH. |
| `hkdf` 0.13.0 | RustCrypto HKDF (RFC 5869). It has no `zeroize` feature. Its `Hkdf` holds only a keyed HMAC, whose SHA-256 states the `sha2` feature below wipes on drop; the PRK that `extract` returns is a plain array (this crate copies it into `SecretBytes` and wipes its own copy). |
| `hmac` 0.13.0 (features `zeroize`) | RustCrypto HMAC, for `hmac_sha256`; already in the tree as a dependency of `hkdf`, listed directly so the wrapper does not rely on a transitive crate. The feature (`digest/zeroize`) wipes `digest`'s buffers and output wrappers on drop; it added no package to `Cargo.lock` (cross-family reviews, Kimi 1 / Grok 3, 2026-12-02). |
| `sha2` 0.11.1 (features `zeroize`) | SHA-256 for HKDF, HMAC and the `CheckedEntropy` repeat check. The specification uses no SHA-512, so nothing here does. The feature wipes the SHA-256 state on drop, which is where HMAC's keyed inner and outer states live; it added no package to `Cargo.lock`. |
| `ml-kem` 0.3.4 | RustCrypto ML-KEM (FIPS 203). It performs the FIPS 203 encapsulation-key check itself (`EncapsulationKey::new`, modulus check), so no check is written here. |
| `x-wing` 0.1.1 | RustCrypto X-Wing (X25519 + ML-KEM-768). It declares itself draft 06; the draft 11 vectors in `tests/vectors/xwing_draft11.json` pass. |
| `zeroize` 1 | Wipes secrets on drop and wipes buffers on failure. |
| `subtle` 2 | Constant-time comparison for tags, secrets and the zero-secret check. |
| `ed25519-dalek` 3.0.0 (features `zeroize`) | Ed25519 verification (RFC 8032) for the identity certificate; BSD-3-Clause; uses the `curve25519-dalek` already in the tree. Gate record: `stages/00_design/output/dependency_gate_signatures.md`. |
| `ml-dsa` 0.1.2 (features `zeroize`) | RustCrypto ML-DSA (FIPS 204), verification only. |
| `sha3` 0.12.0 (features `zeroize`) | RustCrypto SHA3-256 for `hash::sha3_256` and the Braid header hash; `libcrux-sha3` failed the advisory gate and has no streaming interface. The feature wipes the Keccak state and cursor on drop (`sponge-cursor/zeroize`); `sponge-cursor` and `zeroize` were already in `Cargo.lock`, so no package was added. `tests/zeroize_features.rs` fails if the features are switched off. |
| `libcrux-ml-kem` 0.0.11 (features `mlkem768`, `incremental`) | The only maintained library with the incremental ML-KEM-768 interface the Braid needs (specification section 10.1; spike `spikes/incremental-mlkem/RESULT.md`). Pre-1.0, no MSRV, an `Error` type that cannot be named downstream; every call site maps its error to `PrimError`. `cargo deny` reports `RUSTSEC-2026-0173` (`proc-macro-error2` unmaintained, a build-time helper of its `hax-lib-macros`): ignored by ID in `deny.toml`, to be re-checked at every version change. |
| `frodo-kem-rs` 0.9.2, vendored (optional, feature `pairing-frodo`) | FrodoKEM-1344-SHAKE. The `no_std` patch plus the 2026-11-20 safe XOF rewrite live in `vendor/frodo-kem-rs-nostd` (see `vendor/README.md`). The configuration Cairn builds forbids `unsafe`. Never audited, one maintainer. Not a workspace member, so workspace lints, `rustfmt` and `clippy` do not apply to it. |
| `serde_json`, `hex` (dev only) | Read the vector files in the tests. |

`default-features = false` everywhere; `ml-kem` keeps `alloc` so its large keys
sit on the heap rather than the stack of a small device.

## Evidence

- `tests/kat.rs`: one test per vector file. Vectors come from RFC 8452, RFC 7748,
  RFC 5869, RFC 4231, the X-Wing draft, Project Wycheproof and NIST ACVP; `tests/vectors/SOURCE.md`
  lists the URL, retrieval date and SHA-256 of each, and each test asserts the file
  hash against it. The vector files are protected.
- `tests/negative.rs`: tag and ciphertext bit flips, wrong AAD, short input, low-order
  X25519 points, malformed ML-KEM keys, implicit rejection, bad entropy, HKDF limit, every single-bit flip of an HMAC tag and wrong-length tags.
- `tests/frodo_kat.rs`: FrodoKEM-1344-SHAKE sizes (against the specification's Table A.5) and decapsulation known answers, only with
  `--features pairing-frodo`.
- `tests/phase1_kat.rs`: SHA-256 and SHA3-256 (NIST ACVP), Ed25519 (RFC 8032 and Wycheproof), ML-DSA-65 (NIST ACVP sigVer and Wycheproof), the incremental
  ML-KEM-768 (the ACVP keygen, encapsulation, decapsulation and key-check cases, plus cross checks against RustCrypto `ml-kem`), the derandomised functions
  against the X-Wing draft and ACVP, and `try_seal` against RFC 8452. `tests/phase1_negative.rs`: the secret-key error, stricter copies of two weak guards in
  the protected `kat.rs` and `common/mod.rs` (the iterated X25519 vectors must be compared; a vector's hash must be in its own File SHA-256 column, not only
  anywhere in its row, and in `protected.sha256`), and inputs that must be refused without a panic. `tests/phase1_frodo.rs`: the FrodoKEM wrapper.
  `scripts/check_entropy_sites.py` (a line of `make verify`) fails unless there is exactly one non-test `impl ... Entropy for` (`CheckedEntropy`) and
  exactly one non-test `CheckedEntropy::new` call, in `cairn-core/src/node.rs`.

## Entropy sites and the `rand` crate

`scripts/check_entropy_sites.py` is a text check, a tripwire and not a proof. It matches `impl ... Entropy for ...` with any generics, path prefix and self
type, refuses `Entropy` imported under another name, refuses a `macro_rules!` body that implements `Entropy`, and treats a file as test code only when a
`#[cfg(test)] mod` declaration reaches it. It cannot see procedural macros, `build.rs` output, implementations in dependencies or in directories other than
`crates/*/src`, or an `include!` of generated code; those need a human review.

`rand` 0.10.4 is in the bare-metal graph: `libcrux-ml-kem` enables the default feature of `libcrux-traits`, which pulls `rand`, but without `getrandom`. No
operating-system random source is linked. Show it with
`cargo tree -e normal --target riscv32imac-unknown-none-elf -p cairn-primitives --locked -i rand` (the path is `libcrux-ml-kem` and `libcrux-sha3` through
`libcrux-traits`) and `cargo tree -e normal --target riscv32imac-unknown-none-elf -p cairn-primitives --locked | grep -c getrandom` (prints 0).

## Ed25519 verification

`sig::ed25519_verify` uses `ed25519-dalek`'s `verify_strict`: the cofactorless equation `[S]B = R + [k]A` (RFC 8032 section 5.1.7 allows it), `S` canonical,
`R` compared by its bytes against the recomputed point (so a non-canonical `R` is refused), a public key that is not a curve point refused, and small-order
public keys and small-order `R` refused. Mixed-order public keys are accepted when the equation holds. Through the Wycheproof set (210 cases) that gives:
every `valid` case accepted, every `invalid` case rejected, `SmallOrderPublicKey` (8) rejected, `MixedOrderPublicKey` marked acceptable (21) accepted; the test
asserts every class so a library change that moves one fails. Specification section 5 states no strictness for Ed25519: a finding for the next revision.

## Panics

R9 forbids a panic on any input. The code here has no `unwrap`, `expect` or unchecked index. Library `unwrap`s that a fixed input length cannot trigger, read in the
pinned sources (`~/.cargo/registry/src/*/libcrux-ml-kem-0.0.11`): `KeyPairBytes::from_seed` calls `generate_key_pair(..).unwrap()` (`src/mlkem.rs` lines 170 and 184;
that type is not used here: `keygen_derand` uses `KeyPairCompressedBytes::from_seed`, which has no `unwrap`); `encapsulate1` ends with
`shared_secret.try_into().unwrap()` on a 32-byte hash output (`src/ind_cca/incremental.rs` line 226); `encapsulate2` rebuilds the state with
`EncapsState::from_bytes(..)`, whose `unwrap` (`src/ind_cca/incremental/types.rs` line 239) fails only for a slice shorter than the state, and the argument
is always the fixed 2080-byte array. Tests feed `encaps2`, `validate_ek`, `encaps1_derand` and `decaps` all-equal fills, and both signature verifiers garbage keys and
signatures. Not checked: a fuzzer run, and allocation failure (with `alloc` a failed allocation aborts; FrodoKEM and `ml-kem` allocate).

## What this does not claim

Residual limits on wiping, which this crate cannot remove: secrets are zeroized
where this crate and the libraries it calls do so (`SecretBytes`, the decapsulation
keys, the AES key schedule, POLYVAL state, the SHA-256 and SHA3-256 states, HMAC's
keyed states, the local seed buffers), but values the libraries copy internally,
values moved by value (a Rust move or `Copy` can leave bytes on the stack), the PRK
that `hkdf` 0.13 returns from Extract as a plain array (it has no `zeroize`
feature; the copy this crate makes is wiped, the library's is not), the arrays
`x-wing` 0.1.1 reads out of SHAKE256 in its key expansion (`expand_key`: the ML-KEM
seed and the X25519 scalar, plain stack arrays that `x-wing` does not wipe and Cairn
cannot reach), and temporary arrays built for encapsulation randomness are not
guaranteed to be wiped. The SHAKE256 state itself is wiped on drop only because
`ml-dsa`'s `zeroize` feature switches on `shake/zeroize` for the whole build (feature
unification: `x-wing` does not ask for it); removing `ml-dsa` would lose it. Zeroization is best-effort against
memory disclosure after the fact; it is not a defence against a live attacker on
the device.

Passing known-answer and negative tests shows the wrappers call the libraries
correctly. It does not show the libraries are constant-time on the target, free of
side channels, or audited; `x-wing` 0.1.1 and `ml-kem` 0.3.4 are young crates and
nothing here has been audited. `CheckedEntropy` cannot tell a weak source from a
good one. `cairn-store` and `cairn-core` call these wrappers; that code
failed review on 2026-11-21 (see the repository [README](../../README.md#status)).
Nothing here has run on a radio or on the bare-metal target.
