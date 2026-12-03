# S1-U4 oracle: the link

Plan unit S1-U4 of `docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`; draft `docs/spec-drafts/v0.4/internet-slice.md` sections 5.1 to 5.4, 8.3 (Q-11), 8.4 (L-01 to L-05) and 10. Written by the S1-U4 oracle session (deep tier), which does not implement. **AI-written; no human review; the construction is note question C1 and is not reviewed.** Branch `pqp/s1-u4-oracle`, cut from `pqp/s0-close` at `94a6fe3`, which is the checklist baseline. Nothing under `docs/spec/`, no existing `tests/vectors/` file, no existing test and no `protected.sha256` entry was changed; `conformance/tests/m2_heap_scan.rs` gained three tests at its end (existing tests untouched).

## Pattern followed

The S1-U1 oracle's (`stages/02_build/loop/s1/progress.md`): skeleton modules in the crates whose bodies return a "not implemented" error (never `todo!()`, so nothing panics inside the crates), an API target pinned as signatures in `conformance/tests/s1u4/api.rs`, one-line wrappers in a conformance test target named after the milestone, a checklist generated from `rules.tsv`, and a hash freeze in `oracle.sha256`. The C8 alternative (a target that does not compile until the API exists) was not used: the units must compile now to show they fail by assertion, and to be run against a throwaway reference (below).

## What was added

- Skeletons (commit `0c47eef`): `crates/cairn-mailbox/src/link.rs` (re-exported at the crate root) and `crates/cairn-relay/src/server.rs` (re-exported); feature `test-hooks` in both crates' `Cargo.toml` (the relay's turns on the mailbox's), enabled for the conformance package only in `conformance/Cargo.toml`. No new dependency; `Cargo.lock` files unchanged.
- Vectors: `crates/cairn-relay/tests/vectors/` (new directory): `xwing_parts.txt`, `link_vectors.txt`, `gen_link_vectors.py`, `SOURCE.md`.
- Units: `conformance/tests/s1-u4.rs` (44 wrappers and one ignored generator) and `conformance/tests/s1u4/`: `api.rs`, `support.rs`, `kat_units.rs`, `handshake_units.rs`, `record_units.rs`.
- Heap scans: `conformance/tests/s1u4/heap_scan.rs` (safe code, three tests), included as a module at the end of `conformance/tests/m2_heap_scan.rs` (the one conformance file allowed its `unsafe` allocator; precedent: the outbox scans of C9). Only the module lines were added to `m2_heap_scan.rs`, so the hashed file is the module. They are in `make verify` and fail there until the build.
- `stages/02_build/loop/s1-u4/`: `rules.tsv`, `checklist.json`, `questions.md`, `oracle_files.txt`, `oracle.sha256`, this file.

Run, once the build exists: `cargo test --manifest-path conformance/Cargo.toml --locked --test s1-u4` (or `make conformance MILESTONE=s1-u4`), and `cargo test --manifest-path conformance/Cargo.toml --locked --test m2_heap_scan link_scan`. The milestone target is not in `make verify`; `make conformance-done` runs only `done` units.

## API target

Pinned by `conformance/tests/s1u4/api.rs`. Plain data, typed errors, no `unsafe`, no new dependency. Error enums may gain variants and lose `NotImplemented` once unused; no unit matches them exhaustively.

### cairn-mailbox (`#![no_std]`, `alloc`; the link client)

```rust
// cairn_mailbox::link (re-exported at the crate root)
pub trait ByteStream {                                   // a reliable, ordered byte stream (draft 5.2), owned by the caller
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError>;
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError>;
}
pub enum StreamError { Closed }
pub enum LinkError { NotImplemented, L01, L02, L03, L04, L05, Q11, Draw, TooLong, CounterLimit, Stream, Closed }
pub fn relay_key_hash(relay_ek: &[u8; xwing::PK_LEN]) -> [u8; 32];                  // draft 5.1
pub fn fetch_relay_key(stream: &mut dyn ByteStream, pin: &[u8; 32]) -> Result<[u8; xwing::PK_LEN], LinkError>;
pub struct SecureLink<'s> { /* the stream, the two record keys, two counters */ }
impl<'s> SecureLink<'s> {
    pub fn open(stream: &'s mut dyn ByteStream, pin: Option<&[u8; 32]>, relay_ek: &[u8; xwing::PK_LEN],
                draw: &mut dyn layer::Draw32) -> Result<SecureLink<'s>, LinkError>;
    pub fn request(&mut self, request: &[u8]) -> Result<Vec<u8>, LinkError>;   // one record each way
    pub fn is_closed(&self) -> bool;
    #[cfg(feature = "test-hooks")] pub fn test_advance_counters(&mut self, next: u64); // both counters up to `next`, never down
}
impl Transport for SecureLink<'_> { /* request(), every error as TransportError::Lost */ }
```

`open` sends nothing for `pin == None` (Q-11), for a `relay_ek` that does not hash to the pin or that `XWing.Encapsulate` refuses (L-01), or for a refused draw (`Draw`). It takes three 32-byte draws: the seed of `epk_c`, then the two halves of `ct_s`'s randomness (questions Q3). It returns only after `confirm_r` verified (L-02 otherwise).

### cairn-relay (host only; the link server)

```rust
// cairn_relay::server (re-exported at the crate root)
pub struct RelayKey { /* seed, relay_ek */ }
impl RelayKey { pub fn from_seed(seed: SecretBytes<32>) -> RelayKey; pub fn ek(&self) -> &[u8; PK_LEN]; pub fn key_hash(&self) -> [u8; 32]; }
pub trait RequestHandler { fn handle_request(&mut self, request: &[u8]) -> Result<Vec<u8>, RelayError>; }
impl<S: Store> RequestHandler for Relay<S> { /* Relay::handle */ }
pub enum LinkClose { NotImplemented, L03, L04, L05, Entropy, CounterLimit, Relay, Closed }
pub struct LinkServer { /* key, own entropy, state, buffer, counters */ }     // Send
impl LinkServer {
    pub fn new(key: Arc<RelayKey>, entropy: Box<dyn Entropy + Send>) -> LinkServer;   // entropy: ct_e's randomness
    pub fn on_bytes(&mut self, input: &[u8], handler: &mut dyn RequestHandler) -> Result<Vec<u8>, LinkClose>; // sans-I/O; input split anywhere
    pub fn is_closed(&self) -> bool;
    pub fn decapsulations(&self) -> u64;                 // XWing.Decapsulate calls made (a test observable)
    #[cfg(feature = "test-hooks")] pub fn test_advance_counters(&mut self, next: u64);
}
pub struct InProcessStream { /* shared relay, a LinkServer, byte logs */ }       // the in-process transport now carries link bytes
impl InProcessStream { pub fn new(relay: SharedRelay, key: Arc<RelayKey>, entropy: Box<dyn Entropy + Send>) -> Self;
                       pub fn sent(&self) -> &[u8]; pub fn received(&self) -> &[u8]; }
impl ByteStream for InProcessStream {}
```

`on_bytes` answers KEY_REQUEST with KEY and closes; answers HELLO with HELLO_R after checking version, suite and the pin before decapsulating (L-05); then opens each record, hands its plaintext to `handler`, and seals the answer. A header stating more than the limit closes at once (L-04). After any close, every call returns an error and hands nothing on. The S1-U1 `InProcessLink` (clear requests) is left as it is; its frozen units still use it.

## Units (44, all `pending`)

Constants: every size, code, version, suite, label, limit and layout is read from the draft's frame tables, its derivation block and 5.3's text, or from v0.3 sections 1, 2 and 4.2, by `support.rs` (`wire()`); none is typed. Known answers come from the vector file. Records, HELLO_R messages and attacks are forged by `Indep` in `support.rs`, a second reading of the draft over `cairn-primitives`, never by the crates under test.

| Unit | What |
|---|---|
| `s1u4-kat-relay-key-and-pin` | vector header equals the draft; `xwing_parts.txt` regenerates from the crate; `Indep` recomputes every derived value of the vectors; the crate's `relay_key_hash`, `RelayKey::ek`, `key_hash` equal them |
| `s1u4-kat-key-request-and-key` | client sends exactly KEY_REQUEST and accepts the vector KEY; relay answers KEY_REQUEST with KEY, closes, decapsulates nothing |
| `s1u4-kat-client-hello-and-records` | HELLO, two request records and the two responses equal the vectors |
| `s1u4-kat-relay-hello-r-and-records` | HELLO_R (one decapsulation) and the two response records equal the vectors; the handler sees the two requests |
| `s1u4-kat-relay-accepts-input-split-anywhere` | HELLO in four pieces, a record byte by byte: same answers |
| `s1u4-client-draws-three-times-and-a-refused-draw-sends-nothing` | exactly three draws; a refusal at any of them: `Draw`, nothing written (Q3) |
| `s1u4-end-to-end-queue-over-the-link-hides-capabilities` | KEY, then CREATE, PUT, a fetch cycle over `InProcessStream` to a real relay; no capability, verifier or the CREATE request in the clear on the stream |
| `s1u4-l01-key-that-does-not-hash-to-the-pin` | every pin byte flipped: L-01, only KEY_REQUEST sent |
| `s1u4-l01-substituted-relay-ek` | another relay's key, the pinned key with a bit flipped at three places: L-01 |
| `s1u4-l01-encapsulate-refuses-the-pinned-key` | a key that hashes to the pin but fails the key check (premise checked with the crate's X-Wing): L-01 at fetch or at open, no HELLO |
| `s1u4-key-malformed-or-other-suite` | KEY msg bits, length -1, +1, 0: L-03; suite bits: L-05; over the limit: L-04 (Q4) |
| `s1u4-open-refuses-a-cached-key-that-does-not-hash-to-the-pin` | L-01 at open, nothing written |
| `s1u4-q11-no-pin-sends-nothing` | `pin = None`: Q-11, nothing written or read (Q11) |
| `s1u4-relay-closes-the-key-stream-after-key` | HELLO after KEY: refused, no decapsulation (Q10) |
| `s1u4-l03-hello-msg-flipped` | each msg bit: L-03, no decapsulation (Q5) |
| `s1u4-l05-hello-version-or-suite-flipped` | each bit of each: L-05, no decapsulation |
| `s1u4-l05-relay-decapsulates-nothing-for-another-pin` | each pin byte flipped, another relay's pin, and another relay given this pin: L-05, `decapsulations() == 0` |
| `s1u4-hello-wrong-length-or-over-the-limit` | -1, +1, empty: L-03; a header over the limit alone: L-04 at once |
| `s1u4-record-before-hello-is-l03` | a record first: L-03 |
| `s1u4-hello-any-field-flipped-in-transit-acts-on-nothing` | real client and relay; one bit of every HELLO field (first, middle, last byte) flipped in transit: the link fails, HELLO only, the relay acts on nothing; the relay's row where it can tell (Q2) |
| `s1u4-l02-hello-r-confirm-r-flipped` | each of the 32 bytes: L-02, HELLO only |
| `s1u4-l02-hello-r-ct-e-flipped` | three places: L-02 |
| `s1u4-l02-hello-r-msg-flipped-or-wrong-length` | msg bits, -1, +1, empty: L-02 or L-03 (Q1); over the limit: L-04 having read the header only |
| `s1u4-l02-relay-without-the-pinned-seed` | HELLO_R forged with `ss_s` from another seed, zeros, `ss_e`: L-02; the vector HELLO_R for another HELLO: L-02 |
| `s1u4-no-request-before-confirm-r-is-verified` | a bad `confirm_r` or a stream that ends inside HELLO_R: HELLO only; over a relay, the request follows HELLO_R |
| `s1u4-hello-r-any-field-flipped-in-transit-acts-on-nothing` | real client and relay; each HELLO_R field flipped in transit: L-02 (msg: Q1), no request, the relay acts on nothing |
| `s1u4-relay-l03-reordered-record` | record 1 first: L-03, nothing handed on, closed |
| `s1u4-relay-l03-dropped-record` | 0 then 2: L-03 at 2 |
| `s1u4-relay-l03-replayed-record` | 0 twice: L-03, handed on once |
| `s1u4-relay-l03-truncated-record` | cut by 1, by a tag, to one byte: L-03; a partial message is waited for and not acted on |
| `s1u4-relay-l03-flipped-record-and-wrong-kind` | length bit, msg bits, ciphertext and tag bytes, four other kinds, empty: L-03, closed (Q6) |
| `s1u4-relay-l04-oversize-without-reading` | a header over the limit, and `u32::MAX`: L-04 |
| `s1u4-client-l03-reordered-record` | response 1 first: L-03, nothing more sent |
| `s1u4-client-l03-dropped-record` | 0 then 2: L-03 |
| `s1u4-client-l03-replayed-record` | 0 twice: L-03 |
| `s1u4-client-l03-truncated-record` | cut responses: L-03; a stream that ends inside one: `Stream` |
| `s1u4-client-l03-flipped-record-and-wrong-kind` | as at the relay |
| `s1u4-client-l04-oversize-without-reading` | L-04; the client asked for the header's bytes and no more |
| `s1u4-stream-limit-is-inclusive` | a body of exactly 1048576 accepted by both ends |
| `s1u4-client-sends-no-record-over-the-limit` | `TooLong`, nothing written (Q9) |
| `s1u4-relay-sends-no-record-over-the-limit` | no stream message over the limit, whatever the handler answers (Q9) |
| `s1u4-client-closes-before-the-counter-limit` | from 2^32 - 2 (test hook): at least one record works, none at 2^32, then `CounterLimit` with nothing written; each record opens at its counter (Q8) |
| `s1u4-relay-closes-before-the-counter-limit` | the same at the relay |
| `s1u4-counter-hook-never-moves-back` | a jump then a jump back: the next record still uses the higher counter |

Heap scans (`s1u4/heap_scan.rs`, run by `m2_heap_scan`; not checklist units): `s1u4_link_handshake_leaves_no_secret_in_a_freed_block` (the vector handshake between a real client and relay, two requests, both ends dropped; one run per secret: `esk_c`, the two draws of `ct_s`'s randomness, `ss_s`, `ss_e`, `K_link`, `k_conf`, `k_c2r`, `k_r2c`, both halves of `ct_e`'s randomness), `s1u4_link_failed_handshake_leaves_no_secret_in_a_freed_block` (the same with `confirm_r` flipped: the client derived everything, then L-02), `s1u4_link_scan_finds_a_leaked_secret` (positive control). Each run first asserts it reproduces the vector HELLO, HELLO_R and first record, so the needles are the real secrets, and that no needle occurs in a public input (the fillers have distinct steps for this).

## The vectors

See `crates/cairn-relay/tests/vectors/SOURCE.md`. One handshake (fixed relay seed, three fixed draws, fixed `ct_e` randomness) and four records. X-Wing parts from the crate under test (open gap); SHA-256, HKDF, HMAC, Combine and layouts from the `python3.11` standard library; AES-256-GCM-SIV from the system OpenSSL after 26 of 26 RFC 8452 cases. Every derived value was also recomputed in Rust by `Indep` and agreed.

## Checks that were possible, and what they showed

All runs with `CARGO_INCREMENTAL=0`, line-tables-only debug info, `-j 2`, on this Mac, 2026-12-02. No full `make verify` (the oracle is meant to be red).

- **Against the skeletons (the committed state): all 44 units fail at run time**, none by compile error: 42 on `NotImplemented` or the skeletons' placeholder values (`python3.11 scripts/conformance_done.py --list s1-u4`: not-implemented 42, fail 2), `s1u4-kat-relay-key-and-pin` after its Python-against-Rust cross-check passes, at the crate's `relay_key_hash`. The three heap scans fail (the scenario's premise asserts). `m2_heap_scan`'s other 27 tests pass. `cargo fmt --check` (workspace and conformance) clean; `cargo clippy -p cairn-mailbox -p cairn-relay --all-targets -D warnings` clean; `cargo build -p cairn-mailbox --target riscv32imac-unknown-none-elf` builds.
- **Against a throwaway reference implementation** written by this session in the two skeleton files and never committed (kept outside the repository; it is not the build and the builder starts from the skeletons): 44 of 44 units and the 3 scans pass. This shows the units can all hold at once and the vectors match a working link written from the draft by the same session (not an independent check).
- **Mutants of that reference** (29 one-line faults): 27 killed. Killed: skipping `confirm_r`, either pin check, the relay's pin check after decapsulating, a relay accepting any pin, counters not advancing (each side, each direction), AAD without the length, ignoring Q-11, reading or waiting for an oversize body, no counter limit (each side), counter hooks moving back, the relay sending an oversize record, the draw order, `th_link` without `ct_e`, staying open after KEY or after an error (each side), skipping the version, KEY suite, HELLO_R kind or record kind checks, and mapping an Encapsulate refusal at `open` to L-02 (killed only after a cached-key case was added to `s1u4-l01-encapsulate-refuses-the-pinned-key`). Survived, both judged equivalent: removing the client's early `TooLong` check (the sealing step refuses the same request; nothing is written either way), and drawing before the Q-11 check (nothing is written or read; the draft does not order draws against Q-11).
- **Heap mutants**: an unwiped copy of `K_link`, of `ct_s`'s randomness, of the relay's `ss_s`, and of a session key freed while the link is up: all 4 caught by both scans.

## Decisions for the controller

1. **Skeleton modules in existing crates** (`link.rs`, `server.rs`), and a `test-hooks` feature in both crates turned on by `conformance/Cargo.toml` (precedent: `cairn-core`'s `test-hooks`, controller decision of 2026-11-22). The hook only moves counters forward; it is never on in a node image.
2. **The heap scans live in `m2_heap_scan.rs`**, the one conformance file allowed its allocator; a new file would need a new `unsafe` ruling. They make `make verify` red until the build (as the S1-U1 oracle would have, had it scanned).
3. **Vectors are plain text** (no `serde_json`). `**/tests/vectors/**` in `protected_paths.txt` protects the new directory for the loop; `protected.sha256` and `scripts/check_protected.py` cover only the primitives' vectors, so no entry was added (as S1-U1): the controller decides.
4. **Open points of the draft**: `questions.md` (Q1 to Q12), each with the reading the units take.
5. The plan's "2^20 limit" is the 1048576-byte stream limit, tested as a size (Q8); the counter limit is 2^32, tested with the hook from 2^32 - 2, never with a loop.

## Oracle freeze

**`ORACLE_s1-u4` = `70122b0`** (`70122b0356134d2f589b94f98ed232176790a9a0`, "oracle(s1-u4): units for the link (plan S1-U4, draft internet-slice 5)", 2026-12-02, on `pqp/s1-u4-oracle`; the skeletons are `0c47eef` and the vectors `ed3a716`, both before it). Checklist 44 units, all `pending`. `oracle.sha256` holds the 12 paths of `oracle_files.txt`; `shasum -a 256 -c stages/02_build/loop/s1-u4/oracle.sha256` must pass at every later tip. This file, `questions.md` and `checklist.json` are not in the list (the freeze line is added after, questions may be answered, and the checklist is rewritten by the loop); `m2_heap_scan.rs` is not either, since other units append to it: its S1-U4 lines only include the hashed `s1u4/heap_scan.rs`. Not yet reviewed: the oracle review comes before the build.
