# Slice review: the internet base (S1-U4 link, S1-U9 loopback), 2026-12-02

**AI review, same model family as the implementer, no human review.** Not a
cryptographer's review: the link's construction stays "not reviewed" (design note
question C1). No security claim is made here.

## What was reviewed

| Branch | Head | Content |
|---|---|---|
| `pqp/s1-u4-oracle` | `fa78e12` | 44 units, 3 heap scans, vectors, `questions.md` (oracle freeze `70122b0`) |
| `pqp/s1-u4-build` | `e2ecee7` | `crates/cairn-mailbox/src/link.rs`, `crates/cairn-relay/src/server.rs`, two READMEs |
| `pqp/s1-u9-loopback` | `dc1e0bc` | `crates/cairn-relay/src/net.rs`, `tests/net_loopback.rs`, `src/bin/cairn-relay-loopback.rs` |

The review tree is `pqp/s1-net-review`: `pqp/s1-u4-build`, then `git merge --no-ff
pqp/s1-u9-loopback`. **Merge conflicts: none.** Git auto-merged
`crates/cairn-relay/README.md` (two separate hunks) and `crates/cairn-relay/src/lib.rs`
(`pub mod net;` beside `pub mod server;`). Nothing was edited by hand.

Spec: `docs/spec-drafts/v0.4/internet-slice.md` §4, §5, §8.3 and §8.4; v0.3 §3 and §4.2
(the frozen text, read only). Plan: `docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`,
S1-U4 and S1-U9.

Checks run on the merged tree (`CARGO_INCREMENTAL=0`, line-tables-only, `-j 2`,
`--test-threads=2`, under `lockf -k /tmp/agent-team-gate.lock`):
`shasum -a 256 -c stages/02_build/loop/s1-u4/oracle.sha256` (12 of 12 OK; the build
changed no test, vector or oracle file: `git diff pqp/s1-u4-oracle pqp/s1-u4-build --stat`
touches only `link.rs`, `server.rs` and the two READMEs), and:

| Command | Result |
|---|---|
| `cargo test --manifest-path conformance/Cargo.toml --locked --test s1-u4` | 44 passed, 1 ignored (the hand-run vector generator `s1u4_generate_xwing_parts`) |
| `cargo test --manifest-path conformance/Cargo.toml --locked --test m2_heap_scan -- s1u4` | 3 passed (27 filtered out) |
| `cargo test -p cairn-relay` | all pass, including `net_loopback` 9 of 9 |
| `cargo test -p cairn-mailbox` | all pass |

`make verify` was not run (the implementers ran it).

## Verdict

**PASS WITH FIXES.** I found nothing critical and nothing high. The link follows draft
§5:
- every byte layout and label is right;
- `confirm_r` is checked before any request;
- the pin is checked before `relay_ek` is used, at both ends;
- there is no trust on first use at the link;
- counters, AAD and closes are as the draft says;
- every handshake secret and key is a `SecretBytes` wiped on drop, on every path (stack copies are N-5).

The oracle tests the draft, not the code (see below). Three medium findings should be
fixed before the slice is called done:
- **N-1:** the relay's FETCH can build an answer that does not fit a record, which
  makes the queue impossible to fetch.
- **N-2:** the `no_std` client allocates the unauthenticated length.
- **N-3:** the link is wired into nothing, so loopback and the cells still carry
  capabilities in the clear, and Q-11 holds in no real flow.

N-1 is relay code from S1-U1 and S1-U5 that this slice brought into view. N-3 is
partly a plan item that neither unit's card covered.

## Findings

### N-1 (medium): the relay does not keep a CELLS answer within the record limit, so a queue can become impossible to fetch

- **Where:** `crates/cairn-relay/src/relay.rs:418-423` (`fetch` takes `max_cells` cells
  and does not check that they fit); the effect is at `crates/cairn-relay/src/server.rs:308-311`
  (link) and `crates/cairn-relay/src/net.rs:218` (loopback).
- **Draft:** §5.3: "the relay returns no more cells than fit ... At the largest `cell_len`
  (65535) ... the relay returns at most 15". §4.3 F3 says the same: "at most what fits the record limit".
- **Failure scenario:** a recipient creates a queue with `cell_len` 65527 or more
  (CREATE checks only the lower bound, `relay.rs:282`). Senders store 16 or more
  cells. A FETCH with `max_cells` = 16 builds a plaintext of `10 + 16 x (8 + cell_len)`,
  which is 1048570 or more and so above the 1048559 bytes a record can carry
  (`STREAM_MAX - RECORD_OVERHEAD`). `server.rs:311` closes the link with L-04 (Q9: correct
  for the link). The relay changed nothing, so the client's retry builds the same answer
  and hits the same close. The queue cannot be fetched until retention erases the cells.
  Those losses are counted in `expired_total`, so nothing is lost silently, but every one
  of those messages is lost. Over loopback the same happens at `cell_len` 65528 or more
  (`write_frame` refuses a frame over 2^20).
- **Why the oracle missed it:** `s1u4-relay-sends-no-record-over-the-limit` checks that
  the link never sends a message that is too long, which is right. Nothing checks that
  the relay's FETCH fits its answer. That check belongs to S1-U1 and S1-U5 code, which
  this slice brought into view.
- **Fix:** in `fetch`, take cells while `CELLS_FIXED_LEN + k x (SEQ_LEN + cell_len) +
  RECORD_OVERHEAD <= STREAM_MAX`. Add a unit at `cell_len` 65535 with 16 stored cells that
  expects `count` = 15. Optionally the client can also lower `max_cells` to what fits.

### N-2 (medium): the client allocates the unauthenticated length before it authenticates anything (R9 on the device)

- **Where:** `crates/cairn-mailbox/src/link.rs:530-534` (`read_header`, then
  `vec![0u8; len]` with `len` up to 1048576).
- **Failure scenario:** the record header is not authenticated. After the handshake,
  anyone on the path can replace a response header with `0x00100000`. The `no_std`
  client then asks its global allocator for 1 MiB before it reads a byte of the body.
  A `riscv32imac` node has a heap of a few hundred KiB, so `vec!` fails and goes to the
  allocation-error handler, which aborts: an R9 panic on network input, caused by
  someone who holds no key. The same holds for a malicious relay. On the host it costs
  1 MiB per link and nothing worse.
- **Fix:** the caller knows the largest answer it can expect: `10 + max_cells x (8 + cell_len)`
  for FETCH, 49 for CREATE, 5 otherwise. Pass it to `request`, and refuse a larger
  header as L-03 before allocating (the body is never read). Allocate with
  `try_reserve_exact` and map a failure to a closed link. Add a unit with a header of
  2^20 after a PUT that expects a close with no allocation over the expected size. The
  oracle's `s1u4-client-l04-oversize-without-reading` covers only lengths over 2^20.

### N-3 (medium): the link is wired into nothing; the loopback carries capabilities in the clear, and Q-11 holds in no real flow

- **Where:** `crates/cairn-relay/src/net.rs:198-221` (`serve_connection` passes each
  frame straight to `Relay::handle`), `net.rs:109-118` (`TcpTransport`, one TCP
  connection per exchange), `crates/cairn-relay/src/bin/cairn-relay-loopback.rs`,
  `crates/cairn-accept/src/mailbox.rs:19,358-359` (the cells still use `InProcessLink`).
  `SecureLink`, `fetch_relay_key` and `LinkServer` are used only by `conformance/tests/s1u4/`.
- **Failure scenario:** on the merged tree, every request over the loopback demo and in
  the acceptance cells carries `recv_cap` and `send_cap` in the clear. Q-11 ("no pin, no
  CREATE") is enforced only inside `SecureLink::open`, which no CREATE path calls, so the
  layer can still create a queue at a relay it has no pin for. Plan S1-U4's job, "Replaces
  S1-U1's bare in-process transport for requests: from here the in-process transport
  carries link bytes", is not met. S1-U9's loop check, "the logic is S1-U4's", is not true
  either. On the merged tree the relay README's S1-U9 text ("Requests travel in the clear
  until S1-U4 (the link) lands"), `net.rs:4-5` and the demo's banner are stale: the link
  has landed, and the plaintext is the result of missing wiring, not of waiting for it.
  The mailbox README says this honestly ("not yet wired into the layer"). Host only,
  loopback only, nothing deployed, hence medium.
- **Fix:** add a `ByteStream` for `TcpStream` (the frame format already matches the link
  stream message: `u32` big-endian length, at most 2^20). Have `serve_loopback` run one
  `LinkServer` per connection. Make one connection one link for one queue batch (draft
  §5.4), not one connection per request. Run the demo and
  `internet_basic_shape_over_loopback_two_nodes_and_relay_on_threads` through
  `SecureLink::open` with a configured pin. Send the layer's CREATE only through a link
  opened with the configured pin, and add a layer-level Q-11 unit. Update the three
  stale texts.

### N-4 (low): the heap scans do not look for capabilities in request plaintexts

- **Where:** `conformance/tests/s1u4/heap_scan.rs:73-79` lists the request and response
  plaintexts as public inputs. `crates/cairn-relay/src/server.rs:306` (`request.zeroize()`)
  is the only thing that wipes an opened request.
- **Failure scenario:** a change that drops the wipe, or that copies the opened request
  into another buffer before the handler runs, leaves `recv_cap` or `send_cap` in freed
  relay heap, and no test fails (mutant S10 below). The draft's whole point for the link
  is to protect those capabilities.
- **Fix:** add a scan built on the end-to-end unit (real CREATE, PUT and FETCH over
  `InProcessStream`) with `recv_cap` and `send_cap` as needles, on both ends.

### N-5 (low): secrets are moved by value on the stack; the heap scans cannot see this

- **Where:** `SecretBytes<N>` is an inline array (`crates/cairn-primitives/src/secret.rs:9`).
  `expand` returns it by value (`link.rs:144-153`), `LinkRoot::derive` returns `K_link`
  inside an `Option` by value (`link.rs:211`), `LinkRoot::keys` builds `LinkKeys` on the
  stack and then moves it into `Box::new` (`link.rs:241-244`), and `RelayKey::from_seed`
  takes the seed by value (`server.rs:43`). The X-Wing `DecapsulationKey` lives on the stack.
- **Failure scenario:** each move can leave an unwiped copy of `K_link`, `k_c2r`, `k_r2c`
  or the relay seed in a stack frame that is popped and later reused. A memory dump of a
  captured device may find them. The README says "the record keys live in a box from
  derivation on", which is not true: they are derived on the stack and then boxed.
  Mutants L25 and S14 (forgetting `esk_c` and `ct_e`'s randomness instead of dropping
  them) are not caught. The pattern is repo-wide, not new here.
- **Fix:** allocate `Box<LinkKeys>` zeroed first and expand into `&mut` fields. Return
  `LinkRoot` boxed. Change the README sentence to "boxed after derivation", or record the
  stack residue as accepted for Stage 1.

### N-6 (low): before the handshake the relay buffers up to 1 MiB per stream

- **Where:** `crates/cairn-relay/src/server.rs:179-196`. In `Phase::Start` the only valid
  bodies are 2 bytes (KEY_REQUEST) and 2371 bytes (HELLO), but any header up to 2^20 is
  accepted and its body buffered before the kind is checked.
- **Failure scenario:** an unauthenticated peer opens many streams and sends a 2^20
  header and the bytes after it, which costs the relay 1 MiB of memory per stream before
  any check. Host only.
- **Fix:** in `Start`, close with L-03 on any header other than `KEY_REQUEST_LEN` or
  `HELLO_LEN`, before buffering.

### N-7 (low): loopback limits: a thread per connection, timeouts per read, threads not joined

- **Where:** `crates/cairn-relay/src/net.rs:176-183` (one thread per connection with no
  limit), `net.rs:199-201` and `111-115` (read and write timeouts apply to each `read`
  call, not to a frame), `net.rs:149-156` (`Drop` joins only the accept thread).
- **Failure scenario:** a local peer that sends one byte every 4.9 s holds a server
  thread for as long as it likes, and many of them exhaust threads. A slow server can
  hold a `TcpTransport` client the same way. After `stop`, connection threads run on
  until their next read times out. Host demo only. Noted as requested, not blocking.
- **Fix (when it matters):** a deadline per frame, a connection cap, and joining or
  counting connection threads on stop.

### N-8 (low): no test checks that the bound address is 127.0.0.1

- **Where:** `crates/cairn-relay/tests/net_loopback.rs`. The only guard is the constant
  `net::LOOPBACK` (`net.rs:25`).
- **Failure scenario:** a change of `LOOPBACK` to `Ipv4Addr::UNSPECIFIED` (0.0.0.0) passes
  every test, because the client connects to the same constant and 0.0.0.0 reaches the
  local host. The listener would then be open on every interface. Judged by inspection;
  not run, so that no port was exposed (mutant T09).
- **Fix:** a test that asserts `LOOPBACK == Ipv4Addr::new(127, 0, 0, 1)` and that
  `serve_loopback`'s listener reports a `local_addr().ip()` that is loopback.

### N-9 (low): the demo binary can panic on its own command-line input

- **Where:** `crates/cairn-relay/src/bin/cairn-relay-loopback.rs:185`: `send_id_of` adds
  one to a `u64` taken from the user's `recv_id`, which overflows (a panic in a debug
  build) for `...ffffffffffffffff`. Also the `expect`s at lines 65, 97 and 98.
- **Failure scenario:** `cairn-relay-loopback recv P ffffffffffffffffffffffffffffffff`
  panics. Host demo only; R9 is about decision paths. Recorded for completeness.
- **Fix:** `wrapping_add` or `checked_add` with an error message.

### N-10 (low): tests that would catch the surviving mutants

- **Where:** `conformance/tests/s1u4/record_units.rs:319-336` and
  `crates/cairn-relay/tests/net_loopback.rs`.
- **What survives:**
  - **L20:** `s1u4-stream-limit-is-inclusive` tests the 2^20 bound only when reading.
    A `seal_record` that refuses a body of exactly 2^20 still passes. This is stricter,
    not unsafe.
  - **S09:** no test checks that a closed `LinkServer` that is still alive no longer
    holds its keys (draft §5.4: "Neither side keeps anything of a link after it closes").
  - **T07:** no test covers "a crashed relay closes the connection with no answer"
    (README). A server that sends an empty frame instead passes.
  - **T08:** `Interrupted` is never injected.
  - **T05:** the timeout value is not pinned.
- **Fix:** one unit for each. These are cheap, and they are not oracle edits: they are
  new tests beside the frozen units.

### N-11 (low, a note for the draft): `SHA-256(epk_c)` has no domain label

- **Where:** the draft's `K_link` line (§5.2); `link.rs:187` follows it exactly.
- **Assessment:** the value is used only as an LP field of the Combine IKM and is never
  compared or reused, so no collision matters, and the code is right to follow the
  draft. Every other hash in v0.3 and the draft carries a registered label (v0.3 §3), so
  the P1 registry round should either add a label or say why none is needed.

## The checks the brief asked for

**The link against §5.**
- **Sizes:** KEY_REQUEST 2, KEY 1218, HELLO 2371 (offsets 3, 35, 1251), HELLO_R 1153.
  Each is built from `xwing::PK_LEN`/`CT_LEN` and agrees with the draft's frame totals.
  The units also re-derive them from the draft text.
- **Message codes:** 0x10 to 0x14, version 0x01 and suite 0x01 are as drafted.
- **Nonce:** `u32(0) || u64(counter)` big-endian (`link.rs:260-264`).
- **AAD:** `0x14 || u32(body length)` (`link.rs:267-271`, the Q6 reading).
- **`th_link`:** `SHA-256(label || LP(HELLO body) || LP(ct_e))` (`link.rs:177-183`). HELLO
  carries version, suite, pin, `epk_c` and `ct_s`, and `relay_ek` enters through Combine,
  so every handshake value is bound.
- **Combine:** follows v0.3 §4.2: label `cairn/v1/mbx/link-root`, suite 0x01,
  `fp_I` = the pin (= `relay_key_hash`), `fp_R` = `SHA-256(epk_c)`, `th` = `th_link`,
  `ctx` = 0x01, and components `xwing-relay` (`ss_s`, `ct_s`, `relay_ek`) and `xwing-eph`
  (`ss_e`, `ct_e`, `epk_c`), in the draft's order with full ciphertexts and keys
  (`link.rs:188-210`). The KAT checks the IKM bytes against an independent Python reading.
- **Expand labels:** `link/c2r`, `link/r2c` and `link/confirm-key`. `confirm_r` is HMAC
  over `link/confirm-r || th_link`.
- **Labels:** all seven link labels match the draft byte for byte (`link.rs:70-81`).
  Within each use and across uses, none of them is a prefix of another or of any
  v0.3 §3 or other `cairn/v1/mbx/` label. `link-root` and `link/`, and `confirm-r` and
  `confirm-key`, differ before either ends. This agrees with the draft's P1 prefix check.
- **Order of checks:**
  - **`confirm_r` before any request:** `SecureLink` exists only after
    `confirm_r_matches` (`link.rs:491-501`), and the comparison is
    `hmac_sha256_verify`, which is constant time.
  - **Pin before `relay_ek` is used:** `open` hashes `relay_ek` against the pin before
    any draw or encapsulation (`link.rs:435-438`), and `fetch_relay_key` checks it too
    (`link.rs:405`).
  - **The relay's pin check:** it comes before any encapsulation or decapsulation
    (`server.rs:240`; the decapsulation counter is tested).
  - **No trust on first use:** `pin: None` returns Q11 before anything is written,
    drawn or read (`link.rs:435`). See N-3 for why that is not yet a property of any flow.

**Records.**
- **Counters:** one counter per direction and per key. Each link has fresh keys (both
  `ss_s`, from the client's draw, and `ss_e`, from the relay's source, are fresh), so a
  reconnect never reuses a (key, nonce) pair, even if one side's randomness repeats.
- **At 2^32 - 1:** the record at counter 2^32 - 1 is sent and accepted. After it, both
  ends return `CounterLimit` and close without sealing or opening (`link.rs:519`,
  `server.rs:300`). This is checked before the handler runs, so the relay never acts and
  then fails to answer for this reason.
- **Replay, reorder, drop and truncation:** a replayed, reordered or dropped record fails
  AEAD at the expected counter. A truncated one fails AEAD, or the stream ends. Each
  closes the link, and every later call returns `Closed`.
- **AAD and direction:** the AAD binds the length. Direction is bound by the key
  (`k_c2r` and `k_r2c`), not the AAD, which is how the draft defines it. A reflected
  record fails (mutant L17).
- **What the client trusts:** only the length header is unauthenticated, and it is
  used only to read (but see N-2).

**Secrets.**
- **Erasure:** handshake secrets are `SecretBytes`, wiped on drop on every path,
  `?` paths included. `ss_s` and `ss_e` are dropped after `LinkRoot::derive`, and
  `root` (holding `K_link`; `k_conf` lives only inside `confirm_r*`) after `keys()`.
  The keys are dropped on any error (`link.rs:511-513`, `server.rs:167-172`). The
  relay wipes the opened request and the plaintext response (`server.rs:306,309`).
- **Copies:** see N-5 for stack copies and N-4 for scan coverage.
- **Debug:** prints nothing secret. `LinkError`, `LinkClose` and `StreamError` hold no
  data. `RelayKey`, `LinkKeys`, `LinkRoot`, `SecureLink` and `LinkServer` do not derive
  `Debug`. `SecretBytes` and `DecapsKey` print redacted text.

**R9.**
- **Indexing:** every slice in `link.rs` and `server.rs` is either a fixed array or
  follows a length check: `body[1]` after `len == 2`, `body[0]` after
  `len >= RECORD_OVERHEAD`, and `split_off` after the buffer-length check.
- **Arithmetic and parsing:** no arithmetic can overflow (the counters stop at 2^32).
  The frame codec is inclusive at 2^20 on both sides.
- **TCP reader:** `read_frame` reads through `take(len)`, so a header that lies
  allocates only what actually arrives (`net.rs:80-88`).
- **Exception:** the client's own `vec![0; len]` is N-2.

**Q9: the relay acts, then cannot answer.**
- **Within the link:** the only failure after the handler has run is a response that
  is too long (L-04), and only CELLS can be too long. FETCH changes nothing.
- **Elsewhere:** a lost answer (a closed stream, a relay crash after its commit, a
  timeout, a failed `write_frame`) makes the client retry on a new link. The cases:
  - **CREATE:** an equal CREATE gets CREATED with the same ids.
  - **PUT:** a resent PUT gets STORED `dup` = 1 while the cell is stored. If the
    recipient fetched and deleted it in between, the cell is stored again under a new
    sequence number. The recipient's deleted-digest set drops it, or, after a reboot,
    the core finds no tag and it waits for retention as the residue §4.6 states. That
    over-reports and delivers nothing twice.
  - **DELETE:** it matches sequence number and digest, so a resend erases 0, and
    `client.rs:286-300` accepts `n` = 0, because it checks only `n <= count`.
  - **CLOSE:** it is idempotent.
  - **DESTROY:** a resend gets NOQUEUE, which the client treats as done.
- **Conclusion:** nothing is lost and nothing is applied twice through Q9. The one
  unanswerable request that repeats for ever is N-1.

**Loopback.**
- **Address:** the bind and the connect use only `LOOPBACK` (127.0.0.1); see N-8 for the
  missing test.
- **Timeouts:** the client sets connect, read and write timeouts, and the server sets
  read and write timeouts.
- **Partial IO:** it is handled: `Interrupted` is retried, and a short frame is `Io`,
  never returned as a short result.
- **Allocation:** bounded at 2^20 per frame.
- **Denial of service:** see N-7.

## Oracle quality

The oracle tests the draft, not the code:
- **Constants from the draft text:** the units read labels, frame tables and sizes out of
  `docs/spec-drafts/v0.4/internet-slice.md` (`support.rs`, `wire()`). They are never
  copied from `link.rs`.
- **Derived values from outside the crate:** every derived value comes from a Python
  generator (standard library, plus OpenSSL for AES-256-GCM-SIV after 26 of 26 RFC 8452
  cases), and is checked again by a second Rust reading (`Indep`) inside the units.
- **One known gap:** only the X-Wing parts come from the crate under test, as the
  vectors' `SOURCE.md` and the draft (§10) say. A shared X-Wing bug would pass. The
  combiner, the transcript and the records would not.
- **Every L-row is driven through both real ends**, with tampering in transit, a count
  of decapsulations, and checks that the link stays closed afterwards.

Where it is thin:
- **Capabilities in freed memory:** no heap scan looks for them (N-4).
- **Stack residue:** the scans cannot see it (N-5).
- **Inclusive limit on sending:** the 2^20 bound is tested only when reading (N-10).
- **Keys of a closed but live relay object:** nothing checks they are gone (N-10).
- **The relay's FETCH:** nothing checks that its answer fits a record (N-1).
- **Large claimed lengths:** none below 2^20 is tested at the client (N-2).

Of my 48 run mutants, every one that changes a byte on the wire, a check order, a
counter, a label or a close is killed. The survivors are equivalent mutants, the
heap-scan and stack gaps above, and loopback robustness (N-10).

## Mutation pass

49 one-line mutants: 48 run (25 in `link.rs`, 15 in `server.rs`, 8 in `net.rs`) and 1 judged by inspection.
**33 killed, 7 equivalent, 9 survived.**
Each run applied one mutant, ran `--test s1-u4` (link and server), the `s1u4` heap scans
(the wipe mutants S09, S10, S14 and L25) or `-p cairn-relay --test net_loopback` (net), and then
restored the file with `git checkout`. The tree was clean afterwards (`git status`). Driver:
a `python3.11` script in the session's scratchpad, not committed. Line numbers are on the review tree.

| # | Where | Mutant | Result | Killed by, or why not |
|---|---|---|---|---|
| L01 | link.rs:112 | stream limit `<= STREAM_MAX + 1` | killed | s1u4_client_l04_oversize_without_reading |
| L02 | link.rs:436 | `open` skips the pin check of `relay_ek` | killed | s1u4_open_refuses_a_cached_key_that_does_not_hash_to_the_pin |
| L03 | link.rs:435 | no pin: use the hash of `relay_ek` (trust on first use) | killed | s1u4_q11_no_pin_sends_nothing |
| L04 | link.rs:491 | `confirm_r` never checked | killed | s1u4_l02_hello_r_confirm_r_flipped (and 5 more) |
| L05 | link.rs:262 | counter in nonce bytes 0..8 | killed | s1u4_kat_client_hello_and_records |
| L06 | link.rs:269 | AAD length minus one | killed | s1u4_kat_client_hello_and_records (and 11 more) |
| L07 | link.rs:526 | client send counter never advances (nonce reuse) | killed | s1u4_kat_client_hello_and_records |
| L08 | link.rs:539 | client receive counter never advances | killed | s1u4_client_l03_replayed_record |
| L09 | link.rs:519 | send limit `>` instead of `>=` | equivalent | the send and receive counters move together, so the receive check closes at 2^32 |
| L10 | link.rs:511 | link stays open after an error | killed | s1u4_client_l03_dropped_record |
| L11 | link.rs:405 | `fetch_relay_key` skips the pin | killed | s1u4_l01_key_that_does_not_hash_to_the_pin |
| L12 | link.rs:401 | KEY suite not checked | killed | s1u4_key_malformed_or_other_suite |
| L13 | link.rs:473 | HELLO_R msg byte not checked | killed | s1u4_l02_hello_r_msg_flipped_or_wrong_length |
| L14 | link.rs:181 | `th_link`: wrong LP length of `ct_e` | killed | s1u4_client_draws_three_times... (KAT premise) |
| L15 | link.rs:199 | relay component carries `ct_e` instead of `ct_s` | killed | s1u4_client_draws_three_times... (KAT premise) |
| L16 | link.rs:75 | Combine `ctx` 0x00 | killed | s1u4_client_draws_three_times... (KAT premise) |
| L17 | link.rs:242 | `k_c2r` derived with the r2c label (reflection) | killed | s1u4_kat_client_hello_and_records |
| L18 | link.rs:299 | record msg byte not checked | killed | s1u4_client_l03_flipped_record_and_wrong_kind |
| L19 | link.rs:531 | client short-record check `< 1` | equivalent | `open_record` refuses the same lengths |
| L20 | link.rs:285 | seal limit `<` instead of `<=` | survived | none: the inclusive limit is tested only when reading (N-10) |
| L21 | link.rs:235 | `confirm_r` compared with `==`, not in constant time | equivalent (functional) | timing is not observable to a unit test |
| L22 | link.rs:187 | `fp_R` = `SHA-256(ct_s)` | killed | s1u4_client_draws_three_times... (KAT premise) |
| L23 | link.rs:120 | `relay_key_hash` without LP | killed | s1u4_client_draws_three_times... (KAT premise) |
| L24 | link.rs:391 | KEY length check `>` instead of `!=` | killed | s1u4_key_malformed_or_other_suite |
| L25 | link.rs:478 | `esk_c` forgotten, not dropped (never wiped) | survived | none: the key is on the stack, which the scan cannot see (N-5) |
| S01 | server.rs:240 | relay skips the pin check | killed | s1u4_l05_relay_decapsulates_nothing_for_another_pin |
| S02 | server.rs:236 | HELLO version not checked | killed | s1u4_l05_hello_version_or_suite_flipped |
| S03 | server.rs:222 | stream stays open after KEY | killed | s1u4_relay_closes_the_key_stream_after_key |
| S04 | server.rs:188 | zero length not refused at once | equivalent | an empty body is L-03 in both phases anyway |
| S05 | server.rs:185 | relay limit `>=` (exclusive) | killed | s1u4_stream_limit_is_inclusive |
| S06 | server.rs:304 | relay receive counter never advances | killed | s1u4_relay_l03_replayed_record |
| S07 | server.rs:312 | relay send counter never advances (nonce reuse) | killed | s1u4_kat_relay_hello_r_and_records |
| S08 | server.rs:300 | relay receive limit `>` | equivalent | as L09: the send check closes at 2^32 |
| S09 | server.rs:169 | keys not dropped at close | survived | none: wiped only when the server object is dropped (N-10) |
| S10 | server.rs:306 | opened request (with capabilities) not wiped | survived | none: no needle for capabilities (N-4) |
| S11 | server.rs:161 | relay stays open after an error | killed | s1u4_relay_l03_reordered_record |
| S12 | server.rs:308 | response sealed at `recv - 1` | equivalent | strict request and response keeps `send == recv - 1` |
| S13 | server.rs:191 | whole-message check ignores the header | killed | s1u4_kat_relay_accepts_input_split_anywhere |
| S14 | server.rs:264 | `ct_e` randomness forgotten (never wiped) | survived | none: it is on the stack (N-5) |
| S15 | server.rs:266 | relay decapsulates the wrong ciphertext | killed | s1u4_kat_relay_accepts_input_split_anywhere |
| T01 | net.rs:77 | read: oversize length not refused | killed | oversize_length_is_refused_on_read_and_write |
| T02 | net.rs:48 | write limit `>=` (exclusive) | killed | oversize_length_is_refused_on_read_and_write |
| T03 | net.rs:86 | short body returned as a frame | killed | truncated_frames_are_errors |
| T04 | net.rs:69 | clean end reported as `Io` | killed | truncated_frames_are_errors |
| T05 | net.rs:112 | client read timeout x100 | survived | none: the value is not pinned (N-10) |
| T06 | net.rs:55 | no flush | equivalent | `TcpStream::flush` does nothing |
| T07 | net.rs:215 | crashed relay sends an empty frame instead of closing | survived | none (N-10) |
| T08 | net.rs:72 | `Interrupted` is an error, not retried | survived | none: `Interrupted` is never injected (N-10) |
| T09 | net.rs:25 | `LOOPBACK` = 0.0.0.0 | survived (by inspection, not run) | none (N-8); not run, so that no port was exposed |

The survivors and N-findings: L20, S09, T05, T07 and T08 are N-10; S10 is N-4; L25 and S14 are N-5; T09 is N-8. No surviving mutant weakens a check on the wire, a check order, a counter or a key derivation.

## Questions Q1 to Q12 and the implementer's choices

| # | Agree? | Note |
|---|---|---|
| Q1 | Agree | The client returns L-02 for any malformed HELLO_R; both rows close and act on nothing. |
| Q2 | Agree | The relay closes with L-03 when Encapsulate refuses `epk_c`; nothing is decapsulated after it (`server.rs:263` runs before `decaps`). |
| Q3 | Agree | Three 32-byte draws, in the order the vectors use. It should be written into the draft at its next round, because it fixes reproducibility. |
| Q4 | Agree | KEY of the wrong kind or length is L-03; another suite is L-05. |
| Q5 | Agree | Any first message other than KEY_REQUEST or HELLO is L-03, never a KEY. |
| Q6 | Agree | The body length, including the msg byte. It is redundant with GCM-SIV's own length binding, and harmless. |
| Q7 | Agree | `LP(HELLO)` is the 2371-byte body, without the stream header. |
| Q8 | Agree | The implementation closes at exactly 2^32 (the record at 2^32 - 1 works). |
| Q9 | Agree for the link | The link must not send an oversize record, and does not. The relay's FETCH must still fit its answer, and does not: N-1. |
| Q10 | Agree | After KEY the relay is `Closed` and a HELLO pipelined into the same write is not read. |
| Q11 | Agree with the placement, not with leaving it there | Refusing at the link opener is correct defence in depth. While no CREATE goes through a link, Q-11 holds nowhere (N-3). |
| Q12 | Agree | Every error closes for good, on both sides. The implementer also closes the client on `TooLong` and `CounterLimit`, which fails closed. I agree with that. |

Other choices by the implementer:
- **The relay's sans-I/O design:** I agree. It made the "input split anywhere" KAT possible.
- **The relay key:** the relay re-derives the decapsulation key from the seed for
  every HELLO instead of keeping it. I agree: fewer long-lived copies.
- **No early `TooLong`:** I agree; the oracle report already judged the mutant that
  removes it equivalent.

## Not checked

- No cryptographer reviewed the construction (C1).
- X-Wing has only the crate's own vectors (the open gap of draft §10).
- The bare-metal build of the client part, and `make verify` (the implementers report both).
- No timing measurement of the `confirm_r` comparison.
- Fuzzing was not done.
