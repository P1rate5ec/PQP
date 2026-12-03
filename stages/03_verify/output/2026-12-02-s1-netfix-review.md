# Slice review: the internet-base fix round (`pqp/s1-net-fix`), 2026-12-02

**AI review, same model family, no human review.** Not a cryptographer's review. The
link's construction is still "not reviewed" (design note question C1). This page makes
no security claim. The reviewer wrote none of the code under review.

## Scope

- **Diff:** `git diff pqp/s1-net-review...pqp/s1-net-fix`, head `be214d9`, base
  `13d3bdd`. That is 13 commits and 24 files.
- **Earlier findings checked against it:**
  - the previous review, findings N-1 to N-11
    (`stages/03_verify/output/2026-12-02-s1-net-review.md` on `pqp/s1-net-review`);
  - the two cross-family answers (Kimi items 1 to 5, Grok sections 1 to 5).
- **How it was run:** in a detached worktree with `CARGO_INCREMENTAL=0`,
  line-tables-only debug info, `-j 2` and `--test-threads=2`. The mutation runs were
  held under `lockf -k /tmp/agent-team-gate.lock`.

## Verdict

**APPROVED WITH FIXES (none blocking)**

Every finding the implementer reports fixed is fixed in the code, not tested around:
- N-1 and Kimi 3 (the FETCH cap);
- Kimi 2 (the global budget);
- Kimi 4 and N-6 (the bounded `LinkServer`, no pipelining);
- N-2 (the `try_reserve` body read and the header bound);
- N-3 (end-to-end wiring, Q-11 in the layer, the socket scan);
- Grok 4 (exact counter tests);
- N-8 and N-9.

The new tests fail on the old behaviour (table below). The overclaims are corrected,
and the corrections match `Cargo.lock` and the crates' features. No lockfile changed.

What is left is one medium finding and several lows:
- **F-1 (medium):** the N-2 fix closes the abort only in the body read. A FETCH answer
  may still claim about 1 MiB whatever the queue's `cell_len`, and the AEAD open then
  copies the body with an allocation that cannot fail gracefully. On a device, a keyless
  on-path attacker can still force an abort. The READMEs disclose the AEAD half as
  "harden later", so it does not block. It is cheap to make unreachable.
- **The lows:** loopback lifecycle (F-2, F-4), harness realism (F-3), wiping wording
  (F-5, F-6), the plain layer API (F-7) and test gaps from the mutation pass (F-8).

## Checks

### Is each finding really fixed?

| Finding | Code | New test | Fails on the old behaviour? |
|---|---|---|---|
| N-1, Kimi 3 | `relay.rs:103-109` `cells_that_fit`, `relay.rs:490` | `s1_net_fix::n1_*` (2), `grok4_real_relay_through_the_link_*` | Yes. R02 restores the old line `.take(usize::from(max_cells))`: killed (3 tests) |
| Kimi 2 | `relay.rs:33-58` `Budget`, `relay.rs:363-368` (CREATE C4), `relay.rs:430-438` (PUT P4) | `s1_net_fix::kimi2_*` (3) | Yes. R08 drops the CREATE check: killed. R09 drops the PUT check: killed |
| N-2 | `link.rs:418-454` (`READ_PIECE`, `max_answer_len`, `read_body`), `link.rs:576-581` | `s1u4_fix::n2_*` (3) | Yes. OLD-N2 restores the old `vec![0; len]` and `read_exact` with no bound: killed (both N-2 units) |
| Kimi 4, N-6 | `server.rs:211-275` (`header_len`, `consume`) | `s1u4_fix::kimi4_*` (4), `n6_*` | Yes. S01 (no pipelining check) killed; S02 (no Start-phase length check) killed |
| N-3, Q-11 in the layer | `layer.rs:158-223` (`Links`, `Dialed::create_pin`), `layer.rs:836-845` | `net_link::n3_q11_*` | Yes. Y01, where the layer creates with no configured pin as before: killed |
| N-3, nothing in the clear | `net.rs:199-287`, `net.rs:426-471` | `net_loopback::internet_basic_*`, `net_link::n3_internet_tcp_*`, `cairn-accept` `internet_tcp` | Yes. T07 leaks each request in the clear on a side connection: killed by the socket scan ("recv_cap in the clear"). A01 is a scan that counts wrongly: killed |
| Grok 4 | test only | `s1u4_fix::grok4_*` (2) | It pins counter 2^32 − 1 exactly, which the oracle's `ok >= 1` did not |
| Kimi 1, Grok 3 | `cairn-primitives/Cargo.toml` (features only) | `zeroize_features.rs` (compile-time `ZeroizeOnDrop` bound) | Without the features the bound does not compile (sha2 0.11.1 `block_api.rs:92-104`, sha3 through `sponge-cursor/zeroize`) |
| N-8 | `net.rs:309-314`, `net.rs:377-378` | `net_loopback::n8_*` | Yes. T01 sets `LOOPBACK` to 0.0.0.0 and fails at the constant assertion before anything binds: killed |
| N-9 | `cairn-relay-loopback.rs:258-264` (`wrapping_add`) | none (demo) | By inspection |

Baseline on the fix tree, before mutating:
- `cairn-relay`: `s1_net_fix` 6/6, `net_link` 2/2, `net_loopback` 11/11;
- `conformance`: `s1u4_fix` 10/10, `s1-u4` 44 passed and 1 ignored (unchanged);
- `cairn-primitives` `zeroize_features` 2/2;
- `cairn-mailbox`: all pass;
- `cairn-accept` `internet_tcp` 1/1, which is 6 seeds checked against the in-process cell.

### N-3: does any path send a capability, a queue id or a cell outside an established link?

I searched every use of `TcpTransport`, `TcpByteStream`, `TcpStream`, `TcpListener`,
`InProcessLink`, `InProcessStream`, `read_frame`/`write_frame` and `Relay::handle` in
`crates/`, `conformance/` and `conformance-pairing/`.

- **Sockets:** every socket write goes through one of two paths:
  - `OwnedLink`, from `TcpTransport::open` or `open_relay_link`. A request record is
    written only after `handshake` has returned keys.
  - `fetch_relay_key`, which sends only KEY_REQUEST (2 bytes).

  `read_frame` and `write_frame` are now used only by the tests' scripted servers. The
  server hands bytes to `Relay::handle` only through `LinkServer::on_record`, after
  `open_record`.
- **In-process paths that remain (none of them touch a socket):**
  - `InProcessLink`, for the `internet-basic` cell and older tests;
  - direct `Relay::handle` calls, from the demo's own startup CREATE and from tests;
  - the plain layer API (F-7).
- **The socket scan:**
  - **Coverage:** the tap records in `serve_connection` before `on_bytes` and before
    `write_all`, so it sees both directions on every accepted connection, KEY
    connections included (`net.rs:448-464`).
  - **Needles:** each queue's raw 32-byte `recv_cap` (FETCH, DELETE, CLOSE, DESTROY)
    and `send_cap` (PUT). These are the encodings the wire uses (`wire.rs`
    FETCH_LEN 58 = 1 + 16 + 32 + 8 + 1).
  - **Soundness:** T07 adds one line that writes each request in the clear on a side
    connection while the real request still goes through the link, and the scans kill
    it. A01 inverts the cell's match, and the cell reports a violation.
  - **Not scanned:** the verifiers (hashes of the capabilities) and the ids. Inside a
    link they are encrypted too, but no needle checks them. The link carries them, so
    this is a gap in the test, not in the code.
- **The pin comes from configuration only.** No pin is ever taken from KEY:
  - `TcpTransport`'s pin is a constructor argument (the demo takes it from the command
    line, printed by the relay).
  - `TcpDialer::configured_pin` reads only `with_pin` entries.
  - `create_queue_linked` requires the dialer's configured pin to equal the pin the
    queue was begun with (`Config` otherwise, `NoPin` if none).
  - `poll_linked` uses the stored pin; `put_linked` uses the DESCRIPTOR's (draft 5.1).
  - KEY_REQUEST only fetches `relay_ek`, which `fetch_relay_key` checks against the
    pin. A cached key is checked again in `open_relay_link` and again in `handshake`.
- **Reconnects start fresh.** `OwnedLink::open` builds a fresh `LinkState::new` (both
  counters 0, new keys from fresh draws), and the server builds one new `LinkServer` per
  accepted connection. No counter or key can carry over:
  - `TcpTransport::try_exchange` takes the link out of `self.link` and puts it back only
    on success.
  - The probe in F-4 shows a lost idle link followed by a fresh handshake that succeeds.
- **Timeouts and closes fail closed:**
  - Client side: every `TcpByteStream` error becomes `StreamError::Closed`, then
    `LinkError::Stream`, the link is dropped and the result is `TransportError::Lost`.
    Only an opened record is returned.
  - Server side: any read error, EOF, `on_bytes` error or write error returns from
    `serve_connection`, which drops the socket with no answer.
  - Exception: `stop` does not close live links (F-2).

### N-2 and Kimi 4: R9 on hostile streams, with no unbounded buffer on either side

- **Client:**
  - Before reading any body byte, the client refuses a header above `max_answer_len`
    plus 17. That bound is 49 plaintext bytes for every request except FETCH.
  - The body is read 1024 bytes at a time with `try_reserve`, so a header that lies
    costs only what actually arrives.
  - What is left is F-1.
- **Server:**
  - `consume` never copies more than one message and its header into `buf`, and
    `try_reserve_exact(len)` runs on the header. Before the handshake only lengths 2 and
    2371 are accepted.
  - A byte after a whole record in the same input closes the link with L-03 before
    `on_message`, so `out` holds at most HELLO_R plus one response.
  - Per connection the server holds at most 2^20 + 4 pending bytes plus the 16 KiB read
    chunk. The number of connections is still unbounded (N-7, deferred and disclosed).
  - The server's `open_record` makes the same infallible AEAD copy as the client's. On
    the host that is acceptable and disclosed.
- **Pipelining across two `on_bytes` calls** cannot be detected by a sans-I/O server.
  Over TCP a pipelining client is caught only when both records arrive in one `read`.
  This is consistent with the draft, which forbids pipelining but asks no detection.

### Item 6: do the claims now match the code?

- **`Cargo.lock`:** unchanged. No lockfile differs in the diff (`git diff --stat` over
  every `Cargo.lock`, and every test was built with `--locked`).
- **The features are on in the code:**
  - `hmac/zeroize` maps to `digest/zeroize`.
  - `sha2/zeroize`: `Sha256VarCore` wipes its state on drop (`sha2-0.11.1/src/block_api.rs:92-104`).
    HMAC's ipad and opad states are two of these cores (`hmac-0.13.0/src/block_api.rs:14-17`),
    and `Hkdf` holds only such an HMAC (`hkdf-0.13.0/src/lib.rs:104-111`).
  - `sha3/zeroize` maps to `digest/zeroize` and `sponge-cursor/zeroize`.
- **The claim "SHAKE wiped only via ml-dsa" is correct.**
  - `x-wing` 0.1.1 takes `Shake256` from the `shake` 0.1.0 crate (`x-wing-0.1.1/src/lib.rs:48,382`).
  - x-wing's own `zeroize` feature enables only `ml-kem/zeroize` and
    `x25519-dalek/zeroize`, not `shake/zeroize`. `ml-kem`'s `zeroize` feature does not
    enable it either.
  - `ml-dsa` 0.1.2's `zeroize` feature does enable `shake/zeroize`.
    `cairn-primitives/Cargo.toml` turns on `ml-dsa` with `zeroize` as a normal,
    non-optional dependency, so Cargo's feature unification switches it on for the
    whole build.
  - With it on, `Shake` and its reader wipe state and cursor on drop
    (`shake-0.1.0/src/lib.rs:145-155,189-193`).
  - No test guards this coupling: see F-6.
- **The arrays `expand_key` reads** (`read_from`, `x-wing-0.1.1/src/lib.rs:460-463`) are
  plain stack arrays. The READMEs, the draft §5.2 correction and MB5 all say so.
- **The draft corrections** (§5.2, §5.4, MB5) now describe erasure as best effort, and
  MB5 puts a device memory read outside its scope. That matches the code. The draft
  lives under `docs/spec-drafts/`; the frozen `docs/spec/` is untouched.
- **One wording point (F-5):** "the PRK copy HKDF returns inside the library" is held in
  Cairn's own stack frame, and Cairn could wipe it.

### The changed existing test (`crates/cairn-relay/tests/net_loopback.rs`)

| Change | Reason | Weakened? |
|---|---|---|
| `TcpTransport::with_timeout(port, timeout)` becomes `(port, Some(pin), draws, timeout)`, and likewise for `new` | API change: the transport now opens a link | No |
| `assert_eq!(req, vec![1, 2, 3])` becomes `assert_eq!(req.len(), 2)` | The first frame is now KEY_REQUEST, never the request | No. Stronger: the request is no longer in the clear |
| `assert_eq!(r, Ok(vec![4, 5]))` becomes `Err(Lost)` | A cleartext answer must no longer be accepted | No. Stronger |
| `serve_loopback(relay, 0)` becomes `(relay, key, entropy(), 0)`, plus a tap and two `!contains` scans | API change, plus the new N-3 scan | No. Added |
| After `server.stop()`: `admin.exchange(&create)` becomes `drop(admin)`, then a new `late` transport | The old `TcpTransport` opened one connection per exchange, so the old assertion tested a new connection after stop, which `late` still tests | Not weakened relative to the old semantics. But the change hides a new behaviour: a live link keeps serving after `stop` (F-2) |
| New tests: `a_transport_with_no_pin_sends_nothing`, `n8_*` | Added | Added |

No safety assertion was weakened: no key, counter or tag reuse, nothing delivered
twice, commit before release, and deliver-nothing all hold. The pull request should
list the `late` change with its reason.

### The `internet-tcp` cell

- **Same invariants as `internet-basic`:** `run_carrier` calls the same `check(&events)`.
  `mailbox_mode` is `carrier != Sim`. `run_cell` treats `Kind::MailboxTcp` as a mailbox
  cell everywhere (`accept.rs:370`), and `unread_cases` is unchanged.
- **What is new:** one extra `Event::MailboxFailed` when the scan finds a capability,
  which only adds violations.
- **Nothing is reclassified as acceptable:** the unit asserts that the cell's events and
  held cells equal the in-process cell's for seeds 1 to 6.
- **Gaps, not violations:**
  - the planted-fault self-tests (`run_mailbox_faulted`) run only on the in-process
    carrier;
  - the admin transport creates both nodes' queues over one link (F-3).

### 127.0.0.1

- `LOOPBACK` is `Ipv4Addr::LOCALHOST` (`net.rs:37`), pinned by a test.
- Bind (`net.rs:377`) and connect (`net.rs:116`) use only that constant.
  `TcpDialer::dial` ignores the `Addr` (`net.rs:178`).
- The demo takes a port and a pin from its command line, never an address. The accept
  harness and the tests bind port 0.
- Nothing accepts an address from the command line or from configuration.

## Findings

### F-1 (medium, not blocking): on a device, a keyless on-path attacker can still force an allocation abort through FETCH

- **Where:**
  - `crates/cairn-mailbox/src/link.rs:426-440`: `max_answer_len` sizes FETCH with
    `cell_len` 65535, whatever the queue's real `cell_len`.
  - `crates/cairn-mailbox/src/link.rs:584`: `open_record` runs after `read_body`.
  - `crates/cairn-primitives/src/aead.rs:66-67` calls `Aead::decrypt`, which does
    `Vec::from(payload.msg)`, an allocation that aborts when it fails
    (`aead-0.6.1/src/lib.rs:213`).
- **Scenario:**
  1. After a handshake, an attacker on the path who holds no key replaces the response
     header of a FETCH (`max_cells` 16) with any length up to 1048559 + 17. That is
     inside the bound even for a `cell_len` 212 queue, whose real largest answer is
     3530 bytes.
  2. The attacker streams that many junk bytes.
  3. `read_body` grows the body with `try_reserve`. On a node whose heap fits the body
     but not a second copy of it, the reservation succeeds.
  4. `open_record` then allocates a second copy before the tag is checked. That
     allocation fails, and the allocation-error handler aborts, an R9 failure on
     network input.

  The READMEs disclose the AEAD half ("The link's AEAD open allocates", relay README
  "Harden later"; mailbox README). The 1 MiB FETCH bound is not disclosed, and it is
  the part that keeps the abort reachable.
- **Fix:**
  - Bound FETCH by the queue's own `cell_len`: `QueueClient` knows its `QueueShape`, so
    pass the bound down, for example a `Transport::exchange_expecting(request, max)`
    with a default, or have `max_answer_len` take `cell_len`. At `cell_len` 212 the
    bound becomes 3547 bytes, and the abort becomes unreachable on any real heap.
  - Separately, open the record in place, with `decrypt_in_place` on the body buffer.
    That removes the second copy altogether.
  - Add a unit: FETCH of a `cell_len` 212 queue against a header of 4000 bytes, expect
    L-03 with nothing of the body read.

### F-2 (low): `LoopbackServer::stop` leaves live links serving; a request on an existing link is handled and committed after stop

- **Where:** `crates/cairn-relay/src/net.rs:322-335` (`stop` and `Drop` stop only the
  accept thread) and `net.rs:441-455` (the stop flag is read before a blocking `read`,
  not between the `read` and the handler).
- **Scenario:** a reviewer probe (not committed) ran a CREATE on a `TcpTransport`, then
  `server.stop()`, then a second CREATE on the same transport. Result:
  `answer ok = true, queues = 2`. The relay committed a new queue after the server was
  stopped.
  - This is new with persistent links: before, each exchange was a new connection, and
    a stopped server refused it.
  - The changed `net_loopback` test uses a fresh `late` transport, so it no longer looks
    at this case.

  Nothing is lost or applied twice, because the client got its answer. But "stopped"
  does not mean stopped, which matters for tests that simulate a relay going away.
- **Fix:** in `serve_connection`, check `stop` after `read` returns and before
  `on_bytes`. On stop, also `shutdown(Both)` the live sockets: keep their
  `try_clone`s, or join the connection threads (N-7). Add a test: a live link after
  `stop` gets `Lost`, and the relay's store is unchanged.

### F-3 (low): `TcpTransport` keeps one link for its whole life; the accept harness creates both nodes' queues over one link

- **Where:**
  - `crates/cairn-relay/src/net.rs:193-268`: the link is kept across requests until an
    error.
  - `crates/cairn-accept/src/mailbox.rs:498,515`: one `admin` transport creates queue 0
    and queue 1.
- **Scenario:** draft §5.4 (a decision): "a client uses one link per queue operation
  batch ... so the relay cannot link two queues by the link they share".
  - In the `internet-tcp` cell, the two queues of two different nodes are created on one
    link, and every poll and put transport keeps its link across batches.
  - The layer's `*_linked` path does this correctly: `Dialed::batch` opens a fresh link
    per batch.
  - Test and demo only, so there is no privacy loss. But the cell exercises a link
    lifetime the draft rules out, and the `TcpTransport` doc puts the rule on the caller
    ("use one transport per queue") without enforcing it.
- **Fix:** give the harness one admin transport per queue (or drop the link after each
  CREATE). Optionally give `TcpTransport` an `end_batch()` that drops the link, and call
  it at the end of each poll cycle.

### F-4 (low): a link idle for 5 s is closed by the server, and the next request on that transport is `Lost` once

- **Where:** `net.rs:434` (server read timeout `DEFAULT_TIMEOUT`, 5 s) and
  `net.rs:260-268` (no reopen within one exchange).
- **Scenario:** the reviewer probe made one CREATE, slept 5.6 s, then sent two more.
  Result: the second was `Lost` (`Some(Stream)`) and the third succeeded on a fresh
  link.
  - Fail-closed and correct: the request was never handled, and the layer retries.
  - But the `internet-tcp` cell asserts event equality with the in-process cell. On a
    loaded machine, a conversation step that leaves a transport idle for more than 5 s
    makes one request `Lost` that the in-process run does not lose. That is a spurious
    violation, loud rather than unsafe.
- **Fix:** together with F-3, end the link at the end of each batch so that no idle link
  exists. Or reopen once inside `try_exchange` when the failure came before any answer
  byte, which is safe because the request was not handled. The second option needs
  care; the first is simpler.

### F-5 (low): Cairn's own copy of the HKDF PRK is left unwiped; the docs say Cairn cannot reach it

- **Where:** `crates/cairn-primitives/src/kdf.rs:30-36` (`let (prk, _) = Hkdf::extract(...)`;
  `prk` is copied, and the copy is wiped, but `prk` itself is not). The wording is in
  `crates/cairn-mailbox/README.md` ("the library's own HKDF PRK copy"), in
  `docs/spec-drafts/v0.4/internet-slice.md` §5.2 ("the PRK copy HKDF returns inside the
  library") and in the `cairn-primitives` README.
- **Scenario:** the returned `Output<Sha256>` lives in Cairn's own stack frame. A memory
  read finds `K_link`'s PRK-equivalent there (Kimi item 1). The sentence that it cannot
  be reached is not true.
- **Fix:** `let (mut prk, _) = ...; ...; prk.as_mut_slice().zeroize();`. This uses
  `zeroize` for `[u8]`, which is already a dependency, and needs no new feature. Then
  drop the PRK from the "not wiped" lists.

### F-6 (low): SHAKE wiping depends on `ml-dsa`, and only a README sentence records it

- **Where:** `crates/cairn-primitives/README.md` ("removing `ml-dsa` would lose it") and
  `crates/cairn-primitives/tests/zeroize_features.rs:5-8`. The test's doc says x-wing's
  SHAKE state is "not covered", while the README and the draft say the SHAKE256 state is
  wiped.
- **Scenario:** a later change that drops `ml-dsa` or its `zeroize` feature silently
  turns off `shake/zeroize`. No test fails, and the draft §5.2 correction becomes false.
- **Fix:**
  - Reword the test comment to "not checked here; on through ml-dsa's feature".
  - Either add a check, for example a `cargo tree -e features` assertion in
    `make verify`, or name `shake` as a direct dependency of `cairn-primitives` with
    `features = ["zeroize"]`. It is already in `Cargo.lock`, so it is a manifest change
    and a dependency decision, not a new package.

### F-7 (low): the plain layer API still bypasses Q-11

- **Where:** `crates/cairn-mailbox/src/layer.rs:174-197` (`Plain::create_pin` returns
  the stored pin unchecked) and the public `create_queue`, `poll` and `put`
  (`layer.rs:819,990,1201`).
- **Scenario:** a host that wires the layer through `create_queue` with a
  non-link `Transport` creates a queue at a relay it has no configured pin for. Every
  request then carries the capabilities in the clear. The mailbox README discloses
  this.
- **Fix:** put the plain variants behind `cfg(any(test, feature = "test-hooks"))`, or
  rename them `*_unlinked_for_tests`, so that a node build can only use `*_linked`.

### F-8 (low): the mutation pass found test gaps (no unsafe behaviour)

See the table. The survivors are:
- L02 (the bound's exact edge), L06 (`try_reserve` is untestable without a failing allocator), L09 (`open_relay_link(None)` untested), S06 (the relay's `with_draws` source could use only half of `ct_e`'s 64-byte seed unnoticed), T04 (`TcpTransport`'s N-2 bound untested over TCP), T05 (the timeout value is not pinned) and Y02 (configured pin differs from the stored one, so CREATE should be `Config`)

The one worth a test is S06: a unit that counts the draws `LinkServer::with_draws` takes per HELLO (exactly two), or that checks `ct_e` changes when only the second draw changes. A relay host whose source half-filled the seed would weaken `ss_e` (the X25519 half of X-Wing's encapsulation randomness), and nothing would notice. Y02 and L09 are one-line tests each.

## Deferred items (implementer's list), assessed

- **N-4, N-5, N-7, N-10, N-11:** the reasons in the relay README's "Harden later"
  section hold. N-7 now also covers F-2's live links.
- **The store clone and the `Budget` defaults:** honestly labelled as placeholders.
- **The AEAD open allocation:** disclosed, but see F-1. The FETCH bound is the cheap
  half.

## Mutation pass

- **Driver:** `netrev_mut.py`, in the reviewer's scratchpad, not committed.
- **Method:** one one-line change per run (T07 inserts one line; OLD-N2 restores a
  four-line block), then the narrow target. Each run was held under
  `lockf -k /tmp/agent-team-gate.lock`, and each file was restored with
  `git checkout -- <file>` afterwards. `git status` was clean at the end.
- **Targets:**
  - CONF: `conformance --test s1u4_fix`;
  - CONF2: CONF plus `--test s1-u4`;
  - REL: `cairn-relay --test s1_net_fix`;
  - NET: `cairn-relay --test net_loopback --test net_link`;
  - N8: `net_loopback n8_the_listener` alone, so that the 0.0.0.0 mutant never binds;
  - ACC: `cairn-accept --test internet_tcp`.

| # | Where | Mutant | Target | Result | Killed by, or why not |
|---|---|---|---|---|---|
| L01 | link.rs:578 | drop the N-2 header bound (`len > max_answer + 17`) | CONF | killed | n2_client_refuses_a_header_above_what_the_request_can_be_answered_with |
| L02 | link.rs:578 | bound + 1 (off by one) | CONF | survived | no unit at exactly `max_answer + 17` / `+ 18` (looser by one byte, not unsafe) |
| L03 | link.rs:438 | non-FETCH bound = record limit, not CREATED's 49 | CONF | killed | n2_client_refuses_a_header_above_... (PUT case) |
| L04 | link.rs:436 | FETCH bound uses `SEQ_LEN` per cell, not `8 + 65535` | NET | killed | n3_internet_tcp_two_layers_and_a_relay_over_loopback_inside_the_link |
| L05 | link.rs:436 | drop `.min(most)` | CONF | equivalent | `read_header` already refuses above 2^20, so `max + 17` above that adds nothing |
| L06 | link.rs:450 | drop `try_reserve` (infallible growth) | CONF | survived | no failing-allocator test; equivalent on the host (see F-1) |
| L07 | link.rs:418 | `READ_PIECE` 64 KiB | CONF | killed | n2_client_reads_a_claimed_length_a_piece_at_a_time |
| L08 | link.rs:780 | cached key not checked against the pin | NET | equivalent | `handshake` checks `relay_key_hash(relay_ek) == pin` again (L-01) |
| L09 | link.rs:777 | `open_relay_link` with no pin dials with a zero pin | NET | survived | no unit calls `open_relay_link(None)`; the layer checks Q-11 first (`create_pin`) |
| L10 | link.rs:553 | link stays open after an error | CONF | killed | grok4_client_uses_counter_..., n2_* (2) |
| S01 | server.rs:265 | no pipelining check | CONF | killed | kimi4_pipelined_requests_..., kimi4_bytes_after_a_record_... |
| S02 | server.rs:225 | no Start-phase length check (N-6) | CONF | killed | n6_relay_refuses_other_lengths_before_the_handshake_on_the_header |
| S03 | server.rs:254 | `try_reserve_exact(0)` | CONF | equivalent | the reservation is an optimisation; `pending()` counts length, not capacity |
| S04 | server.rs:258 | take the whole input into the message | CONF | killed | kimi4_request_then_response_and_hello_with_a_record_still_work |
| S05 | server.rs:219 | limit `> STREAM_MAX + 1` | CONF2 | killed | s1u4_hello_wrong_length_or_over_the_limit, s1u4_relay_l04_oversize_without_reading |
| S06 | server.rs:128 | relay `Draws` source fills only the first 32 of 64 bytes of `ct_e`'s seed | CONF2 | survived | nothing checks that `with_draws` uses two draws (see F-8) |
| S07 | server.rs:207 | `buf` not wiped at close | CONF2 | equivalent | `buf` holds only record ciphertext, HELLO or KEY_REQUEST, all public |
| S08 | server.rs:265 | allow one trailing byte | CONF | killed | kimi4_bytes_after_a_record_in_the_same_input_are_refused |
| T01 | net.rs:37 | `LOOPBACK` = 0.0.0.0 | N8 | killed | n8_the_listener_is_bound_to_127_0_0_1_only (asserts the constant before binding; nothing bound) |
| T02 | net.rs:246 | no pin: use a zero pin (KEY_REQUEST sent) | NET | killed | a_transport_with_no_pin_sends_nothing |
| T03 | net.rs:262 | reuse a closed link | NET | equivalent | a failed link is never put back (`take()`, restored only on success) |
| T04 | net.rs:265 | `TcpTransport` uses `request` (no N-2 bound) | NET | survived | no lying-header test over TCP after a handshake (the bound is tested on `SecureLink` only) |
| T05 | net.rs:434 | server read timeout none | NET | survived | the timeout value is not pinned (N-10 T05, deferred) |
| T06 | net.rs:466 | do not return after KEY | NET | equivalent | the next read sees the client's close and returns |
| T07 | net.rs:265 | **one inserted line**: also write each request in the clear on a side connection | NET | killed | internet_basic_shape_over_loopback_... ("recv_cap in the clear", the socket scan) |
| T09 | net.rs:252 | never cache `relay_ek` | NET | equivalent | one extra KEY connection per link; same pin check |
| R01 | relay.rs:108 | fit ignores `SEQ_LEN` | REL | killed | n1_fetch_cut_starts_exactly_where_16_cells_stop_fitting |
| R02 | relay.rs:490 | **old line**: `.take(max_cells)` | REL | killed | n1_real_relay_..., n1_fetch_cut_..., grok4_real_relay_through_the_link_... |
| R03 | relay.rs:107 | fit ignores `RECORD_OVERHEAD` | REL | killed | n1_fetch_cut_starts_exactly_where_16_cells_stop_fitting |
| R04 | relay.rs:366 | queue budget `>` | REL | killed | kimi2_create_past_the_queue_budget_is_refused_never_evicting |
| R05 | relay.rs:436 | byte budget `>=` | REL | killed | kimi2_put_past_the_byte_budget_is_quota_never_evicting |
| R06 | relay.rs:164 | count cells, not bytes | REL | killed | kimi2_put_past_the_byte_budget_is_quota_never_evicting |
| R07 | relay.rs:54 | default `max_queues` unbounded | REL | killed | kimi2_the_default_budget_is_bounded |
| R08 | relay.rs:366 | **old behaviour**: no queue budget | REL | killed | kimi2_create_past_the_queue_budget_is_refused_never_evicting |
| R09 | relay.rs:436 | **old behaviour**: no byte budget | REL | killed | kimi2_put_past_the_byte_budget_is_quota_never_evicting |
| Y01 | layer.rs:206 | **old behaviour**: no configured pin, CREATE anyway (Q-11) | NET | killed | n3_q11_no_configured_pin_no_create_and_the_missing_pin_is_shown |
| Y02 | layer.rs:207 | configured pin not compared with the queue's | NET | survived | no unit for a configured pin that differs from the one the queue was begun with (`Config`) |
| Y03 | layer.rs:1241 | PUT link opened with a wrong pin | NET | killed | n3_internet_tcp_two_layers_and_a_relay_over_loopback_inside_the_link |
| A01 | accept mailbox.rs:833 | socket scan matches inverted | ACC | killed | the_tcp_cell_has_no_violation_and_matches_the_in_process_cell |
| OLD-N2 | link.rs:578-581 | **old code**: `vec![0; len]` + `read_exact`, no bound (old-code check, not counted) | CONF | killed | n2_client_reads_a_claimed_length_a_piece_at_a_time, n2_client_refuses_a_header_above_... |

**Totals:** 39 one-line mutants (10 in link.rs, 8 in server.rs, 8 in net.rs, 9 in relay.rs for the FETCH cap and the budget, 3 in layer.rs, 1 in the accept cell), plus one old-code restore. **25 killed, 7 survived, 7 equivalent.** Every mutant that removes a fix (R02, R08, R09, Y01, OLD-N2), weakens a bound or a check order, leaks a capability (T07), or changes the bound address (T01) is killed.
