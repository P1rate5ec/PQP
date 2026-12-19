# cairn-relay

> **Experimental: do not rely on this for safety.** AI-built and AI-checked
> only; no human cryptographer has reviewed it. Nothing is deployed.

Status (2026-11-28): merged into `P=QP` by pull request 64 (plan unit S1-U1);
not on `main`. Reviewed once by a separate AI session
(`stages/03_verify/output/s1_build_review.md`): PASS WITH FIXES, no critical or
high finding open. Fixes for its findings S1B-5 to S1B-13 are on branch
`pqp/s1-u1-fixes`, merged with pull request 67 on 2026-11-28 and not itself reviewed.
Since the internet-base fix round of 2026-12-02 (branch `pqp/s1-net-fix`, not
reviewed) the path also runs over 127.0.0.1 TCP inside the link (below); nothing is
deployed.

**Host only (`std`).** Excluded from the bare-metal build, like `cairn-sim` and
`cairn-accept`. Only the loopback module `net` (below) opens a socket, and only on 127.0.0.1.

The self-hosted mailbox service of the experimental internet slice, plan unit
S1-U1. An in-memory relay with CREATE, PUT (deduplication by cell digest, quota
refusal, nothing evicted), FETCH (`after_seq`, lowest first, never deletes) and
DELETE (erases a cell only if its sequence number and digest both match), each
checking in the order of draft
`docs/spec-drafts/v0.4/internet-slice.md` section 4.3 and answering SIZE, NOQUEUE,
CONFLICT, REFUSED, QUOTA or BUSY with nothing changed. A request that changes
state commits once, and the answer is sent only after the commit. The store
(`Store`, `MemStore`) can be told to fail the next commit (the relay then
answers BUSY) or to crash before or after it (the relay answers nothing until
`restart`). The final comparison of a presented capability's verifier with the
stored one is constant time (see "What it does not give" for the lookups before
it). `InProcessLink` is the in-process transport: one request, one response,
with one-shot loss of either, for tests and the host harness.

Unit S1-REST (2026-11-30, AI-written, not reviewed; speedrun, to be hardened)
adds CLOSE (every later PUT is NOQUEUE; FETCH and DELETE still work and report
`remaining_s` 0; idempotent) and DESTROY (the queue and every cell erased),
each answered DONE only after its commit; a relay clock (`advance_to`, which
never goes back), with PUT refused NOQUEUE after a queue's lifetime and
`remaining_s` counted down in CREATED and CELLS; and retention: a cell older
than `retention_s` is erased and the queue's `expired_total` raised in the same
commit, reported in every CELLS. `tests/s1_exit.rs` is the Stage 1 exit test.

Unit S1-U4 (2026-12-02): **the link server is built; construction not
reviewed (AI-written, no human review).** `RelayKey` holds the static X-Wing
seed and `relay_ek`; `LinkServer` is sans-I/O (bytes in, split anywhere, bytes
out), so it can sit behind the in-process stream or a TCP connection: KEY_REQUEST
answered with KEY and then the stream closed; HELLO checked for kind and length
(L-03), version, suite and pin (L-05) before anything is decapsulated; HELLO_R
with `ct_e` drawn from the relay's own source (an `Entropy`, or with
`LinkServer::with_draws` two 32-byte draws from the relay host's `Draw32`); then records under the shared
key schedule of `cairn_mailbox::link`, each opened request handed to a
`RequestHandler` (the `Relay`). Every close is final and hands nothing on.
`InProcessStream` is a client's byte stream to a `LinkServer` in this process.
No dependency was added.

Fix round of 2026-12-02 (review `stages/03_verify/output/2026-12-02-s1-net-review.md`
and the cross-family reviews; AI-written, no human review): FETCH returns no more
cells than fit one record (at most 15 at `cell_len` 65535; N-1, Kimi 3); a global
`Budget` (queue count, default 4096, and total stored cell bytes, default 256 MiB)
answers REFUSED to a CREATE and QUOTA to a PUT past it and never evicts (Kimi 2);
`LinkServer` holds at most one largest message and its header, refuses pipelined
requests (bytes after a whole record in the same input) with L-03 before handing
any on (Kimi 4), and before the handshake refuses any length other than
KEY_REQUEST's and HELLO's on the header alone (N-6). Because FETCH now always
fits, the relay never produces an answer too long to seal (Grok 4).

**The in-process transport is not a network transport.** It is never built into
a node image (this crate is host only) and it does not carry the link of draft
section 5. It is a test device that carries capabilities in the clear because
it runs no link handshake: every request holds `send_cap` or `recv_cap`.
It keeps only the last 64 requests and 64 responses for tests to read, and wipes
what it keeps when it is dropped.

## Loopback transport (units S1-U9 and the fix round, 2026-12-02)

Experimental; AI-written, no human review. **Every request travels inside the link of
draft section 5, opened with the configured pin** (review finding N-3). Owner note O1
was answered on 2026-12-02: tests and a local two-process demonstration may bind
127.0.0.1, and nothing else. The address is the constant `net::LOOPBACK`, never
configuration or input (a test pins it and the listener's reported address, N-8); no
external network; nothing deployed.

`net` is `std::net` only (no dependency was added): `serve_loopback` runs one
`LinkServer` per connection and hands each opened request to `Relay::handle`,
unchanged; any link close, a crashed relay or an idle read past the timeout closes the
connection with no answer. On the client side, `TcpByteStream` is a `ByteStream` over
TCP; `TcpDialer` is the mailbox layer's `RelayDialer` (configured pins, a cached
`relay_ek`, every dial to 127.0.0.1); `TcpTransport` is a `Transport` that keeps one
pinned link (KEY_REQUEST on its own connection, then HELLO), drops it on any error and
reopens on the next request, and with no pin sends nothing (`last_error` is Q-11).
The frame codec (`write_frame`, `read_frame`) remains for tests. `tests/net_loopback.rs`
and `tests/net_link.rs` scan every byte the relay's sockets read and wrote for
`recv_cap` and `send_cap`; `cairn-accept --cell internet-tcp` runs the acceptance
conversations this way.

Two-process demo (the relay prints its pin; the queue keys are public demo constants;
a pin of `-` means none is configured, and the client then sends nothing and prints
"the mailbox's key is not set"):

```text
cargo run -p cairn-relay --bin cairn-relay-loopback -- serve
# prints: port=P pin=K send_id=S recv_id=R
cargo run -p cairn-relay --bin cairn-relay-loopback -- send P K S "hello over the pinned link"
cargo run -p cairn-relay --bin cairn-relay-loopback -- recv P K R
```

Not given by it: a thread per connection with no limit on connections, timeouts per
read rather than per frame, connection threads not joined on stop (N-7, below), and no
stop signal for the demo server other than killing it.

## What it does not give

- **A message can be lost at a power cut during its receipt.** With today's
  core, if the power is cut in the last step of the commit of a received frame,
  the new state is saved but the body was never released. The relay's copy can
  still be opened by the cell layer, but the core answers `NoTag` (its tag is no
  longer held), so the message cannot be recovered from it. The specification allows this (v0.3 §7.4). A
  persistent inbox is being designed to close it; it is not built.
- The link is not reviewed, and `InProcessLink` (S1-U1) still carries every
  request in the clear: only traffic through `LinkServer` is protected. The idle
  close of draft 5.4 is the loopback server's read timeout only. A response that
  would not fit in one record still closes the link after the request was
  handled (questions.md Q9), but the relay no longer produces one (N-1, Grok 4).
- **Wiping is best effort.** The opened request is wiped after the handler runs
  and the link's keys are `SecretBytes`; not wiped are stack copies a move leaves
  behind (N-5), the arrays X-Wing reads out of SHAKE256 inside its own key
  expansion, and anything else the libraries copy (`cairn-primitives` README,
  "What this does not claim").
- No rate policy (RATE is never answered). The policy cannot lower
  `retention_s` or `lifetime_s` (only `quota_cells`).
- The clock is the caller's: retention is applied only when `advance_to` is
  called, and a refused sweep commit erases nothing until the next call. A
  queue past its lifetime with no cell left is not removed by the relay; only
  DESTROY removes a queue.
- The store is memory: nothing survives the process.
- **Lookups by identifier are not constant time.** Finding a queue by `recv_id`
  or `send_id` stops at the first match, so its time depends on which identifier
  is known and where its queue sits. Only the final comparison of a presented
  capability's verifier with the stored one, and CREATE's lookup by receive
  verifier, are constant time. A relay learns nothing new from its own timing;
  an outside observer of the relay's timing is not in this unit's threat
  statement.
- The relay sees who writes to which queue and when: which queue each request
  names, the source of each connection (the link hides content, not the
  connection's source or timing),
  the time, and that a put repeats an earlier one. It never holds a capability:
  it hashes the presented one and compares verifiers, not capabilities. A relay is not trusted with message content (cells are sealed),
  but it can withhold, reorder or erase.
- Queue identifiers come from an injected `IdSource`; the production source
  (an operating-system entropy source) is not part of this unit.

## Harden later (fix round of 2026-12-02, deferred with a reason)

- **N-4, a heap scan for capabilities in opened requests:** needs a new
  `conformance` heap-scan target built on the end-to-end unit; the socket scans
  of `internet-tcp` cover the wire, not freed relay memory. Deferred: a new
  allocator-scan target is a larger unit than this round.
- **N-5, stack copies of keys:** boxing `LinkKeys` zeroed first and expanding into
  it changes `cairn_mailbox::link`'s shared key schedule that the frozen oracle
  reads; the pattern is repo-wide (every `SecretBytes` is moved by value).
  Recorded, not fixed.
- **N-7, loopback limits:** done in the review-fixes round of 2026-12-19
  (`ServeLimits`: a connection cap, an idle close and a deadline per started
  message; `stop` shuts live connections down and joins their threads, F-2).
  The defaults (64 connections, 5 s) are host-demo figures, not measured.
- **N-10, the surviving mutants' tests:** added in the review-fixes round of
  2026-12-19 (`tests/review_n10.rs`: the send-side inclusive limit, keys of a
  closed live `LinkServer`, a crashed relay's close, the timeout values). Left:
  `Interrupted`, which cannot be injected through a `TcpStream`.
- **N-11, `SHA-256(epk_c)` without a domain label:** a note for the P1 label
  registry round of the draft; the code follows the draft.
- **The store is cloned whole for each commit** (`MemStore`), so a commit costs
  the whole store's size, up to the `Budget` (256 MiB of cells by default). A
  copy-on-write or journal store is for a real deployment.
- **The `Budget` defaults** (4096 queues, 256 MiB) are placeholders, not sized
  for any host.
- **The relay's AEAD open allocates** its plaintext (`cairn_primitives::aead::open`,
  through the library's `decrypt`); a failed allocation there aborts. Host
  only, bounded by the record limit. The client (the node side) opens in place
  since fix-round review F-1 (`aead::open_in_place`).

## Dependencies (one line each)

- `cairn-mailbox`: the wire codes and sizes, the `Transport` trait the in-process link implements, the cell digest and the verifier functions, and its re-export of `Zeroize`, which wipes the in-process link's kept requests and responses (they hold capabilities) when they are dropped.
- `cairn-primitives`: `SecretBytes`, for the constant-time comparison of verifiers; X-Wing and `Entropy` for the link server.
- `cairn-core` (dev only): the real paired nodes of the Stage 1 exit test (`tests/s1_exit.rs`, review S-M2).
- `cairn-store` with `test-util` (dev only): the in-memory medium those nodes run on, rebooted at every power loss.

`cairn-mailbox` also gives the link server its key schedule and record format (`cairn_mailbox::link`).

The API target, the units and the vectors are in
`stages/02_build/loop/s1/progress.md` and `conformance/tests/s1.rs`.
