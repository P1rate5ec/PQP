# cairn-relay

> **Experimental: do not rely on this for safety.** AI-built and AI-checked
> only; no human cryptographer has reviewed it. Nothing is deployed.

Status (2026-11-28): merged into `P=QP` by pull request 64 (plan unit S1-U1);
not on `main`. Reviewed once by a separate AI session
(`stages/03_verify/output/s1_build_review.md`): PASS WITH FIXES, no critical or
high finding open. Fixes for its findings S1B-5 to S1B-13 are on branch
`pqp/s1-u1-fixes`, merged with pull request 67 on 2026-11-28 and not itself reviewed. The path
exists only in one process over an in-process transport: there is no network
code and nothing is deployed.

**Host only (`std`).** Excluded from the bare-metal build, like `cairn-sim` and
`cairn-accept`. Nothing here listens on a socket.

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
with `ct_e` drawn from the relay's own `Entropy`; then records under the shared
key schedule of `cairn_mailbox::link`, each opened request handed to a
`RequestHandler` (the `Relay`). Every close is final and hands nothing on.
`InProcessStream` is a client's byte stream to a `LinkServer` in this process.
No dependency was added.

**The in-process transport is not a network transport.** It is never built into
a node image (this crate is host only) and it does not carry the link of draft
section 5. It is a test device that carries capabilities in the clear because
it runs no link handshake: every request holds `send_cap` or `recv_cap`.
It keeps only the last 64 requests and 64 responses for tests to read, and wipes
what it keeps when it is dropped.

## What it does not give

- **A message can be lost at a power cut during its receipt.** With today's
  core, if the power is cut in the last step of the commit of a received frame,
  the new state is saved but the body was never released. The relay's copy can
  still be opened by the cell layer, but the core answers `NoTag` (its tag is no
  longer held), so the message cannot be recovered from it. The specification allows this (v0.3 §7.4). A
  persistent inbox is being designed to close it; it is not built.
- The link is not reviewed, and `InProcessLink` (S1-U1) still carries every
  request in the clear: only traffic through `LinkServer` is protected. No
  socket and no idle close (draft 5.4) are here. A response that would not fit
  in one record closes the link after the request was handled (questions.md Q9).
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
  names, the source of each connection (there is no link, so nothing hides it),
  the time, and that a put repeats an earlier one. It never holds a capability:
  it hashes the presented one and compares verifiers, not capabilities. A relay is not trusted with message content (cells are sealed),
  but it can withhold, reorder or erase.
- Queue identifiers come from an injected `IdSource`; the production source
  (an operating-system entropy source) is not part of this unit.

## Dependencies (one line each)

- `cairn-mailbox`: the wire codes and sizes, the `Transport` trait the in-process link implements, the cell digest and the verifier functions, and its re-export of `Zeroize`, which wipes the in-process link's kept requests and responses (they hold capabilities) when they are dropped.
- `cairn-primitives`: `SecretBytes`, for the constant-time comparison of verifiers; X-Wing and `Entropy` for the link server.

`cairn-mailbox` also gives the link server its key schedule and record format (`cairn_mailbox::link`).

The API target, the units and the vectors are in
`stages/02_build/loop/s1/progress.md` and `conformance/tests/s1.rs`.
