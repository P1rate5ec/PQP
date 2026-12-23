# cairn-mailbox

> **Experimental: do not rely on this for safety.** AI-built and AI-checked
> only; no human cryptographer has reviewed it. The deterministic nonce under
> AES-256-GCM-SIV (open question C2) and three values from one `queue_secret`
> (C3) are open. Nothing here is deployed.

Status (2026-11-28): merged into `P=QP` by pull request 64 (plan unit S1-U1);
not on `main`. Reviewed once by a separate AI session
(`stages/03_verify/output/s1_build_review.md`): PASS WITH FIXES, no critical or
high finding open. Fixes for its findings S1B-5 to S1B-13 are on branch
`pqp/s1-u1-fixes`, merged with pull request 67 on 2026-11-28 and not itself reviewed.
This crate has no network code; since the fix round of 2026-12-02 (branch
`pqp/s1-net-fix`, not reviewed) its layer runs over `cairn-relay`'s 127.0.0.1 TCP
transport inside the link. Nothing is deployed.

The client side of the experimental internet slice, plan unit S1-U1
(`docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`), under ruling
R7-C10. `no_std` with `alloc`, `forbid(unsafe_code)`, builds for
`riscv32imac-unknown-none-elf`. It owns no socket: it takes a `Transport` and a
`CoreSink`.

## What is built

- `cell`: the cell envelope of draft `docs/spec-drafts/v0.4/internet-slice.md`
  section 3. `CellKeys::derive` (`send_cap`, `k_env`, `k_nonce` from
  `queue_secret`, each `Expand(queue_secret, label, 32)`), `send_verifier`,
  `recv_verifier`, `cell_digest`, `seal_cell` (deterministic: nonce is the first
  12 bytes of `HMAC(k_nonce, LP(frame))`, AAD binds `send_id` and `cell_len`) and
  `open_cell` (E-01, E-02, E-03 in that order). Every label, size and rule cites
  R7-C10 in place; none is typed from memory. `SecretBytes` wipes `send_cap`,
  `k_env` and `k_nonce` on drop and compares in constant time.
- `wire`: operation and status codes, field sizes, request builders (CREATE, PUT,
  FETCH, DELETE) and a strict response parser, each constant cited to the draft
  table it comes from. The relay shares it. A response whose length is not
  exactly what its status and count give is malformed.
- `client`: `QueueClient::poll`, one fetch cycle of draft section 4.6 (served
  sessions only; pages with `after_seq`; open every cell; offer in sequence
  order; passes over kept frames while a pass makes progress, at most
  `max_cells`; one DELETE per page after every listed frame's disposition; the
  RAM deleted-digest set of the last 256 digests), and `put_frame`. A cell is
  deleted only if its frame returned `Accepted`, its digest is in the set, or
  the envelope refused it; never on `NoTag`, `Kept` or `NotCommitted`.
- Unit S1-REST (2026-11-30, AI-written, not reviewed; speedrun, to be
  hardened): `QueueClient::close` and `destroy` (draft 4.2, 4.3; NOQUEUE after
  its own DESTROY is done), and `CycleReport` now carries `remaining_s`,
  `expired_total` and the count of cells fetched.
- `control`: the mailbox control message DESCRIPTOR and NONE (draft 2.1), its
  checks in the order of 2.2 (D-01, D-02), and the state digest. The digest's
  SHA-256 domain `cairn/v1/mbx/state` is the draft's (ruling proposal P1); no
  ruling has adopted it yet.
- `layer`: one session's mailbox layer over a `Region`. The session record of
  draft 7.4 (strict decode: an unreadable record is refused, never reset), the
  accepting rules of 2.3 (own rollback D-05, D-03 for an older generation or an
  equal one with other fields, D-06; the sender never goes back), queue
  creation with `create_attempts` committed before every retry (4.1, Q-08,
  Q-09), rotation with a bounded overlap (6.3: M1, M2 with the old queue in
  `Overlap`; CLOSE once the peer acknowledged the new generation or 72 hours
  passed, M5; `Destroying` only when a FETCH finds the closed queue empty, M6;
  DESTROY and erasure, M7), Q-07 (`expired_seen` committed after it is shown),
  and the sender's `put` (expired `not_after`, Q-02 unusable mark, quota, frame
  too long: the frame waits).
- `invite`: remote invitations (draft section 11, AI-drafted 2026-11-30): the
  token, the inviter's record committed before the token is handed out, the
  attempt counter committed before the secret is given, `consume` (commit
  `Used` with the secret erased), expiry and the attempt limit erasing the
  secret, and `pair_start`, which puts the invitation secret into the existing
  `PAIR_START` as the optical secret `os`. Single use is wired to the
  pairing commit by `InviteGate` (feature `pairing`, unit s1-rest of
  2026-12-19): armed with `cairn-core`'s `Node::set_pairing_save_gate` after
  `begin_attempt`, it is asked once when the pairing reaches the save of the
  new session (after key confirmation) and before the node's session commit;
  it commits `Used` and refuses the save on any error, so the pairing does not
  complete (R: P-15, no flight 4; I: RESULT failed). Arming it is still the
  caller's job: a pairing run without the gate armed is not limited (review
  S-M3, 2026-11-30). Tests: `tests/s1rest_invite_gate.rs` and
  `cairn-core/tests/s1rest_pairing_gate.rs` (the node side; not a run through
  both together).
- `trust`: the five trust states and the transitions of draft 11.3.
- `link` (plan unit S1-U4, 2026-12-02): **built; construction not reviewed
  (AI-written, no human review).** The link of draft section 5 over a caller's
  `ByteStream`: `fetch_relay_key` (KEY_REQUEST, KEY, the pin check L-01),
  `SecureLink::open` (no pin: Q-11 and nothing sent; three narrow draws, then
  HELLO; HELLO_R with `confirm_r` compared in constant time, L-02) and
  `SecureLink::request` (AES-256-GCM-SIV records, counter nonce, length AAD,
  L-03, L-04 on the header alone, the 1048576-byte limit and the 2^32 counter
  limit). Every error closes the link. `SecureLink` is a `Transport`, so the
  queue client runs inside it. The key schedule (`LinkRoot`, `LinkKeys`) and
  the record format are public so the relay shares one construction. The
  handshake secrets are `SecretBytes`, wiped when dropped on every path; the
  record keys are derived on the stack and then boxed (review N-5: the stack
  copies a move leaves behind are not wiped, nor are the arrays X-Wing reads
  out of SHAKE256 inside its own key expansion; see `cairn-primitives`, "What
  this does not claim"). The open points are read as
  `stages/02_build/loop/s1-u4/questions.md` records; the units are
  `conformance/tests/s1-u4.rs`.
- Fix round of 2026-12-02 (review `stages/03_verify/output/2026-12-02-s1-net-review.md`
  N-2, N-3; AI-written, no human review): `OwnedLink`, the `RelayDialer` trait and
  `open_relay_link` (no pin: Q-11 and nothing dialed; a cached `relay_ek` checked
  against the pin, else KEY_REQUEST on its own stream; then a new stream and
  HELLO). The layer's `create_queue_linked`, `poll_linked` and `put_linked` open
  one link per queue batch (draft 5.4) with the configured pin (CREATE) or the
  DESCRIPTOR's `relay_key_hash` (PUT); with no configured pin, CREATE is
  `MbxError::NoPin`, nothing is sent or committed, and `shown()` gives "the
  mailbox's key is not set" (Q-11). A record's body is read a piece at a time
  with `try_reserve` (a failed allocation is `LinkError::Memory`, never an
  abort), and a header longer than the request's largest answer
  (`max_answer_len`) closes the link before any of the body is read (N-2).
- The Stage 1 exit test is `crates/cairn-relay/tests/s1_exit.rs`.

## What it does not give

- **A message can be lost at a power cut during its receipt.** With today's
  core, if the power is cut in the last step of the commit of a received frame,
  the new state is saved but the body was never released. The relay's copy can
  still be opened by the cell layer, but the core answers `NoTag` (its tag is no
  longer held), so the message cannot be recovered from it. The specification allows this (v0.3 §7.4). A
  persistent inbox is being designed to close it; it is not built.
- **The link is not reviewed.** The `*_linked` functions open it. The older
  `create_queue`, `poll` and `put` take any `Transport` and exist only with
  the `test-hooks` feature (fix-round review F-7), never in a node image;
  `QueueClient` itself still takes any `Transport`, and a caller that hands it
  one that is not a link sends `recv_cap` and `send_cap` in the clear. The link's claims (the relay
  authenticated by `confirm_r`, design note question C1) are by design and have
  had no cryptographer's review. No network transport is in this crate. "Show
  once per relay" (L-01) and the idle close of draft 5.4 are the caller's.
- **Wiping is best effort** (cross-family reviews, Kimi 1 and Grok 3): what
  Cairn holds is wiped when dropped, and the SHA-256, SHA3-256, SHAKE256 and
  HMAC states are wiped by their libraries; the PRK HKDF's Extract returns is
  wiped by `cairn-primitives` (F-5); stack copies and X-Wing's internal key-expansion arrays are not.
- **The client opens a record in place** (fix-round review F-1): the body is
  read with `try_reserve` (N-2) and `aead::open_in_place` decrypts it in that
  same allocation, so no second copy is made. A FETCH answer is bounded by the
  queue's own `cell_len` (`Transport::exchange_within`,
  `wire::cells_answer_len`), not by the largest `cell_len`. A `Transport` that
  does not override `exchange_within` ignores the bound.
- **Control messages are not sent through the session**: `send_control`, type
  0x02 and feature bit 0 (draft 1.1, 1.2) are not in the core, so the layer
  builds and accepts control messages but the caller carries them. No resend
  intervals, no "answer owed" mark, no RAM send queue (7.2), no outbox carrier
  bit (7.1, needs the C9 re-freeze of P11).
- **Point M8 (2026-12-22, AI-written, no human review)**: the layer commits
  each page's delete list in its record (`pending_delete`) before the DELETE
  and sends a committed list again at the first poll of a boot, before any
  FETCH. `QueueClient::poll` alone keeps S1-U1's RAM-only list
  (`poll_committed` takes a `DeleteCommit`). A cell accepted just before a
  power loss that came before M8 still stays at the relay (draft 4.6
  "Residue") until retention erases it, and is then reported "may have been
  lost" (over-report, never under-report). Such a cell in a closed queue also
  keeps that queue waiting until retention.
- **Withdrawal (M4) and forced rotation (Q-05, Q-10)** are explicit calls
  (`Mailbox::withdraw`, `Mailbox::force_rotation`, `Mailbox::user_allows_relay`):
  nothing starts them by itself, because the draft is not ruled. A NOQUEUE on
  the FETCH or DELETE of the `Live` queue is still reported as a failed queue
  (`BadResponse`) and marks it gone (`live_queue_gone`). The forced-rotation
  counter and the hourly bound are RAM only (draft 7.4).
- **Not built in the layer**: a deleted or replaced
  session (M9, M10, draft 7.6), D-09, D-10 (the sender does not compare
  `cell_len` with the peer's statement; a frame too long waits), and the region marker and `cairn_store::Store` binding of
  7.4 (the layer takes any `Region`).
- **Invitations**: the root's mode byte is the optical one, so a remote pairing
  is not distinguished from an in-person one in the derivation (draft 11.1,
  "Open gap"), and the core records the session as `Mode::Optical`; only the
  trust state holds it (`PairedByInvitation` gives `Authenticated`, never
  `Verified`), the caller must feed that event rather than `PairedInPerson`,
  and where that state is stored is not defined. Arming the single-use gate
  is the caller's job (see `invite` above). Pairing flights between remote devices (the rendezvous queues)
  are not built, so no remote pairing has been run end to end.
- **The exit test** (`cairn-relay/tests/s1_exit.rs`) runs its scenario and
  its four power-loss sweeps twice: over a model core, and (unit s1-rest of
  2026-12-19, review S-M2) over two real paired `cairn-core` nodes whose
  power losses reboot the node from its medium. In the real runs the sender's
  outbox is still test RAM that survives a power loss (a stand-in for
  `cairn-delivery`), control messages travel on a test side channel, not
  through `Node::send_control`, and after a sender reboot the statements
  travel on the session's other carrier.
- **The relay sees who writes to which queue, and when**, and that a put repeats
  an earlier one (deterministic cells). It compares verifiers, not capabilities:
  it never holds a capability, only the hash of one.
- `CellKeys` hands out `k_env` and `k_nonce` through public accessors. The frozen
  oracle units read them (`conformance/tests/s1/cell_units.rs`, and the API
  target in `stages/02_build/loop/s1/progress.md` lists them), so they stay
  public; no other caller uses them (review S1B-9).
- A malicious relay can still withhold, reorder or erase cells.
- No Q-04 or Q-05 handling in `QueueClient::poll`: a NOQUEUE, BUSY or RATE answer
  to a FETCH or DELETE is a `BadResponse`; a PUT reports them as `PutOutcome`,
  and the layer's `put` turns NOQUEUE into the Q-02 mark.

## Dependencies (one line each)

- `cairn-core`: the `Disposition` the node returns for each frame (plan unit S1-U1a), and `combine` (v0.3 section 4.2) for the link's `K_link`.
- `cairn-primitives`: X-Wing, HKDF, HMAC, SHA-256, AES-256-GCM-SIV and `SecretBytes`.

The link (S1-U4) added no dependency.
- `zeroize` (already in the tree, as in `cairn-core`): wipes the local buffers key derivation and request building leave behind (best effort: not the stack copies a move leaves).

The units, the vectors and the API target are in
`stages/02_build/loop/s1/progress.md`, `conformance/tests/s1.rs` and
`tests/vectors/` (protected; `tests/vectors/SOURCE.md`).
