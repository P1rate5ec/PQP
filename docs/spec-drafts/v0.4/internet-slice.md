# Cairn wire specification v0.4, draft: the experimental internet slice (mailbox)

**Status: DRAFT, not frozen; round 2.** Reviewed once by an AI session (`stages/03_verify/output/s1_draft_review.md`, PASS WITH FIXES, findings S1D-1 to S1D-37); this text applies that review, and the design note's "Round 2" table maps each finding to its change. Not reviewed by a human cryptographer. Proposed text for specification v0.4, written on 2026-11-28 by the Stage 1 design session of the P=QP plan (`docs/superpowers/plans/2026-11-25-p-eq-qp.md` section 4). Design note: `stages/00_design/output/s1_internet_slice_design.md`. Build plan: `docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`. No human cryptographer has seen any of it. No code exists for it. It is not part of the frozen specification `docs/spec/cairn-wire-v0.3.md` (SHA-256 `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`), which is not edited, nor of the draft `docs/spec-drafts/v0.4/capabilities.md` (SHA-256 `a3df2a69cecc04a9c2d4373086245efdb844106c2773733e425308d7985cde73`), which is not edited either because the C8 oracle reads it. Every point where either text would change is listed in "Ruling proposals" below; none is adopted by this file.

**Experimental; do not rely on this for safety.** Alpha limits of this slice: text only, one device per person, no hosted backup, no push notifications, in-person pairing only, self-hosted relay only, nothing deployed.

"v0.3 line N" cites the frozen file; "C8 §7.8.x" cites the capabilities draft. Sizes of primitives are copied from v0.3 §2 (lines 34 to 51), which cites the primary sources; a size that v0.3 does not give is written "to be copied from <source>" and is not a number in this file. Policy values (lifetimes, intervals, quotas) are marked "Decision (v0.4 draft)" and are reversible; none is a cryptographic parameter.

## 0. What the slice is

Two devices that already hold a paired, ratcheting session (in person, v0.3 §6) exchange that session's §7 frames through a store-and-forward relay on the internet, as well as, or instead of, a LoRa carrier. The relay keeps fixed-size opaque cells in one-direction queues and deletes them when the recipient acknowledges. Nothing about the session changes: the same frames, the same keys, the same window, resync and ratchet rules. A session can therefore move between LoRa and the mailbox, in either direction, at any frame, with no re-pairing.

Layers, from the inside:

1. **The session** (v0.3 §7, §9; C8 §7.8; R7-C7). Unchanged, except the three core changes of section 1.
2. **The mailbox control channel** (section 2). Mailbox descriptors travel as application messages of type 0x02 inside DATA and DATA_RK ciphertext. No new frame type (ruling 4 of 2026-11-25).
3. **The cell envelope** (section 3). Each §7 frame is padded into one fixed-size cell and sealed under a key the recipient gave the sender in its descriptor. The relay sees only cells.
4. **The queue protocol** (section 4). Create, put, fetch, delete, close, destroy, between a client and a relay, inside the link.
5. **The link** (section 5). A one-way-authenticated, post-quantum hybrid handshake against the relay key pinned in the descriptor, then sealed records.
6. **Carrier choice and the outbox** (section 6, 7). Which carrier a frame goes on, and how `cairn-delivery` and the mailbox client commit.

## 1. Changes to the core

Three changes. Each is the smallest found; the design note gives the alternatives.

### 1.1 Application type 0x02, mailbox control (amends C8 §7.8.1)

C8 §7.8.1 reserves values 0x02 to 0xFF "for later control messages (for example mailbox descriptors)". This draft assigns one:

| Value | Name | Content | Receiver |
|---|---|---|---|
| 0x02 | mailbox control | "Frame: mailbox control message" (§2.1) | If this side's own capability statement has feature bit 0 set (§1.2): output it to the mailbox layer as `Control { peer, content }` after the §7.4 step 7 commit; never delivered to the user. Otherwise K-07, exactly as C8 says today |

The core checks only that the content is at least 1 byte (an empty one is K-01's sibling, row K-11 below); it does not parse it. The mailbox layer parses it (§2.2) and its refusals are the D-rows (§8.1). Because the core commits the entry's erasure before it outputs `Control`, a control message lost between that commit and the mailbox layer's own commit is not acknowledged and is sent again by its sender (§2.3, "owed"); nothing is delivered twice, because the descriptor rules are idempotent for an equal generation with equal fields.

**Sending.** A new sending interface `send_control(peer, content)` seals `0x02 || content` through the §9.2 SEND row (DATA, or DATA_RK where that row sends one), like a capability statement. It is a message frame for the send cap of v0.3 §7.6. Before any state changes it refuses:

- K-10 (new) when the peer's accepted statement has feature bit 0 clear, or this side's own statement has it clear;
- `BodyTooLong` when `1 + len(content)` exceeds B (C8 §7.8.4).

It is **not** held behind the exchange gate (round 2, S1D-6). C8 gates user messages only ("Statements, RESYNC and every other frame are not gated", capabilities.md line 110; the K-09 row names "a user send"), and K-10 already requires that the peer has accepted a statement of this side with bit 0 set. Round 1's K-09 refusal amended C8 without a ruling proposal and added a round trip.

**§9 rows (S1D-27).** A valid 0x02 body in DATA_RK reaches the §9 rows as a valid statement does (C8 line 43): a halting DATA_RK that carries one still halts. K-11, like K-07, keeps the body from the §9 rows. A D-row refusal in the mailbox layer comes after the core's commit and changes nothing in the core.

**New rows, for C8 §7.8.6.**

| ID | Where | Condition | Action | State change |
|---|---|---|---|---|
| K-10 | §1.1 | Sender: `send_control` while either side's feature bit 0 is clear | Refuse the send | None |
| K-11 | §1.1 | Authentic application message of type 0x02 with empty content, own feature bit 0 set | Drop, count, show; the body reaches no §9 row | Entry erased |

### 1.2 Feature bit 0 of the capability statement (amends C8 §7.8.2)

C8 §7.8.2 defines `features` (u16) with "none defined in this version", sent as zero and ignored on receipt. This draft defines:

| Bit | Name | Meaning |
|---|---|---|
| 0 (value 0x0001) | mailbox_control | This side accepts application type 0x02 (§1.1) |

Bits 1 to 15 stay reserved. "What a side states" (C8 §7.8.2) becomes: `features` bit 0 is set exactly when the node is configured with a mailbox layer. Turning it on or off is a change of a capability field, so C8's "Change" rule applies unchanged (generation + 1, owed, K-08 at 2^32 - 1). The statement version stays 0x01: an older build ignores the bit (C8 "a bit not understood is a capability not used"), never sends 0x02 to this side, and refuses a 0x02 it receives as K-07, loudly.

### 1.3 A receive disposition (no wire change)

The mailbox client must know whether a frame it fetched was finished with, so that it deletes the cell only when the frame can never be needed again (§4.6). The review found (S1D-4, check (a)) that this cannot be derived from today's outputs: `Status::StoreError` is also shown after a receipt commit that succeeded (a failed RESYNC emission commit, promotion table commit or halt mirror), and "no output" covers M-03, M-04, M-05 to M-07 and a rolled-back refusal alike. So the disposition is **a new return value** of the node's carrier entry point, one per frame, beside the outputs, which do not change. It is built alone, as plan unit S1-U1a, before anything else of this draft.

| Disposition | When (judged on this frame's receipt commit only) | What the mailbox client does with the cell (§4.6) |
|---|---|---|
| `Accepted` | This frame's receipt commit (v0.3 §7.4 step 7) returned. Includes a frame refused by a row that erases its entry and commits (M-05, M-06, M-07, and the K-rows that erase), and a byte-identical RESYNC that reopened the kept entry (v0.3 §7.4 step 7, "Exception": it commits nothing because it changes nothing). A store error later in the same call (the three cases of check (a)) does not change it | Delete: the entry is erased on flash, and a copy of the frame finds no tag for ever (v0.3 line 581), except a byte-identical RESYNC that reopened the kept entry, whose copy reopens the kept entry again and is `Accepted` again with no commit in that call |
| `NoTag` | M-01, M-02 or M-03: refused before any lookup, or no held entry matched. Nothing committed | Keep. It may be a duplicate, a replay, a frame of a session this node does not serve now (S1D-2), or a frame ahead of the window that a later frame or a RESYNC will make acceptable; the core cannot tell which |
| `Kept` | M-04 (every candidate failed AEAD; entries kept), K-04, or a refusal after AEAD-Open that the session rolled back (review check (a), last bullet). Nothing committed | Keep, as `NoTag`. An envelope-valid cell can still hold an M-04 frame in an honest case: tags are 4 bytes and not guaranteed distinct (v0.3 line 581), so a frame ahead of the look-ahead can meet a held tag of another entry (S1D-23) |
| `NotCommitted` | This frame's receipt commit failed or was not tried (M-09, a refused commit, a stopped store) | Keep; stop the cycle; retry at a later poll |

Exactly one disposition per frame. Nothing else of this draft is in S1-U1a: no type 0x02, feature bit, `send_control` or draw.

**Also no wire change: one narrow draw for the mailbox layer.** The mailbox layer draws `recv_cap` and `queue_secret` (§4.1), and the link client draws the seed of `epk_c` and the encapsulation randomness of `ct_s` (§5.2), from the node's checked source, through one more narrow holder call beside the six of R7-C9 item 8 (a 32-byte draw that refuses while the RNG test has failed). No other entropy source exists on the node (TM-1). (S1D-29.)

### 1.4 What does not change

No frame type, frame size, key derivation, label of v0.3 §3, window, resync rule, ratchet rule, pairing flight, store record (v0.3 §8) or vector changes. R7-C7 (the late RESYNC) and R7-C8 (statements, the exchange gate) are used as they are; R7-C9 (the outbox) gains one carrier bit (§7, in plan unit S1-U6 after a C9 re-freeze). The capability statement does not change at run time (§6.2), so C8's "Change" rule is untouched. The v0.3 property that a duplicated or replayed frame finds no tag (v0.3 line 581, M-03) is what is intended to keep an at-least-once mailbox from delivering a message twice; that this holds through the mailbox is a design argument, not yet tested or reviewed (S1D-19).

## 2. The mailbox control channel

### 2.1 Frame: mailbox control message

The content of an application message of type 0x02. Two kinds. Integers are big-endian (v0.3 §1).

#### Frame: mailbox control header

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 (§2.4) |
| kind | 1 | 0x01 DESCRIPTOR, 0x02 NONE |

Total: 2

#### Frame: DESCRIPTOR

"I receive mail for this session at this queue, from now on, at generation g."

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 |
| kind | 1 | 0x01 |
| flags | 1 | Bit 0 `wants_ack`: the sender has not seen its own generation acknowledged in this boot. Bits 1 to 7 zero |
| generation | 4 | u32, this side's mailbox state generation, 1 to 2^32 - 1, per session; never reused with other fields |
| ack_generation | 4 | u32, the highest generation of the peer's mailbox state this side has accepted; 0 for none |
| ack_digest | 8 | The state digest (below) of the peer state this side accepted at `ack_generation`; all zero when `ack_generation` is 0 |
| not_after | 4 | u32 seconds since 1970-01-01T00:00:00Z; 0xFFFFFFFF means no upper bound is known |
| suite | 1 | Envelope and link suite, 0x01 (§2.4) |
| cell_len | 2 | u16, the length of every cell of this queue (§3) |
| relay_key_hash | 32 | `SHA-256("cairn/v1/mbx/relay-key" \|\| LP(relay_ek))`, the pin of the relay's static key (§5.1) |
| send_id | 16 | The queue's send identifier, assigned by the relay (§4.2) |
| queue_secret | 32 | Random, drawn by this side; the sender derives the send capability and the envelope keys from it (§3.1) |
| addr_kind | 1 | 0x01 IPv4, 0x02 IPv6, 0x03 DNS name |
| addr | variable | addr_kind 0x01: 4-byte address then u16 port (6 bytes). 0x02: 16-byte address then u16 port (18 bytes). 0x03: u8 n (1 to 253), n bytes of name, u16 port (n + 3 bytes) |

Total: 107 plus addr (113 for IPv4, 125 for IPv6, 110 + n for a name)

Arithmetic: 1 + 1 + 1 + 4 + 4 + 8 + 4 + 1 + 2 + 32 + 16 + 32 + 1 = 107.

Changed in round 2 (S1D-3): `ack_digest` (8 bytes) is added so that an acknowledgement names the state it acknowledges, not only its number; `not_before` (4 bytes) is removed, because a descriptor is sent only after its queue exists (M2), so it is usable from the moment it is accepted and the field had no use; removing it keeps an IPv6 descriptor within the 128-byte floor below.

**State digest.** `state_digest(g, message) = SHA-256("cairn/v1/mbx/state" || u32(g) || u8(kind) || fields)`, first 8 bytes, where `fields` is empty for NONE and, for DESCRIPTOR, the bytes from `not_after` through `addr`. It covers the state, not `flags`, `ack_generation` or `ack_digest`, so a resend that carries a newer acknowledgement has the same digest. Decision (v0.4 draft): 8 bytes, as a check against this side's own region having gone back, not against an attacker (who cannot inject into the session); the length is a policy value, not a cryptographic parameter, and is for the cryptographer to confirm.

**Fit.** With its application type byte a DESCRIPTOR is 114 (IPv4), 126 (IPv6) or 111 + n (name) bytes of body. The C8 floor of `max_body` is 128 (C8 §7.8.3), so an IPv4 or IPv6 descriptor, and a name of at most 17 bytes, fits every session that can carry a valid statement. A longer name fits only a session whose B allows it (C8 §7.8.4); otherwise `send_control` refuses `BodyTooLong` and the mailbox layer shows D-09 (§8.1). Time fields are u32 seconds and run until the year 2106. Address lengths (4 and 16 bytes) and the DNS name limits of §2.2 are Decision (v0.4 draft), to be checked against the RFCs that define them, with each document's SHA-256 recorded, before the draft is frozen (S1D-25).

#### Frame: NONE

"At generation g, I receive no mail for this session." Used at session creation and to withdraw a mailbox.

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 |
| kind | 1 | 0x02 |
| flags | 1 | Bit 0 `wants_ack`. Bits 1 to 7 zero |
| generation | 4 | u32, as in DESCRIPTOR |
| ack_generation | 4 | u32, as in DESCRIPTOR |
| ack_digest | 8 | As in DESCRIPTOR |

Total: 19

Arithmetic: 1 + 1 + 1 + 4 + 4 + 8 = 19.

### 2.2 Checks, in this order

The first that fails decides the row (§8.1). Round 2 puts "empty" first and the version second, as C8 does, so a 1-byte content with an unknown version is D-02 (S1D-28).

1. Content empty: D-01 (the core already refuses this as K-11; the check stays so that the mailbox layer never reads past its input).
2. `version` not one this side implements: D-02, whatever the length.
3. Content shorter than 2 bytes: D-01.
4. `kind` not 0x01 or 0x02: D-01.
5. Length not the kind's Total (for DESCRIPTOR, the Total for its `addr_kind`; an unknown `addr_kind` is D-01): D-01.
6. A flag bit 1 to 7 set: D-01.
7. `generation` is 0, or `ack_generation` is 0 with an `ack_digest` that is not all zero: D-01.
8. DESCRIPTOR only: `suite` not one this side implements: D-02. `not_after` is 0: D-01. `cell_len < 30 + 182` (30: §3.2 overhead; 182: the floor `max_frame`, C8 §7.8.3): D-01. A port of 0: D-01. A name (kind 0x03) with n = 0, a byte outside `a-z`, `0-9`, `-` and `.`, a label longer than 63 bytes, an empty label or a leading or trailing `-` in a label: D-01.

A message that passes is **valid**.

### 2.3 State, sending and accepting

The rules are those of the capability statement (C8 §7.8.5), applied to a second, independent generation counter per session. Where this section is silent, C8 §7.8.5 applies with "statement" read as "mailbox state message" and K-01, K-02, K-03, K-06, K-08 read as D-01, D-02, D-03, D-05, D-06.

- **State, per session** (stored in the mailbox region, §7.4, not in the core's hot record): own mailbox generation and own state (NONE, or DESCRIPTOR with its fields), stored as such (round 2, S1D-12 and S1D-13); the peer's accepted generation (0 for none) and state; `acked`, the highest own generation the peer has acknowledged. In RAM only: `confirmed`, cleared at every boot, set when the peer acknowledges the own generation with a matching digest (step 1 below). The own state is **owed** while `acked` is below the own generation, or while `confirmed` is clear.
- **Creation.** When the mailbox layer first sees a session (a new pairing, or the first boot of a build with the mailbox layer), its own state is NONE at generation 1, owed. The peer's accepted generation is 0, which the sender reads as NONE.
- **Change.** A new own state (a new DESCRIPTOR after a queue is created or rotated, or NONE to withdraw) takes generation + 1, is committed in the mailbox region before any frame carrying it is released (§7.5), and is owed. At 2^32 - 1 nothing new is stated (D-06).
- **Sending.** The mailbox layer sends an owed own state with `send_control` at its periodic poll, as soon as `send_control` does not refuse; again, as a new frame with the same generation and fields, while owed, no more often than the resend interval (§2.4) since the previous one, held in RAM and restarted at boot; and at the next poll, whatever the interval, after accepting a peer state with `wants_ack` set or after a D-03 (step 2). `wants_ack` is set while the own state is owed. Because `confirmed` is cleared at boot, **every boot sends the own state once with `wants_ack`**, even if `acked` already equals the own generation (round 2, S1D-3): the peer's answer is what shows this side whether its region went back. The frame goes on every carrier the platform has for the peer, and on the open pairing link while §12 framing is in force there (v0.3 line 258), as C8 §7.8.5 says for statements: two devices left connected after the ceremony exchange mailbox state over the lossless link in the first polls after the statements.
- **The first descriptors need a working carrier (S1D-6).** A mailbox state travels inside the session, so the first one can reach the peer only on a carrier that already works for that session: LoRa, or the open pairing link. A session that has neither never learns a descriptor and never uses the mailbox. `send_control` is not held behind the exchange gate (K-09): K-10 already requires that the peer accepted this side's statement with feature bit 0 set (§1.1).
- **Accepting.** On a valid message (generation g, state, acknowledgement a with digest d), in this order:
  1. **Own rollback.** This side's mailbox region went back if a is above the own generation, **or a equals the own generation and d is not `state_digest` of the own generation and own state** (round 2, S1D-3). Then: if a is 2^32 - 1, D-06 and nothing changes; otherwise the own generation becomes a + 1 with the current own state, owed, sent at the next poll whatever the interval; show D-05 once; set `acked` to a. If a equals the own generation and d matches, set `confirmed`.
  2. **Order.** If g is below the accepted generation, or equal with different fields: D-03, nothing taken, and send the own state at the next poll whatever the interval, so that the peer sees this side's acknowledgement and digest (its step 1). If g is **equal with different fields**, the peer's region went back (an honest party never reuses a generation with other fields, §2.1): also mark the peer's accepted descriptor unusable for PUT (RAM) until a higher generation is accepted; frames wait or go by another carrier. A lower g alone may be a late frame (from a skipped key or a second carrier), so it marks nothing.
  3. Otherwise, if g is above the accepted generation, store g and the state; raise `acked` to a if a is larger and not above the own generation. An equal generation with identical fields is a resend and changes nothing.
  4. Commit the mailbox region (§7.5) before anything is acted on or acknowledged.
- **The sender never goes back.** A party puts cells only into the queue of the peer's highest accepted generation, only if that state is DESCRIPTOR, and only while that descriptor is not marked unusable (step 2, Q-02, D-10). It never uses a queue of a lower generation, even if a frame carrying an older descriptor is accepted late: that frame is D-03. If the peer's accepted state is NONE, it puts nothing.
- **What a rollback of the mailbox region still costs.** A queue created after the image this side went back to is forgotten: its `recv_cap` is gone, so cells in it can never be fetched. Step 1 detects the rollback at the first answer after the boot and moves the peer to a new generation; step 2 stops the peer putting into a forgotten queue as soon as it sees a conflicting state. Cells the peer put into the forgotten queue before that are lost, and the loss is shown: D-05's text tells this side's user that messages sent to it by the mailbox before now may have been lost. Rollback of a store region is not detected in general (`docs/pq-claims.md` P7); this bounds its effect on the mailbox and makes it visible.

### 2.4 Constants

| Constant | Value | Source |
|---|---|---|
| Mailbox control version | 0x01 | Decision (v0.4 draft): first version |
| Kind DESCRIPTOR, NONE | 0x01, 0x02 | Decision (v0.4 draft) |
| Suite | 0x01: link of §5 (X-Wing twice, generic combiner, AES-256-GCM-SIV), envelope of §3 (AES-256-GCM-SIV, HMAC-SHA-256) | Decision (v0.4 draft). The X-Wing draft that suite 0x01 means is the one v0.3 line 107 pins (draft 11); plan unit U8 checks that the pinned library matches it |
| Resend interval | 60000 ms, doubling after each resend up to 3600000 ms | Decision (v0.4 draft): the same as C8 §7.8.3 |
| Overhead of a cell | 30 bytes: nonce 12, length 2, AEAD tag 16 | Nonce and tag: AES-256-GCM-SIV, v0.3 line 48 (RFC 8452). Length: §3.2 |
| Smallest cell_len | 212 = 30 + 182 | §3.2 overhead plus the C8 floor `max_frame` (C8 §7.8.3) |

## 3. The cell envelope

### 3.1 Keys

From the 32-byte `queue_secret` of a DESCRIPTOR, both parties derive three 32-byte values, each `Expand(queue_secret, info, 32)` (Expand of v0.3 §1, HKDF-SHA-256), with `info` the label in the second column:

| Value | info |
|---|---|
| `send_cap` | `cairn/v1/mbx/send-cap` |
| `k_env` | `cairn/v1/mbx/envelope` |
| `k_nonce` | `cairn/v1/mbx/cell-nonce` |

The relay is given only `send_verifier = SHA-256("cairn/v1/mbx/send-verifier" || send_cap)` (§4.2). The recipient also holds a receive capability `recv_cap`, 32 bytes drawn independently and never sent to the peer; the relay holds `recv_verifier = SHA-256("cairn/v1/mbx/recv-verifier" || recv_cap)`. The two verifiers have separate domains (S1D-16), so a value can never serve as both. A holder of the descriptor can therefore put into the queue and seal cells for it, but cannot fetch, delete, close or destroy it.

The labels this section and §3.2 use are those of proposed ruling R7-C10 (design note, end), which the controller records before plan unit S1-U1 is built; the others are in "Ruling proposals", item P1.

### 3.2 Frame: cell

What the relay stores. Exactly `cell_len` bytes, the value in the DESCRIPTOR.

| Field | Bytes | Description |
|---|---|---|
| nonce | 12 | `HMAC(k_nonce, LP(frame))`, first 12 bytes |
| ciphertext | variable | `cell_len - 28` bytes: AEAD-Seal(k_env, nonce, AAD, plaintext) without its tag |
| aead_tag | 16 | AES-256-GCM-SIV tag |

Total: 28 plus the ciphertext, `cell_len` in all

`AAD = "cairn/v1/mbx/cell-aad" || send_id || u16(cell_len)`, where `send_id` (16 bytes) and `cell_len` are the queue's, as in the DESCRIPTOR. Both are fixed for the queue's whole life: the relay assigns `send_id` once at CREATE, and `cell_len` never changes. Nothing in the AAD changes when the same queue is announced again at a new generation (own rollback, §2.3 step 1), so every cell of the queue opens under the same AAD whatever generation the sender read it from.

Why this does not weaken what the round-1 AAD gave (`u32(generation)` in place of `send_id`, S1D-1). The round-1 text gave one reason for binding anything: a relay cannot move a cell from one queue into another queue that shares its `queue_secret`. `send_id` still gives that. Two queues of the recipient never share a `queue_secret` (each is drawn fresh at M1 and never reused, Q-08), so their `k_env` differ; if a dishonest party ever made two share one, the relay draws their `send_id` values independently and uniformly (§4.3), and a relay that gave two of its queues one `send_id` could not route PUT to both. The generation separated nothing more: two cells of one queue at two generations are cells of the same queue, and refusing them was the defect (S1D-1: after a re-announcement every cell failed E-02 and was deleted). `cell_len` stays bound, as before.

The label is `cell-aad`, not round 1's `cell`, so that it is not a prefix of `cell-nonce` (S1D-16).

#### Frame: cell plaintext

| Field | Bytes | Description |
|---|---|---|
| frame_len | 2 | u16, length of the §7 frame |
| frame | variable | one §7 frame, 21 to `cell_len - 30` bytes |
| padding | variable | zero bytes to `cell_len - 28` in all |

Total: 2 plus the frame and the padding

**Deterministic.** The nonce is a function of the frame, so the same frame sealed twice into the same queue gives the same cell, byte for byte. This is deliberate: the outbox re-releases a frame byte-identically after a power loss (R7-C9 item 5), a capped sender retransmits its RESYNC byte-identically (v0.3 §7.6), and both then produce a cell the relay already holds, which it stores once (§4.3). Two different frames never share a cell. What the relay learns from it: that a put repeats an earlier one (design note, threat model). Whether a nonce derived from the plaintext under AES-256-GCM-SIV is acceptable here is a question for the cryptographer.

### 3.3 Sealing and opening

- **Seal.** The sender seals a frame into the queue of the peer's highest accepted DESCRIPTOR only if `len(frame) <= cell_len - 30`. A longer frame is never put into that queue; it goes by another carrier or waits (§6.2).
- **Open, in this order** (rows §8.2): a cell whose length is not the queue's `cell_len`: E-01. AEAD-Open fails: E-02. `frame_len < 21` or `frame_len > cell_len - 30`: E-03. A padding byte that is not zero: E-03. Otherwise the frame goes to the core's carrier entry point (§1.3).

## 4. The queue protocol

Between a client (the mailbox layer of a node) and a relay, as requests and responses inside the link of section 5. Every request has exactly one response. A relay acts on a request only after the link record carrying it authenticated.

### 4.1 What a recipient draws and commits before it asks

Before CREATE, the recipient draws `recv_cap` and `queue_secret` (32 bytes each, through the node's checked source, §1.3) and commits them in the mailbox region with the queue in state `Creating`, its request (`requested` and the token) and `create_attempts` = 1 (§7.4, M1). A power loss after that commit and before the response is recovered by sending the same CREATE again: the relay answers an equal request (same `recv_verifier`, same values as requested, same token) with CREATED and the same identifiers, whatever its policy is now (§4.3, S1D-10).

**Retries and abandonment (S1D-10).** Each later CREATE for the queue first commits `create_attempts` + 1. After a link failure, BUSY or RATE the client retries with backoff. It abandons the queue when `create_attempts` reaches 16 with no CREATED (Decision (v0.4 draft), reversible), or at once on CONFLICT or REFUSED (Q-08): it erases the `Creating` entry and its secrets in one commit and shows "could not create a mailbox at this relay". Abandoning loses no message: no descriptor naming the queue was ever sent (one is sent only after CREATED, M2). The only residue is an empty queue at the relay, if the relay created it and every answer was lost; it accepts no PUT (nobody holds its descriptor) and ends with its lifetime. An abandoned queue frees its slot (§6.3).

### 4.2 Requests

The first byte of a request is its operation.

#### Frame: CREATE

| Field | Bytes | Description |
|---|---|---|
| op | 1 | 0x01 |
| recv_verifier | 32 | `SHA-256("cairn/v1/mbx/recv-verifier" \|\| recv_cap)` |
| send_verifier | 32 | `SHA-256("cairn/v1/mbx/send-verifier" \|\| send_cap)` |
| cell_len | 2 | u16, at least 212 |
| quota_cells | 2 | u16, the most cells the queue may hold, 1 or more |
| retention_s | 4 | u32, how long a stored cell is kept, seconds |
| lifetime_s | 4 | u32, how long the queue accepts PUT, seconds |
| token_len | 1 | 0 to 64 |
| token | variable | An operator's creation token, or empty (owner question: open or gated creation) |

Total: 78 plus the token

#### Frame: PUT

| Field | Bytes | Description |
|---|---|---|
| op | 1 | 0x02 |
| send_id | 16 | From the DESCRIPTOR |
| send_cap | 32 | §3.1 |
| cell | variable | Exactly the queue's `cell_len` bytes |

Total: 49 plus the cell

#### Frame: FETCH

| Field | Bytes | Description |
|---|---|---|
| op | 1 | 0x03 |
| recv_id | 16 | From CREATED |
| recv_cap | 32 | §3.1 |
| after_seq | 8 | u64: return only cells with a sequence number above this; 0 for the start of the queue |
| max_cells | 1 | 1 to 16 |

Total: 58

Arithmetic: 1 + 16 + 32 + 8 + 1 = 58. `after_seq` is new in round 2: because a client now keeps cells it cannot yet use (§4.6), a FETCH that always returned the lowest sequence numbers would return only those kept cells and never reach newer ones.

#### Frame: DELETE

| Field | Bytes | Description |
|---|---|---|
| op | 1 | 0x04 |
| recv_id | 16 | |
| recv_cap | 32 | |
| count | 1 | 1 to 16 |
| entries | 40 x count | count times: seq u64 from CELLS, then the cell's SHA-256 digest (32 bytes, v0.3 line 49) |

Total: 50 plus 40 per entry

The relay erases a cell only if both its sequence number and its digest match (S1D-30): a relay restored from an older copy of its store, which reuses sequence numbers, then never erases an unread cell for a retried DELETE.

#### Frame: CLOSE and DESTROY

| Field | Bytes | Description |
|---|---|---|
| op | 1 | 0x05 CLOSE (refuse every later PUT; FETCH and DELETE still work), 0x06 DESTROY (erase the queue and every cell) |
| recv_id | 16 | |
| recv_cap | 32 | |

Total: 49

### 4.3 What the relay does

Each request is checked **in the order listed**; the first check that fails gives the answer, and nothing changes (S1D-15). At any step before it changes anything, the relay may answer RATE instead (its rate policy); a failure of its own store at any step is BUSY, with nothing changed. In every step, "look up" means: find the queue by its identifier and compare the presented capability's verifier (§3.1, with the domain for that capability) with the stored one in constant time; an unknown identifier and a mismatched capability give the same answer.

- **Any request.** A first byte that is no operation of §4.2: SIZE. A request shorter than its operation's fixed part (CREATE 78, PUT 49, FETCH 58, DELETE 50, CLOSE and DESTROY 49): SIZE.
- **CREATE.**
  1. `token_len` above 64, or a length other than `78 + token_len`: SIZE.
  2. `cell_len` below 212 (§2.4), or `quota_cells`, `retention_s` or `lifetime_s` equal to 0: SIZE.
  3. A queue with this `recv_verifier` exists: if its stored request (`send_verifier`, `cell_len`, `quota_cells`, `retention_s`, `lifetime_s` and the token, **as requested**, not as granted) equals this one, answer CREATED with its identifiers and granted values again, whatever the relay's policy is now (S1D-10); otherwise CONFLICT.
  4. The relay's policy refuses (token, limits): REFUSED.
  5. Draw `recv_id` and `send_id`, 16 bytes each, independently and uniformly; store the queue with the request as sent and the granted values; answer CREATED only after the store has committed. The relay may lower `quota_cells`, `retention_s` and `lifetime_s` to its own limits and says so in CREATED; it never raises them and never changes `cell_len`.
- **PUT.**
  1. Look up by `send_id` with `send_cap`. Unknown, mismatched, closed, or past its lifetime: NOQUEUE (one answer for all four, so a holder of a wrong or old capability learns nothing about which). This comes before the length check because the expected length depends on the queue's `cell_len`, which a holder of a wrong capability is not told.
  2. A length other than `49 + cell_len`: SIZE.
  3. A cell with the same SHA-256 digest stored in this queue: STORED with `dup` = 1, nothing stored.
  4. The queue holds `quota_cells` cells: QUOTA, nothing stored, nothing evicted.
  5. Assign the next sequence number (u64, from 1, strictly increasing, never reused in the queue's life), store the cell with its arrival time and digest, and answer STORED with `dup` = 0 only after the store has committed (commit before acknowledge).
- **FETCH.**
  1. A length other than 58, or `max_cells` 0 or above 16: SIZE.
  2. Look up by `recv_id` with `recv_cap`; unknown or mismatched: NOQUEUE.
  3. Answer CELLS with the stored cells whose sequence number is above `after_seq`, lowest first, at most `max_cells` and at most what fits the record limit (§5.3). FETCH changes nothing: the same request again returns the same cells until they are deleted. A queue that is closed or past its lifetime still answers FETCH and DELETE until its last cell is deleted or expires, and reports `remaining_s` = 0.
- **DELETE.**
  1. `count` 0 or above 16, or a length other than `50 + 40 x count`: SIZE.
  2. Look up by `recv_id` with `recv_cap`; unknown or mismatched: NOQUEUE.
  3. Erase every named cell whose sequence number and digest both match a stored cell; any other entry is ignored. Answer DONE with the number erased, after the store has committed.
- **CLOSE.**
  1. A length other than 49: SIZE.
  2. Look up; NOQUEUE as above.
  3. Mark the queue closed for PUT; idempotent; DONE with n = 0 after the commit.
- **DESTROY.**
  1. A length other than 49: SIZE.
  2. Look up; NOQUEUE as above (the client treats NOQUEUE after its own DESTROY as done).
  3. Erase the queue and every cell; DONE with n = 0 after the commit.
- **Retention.** A cell older than `retention_s` is erased. The relay keeps, per queue, `expired_total`: the number of cells it has erased this way in the queue's life, a u32 that only rises (saturating at 2^32 - 1), committed in the same store commit as the erasure, and reported in every CELLS (S1D-9). It never erases a cell for room.
- **Order.** The relay keeps cells in sequence order and returns them so. A client MUST NOT rely on it (§4.6).

### 4.4 Responses

The first byte of a response is its status.

| Status | Name | Following fields | Bytes in all |
|---|---|---|---|
| 0x81 | CREATED | recv_id 16, send_id 16, cell_len u16, quota_cells u16, retention_s u32, lifetime_s u32 (as granted), remaining_s u32 (lifetime left) | 49 |
| 0x82 | STORED | dup u8 (0 or 1) | 2 |
| 0x83 | CELLS | remaining_s u32 (0 if closed or past its lifetime), expired_total u32 (§4.3, Retention), count u8 (0 to max_cells), then count times (seq u64, cell) | 10 + count x (8 + cell_len) |
| 0x84 | DONE | n u8: for DELETE the number of cells erased; 0 for CLOSE and DESTROY | 2 |
| 0xE1 | NOQUEUE | none | 1 |
| 0xE2 | QUOTA | none | 1 |
| 0xE3 | SIZE | none (the request is malformed: its length, or a field out of range, §4.3) | 1 |
| 0xE4 | RATE | retry_after_s u32 | 5 |
| 0xE5 | REFUSED | none | 1 |
| 0xE6 | CONFLICT | none | 1 |
| 0xE7 | BUSY | none (the relay's store failed; nothing changed) | 1 |

CREATED arithmetic: 1 + 16 + 16 + 2 + 2 + 4 + 4 + 4 = 49.

### 4.5 Quota, retention, lifetime

Decision (v0.4 draft), reversible; policy, not protocol. A client asks for `lifetime_s` 30 days, `retention_s` 14 days and `quota_cells` 1024; the relay may grant less. A queue accepts PUT for its lifetime; a stored cell stays for its retention, also after the lifetime ended, so an expired descriptor stops new writes and loses nothing already stored. Retention is the one way an honest relay loses a stored cell without its being fetched, and the recipient is told: `expired_total` is cumulative and committed with each erasure, and the client shows the difference from its own committed `expired_seen` (Q-07), so a lost CELLS answer, a client crash or a relay crash loses no report (S1D-9). A malicious relay can still erase cells and report nothing; that is the availability it already controls. The numbers for a deployed relay are the owner's (design note, owner question 3).

### 4.6 Fetching and acknowledging

**The delete rule.** A cell is deleted only when its frame can never be needed again: its frame was `Accepted` (§1.3), or a byte-identical copy of it was (deterministic cells, §3.2), or the envelope refused it (an E-row: under a fixed `k_env` and AAD it can never open). Every other cell stays at the relay: `NoTag`, `Kept`, `NotCommitted`, and every cell of a session the node does not serve. No cell is deleted on `NoTag` alone (S1D-2, S1D-4).

The recipient's mailbox layer, for one of its queues, once per poll (a **fetch cycle**):

1. **Only a served session.** Fetch a queue only while the node serves its session (Paired or Pending in the core; not halted, not unavailable after a read error, R7-C9 item 10 "unavailable, not gone"). A queue of a session the node does not serve is not fetched at all, so nothing of it is deleted; its cells wait at the relay (below, "What bounds the relay's storage").
2. **Pages.** FETCH with `after_seq` = 0, then with the highest sequence number of the previous page, until CELLS returns 0 cells. Check each response (Q-01, Q-06). For each page, steps 3 to 7.
3. **Open** every cell (§3.3). A cell refused by an E-row goes on the page's delete list. A cell whose SHA-256 digest is in the queue's **deleted-digest set** (RAM: the digests of the last 256 cells this client deleted after `Accepted`, kept per queue) goes on the delete list without being offered.
4. **Offer** the other frames to the core in increasing sequence order, one per call, and record each disposition (§1.3). `Accepted`: on the delete list. `NoTag`, `Kept`: kept. `NotCommitted`: go to step 6 at once with the list as it stands, then end the cycle; retry at a later poll.
5. **Passes.** While the last pass made at least one frame `Accepted`, offer again, in sequence order, every kept frame of this page. A frame that a reordering put beyond the two-block look-ahead (v0.3 §7.5) is accepted in a later pass once the earlier frames of the page have moved the window. At most `max_cells` passes; a pass that finds no tag costs no AEAD trial (v0.3 §7.4 step 3). A kept frame whose predecessors are on a later page is accepted at the next cycle, when it is fetched again.
6. **Commit, then DELETE.** Commit the page's delete list in the mailbox region (point M8, §7.5), then DELETE every (seq, digest) on it, only after every listed frame's disposition was returned (so after the core's commit). On DONE, add the `Accepted` digests to the deleted-digest set; the list is cleared at the next M8. At boot, a committed list is sent as DELETE before anything else.
7. Next page.

A power loss anywhere in the cycle loses no message. Before the core's commit, the frame is still held and the cell still stored. After it and before M8, the cell stays, its frame is `NoTag` from then on and it is kept (the residue below). After M8, the boot sends the DELETE again; a DELETE of a cell already erased is ignored (§4.3). Correction, 2026-11-28 (S1-U1 build review, S1B-3): until the persistent inbox exists, a power cut in the last step of a receipt's commit loses that one message, as v0.3 §7.4 allows; measured at 228 of 43,204 messages in a held-out run of the `internet-basic` cell with 1,499 injected power losses.

**What bounds the relay's storage.** Cells kept by this rule (kept frames, every cell of a session not served now) are bounded at the relay by the queue's `quota_cells` and `retention_s` (§4.5). When the quota is full the sender's PUT gets QUOTA (Q-03, shown) and its frames stay in its outbox, which is bounded by its own capacity (8 entries per peer by default) and not-sent retention (72 hours, R7-C9 item 7, shown when it ends). A kept cell that outlives `retention_s` is erased by the relay and counted in `expired_total`, which the client shows when it next fetches the queue (Q-07): never a silent loss. A session not served at one boot is fetched again at the first boot that serves it; a session deleted or replaced is cleaned up as §7.6 says.

**Residue, stated.** Two kinds of cell can stay kept although their frame is finished: a copy of a frame accepted before a reboot of the recipient (the deleted-digest set is RAM), re-put later by the sender; and a frame accepted just before a power loss that came before M8. Each waits for retention and is then counted in `expired_total`: the user may be told that a message "may have been lost" when it was in fact delivered. This over-reports and never under-reports. Its size is bounded by the quota and by the few frames a sender re-puts after acceptance (an outbox re-release of an entry that was not yet carried, R7-C9 item 5; a capped sender's byte-identical RESYNC, v0.3 §7.6).

The core's commit before release (v0.3 §7.4 step 7) is the commit that decides delivery; M8 decides only which cells the client may delete.

**Acknowledgement means deletion, and nothing else.** The relay deletes a cell only on DELETE from the holder of `recv_cap`. FETCH never deletes.

## 5. The link

The queue protocol runs only inside this link. The link protects the requests (capabilities, identifiers, cells) from the network; the relay is authenticated by its static key, pinned in the DESCRIPTOR; the client is not authenticated (it presents capabilities per request).

### 5.1 The relay key

The relay holds one static X-Wing key pair: `relay_ek` (1216 bytes, v0.3 line 34) and its 32-byte seed. `relay_key_hash = SHA-256("cairn/v1/mbx/relay-key" || LP(relay_ek))`. The client obtains `relay_ek` once per relay with KEY_REQUEST (unauthenticated) and accepts it only if its hash equals a pin it already holds; it may keep it.

**Where each side's pin comes from (S1D-17).** A sender takes the pin from the DESCRIPTOR, which arrives inside the authenticated session. A recipient that creates a queue takes it from its own configuration, where the user or the relay's operator entered or scanned it out of band (with the relay's address, from the operator directly); it never learns its own pin by KEY_REQUEST. **Trust on first use is not allowed:** a client with no configured pin for a relay sends no CREATE to it and shows that the pin is missing. With trust on first use, an attacker on the network at that first contact would host the queue and see every cell and capability for it.

### 5.2 Handshake

On a reliable, ordered byte stream (§5.3). `XWing.*` as in v0.3 §4.1, unchanged.

#### Frame: KEY_REQUEST (client to relay, before the handshake)

| Field | Bytes | Description |
|---|---|---|
| msg | 1 | 0x10 |
| version | 1 | 0x01 |

Total: 2

#### Frame: KEY (relay to client)

| Field | Bytes | Description |
|---|---|---|
| msg | 1 | 0x11 |
| suite | 1 | 0x01 |
| relay_ek | 1216 | X-Wing encapsulation key (v0.3 line 34) |

Total: 1218

A relay closes the stream after KEY. The client checks the hash (L-01) and opens a new stream for the handshake.

#### Frame: HELLO (client to relay)

| Field | Bytes | Description |
|---|---|---|
| msg | 1 | 0x12 |
| version | 1 | 0x01 |
| suite | 1 | 0x01 |
| relay_key_hash | 32 | The pin the client expects |
| epk_c | 1216 | A fresh X-Wing encapsulation key of the client, for this link only |
| ct_s | 1120 | `XWing.Encapsulate(relay_ek)` ciphertext (v0.3 line 36) |

Total: 2371

#### Frame: HELLO_R (relay to client)

| Field | Bytes | Description |
|---|---|---|
| msg | 1 | 0x13 |
| ct_e | 1120 | `XWing.Encapsulate(epk_c)` ciphertext |
| confirm_r | 32 | Below |

Total: 1153

Arithmetic: HELLO 1 + 1 + 1 + 32 + 1216 + 1120 = 2371; HELLO_R 1 + 1120 + 32 = 1153.

```
ss_s     = shared secret of ct_s     (client: from Encapsulate; relay: XWing.Decapsulate(seed, ct_s))
ss_e     = shared secret of ct_e     (relay: from Encapsulate; client: XWing.Decapsulate(esk_c, ct_e))
th_link  = SHA-256("cairn/v1/mbx/link/transcript" || LP(HELLO) || LP(ct_e))
K_link   = Combine("cairn/v1/mbx/link-root", 0x01, relay_key_hash, SHA-256(epk_c), th_link, ctx = u8(0x01),
                   [("xwing-relay", ss_s, ct_s, relay_ek), ("xwing-eph", ss_e, ct_e, epk_c)])
k_c2r    = Expand(K_link, "cairn/v1/mbx/link/c2r", 32)
k_r2c    = Expand(K_link, "cairn/v1/mbx/link/r2c", 32)
k_conf   = Expand(K_link, "cairn/v1/mbx/link/confirm-key", 32)
confirm_r = HMAC(k_conf, "cairn/v1/mbx/link/confirm-r" || th_link)
```

`Combine` is v0.3 §4.2, unchanged; in this call its two fingerprint inputs carry `relay_key_hash` and the hash of the client's ephemeral key (they are LP fields of the IKM, so any 32-byte values are encoded unambiguously), and both components carry their full ciphertext and encapsulation key, as v0.3 line 107 requires wherever an X-Wing secret enters a Cairn key. The relay checks `relay_key_hash` against its own key before decapsulating (L-05 on mismatch), and the version and suite (L-05). The client compares `confirm_r` in constant time (L-02); a match is intended to show that the far end decapsulated `ct_s`, so that it holds the pinned key's seed (by design, not reviewed: note question C1, S1D-19). The client erases `esk_c`, `ss_s`, `ss_e`, `K_link` and `k_conf` once `k_c2r` and `k_r2c` are derived and `confirm_r` is checked; the relay erases its copies after sending HELLO_R. Correction, 2026-12-02 (cross-family reviews, Kimi 1 and Grok 3): in the code this erasure is best effort and covers only what Cairn holds. Cairn wipes its own buffers and wrappers, and the SHA-256, SHA3-256, SHAKE256 and HMAC states are wiped when dropped (and, since the review-fixes round of 2026-12-19, the PRK HKDF's Extract returns into Cairn's frame, F-5); not wiped are the arrays X-Wing 0.1.1 reads out of SHAKE256 inside its key expansion (`expand_key`, which Cairn cannot reach) and stack copies that a move or a copy of a value leaves behind. The relay draws `ct_e`'s encapsulation randomness from its own source; the client draws `epk_c` and `ct_s`'s from the node's checked source.

Why two encapsulations: `ss_s` authenticates the relay and protects the link against a recorder; `ss_e` keeps a recorded link secret if the relay's static seed is stolen later. Neither is a signature.

### 5.3 Records

After HELLO_R, every message on the stream is a record.

#### Frame: link stream message

| Field | Bytes | Description |
|---|---|---|
| length | 4 | u32 length of what follows, 1 to 1048576 |
| body | variable | KEY_REQUEST, KEY, HELLO or HELLO_R before the handshake; a record after it |

Total: 4 plus the body (S1D-37)

#### Frame: link record

| Field | Bytes | Description |
|---|---|---|
| msg | 1 | 0x14 |
| ciphertext | variable | AEAD-Seal(k_dir, nonce, AAD, request or response) |

Total: 1 plus the ciphertext (S1D-37)

`k_dir` is `k_c2r` for client records and `k_r2c` for relay records. `nonce = u32(0) || u64(counter)`, the counter starting at 0 in each direction and rising by one per record; it is not sent. `AAD = u8(0x14) || u32(length)`. A party closes the link before its counter reaches 2^32 (Decision (v0.4 draft): a conservative policy far below the u64 counter's range, not a usage bound cited from RFC 8452; the cryptographer may set another, S1D-25); a new link is a new handshake. Records are strictly request then response; a client sends its next request only after the response to the previous one.

The record limit of 1048576 bytes (2^20, Decision (v0.4 draft)) bounds a CELLS response: the relay returns no more cells than fit, so the client must accept any count from 0 to `max_cells`. At the largest `cell_len` (65535), 16 cells do not fit (10 + 16 x 65543 = 1048698, plus the record's 17 bytes of overhead) and the relay returns at most 15 (10 + 15 x 65543 = 983155).

### 5.4 Connections

Decision (v0.4 draft), reversible: a client uses one link per queue operation batch (all requests for one queue, then close), so the relay cannot link two queues by the link they share. It can still link them by IP address and timing (design note). A relay closes an idle link after a time of its choosing. Neither side is meant to keep anything of a link after it closes, except the client's cached `relay_ek`; in the code that holds only to the extent of §5.2's best-effort erasure (correction, 2026-12-02).

An outer transport (TLS, a proxy, Tor) may wrap the stream. It counts for nothing in any claim of this draft.

## 6. Carriers

### 6.1 The mailbox carrier profile (new §12 row, ruling proposal P3)

| Carrier | Largest Cairn frame | Port or type | Chunk payload P | Allowances (§10.5) | Pacing and burst |
|---|---|---|---|---|---|
| Mailbox (internet, store and forward) | `cell_len - 30` of the receiving side's current DESCRIPTOR; not a fixed number in this draft | Not applicable | `min(249, max_frame - 27)` (249: v0.3 §11 chunk header maximum) | Not set until §10 is built (M5); a reliable carrier may need no parity | No airtime. The relay's RATE answer governs; a capped sender's retransmission is one per `capped_resync_gap_ms` (60 s, `NodeConfig`), and a byte-identical one is stored once (§3.2) |

**The 249-byte LoRa chunk is not carried over.** Nothing on the mailbox is sized by 249: not cells, not user bodies. 249 stays only where frozen §11 puts it, as the largest chunk payload of a §11 object, and only matters when the Braid is built. In this slice a user message is one frame, at most `B - 1` bytes (C8 §7.8.4); there is no application fragmentation.

**What must be measured before `cell_len` is fixed for a deployment** (none of these is known in the repository): the distribution of frame lengths in text use after R7-C8's envelope; relay storage and bandwidth per cell at an expected number of queues and messages a day; the bytes and battery a phone spends per FETCH, and how often it may poll in the background on each mobile platform; whether one cell length per relay leaks less than one per queue (it does in principle; by how much depends on the number of users); and the latency budget for a full CELLS response on a mobile link. Tests use more than one value of `cell_len`, at least the smallest (212), and none of them is a protocol constant.

### 6.2 Which frame goes where

- **One size for all of a session's carriers; the cell adapts, the statement does not (S1D-5, S1D-22).** A node creates a queue only with `cell_len >= own profile max_frame + 30`. Its capability statement stays exactly what C8 gives today (its own §12 profile, set at load), so the mailbox never lowers it and no statement changes at run time: there is no fourth core change, and C8's "Change" rule (which acts at load only, capabilities.md line 107; R7-C8 item 6) needs no amendment. A side that receives on LoRa and the mailbox states its LoRa limits; every frame the peer seals then fits both, and the outbox's byte-identical re-release never meets a frame too large for the carrier that is up. Round 1 instead added `cell_len - 30` as an input to the statement, which needed a restatement at run time that C8 does not have and left a window in which the peer sealed frames that fit no cell (S1D-5). The cost (owner question O7): a session that may use LoRa sends LoRa-sized bodies over the internet too, and its cells are at least that profile's `max_frame` + 30 bytes. Per-carrier statements are an open question (design note C6).
- **The sender checks the fit.** A sender uses a peer's DESCRIPTOR only while its `cell_len` is at least the peer's accepted statement's `max_frame` + 30. A descriptor below that is not used (D-10, shown once per session per boot) and frames go by another carrier or wait, so a frame is never sealed into a cell it does not fit.
- **Any frame on any carrier the peer receives on.** A frame may go by the mailbox if the peer's highest accepted state is a DESCRIPTOR that the sender may use (not NONE; `not_after` not earlier than the sender's clock, if it has one; not marked unusable by Q-02, D-03 or D-10) and the frame fits its cell; by LoRa if the node has a LoRa carrier; or both. A copy on a second carrier finds no tag (M-03). Default (Decision (v0.4 draft)): the mailbox when it is usable and the link is up, LoRa otherwise; boot RESYNCs on every carrier. A sender cannot tell which copy arrived: v0.3 has no per-message receipt.
- **Reordering across carriers** is what R7-C7 and the two-block look-ahead absorb (v0.3 §7.5, §7.6). Beyond them, rule (b) and rule (g) RESYNCs recover later frames; an overtaken user frame outside every window is lost, never delivered twice.
- **A device without a wall clock** (a LoRa node) states `not_after = 0xFFFFFFFF` in its own descriptors and, as a sender, ignores that field; it learns about expiry from the relay (NOQUEUE, `remaining_s`).

### 6.3 Rotation, with a bounded overlap

A recipient B rotates a queue when CELLS or CREATED reports `remaining_s` below the rotation margin (a closed queue reports 0), when it moves to another relay, or when its user asks. At most two receive queues exist per session at any time, in any states; this is checked at every commit that adds one.

**Guard (S1D-11).** A planned rotation starts (step 1) only when the session's only queue is `Live` (or it has none). While any queue is `Creating`, `Overlap`, `Closing` or `Destroying`, a planned rotation waits until that queue is gone.

**Forced rotation (Q-05) and its bound (S1D-11, S1D-18).** NOQUEUE on FETCH or DELETE of the `Live` queue means an honest relay no longer has it, so its cells are gone already. In one commit, B removes that queue (erasing its secrets) and commits the new queue `Creating` (this commit is M1 of the forced rotation), so the count does not rise; any other queue of the session goes on through its own steps. The own state still names the gone queue until M2, which is what the peer holds; the peer's PUT gets NOQUEUE (Q-02) and its frames wait. Bound (Decision (v0.4 draft), reversible): at most one forced rotation per session per hour, and after three in a row on one relay with no successful FETCH between them, B stops creating queues on that relay and shows "the mailbox at this relay keeps losing queues"; a malicious relay can then cost a session at most a few generations, CREATEs and control frames before the user is told, not an unbounded number.

1. Draw new `recv_cap` and `queue_secret`; commit the new queue `Creating` (§4.1, M1).
2. CREATE on the chosen relay; on CREATED commit, in one commit (M2): the new queue `Live`; the old `Live` queue, if any, `Overlap`; and the own mailbox state DESCRIPTOR of the new queue at generation + 1, owed, with `not_after` set from the granted lifetime (the clock's time plus `lifetime_s`, or 0xFFFFFFFF on a device without a clock).
3. Send the new state (§2.3). Keep fetching both queues.
4. When the peer acknowledges the new generation, or when the overlap bound has passed since step 2, whichever is first: CLOSE the old queue, commit `Closing`.
5. Fetch the old queue until CELLS returns 0 cells after the CLOSE answered DONE; commit `Destroying`.
6. DESTROY; on DONE or NOQUEUE erase the old queue's capabilities and secret from the region and commit.

**Withdrawal (S1D-13).** To stop receiving by the mailbox, B commits, in one commit (M4), the own state NONE at generation + 1, owed, and its `Live` queue `Overlap`; then steps 3 to 6 as for a rotation. The stored own state is NONE from that commit on, so a reboot can never read one generation as two states. (A session may then hold two non-`Live` queues; the count stays at most two.)

No cell the relay accepted is lost by a rotation: every PUT after CLOSE is refused (NOQUEUE) and its frames stay with the sender (§7.2), and every cell stored before CLOSE is fetched in step 5. A sender that never learns the new descriptor keeps its frames until it does, or sends them by LoRa, or the outbox's not-sent retention ends them (R7-C9 item 7), shown. Decision (v0.4 draft): rotation margin 7 days; overlap bound 72 hours (the outbox's default not-sent retention); both reversible.

## 7. The outbox, the mailbox layer and commits

### 7.1 One more carrier bit

`cairn-delivery`'s `Carriers` gains `MAILBOX = 0x02` beside `MESH = 0x01`. Today the outbox refuses any other bit at accept (row O-9 of `u6_outbox_design.md`, a frozen C9 unit) and at record decode, so this is ruling proposal P11 and re-freezes the C9 oracle (S1D-7); it lands in plan unit S1-U6, not before. In this slice an entry is eligible for `MESH` or for `MESH | MAILBOX`, never `MAILBOX` alone (S1D-8): a sealed entry can then always leave by the carrier R7-C9 already has, so no new kind of stuck entry appears. Eligibility is a user or policy choice (for example "never over the internet for this contact"); size is not a reason, because of §6.2.

### 7.2 "Carried" on the mailbox

The platform reports an entry carried (`Outbox::carried`) once one eligible carrier has taken all of its frames. For the mailbox, a frame is taken when its PUT was answered STORED (with `dup` 0 or 1). NOQUEUE, QUOTA, RATE, BUSY, a link failure or no usable descriptor leaves it not taken.

**Re-release (review check (b)).** No public call of `cairn-delivery` returns a sealed entry's frames again within one open; they go out once per `Outbox::open` (R7-C9 item 5). One path exists without new code: `into_medium` and a fresh `Outbox::open` on the same medium re-release every `Sealed` entry's frames without a reboot, at the cost of the store's boot commits. Plan unit S1-U6 chooses between that path, frames held in RAM, and a new read-only call.

**A bounded RAM queue (S1D-35).** Whatever S1-U6 chooses, frames waiting for the mailbox in RAM are bounded: at most 8 outbox frames per peer (the outbox's per-peer limit; Decision (v0.4 draft)), and for frames that do not come from the outbox (RESYNC, capability statements, mailbox control) only the latest of each kind per session, an older one being dropped when a newer one of its kind is queued. An outbox frame dropped from RAM is not lost: its entry stays `Sealed`, not carried, and is re-released by the next re-open or boot. A dropped RESYNC, statement or control frame is covered by the core's and §2.3's own resend rules. These frames are put, retried with the outbox's backoff, and never tracked as carried.

### 7.3 Receiving from two carriers

Both carriers feed the same carrier entry point of the same node. Nothing else is needed: the core recognises at most one copy of each frame.

### 7.4 What the mailbox layer stores

In a flash region of its own, through an unchanged `cairn_store::Store`, beside the outbox's region and separate from the node's state store, as R7-C9 item 2 does for the outbox (so v0.3 §8 is not amended). Region marker `cairn-mailbox`, format version 0x01, strict: a record this build cannot read makes that session's mailbox state unavailable (kept, shown, retried at the next boot), never reset to generation 1, which would reuse generations the peer has accepted (D-03 at the peer, then D-05 here, but only after a round trip).

#### Frame: mailbox session record (plaintext inside a store record)

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 |
| peer_fp | 32 | The session's peer fingerprint (v0.3 §5) |
| th | 32 | The session's transcript hash, so a record is never applied to another session of the same peer |
| own_gen | 4 | u32 |
| acked | 4 | u32 |
| own_state | 1 + n | 0x02 NONE (n = 0); 0x01 DESCRIPTOR, followed by the DESCRIPTOR's fields from `not_after` through `addr` (n = 88 plus the addr bytes). New in round 2: the own state is stored as sent, so a resend after a reboot carries the same fields (S1D-12) and a withdrawal is one state, not "no Live queue" (S1D-13) |
| peer_gen | 4 | u32; 0 for none |
| peer_state | 1 + n | 0x00 none yet (n = 0); otherwise as `own_state` |
| queue_count | 1 | 0, 1 or 2 |
| queues | variable | queue_count times "Frame: mailbox queue entry" |
| pending_delete | 1 + 56 x m | u8 m (0 to 16), then m entries of point M8's list (below) |

Total: 81 plus own_state and peer_state beyond their first byte, the queues, and 56 x m

Arithmetic: 1 + 32 + 32 + 4 + 4 + 1 (own_state's first byte) + 4 + 1 (peer_state's first byte) + 1 (queue_count) + 1 (pending_delete's count) = 81. Round 1 said 78 for its fields and left out `queue_count`; its correct fixed part was 79 (S1D-21). Round 2 adds `own_state`'s first byte and `pending_delete`'s count byte, so 81. A DESCRIPTOR state adds the DESCRIPTOR's fields from `not_after` through `addr`: 4 + 1 + 2 + 32 + 16 + 32 + 1 = 88 bytes, plus the addr bytes.

`pending_delete` is point M8's list (§4.6 step 6): each entry is the own queue's `recv_id` (16 bytes, naming which queue), the cell's sequence number (u64, 8 bytes) and the cell's SHA-256 digest (32 bytes, v0.3 line 49): 16 + 8 + 32 = 56 bytes.

#### Frame: mailbox queue entry

| Field | Bytes | Description |
|---|---|---|
| state | 1 | 0x01 Creating, 0x02 Live, 0x03 Overlap, 0x04 Closing, 0x05 Destroying |
| create_attempts | 1 | u8, CREATE requests sent for this queue, committed before each is sent (M1); 0 once CREATED |
| recv_cap | 32 | Secret |
| queue_secret | 32 | Secret |
| recv_id | 16 | Zero while Creating |
| send_id | 16 | Zero while Creating; fixed for the queue's life, and part of the cell AAD (§3.2) |
| requested | 12 | cell_len u16, quota_cells u16, retention_s u32, lifetime_s u32, as sent in CREATE |
| expired_seen | 4 | u32, the last `expired_total` this client showed for the queue (Q-07) |
| relay_key_hash | 32 | |
| token_len, token | 1 + variable | The creation token as sent in CREATE (0 to 64 bytes), so that a retry is the same request (S1D-10) |
| addr_kind, addr | 1 + variable | As in DESCRIPTOR |

Total: 148 plus the token and addr

Arithmetic: 1 + 1 + 32 + 32 + 16 + 16 + 12 + 4 + 32 + 1 (token_len) + 1 (addr_kind) = 148. A unit test asserts the encoded length from the field list. Round 1's `generation` field (the own generation that announced the queue) is removed: it fed the round-1 AAD (S1D-1) and nothing else, and a queue announced again keeps its `send_id`.

RAM only: resend intervals, `confirmed`, the "answer owed" mark, Q-row and D-row "shown" marks, a descriptor marked unusable by Q-02, D-03 or D-10 (cleared at boot or when a higher generation is accepted: the next PUT finds out again), the deleted-digest set of §4.6, the bounded RAM send queue of §7.2, the forced-rotation counter of §6.3, backoff timers.

**Exposure (round 2, S1D-18).** The region holds `recv_cap` and `queue_secret` of up to two queues per session and the peer's `queue_secret`. A holder of a copy of the device's state can read them (as P10 says for outbox bodies). With them, **from anywhere on the internet and not only within radio range**, it can: fetch the device's queued cells and, since the same copy holds the session's keys, read the frames inside them until the session heals; delete those cells, which the device never learns of (no `expired`, no status); put cells into the peer's queue; and CLOSE or DESTROY the device's own queues. Rotation, after the session has healed, is the remedy after a suspected seizure; it is not automatic in this slice (note question C5).

### 7.5 Commit points

Every one of these commits returns before the next step's side effect. A power loss at any of them leaves a state from which the next boot continues with no loss, no duplicate delivery and no reuse of a counter, generation, capability or key.

| Point | Commit | Before |
|---|---|---|
| M1 | Queue `Creating` with fresh `recv_cap`, `queue_secret`, its request and token, `create_attempts` = 1; then `create_attempts` + 1 before each retry; for a forced rotation, the gone `Live` queue removed in the same commit | CREATE is sent |
| M2 | Queue `Live` (identifiers), old `Live` queue `Overlap`, own state DESCRIPTOR of the new queue at own_gen + 1 | Any frame carrying the new state is released |
| M3 | A peer state accepted (§2.3 step 4), `acked` raised; or the own generation moved by D-05 | The peer's new queue is used; the acknowledgement or the restatement is sent |
| M4 | Own state NONE at own_gen + 1 and the `Live` queue `Overlap`, in one commit (withdrawal) | The withdrawal is released; the queue is then closed as in §6.3 steps 4 to 6 |
| M5 | Old queue `Closing` | Draining begins (CLOSE answered DONE first) |
| M6 | Old queue `Destroying` | DESTROY is sent |
| M7 | Old queue removed, its secrets erased | — |
| M8 | A page's delete list: (recv_id, seq, digest) of each cell to delete (§4.6 step 6), replacing the previous list | DELETE is sent |
| M9 | A deleted or replaced session's record: own state NONE and every queue `Destroying`, in one commit (§7.6) | DESTROY is sent for its queues |
| M10 | The session's record erased with every secret in it (§7.6) | — |
| Q-07 | `expired_seen` raised to the `expired_total` shown | — (it is committed after the status is shown, so a power loss shows a loss twice, never not at all) |
| Core | The node's §7.3 and §7.4 commits | A frame is released; a frame's disposition is `Accepted` |
| Outbox | O1, O2 (R7-C9 items 3, 4) | A body is offered; a frame is handed to a carrier |
| Relay | Cell stored; cells deleted; queue created, closed, destroyed | STORED, DONE, CREATED is answered |

Sealing a cell and PUT need no commit on the client: the cell is a function of the frame and the queue, and a repeated PUT is STORED with `dup` = 1. Fetching needs none; deleting needs M8 only (§4.6).

### 7.6 A deleted or replaced session (S1D-14)

A session the core has deleted, or replaced by a new pairing with the same peer (a new `th`), leaves a mailbox record and queues behind unless they are removed. The mailbox layer removes them:

1. **When.** At boot, and when the core reports a deletion or replacement, for each mailbox record whose (`peer_fp`, `th`) the core's session list does not contain. Only when that list was read successfully: if the core cannot read its list, or lists the session as unavailable (R7-C9 item 10), nothing is removed (fail closed; §4.6 step 1 applies instead).
2. **M9.** In one commit: own state NONE and every queue of the record `Destroying`. From here no frame of the old session is fetched or offered: its keys are gone, so its cells could only be `NoTag`.
3. **DESTROY** each queue; on DONE or NOQUEUE, erase that queue's entry and secrets and commit. No drain: nothing in the queue can be accepted any more. The peer's descriptor for the old session is not used again (the sender rule of §2.3 is per session).
4. **M10.** When no queue remains, erase the record, with the peer's `queue_secret` in it, and commit (R10).
5. If the relay cannot be reached, retry with backoff and show once per boot "a mailbox of a removed contact could not be removed at its relay"; the queue then ends with its lifetime at the relay, and its secrets stay in the region until DESTROY succeeds.

A new session with the same peer is a session the mailbox layer first sees (§2.3, Creation): NONE at generation 1, with new queues.

## 8. Failure rows

Every row rejects and delivers nothing (R9). None sends anything to the peer: "show" means the node reports it to its own user for that peer. These rows are for a v0.4 §13 (ruling proposal P5).

### 8.1 Mailbox control (in the mailbox layer)

| ID | Where | Condition | Action | State change |
|---|---|---|---|---|
| D-01 | §2.2 | Mailbox control message malformed: empty, too short, unknown kind, wrong length, unknown addr_kind, flag bit 1 to 7, generation 0, a non-zero ack_digest with ack_generation 0, not_after 0, cell_len below 212, port 0, a bad or empty name | Drop, count, show | None (the core already erased the entry) |
| D-02 | §2.2 | Version or suite not implemented | Drop, show | None; the peer's state stays as it was |
| D-03 | §2.3 | Generation below the accepted one, or equal with different fields | Drop, show; send the own state at the next poll; if equal with different fields, mark the peer's descriptor unusable (RAM) until a higher generation is accepted | None in the region |
| D-05 | §2.3 | ack_generation above the own generation, or equal to it with an ack_digest that does not match the own state; below 2^32 - 1 | Own generation set to a + 1 and restated; show once: "this device's mailbox state went back; messages sent to it through the mailbox before now may have been lost" | Own generation a + 1, `acked` a; the message's state taken as for any valid message |
| D-06 | §2.3 | The own generation cannot move (2^32 - 1) | State nothing new; show once per session per boot | None |
| D-09 | §1.1 | Own state owed but `send_control` refuses `BodyTooLong` (a name too long for this session) | Show once per session per boot | None |
| D-10 | §6.2 | The peer's accepted DESCRIPTOR has `cell_len` below the peer's accepted statement's `max_frame` + 30 | Do not put into that queue; frames go by another carrier or wait; show once per session per boot | None |

### 8.2 Envelope (in the mailbox layer, on fetch)

| ID | Where | Condition | Action | State change |
|---|---|---|---|---|
| E-01 | §3.3 | Cell length not the queue's cell_len | Delete from the relay, count | None |
| E-02 | §3.3 | Envelope AEAD fails | Delete from the relay, count, show once per queue per boot ("the mailbox returned a damaged message") | None |
| E-03 | §3.3 | frame_len out of range, or a padding byte not zero | Delete from the relay, count | None |

E-02 is not a sign of the peer: only the two parties hold `k_env`, so a cell that fails it was damaged or made by someone else, normally the relay. Its text must not blame the peer.

### 8.3 Queue protocol (in the client)

| ID | Where | Condition | Action | State change |
|---|---|---|---|---|
| Q-01 | §4.4 | A response malformed, or of a status that does not answer the request | Close the link; act on nothing in it; retry with backoff | None |
| Q-02 | §4.3 | NOQUEUE on PUT | Mark the peer's descriptor unusable (RAM) until a higher generation is accepted or the next boot; frames stay; show once | None |
| Q-03 | §4.3 | QUOTA on PUT | Frames stay; back off; show once ("the contact's mailbox is full") | None |
| Q-04 | §4.3 | RATE or BUSY | Back off (at least retry_after_s for RATE) | None |
| Q-05 | §4.3 | NOQUEUE on FETCH or DELETE of an own `Live` queue | Start a forced rotation (§6.3), within its bound; show once | The gone queue removed and the new one `Creating`, in one commit (M1) |
| Q-06 | §4.4 | CELLS with count above max_cells, a sequence number not above `after_seq` or not strictly increasing, or a cell of the wrong length | As Q-01 | None |
| Q-07 | §4.3 | CELLS with `expired_total` above the queue's `expired_seen` | Show "n messages may have been lost at the mailbox" for that peer, n the difference; then commit `expired_seen` | `expired_seen` raised |
| Q-08 | §4.3 | CONFLICT or REFUSED on CREATE | Never reuse those capabilities: erase the `Creating` queue and its secrets; show; a later attempt draws new ones | Queue removed |
| Q-09 | §4.1 | `create_attempts` reaches 16 with no CREATED | As Q-08 ("could not create a mailbox at this relay") | Queue removed |
| Q-10 | §6.3 | Three forced rotations in a row on one relay with no successful FETCH between them | Create no queue on that relay until the user acts; show | None |
| Q-11 | §5.1 | No configured pin for the recipient's chosen relay | Send no CREATE; show "the mailbox's key is not set" | None |

### 8.4 Link

| ID | Where | Condition | Action |
|---|---|---|---|
| L-01 | §5.1 | KEY's `relay_ek` does not hash to the pin, or `XWing.Encapsulate` refuses it | Close; send no request; show once per relay ("the mailbox's key does not match"); never fall back to another key or to no link |
| L-02 | §5.2 | HELLO_R malformed, or `confirm_r` does not match | Close |
| L-03 | §5.3 | A record that fails AEAD, or a stream message of the wrong kind or length | Close |
| L-04 | §5.3 | A stream message longer than 1048576 | Close without reading it |
| L-05 | §5.2 | Version or suite not implemented; at the relay, a pin that is not its key | Close |

Every L-row closes the link and acts on nothing received on it. A request whose response did not arrive is sent again on a new link; every request is idempotent (§4.3), so a repeated one changes nothing that the first did not.

## 9. Properties for the model

Stated for `model/` as v0.3 §6.6, §7.7 and C8 §7.8.8 do. The queries are described in the design note, section 6; none is written.

- **MB1 (descriptor agreement).** If a party adopts a peer mailbox state (g, fields) for session s, the peer issued (g, fields) in session s.
- **MB2 (no rollback).** A party's adopted peer generation only rises, also when a frame carrying an older state is accepted late, and across a reboot of either party.
- **MB3 (descriptor secrecy).** `queue_secret` and `recv_cap` are secret from an attacker without the session's state and without the device; with a pre-capture state copy, a `queue_secret` sent after a post-capture classical healing step is secret again. This slice heals classically only, so the pattern is HC1a and HC1b of `healing_classical.pv` (claim P4 in `docs/pq-claims.md`: "True in the model", bounded, a statement about the symbolic model and not about the code; its code "Failed review"), not H1a and H1b of the Braid model, whose claim P5 "Does not work today" (S1D-32). MB3 can be no stronger than P4, and in the code no stronger than P4's code status.
- **MB4 (envelope adds nothing to break).** With every `k_env`, `send_cap` and `recv_cap` revealed, M1 and M2 hold unchanged.
- **MB5 (link).** Against an attacker who has broken X25519 but not ML-KEM-768, link requests are secret and a client that accepts `confirm_r` talks to the holder of the pinned key's seed. With the relay's seed revealed after the link closed, its records stay secret. The model assumes the link's secrets are erased when it closes; the code erases them best effort only (§5.2, correction of 2026-12-02), so a device memory read after close is outside MB5. Controls: with both ML-KEM-768 and X25519 broken, both fail.
- **MB6 (put needs the capability).** The relay stores a cell into a queue only for a holder of its `send_cap`; it deletes one only for a holder of `recv_cap`.
- **MB7 (once, across carriers).** A frame delivered by the mailbox and by LoRa is accepted once (M2 with two channels).
- **MB8 (no loss by the protocol, an argument for simulation).** With an honest relay that keeps cells for their retention, a recipient that fetches within the retention, and a sender that keeps frames until STORED, every frame the outbox released is given to the receiving core at least once; rotation, expiry of a descriptor, power loss at any commit point and duplicate or reordered cells within one batch lose none. Liveness and loss are for `cairn-sim` and `cairn-accept`, not ProVerif. Correction, 2026-11-28 (S1-U1 build review, S1B-3): until the persistent inbox exists, a power cut in the last step of a receipt's commit loses that one message, as v0.3 §7.4 allows; measured at 228 of 43,204 messages in a held-out run of the `internet-basic` cell with 1,499 injected power losses.

## 10. Test vectors

To be generated, never typed: the DESCRIPTOR and NONE encodings, the cell for a fixed `queue_secret`, `send_id`, `cell_len` and frame, and the link handshake for fixed X-Wing seeds, each computed by a program outside the crate under test, with the generating script's SHA-256 beside them, as v0.3 §16 does. They go under a new `tests/vectors/` directory and are then protected.

- **HKDF, HMAC, SHA-256 and the encodings:** `python3.11` standard library (`hashlib`, `hmac`).
- **AES-256-GCM-SIV** (the cell and the link records): the system OpenSSL, called through `ctypes` from a committed `python3.11` script, as a vector-generation tool only (owner's standing tool permission, controller's ruling on S1D-26). Review check (d) found that it reproduces 26 of 26 RFC 8452 cases of `crates/cairn-primitives/tests/vectors/aes_256_gcm_siv_rfc8452.json`. The script first re-checks those 26 cases and refuses to write anything if one fails; it writes, beside the vectors, the library's own version string as the library reports it and the SHA-256 of the library file it loaded, and its own SHA-256 is recorded too. Tests read the vector files only and never call OpenSSL; a machine without that library cannot regenerate the vectors, and says so.
- **X-Wing: no second implementation here.** OpenSSL has no X-Wing (its TLS hybrid group is a different combiner), and composing one from its ML-KEM-768 and X25519 with deterministic seeds was not shown (review check (d)). The X-Wing parts of the link vectors (plan S1-U4) therefore come from the crate under test and are labelled so; this is an **open gap**, not closed by this draft.

## Ruling proposals: where v0.3 and the C8 draft would change

Each item is a proposal for the owner (frozen v0.3) or the controller (the C8 draft, which is oracle-bound). Nothing here is adopted.

- **P1, v0.3 §3 (line 69: "A label not in this table MUST NOT be used").** Corrected in round 2 (S1D-16). The six labels the cell envelope and the queue verifiers use are proposed for adoption now, ahead of v0.4, as ruling R7-C10 (design note, end), because plan unit S1-U1 needs them; P1 then registers them in v0.4 with the rest. All labels, by use:
  - HKDF info (Expand): `cairn/v1/mbx/send-cap`, `cairn/v1/mbx/envelope`, `cairn/v1/mbx/cell-nonce` (§3.1; R7-C10); `cairn/v1/mbx/link/c2r`, `cairn/v1/mbx/link/r2c`, `cairn/v1/mbx/link/confirm-key` (§5.2).
  - Combiner label: `cairn/v1/mbx/link-root` (§5.2). v0.3 §4.2 ends `Combine` with `HKDF-Expand(PRK, label, 32)`, so a combiner label is **also an HKDF info** (round 1 missed this). Round 1's combiner label `cairn/v1/mbx/link` was a prefix of the three link Expand labels within that one use; it is renamed `link-root`, which is a prefix of none.
  - SHA-256 domains: `cairn/v1/mbx/send-verifier`, `cairn/v1/mbx/recv-verifier` (§3.1; R7-C10; round 1 had one shared domain `cap-verifier`); `cairn/v1/mbx/relay-key` (§5.1); `cairn/v1/mbx/link/transcript` (§5.2); `cairn/v1/mbx/state` (§2.1, the state digest).
  - AEAD associated-data domain: `cairn/v1/mbx/cell-aad` (§3.2; R7-C10). Round 1's `cairn/v1/mbx/cell` was a prefix of the HKDF info `cairn/v1/mbx/cell-nonce` (different functions, but avoidable); renamed.
  - HMAC domain: `cairn/v1/mbx/link/confirm-r` (§5.2).
  - **Prefix check, corrected.** Within every use, no label is a prefix of another. Across uses too, none of the fourteen is a prefix of another: `cell-aad` and `cell-nonce`, `send-cap` and `send-verifier`, `link-root` and `link/...` each differ before either ends. No v0.3 label is a prefix of a `cairn/v1/mbx/` label or the reverse (the nearest, `cairn/v1/msg`, differs at its tenth character). Round 1's claim that this was "the `pair/sas` case" was wrong: that pair is in two different functions, while `link` and `link/c2r` were both HKDF infos. To be checked again by the reviewer of round 2.
- **P2, v0.3 §2 (line 28) as amended by C8.** Add: "Mailbox suite and cell length are stated inside an established session (§2 of the internet draft); a statement changes no session suite, key, label or derivation."
- **P3, v0.3 §12 (line 995 and the table).** The fast link row's "(USB, Bluetooth, internet)" is kept for live links; a new row "Mailbox (internet, store and forward)" as in §6.1. Profile notes gain §6.2.
- **P4, v0.3 §7.4 step 7 (line 579), as amended by C8.** "Deliver the content of a user message; act on a capability statement as §7.8.5 says; output a mailbox control message to the mailbox layer (§1.1)." And C8's list of the refusals that keep a body from the §9 rows (C8 line 43) gains K-11; a valid 0x02 body reaches them as a valid statement does (S1D-27).
- **P5, v0.3 §13 (line 1022).** Rows K-10 and K-11 (to the C8 list) and D-, E-, Q-, L-rows (§8). The L- and Q-rows concern the client and relay, not the session; v0.4 may put them in a section of their own.
- **P6, v0.3 §15.3 (line 1137, "Frame length is visible; padding is not specified in v0.3").** On the mailbox, length is hidden from the relay and the network by fixed cells; on LoRa it is still visible (C4b remains optional).
- **P7, v0.3 §16.** New vector sets (§10). An addition, no existing vector changes.
- **P8, C8 §7.8.1.** Type 0x02 assigned (§1.1); "any other value is K-07" becomes "any other value, and 0x02 when the own feature bit 0 is clear, is K-07". Review check (c) found no C8 unit in conflict, provided `NodeConfig::new` keeps bit 0 clear and `capabilities.md` is not edited (the C8 oracle parses it). **Where the amended text lives (S1D-34):** not in `capabilities.md`; in a new v0.4 file beside it (for example `docs/spec-drafts/v0.4/capabilities-amendments.md`), written when the controller records P8, or, if the owner prefers one file, the C8 oracle is re-frozen by a human after `capabilities.md` is edited.
- **P9, C8 §7.8.2.** Feature bit 0 defined (§1.2); "What a side states" amended. Same conditions and the same location as P8. A future unit that states bit 0 must not reuse `c8_api.rs`'s `stated()` (review check (c)).
- **P10, C8 §7.8.5 "Over the open pairing link".** Extend from "every frame the node's periodic poll releases" to also the mailbox layer's control frames of the same poll.
- **P11, R7-C9 (the outbox's carrier rule).** `Carriers::MAILBOX = 0x02` is accepted (§7.1). Round 1 cited it as "R7-C9 O-9"; O-9 is a row of `u6_outbox_design.md` (line 182), not of the ruling, and the rule is also enforced by the frozen unit `c9_accept_commits_before_the_core_is_asked` (`conformance/tests/c9/units.rs` lines 761 to 767: `MESH | 0x02` is refused with `DeliveryError::Carrier`) and by `record::decode_hot`, which refuses any stored `carriers` other than `MESH` (`crates/cairn-delivery/src/record.rs` lines 129 to 131), so a region written with the new bit is unreadable by an older build (S1D-7). **P11 therefore re-freezes the C9 oracle**: it is done in plan unit S1-U6 only, after a session that does not implement it re-freezes `ORACLE_c9` with this proposal as the reason and the controller decides the outbox record format (a new region format version, or an older build that refuses such a region as unavailable). Until then the unit stops as "Blocked: needs a human". Plan unit S1-U1 uses `Carriers::MESH` as a stand-in bit and changes no outbox record or frozen C9 unit.
- **Not amended:** v0.3 §8 (the mailbox region is not session state, the R7-C9 item 2 precedent); v0.3 §6 (pairing untouched); v0.3 §7.1 frame types (no new type); v0.3 §7.6 (R7-C7 is used as adopted).

## 11. Remote single-use invitations and the five trust states (AI-drafted, 2026-11-30)

**Status: AI-drafted on 2026-11-30 by build unit S1-REST, under the owner's speedrun rulings of that day; no human review, no human cryptographer.** The design note (section 7) outlines remote invitations and leaves them to owner question O10, which is not decided. This section is the minimal definition the build follows, so that the P=QP plan's Stage 1 item ("remote single-use invitations with attempt limits and the five trust states") has a text; it is reversible and changes nothing above it. Policy values are Decision (v0.4 draft). It does not define how pairing flights travel between remote devices (the outline's rendezvous queues): that is not built.

### 11.1 Invitation

- **Issue.** The inviter draws `invite_id` (16 bytes) and `invite_secret` (32 bytes) through the node's checked source (§1.3), sets `not_after` (u32 seconds, as §2.1) and `max_attempts` (1 to 255; Decision (v0.4 draft): 3), and commits the invitation record (11.2) in its own region **before** the token is handed out. The token goes to the invitee over a channel the two people already use. Shown with it: anyone who reads the token can pair in the invitee's place until it is used, expires or is exhausted.
- **Bound into the pairing root.** Both devices start the v0.3 §6 pairing with `invite_secret` as the optical secret `os`: through the existing pairing interface (`PAIR_START` in optical mode), with no change to the core. `os` is a component of `RK0` (v0.3 §6.3), so a pairing in which the two sides hold different secrets fails key confirmation (P-07) and derives no session. No frozen derivation, label, mode value or flight changes. **Open gap:** the mode byte bound into the root is the optical one, so the root does not tell a remote pairing from an in-person one; the outline's new mode value needs a frozen-text amendment, which is the owner's. Until then the difference is held only in the trust state (11.3), which is never raised silently.
- **An attempt.** For each pairing attempt that names an invitation, the inviter checks, in this order, the first failing check deciding the row (11.4): the id is its invitation's (compared in constant time), else I-01; the invitation is not used, else I-02; the clock is not past `not_after`, else I-03 (the secret is erased and the record committed `Expired`); fewer than `max_attempts` attempts were made, else I-04. Then it **commits `attempts` + 1 before it answers**, that is before `invite_secret` is given to the pairing. A refused commit is I-05 and gives nothing.
- **Single use.** When the pairing's key confirmation has succeeded, and before the new session is committed (v0.3 §6.4, the commit whose failure is P-15), the inviter commits the invitation `Used` with its secret erased. A power loss after that commit and before the session's leaves a used invitation and no session: the invitation is lost, never used twice. A refused commit is I-05 and the pairing must not complete.
- **A failed attempt** stays counted. When `attempts` reaches `max_attempts`, the secret is erased and the record committed `Exhausted`.
- The invitee erases its token when the pairing completes or fails; single use is enforced at the inviter.

### 11.2 Frames

#### Frame: invitation token

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 |
| invite_id | 16 | Random, drawn by the inviter |
| invite_secret | 32 | Random, drawn by the inviter; the optical secret `os` of the pairing |
| not_after | 4 | u32 seconds since 1970-01-01T00:00:00Z; not 0 |

Total: 53

Arithmetic: 1 + 16 + 32 + 4 = 53.

#### Frame: invitation record

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 |
| invite_id | 16 | |
| state | 1 | 0x01 Open, 0x02 Used, 0x03 Exhausted, 0x04 Expired |
| attempts | 1 | u8, attempts counted |
| max_attempts | 1 | u8, 1 to 255 |
| not_after | 4 | u32 |
| invite_secret | 32 | The secret while Open; all zero otherwise |

Total: 56

Arithmetic: 1 + 16 + 1 + 1 + 1 + 4 + 32 = 56. A record that does not decode exactly is unreadable and the invitation is refused (fail closed), never reset.

### 11.3 Trust states

Five states, shown per session, never raised silently, and `authenticated` is never shown as equal to an in-person pairing.

| State | Meaning |
|---|---|
| invited | An invitation exists for this contact; nothing is paired |
| authenticated | Paired through an invitation; the root holds the invitation secret |
| verified | Paired in person, or confirmed later in person or by SAS |
| changed | The peer's fingerprint changed: a new pairing replaced the session |
| revoked | Deleted, or the invitation expired, was exhausted or was cancelled. Terminal |

| From | Event | To |
|---|---|---|
| none | invitation issued | invited |
| none | paired in person (optical or sas mode) | verified |
| invited | paired through the invitation | authenticated |
| changed | paired through an invitation | authenticated |
| authenticated, changed | confirmed in person or by SAS (the user's action) | verified |
| authenticated, verified | the peer's fingerprint changed | changed |
| invited, authenticated, verified, changed | revoked, deleted, or the invitation expired, was exhausted or cancelled | revoked |

Any other pair is refused and the state does not change.

### 11.4 Failure rows

Every row refuses and gives nothing (R9).

| ID | Where | Condition | Action | State change |
|---|---|---|---|---|
| I-01 | 11.1 | The attempt names another invitation | Refuse | None |
| I-02 | 11.1 | The invitation is used | Refuse | None |
| I-03 | 11.1 | The clock is past `not_after` | Refuse; show "the invitation expired" | Secret erased, `Expired` |
| I-04 | 11.1 | `attempts` reached `max_attempts` | Refuse; show the count of failed attempts | Secret erased, `Exhausted` |
| I-05 | 11.1 | The inviter's commit is refused | Refuse; the pairing does not go on | None |
| I-06 | 11.2 | A token or record that is not exactly its frame (length, version, `not_after` 0, state, `max_attempts` 0) | Refuse | None |
