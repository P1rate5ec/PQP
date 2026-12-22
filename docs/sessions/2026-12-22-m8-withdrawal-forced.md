# 2026-12-22: M8 delete list, withdrawal, forced rotation (branch `pqp/m8`)

AI-written, no human review. Experimental: do not rely on this for safety.

## What was built

Source: `docs/spec-drafts/v0.4/internet-slice.md` (draft, not frozen) 4.6 step 6, 6.3 "Forced rotation" and "Withdrawal", 7.4 `pending_delete`, 7.5 M1, M4, M8, 8.3 Q-05 and Q-10. No frozen-spec text, vector or protected file was changed.

- **M8.** `cairn-mailbox` `layer.rs`: the session record now holds `pending_delete` (at most 16 entries of recv_id, seq, digest; strict decode: each entry must name a queue of the record that has identifiers). Each page's delete list is committed (M8) before its DELETE is sent, through the new `client::DeleteCommit` used by `QueueClient::poll_committed`. A refused or power-lost M8 sends no DELETE and stops the poll. The first poll of a boot sends the committed list as DELETE before any FETCH (only while the node serves the session). A commit that removes a queue drops its entries. `QueueClient::poll` keeps S1-U1's RAM-only list.
- **Withdrawal.** `Mailbox::withdraw`: one commit (M4) of own state NONE at generation + 1 and the `Live` queue `Overlap`; the existing poll then closes, drains and destroys it.
- **Forced rotation.** A NOQUEUE on FETCH or (new) DELETE of the `Live` queue marks it gone (RAM) and is still reported failed as before. `Mailbox::force_rotation`: one commit (M1) removes the gone queue with its secrets and adds the new queue `Creating`; `create_queue` then does M2. Bound: one per session per hour; after three in a row on one relay (by pin) with no successful FETCH there, `RelayLosesQueues` (Q-10, shown "the mailbox at this relay keeps losing queues") for any new queue on that relay, planned rotations included, until `Mailbox::user_allows_relay`.
- Tests: `crates/cairn-relay/tests/s1rest_m8_withdraw_forced.rs` (16 tests, red commit first).

## Proposed rulings (not adopted; for the owner)

1. Withdrawal and the forced rotation are explicit calls; nothing starts them by itself while the draft is unruled.
2. A withdrawal waits (`WithdrawalWaits`) while a queue is `Creating`, because its CREATED would state a DESCRIPTOR again. A withdrawal with own state NONE and no `Live` queue commits nothing.
3. If a planned rotation's queue is already `Creating` when the `Live` queue is found gone, the forced rotation only removes the gone queue; the `Creating` queue is the replacement.
4. Q-10 counts per relay pin (`relay_key_hash`), increments at each committed forced rotation, resets on any CELLS answer from a queue on that relay, and blocks the fourth. The block is lifted only by the user, not by a later successful FETCH. The third rotation's own CREATE still goes out.
5. M8 is committed only for a non-empty list (an empty list sends no DELETE, so 7.5's "before DELETE is sent" does not apply). After a boot resend answered DONE, the digests of the list join the deleted-digest set.
6. A committed list of a `Destroying` queue is not resent at boot (DESTROY erases every cell).

## Left

- The forced rotation is not started by the poll; no automatic withdrawal.
- M9, M10 (deleted or replaced session), D-09, D-10, resend intervals, the RAM send queue.
- The comment of the existing test `a_noqueue_on_a_live_queue_is_still_a_failure` still says forced rotation is not built; its assertions hold unchanged.
