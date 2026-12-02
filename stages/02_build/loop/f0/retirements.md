# F0: test retirements and adjustments (task C0, Q-18)

Authority: the rebuild plan's §1.9 table and task C0 (`docs/superpowers/plans/2026-11-21-cairn-phase1-rebuild.md`),
the controller's ruling Q-2, and the owner's approval of 2026-11-22 (`stages/00_design/output/decisions.md`,
"Owner decision on the parked items", items 1 and 2). The edits are those of commit `6b26ceb` (made, then reverted
before any merge, while the approval was pending), re-applied unchanged on `f0/build`: none of the touched test files
changed on `main` between `6b26ceb^` and the merge base. Every retired body is kept for the record in
`stages/03_verify/output/experiments/retired_by_rebuild_2026-11-21.rs`, which no target builds.

The 1.9 static scan, re-run on the merged tree (`main` with S1, over `crates/cairn-core/tests/*.rs` and
`conformance/tests/**/*.rs`), found no test outside the table. The S1 tests that use M2 record helpers
(`node.rs` `hot_with_spent_block`/`put_hot`, `m2_receive.rs` `with_skipped`, `decode_fuzz.rs` `decode_hot`/`decode_cold`)
patch only the sending-chain prefix, append skipped rows, or only check for no panic; plan 1.1 keeps those byte-compatible,
so they must still pass.

M3, M4 and M5 replacement units are named by the plan and are written by those milestones' oracles; the owner approved
these retirements by name before those oracles exist.

## Retired (deleted from their file)

| Test | Reason | Replacement unit |
|---|---|---|
| `m2_send_and_state.rs::f10_impossible_hot_records_are_refused` | asserts version 2 is refused; version-1 receive-chain offsets | `f0-hot-v2-strict` |
| `m2_send_and_state.rs::f10_impossible_cold_records_are_refused` | asserts version 2 is refused; version-1 cold layout | `f0-cold-v2-strict` |
| `m2_send_and_state.rs::the_fullest_hot_record_is_within_the_bound` | version-1 length formula | `f0-hot-bound-fullest` |
| `review_m2.rs::e15_body_length_boundary` | sender limit frame − 21, overruled by R7-11 (frame − 54, D-16) | `f0-epoch0-send-body-limit`, `m2-receiver-accepts-data-body-to-frame-limit` (F0); `m4-body-limit-is-uniform`, `m4-long-body-refused-without-state-change` (M4) |
| `review_m2_fix.rs::v01_frame_exactly_at_the_profile_limit_is_sent_and_accepted` | same as `e15` | as `e15`; its "one byte over, no lookup" half is kept by `m2-s13-m-01` |
| `review_m2_fix.rs::v04_cap_boundary_follows_the_acknowledged_block` (and `ResyncSend` in its `use` list) | pins the old `ResyncSend` API, now crate-private | `m3-capped-is-derived-from-stored-state` (M3) |
| `resync.rs::m3_send_cap_and_fresh_headroom` | old `ResyncSend` API | `m3-send-cap`, `m3-fresh-resync-headroom` (M3) |
| `resync.rs::m3_rules_boot_quiet_stale_hello_capped_reply_behind` | old `ResyncSend` API | M3 rule units (a) to (g) |
| `resync.rs::m3_window_bounds_kept_entry_and_older_finds_nothing` | old `ResyncWindow` API | `m3-window-bounds`, `m3-kept-entry-reopens-and-changes-nothing` (M3) |
| `resync.rs::m3_boot_resync_and_bad_epoch_is_m07` | old window; its M-07 case keeps its meaning | `m3-s13-m-07`, `m3-boot-resync-sealed-at-load` (M3) |
| `ratchet.rs::m4_queue_holds_two_and_refuses_a_third` | old `Ratchet`/`AbsorbQueue` API, now crate-private | M4 table and rule units |
| `ratchet.rs::m4_cadence_and_rng_failure_sends_data` | old `Ratchet` API | M4 table and rule units |
| `ratchet.rs::m4_proposal_round_trip_and_zero_dh_halts` | old `Ratchet` API (its halt half is also `f0-halt-by-frame-stored-in-consuming-commit`) | M4 table and rule units |
| `ratchet.rs::m4_absorb_one_with_empty_queue_is_r02_and_c0_has_no_previous_epoch` | old `Ratchet` API | M4 table and rule units |
| `ratchet.rs::m4_confirmed_key_proposes_before_thirty_two_frames` | old `Ratchet` API | M4 table and rule units |
| `braid.rs::m5_lossless_epoch_keys_match_and_a_bad_header_mac_is_b02` | `lossless_epoch`, a test helper exported from the library (M5-F18, M5-F19), deleted | `m5-one-epoch-lossless` (M5); the kept authenticator arithmetic is pinned now by `f0-pin-authenticator`, `f0-pin-kdf-ok` |
| `braid.rs::m5_chunked_epoch_confirms_the_same_key_on_both_queues` | `braid_machine.rs`, deleted | `m5-s13-b-02` (M5) |
| `m2_constants.rs::m2_window_and_cap_constants_equal_the_specification`, the `ResyncSend` cap lines and the `ResyncSend` import only (the rest of the function stays) | old `ResyncSend` API, now crate-private | `m3-send-cap`, with the cap read through `spec` (M3) |

Helpers deleted with them: `resync.rs::SeqEntropy`, `ratchet.rs::pair`, `ratchet.rs::send_until_proposal`, `braid.rs::pump`.

## Kept, moved verbatim

Into `crates/cairn-core/tests/kept_derivations.rs` (the rest of their files was retired, so `resync.rs`, `ratchet.rs`
and `braid.rs` are deleted): `m3_entry_derivation`, `m3_never_announces_block_zero_and_mid_block_skips`,
`m3_limiter_schedule_anomalies_and_reset`, `m4_step_matches_combine_and_five_derivations`,
`session_proposes_on_the_33rd_frame_and_the_peer_reads_it`, with the helpers `rsk` and `SeqEntropy`. No assertion changed.

## Adjusted

| Test file | Change | Reason |
|---|---|---|
| `conformance/tests/m2_heap_scan.rs` | appended `f0_staged_path_leaves_no_secret` (Q-18, owner-approved) and a `SCAN_LOCK` mutex; one line inserted as the first statement of `m2_no_message_key_in_a_freed_heap_block` takes the lock; no existing line changed | the allocator's needle, armed flag and hit count are process-wide and the harness runs tests on parallel threads: without the lock one test can disarm or zero the other's needle (false passes or false failures). The lock only serialises; no assertion changed. `protected.sha256` does not list this file, so no manifest line changes. |

## M5-WIRE (2026-11-30, branch `pqp/m5-wire`; AI-written, no human review)

Authority: the lead's ruling of 2026-11-30 (recorded in `stages/00_design/output/decisions.md`), under the owner's council delegation and the standing grant of 2026-11-22: the council's adoption of C1a changes the expected cold record. Each unit keeps its property; no assertion is loosened.

| Unit | Change | Reason |
|---|---|---|
| `f0-full-session-chunk-ack-not-implemented` | retired | it asserted CHUNK/ACK return `NotImplemented`; the session now processes them. Replacements: `crates/cairn-core/tests/node_refusals.rs::malformed_chunk_and_ack_frames_deliver_nothing`, `crates/cairn-core/tests/m5_wire.rs::w2_malformed_chunks_and_acks_deliver_nothing` |
| `f0-cold-v2-round-trip` | renamed `f0-cold-v3-round-trip`; every role, ratchet state and C1a phase byte for byte, plus the emptiest stored records (legacy, fresh full) | the cold record is version 3 with the draft §6 rekey record |
| (new) `f0-cold-v2-record-is-s02` | a version-2 record (old Braid layout, no Braid, or relabelled) is S-02 | no migration (ruling) |
| `f0-cold-v2-strict` | renamed `f0-cold-v3-strict`; every §6 field out of range, every truncation, every trailing byte, every version but 3 | same coverage pattern on the new record |
| `f0-cold-braid-parity` | the C1a record's §5/§6 rules: role parity per phase (Halted either side), the queued key and CONF each phase holds | the Braid state/slot rules no longer exist |
| `f0-cold-bound-fullest` | the fullest v3 cold record is 1,659 bytes (ek receiver in EkReceived), still within line 687's terms | the §6 record replaced the Braid slots |
| `f0-establish-full-writes-every-section` | every §6 field at establish: I Idle(1), R AwaitEk(1), A(1) from `B_init` by the draft §4 HKDF, the rest zero | the Braid section is replaced |
| Fixture `f0/state.rs` | builds the §6 record field by field from the draft text (layout, phase and halt codes, body lengths read with `include_str!`) | the Braid types left the cold record |

