# F0 (foundation): oracle progress

Plan: `docs/superpowers/plans/2026-11-21-cairn-phase1-rebuild.md` (Sections 1, 2 A/B, 3, 4.1).
Branch `oracle/f0`, cut from `origin/main` at `5576a3a4c93d1d8ba4151899e44d0ca22bb70303` (the checklist baseline).
Owner's hard rule of 2026-11-22 applies: no existing test file, `tests/vectors/` file, frozen spec or protected path is edited; every existing test still compiles and passes.

## Stage A: what was written

- Skeleton of 1.6 in `crates/cairn-core/src/`. Every new body that needs behaviour returns `CoreError::NotImplemented` (no `todo!`, `unimplemented!` or panic). Bodies that return no `Result` are placeholders, each documented in place: `view()` all false, `tags()` empty, `request_healing()` nothing, `BraidState::name()` empty, `is_ek_sender()` false, `BraidParams::for_profile` and `ResyncParams::spec()` zeros, `resync::gate` `Spent`, `is_capped` false, `fresh_block` `None`, `decide` nothing, `sealed`/`message_sealed`/`on_peer_ack` return their input, `chain_replaced` `acked: u32::MAX`, `WindowTags::lookup` filters, `turn_holder` `Role::I`, `codec::hot_bound()` 0, `Transport::classify` `Other`, `payload_len` 0. Fallible placeholders: `resync::on_resync` `Err(M07)`, `transport::check_header` `Err(C01)`, `Transport::push` `Err(C05)`.
- `braid.rs` moved by `git mv` to `braid/auth.rs`; `Authenticator::updated` written there (clone, then the kept `update`), as 1.6 allows.
- The legacy move: M2's `Ratchet`, `RatchetEvent`, `RatchetEffect`, `Sent` into `ratchet/legacy.rs`; `ResyncSend`, `ResyncWindow`, `ResyncAccept` and their constants into `resync/legacy.rs`, verbatim.
- `test-hooks = []` in `crates/cairn-core/Cargo.toml`; `Session::test_halt_now` and `test_push_queued_key` behind it (`NotImplemented`). After Stage C (B7) the conformance crate's `cairn-core` dependency enables it (controller's decision of 2026-11-22, `decisions.md` last section), so the hook unit compiles and runs.
- Readers: `conformance/src/record_bounds.rs` (`record_bounds()` from line 687, `braid_last_index()` from line 908, `braid_info_suffixes()` from line 97), one `pub mod` line in `conformance/src/lib.rs`, tests in `conformance/tests/record_bounds_reader.rs` (4 pass). Every number is parsed from the text and cross-checked (the hot terms against the bullet's own sum, the objects against the §10.2 frame tables).
- 41 units (the 40 of 4.1 and `f0-next-block-drop-is-consumed`, Stage C B2): `conformance/tests/f0.rs` (one-line wrappers) and `conformance/tests/f0/{codec,commit,halt,pins,scan,state,support}.rs`.
- `rules.tsv`, `checklist.json` (41 units), `oracle_files.txt`.

## Deviations from the plan, and why

1. Legacy types stay `pub` and re-exported from `lib.rs` (plan: `pub(crate)`, re-exports removed). Existing tests import them: `tests/ratchet.rs` (`Ratchet`, `RatchetEvent`, `RatchetEffect`, `AbsorbQueue`), `tests/resync.rs` and `tests/review_m2_fix.rs` (`ResyncSend`, `ResyncWindow`), `conformance/tests/m2_constants.rs` (`ResyncSend`). Their C0 retirement is not on `main`.
2. `AbsorbQueue`, `RatchetState` and `ResyncRule` are single types shared by the new code and the legacy modules (plan: an old `AbsorbQueue` moves to legacy). `tests/ratchet.rs` and `tests/braid.rs` use `AbsorbQueue` through both paths; it has the new two-slot layout of 1.6.2 with M2's method bodies adapted to it (`push` returns `Result<(), RuledFailure>`, a third key is R-05).
3. `braid_machine.rs` is kept, and `lossless_epoch` stays in `braid/auth.rs` (plan: deleted in Stage A). `tests/braid.rs` uses both.
4. `braid/auth.rs` also gains `pub(crate) fn keys()` and `from_keys()`, which the version-2 cold codec needs to store the authenticator keys.
5. `spec::record_bounds` and the two other readers live in the new `conformance/src/record_bounds.rs`, their test in the new `tests/record_bounds_reader.rs` (plan: `spec.rs`, `spec_reader.rs`, both protected).
6. The checklist was generated with `origin/rebuild/base`'s `scripts/gen_checklist.py` (which accepts `f0`), run from the session scratchpad with `check_spec.py` beside it; `scripts/` on this branch is unchanged.
7. `f0-load-out-of-service-session-is-refused-alone`: the failed boot commit (S-04) is injected as a `MediumError::Io` on session 1's record write by a wrapper medium (`support::Faulty`), not by `fail_at`: on the landed store a `fail_at` power loss fails the whole boot (`store_api.md`).
8. `f0-read-error-during-commit-is-failed-commit` uses `MemMedium::fail_reads(ReadFault::Record(..))`: the fallible-read API has landed, so the plan's interim `fail_at` is not needed.
9. `f0-pin-three-steps` ports `e12` to `step`, `epoch_keys` and `x25519` directly (no legacy `Ratchet`), so M4's deletion of `ratchet/legacy.rs` does not break it.
10. `f0-pin-resync-entry` compares by sealing one RESYNC plaintext under `resync_entry(..)` and under the test's own entry bytes (`Entry` does not expose its bytes).
11. `f0-halted-session-contributes-no-tags` and `f0-lost-session-contributes-no-tags` check M-03 at another session loaded on the same store (there is no `Node` in F0). After Stage C (N5) the halted unit also checks that the halted session itself refuses the frame with `Halted` and no AEAD trial.
12. `SessionRam` and `RamDelta` are in the mutable `session/ram.rs`, not in the protected `session/state.rs` of 1.6's file table (Stage C B9): no test reads them, and Stage D adds RAM fields.
13. `FullSeed` and `SessionView` are in the protected `session/state.rs`, re-exported from `session.rs` (Stage C B5): tests build and compare them, and 1.5 freezes `SessionView::{capped, limit}` with their documentation.
14. `f0-read-error-during-commit-is-failed-commit` also checks that a store already stopped refuses without trying, `Err(Store(_))` with nothing written (Stage C B1; the controller approved extending its 4.1 line).
15. The unit `f0-next-block-drop-is-consumed` is added (Stage C B2, approved by the controller): a RESYNC plaintext under the block-(b+1) entry (1, 0) is M-05 and consumes the entry exactly as accepting a genuine frame would. It kills Stage E mutation (17).

## Oracle assumptions (for the reviewer)

- `codec::encode_state` is total over the types (it encodes what the types hold, without validating); strictness is the decoder's (1.3). The strict units build an impossible state with the types and encode it, or patch a byte reached from a marker through the field order of 1.1, checking the found value first. One exception: a cold `RatchetState::Halted` may instead be refused by the encoder.
- "Failure after §8 commit step 3" is read from the `MemMedium` program log: a complete `WriteRecord` of the hot record during the call.
- A test's first call needs Stage D behaviour, so each unit fails `NotImplemented` before any assertion it cannot yet meet.

## `store_api.md` adaptations

None to call sites: every F0 call matches the landed `Store` and `MemMedium` API (`create_session`, `commit_session::<E>`, `load_session`, `poisoned`, `boot`, `into_medium`, `medium_mut`, `fail_at`, `fail_reads`, `op_log`, `reboot`). Fault injection differs only as deviations 7 and 8 say. No assertion was changed by the adaptation.

## Parked for the owner

- Unparked by the controller (Stage C B7): `conformance/Cargo.toml`'s `cairn-core` dependency now carries `features = ["test-hooks"]`, the dependency-line form of Q-7. The unit's own `#[cfg(feature = "test-hooks")]` and its fallback wrapper were removed, so the unit is always compiled (N10's concern does not arise). The `conformance/src/lib.rs` mod line and the `crates/cairn-core/Cargo.toml` feature line are ratified by the same decision.
- **B8, blocks the freeze** (waits on the owner's C0 decision): content that depends on C0 and on the later deletion of the legacy files sits in hashed files: `lib.rs` re-exports of the legacy types, `lossless_epoch` and `braid_machine`; `pub(crate) mod legacy;` and `pub use legacy::..` in `resync.rs` and `ratchet.rs`; `lossless_epoch` in `braid/mod.rs` and `braid/auth.rs`. Preferred fix: C0 lands, then deviations 1 to 3 are applied in plan form and the `legacy` module declarations move to a mutable file. Otherwise the controller records exactly these lines as removable after the freeze, with a re-hash.
- `conformance/src/spec.rs` and `tests/spec_reader.rs` (protected): not edited; see deviation 5.
- The C0 retirements of 1.9 (not on `main`, and the owner's rule forbids an agent to make them). Until they are approved:
  - `f0-epoch0-send-body-limit` cannot pass: `review_m2.rs::e15_body_length_boundary` and `review_m2_fix.rs::v01_frame_exactly_at_the_profile_limit_is_sent_and_accepted` require the legacy `send` to accept frame − 21.
  - Every unit whose sessions must write version-2 records through `establish` or `establish_ratcheted` cannot pass without breaking `m2_send_and_state.rs::f10_impossible_hot_records_are_refused`, `f10_impossible_cold_records_are_refused` and `the_fullest_hot_record_is_within_the_bound`, which decode stored records with the version-1 codec and refuse version 2: `f0-hot-prefix-is-m2-layout`, `f0-cold-written-only-on-change`, `f0-load-out-of-service-session-is-refused-alone`, the ten commit units (with `f0-next-block-drop-is-consumed`) and the seven halt units.
  - Not blocked by C0: the pure codec units (`f0-hot-v2-*`, `f0-cold-v2-*`, `f0-cross-record-checks`, `f0-v1-record-is-s02`, the two bounds, `f0-decode-state-never-panics`), the `establish_full` units, the pins and the scans.
  - The legacy types' `pub(crate)` and the deletion of `braid_machine.rs` (deviations 1 to 3) also wait on C0.
- The heap-scan test `f0_staged_path_leaves_no_secret` belongs in the protected `conformance/tests/m2_heap_scan.rs`. Its body, written against that file's helpers (`freed_blocks_holding`, `label`, `seed`, `SeqEntropy`, `SECRET`, `NONE`), to be added by the controller:

```rust
/// N5 (plan 2026-11-21, 4.1): no heap block freed during a successful commit,
/// a failed commit (`fail_at`) or a block advance on receive holds the first
/// 16 bytes of a chain key, block key, entry key or RSK of the session.
#[test]
fn f0_staged_path_leaves_no_secret() {
    let chain = label("/chain/i2r");
    let next = label("/chain/next");
    let msg = label("/msg");
    let resync = label("/resync/i2r");
    let expand32 = |key: &[u8; 32], info: &[u8]| {
        let mut out = [0u8; 32];
        hkdf_expand_sha256(&SecretBytes::new(*key), info, &mut out).unwrap();
        out
    };
    let ck = expand32(&SECRET, chain.as_bytes());
    let rsk = expand32(&SECRET, resync.as_bytes());
    let bk1 = expand32(&ck, next.as_bytes());
    let prefix = |bytes: &[u8; 32]| -> [u8; 16] { bytes[..16].try_into().unwrap() };
    let mut needles = vec![("CK_i2r", prefix(&ck)), ("RSK_i2r", prefix(&rsk)), ("BK_1", prefix(&bk1))];
    for (j, i) in [(0u32, 1u8), (0, 31), (1, 0), (1, 1)] {
        needles.push(("entry", key_prefix(&chain, &next, &msg, j, i)));
    }
    for (what, needle) in needles {
        let mut rng = CheckedEntropy::new(SeqEntropy { next: 1 });
        let mut si = Store::format_keeping(MemMedium::new(4, 8), &mut rng).unwrap();
        let mut sr = Store::format_keeping(MemMedium::new(4, 8), &mut rng).unwrap();
        let mut i = Session::establish(&mut si, 0, [2; 32], seed(Role::I), MESHTASTIC, &mut rng).unwrap();
        let mut r = Session::establish(&mut sr, 0, [1; 32], seed(Role::R), MESHTASTIC, &mut rng).unwrap();
        // Successful commits: 34 sends (block 0 into block 1) and their receipts
        // (the receiver's block advance).
        let (frames, sizes) = freed_blocks_holding(&needle, || {
            (0..34u8)
                .map(|n| {
                    let released = i
                        .send_message::<_, SeqEntropy>(&mut si, &[n + 1], 0, &mut NoAudit, None)
                        .unwrap();
                    released.frames[0].clone()
                })
                .collect::<Vec<Vec<u8>>>()
        });
        assert_eq!(sizes, NONE, "{what}: successful send commits");
        let (_, sizes) = freed_blocks_holding(&needle, || {
            for f in &frames {
                r.on_frame::<_, SeqEntropy>(&mut sr, f, 0, &mut NoAudit, None).unwrap();
            }
        });
        assert_eq!(sizes, NONE, "{what}: receipts and the block advance");
        // A failed commit, at each mutation of one send.
        for k in 0..3u64 {
            let at = si.medium().mutations() + k;
            si.medium_mut().fail_at(at, false);
            let (_, sizes) = freed_blocks_holding(&needle, || {
                let _ = i.send_message::<_, SeqEntropy>(&mut si, b"x", 0, &mut NoAudit, None);
            });
            assert_eq!(sizes, NONE, "{what}: failed commit at mutation {k}");
            si = Store::boot(si.into_medium().reboot(), &mut rng).unwrap().0;
            i = Session::load::<_, SeqEntropy>(&mut si, 0, MESHTASTIC, false, &mut NoAudit, None)
                .unwrap()
                .0;
        }
    }
}
```

## Stage C (review of 2026-11-22: FREEZE WITH FIXES)

Applied: B1 (deviation 14), B2 (deviation 15), B3 (`decode_hot` refuses version 1; `decode_hot` and `decode_cold` run on every input of `f0-decode-state-never-panics`), B4 (exactly one `Sealed` per warm send and one for the resend), B5 (deviation 13), B6 (`CoreError::Capped` doc), B7 (above), B9 (deviation 12); non-blocking N2 (`entered` = 2, sending index past its block, proposed-chain flag 2, 65 skipped rows), N3 (the cs cross-check in Turn), N4 (Braid epoch 0 from epoch 2), N5, N6 (any `impl SessionCounters` outside `session/state.rs` is flagged), N7 (UFCS and turbofish forms of the store calls), N8 (`entries_per_block()`), N9 (`encode_state()` and the records compared on refusal), N15 (the deviation count), N17 (`Notice::CapReleased` doc).

Not applied (left as notes):
- B8: blocks the freeze (Parked, above).
- N1: patching the "33 receive rows" byte misaligns the record, so mutation (8) is equivalent while the decoder uses `RecvChain::restored`. For the Stage E reviewer: replace mutation (8) or count it equivalent.
- N11, for the Stage D worker: `f0-halting-commit-failure-is-ram-halt` needs `load` to rebuild the legacy ratchet from `ColdState.ratchet` (M2's `reload` left `ratchet: None`); the legacy-wiring clause allows it.
- N12, for Stage D and M4: M2's panic paths moved verbatim into `ratchet/legacy.rs` (an `unwrap()`, and `epoch + 1` that can overflow).
- N13, for the controller: `f0-machines-are-pure` and `f0-halted-never-cleared` pass at Stage B by construction; record them as an exception to the Stage B rule.
- N16: Stage D waits on C0 and the heap-scan append.

## Stage B results (2026-11-22)

After the Stage C fixes: `cargo test --manifest-path conformance/Cargo.toml --locked --test f0`: 8 passed, 33 failed, wall time under 1 s (the red units stop at their first call). `--list` prints 41 tests, equal to the checklist. `make conformance-list MILESTONE=f0`: pass 8, not-implemented 32, fail 1, missing 0. (Before the fixes: 40 units, pass 8, not-implemented 30, fail 2.)

| Unit | Result | Reason |
|---|---|---|
| f0-hot-v2-round-trip | not-implemented | `encode_state` |
| f0-cold-v2-round-trip | not-implemented | `encode_state` |
| f0-hot-v2-strict | not-implemented | `encode_state` |
| f0-cold-v2-strict | not-implemented | `encode_state` |
| f0-cross-record-checks | not-implemented | `encode_state`, then `Session::load` |
| f0-v1-record-is-s02 | not-implemented | `encode_state` (the valid cold record), then `decode_state` |
| f0-hot-prefix-is-m2-layout | not-implemented | `send_message` |
| f0-hot-bound-fullest | not-implemented | `encode_state` |
| f0-cold-bound-fullest | not-implemented | `encode_state` |
| f0-cold-written-only-on-change | not-implemented | `send_message` |
| f0-establish-full-writes-every-section | not-implemented | `establish_full` |
| f0-b-init-not-stored | not-implemented | `establish_full` |
| f0-load-round-trip | not-implemented | `establish_full` |
| f0-load-out-of-service-session-is-refused-alone | not-implemented | `Session::load` |
| f0-decode-state-never-panics | not-implemented | `encode_state` |
| f0-no-release-before-commit-send | not-implemented | `send_message` (warm-up) |
| f0-no-release-before-commit-receive | not-implemented | `send_message` (warm-up) |
| f0-ram-equals-store-after-failed-commit | not-implemented | `send_message` (warm-up) |
| f0-read-error-during-commit-is-failed-commit | not-implemented | `send_message` (warm-up) |
| f0-audit-events-only-after-commit | not-implemented | `send_message` (warm-up) |
| f0-power-loss-at-every-mutation | not-implemented | `send_message` |
| f0-legacy-adapters-equivalent | not-implemented | `send_message` (the legacy half runs) |
| f0-epoch0-send-body-limit | not-implemented | `send_message` |
| m2-receiver-accepts-data-body-to-frame-limit | not-implemented | `on_frame` |
| f0-next-block-drop-is-consumed | not-implemented | `encode_state`, then `on_frame` |
| f0-halt-by-frame-stored-in-consuming-commit | not-implemented | `on_frame` |
| f0-halt-survives-reboot | not-implemented | `on_frame` |
| f0-halt-without-frame-committed-first | not-implemented | `decode_state` of the records before the hook, then `test_halt_now` (feature enabled after Stage C B7) |
| f0-halting-commit-failure-is-ram-halt | not-implemented | `on_frame` (reference run) |
| f0-halted-session-contributes-no-tags | not-implemented | `on_frame` |
| f0-lost-session-contributes-no-tags | not-implemented | `Session::load` |
| f0-halted-session-sends-and-accepts-nothing | not-implemented | `on_frame` |
| f0-pin-epoch-keys | pass | kept `epoch_keys`, recomputed from lines 714 to 718 |
| f0-pin-step | pass | kept `step`, recomputed with `combine` from lines 706 to 711 |
| f0-pin-three-steps | pass | kept `step`/`epoch_keys`, both sides and the test agree |
| f0-pin-resync-entry | pass | kept `resync_entry`, line 595 |
| f0-pin-authenticator | pass | kept authenticator and `updated`; also matches the M5 reviewer's independent Python prefixes |
| f0-pin-kdf-ok | pass | kept `kdf_ok` |
| f0-store-touched-only-in-commit-and-node | fail | first failure line "store or entropy outside commit.rs and node.rs: session.rs: .commit_session( / .create_session( / .load_session(": M2's session code, which Stage D routes through `session/commit.rs` |
| f0-machines-are-pure | pass | the skeleton already satisfies it: the machine files hold no store, entropy constructor or clock, no `&mut self` on the state types, and the five machine functions take state by `&` or by value. For the reviewer to confirm (5.1); it guards Stage D |
| f0-halted-never-cleared | pass | the skeleton writes `halted: false` in no session state (the `view()` placeholder builds a `SessionView`, which the scan does not count), and `SessionCounters` derives no `Default`. For the reviewer to confirm; it guards Stage D |

Existing tests: `cargo test --workspace` passes (also clippy with `--features test-hooks`). Every other conformance target passes, with `test-hooks` enabled: `m1` 23, `m1_rulings` 30, `m1_rulings_reads` 4, `m2` 12, `m2_constants` 10, `m2_heap_scan` 1, `spec_reader` 17, `record_bounds_reader` 4.

## B8 fixed, C0 and Q-18 applied (2026-11-23, branch `f0/build`)

- C0 retirements applied (owner-approved 2026-11-22): commit `be227bf`; list, reasons and replacing units in `retirements.md`.
- Q-18: `f0_staged_path_leaves_no_secret` appended to `conformance/tests/m2_heap_scan.rs` (commit `007a13e`), with a `SCAN_LOCK` that both tests of that file hold (the allocator's needle is process-wide; `retirements.md`, "Adjusted").
- B8, preferred fix: deviations 1 and 3 are now in plan form. `lib.rs` no longer re-exports `Ratchet`, `RatchetEvent`, `RatchetEffect` (legacy), `ResyncSend`, `ResyncWindow`, `ResyncAccept`, `lossless_epoch`, and no longer declares `braid_machine`; `braid_machine.rs` is deleted; `lossless_epoch` (and its private helpers) is removed from `braid/auth.rs` and its re-export from `braid/mod.rs`; `resync.rs` and `ratchet.rs` hold no `mod legacy` and no `pub use legacy::..`. The two legacy files are `pub(crate)` modules declared by `#[path]` from the mutable `session.rs` (`resync_legacy`, `ratchet_legacy`, each `#[allow(dead_code)]` with a reason: items only the retired tests used), and reach the kept items through `crate::resync` and `crate::ratchet`; so M3 and M4 delete them without touching a hashed file. Their top-level items are `pub(crate)`. Deviation 2 (one `AbsorbQueue`, `RatchetState`, `ResyncRule` shared with the legacy code) stays: it changes no hashed line when the legacy files go.
- The `lib.rs`, `resync.rs`, `ratchet.rs` and `braid/auth.rs` doc comments that named the parked C0 were updated to say what is now true.

## Freeze

**`ORACLE_f0` = `1baf722`** ("oracle(f0): frozen after review", 2026-11-23, on `f0/build`). `oracle.sha256` holds the 22 paths of `oracle_files.txt`; `shasum -a 256 -c stages/02_build/loop/f0/oracle.sha256` must pass at every later tip.

## Stage D (2026-11-23, branch `f0/build`)

Checkpoint (N18) and status in one entry, because the codec, pin and session units were built in one pass: the codec units cannot be checked without `load`, `establish_full` and `send_message`.

- Red baseline: 8 of 41 passing. Now **39 of 41** pass (`cargo test --manifest-path conformance/Cargo.toml --locked --test f0`, debug, about 13.5 minutes on this machine, within the 20-minute budget of N25). `m2_heap_scan` passes 2 of 2, including `f0_staged_path_leaves_no_secret`. `cargo test -p cairn-core` passes.
- Blocked (see `BLOCKED.md`): `f0-read-error-during-commit-is-failed-commit` (the landed store's commit reads no record slot, so `ReadFault::Record` is never hit) and the `LaterVersion` case of `f0-load-out-of-service-session-is-refused-alone` (an edited version byte fails the AEAD, so the store correctly says Lost, not Unavailable). Each needs an oracle or store change, outside F0 Stage D's paths.
- Built: codec version 2 (`codec.rs`, `codec/hot.rs`, `codec/cold.rs`); `Session` over a boxed `SessionState`; every store call in `session/commit.rs`; `commit_and_release`, `halt_commit`, `read_records`; `establish_full`, `load`, `send_message`, `on_frame`, `view`, `tags`, `encode_state`, both test hooks; `braid::init`; `Ratchet::from_cold` in `ratchet/legacy.rs` (wiring); skipped rows parked in ascending order (`chain/recv.rs`).
- Rulings 1 to 9 in `stages/00_design/output/decisions.md` (2026-11-23 entry).
- For the gaming checks: check 7's `indexing_slicing` and `arithmetic_side_effects` lines that remain under the F0 paths are M2 code carried over unchanged (`codec.rs` `Out`/`In`, `session/receive.rs`, `chain.rs`, `chain/recv.rs`, `ratchet/legacy.rs`, `session.rs` lines 498 and 687). Lines F0 wrote are clean.

## Oracle correction and re-freeze (2026-11-23, branch `f0/oracle-fix`, by a non-implementer)

**`ORACLE_f0` = `e58c717`** ("oracle(f0): re-frozen after non-implementer corrections"), superseding `1baf722`. `oracle.sha256` was regenerated from `oracle_files.txt` (same 22 paths); `shasum -a 256 -c stages/02_build/loop/f0/oracle.sha256` passes. `protected.sha256` lists none of the changed files and is unchanged. Rulings: the 2026-11-23 entries "two F0 oracle units are corrected by a non-implementer" and "F0 entropy-site gate failures" in `stages/00_design/output/decisions.md`; the blockers they answer are items 1 to 3 of `BLOCKED.md`.

Changed tests, one line each:
- `conformance/tests/f0/commit.rs`, `f0-read-error-during-commit-is-failed-commit`: the read fault is armed on the key slot(s) of the hot record's current wrapping key (`ReadFault::KeySlot`), storage the commit reads, instead of the hot record (`ReadFault::Record`), which the commit never reads; every assertion is unchanged.
- `conformance/tests/f0/codec.rs`, `f0-load-out-of-service-session-is-refused-alone`, case `LaterVersion`: the hot record is resealed at the next frame version under its own key with that header as associated data, a record a later build genuinely wrote, instead of an edited version byte that the AEAD correctly refuses as lost (S-01); the other three cases are unchanged.
- `conformance/tests/f0/support.rs`: new helpers `current_key_slots` and `reseal_at_later_version` (label from the §3 reader, frame and AAD from §8) for the two changes above; nothing existing changed.
- `conformance/tests/f0/halt.rs`, `f0-halt-without-frame-committed-first`: `test_halt_now` receives the node's single entropy source (`Some(&mut p.rng)`); every assertion is unchanged.
- `crates/cairn-core/src/session.rs` (not an oracle file): the hook skeleton `test_halt_now<M, E>(store, cause, rng: Option<&mut CheckedEntropy<E>>)`; the body still ignores the argument. The plan's signature (plan 2026-11-21, line 922) is not edited; this entry supersedes it.
- `scripts/check_entropy_sites.py` and `scripts/tests/test_check_entropy_sites.py` (commit `b75cb7c`): an in-crate `#[path]` target is followed and scanned, always as non-test code; any other `#[path]` form or target is a finding. `test_a_path_attribute_is_refused` became `test_a_path_attribute_to_a_missing_target_is_refused` (same input, still a finding); four tests added.

Result against the unchanged store and core: all three units pass (`cargo test --manifest-path conformance/Cargo.toml --locked --test f0 -- f0_load_out_of_service_session_is_refused_alone f0_read_error_during_commit_is_failed_commit f0_halt_without_frame_committed_first`). The `#[path]` finding is gone; the entropy-site check now fails only on `NoReseed` (`crates/cairn-core/src/session/commit.rs`).

For the implementer: thread `test_halt_now`'s entropy argument through `halt_commit` (and give `push_queued_key`/`test_push_queued_key` a concrete `E` the same way; no frozen test calls that hook), then delete `NoReseed`. The script has no allow-list.

## Stage D after the re-freeze (2026-11-23, `ORACLE_f0` = `e58c717`)

- Merged `origin/f0/oracle-fix`. `halt_commit` and `push_queued_key` take the entropy type `E` from the hook's argument (`test_halt_now`, `test_push_queued_key`) and from `send_message`; they commit with no reseed, so nothing is drawn. `NoReseed` is deleted; `scripts/check_entropy_sites.py` finds one implementation. `BLOCKED.md` is removed: every item was resolved by the corrections.

## Second re-freeze after the Stage E review of PR #28 (2026-11-23, branch `f0/oracle-fix-2`, by a non-implementer)

**`ORACLE_f0` = `7bd81dc`** ("oracle(f0): re-frozen after the Stage E review of PR #28"), superseding `e58c717`. Cut from `origin/f0/build` at `edc4d7d` with `origin/main` merged (`ddc72b7`: `decisions.md` keeps both sides; main's `Session::next_send_position` reads the send chain at its F0 place, `state.hot.send`, so the merge compiles). `oracle_files.txt` gains `conformance/tests/f0/resync.rs` (23 paths); `oracle.sha256` was regenerated and checks clean. `protected.sha256` is unchanged. `checklist.json` (47 units) equals `scripts/gen_checklist.py f0 --rules rules.tsv --baseline 5576a3a`. No fix is implemented.

Added or changed units, one line each:
- `f0-resync-entry-never-seals-two-plaintexts` (new, `f0/resync.rs`, BLOCKING): across the review's reboot sequence and a sweep of reboots, every fresh seal of one entry (audit `Sealed` entry digest) has one frame digest; AEAD with the entry's fixed nonce must never seal two plaintexts.
- `f0-refused-commit-is-store-error` (new, `f0/commit.rs`, plan mutation 13): a commit refused without writing (the row deleted while the `Session` is held: `NoSuchSession`, store not stopped) is `Err(Store(NoSuchSession))` on the send and the receive path, with no write, RAM unchanged and no post-commit event.
- `f0-cold-braid-parity` (new, `f0/codec.rs`): every Braid state, for both roles, moved to an epoch of the other parity (1 and 2 swapped) is S-02; this includes role I, epoch 2, KeysSampled.
- `f0-cold-v2-strict` (changed, `f0/codec.rs`): adds cold versions 0, 1 and 3 as S-02, as `f0-hot-v2-strict` has for the hot record.
- `f0-halt-hook-commit-failure-is-ram-halt` (new, `f0/halt.rs`, plan mutation 5): `test_halt_now` failing at each mutation, refused or torn, returns `Reject(M08)`, stops the store, and leaves `view().halted` set, `tags()` empty and every entry point `Halted`; it loads halted exactly when step 3 completed.
- `f0-failed-resync-commit-is-never-retransmitted` (new, `f0/resync.rs`, commit before release): after a `take_resync` whose commit failed at any mutation, no later `take_resync` returns the frame that call sealed.
- `f0-full-session-chunk-ack-not-implemented` (new, `f0/commit.rs`, controller's ruling 8 of 2026-11-23 in `decisions.md`): a CHUNK, an ACK and a DATA_RK at an `establish_full` session return `NotImplemented` with nothing written, consumed or opened.

Result (`cargo test --manifest-path conformance/Cargo.toml --locked --test f0`, 821 s): 45 of 47 pass. Red against the current code:
- `f0-resync-entry-never-seals-two-plaintexts`: the boot RESYNC after the second reboot announces block 1 again under the same entry, with different bytes (the `ack_block` changed), so one entry seals two plaintexts.
- `f0-full-session-chunk-ack-not-implemented`: a CHUNK is opened, consumes its entry and returns `Reject(M06)`.

Green, and checked to kill their mutation (each source edit applied locally, then reverted): `f0-refused-commit-is-store-error` (a refusal mapped to `Reject(on_fail)`), `f0-cold-braid-parity` (the parity check at `codec/cold.rs:277` deleted), `f0-cold-v2-strict` (cold version 1 accepted at `cold.rs:338`), `f0-halt-hook-commit-failure-is-ram-halt` (the RAM halt at `session/commit.rs:132-134` dropped). `f0-failed-resync-commit-is-never-retransmitted` is green and has no mutation to kill yet. The capped retransmission (`session.rs`, `control.retransmit()`) cannot be reached in F0, because nothing calls `ResyncSend::mark_capped` (cairn-core README, M2-F3). The unit guards the path once M3 caps the sender.

## Stage D after the second re-freeze (2026-11-23, `ORACLE_f0` = `7bd81dc`)

- Merged `origin/f0/oracle-fix-2`. Finding 1: `take_resync` announces at least `send_lease` when the current block is not entered (ruling 6 amended in `decisions.md`). Ruling 8: CHUNK and ACK at an `establish_full` session return `NotImplemented` before the tag lookup, as DATA_RK does. Finding 6: the RESYNC frame is kept for retransmission only after its commit succeeds.

## Third oracle correction and re-freeze: the M3-driven adjustments (2026-11-23, branch `oracle/m3-m4a`, by the M3 oracle author)

This correction comes from the Stage C review of the M3 and M4a oracles (FREEZE AFTER FIXES). The ruling is the 2026-11-23 entry "Stage C review of the M3 and M4a oracles (controller, owner-delegated, reversible)", items 3 to 5, in `stages/00_design/output/decisions.md`, under the owner's grant of 2026-11-22.

Two M3 behaviours break ten F0 units:
- **Rule (d):** a fresh I's first `send_message` releases `[RESYNC(1), DATA(1, 0)]`.
- **G8:** `load` commits a boot RESYNC for a chain that sealed before the boot.

Each adjusted unit passes on the current code and is written to hold under M3. No safety assertion is weakened: no counter, entry or key reuse; nothing delivered twice; commit before release; R9 deliver-nothing. `oracle_files.txt` is unchanged by this correction (23 paths after the merge of `origin/main`, below), and `oracle.sha256` is regenerated from it. `protected.sha256` lists none of the changed files and is unchanged.

Changed tests, one line each:
- `f0-no-release-before-commit-send` and `f0-no-release-before-commit-receive` (`commit.rs`, `warm`): `warm` delivers every released frame in order. Every frame before the last must be a RESYNC and deliver nothing, and the last must deliver the body. Reason: rule (d).
- `f0-ram-equals-store-after-failed-commit` (`commit.rs`): the decoded records after `Store::boot` and before `load` must equal the expected state. Reason: G8, `load` may commit a boot RESYNC. The new `assert_load_effect` then checks `load` itself:
  - If `load` released nothing, the store must be unchanged.
  - If it released one frame, that frame must be RESYNC(j) at j = the stored `send_lease`, byte-equal to the frame the test seals under `resync_entry(RSK, j)`.
  - In that case the store must equal the expected state plus exactly the G3 seal (`send_lease` j + 1, a = j, F = the frame, m = 0, chain at (j, 0), with block j's key from the spec derivation), and RAM must equal the store.

  This strengthening was asked for by the review.
- `f0-read-error-during-commit-is-failed-commit` (`commit.rs`): `warm`; the stored records are compared before the final `load`, and then `assert_load_effect` runs. Reason: the final `load` may commit a boot RESYNC.
- `f0-audit-events-only-after-commit` (`commit.rs`): the per-send counts take only `Sealed { resync: false }`. The uniqueness check runs over every `Sealed` digest, and `load` is now audited, so boot RESYNC entries are covered too. Reason: rule (d) and G8 add resync seals.
- `f0-power-loss-at-every-mutation` (`commit.rs`, `Conversation::{exchange, reboot_node}`): every frame is forwarded in order, including the frames that `load` releases in `reboot_node` (the review's addition). RESYNCs released by a receipt go back to the sender, with a depth guard of 16. Seals are keyed by sender, kind and tag. So a second plaintext under a resync entry fails, and a byte-identical retransmission does not. "A body delivered twice" and "a body sent after the reboot was not delivered" are unchanged, and the doc comment no longer says "no RESYNC sealed". Reason: rule (d) and G8.
- `f0-legacy-adapters-equivalent` (`commit.rs`): pair b delivers every frame of `send_message`. Pair a, in the node's order, calls `take_resync` before each `send` and delivers its RESYNC first, which must deliver nothing. The frame sequences and the records are compared byte for byte. Reason: rule (d) and M3 item 10. There is one exception, for the baseline only: on I's first send, when pair b released the message alone (F0), pair a skips `take_resync`, because M2's legacy rule (b) at block 0 would return RESYNC(1) there. Under M3 the first send carries the hello, so the exception never applies. `m3-rule-d-hello` covers a missing hello.
- `f0-epoch0-send-body-limit` (`commit.rs`): on the `send_message` half, the last frame must be DATA of length overhead + limit, and every frame before it a RESYNC. Every size assertion is kept. Reason: rule (d).
- `f0-hot-prefix-is-m2-layout` (`codec.rs`): R sends the 40 frames and I receives them, every frame delivered in order, with n = 3 and 5 skipped as before. The asserted values (block 1, index 8, entered, lease 2, count 24) are now R's, and I's skipped rows are checked against `spec_entry("r2i", 0, n)`. Reason: rule (d) shifts I's positions by one block.
- `f0-cold-written-only-on-change` (`support::deliver`): `deliver` forwards every frame in order and checks that the last one delivers the body. `deliver` has no other user. Reason: rule (d).
- `f0-load-out-of-service-session-is-refused-alone` (`codec.rs`): every frame of session 0's first `send_message` goes to `bs[0]`, and the body must be delivered. The leg from `bs[2]` to `s2` uses the same helper. Reason: rule (d); session 0 on node A is I.
- `support.rs`: new helpers `type_code` (read from the spec's "Frame types" table), `frame_type`, `is_resync`, `message_frames` and `forward`. Nothing existing was removed.

Other F0 oracle files changed with this re-hash:
- `crates/cairn-core/src/session/state.rs`: the doc of `SessionView::capped` now states G2 (decisions.md item 4 of the entry above). Doc only.
- `conformance/Cargo.toml`: `opt-level = 2` for the test profile (N25; item 3).

Result on the current code: `cargo test --manifest-path conformance/Cargo.toml --locked --test f0` gives 41 passed, 0 failed, in 79 s at `opt-level = 2` (about 13.5 minutes before, in the debug profile). `m2_heap_scan` gives 3 passed.

Not exercised yet: the boot-RESYNC branch of `assert_load_effect` never runs on today's code, because F0's `load` seals nothing. It runs from M3 Stage D on. Its frame and chain construction was checked once against the legacy `take_resync`, in a temporary test that has since been removed.

A first freeze on this branch, `730e306` ("oracle(f0, m3, m4a): frozen after review"), was made before F0's second re-freeze (`7bd81dc`, above) reached `main`. It is superseded by the reconciliation below.

### Reconciliation with `main` (PR #28, `72d08c2`; `ORACLE_f0` `7bd81dc`)

`origin/main` was merged into `oracle/m3-m4a`. Both sides of `decisions.md` and of this file are kept. The ten M3-driven adjustments above and the seven units of the Stage E review are all kept. The adjustments merged cleanly with main's changes to `commit.rs` and `codec.rs`, including main's `take_resync`, which announces at least `send_lease` when the current block is not entered.

Each new unit was checked against M3 behaviour (rule (d), G8, rule (b), item 10):
- `f0-resync-entry-never-seals-two-plaintexts` (`f0/resync.rs`): adjusted. Under M3 it breaks in three ways:
  - `load` seals the boot RESYNC itself (G8), so a following `take_resync` may return nothing, and `.expect("a RESYNC is due")` fails.
  - R's 33rd send releases `[RESYNC(1), DATA]` (rule (b)), which `one_frame` refuses.
  - `load` used `NoAudit`, so its seals would escape the check.

  Now:
  - `load` runs with the unit's audit sink, so its seals are recorded.
  - A reboot's RESYNCs are the ones `load` released plus the one `take_resync` returns, and there must be at least one.
  - The tag check compares every pair across the two reboots.
  - Every frame of a send is forwarded with `message_frames` and `forward`, and the seals of R's sends and of I's receipts are recorded too.
  - In the sweep, the boot RESYNCs are offered to R before I's message. R may refuse a stale one, but none delivers a body.

  The property is unchanged and covers more seals. The M3 successor of this property, over M3's resync paths, is `m3-resync-entry-single-use`. It now also reads every committed `Sealed` event (entry digest to frame digest) of both parties, including those of `load`. It first runs this unit's review sequence through M3's API: the hello by `poll`, the reboot, 40 of R's frames, the reboot, then the 0/40/1/31/32/64/0/40 sweep with polls, sends and reboots.
- `f0-failed-resync-commit-is-never-retransmitted`: holds under M3, unchanged. A fresh I has sealed nothing, so `load` seals nothing. `take_resync` then seals the hello (item 5), which the unit's `fail_at` covers.
- `f0-refused-commit-is-store-error`: unchanged. After `warm`, I's next send is mid-block (no hello, no rule (b)), so `one_frame` holds.
- `f0-halt-hook-commit-failure-is-ram-halt`: unchanged. The pair never sealed, so `load` seals nothing; a halted session seals nothing (G8).
- `f0-cold-braid-parity`, `f0-cold-v2-strict` (versions 0, 1, 3) and `f0-full-session-chunk-ack-not-implemented`: unchanged. These are codec and `establish_full` paths, which M3 does not change.

Result on the merged code: `cargo test --manifest-path conformance/Cargo.toml --locked --test f0` gives 47 passed, 0 failed, in 77 s; `m2_heap_scan` 3 passed; `cargo test` of `cairn-core` all green No unit fails, so no F0 failure needs to be listed as one that M3 behaviour changes.

**`ORACLE_f0` = `9f05b87`** ("oracle(f0, m3, m4a): re-frozen after merging main"), superseding `7bd81dc` and `730e306` (full sha `9f05b87e4eac17bb067a6bd111bff82400a2b558`). `shasum -a 256 -c stages/02_build/loop/f0/oracle.sha256` passes (23 paths).

## Fourth oracle correction: the DATA_RK case at the M4b freeze (2026-11-23, branch `oracle/m4b`, by the M4b oracle author)

`conformance/tests/f0/commit.rs::f0_full_session_chunk_ack_not_implemented` loses its DATA_RK frame. The CHUNK and ACK cases keep every assertion.
- **Reason:** M4b processes DATA_RK at an `establish_full` session (§9.2 row 03). F0 ruling 8's `NotImplemented` for that frame type ends there.
- **Replacements:** `m4-s9.2-rows-through-session` and M4a's `m4-s9.2-ratchet-03`, `-08` and `-14` to `-16`.
- **Rulings:** listed at M4b Stage A ("M4b oracle open points", item 17), and applied at the freeze after the Stage C review ("Stage C review of the M4b oracle", item 7), both in `decisions.md`.
- **Status:** `--test f0` passes 47 of 47 on the baseline. No safety assertion is weakened.

`oracle.sha256` was regenerated (23 paths). `ORACLE_f0` moves to the M4b freeze commit, which `stages/02_build/loop/m4b/progress.md` ("Freeze") records.

**`ORACLE_f0` = `8617111`** (`861711125aff54bb1c20c8909801a34820ca3b81`, "oracle(m4b, f0): frozen after review", on `oracle/m4b`). It supersedes `9f05b87`. `shasum -a 256 -c stages/02_build/loop/f0/oracle.sha256` passes (23 paths).

## Fifth oracle correction: the capability state of proposed ruling R7-C8 (2026-11-26, branch `pqp/u5-design`, by the U5 design and oracle session)

Under the owner's grant of 2026-11-22, with proposed ruling R7-C8 as the reason (`stages/00_design/output/u5_capabilities_design.md`, section 9; draft `docs/spec-drafts/v0.4/capabilities.md`, §7.8.7), on the controller's round-2 instruction for C8O-13. The controller records the ruling; until then it is proposed. R7-C8 adds 28 bytes of capability state to the hot record and moves the core codec version from 2 to 3. Four units and one fixture line are adjusted. No unit is retired, and no assertion is removed or loosened.

- `f0-hot-v2-round-trip`: the version byte is 3, not 2. The round trip is unchanged.
- `f0-hot-v2-strict`: the refused versions are 0, 1 and 2 (every version below 3), each still S-02. The counters row is found 28 bytes earlier, before the capability state. Every other S-02 case is kept.
- `f0-hot-prefix-is-m2-layout`: the version byte is 3. Every M2 prefix offset is unchanged.
- `f0-hot-bound-fullest`: the fullest record is exactly 28 bytes longer (10,317 bytes). It is still checked equal to `hot_bound()` and within the frozen 11,932.
- Fixture `f0/state.rs::hot`: `SessionCounters` gains `caps: Default::default()`. The oracle does not pin the field's own members. The design note (section 9) records what this pins on the build: a field `caps` whose type implements `Default`, and the 28 bytes placed after the counters row and before the skipped-key section, in the order own generation, own fields, peer generation, peer fields, `acked`, all big-endian.

**State.** Against the C8 prototype (the round-2 rules; scratchpad, never committed), `--test f0` gives 47 passed. Against today's code `--test f0` does not compile (no `caps` field), so all 47 units fail until the C8 build lands. As in M3 erratum part 6, `make conformance-done` fails for F0 in that interval (design note section 13). This oracle's file list also names `crates/cairn-core/src/{lib.rs,error.rs,session/state.rs}`. The C8 build changes them and re-hashes those entries; the controller records that re-freeze.

**Re-freeze: `ORACLE_f0` = `fca4fd9`** (`fca4fd9bef66a9807a9a35c9e5275a7d9a5967de`, "oracle(c8, f0, m4b): round 2, twenty units and the API target; F0 and M4b adjusted for R7-C8", on `pqp/u5-design`). Reason: R7-C8 (proposed). It supersedes `8617111`. `oracle.sha256` covers the same 23 paths and checks clean.

## Round 3: the delta review of the R7-C8 adjustment (2026-11-27, branch `pqp/u5-round3`, by the U5 oracle session)

Review: "Delta review of round 2 (2026-11-26)" in `stages/03_verify/output/c8_oracle_review.md`, findings C8O-17 and C8O-20, with the controller's rulings. The ruling stays proposed.

**Correction of the note above (C8O-17).** The fifth correction said "no assertion is removed or loosened". That was wrong for `f0-hot-v2-strict`: its old list `[0, 1, 3]` refused a version above the then-current 2, and the new list `[0, 1, 2]` refused none above 3, so a decoder accepting version 4 passed.

- `f0-hot-v2-strict` (changed, `f0/codec.rs`): refuses codec versions 0, 1, 2, 4 and 0xFF, each S-02 (C8O-17: restores a version above the current one, 3).
- Fixture `f0/state.rs::hot` (changed): `caps` is now a fresh full session's capability state, taken from the stored record of a session `establish_full` made (`fresh_counters`), instead of `Default::default()` (C8O-20, ruled fail closed: a stored own generation 0 is impossible and does not decode, so the fixture may not need it). The oracle still does not pin the field's members; unit `c8-impossible-capability-state-does-not-decode` pins the 28 bytes and the strictness.

No other F0 unit changes; the checklist (47 units) is unchanged. Checked by compiling only: against today's code `--test f0` still fails to compile only on the `caps` field (`SessionCounters` has none yet); the round-2 prototype no longer exists, so nothing was run against one.

**Hash note.** Regenerating `oracle.sha256` also re-hashes `conformance/Cargo.toml`, which was already stale on the base (`origin/pqp/u5-base`): the U6 build (`56e5b1c`, "build(c9): the persistent outbox, crate cairn-delivery (U6, R7-C9)") added the `cairn-delivery` dependency after the F0 freeze without re-hashing, so `shasum -c` failed on that one entry before this round. This round does not change the file; the controller records the re-hash with the R7-C9 change as its reason.

**Re-freeze: `ORACLE_f0` = `336f4c4`** (`336f4c4efcc426f0d5f53e721d448d104210b1aa`, on `pqp/u5-round3`). Reason: R7-C8 (proposed), round 3. It supersedes `fca4fd9`. `oracle.sha256` covers the same 23 paths and checks clean.

## Build: R7-C8 (2026-11-27, branch `pqp/c8-build`, by the U5 build session)

The U5 build changes three F0 oracle files that are also build sources: `crates/cairn-core/src/lib.rs` (the `caps` module and its exports), `crates/cairn-core/src/error.rs` (`CoreError::Capability` and `CapsFailure`) and `crates/cairn-core/src/session/state.rs` (the capability state in `SessionCounters`). As the brief allows, only these three entries of `oracle.sha256` were re-hashed; no F0 test file and no other entry changed. `shasum -a 256 -c stages/02_build/loop/f0/oracle.sha256` checks clean, and `--test f0` passes 47 of 47.

## Hash note: S1-U1 (2026-11-28, recorded by the controller)

The S1-U1 oracle session added two path dependencies to `conformance/Cargo.toml` (`cairn-mailbox`, `cairn-relay`; commit `b22e5ba`) so that the `s1` target can name the new crates. That file is in F0's oracle list, and the session did not re-hash it, so `shasum -c` failed on this one entry on the `pqp/s1-u1-oracle` and `pqp/s1-u1-build` branches. The entry is re-hashed here (`90f2b998...d707f`). No F0 test file changed and no other entry moved; the manifest change adds dependencies and removes nothing. This is the second time a new crate's manifest line has staled this entry (the first was the U6 build, noted above): a manifest shared by every milestone does not belong in one milestone's frozen list, and it should move to a list of its own at the next F0 re-freeze.

## R7-C11 build (2026-11-28, branch `pqp/inbox-build`, by the inbox build session)

The inbox build (unit I-U1, ruling R7-C11) adds `CoreError::InboxConfig` (H-04) to `crates/cairn-core/src/error.rs`, one of the three build sources in F0's list. As the brief allows, only that entry of `oracle.sha256` was re-hashed; `crates/cairn-core/src/lib.rs` and `crates/cairn-core/src/session/state.rs` are unchanged (the held body lives in `Session` and in the new `session/inbox.rs`, not in `SessionState`), and no F0 test file changed. The F0 unit meanings are untouched: the codec, its version byte (3), `decode_state`, `decode_hot` and `hot_bound()` are not changed (the 0x83 wrapper is split in `session/load.rs` before `decode_state`), so `f0-hot-v2-strict` still refuses versions 0, 1, 2, 4 and 0xFF and `f0-hot-bound-fullest` still checks the fullest version-3 record (10,317 bytes) against `hot_bound()`. `shasum -a 256 -c stages/02_build/loop/f0/oracle.sha256` checks clean, and `cargo test --manifest-path conformance/Cargo.toml --locked --test f0` passes 47 of 47.

## M5-WIRE: the version-3 cold record (2026-11-30, branch `pqp/m5-wire`; AI-written, no human review)

Under the lead's ruling of 2026-11-30 (`stages/00_design/output/decisions.md`; the owner's council delegation and the standing grant of 2026-11-22), M5-WIRE moved the cold record to version 3, whose rekey part is the C1a record of draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §6 (SHA-256 `726d273b...0062` at `5639de0`). Six units changed, listed with reasons in `retirements.md` ("M5-WIRE"): one retired with named replacements, two renamed (`f0-cold-v3-round-trip`, `f0-cold-v3-strict`), three rewritten for the C1a rules, one added (`f0-cold-v2-record-is-s02`). The unit count stays 47. The fullest cold record is now 1,659 bytes: 98 + 137 (ratchet) + 83 (two queued keys) + 3 + 154 + 1,184 (ek in EkReceived). `oracle_files.txt` adds `crates/cairn-core/src/rekey/mod.rs`, `crates/cairn-core/src/rekey/record.rs` and the draft, which the fixture reads; every entry is re-hashed, the stale `crates/cairn-core/Cargo.toml` entry included. `cargo test --manifest-path conformance/Cargo.toml --locked --test f0` passes 47 of 47.

