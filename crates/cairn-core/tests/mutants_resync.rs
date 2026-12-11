//! Tests that kill the mutants `make mutants GROUP=resync` found surviving in
//! the §7.6 resync machine (unit "B", 2026-12-11). AI-written, no human review.
//! The machine's functions are pure, so each test calls them directly. The
//! constants come from `ResyncParams::spec()` and `cairn_core::chain`, which
//! the conformance package checks against `docs/spec/cairn-wire-v0.3.md`
//! (SHA-256 `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`);
//! the reply times 0, 60, 180, 420, 900 and 1,860 s and the one-hour gap are
//! copied from its §7.6 reply rule (f).

use cairn_core::chain::MAX_BLOCK;
use cairn_core::error::{CoreError, FailureId};
use cairn_core::frame::ResyncFields;
use cairn_core::resync::{
    block_to_announce, decide, fresh_block, is_capped, message_sealed, on_message_frame,
    on_peer_ack, on_resync, resync_entry, DecisionPoint, LastResync, RecvResync, ReplyLimiter,
    Report, ResyncDecision, ResyncParams, ResyncReceipt, ResyncRule, RuleSet, SendResync,
    SendResyncRam, SendView, WindowHit, WindowTags, RESYNC_FRAME_LEN,
};
use cairn_primitives::SecretBytes;

fn bit(r: ResyncRule) -> u8 {
    1u8 << (r as u8)
}

fn view(block: u32, index: u32, entered: bool) -> SendView {
    SendView {
        epoch: 3,
        block,
        index,
        entered,
        lease: 0,
    }
}

fn last(ack_block: u32, capped: bool) -> LastResync {
    LastResync {
        frame: [0u8; RESYNC_FRAME_LEN],
        ack_epoch: 2,
        ack_block,
        capped,
    }
}

fn st(announced: u32, f: Option<LastResync>, sealed_since: bool, acked: u32) -> SendResync {
    SendResync {
        announced,
        last: f,
        sealed_since,
        acked,
    }
}

fn report(ack_block: u32) -> Report {
    Report {
        ack_epoch: 2,
        ack_block,
    }
}

fn run(v: SendView, s: &SendResync, rep: Report, owed: u8, at: DecisionPoint) -> ResyncDecision {
    let p = ResyncParams::spec();
    decide(&p, &v, s, &SendResyncRam::default(), rep, RuleSet(owed), at)
}

fn fresh_at(d: ResyncDecision) -> u32 {
    match d {
        ResyncDecision::Fresh { block, .. } => block,
        other => panic!("expected Fresh, got {other:?}"),
    }
}

// ---- resync.rs: block_to_announce ---------------------------------------------

#[test]
fn mut_resync_block_to_announce() {
    assert_eq!(block_to_announce(0, true), 1);
    assert_eq!(block_to_announce(0, false), 1);
    assert_eq!(block_to_announce(5, true), 5);
    assert_eq!(block_to_announce(5, false), 6);
    assert_eq!(block_to_announce(u32::MAX, false), u32::MAX);
}

// ---- sender.rs: ReplyLimiter (next_gap, allow, reset) -------------------------

#[test]
fn mut_resync_reply_limiter_follows_the_first_hour_schedule() {
    let mut l = ReplyLimiter::new();
    let s = 1_000u64;
    for t in [0u64, 60, 180, 420, 900, 1_860, 1_860 + 3_600, 1_860 + 7_200] {
        if t > 0 {
            assert!(!l.allow(s * t - 1), "{t} s minus 1 ms");
        }
        assert!(l.allow(s * t), "{t} s");
    }
}

#[test]
fn mut_resync_reply_limiter_measures_again_after_a_backward_step() {
    let mut l = ReplyLimiter::new();
    assert!(l.allow(100_000));
    assert!(!l.allow(10_000), "backward step");
    assert!(l.allow(70_000), "60 s after the new reference");
}

#[test]
fn mut_resync_reply_limiter_reset_restarts_at_the_first_reply() {
    let mut l = ReplyLimiter::new();
    assert!(l.allow(0));
    assert!(l.allow(60_000));
    l.reset();
    assert!(l.allow(60_001), "first reply after reset");
    assert!(!l.allow(120_000));
    assert!(l.allow(120_001), "60 s gap again");
}

// ---- sender.rs: ResyncParams::scaled -------------------------------------------

#[test]
fn mut_resync_scaled_accepts_exactly_the_listed_constraints() {
    // (entries_per_block, cap, headroom_top, stale, behind, max_block)
    let base = (1u32, 4u32, 6u32, 3u32, 1u32, 7u32);
    let ok = |t: (u32, u32, u32, u32, u32, u32)| ResyncParams::scaled(t.0, t.1, t.2, t.3, t.4, t.5);
    let p = ok(base).expect("every bound at its edge");
    assert_eq!((p.cap, p.headroom_top, p.window, p.max_block), (4, 6, 7, 7));
    assert!(ok((1, 4, 6, 3, 1, MAX_BLOCK)).is_ok());
    let refused = [
        (0, 4, 6, 3, 1, 7),             // entries_per_block >= 1
        (1, 3, 6, 2, 1, 7),             // cap >= 4
        (1, 4, 6, 2, 1, 7),             // stale >= 3
        (1, 5, 7, 5, 1, 8),             // stale < cap
        (1, 4, 5, 3, 1, 7),             // cap + 2 <= headroom_top
        (1, 4, 6, 3, 0, 7),             // behind >= 1
        (1, 4, 6, 3, 1, 6),             // max_block > headroom_top
        (1, 4, 6, 3, 1, MAX_BLOCK + 1), // max_block <= 2^19
    ];
    for t in refused {
        assert_eq!(ok(t), Err(CoreError::Reject(FailureId::S02)), "{t:?}");
    }
}

// ---- sender.rs: next_entry, current, fresh_block ------------------------------

#[test]
fn mut_resync_is_capped_reads_the_next_entry() {
    let p = ResyncParams::spec();
    let s = st(0, None, false, 0);
    // (239, 5) is mid-block: not capped. (239, 32) is entry (240, 0): capped.
    assert!(!is_capped(&p, &view(239, 5, true), &s));
    assert!(is_capped(&p, &view(239, 32, true), &s));
}

#[test]
fn mut_resync_fresh_block_rules() {
    let p = ResyncParams::spec();
    let f = Some(last(1, false));
    // Mid-block: the next block.
    assert_eq!(
        fresh_block(&p, &view(10, 3, true), &st(0, None, false, 0)),
        Some(11)
    );
    // At an announced block start with F current: the next block.
    assert_eq!(
        fresh_block(&p, &view(10, 0, true), &st(10, f, false, 0)),
        Some(11)
    );
    // F not current (a message sealed since, or no F): nothing at or below a.
    assert_eq!(
        fresh_block(&p, &view(10, 0, true), &st(10, f, true, 0)),
        None
    );
    assert_eq!(
        fresh_block(&p, &view(10, 0, true), &st(10, None, false, 0)),
        None
    );
    // A block start past a: that block.
    assert_eq!(
        fresh_block(&p, &view(12, 0, true), &st(10, f, false, 0)),
        Some(12)
    );
    // Never 2^19.
    assert_eq!(
        fresh_block(&p, &view(MAX_BLOCK, 0, true), &st(0, None, false, 0)),
        None
    );
}

// ---- sender.rs: decide (G6 to G9) and fresh ------------------------------------

#[test]
fn mut_resync_quiet_block_is_not_evaluated_at_block_0() {
    let q = bit(ResyncRule::QuietBlock);
    let s = st(0, None, false, 0);
    let d = run(
        view(0, 0, false),
        &s,
        report(1),
        q,
        DecisionPoint::BlockStart,
    );
    assert_eq!(d, ResyncDecision::Nothing);
    let d = run(
        view(3, 0, true),
        &s,
        report(1),
        q,
        DecisionPoint::BlockStart,
    );
    assert_eq!(fresh_at(d), 3);
}

#[test]
fn mut_resync_fresh_or_retransmit_when_no_block_is_left() {
    let q = bit(ResyncRule::QuietBlock);
    // No fresh block (10 <= a), F not current: nothing.
    let s = st(10, Some(last(1, false)), true, 0);
    let d = run(
        view(10, 0, true),
        &s,
        report(1),
        q,
        DecisionPoint::BlockStart,
    );
    assert_eq!(d, ResyncDecision::Nothing);
    // No fresh block (2^19 reached), F current: F again.
    let s = st(5, Some(last(1, false)), false, MAX_BLOCK - 1);
    let d = run(
        view(MAX_BLOCK - 1, 32, true),
        &s,
        report(1),
        q,
        DecisionPoint::BlockStart,
    );
    assert_eq!(d, ResyncDecision::Retransmit);
}

#[test]
fn mut_resync_becoming_capped_sends_rule_e_with_the_owed_rules() {
    let boot = bit(ResyncRule::Boot);
    let capped = bit(ResyncRule::Capped);
    let s = st(0, None, false, 0);
    for owed in [boot, boot | capped] {
        match run(
            view(240, 0, true),
            &s,
            report(1),
            owed,
            DecisionPoint::BlockStart,
        ) {
            ResyncDecision::Fresh {
                block,
                capped: flag,
                rules,
                ..
            } => {
                assert_eq!(block, 240);
                assert!(flag);
                assert_eq!(rules, RuleSet(boot | capped));
            }
            other => panic!("{other:?}"),
        }
    }
    // F stored but a message sealed since: not a capped announcement, so rule (e).
    let s = st(239, Some(last(1, true)), true, 0);
    match run(
        view(240, 0, true),
        &s,
        report(1),
        boot,
        DecisionPoint::BlockStart,
    ) {
        ResyncDecision::Fresh { rules, .. } => assert_eq!(rules, RuleSet(boot | capped)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn mut_resync_capped_sender_g7() {
    let stale = bit(ResyncRule::ReportStale);
    let boot = bit(ResyncRule::Boot);
    // Capped at (240, 0) with a capped announcement at 240 (F current, flagged).
    let s = st(240, Some(last(1, true)), false, 0);
    let v = view(240, 0, true);
    // Rule (c), news, room (241 <= 0 + 255): fresh at 241, flagged.
    match run(v, &s, report(9), stale, DecisionPoint::BlockStart) {
        ResyncDecision::Fresh { block, capped, .. } => {
            assert_eq!(block, 241);
            assert!(capped);
        }
        other => panic!("{other:?}"),
    }
    // Same report as F: no news, so F again.
    assert_eq!(
        run(v, &s, report(1), stale, DecisionPoint::BlockStart),
        ResyncDecision::Retransmit
    );
    // Not rule (c) or (f): F again while anything is owed.
    assert_eq!(
        run(v, &s, report(9), boot, DecisionPoint::BlockStart),
        ResyncDecision::Retransmit
    );
    // Nothing owed: F at a poll, nothing at a block start.
    assert_eq!(
        run(v, &s, report(9), 0, DecisionPoint::Poll),
        ResyncDecision::Retransmit
    );
    assert_eq!(
        run(v, &s, report(9), 0, DecisionPoint::BlockStart),
        ResyncDecision::Nothing
    );
    // No room: a at 255, the next fresh block 256 > A + 255.
    let s = st(255, Some(last(1, true)), false, 0);
    let d = run(
        view(255, 0, true),
        &s,
        report(9),
        stale,
        DecisionPoint::BlockStart,
    );
    assert_eq!(d, ResyncDecision::Retransmit);
}

#[test]
fn mut_resync_uncapped_fresh_is_unflagged() {
    let d = run(
        view(3, 0, true),
        &st(0, None, false, 0),
        report(1),
        bit(ResyncRule::Boot),
        DecisionPoint::Load,
    );
    match d {
        ResyncDecision::Fresh { block, capped, .. } => {
            assert_eq!(block, 3);
            assert!(!capped);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn mut_resync_reply_rule_g9() {
    let reply = bit(ResyncRule::Reply);
    let v = view(10, 3, true);
    // F current, same report, unflagged: F byte-identical.
    let s = st(10, Some(last(4, false)), false, 0);
    assert_eq!(
        run(v, &s, report(4), reply, DecisionPoint::Reply),
        ResyncDecision::Retransmit
    );
    // A different report: fresh.
    assert_eq!(
        fresh_at(run(v, &s, report(5), reply, DecisionPoint::Reply)),
        11
    );
    // F not current: fresh.
    let s2 = st(10, Some(last(4, false)), true, 0);
    assert_eq!(
        fresh_at(run(v, &s2, report(4), reply, DecisionPoint::Reply)),
        11
    );
    // F flagged: fresh.
    let s3 = st(10, Some(last(4, true)), false, 0);
    assert_eq!(
        fresh_at(run(v, &s3, report(4), reply, DecisionPoint::Reply)),
        11
    );
}

#[test]
fn mut_resync_rule_g_alone_waits_for_a_block_start() {
    let g = bit(ResyncRule::PeerBehind);
    // At (a, 0) with F current: F again.
    let s = st(10, Some(last(4, false)), false, 0);
    assert_eq!(
        run(view(10, 0, true), &s, report(4), g, DecisionPoint::Poll),
        ResyncDecision::Retransmit
    );
    // At (a, 0) with F not current, at a poll: nothing yet.
    let s = st(10, Some(last(4, false)), true, 0);
    assert_eq!(
        run(view(10, 0, true), &s, report(4), g, DecisionPoint::Poll),
        ResyncDecision::Nothing
    );
    // Past a with F current, at a poll: nothing yet; at a block start: fresh.
    let s = st(10, Some(last(4, false)), false, 0);
    assert_eq!(
        run(view(12, 0, true), &s, report(4), g, DecisionPoint::Poll),
        ResyncDecision::Nothing
    );
    assert_eq!(
        fresh_at(run(
            view(12, 0, true),
            &s,
            report(4),
            g,
            DecisionPoint::BlockStart
        )),
        12
    );
}

// ---- sender.rs: message_sealed, on_peer_ack ------------------------------------

#[test]
fn mut_resync_message_sealed_sets_m() {
    let s = st(10, Some(last(4, false)), false, 7);
    let m = message_sealed(&s);
    assert!(m.sealed_since);
    assert_eq!((m.announced, m.acked, m.last), (10, 7, s.last));
}

#[test]
fn mut_resync_a_report_at_2_pow_19_never_raises_a() {
    let s = st(0, None, false, 5);
    let r = |b| Report {
        ack_epoch: 3,
        ack_block: b,
    };
    assert_eq!(on_peer_ack(&s, r(MAX_BLOCK), 3).acked, 5);
    assert_eq!(on_peer_ack(&s, r(MAX_BLOCK - 1), 3).acked, MAX_BLOCK - 1);
    assert_eq!(on_peer_ack(&s, r(9), 2).acked, 5, "another epoch");
}

// ---- receiver.rs: WindowTags::build ---------------------------------------------

fn small() -> ResyncParams {
    // window = headroom_top + 1 = 7, max_block 1000.
    ResyncParams::scaled(1, 4, 6, 3, 1, 1000).unwrap()
}

#[test]
fn mut_resync_window_holds_w_to_b_plus_window_and_k_below_w() {
    let p = small();
    let rsk = SecretBytes::new([0x31; 32]);
    let rs = |opened, kept| RecvResync { opened, kept };
    // b = 10, no r, no k: blocks 10 to 17.
    let w = WindowTags::build(&p, &rsk, 10, &rs(0, 0)).unwrap();
    assert_eq!((w.len(), w.expands(), w.is_empty()), (8, 8, false));
    // k = 5, below w: one more tag, found as Kept(5).
    let w = WindowTags::build(&p, &rsk, 10, &rs(0, 5)).unwrap();
    assert_eq!((w.len(), w.expands()), (9, 9));
    let tag = resync_entry(&rsk, 5).tag();
    assert!(w.lookup(tag).any(|h| h == WindowHit::Kept(5)));
    // k inside the fresh range (12) or at w (10): not added twice.
    assert_eq!(
        WindowTags::build(&p, &rsk, 10, &rs(0, 12)).unwrap().len(),
        8
    );
    assert_eq!(
        WindowTags::build(&p, &rsk, 10, &rs(0, 10)).unwrap().len(),
        8
    );
    // k at max_block is never derived; b past max_block leaves no fresh block.
    let w = WindowTags::build(&p, &rsk, 1001, &rs(0, 1000)).unwrap();
    assert_eq!((w.len(), w.expands(), w.is_empty()), (0, 0, true));
}

// ---- receiver.rs: on_resync ------------------------------------------------------

fn fields(epoch: u32, block: u32, ack_block: u32) -> ResyncFields {
    ResyncFields {
        epoch,
        block,
        ack_epoch: 2,
        ack_block,
        capped: false,
    }
}

#[test]
fn mut_resync_on_resync_checks_each_field() {
    let p = ResyncParams::spec();
    let s = RecvResync { opened: 0, kept: 0 };
    let hit = WindowHit::Fresh(20);
    assert!(
        on_resync(&p, &s, 4, 10, hit, &fields(4, 20, 1)).is_ok(),
        "control"
    );
    for f in [fields(5, 20, 1), fields(4, 21, 1), fields(4, 20, MAX_BLOCK)] {
        assert_eq!(
            on_resync(&p, &s, 4, 10, hit, &f).err(),
            Some(FailureId::M07),
            "{f:?}"
        );
    }
    let top = WindowHit::Fresh(MAX_BLOCK);
    let f = fields(4, MAX_BLOCK, 1);
    assert_eq!(
        on_resync(&p, &s, 4, MAX_BLOCK - 10, top, &f).err(),
        Some(FailureId::M07)
    );
}

#[test]
fn mut_resync_on_resync_kept_must_be_k() {
    let p = ResyncParams::spec();
    let s = RecvResync { opened: 5, kept: 5 };
    let ok = on_resync(&p, &s, 4, 10, WindowHit::Kept(5), &fields(4, 5, 1));
    assert_eq!(ok, Ok((s, ResyncReceipt::ReopenedKept)));
    let bad = on_resync(&p, &s, 4, 10, WindowHit::Kept(7), &fields(4, 7, 1));
    assert_eq!(bad.err(), Some(FailureId::M07));
}

#[test]
fn mut_resync_on_resync_fresh_range_and_jump() {
    let p = ResyncParams::spec();
    let s = RecvResync { opened: 0, kept: 0 };
    let go = |j: u32| on_resync(&p, &s, 4, 10, WindowHit::Fresh(j), &fields(4, j, 1));
    assert_eq!(go(5).err(), Some(FailureId::M07), "below w");
    assert_eq!(go(10 + 257).err(), Some(FailureId::M07), "past b + 256");
    let top = go(10 + 256).expect("b + 256 is in the window");
    assert_eq!(top.1, ResyncReceipt::Accepted { jump_to: Some(266) });
    assert_eq!(go(11).unwrap().1, ResyncReceipt::Accepted { jump_to: None });
    assert_eq!(
        go(12).unwrap().1,
        ResyncReceipt::Accepted { jump_to: Some(12) }
    );
    assert_eq!(
        go(12).unwrap().0,
        RecvResync {
            opened: 12,
            kept: 12
        }
    );
}

// ---- receiver.rs: on_message_frame ----------------------------------------------

#[test]
fn mut_resync_message_frame_clears_k_only_from_its_block_on() {
    let s = RecvResync { opened: 9, kept: 5 };
    assert_eq!(on_message_frame(&s, 5), RecvResync { opened: 9, kept: 0 });
    assert_eq!(on_message_frame(&s, 6), RecvResync { opened: 9, kept: 0 });
    assert_eq!(on_message_frame(&s, 4), s);
    let none = RecvResync { opened: 9, kept: 0 };
    assert_eq!(on_message_frame(&none, 7), none);
}
