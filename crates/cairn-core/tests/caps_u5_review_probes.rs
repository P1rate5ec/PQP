//! U5 slice review (`stages/03_verify/output/c8_build_review.md`, task 6):
//! probes of ruling R7-C8 at the node. Written by the reviewer; a passing
//! probe is kept as a regression test.
#![forbid(unsafe_code)]

mod node_support;

use cairn_core::node::InstallStatus;
use cairn_core::{CapsFailure, CoreError, Role};
use node_support::{boot, fp, frames, medium, seed};

const BASE_MS: u64 = 60_000;

/// C8O-23 (draft §7.8.5 "Exchange gate", last sentence): a send refused by
/// K-09 makes the owed statement due at most once per *base* resend interval
/// (60000 ms), whatever the resend interval has doubled to. Oracle unit
/// `c8-gated-send-makes-statement-due` runs before any doubling, where the
/// base and the current interval are equal, so its last step is met by the
/// timer alone. Here the interval has doubled to 240000 ms first.
#[test]
fn a_gated_send_uses_the_base_interval_after_the_resends_doubled() {
    let (mut i, _) = boot(medium(), 5_000);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    // The hello left with the install; then the statement at the first tick
    // and two timer resends: 60 s, then 120 s.
    let first = frames(&i.tick(1));
    assert_eq!(first.len(), 1, "the first statement: {first:?}");
    assert_eq!(frames(&i.tick(1 + BASE_MS)).len(), 1, "resend 1");
    assert_eq!(frames(&i.tick(1 + 3 * BASE_MS)).len(), 1, "resend 2");
    // The interval is now 240 s: nothing at 3 min + 60 s.
    assert!(
        frames(&i.tick(1 + 4 * BASE_MS)).is_empty(),
        "premise: doubled"
    );

    let gated = |i: &mut node_support::N| {
        assert_eq!(
            i.send(&fp(2), b"x"),
            Err(CoreError::Capability(CapsFailure::K09))
        );
    };
    let t0 = 1 + 4 * BASE_MS + 10;
    gated(&mut i);
    assert_eq!(frames(&i.tick(t0)).len(), 1, "K-09 makes it due now");
    // One base interval after the last gated due, well inside 240 s.
    let t1 = t0 + BASE_MS;
    let _ = i.tick(t1 - 1);
    gated(&mut i);
    assert_eq!(
        frames(&i.tick(t1)).len(),
        1,
        "one base interval later a refused send makes it due again, \
         though the doubled interval has not passed"
    );
}

/// R's statement, generation 1, acknowledging `ack`, `wants_ack` clear,
/// sealed under R's first message entry of the pairing `fp(1)`, `fp(2)` (as
/// `node_support::forged_statement`, with the acknowledgement chosen).
fn forged_from_r(ack: u32) -> Vec<u8> {
    use cairn_core::caps::{encode_statement, Capabilities, Statement, APP_CAPS};
    let (mut twin, _) = boot(medium(), 77_000);
    twin.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    let mut rng = cairn_primitives::CheckedEntropy::new(node_support::SeqEntropy { next: 78_000 });
    let store = cairn_store::Store::boot(twin.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let (entry, _) = state.hot.send.next_entry().unwrap();
    let statement = Statement {
        version: 1,
        wants_ack: false,
        generation: 1,
        ack_generation: ack,
        caps: Capabilities::of(&cairn_core::MESHTASTIC),
    };
    let mut body = vec![APP_CAPS];
    body.extend_from_slice(&encode_statement(&statement));
    cairn_core::seal_frame(entry, &cairn_core::Plain::Data { body }).unwrap()
}

/// K-08 (draft §7.8.5 "Accepting" step 2): an acknowledgement of 2^32 - 1
/// changes neither the own generation nor `acked`. Oracle unit
/// `c8-acknowledged-rollback-moves-own-generation` checks only that nothing
/// new is stated, so a build that raised `acked` to 2^32 - 1 in step 4 passes
/// it, and then stores `acked` above the own generation, which the next load
/// refuses as S-02 (`c8-impossible-capability-state-does-not-decode`): the
/// session would be lost. Here the state and a reboot are checked.
#[test]
fn a_k08_acknowledgement_leaves_acked_alone_and_the_session_loads() {
    let (mut i, _) = boot(medium(), 5_000);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    assert_eq!(frames(&i.tick(1)).len(), 1, "I's statement");
    let out = node_support::feed(&mut i, &[forged_from_r(u32::MAX)]);
    assert!(
        node_support::statuses(&out).contains(&(
            Some(fp(2)),
            cairn_core::node::Status::Capability(CapsFailure::K08)
        )),
        "K-08 shown: {out:?}"
    );
    let caps = i.capabilities(&fp(2)).expect("loaded");
    assert_eq!(
        (caps.own_generation, caps.acked),
        (1, 0),
        "K-08 changes neither"
    );
    assert!(caps.peer.is_some(), "the statement's fields are taken");
    let (i, _) = node_support::reboot(i, 6_000);
    let caps = i
        .capabilities(&fp(2))
        .expect("the session still loads after K-08");
    // D-BOOT: a boot after a sealed statement states generation + 1.
    assert_eq!((caps.own_generation, caps.acked), (2, 0));
}

/// K-08 at load (draft §7.8.5 "Change"): a session whose own generation is
/// 2^32 - 1, loaded with a profile whose statement differs, states nothing
/// new: K-08 is shown, and the own generation and fields stay as stored, so
/// generation 2^32 - 1 is never stated with other fields. No oracle unit
/// loads a changed profile at that generation; a build that restated the
/// same generation with the new fields passes them all.
#[test]
fn a_profile_change_at_the_last_generation_is_k08_and_keeps_the_fields() {
    let (mut i, _) = boot(medium(), 5_000);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    let mut rng = cairn_primitives::CheckedEntropy::new(node_support::SeqEntropy { next: 79_000 });
    let mut store = cairn_store::Store::boot(i.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let stored = state.hot.counters.caps.own;
    assert_eq!(
        stored,
        cairn_core::Capabilities::of(&cairn_core::MESHTASTIC)
    );
    state.hot.counters.caps.own_generation = u32::MAX;
    let (hot, cold) = cairn_core::codec::encode_state(&state).unwrap();
    store
        .commit_session::<node_support::SeqEntropy>(0, &hot, Some(&cold), None)
        .unwrap();
    let mut config = node_support::config();
    config.profile = cairn_core::MESHCORE;
    let (i, out) = node_support::N::boot(
        store.into_medium(),
        node_support::SeqEntropy { next: 80_000 },
        config,
    )
    .unwrap();
    assert!(
        node_support::statuses(&out).contains(&(
            Some(fp(2)),
            cairn_core::node::Status::Capability(CapsFailure::K08)
        )),
        "K-08 shown at load: {out:?}"
    );
    let caps = i.capabilities(&fp(2)).expect("loaded");
    assert_eq!(
        caps.own_generation,
        u32::MAX,
        "no generation after the last"
    );
    assert_eq!(caps.own, stored, "the stored fields are kept, not restated");
}

/// Ruling R7-C8 item 11 (draft §7.8.7, C8O-20): a full session's stored
/// capability state with own generation 0 is S-02. The 28 bytes all zero
/// (the legacy "no state" value, the F0 fixture's old `Default`) pass the
/// field decoder, which a legacy session needs; only the codec's cross-check
/// refuses them for a full session. Oracle unit
/// `c8-impossible-capability-state-does-not-decode` patches the own
/// generation alone (own fields left set), which the field decoder already
/// refuses, so removing the cross-check passes every unit.
#[test]
fn a_full_session_with_the_all_zero_capability_state_does_not_decode() {
    let (mut i, _) = boot(medium(), 5_000);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    let mut rng = cairn_primitives::CheckedEntropy::new(node_support::SeqEntropy { next: 81_000 });
    let store = cairn_store::Store::boot(i.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    state.hot.counters.caps = cairn_core::CapsState::default();
    let (hot, cold) = cairn_core::codec::encode_state(&state).unwrap();
    assert_eq!(
        cairn_core::codec::decode_state(&hot, &cold).map(drop),
        Err(CoreError::Reject(cairn_core::FailureId::S02)),
        "a full session with no capability state is S-02"
    );
}
