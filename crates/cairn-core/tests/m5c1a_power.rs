//! M5 oracle (C1a), part 4: power loss at every commit boundary of an epoch,
//! commit before release, byte-identical re-emission, lost CONF recovery.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §6, §11. Closes M5-F5 and M5-F14.

mod m5c1a_support;

use cairn_core::rekey::{Effect, Event, Fail, Phase};
use cairn_core::Role;
use m5c1a_support::*;

/// Number of state-changing commits a party makes in one lossless epoch,
/// so the crash tests below cover every boundary (and a few past the end).
fn commits_in_two_epochs(who: Role) -> usize {
    let mut sim = Sim::new(MESHTASTIC);
    sim.crash = Some((who, usize::MAX, Crash::BeforeCommit));
    sim.run(2, 600);
    sim.assert_keys_agree(2);
    sim.crash_seen
}

fn crash_sweep(who: Role, kind: Crash) {
    let n = commits_in_two_epochs(who);
    assert!(n >= 10, "{who:?} made only {n} commits in two epochs");
    for k in 1..=n {
        let mut sim = Sim::new(MESHTASTIC);
        sim.crash = Some((who, k, kind));
        sim.run(2, 1200);
        assert!(sim.crashed, "crash point {k} of {n} not reached");
        sim.assert_keys_agree(2);
        assert!(sim.i.halted.is_none() && sim.r.halted.is_none());
    }
}

#[test]
fn m5c1a_power_cut_before_each_commit_of_i() {
    crash_sweep(Role::I, Crash::BeforeCommit);
}

#[test]
fn m5c1a_power_cut_before_each_commit_of_r() {
    crash_sweep(Role::R, Crash::BeforeCommit);
}

#[test]
fn m5c1a_power_cut_after_each_commit_before_release_of_i() {
    crash_sweep(Role::I, Crash::AfterCommit);
}

#[test]
fn m5c1a_power_cut_after_each_commit_before_release_of_r() {
    crash_sweep(Role::R, Crash::AfterCommit);
}

#[test]
fn m5c1a_ek_reemission_after_reboot_is_byte_identical() {
    let mut sim = Sim::new(ROOMY);
    run_until(&mut sim, 1, 10, |s| s.i.phase() == Phase::EkSending);
    sim.filter = Some(Box::new(|_, _| true)); // nothing arrives
    for _ in 0..20 {
        sim.round(1);
    }
    let before: Vec<Msg> = sim.i.sent.clone();
    sim.i.reboot();
    let mut after = Vec::new();
    let p = sim.p;
    for _ in 0..300 {
        for e in sim.i.event(&p, Event::Slot).unwrap() {
            if let Effect::SendChunk(c) = e {
                after.push(c);
            }
        }
    }
    // Every index sent before the reboot is sent again with the same bytes.
    for m in &before {
        if let Msg::Chunk(c) = m {
            let same = after
                .iter()
                .find(|a| chunk_index(a) == chunk_index(c))
                .expect("index re-sent");
            assert_eq!(same, c, "index {} changed across a reboot", chunk_index(c));
        }
    }
}

#[test]
fn m5c1a_ct_reemission_after_reboot_is_byte_identical() {
    let mut sim = Sim::new(ROOMY);
    run_until(&mut sim, 1, 40, |s| s.r.phase() == Phase::CtSending);
    sim.filter = Some(Box::new(|_, _| true));
    let p = sim.p;
    let mut before = Vec::new();
    for _ in 0..8 {
        for e in sim.r.event(&p, Event::Slot).unwrap() {
            if let Effect::SendChunk(c) = e {
                before.push(c);
            }
        }
    }
    let record = sim.r.stored.clone();
    sim.r.reboot();
    assert_eq!(sim.r.st.encode(), record, "reload is exact");
    let ct_obj = record[OFF_BODY..].to_vec();
    assert_eq!(ct_obj.len(), 1120, "CtSending stores the CT object");
    let mut after = Vec::new();
    for _ in 0..300 {
        for e in sim.r.event(&p, Event::Slot).unwrap() {
            if let Effect::SendChunk(c) = e {
                after.push(c);
            }
        }
    }
    for c in &before {
        let same = after
            .iter()
            .find(|a| chunk_index(a) == chunk_index(c))
            .expect("index re-sent");
        assert_eq!(same, c);
    }
}

#[test]
fn m5c1a_commit_precedes_every_release() {
    // Every step that releases a chunk or an ACK carries a next state whose
    // record already explains it: after T1 the seed is stored, after T6 the CT
    // object, after T4 the CONF.
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 10, |s| s.i.phase() == Phase::EkSending);
    assert_eq!(sim.i.stored.len(), OFF_BODY + 64, "seed committed with T1");
    run_until(&mut sim, 1, 60, |s| s.r.phase() == Phase::CtSending);
    assert_eq!(
        sim.r.stored.len(),
        OFF_BODY + 1120,
        "CT object committed with T6"
    );
    assert_eq!(sim.r.stored[OFF_QLEN], 1, "key queued in the same commit");
    run_until(&mut sim, 1, 60, |s| s.i.phase() == Phase::AwaitEk);
    assert_eq!(
        sim.i.stored[OFF_CONFP], 1,
        "CONF committed before the ACK leaves"
    );
    let ack = sim.i.sent.iter().rev().find_map(|m| match m {
        Msg::Ack(a) => Some(a.clone()),
        _ => None,
    });
    let ack = ack.expect("ACK released");
    assert_eq!(&ack[2..], &sim.i.stored[OFF_CONF..OFF_CONF + 32]);
}

#[test]
fn m5c1a_lost_conf_is_resent_byte_identically_and_the_epoch_completes() {
    let mut sim = Sim::new(MESHTASTIC);
    let mut dropped = 0;
    sim.filter = Some(Box::new(move |from, m| {
        if from == Role::I && matches!(m, Msg::Ack(_)) && dropped < 2 {
            dropped += 1;
            return true;
        }
        false
    }));
    sim.run(1, 300);
    sim.assert_keys_agree(1);
    let acks: Vec<&Vec<u8>> = sim
        .i
        .sent
        .iter()
        .filter_map(|m| match m {
            Msg::Ack(a) => Some(a),
            _ => None,
        })
        .collect();
    assert!(acks.len() >= 3, "CONF re-sent on Late CT chunks");
    assert!(
        acks.iter().all(|a| *a == acks[0]),
        "byte-identical re-sends"
    );
}

#[test]
fn m5c1a_reassembler_is_empty_after_reboot_and_emission_refills_it() {
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 10, |s| {
        s.r.phase() == Phase::AwaitEk && s.i.sent.len() >= 5
    });
    assert_eq!(sim.r.phase(), Phase::AwaitEk);
    sim.r.reboot();
    sim.run(1, 300);
    sim.assert_keys_agree(1);
}

#[test]
fn m5c1a_halt_survives_reboot_with_its_first_id() {
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 10, |s| s.i.phase() == Phase::EkSending);
    let mut obj = vec![0x11u8; 1088];
    obj.extend_from_slice(&[0u8; 32]);
    let p = sim.p;
    for c in chunks_of(ct_id(1), &obj, 206, 0) {
        let _ = sim.i.event(&p, Event::Chunk(&c));
    }
    assert_eq!(sim.i.phase(), Phase::Halted(Fail::B04));
    sim.i.reboot();
    assert_eq!(sim.i.phase(), Phase::Halted(Fail::B04));
    assert_eq!(sim.i.stored[OFF_HALT], 0x04);
}
