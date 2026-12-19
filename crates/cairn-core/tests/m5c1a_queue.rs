//! M5 oracle (C1a), part 6: the absorb queue of capacity one, ABS(e), and the
//! queued-keys confusion of the two-key Braid queue.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8 (T1, T6, T8 to T10), §9.
//! Closes M5-F9 and the council's finding 5 (ABS misread under two keys).

mod m5c1a_support;

use cairn_core::rekey::{Effect, Event, Fail, Phase};
use cairn_core::Role;
use m5c1a_support::*;

fn both_confirmed_not_absorbed() -> Sim {
    let mut sim = Sim::new(MESHTASTIC);
    sim.absorb = Absorb::Never;
    run_until(&mut sim, 1, 300, |s| {
        s.i.st.queued() == Some((1, true)) && s.r.st.queued() == Some((1, true))
    });
    sim
}

#[test]
fn m5c1a_due_waits_while_a_key_is_queued() {
    let mut sim = both_confirmed_not_absorbed();
    assert_eq!((sim.r.phase(), sim.r.st.epoch()), (Phase::Idle, 2));
    let p = sim.p;
    let draws = sim.r.rng.draws.get();
    let effects = sim.r.event(&p, Event::Due).unwrap();
    assert!(effects.is_empty(), "DUE stays pending: {effects:?}");
    assert_eq!(sim.r.phase(), Phase::Idle);
    assert_eq!(sim.r.rng.draws.get(), draws, "no KeyGen draw");
    // Absorb, then DUE starts epoch 2.
    sim.i.event(&p, Event::Propose).unwrap();
    sim.r.event(&p, Event::PeerAbsorb).unwrap();
    assert_eq!(sim.i.absorbed[0], sim.r.absorbed[0]);
    sim.r.event(&p, Event::Due).unwrap();
    assert_eq!(sim.r.phase(), Phase::EkSending);
}

#[test]
fn m5c1a_ek_receiver_does_not_encapsulate_while_a_key_is_queued() {
    let mut sim = both_confirmed_not_absorbed();
    let p = sim.p;
    // R proposes and pops; I has not yet accepted that proposal.
    sim.r.event(&p, Event::Propose).unwrap();
    assert_eq!(sim.r.st.queued(), None);
    // R starts epoch 2 and I receives the whole EK(2).
    sim.r.event(&p, Event::Due).unwrap();
    let mut chunks = Vec::new();
    for _ in 0..8 {
        for e in sim.r.event(&p, Event::Slot).unwrap() {
            if let Effect::SendChunk(c) = e {
                chunks.push(c);
            }
        }
    }
    for c in &chunks {
        let _ = sim.i.event(&p, Event::Chunk(c));
    }
    assert_eq!(sim.i.phase(), Phase::EkReceived);
    let draws = sim.i.rng.draws.get();
    let effects = sim.i.event(&p, Event::Slot).unwrap();
    assert!(
        effects.is_empty(),
        "no encapsulation with K(1) still queued"
    );
    assert_eq!(sim.i.rng.draws.get(), draws, "no draw, no allowance");
    assert_eq!(sim.i.st.queued(), Some((1, true)));
    // I accepts R's proposal, then encapsulates.
    sim.i.event(&p, Event::PeerAbsorb).unwrap();
    assert_eq!(sim.i.absorbed[0], sim.r.absorbed[0]);
    let effects = sim.i.event(&p, Event::Slot).unwrap();
    assert!(effects.iter().any(|e| matches!(e, Effect::SendChunk(_))));
    assert_eq!(sim.i.phase(), Phase::CtSending);
    assert_eq!(sim.i.st.queued(), Some((2, false)));
}

#[test]
fn m5c1a_abs_confirms_the_single_key_and_stops_ct() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.absorb = Absorb::Never;
    sim.filter = Some(Box::new(|_, m| matches!(m, Msg::Ack(_)))); // CONF lost
    run_until(&mut sim, 1, 300, |s| {
        s.i.st.queued() == Some((1, true)) && s.r.phase() == Phase::CtSending
    });
    let p = sim.p;
    sim.i.event(&p, Event::Propose).unwrap();
    let effects = sim.r.event(&p, Event::PeerAbsorb).unwrap();
    assert_eq!(sim.i.absorbed, sim.r.absorbed, "ABS(1) pops the same key");
    assert_eq!(sim.r.absorbed[0].0, 1);
    assert!(effects.contains(&Effect::EpochAdvanced { epoch: 2 }));
    assert_eq!((sim.r.phase(), sim.r.st.epoch()), (Phase::Idle, 2));
    assert!(
        sim.r.event(&p, Event::Slot).unwrap().is_empty(),
        "CT emission stopped"
    );
}

#[test]
fn m5c1a_peer_absorb_with_an_empty_queue_halts_r02() {
    let mut sim = Sim::new(MESHTASTIC);
    let p = sim.p;
    let effects = sim
        .r
        .event(&p, Event::PeerAbsorb)
        .expect("a halt is a step");
    assert!(effects.contains(&Effect::Halt(Fail::R02)));
    assert_eq!(sim.r.phase(), Phase::Halted(Fail::R02));
}

#[test]
fn m5c1a_propose_never_absorbs_an_unconfirmed_key() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.absorb = Absorb::Never;
    sim.filter = Some(Box::new(|_, m| matches!(m, Msg::Ack(_))));
    run_until(&mut sim, 1, 300, |s| s.r.phase() == Phase::CtSending);
    let p = sim.p;
    let before = sim.r.st.encode();
    let step = sim.r.try_event(&p, Event::Propose).unwrap();
    assert!(step.absorbed.is_none(), "absorb = 0x00");
    assert_eq!(step.next.encode(), before);
}

/// v0.3's silent divergence: a chain-key holder rewrites I's absorbing
/// proposal to absorb = 0x00, so I pops K(1) and R does not. With capacity one
/// R can then start nothing, and R's own absorbing proposal meets I's empty
/// queue: a halt (R-02) in the rekey machine.
///
/// Renamed on 2026-12-19 from
/// `m5c1a_forged_absorb_flag_ends_in_r02_not_silent_divergence` (council
/// round 2, R2-3; assertions unchanged): this R-02 is a backstop of the
/// machine, not detection in the session. The stripped flag already split
/// the classical step, so R's later proposal reaches I only if it still
/// crosses the split chains, and an attacker who rewrites every proposal
/// meets no halt (draft §17 K3). What then speaks is T13
/// (`m5c1a_suppressed_absorption_raises_healing_stalled`).
#[test]
fn m5c1a_forged_absorb_flag_r02_is_a_machine_backstop_not_detection() {
    let mut sim = both_confirmed_not_absorbed();
    let p = sim.p;
    sim.i.event(&p, Event::Propose).unwrap(); // I pops K(1); R never sees absorb = 1
    assert_eq!(sim.i.st.queued(), None);
    assert_eq!(sim.r.st.queued(), Some((1, true)));
    // R cannot start epoch 2 while it holds K(1).
    assert!(sim.r.event(&p, Event::Due).unwrap().is_empty());
    assert_eq!(sim.r.phase(), Phase::Idle);
    // R's turn: it proposes absorbing K(1); I has nothing to pop.
    sim.r.event(&p, Event::Propose).unwrap();
    sim.i.event(&p, Event::PeerAbsorb).unwrap();
    assert_eq!(sim.i.phase(), Phase::Halted(Fail::R02));
}

#[test]
fn m5c1a_absorbed_key_names_its_epoch_and_is_popped_once() {
    let mut sim = Sim::new(ROOMY);
    sim.run(3, 1200);
    sim.assert_keys_agree(3);
    let p = sim.p;
    // Nothing left to absorb at either side.
    let s = sim.i.try_event(&p, Event::Propose).unwrap();
    assert!(s.absorbed.is_none());
    assert_eq!(sim.i.st.queued(), None);
    assert_eq!(sim.r.st.queued(), None);
}

#[test]
fn m5c1a_second_key_is_never_queued() {
    // Over a lossy run, no party ever holds two keys: every KeyQueued effect is
    // preceded by an empty queue (the record's queue_len is never above 1 and
    // the record would fail to load otherwise).
    for seed in 40..=45u64 {
        let mut sim = Sim::new(ROOMY).with_chaos(Chaos {
            seed,
            loss_pct: 25,
            dup_pct: 10,
            reorder: true,
        });
        for _ in 0..3000 {
            if sim.i.absorbed.len() >= 3 && sim.r.absorbed.len() >= 3 {
                break;
            }
            sim.round(3);
            assert!(sim.i.stored[OFF_QLEN] <= 1 && sim.r.stored[OFF_QLEN] <= 1);
        }
        sim.assert_keys_agree(3);
        let _ = Role::I;
    }
}
