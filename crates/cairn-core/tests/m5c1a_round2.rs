//! M5 oracle (C1a), part 9: the council's round-2 items
//! (`stages/00_design/output/council_2026-11-30.md` §4).
//!
//! AI-written 2026-12-19, no human review, no security claim. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8 (T6, T8, T13), §17 (K2, K7).
//!
//! 1. `Effect::HealingStalled` (findings 3 and 9, R2-3, R2-10, R2-21): healing
//!    that stops does not stay silent for ever. The council proposed a counter
//!    inside the §6 record; this oracle keeps the 154-byte record unchanged
//!    and has the caller pass its count instead (`Event::Overdue`), because the
//!    session already commits "user-body frames since this party's last
//!    completed epoch" with every user frame. The row draws nothing, sends
//!    nothing and changes no stored byte.
//! 2. The split that capacity one does not detect (R2-4, K2): a limit pinned,
//!    not a property.
//! 3. A power cut after T6's commit and before CT chunk 0 leaves (R2-9).
//!
//! What none of this catches: R2-2's two-sided substitution, where both sides
//! complete and absorb. Nothing at the machine level can.

mod m5c1a_support;

use cairn_core::rekey::{kdf, Effect, Event, Fail, Params, Phase, RekeyError};
use cairn_core::Role;
use cairn_primitives::{mlkem768, SecretBytes};
use m5c1a_support::*;

/// Rounds of the harness that stand for one DUE period (200 user-body
/// frames): the harness's own REFILL model (`Sim::refill_every`).
const PERIOD_ROUNDS: usize = 25;

/// The `n`-th DUE period since this party's epoch last advanced, as a session
/// that asks at every period reports it.
fn overdue(party: &mut Party, p: &Params, n: u16) -> Vec<Effect> {
    party
        .event(
            p,
            Event::Overdue {
                periods: n,
                seen: n - 1,
            },
        )
        .expect("OVERDUE is never rejected outside Halted")
}

fn both_confirmed_not_absorbed() -> Sim {
    let mut sim = Sim::new(MESHTASTIC);
    sim.absorb = Absorb::Never;
    run_until(&mut sim, 1, 300, |s| {
        s.i.st.queued() == Some((1, true)) && s.r.st.queued() == Some((1, true))
    });
    sim
}

// ---- 1. HealingStalled ----------------------------------------------------------

/// A chain-key holder strips `absorb = 0x01` from I's proposal (K3): I pops
/// K(1), R never does and can start nothing (capacity one). R's DUE stays
/// pending and silent; the third and the sixth period say so, and nothing
/// else happens: no halt, no draw, no frame, no stored byte.
#[test]
fn m5c1a_suppressed_absorption_raises_healing_stalled() {
    let mut sim = both_confirmed_not_absorbed();
    let p = sim.p;
    sim.i.event(&p, Event::Propose).unwrap(); // I pops K(1); R never sees absorb = 1
    let epoch = sim.r.st.epoch();
    let draws = sim.r.rng.draws.get();
    let record = sim.r.stored.clone();
    for n in 1..=6u16 {
        assert!(
            sim.r.event(&p, Event::Due).unwrap().is_empty(),
            "DUE waits while a key is queued"
        );
        let e = overdue(&mut sim.r, &p, n);
        if n == 3 || n == 6 {
            assert_eq!(e, vec![Effect::HealingStalled], "period {n}");
        } else {
            assert!(e.is_empty(), "period {n}: {e:?}");
        }
        assert_eq!(sim.r.phase(), Phase::Idle);
        assert_eq!(sim.r.st.queued(), Some((1, true)));
        assert_eq!(sim.r.st.epoch(), epoch);
        assert_eq!(sim.r.rng.draws.get(), draws, "no draw");
        assert_eq!(sim.r.stored, record, "no stored byte changed");
        assert!(sim.r.halted.is_none());
    }
}

/// The rule itself: one effect when a multiple of three lies in
/// `(seen, periods]`, in every phase but Halted; nothing when the count went
/// back (an epoch completed) or did not move.
#[test]
fn m5c1a_overdue_rule_every_third_period_in_every_phase() {
    let cases: [(u16, u16, bool); 12] = [
        (0, 0, false),
        (1, 0, false),
        (2, 1, false),
        (3, 2, true),
        (3, 3, false),
        (4, 3, false),
        (5, 3, false),
        (6, 5, true),
        (7, 2, true), // a caller that skipped periods 3 to 6 hears once
        (3, 0, true),
        (2, 5, false),                  // the count went back: an epoch completed
        (u16::MAX, u16::MAX - 1, true), // 65,535 = 3 * 21,845
    ];
    let mut seen_phases = Vec::new();
    let mut sim = Sim::new(MESHTASTIC);
    let p = sim.p;
    for _ in 0..200 {
        for who in [Role::I, Role::R] {
            let phase = sim.party(who).phase();
            if seen_phases.contains(&phase) {
                continue;
            }
            seen_phases.push(phase);
            for (periods, seen, want) in cases {
                let before = sim.party(who).st.encode();
                let draws = sim.party(who).rng.draws.get();
                let step = sim
                    .party(who)
                    .try_event(&p, Event::Overdue { periods, seen })
                    .unwrap();
                let want_effects = if want {
                    vec![Effect::HealingStalled]
                } else {
                    vec![]
                };
                assert_eq!(step.effects, want_effects, "{phase:?} ({periods}, {seen})");
                assert!(step.absorbed.is_none());
                assert_eq!(step.next.encode(), before, "{phase:?}: record unchanged");
                assert_eq!(sim.party(who).rng.draws.get(), draws, "{phase:?}: no draw");
            }
        }
        if sim.i.absorbed.len() >= 2 && sim.r.absorbed.len() >= 2 {
            break;
        }
        sim.round(2);
    }
    for phase in [
        Phase::Idle,
        Phase::EkSending,
        Phase::CtReceiving,
        Phase::AwaitEk,
        Phase::EkReceived,
        Phase::CtSending,
    ] {
        assert!(seen_phases.contains(&phase), "{phase:?} not visited");
    }
}

/// Halted: T12 rejects OVERDUE like every other event; a halt has its own,
/// stronger notice.
#[test]
fn m5c1a_overdue_in_halted_is_rejected_with_the_first_id() {
    let mut sim = Sim::new(MESHTASTIC);
    let p = sim.p;
    sim.i.event(&p, Event::PeerAbsorb).unwrap(); // empty queue: R-02
    assert_eq!(sim.i.phase(), Phase::Halted(Fail::R02));
    let record = sim.i.stored.clone();
    let got = sim.i.event(
        &p,
        Event::Overdue {
            periods: 3,
            seen: 2,
        },
    );
    assert_eq!(got.err(), Some(RekeyError::Halted(Fail::R02)));
    assert_eq!(sim.i.stored, record);
}

/// An outsider drops every CHUNK frame (the type byte is in clear; finding
/// 9, R2-21). Refills repeat for ever; by the third period each party has
/// said so, neither halted and neither epoch advanced.
#[test]
fn m5c1a_dropped_chunks_raise_healing_stalled() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.filter = Some(Box::new(|_, m| matches!(m, Msg::Chunk(_))));
    let p = sim.p;
    let mut stalled = [0usize; 2];
    for n in 1..=3u16 {
        for _ in 0..PERIOD_ROUNDS {
            sim.round(1);
        }
        for (slot, who) in [Role::I, Role::R].into_iter().enumerate() {
            let e = overdue(sim.party(who), &p, n);
            stalled[slot] += e.iter().filter(|e| **e == Effect::HealingStalled).count();
        }
    }
    assert_eq!(stalled, [1, 1], "each party once, at its third period");
    assert!(sim.i.halted.is_none() && sim.r.halted.is_none());
    assert_eq!((sim.i.st.epoch(), sim.r.st.epoch()), (1, 1));
    assert_eq!(sim.i.phase(), Phase::EkSending);
    assert_eq!(sim.r.phase(), Phase::AwaitEk);
    assert!(sim.i.absorbed.is_empty() && sim.r.absorbed.is_empty());
}

/// The false-alarm check that sizes the threshold: honest runs at 20% loss
/// with duplication and reordering, at the draft §12 allowances, three
/// epochs. A party's count starts at one when its epoch advances (the 200
/// frames that make DUE), one period is `PERIOD_ROUNDS` rounds, and the
/// count goes back to zero when the party's epoch advances.
#[test]
fn m5c1a_honest_lossy_runs_never_raise_healing_stalled() {
    for seed in 40..=45u64 {
        let mut sim = Sim::new(MESHTASTIC).with_chaos(Chaos {
            seed,
            loss_pct: 20,
            dup_pct: 10,
            reorder: true,
        });
        let p = sim.p;
        // Per party: the epoch last seen, rounds since it advanced, periods asked.
        let mut track = [(1u64, PERIOD_ROUNDS, 1u16); 2];
        for _ in 0..3000 {
            if sim.i.absorbed.len() >= 3 && sim.r.absorbed.len() >= 3 {
                break;
            }
            sim.round(3);
            for (slot, who) in [Role::I, Role::R].into_iter().enumerate() {
                let (epoch, rounds, seen) = &mut track[slot];
                let now = sim.party(who).st.epoch();
                if now != *epoch {
                    (*epoch, *rounds, *seen) = (now, 0, 0);
                }
                *rounds += 1;
                let periods = u16::try_from(*rounds / PERIOD_ROUNDS).unwrap();
                if periods != *seen {
                    let e = sim
                        .party(who)
                        .event(
                            &p,
                            Event::Overdue {
                                periods,
                                seen: *seen,
                            },
                        )
                        .unwrap();
                    assert!(
                        !e.contains(&Effect::HealingStalled),
                        "seed {seed}: {who:?} raised a false alarm in epoch {now}, period {periods}"
                    );
                    *seen = periods;
                }
            }
        }
        sim.assert_keys_agree(3);
    }
}

// ---- 2. The split is not detected (K2, R2-4) --------------------------------------

/// The limit of K2, pinned so that nobody reads capacity one as detection.
/// A full-copy attacker (it holds A(1) and reads ek) drops R's CT chunks and
/// gives I a CT of its own: I accepts it (P5i) and proposes, absorbing the
/// attacker's key. R, still in CtSending(1), takes that proposal as ABS(1)
/// and pops its own, different key: T8's guard sees the epoch, not the key
/// bytes. Both queues were non-empty, so there is no R-02 and no halt.
#[test]
fn m5c1a_split_after_a_full_copy_ct_is_not_detected_as_k2_says() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.absorb = Absorb::Never;
    sim.filter = Some(Box::new(|from, _| from == Role::R)); // R's chunks never reach I
    run_until(&mut sim, 1, 50, |s| s.r.phase() == Phase::CtSending);
    assert_eq!(sim.i.phase(), Phase::EkSending);
    assert_eq!(sim.r.st.queued(), Some((1, false)));
    // The attacker's CT object, built from the copy: ek read off the air, A(1).
    let ek_obj = rebuild(&sim.i.sent, ek_id(1)).expect("EK(1) was sent");
    let ek: [u8; 1184] = ek_obj[..1184].try_into().unwrap();
    let (ct, ss) = mlkem768::encaps_derand(&ek, &SecretBytes::new([5u8; 32])).unwrap();
    let (_k_pq, k_auth) = kdf::derive(&ss, 1, &ek, &ct).unwrap();
    let a1 = kdf::init(&b_init()).unwrap();
    let a2 = kdf::update(&a1, 1, &k_auth).unwrap();
    let mut obj = ct.to_vec();
    obj.extend_from_slice(&kdf::mac_ct(&a2, 1, &ct).unwrap());
    let p = sim.p;
    for c in chunks_of(ct_id(1), &obj, p.payload, 0) {
        let _ = sim.i.event(&p, Event::Chunk(&c));
    }
    assert_eq!(sim.i.phase(), Phase::AwaitEk);
    assert_eq!(sim.i.st.queued(), Some((1, true)));
    // I's absorbing proposal (T10), accepted by R as ABS(1) (T8).
    sim.i.event(&p, Event::Propose).unwrap();
    sim.r.event(&p, Event::PeerAbsorb).unwrap();
    assert!(sim.i.halted.is_none() && sim.r.halted.is_none(), "no halt");
    assert_eq!((sim.i.absorbed.len(), sim.r.absorbed.len()), (1, 1));
    assert_eq!(sim.i.absorbed[0].0, 1, "I's key names epoch 1");
    assert_eq!(sim.r.absorbed[0].0, 1, "R's key names epoch 1");
    assert_ne!(
        sim.i.absorbed[0].1, sim.r.absorbed[0].1,
        "the two sides absorbed different keys and neither noticed (K2)"
    );
    assert_eq!((sim.i.phase(), sim.i.st.epoch()), (Phase::AwaitEk, 2));
    assert_eq!((sim.r.phase(), sim.r.st.epoch()), (Phase::Idle, 2));
}

// ---- 3. Power cut after T6's commit, before chunk 0 leaves (R2-9) -----------------

/// T6 commits `emit_index = 1` in the commit that stores the CT object; CT
/// chunk 0 is released after it. A power cut between the two loses chunk 0
/// until the emission wraps. The object still completes from the other
/// indices (parity), it is the stored object byte for byte, and the keys agree.
#[test]
fn m5c1a_power_cut_after_t6_commit_before_chunk_0_still_completes() {
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 50, |s| s.r.phase() == Phase::EkReceived);
    let p = sim.p;
    // T6, committed; the power fails before any effect is released.
    let step = sim.r.try_event(&p, Event::Slot).unwrap();
    assert!(
        step.effects
            .iter()
            .any(|e| matches!(e, Effect::SendChunk(c) if chunk_index(c) == 0)),
        "T6 would have released CT chunk 0"
    );
    sim.r.st = step.next;
    sim.r.stored = sim.r.st.encode();
    sim.r.commits += 1;
    sim.r.reboot();
    assert_eq!(sim.r.phase(), Phase::CtSending);
    assert_eq!(sim.r.stored[OFF_EMIT], 1, "emit_index = 1 was committed");
    assert_eq!(&sim.r.stored[OFF_ALLOW..OFF_ALLOW + 2], &[0, 1]);
    assert_eq!(sim.r.st.queued(), Some((1, false)));
    let ct_obj = sim.r.stored[OFF_BODY..].to_vec();
    assert_eq!(ct_obj.len(), 1120);
    sim.run(1, 300);
    sim.assert_keys_agree(1);
    assert!(
        !sim.r.sent.iter().any(|m| matches!(
            m,
            Msg::Chunk(c) if u16::from_be_bytes([c[0], c[1]]) == ct_id(1) && chunk_index(c) == 0
        )),
        "chunk 0 never left: the object completed from other indices"
    );
    assert_eq!(
        rebuild(&sim.r.sent, ct_id(1)).as_deref(),
        Some(&ct_obj[..]),
        "one object per identifier: what was sent is the stored CT object"
    );
}
