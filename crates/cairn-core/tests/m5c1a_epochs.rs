//! M5 oracle (C1a), part 2: whole epochs, role alternation, key agreement, no
//! key reuse, and healing after a one-time state copy in both directions.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §5, §8, §9. Closes M5-F1.

mod m5c1a_support;

use cairn_core::rekey::{ek_sender_of, Event, Fail, Phase, Rekey};
use cairn_core::Role;
use m5c1a_support::*;

#[test]
fn m5c1a_initial_phases_i_idle_r_await_ek_epoch_1() {
    let i = Party::new(Role::I, 1);
    let r = Party::new(Role::R, 2);
    assert_eq!(
        (i.phase(), i.st.epoch(), i.st.role()),
        (Phase::Idle, 1, Role::I)
    );
    assert_eq!(
        (r.phase(), r.st.epoch(), r.st.role()),
        (Phase::AwaitEk, 1, Role::R)
    );
    assert_eq!(i.st.queued(), None);
    assert_eq!(r.st.queued(), None);
}

#[test]
fn m5c1a_one_lossless_epoch_both_absorb_the_same_key() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.run(1, 200);
    sim.assert_keys_agree(1);
    assert_eq!(sim.i.st.epoch(), 2);
    assert_eq!(sim.r.st.epoch(), 2);
    // Roles swapped: R is the ek sender of 2.
    assert_eq!(sim.r.phase(), Phase::Idle);
    assert_eq!(sim.i.phase(), Phase::AwaitEk);
}

#[test]
fn m5c1a_lossless_epoch_uses_twelve_data_chunks_on_meshtastic() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.run(1, 200);
    let ek_chunks = sim
        .i
        .sent
        .iter()
        .filter(|m| matches!(m, Msg::Chunk(_)))
        .count();
    let ct_chunks = sim
        .r
        .sent
        .iter()
        .filter(|m| matches!(m, Msg::Chunk(_)))
        .count();
    // k = 6 for each object at P = 206 (draft §12); one round-trip of overshoot
    // at most per object in this lossless schedule.
    assert!((6..=7).contains(&ek_chunks), "EK chunks sent: {ek_chunks}");
    assert!((6..=7).contains(&ct_chunks), "CT chunks sent: {ct_chunks}");
    let acks = sim
        .i
        .sent
        .iter()
        .filter(|m| matches!(m, Msg::Ack(_)))
        .count();
    assert!(acks >= 1);
}

#[test]
fn m5c1a_roles_alternate_over_four_epochs() {
    let mut sim = Sim::new(ROOMY);
    let mut senders = Vec::new();
    for e in 1..=4u64 {
        run_until(&mut sim, 4, 400, |s| {
            s.i.phase() == Phase::EkSending || s.r.phase() == Phase::EkSending
        });
        let who = if sim.i.phase() == Phase::EkSending {
            Role::I
        } else {
            Role::R
        };
        assert_eq!(sim.party(who).st.epoch(), e);
        assert_eq!(who, ek_sender_of(e));
        senders.push(who);
        run_until(&mut sim, 4, 400, |s| {
            s.i.absorbed.len() as u64 >= e && s.r.absorbed.len() as u64 >= e
        });
    }
    assert_eq!(senders, vec![Role::I, Role::R, Role::I, Role::R]);
    sim.assert_keys_agree(4);
}

#[test]
fn m5c1a_no_key_or_object_reuse_across_four_epochs() {
    let mut sim = Sim::new(ROOMY);
    sim.run(4, 1600);
    sim.assert_keys_agree(4);
    let keys: Vec<[u8; 32]> = sim.i.absorbed.iter().map(|k| k.1).collect();
    for a in 0..keys.len() {
        for b in a + 1..keys.len() {
            assert_ne!(
                keys[a],
                keys[b],
                "key reuse between epochs {} and {}",
                a + 1,
                b + 1
            );
        }
    }
    let mut eks = Vec::new();
    let mut cts = Vec::new();
    for e in 1..=4u64 {
        let (ek_from, ct_from) = match ek_sender_of(e) {
            Role::I => (&sim.i.sent, &sim.r.sent),
            Role::R => (&sim.r.sent, &sim.i.sent),
        };
        eks.push(rebuild(ek_from, ek_id(e)).expect("EK object rebuilt"));
        cts.push(rebuild(ct_from, ct_id(e)).expect("CT object rebuilt"));
    }
    for a in 0..4 {
        for b in a + 1..4 {
            assert_ne!(eks[a][..1184], eks[b][..1184], "ek reused");
            assert_ne!(cts[a][..1088], cts[b][..1088], "ct reused");
        }
    }
}

#[test]
fn m5c1a_eager_absorption_completes_by_abs() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.absorb = Absorb::Eager;
    sim.run(3, 600);
    sim.assert_keys_agree(3);
}

// ---- healing after a one-time state copy ---------------------------------------

/// An attacker copies a party's committed record at time t. Then a rekey epoch
/// begins (after t) and completes, and the attacker sees every chunk and ACK.
/// From the copy it re-runs the party's machine with its own randomness (it
/// cannot know the party's future draws). It must not end with the key the
/// two parties absorb.
fn attacker_from_copy(copy: &[u8], seed: u128, msgs: &[Msg]) -> (Option<[u8; 32]>, Option<Fail>) {
    let mut a = Party {
        role: Role::I,
        st: Rekey::decode(copy).expect("copy loads"),
        stored: copy.to_vec(),
        rng: rng(seed),
        rng_start: seed,
        halted: None,
        absorbed: Vec::new(),
        rejects: Vec::new(),
        sent: Vec::new(),
        commits: 0,
    };
    let p = ROOMY;
    let _ = a.event(&p, Event::Due);
    let _ = a.event(&p, Event::Slot);
    for m in msgs {
        let r = match m {
            Msg::Chunk(c) => a.event(&p, Event::Chunk(c)),
            Msg::Ack(c) => a.event(&p, Event::Ack(c)),
        };
        if a.halted.is_some() {
            break;
        }
        let _ = r;
        let _ = a.event(&p, Event::Slot);
    }
    if a.halted.is_none() {
        let _ = a.event(&p, Event::Propose);
        if a.absorbed.is_empty() {
            let _ = a.event(&p, Event::PeerAbsorb);
        }
    }
    (a.absorbed.first().map(|k| k.1), a.halted)
}

#[test]
fn m5c1a_heals_after_copy_of_the_ek_sender_before_its_epoch() {
    let mut sim = Sim::new(MESHTASTIC);
    let copy = sim.i.stored.clone(); // I in Idle(1), before KeyGen
    sim.run(1, 200);
    sim.assert_keys_agree(1);
    let (key, halt) = attacker_from_copy(&copy, 777, &sim.r.sent);
    assert_ne!(
        key,
        Some(sim.i.absorbed[0].1),
        "the copy must not yield K_pq(1)"
    );
    assert_eq!(
        halt,
        Some(Fail::B04),
        "the peer's CT is for another ek: MAC_ct fails"
    );
}

#[test]
fn m5c1a_heals_after_copy_of_the_ek_receiver_before_its_encapsulation() {
    let mut sim = Sim::new(MESHTASTIC);
    let copy = sim.r.stored.clone(); // R in AwaitEk(1)
    sim.run(1, 200);
    sim.assert_keys_agree(1);
    let (key, _) = attacker_from_copy(&copy, 778, &sim.i.sent);
    assert_ne!(
        key,
        Some(sim.r.absorbed[0].1),
        "fresh encapsulation randomness heals"
    );
}

#[test]
fn m5c1a_heals_in_both_directions_over_two_epochs() {
    let mut sim = Sim::new(MESHTASTIC);
    let copy_i = sim.i.stored.clone();
    let copy_r = sim.r.stored.clone();
    sim.run(2, 600);
    sim.assert_keys_agree(2);
    // Epoch 1: I is ek sender. Epoch 2: R is ek sender. Neither copy yields either key.
    let (k1_i, _) = attacker_from_copy(&copy_i, 31, &sim.r.sent);
    let (k1_r, _) = attacker_from_copy(&copy_r, 32, &sim.i.sent);
    for k in [k1_i, k1_r].into_iter().flatten() {
        assert_ne!(k, sim.i.absorbed[0].1);
        assert_ne!(k, sim.i.absorbed[1].1);
    }
}

/// Control (the oracle can see a leak): a copy taken after KeyGen holds the
/// seed, so the attacker decapsulates the peer's real CT to the real key. If
/// this ever fails, the two healing tests above prove nothing.
#[test]
fn m5c1a_control_copy_after_keygen_yields_the_key() {
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 50, |s| s.i.phase() == Phase::EkSending);
    let copy = sim.i.stored.clone();
    sim.run(1, 200);
    sim.assert_keys_agree(1);
    let mut a = Party {
        role: Role::I,
        st: Rekey::decode(&copy).expect("copy loads"),
        stored: copy.clone(),
        rng: rng(5),
        rng_start: 5,
        halted: None,
        absorbed: Vec::new(),
        rejects: Vec::new(),
        sent: Vec::new(),
        commits: 0,
    };
    for m in &sim.r.sent {
        if let Msg::Chunk(c) = m {
            let _ = a.event(&ROOMY, Event::Chunk(c));
        }
    }
    assert_eq!(a.halted, None);
    let _ = a.event(&ROOMY, Event::Propose);
    assert_eq!(a.absorbed.first().map(|k| k.1), Some(sim.i.absorbed[0].1));
}
