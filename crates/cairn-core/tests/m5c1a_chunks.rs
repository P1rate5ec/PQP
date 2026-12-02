//! M5 oracle (C1a), part 5: chunk emission, loss, replay and reorder, the
//! payload rule, allowances and refill.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §3, §8 (T2, T6b, T11), §12.
//! Closes M5-F2, M5-F10, M5-F12.

mod m5c1a_support;

use cairn_core::rekey::{Effect, Event, Params, Phase};
use cairn_core::Role;
use m5c1a_support::*;

fn slot_chunks(p: &mut Party, params: &Params, n: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for _ in 0..n {
        for e in p.event(params, Event::Slot).unwrap() {
            if let Effect::SendChunk(c) = e {
                out.push(c);
            }
        }
    }
    out
}

#[test]
fn m5c1a_emission_order_data_then_parity_then_wrap() {
    let mut i = Party::new(Role::I, 3);
    let p = ROOMY;
    let mut first = i.event(&p, Event::Due).unwrap();
    let mut chunks: Vec<Vec<u8>> = first
        .drain(..)
        .filter_map(|e| match e {
            Effect::SendChunk(c) => Some(c),
            _ => None,
        })
        .collect();
    chunks.extend(slot_chunks(&mut i, &p, 262 - chunks.len()));
    let idx: Vec<u8> = chunks.iter().map(|c| chunk_index(c)).collect();
    let expect: Vec<u8> = (0..=254u8).chain(0..7).collect();
    assert_eq!(idx, expect);
    assert!(
        chunks.iter().all(|c| c[2] == 6),
        "k = 6 for the EK object at P = 206"
    );
}

#[test]
fn m5c1a_payload_rule_on_every_profile() {
    for (payload, k) in [(206usize, 6u8), (194, 7), (155, 8), (249, 5)] {
        let p = Params {
            payload,
            allowance_sender: 50,
            allowance_receiver: 50,
        };
        let mut i = Party::new(Role::I, 3);
        let _ = i.event(&p, Event::Due).unwrap();
        let c = slot_chunks(&mut i, &p, 1).pop().expect("a chunk");
        assert_eq!(c.len(), 6 + payload, "payload = min(P, max(32, 1216)) = P");
        assert_eq!(c[2], k, "k = ceil(1216 / {payload})");
        assert_eq!(u16::from_be_bytes([c[4], c[5]]), 1216);
        assert_eq!(u16::from_be_bytes([c[0], c[1]]), ek_id(1));
    }
}

#[test]
fn m5c1a_any_single_lost_chunk_is_recovered() {
    for lost in 0..6u8 {
        for kind_ct in [false, true] {
            let mut sim = Sim::new(MESHTASTIC);
            let mut done = false;
            sim.filter = Some(Box::new(move |from, m| {
                let mine = if kind_ct {
                    from == Role::R
                } else {
                    from == Role::I
                };
                if !done && mine {
                    if let Msg::Chunk(c) = m {
                        if chunk_index(c) == lost {
                            done = true;
                            return true;
                        }
                    }
                }
                false
            }));
            sim.run(1, 200);
            sim.assert_keys_agree(1);
        }
    }
}

#[test]
fn m5c1a_any_k_distinct_chunks_rebuild_parity_only_included() {
    let mut sim = Sim::new(ROOMY);
    run_until(&mut sim, 1, 5, |s| s.i.phase() == Phase::EkSending);
    sim.filter = Some(Box::new(|_, _| true));
    let p = sim.p;
    let all = slot_chunks(&mut sim.i, &p, 40);
    // Parity only (indices 6..11), a mix, and a reversed mix.
    let sets: Vec<Vec<usize>> = vec![
        (6..12).collect(),
        vec![1, 7, 2, 9, 4, 11],
        vec![30, 25, 3, 1, 18, 12],
    ];
    for set in sets {
        let mut r = Party::new(Role::R, 77);
        for &n in &set {
            let c = all
                .iter()
                .find(|c| chunk_index(c) as usize == n)
                .expect("index emitted");
            r.event(&p, Event::Chunk(c)).unwrap();
        }
        assert_eq!(r.phase(), Phase::EkReceived, "set {set:?}");
    }
}

#[test]
fn m5c1a_fewer_than_k_chunks_never_complete() {
    let mut sim = Sim::new(ROOMY);
    run_until(&mut sim, 1, 5, |s| s.i.phase() == Phase::EkSending);
    sim.filter = Some(Box::new(|_, _| true));
    let p = sim.p;
    let all = slot_chunks(&mut sim.i, &p, 40);
    let mut r = Party::new(Role::R, 77);
    for c in all.iter().take(5) {
        r.event(&p, Event::Chunk(c)).unwrap();
    }
    assert_eq!(r.phase(), Phase::AwaitEk);
}

#[test]
fn m5c1a_duplicate_chunk_is_accepted_without_effect() {
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 5, |s| s.i.phase() == Phase::EkSending);
    let c = match &sim.i.sent[0] {
        Msg::Chunk(c) => c.clone(),
        m => panic!("{m:?}"),
    };
    let p = sim.p;
    let before = sim.r.st.encode();
    let effects = sim.r.event(&p, Event::Chunk(&c)).unwrap();
    assert_eq!(effects, vec![Effect::LateNoEffect], "C-08");
    assert_eq!(sim.r.st.encode(), before);
}

#[test]
fn m5c1a_replayed_chunks_of_an_earlier_epoch_are_dropped() {
    let mut sim = Sim::new(ROOMY);
    sim.run(3, 1200);
    sim.assert_keys_agree(3);
    // Epoch 4 now: R is ek sender of 4 (Idle or later), I ek receiver.
    let ek1: Vec<Vec<u8>> = sim
        .i
        .sent
        .iter()
        .filter_map(|m| match m {
            Msg::Chunk(c) if u16::from_be_bytes([c[0], c[1]]) == ek_id(1) => Some(c.clone()),
            _ => None,
        })
        .collect();
    assert!(!ek1.is_empty());
    let p = sim.p;
    for c in &ek1 {
        let before = sim.r.st.encode();
        assert!(
            sim.r.try_event(&p, Event::Chunk(c)).is_err(),
            "EK(1) replay is B-01"
        );
        assert_eq!(sim.r.st.encode(), before);
    }
}

#[test]
fn m5c1a_reversed_delivery_completes() {
    let mut sim = Sim::new(ROOMY).with_chaos(Chaos {
        seed: 1,
        loss_pct: 0,
        dup_pct: 0,
        reorder: true,
    });
    sim.run(2, 800);
    sim.assert_keys_agree(2);
}

#[test]
fn m5c1a_allowance_stops_emission_and_refill_restarts_it() {
    let p = Params {
        payload: 206,
        allowance_sender: 3,
        allowance_receiver: 3,
    };
    let mut i = Party::new(Role::I, 3);
    let mut sent: Vec<Vec<u8>> = i
        .event(&p, Event::Due)
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            Effect::SendChunk(c) => Some(c),
            _ => None,
        })
        .collect();
    sent.extend(slot_chunks(&mut i, &p, 10));
    assert_eq!(sent.len(), 3, "allowance n_A = 3");
    assert!(slot_chunks(&mut i, &p, 5).is_empty());
    i.event(&p, Event::Refill).unwrap();
    let more = slot_chunks(&mut i, &p, 10);
    assert_eq!(more.len(), 3);
    assert_eq!(
        chunk_index(&more[0]),
        3,
        "emission continues where it stopped"
    );
}

#[test]
fn m5c1a_random_loss_dup_reorder_four_epochs_no_halt_keys_agree() {
    for seed in 1..=12u64 {
        let mut sim = Sim::new(ROOMY).with_chaos(Chaos {
            seed,
            loss_pct: 30,
            dup_pct: 10,
            reorder: true,
        });
        sim.run(4, 6000);
        sim.assert_keys_agree(4);
    }
}

#[test]
fn m5c1a_random_loss_eager_absorption_no_halt() {
    for seed in 20..=27u64 {
        let mut sim = Sim::new(ROOMY).with_chaos(Chaos {
            seed,
            loss_pct: 40,
            dup_pct: 5,
            reorder: true,
        });
        sim.absorb = Absorb::Eager;
        sim.run(3, 6000);
        sim.assert_keys_agree(3);
    }
}
