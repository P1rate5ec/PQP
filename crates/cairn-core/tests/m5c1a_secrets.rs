//! M5 oracle (C1a), part 8: secrets leave the committed record at their
//! erasure points; `B_init` is consumed; a halt erases everything.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §6, §8, §10. This checks the stored
//! record only. Freed-heap and stack scans (the idiom of
//! `conformance/tests/m2_heap_scan.rs`, which needs `unsafe` outside the
//! workspace) are listed as "harden later" in the council page.

mod m5c1a_support;

use cairn_core::rekey::{Event, Phase, Rekey};
use cairn_core::Role;
use cairn_primitives::SecretBytes;
use m5c1a_support::*;

#[test]
fn m5c1a_b_init_is_not_in_any_record() {
    let i = Party::new(Role::I, 1);
    let r = Party::new(Role::R, 2);
    assert!(!contains(&i.stored, &B_INIT));
    assert!(!contains(&r.stored, &B_INIT));
    // `init` takes B_init by value: this would not compile if it borrowed.
    let b = SecretBytes::new([0x33; 32]);
    let _ = Rekey::init(Role::I, b);
}

#[test]
fn m5c1a_seed_is_stored_during_the_epoch_and_erased_at_decapsulation() {
    let mut sim = Sim::new(MESHTASTIC);
    // The first draw of I's source is the 64-byte KeyGen seed.
    let seed = draw_bytes(sim.i.rng_start, 1, 64);
    run_until(&mut sim, 1, 10, |s| s.i.phase() == Phase::EkSending);
    assert_eq!(
        &sim.i.stored[OFF_BODY..],
        &seed[..],
        "EkSending stores d || z"
    );
    run_until(&mut sim, 1, 100, |s| s.i.phase() == Phase::AwaitEk);
    assert!(!contains(&sim.i.stored, &seed[..32]), "d erased");
    assert!(!contains(&sim.i.stored, &seed[32..]), "z erased");
}

#[test]
fn m5c1a_encapsulation_randomness_and_ek_are_not_stored() {
    let mut sim = Sim::new(MESHTASTIC);
    let m = draw_bytes(sim.r.rng_start, 1, 32);
    run_until(&mut sim, 1, 60, |s| s.r.phase() == Phase::CtSending);
    assert_eq!(sim.r.rng.draws.get(), 1, "one draw: m");
    assert!(!contains(&sim.r.stored, &m), "m erased");
    let ek = rebuild(&sim.i.sent, ek_id(1)).unwrap();
    assert!(
        !contains(&sim.r.stored, &ek[..64]),
        "ek dropped once encapsulated"
    );
}

#[test]
fn m5c1a_old_authenticator_is_replaced_in_the_same_commit() {
    let mut sim = Sim::new(MESHTASTIC);
    let a1_r = sim.r.stored[OFF_AUTH..OFF_AUTH + 64].to_vec();
    let a1_i = sim.i.stored[OFF_AUTH..OFF_AUTH + 64].to_vec();
    assert_eq!(a1_r, a1_i, "both start from A(1)");
    run_until(&mut sim, 1, 60, |s| s.r.phase() == Phase::CtSending);
    assert!(
        !contains(&sim.r.stored, &a1_r[..32]),
        "A(1).root gone at R after T6"
    );
    assert!(
        !contains(&sim.r.stored, &a1_r[32..]),
        "A(1).mac gone at R after T6"
    );
    run_until(&mut sim, 1, 60, |s| s.i.phase() == Phase::AwaitEk);
    assert!(
        !contains(&sim.i.stored, &a1_i[..32]),
        "A(1) gone at I after T4"
    );
    assert_eq!(
        sim.i.stored[OFF_AUTH..OFF_AUTH + 64],
        sim.r.stored[OFF_AUTH..OFF_AUTH + 64],
        "both hold A(2)"
    );
}

#[test]
fn m5c1a_key_is_erased_when_absorbed() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.run(1, 200);
    sim.assert_keys_agree(1);
    let k = sim.i.absorbed[0].1;
    assert!(!contains(&sim.i.stored, &k));
    assert!(!contains(&sim.r.stored, &k));
    assert_eq!(sim.i.stored[OFF_QLEN], 0);
}

#[test]
fn m5c1a_the_absorbed_key_differs_from_every_authenticator_key() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.absorb = Absorb::Never;
    run_until(&mut sim, 1, 200, |s| s.i.st.queued() == Some((1, true)));
    let key = sim.i.stored[OFF_QKEY..OFF_QKEY + 32].to_vec();
    let auth = sim.i.stored[OFF_AUTH..OFF_AUTH + 64].to_vec();
    assert!(
        !contains(&auth, &key),
        "K_pq is not an authenticator key (K_auth is separate)"
    );
}

#[test]
fn m5c1a_halt_record_holds_nothing_secret() {
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 10, |s| s.i.phase() == Phase::EkSending);
    let p = sim.p;
    let mut obj = vec![0x22u8; 1088];
    obj.extend_from_slice(&[0u8; 32]);
    for c in chunks_of(ct_id(1), &obj, 206, 0) {
        let _ = sim.i.event(&p, Event::Chunk(&c));
    }
    assert!(matches!(sim.i.phase(), Phase::Halted(_)));
    assert_eq!(sim.i.stored.len(), OFF_BODY);
    assert!(sim.i.stored[OFF_HALT + 1..].iter().all(|&b| b == 0));
}
