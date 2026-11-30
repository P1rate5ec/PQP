//! M5 oracle (C1a), part 3: routing before verification and deliver-nothing on
//! every malformed, unexpected or out-of-order CHUNK or ACK; the MAC halts.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §3, §6, §7, §10. Closes M5-F3,
//! M5-F4, M5-F6, M5-F13 and the e16 reboot case of the M5 review.

mod m5c1a_support;

use cairn_core::rekey::{kdf, Event, Fail, Phase, Rekey, RekeyError};
use cairn_core::Role;
use cairn_primitives::{mlkem768, SecretBytes};
use m5c1a_support::*;

/// Asserts that `ev` at `who` is rejected with `id` and leaves the record
/// byte-identical.
fn assert_rejected(sim: &mut Sim, who: Role, ev: Event<'_>, id: Fail) {
    let before = sim.party(who).st.encode();
    let p = sim.p;
    match sim.party(who).try_event(&p, ev) {
        Err(RekeyError::Reject(got)) => assert_eq!(got, id, "{} expected", id.as_str()),
        Err(e) => panic!("expected Reject({}), got {e:?}", id.as_str()),
        Ok(step) => panic!(
            "expected Reject({}), got Ok with effects {:?}",
            id.as_str(),
            step.effects
        ),
    }
    assert_eq!(
        sim.party(who).st.encode(),
        before,
        "rejected event changed the record"
    );
}

fn ek_object(sim: &mut Sim) -> Vec<u8> {
    run_until(sim, 1, 50, |s| rebuild(&s.i.sent, ek_id(1)).is_some());
    rebuild(&sim.i.sent, ek_id(1)).unwrap()
}

fn a1() -> kdf::Auth {
    kdf::init(&b_init()).expect("A(1)")
}

fn valid_ek(seed: u8) -> [u8; 1184] {
    let (_, ek) = mlkem768::keygen_derand(&SecretBytes::new([seed; 64])).unwrap();
    ek
}

// ---- header checks C-01 to C-06 -------------------------------------------------

#[test]
fn m5c1a_chunk_header_rows_c01_to_c06_change_nothing() {
    let mut sim = Sim::new(MESHTASTIC);
    let good = chunks_of(ek_id(1), &[7u8; 1216], 206, 0)[0].clone();
    // C-01: shorter than 6 + 32.
    assert_rejected(&mut sim, Role::R, Event::Chunk(&good[..37]), Fail::C01);
    // C-02: k = 0, k = 65.
    let mut c = good.clone();
    c[2] = 0;
    assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::C02);
    c[2] = 65;
    assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::C02);
    // C-03: index 255.
    let mut c = good.clone();
    c[3] = 255;
    assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::C03);
    // C-04: object_len 0.
    let mut c = good.clone();
    c[4] = 0;
    c[5] = 0;
    assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::C04);
}

#[test]
fn m5c1a_wrong_object_len_k_or_kind_is_c06() {
    let mut sim = Sim::new(MESHTASTIC);
    // An EK-kind chunk declaring the CT length.
    let c = chunks_of(ek_id(1), &[7u8; 1120], 206, 0)[0].clone();
    assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::C06);
    // The right length with a k that does not match the payload length.
    let mut c = chunks_of(ek_id(1), &[7u8; 1216], 206, 0)[0].clone();
    c[2] = 7;
    assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::C06);
    // Kinds 2 and 3 do not exist in C1a.
    for kind in [2u16, 3] {
        let c = chunks_of(4 + kind, &[7u8; 1216], 206, 0)[0].clone();
        assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::C06);
    }
}

// ---- routing: B-01 without a push ---------------------------------------------

#[test]
fn m5c1a_chunks_of_other_epochs_are_b01_and_never_pushed() {
    let mut sim = Sim::new(MESHTASTIC);
    for e in [2u64, 3, 0x3FFF] {
        let c = chunks_of(ek_id(e), &[1u8; 1216], 206, 0)[0].clone();
        assert_rejected(&mut sim, Role::R, Event::Chunk(&c), Fail::B01);
    }
    // Not pushed: R still completes the real EK(1) from exactly k = 6 chunks.
    let obj = ek_object(&mut sim);
    let mut sim2 = Sim::new(MESHTASTIC);
    let p = sim2.p;
    for c in chunks_of(ek_id(2), &[1u8; 1216], 206, 0).iter().take(5) {
        let _ = sim2.r.try_event(&p, Event::Chunk(c));
    }
    for c in chunks_of(ek_id(1), &obj, 206, 0) {
        sim2.r
            .event(&p, Event::Chunk(&c))
            .expect("real EK chunk accepted");
    }
    assert_eq!(
        sim2.r.phase(),
        Phase::EkReceived,
        "junk took no reassembly slot"
    );
}

#[test]
fn m5c1a_ct_chunk_before_due_is_b01() {
    let mut sim = Sim::new(MESHTASTIC);
    let c = chunks_of(ct_id(1), &[3u8; 1120], 206, 0)[0].clone();
    assert_rejected(&mut sim, Role::I, Event::Chunk(&c), Fail::B01);
    assert_eq!(sim.i.phase(), Phase::Idle);
}

#[test]
fn m5c1a_own_kind_echoed_back_is_b01() {
    let mut sim = Sim::new(MESHTASTIC);
    let obj = ek_object(&mut sim);
    let c = chunks_of(ek_id(1), &obj, 206, 0)[0].clone();
    assert_rejected(&mut sim, Role::I, Event::Chunk(&c), Fail::B01);
}

#[test]
fn m5c1a_first_ct_chunk_of_any_index_stops_ek_emission() {
    let mut sim = Sim::new(MESHTASTIC);
    sim.filter = Some(Box::new(|from, m| {
        // Lose index 0 of every CT chunk.
        from == Role::R && matches!(m, Msg::Chunk(c) if chunk_index(c) == 0)
    }));
    run_until(&mut sim, 1, 100, |s| s.i.phase() == Phase::CtReceiving);
    let p = sim.p;
    let effects = sim.i.event(&p, Event::Slot).unwrap();
    assert!(
        effects.is_empty(),
        "no EK chunk after CtReceiving: {effects:?}"
    );
    sim.filter = None;
    sim.run(1, 200);
    sim.assert_keys_agree(1);
}

// ---- ACK routing and CONF -----------------------------------------------------

fn to_ct_sending(sim: &mut Sim) {
    sim.absorb = Absorb::Never;
    // Keep I from ever confirming R by losing every ACK.
    sim.filter = Some(Box::new(|_, m| matches!(m, Msg::Ack(_))));
    run_until(sim, 1, 200, |s| {
        s.r.phase() == Phase::CtSending && s.i.phase() == Phase::AwaitEk
    });
}

fn conf_ack(sim: &Sim) -> Vec<u8> {
    for m in &sim.i.sent {
        if let Msg::Ack(a) = m {
            return a.clone();
        }
    }
    panic!("I sent no ACK");
}

#[test]
fn m5c1a_stale_or_foreign_ack_does_not_confirm() {
    let mut sim = Sim::new(MESHTASTIC);
    to_ct_sending(&mut sim);
    let good = conf_ack(&sim);
    let mut wrong_epoch = good.clone();
    wrong_epoch[..2].copy_from_slice(&ct_id(2).to_be_bytes());
    assert_rejected(&mut sim, Role::R, Event::Ack(&wrong_epoch), Fail::B01);
    let mut ek_kind = good.clone();
    ek_kind[..2].copy_from_slice(&ek_id(1).to_be_bytes());
    assert_rejected(&mut sim, Role::R, Event::Ack(&ek_kind), Fail::B01);
    // A v0.3-shaped 2-byte ACK.
    assert_rejected(&mut sim, Role::R, Event::Ack(&good[..2]), Fail::B01);
    assert_eq!(sim.r.st.queued(), Some((1, false)));
    assert_eq!(sim.r.phase(), Phase::CtSending);
}

#[test]
fn m5c1a_valid_conf_confirms_and_advances() {
    let mut sim = Sim::new(MESHTASTIC);
    to_ct_sending(&mut sim);
    let good = conf_ack(&sim);
    let p = sim.p;
    sim.r.event(&p, Event::Ack(&good)).expect("CONF accepted");
    assert_eq!(sim.r.st.queued(), Some((1, true)));
    assert_eq!((sim.r.phase(), sim.r.st.epoch()), (Phase::Idle, 2));
    // Emission of CT stopped.
    assert!(sim.r.event(&p, Event::Slot).unwrap().is_empty());
}

#[test]
fn m5c1a_forged_conf_halts_b06_and_erases_secrets() {
    let mut sim = Sim::new(MESHTASTIC);
    to_ct_sending(&mut sim);
    let mut bad = conf_ack(&sim);
    bad[33] ^= 0x01;
    let p = sim.p;
    let effects = sim
        .r
        .event(&p, Event::Ack(&bad))
        .expect("a halt is a committed step");
    assert!(effects.contains(&cairn_core::rekey::Effect::Halt(Fail::B06)));
    assert_eq!(sim.r.phase(), Phase::Halted(Fail::B06));
    assert_eq!(sim.r.stored.len(), OFF_BODY);
    assert!(
        sim.r.stored[OFF_HALT + 1..].iter().all(|&b| b == 0),
        "halt erases A, queue, objects"
    );
    // Every later event is rejected with the first id.
    for ev in [Event::Slot, Event::Due, Event::Ack(&bad), Event::PeerAbsorb] {
        match sim.r.try_event(&p, ev) {
            Err(RekeyError::Halted(Fail::B06)) => {}
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("Halted accepted an event"),
        }
    }
}

#[test]
fn m5c1a_duplicate_conf_after_completion_is_b01_never_verified() {
    let mut sim = Sim::new(MESHTASTIC);
    to_ct_sending(&mut sim);
    let good = conf_ack(&sim);
    let p = sim.p;
    sim.r.event(&p, Event::Ack(&good)).unwrap();
    assert_rejected(&mut sim, Role::R, Event::Ack(&good), Fail::B01);
    // A tampered copy is not verified either (it would halt B-06 if it were).
    let mut bad = good.clone();
    bad[20] ^= 0xFF;
    assert_rejected(&mut sim, Role::R, Event::Ack(&bad), Fail::B01);
    // Also after a reboot.
    sim.r.reboot();
    assert_rejected(&mut sim, Role::R, Event::Ack(&bad), Fail::B01);
}

// ---- object MACs ---------------------------------------------------------------

#[test]
fn m5c1a_bad_ek_mac_halts_b02_before_any_draw() {
    let mut sim = Sim::new(MESHTASTIC);
    let ek = valid_ek(9);
    let mut obj = ek.to_vec();
    let mut tag = kdf::mac_ek(&a1(), 1, &ek).unwrap();
    tag[0] ^= 1;
    obj.extend_from_slice(&tag);
    let draws = sim.r.rng.draws.get();
    let p = sim.p;
    for c in chunks_of(ek_id(1), &obj, 206, 0) {
        let _ = sim.r.event(&p, Event::Chunk(&c));
    }
    assert_eq!(sim.r.phase(), Phase::Halted(Fail::B02));
    assert_eq!(sim.r.rng.draws.get(), draws, "no randomness drawn");
    assert_eq!(sim.r.st.queued(), None);
}

#[test]
fn m5c1a_valid_ek_object_built_outside_is_accepted() {
    let mut sim = Sim::new(MESHTASTIC);
    let ek = valid_ek(9);
    let mut obj = ek.to_vec();
    obj.extend_from_slice(&kdf::mac_ek(&a1(), 1, &ek).unwrap());
    let p = sim.p;
    for c in chunks_of(ek_id(1), &obj, 206, 0) {
        sim.r.event(&p, Event::Chunk(&c)).unwrap();
    }
    assert_eq!(sim.r.phase(), Phase::EkReceived);
    assert_eq!(&sim.r.stored[OFF_BODY..], &ek[..], "EkReceived stores ek");
}

#[test]
fn m5c1a_bad_ct_mac_halts_b04_and_erases_the_seed() {
    let mut sim = Sim::new(MESHTASTIC);
    let ek_obj = ek_object(&mut sim);
    assert_eq!(sim.i.phase(), Phase::EkSending);
    let auth_before = sim.i.stored[OFF_AUTH..OFF_AUTH + 64].to_vec();
    // A real encapsulation to I's ek, MACed under a wrong key.
    let ek: [u8; 1184] = ek_obj[..1184].try_into().unwrap();
    let (ct, _) = mlkem768::encaps_derand(&ek, &SecretBytes::new([3u8; 32])).unwrap();
    let mut obj = ct.to_vec();
    obj.extend_from_slice(&[0xAB; 32]);
    let p = sim.p;
    for c in chunks_of(ct_id(1), &obj, 206, 0) {
        let _ = sim.i.event(&p, Event::Chunk(&c));
    }
    assert_eq!(sim.i.phase(), Phase::Halted(Fail::B04));
    assert_eq!(sim.i.st.queued(), None, "no key queued");
    assert!(
        !contains(&sim.i.stored, &auth_before[..32]),
        "A erased by the halt"
    );
    assert_eq!(sim.i.stored.len(), OFF_BODY, "seed erased");
}

/// Distinguishes updated keying from old keying (council Q5 (b)): an attacker
/// who knows A(1) (here: B_init) but not the peer's dk substitutes its own
/// encapsulation to the public ek and MACs it under A(1). Under old keying it
/// would be accepted; under the updated authenticator it halts.
#[test]
fn m5c1a_substituted_ct_under_the_old_authenticator_halts_b04() {
    let mut sim = Sim::new(MESHTASTIC);
    let ek_obj = ek_object(&mut sim);
    let ek: [u8; 1184] = ek_obj[..1184].try_into().unwrap();
    let (ct, _) = mlkem768::encaps_derand(&ek, &SecretBytes::new([4u8; 32])).unwrap();
    let mut obj = ct.to_vec();
    obj.extend_from_slice(&kdf::mac_ct(&a1(), 1, &ct).unwrap());
    let p = sim.p;
    for c in chunks_of(ct_id(1), &obj, 206, 0) {
        let _ = sim.i.event(&p, Event::Chunk(&c));
    }
    assert_eq!(sim.i.phase(), Phase::Halted(Fail::B04));
}

/// The full-copy attacker, for contrast: it knows A(1) and computes the
/// updated authenticator from its own ss, so its CT is accepted. This is the
/// P5i case ("not provided"); the test pins that the machine does not claim more.
#[test]
fn m5c1a_full_copy_attacker_ct_is_accepted_as_p5i_says() {
    let mut sim = Sim::new(MESHTASTIC);
    let ek_obj = ek_object(&mut sim);
    let ek: [u8; 1184] = ek_obj[..1184].try_into().unwrap();
    let (ct, ss) = mlkem768::encaps_derand(&ek, &SecretBytes::new([5u8; 32])).unwrap();
    let (_k_pq, k_auth) = kdf::derive(&ss, 1, &ek, &ct).unwrap();
    let a2 = kdf::update(&a1(), 1, &k_auth).unwrap();
    let mut obj = ct.to_vec();
    obj.extend_from_slice(&kdf::mac_ct(&a2, 1, &ct).unwrap());
    let p = sim.p;
    for c in chunks_of(ct_id(1), &obj, 206, 0) {
        let _ = sim.i.event(&p, Event::Chunk(&c));
    }
    assert_eq!(sim.i.phase(), Phase::AwaitEk);
    assert_eq!(sim.i.st.queued(), Some((1, true)));
}

// ---- reboot: duplicates are never verified (M5 review e16) ----------------------

#[test]
fn m5c1a_ek_chunks_after_reboot_in_ek_received_are_late_not_verified() {
    let mut sim = Sim::new(MESHTASTIC);
    run_until(&mut sim, 1, 50, |s| s.r.phase() == Phase::EkReceived);
    sim.r.reboot();
    // A different object under the same id: verifying it would halt B-02.
    let ek = valid_ek(11);
    let mut obj = ek.to_vec();
    obj.extend_from_slice(&[0u8; 32]);
    let p = sim.p;
    for c in chunks_of(ek_id(1), &obj, 206, 0) {
        let effects = sim.r.event(&p, Event::Chunk(&c)).expect("Late is accepted");
        assert_eq!(effects, vec![cairn_core::rekey::Effect::LateNoEffect]);
    }
    assert_eq!(sim.r.phase(), Phase::EkReceived);
    sim.filter = None;
    sim.run(1, 200);
    sim.assert_keys_agree(1);
}

#[test]
fn m5c1a_late_ct_after_reboot_resends_the_stored_conf_without_verifying() {
    let mut sim = Sim::new(MESHTASTIC);
    to_ct_sending(&mut sim);
    let good = conf_ack(&sim);
    sim.i.reboot();
    let bogus = chunks_of(ct_id(1), &[0xEE; 1120], 206, 0);
    let p = sim.p;
    let effects = sim
        .i
        .event(&p, Event::Chunk(&bogus[0]))
        .expect("Late CT accepted");
    assert_eq!(effects, vec![cairn_core::rekey::Effect::SendAck(good)]);
    assert_eq!(sim.i.phase(), Phase::AwaitEk);
}

// ---- the stored record -------------------------------------------------------

#[test]
fn m5c1a_inconsistent_record_fails_load_s02() {
    let sim = Sim::new(MESHTASTIC);
    let good = sim.r.stored.clone();
    assert_eq!(good.len(), OFF_BODY);
    assert!(Rekey::decode(&good).is_ok());
    let s02 = |b: &[u8]| matches!(Rekey::decode(b), Err(RekeyError::Reject(Fail::S02)));
    let mut b = good.clone();
    b[OFF_ROLE] = 0x00; // I in AwaitEk(1): wrong role for epoch 1 (M5-F1)
    assert!(s02(&b), "role inconsistent with the phase for e");
    let mut b = good.clone();
    b[OFF_PHASE] = 0x00; // R in Idle(1)
    assert!(s02(&b));
    let mut b = good.clone();
    b[OFF_VERSION] = 2;
    assert!(s02(&b));
    let mut b = good.clone();
    b[OFF_EPOCH..OFF_EPOCH + 8].copy_from_slice(&0u64.to_be_bytes());
    assert!(s02(&b), "epoch 0");
    let mut b = good.clone();
    b[OFF_QLEN] = 2;
    assert!(s02(&b), "capacity one");
    let mut b = good.clone();
    b[OFF_EMIT] = 255;
    assert!(s02(&b));
    assert!(s02(&good[..OFF_BODY - 1]));
    let mut b = good.clone();
    b.push(0);
    assert!(s02(&b), "body length must match the phase");
}

#[test]
fn m5c1a_epoch_limit_halts_b05_before_keygen() {
    let sim = Sim::new(MESHTASTIC);
    // I's record at epoch 2^64 - 1 (odd: I is the ek sender, Idle).
    let mut b = sim.i.stored.clone();
    b[OFF_EPOCH..OFF_EPOCH + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    let st = Rekey::decode(&b).expect("a consistent record");
    let mut h = rng(1);
    let step = st
        .on_event(&MESHTASTIC, Event::Due, Some(&mut h.rng))
        .expect("halt step");
    assert_eq!(step.next.phase(), Phase::Halted(Fail::B05));
    assert_eq!(h.draws.get(), 0, "no KeyGen draw");
    assert!(step
        .effects
        .iter()
        .all(|e| !matches!(e, cairn_core::rekey::Effect::SendChunk(_))));
}
