//! Tests that kill the mutants `make mutants GROUP=rekey` found surviving in
//! the C1a rekey machine (unit "B", 2026-12-11). AI-written, no human review.
//! Each test names the mutants it kills; the list and the equivalent mutants
//! are in `stages/03_verify/output/2026-12-11-mutants.md`.
//!
//! Every size, code and allowance below is copied from
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` (SHA-256
//! `726d273bd09fdc3a87ff93026d6f3b9256d3c6c4475ba2bd4b9cb03ac7850062`): §10
//! (halt codes), §12 (P, n_A, n_B, 20% column), §6 (record layout, through the
//! offsets of `m5c1a_support`), and from `docs/spec/cairn-wire-v0.3.md` §11
//! rows C-01 to C-08 (header bounds 6 + 32, 249, k 1..=64, index 255).

mod m5c1a_support;

use cairn_core::profile::Profile;
use cairn_core::rekey::{
    params_for, Effect, Event, Fail, Params, Phase, Rekey, RekeyError, COLD_HEADER_LEN,
    EK_OBJECT_LEN,
};
use cairn_core::{Role, MESHCORE, MESHTASTIC as MESHTASTIC_PROFILE, RETICULUM};
use m5c1a_support::*;

/// Asserts a rejection with exactly `id`, and no state change.
fn rejects(p: &mut Party, params: &Params, ev: Event<'_>, id: Fail) {
    let before = p.st.encode();
    match p.try_event(params, ev) {
        Err(RekeyError::Reject(got)) => assert_eq!(got, id, "expected {}", id.as_str()),
        Err(e) => panic!("expected Reject({}), got {e:?}", id.as_str()),
        Ok(s) => panic!("expected Reject({}), got Ok {:?}", id.as_str(), s.effects),
    }
    assert_eq!(p.st.encode(), before);
}

// ---- Fail::as_str (mod.rs:79) ------------------------------------------------

#[test]
fn mut_rekey_fail_ids_print_as_the_failure_table() {
    let rows = [
        (Fail::B01, "B-01"),
        (Fail::B02, "B-02"),
        (Fail::B03, "B-03"),
        (Fail::B04, "B-04"),
        (Fail::B05, "B-05"),
        (Fail::B06, "B-06"),
        (Fail::R02, "R-02"),
        (Fail::R05, "R-05"),
        (Fail::C01, "C-01"),
        (Fail::C02, "C-02"),
        (Fail::C03, "C-03"),
        (Fail::C04, "C-04"),
        (Fail::C05, "C-05"),
        (Fail::C06, "C-06"),
        (Fail::C07, "C-07"),
        (Fail::C08, "C-08"),
        (Fail::S02, "S-02"),
    ];
    for (id, text) in rows {
        assert_eq!(id.as_str(), text);
    }
}

// ---- params_for (mod.rs:355-358): the §12 table, 20% column ------------------

#[test]
fn mut_rekey_params_follow_the_section_12_table() {
    let row = |payload: usize, n_a: u16, n_b: u16| Params {
        payload,
        allowance_sender: n_a,
        allowance_receiver: n_b,
    };
    assert_eq!(params_for(&MESHTASTIC_PROFILE), row(206, 10, 11));
    assert_eq!(params_for(&MESHCORE), row(155, 13, 14));
    assert_eq!(params_for(&RETICULUM), row(249, 9, 9));
    // "Meshtastic, PKC overhead inside": P = 194 (no named profile carries it).
    let pkc = Profile {
        chunk_payload: 194,
        ..MESHTASTIC_PROFILE
    };
    assert_eq!(params_for(&pkc), row(194, 12, 11));
}

// ---- halt codes (record.rs:33-39, 46-52) -------------------------------------

#[test]
fn mut_rekey_halted_records_load_and_store_with_the_section_10_codes() {
    let rows = [
        (Fail::B02, 0x02u8),
        (Fail::B03, 0x03),
        (Fail::B04, 0x04),
        (Fail::B05, 0x05),
        (Fail::B06, 0x06),
        (Fail::R02, 0x12),
        (Fail::R05, 0x15),
    ];
    for (id, code) in rows {
        // §6: version 0x01, role, epoch, phase 0x06 (Halted), halt_id, then zeros.
        let mut rec = vec![0u8; COLD_HEADER_LEN];
        rec[OFF_VERSION] = 0x01;
        rec[OFF_ROLE] = 0x01;
        rec[OFF_EPOCH..OFF_EPOCH + 8].copy_from_slice(&3u64.to_be_bytes());
        rec[OFF_PHASE] = 0x06;
        rec[OFF_HALT] = code;
        let st = Rekey::decode(&rec).unwrap_or_else(|e| panic!("{}: {e:?}", id.as_str()));
        assert_eq!(st.phase(), Phase::Halted(id));
        assert_eq!(st.encode(), rec, "{} re-encodes", id.as_str());
    }
}

// ---- chunk header bounds (machine.rs:284-297) --------------------------------

/// An EK-kind chunk of epoch 1 with this payload length, k and object_len.
fn chunk(payload: usize, k: u8, object_len: u16) -> Vec<u8> {
    let mut c = Vec::with_capacity(6 + payload);
    c.extend_from_slice(&ek_id(1).to_be_bytes());
    c.push(k);
    c.push(0);
    c.extend_from_slice(&object_len.to_be_bytes());
    c.resize(6 + payload, 0x33);
    c
}

#[test]
fn mut_rekey_chunk_header_bounds_are_exact() {
    let p = MESHTASTIC;
    let mut r = Party::new(Role::R, 5);
    // Payload 32 and 249 pass C-01 (and stop at C-06: not the EK length).
    rejects(&mut r, &p, Event::Chunk(&chunk(32, 1, 32)), Fail::C06);
    rejects(&mut r, &p, Event::Chunk(&chunk(249, 1, 249)), Fail::C06);
    // Payload 31 and 250 are C-01.
    rejects(&mut r, &p, Event::Chunk(&chunk(31, 1, 31)), Fail::C01);
    rejects(&mut r, &p, Event::Chunk(&chunk(250, 1, 250)), Fail::C01);
    // k = 64 passes C-02.
    rejects(&mut r, &p, Event::Chunk(&chunk(32, 64, 32)), Fail::C06);
    // object_len = k x payload passes C-04; one more is C-04.
    rejects(&mut r, &p, Event::Chunk(&chunk(40, 3, 120)), Fail::C06);
    rejects(&mut r, &p, Event::Chunk(&chunk(40, 3, 121)), Fail::C04);
    rejects(&mut r, &p, Event::Chunk(&chunk(249, 64, 15_936)), Fail::C06);
    rejects(&mut r, &p, Event::Chunk(&chunk(249, 64, 15_937)), Fail::C04);
}

// ---- driving a real exchange ------------------------------------------------

/// I from Idle to EkSending; returns the first `n` EK chunks it emits.
fn ek_chunks(i: &mut Party, p: &Params, n: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    i.event(p, Event::Due).expect("DUE");
    assert_eq!(i.phase(), Phase::EkSending);
    while out.len() < n {
        for e in i.event(p, Event::Slot).expect("SLOT") {
            if let Effect::SendChunk(c) = e {
                out.push(c);
            }
        }
    }
    out
}

/// R in EkReceived(1), and I in EkSending(1).
fn r_ek_received(p: &Params) -> (Party, Party) {
    let mut i = Party::new(Role::I, 1_000);
    let mut r = Party::new(Role::R, 9_000_000);
    let k = EK_OBJECT_LEN.div_ceil(p.payload);
    for c in ek_chunks(&mut i, p, k) {
        r.event(p, Event::Chunk(&c)).expect("EK chunk");
    }
    assert_eq!(r.phase(), Phase::EkReceived);
    (i, r)
}

#[test]
fn mut_rekey_ct_chunk_naming_epoch_zero_at_epoch_one_is_b01() {
    // machine.rs:335 (`>` to `>=`, `&&` to `||`): at e = 1 there is no e - 1,
    // so a CT chunk whose field is 0 is Other (B-01), not Late (C-08).
    let p = MESHTASTIC;
    let (_, mut r) = r_ek_received(&p);
    let ct_epoch0 = chunks_of(ct_id(0), &[9u8; 1120], p.payload, 0)[0].clone();
    rejects(&mut r, &p, Event::Chunk(&ct_epoch0), Fail::B01);
}

#[test]
fn mut_rekey_first_ek_chunk_keeps_await_ek() {
    // machine.rs:396 (`==` to `!=`): T3 belongs to EkSending only.
    let p = MESHTASTIC;
    let mut i = Party::new(Role::I, 1_000);
    let mut r = Party::new(Role::R, 9_000_000);
    let c = ek_chunks(&mut i, &p, 1).remove(0);
    let step = r.try_event(&p, Event::Chunk(&c)).expect("first EK chunk");
    assert_eq!(step.next.phase(), Phase::AwaitEk);
    assert!(step.effects.is_empty(), "{:?}", step.effects);
}

#[test]
fn mut_rekey_same_object_other_payload_length_is_c05() {
    // machine.rs:387 (second `||` to `&&`): payload 206 and 207 both give
    // k = 6 for the 1216-byte EK object; the length differs, so C-05.
    let p = MESHTASTIC;
    let mut r = Party::new(Role::R, 9_000_000);
    let a = chunks_of(ek_id(1), &[4u8; 1216], 206, 0);
    let b = chunks_of(ek_id(1), &[4u8; 1216], 207, 0);
    assert_eq!(a[0][2], b[0][2], "same k");
    r.event(&p, Event::Chunk(&a[0])).expect("first chunk");
    rejects(&mut r, &p, Event::Chunk(&b[1]), Fail::C05);
}

#[test]
fn mut_rekey_ct_sender_stops_at_its_allowance() {
    // machine.rs:173 (guard to `true`, `<` to `<=`): n_B = 11 chunks, then none
    // until REFILL.
    let p = MESHTASTIC;
    let (_, mut r) = r_ek_received(&p);
    let mut sent = 0usize;
    for _ in 0..40 {
        for e in r.event(&p, Event::Slot).expect("SLOT") {
            if matches!(e, Effect::SendChunk(_)) {
                sent += 1;
            }
        }
    }
    assert_eq!(r.phase(), Phase::CtSending);
    assert_eq!(sent, usize::from(p.allowance_receiver));
    assert_eq!(r.st.allowance_used(), p.allowance_receiver);
}

#[test]
fn mut_rekey_refill_before_the_allowance_is_spent_changes_nothing() {
    // machine.rs:265 (`<` to `>`): REFILL resets only a spent allowance.
    let p = MESHTASTIC;
    let mut i = Party::new(Role::I, 1_000);
    ek_chunks(&mut i, &p, 2);
    let used = i.st.allowance_used();
    assert!(used > 0 && used < p.allowance_sender);
    let before = i.st.encode();
    let step = i.try_event(&p, Event::Refill).expect("REFILL");
    assert_eq!(step.next.allowance_used(), used);
    assert_eq!(step.next.encode(), before);
}

// ---- record consistency (record.rs:199, 211) ---------------------------------

/// A §6 record with no phase body: I, Idle, epoch `e` (I sends ek in odd epochs).
fn idle_record(role: Role, phase: u8, e: u64) -> Vec<u8> {
    let mut rec = vec![0u8; COLD_HEADER_LEN];
    rec[OFF_VERSION] = 0x01;
    rec[OFF_ROLE] = match role {
        Role::I => 0x00,
        Role::R => 0x01,
    };
    rec[OFF_EPOCH..OFF_EPOCH + 8].copy_from_slice(&e.to_be_bytes());
    rec[OFF_PHASE] = phase;
    rec[OFF_AUTH..OFF_AUTH + 64].fill(0x42);
    rec
}

fn with_queue(mut rec: Vec<u8>, qe: u64, confirmed: bool) -> Vec<u8> {
    rec[OFF_QLEN] = 0x01;
    rec[OFF_QEPOCH..OFF_QEPOCH + 8].copy_from_slice(&qe.to_be_bytes());
    rec[OFF_QCONF] = u8::from(confirmed);
    rec[OFF_QKEY..OFF_QKEY + 32].fill(0x24);
    rec
}

fn loads(rec: &[u8]) -> bool {
    match Rekey::decode(rec) {
        Ok(_) => true,
        Err(RekeyError::Reject(Fail::S02)) => false,
        Err(e) => panic!("{e:?}"),
    }
}

#[test]
fn mut_rekey_a_queued_key_outside_an_epoch_must_be_confirmed_and_of_e_minus_1() {
    // record.rs:199 (`&&` to `||` twice, `>` to `>=`).
    let idle = 0x00;
    assert!(loads(&idle_record(Role::I, idle, 3)), "control: empty queue");
    assert!(loads(&with_queue(idle_record(Role::I, idle, 3), 2, true)), "control");
    assert!(!loads(&with_queue(idle_record(Role::I, idle, 3), 2, false)), "unconfirmed");
    assert!(!loads(&with_queue(idle_record(Role::I, idle, 3), 1, true)), "not e - 1");
    assert!(!loads(&with_queue(idle_record(Role::I, idle, 1), 0, true)), "e = 1");
}

#[test]
fn mut_rekey_a_stored_conf_belongs_to_await_ek_only() {
    // record.rs:211 (guard to `true`). R waits for ek in odd epochs.
    let mut await_ek = idle_record(Role::R, 0x03, 3);
    await_ek[OFF_CONFP] = 0x01;
    await_ek[OFF_CONF..OFF_CONF + 32].fill(0x77);
    assert!(loads(&await_ek), "control: AwaitEk keeps CONF(e-1)");
    let mut idle = idle_record(Role::I, 0x00, 3);
    idle[OFF_CONFP] = 0x01;
    idle[OFF_CONF..OFF_CONF + 32].fill(0x77);
    assert!(!loads(&idle));
}
