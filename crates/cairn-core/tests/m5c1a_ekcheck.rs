//! M5 oracle (C1a), part 7: the FIPS 203 §7.2 encapsulation-key check runs
//! before encapsulation, after the MAC, and halts with B-03.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8 T5, §10. The keys are the NIST
//! ACVP ML-KEM-768 `encapsulationKeyCheck` cases already vendored in
//! `crates/cairn-primitives/tests/vectors/mlkem_encapdecap_acvp.json` (source
//! and hashes in that folder's SOURCE.md); this test only reads the file.

mod m5c1a_support;

use cairn_core::rekey::{kdf, Event, Fail, Phase};
use cairn_core::Role;
use cairn_primitives::{mlkem768, SecretBytes};
use m5c1a_support::*;

const ACVP: &str = include_str!("../../cairn-primitives/tests/vectors/mlkem_encapdecap_acvp.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The ML-KEM-768 `encapsulationKeyCheck` cases as (ek, testPassed). The file is
/// pretty-printed JSON with one field per line; this reads it line by line.
fn ek_check_cases() -> Vec<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let (mut function, mut set) = (String::new(), String::new());
    let mut ek: Option<Vec<u8>> = None;
    for line in ACVP.lines() {
        let l = line.trim().trim_end_matches(',');
        let field = |name: &str| -> Option<String> {
            l.strip_prefix(&format!("\"{name}\": "))
                .map(|v| v.trim_matches('"').to_string())
        };
        if let Some(v) = field("function") {
            function = v;
        } else if let Some(v) = field("parameterSet") {
            set = v;
        } else if function == "encapsulationKeyCheck" && set == "ML-KEM-768" {
            if let Some(v) = field("ek") {
                ek = Some(unhex(&v));
            } else if let Some(v) = field("testPassed") {
                out.push((ek.take().expect("ek before testPassed"), v == "true"));
            }
        }
    }
    out
}

fn deliver_ek(r: &mut Party, ek: &[u8], tag: [u8; 32]) {
    let mut obj = ek.to_vec();
    obj.extend_from_slice(&tag);
    for c in chunks_of(ek_id(1), &obj, 206, 0) {
        let _ = r.event(&MESHTASTIC, Event::Chunk(&c));
    }
}

#[test]
fn m5c1a_acvp_cases_are_read() {
    let cases = ek_check_cases();
    assert_eq!(cases.len(), 10);
    assert!(cases.iter().any(|c| c.1) && cases.iter().any(|c| !c.1));
    assert!(cases.iter().all(|c| c.0.len() == 1184));
}

#[test]
fn m5c1a_acvp_invalid_keys_halt_b03_without_drawing() {
    let a1 = kdf::init(&b_init()).expect("A(1)");
    for (ek, passed) in ek_check_cases().into_iter().filter(|c| !c.1) {
        let mut r = Party::new(Role::R, 50);
        deliver_ek(&mut r, &ek, kdf::mac_ek(&a1, 1, &ek).unwrap());
        assert!(!passed);
        assert_eq!(r.phase(), Phase::Halted(Fail::B03));
        assert_eq!(r.rng.draws.get(), 0, "no randomness drawn");
        assert_eq!(r.st.queued(), None);
    }
}

#[test]
fn m5c1a_acvp_valid_keys_pass_and_are_encapsulated_to() {
    let a1 = kdf::init(&b_init()).expect("A(1)");
    for (ek, _) in ek_check_cases().into_iter().filter(|c| c.1) {
        let mut r = Party::new(Role::R, 50);
        deliver_ek(&mut r, &ek, kdf::mac_ek(&a1, 1, &ek).unwrap());
        assert_eq!(r.phase(), Phase::EkReceived);
        r.event(&MESHTASTIC, Event::Slot).unwrap();
        assert_eq!(r.phase(), Phase::CtSending);
        assert_eq!(r.st.queued(), Some((1, false)));
    }
}

#[test]
fn m5c1a_out_of_range_coefficient_halts_b03() {
    let (_, mut ek) = mlkem768::keygen_derand(&SecretBytes::new([8u8; 64])).unwrap();
    // First 12-bit coefficient := 4095, the largest 12-bit value, which is
    // outside ML-KEM's modulus range (FIPS 203 §7.2 modulus check).
    ek[0] = 0xFF;
    ek[1] |= 0x0F;
    assert!(
        mlkem768::encaps_derand(&ek, &SecretBytes::new([1u8; 32])).is_err(),
        "control"
    );
    let a1 = kdf::init(&b_init()).unwrap();
    let mut r = Party::new(Role::R, 50);
    deliver_ek(&mut r, &ek, kdf::mac_ek(&a1, 1, &ek).unwrap());
    assert_eq!(r.phase(), Phase::Halted(Fail::B03));
}

#[test]
fn m5c1a_mac_is_checked_before_the_ek_check() {
    let (ek, _) = ek_check_cases().into_iter().find(|c| !c.1).unwrap();
    let mut r = Party::new(Role::R, 50);
    deliver_ek(&mut r, &ek, [0u8; 32]);
    assert_eq!(
        r.phase(),
        Phase::Halted(Fail::B02),
        "B-02 decides before B-03"
    );
}
