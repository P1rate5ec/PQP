//! Known answers for the §17 key schedule (draft `docs/spec-drafts/v0.4/contacts.md`).
//!
//! Every expected value is in `tests/kat/kat_values.txt`, written by
//! `tests/kat/gen_kat.py`: an independent python3.11 computation with the standard library
//! only (hashlib, hmac; HKDF written out from RFC 5869 and self-checked against the RFC's
//! three SHA-256 cases; Combine written out from v0.3 §4.2), which reads the labels and
//! sizes from the draft. Regenerate with
//! `python3.11 -I crates/cairn-contacts/tests/kat/gen_kat.py crates/cairn-contacts/tests/kat/kat_values.txt`.
//! The inputs are the script's `pat(tag, n)` byte patterns, rebuilt here.
//! AI-written, no human review.

use cairn_contacts::kdf::{self, ColdSecrets, IntroSecrets};
use cairn_contacts::*;

const KAT: &str = include_str!("kat/kat_values.txt");

fn kat(name: &str) -> Vec<u8> {
    for line in KAT.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            if let Some(hex) = rest.strip_prefix(" = ") {
                return (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                    .collect();
            }
        }
    }
    panic!("no KAT value {name}");
}

fn pat(tag: usize, n: usize) -> Vec<u8> {
    (0..n).map(|i| ((tag * 31 + i * 7) & 0xff) as u8).collect()
}
fn a32(tag: usize) -> [u8; 32] {
    pat(tag, 32).try_into().unwrap()
}
fn ct(tag: usize) -> [u8; XWING_CT_LEN] {
    pat(tag, XWING_CT_LEN).try_into().unwrap()
}
fn ek(tag: usize) -> [u8; XWING_EK_LEN] {
    pat(tag, XWING_EK_LEN).try_into().unwrap()
}

#[test]
fn kat_revocation_hash_and_labels() {
    assert_eq!(
        kdf::revocation_hash(&a32(1)).unwrap().to_vec(),
        kat("revocation_hash")
    );
    // The §17.2 table, read from the draft, is exactly LABELS; no label of a use is a
    // prefix of another, and none equals or extends a v0.3 label (draft §17.2, first bullet
    // of "Changes").
    let draft = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/spec-drafts/v0.4/contacts.md"
    ))
    .unwrap();
    let table = draft.split("## §17.2 Labels").nth(1).unwrap();
    let table = table.split("\n## ").next().unwrap();
    let from_draft: Vec<&str> = table
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split('`').next())
        .filter(|l| l.starts_with("cairn/v1/"))
        .collect();
    assert_eq!(from_draft, LABELS.to_vec());
    for a in LABELS {
        for b in LABELS {
            assert!(a == b || !b.starts_with(a), "{a} is a prefix of {b}");
        }
        for old in cairn_core::labels::ALL {
            assert!(!a.starts_with(old) && !old.starts_with(a), "{a} vs {old}");
        }
    }
}

#[test]
fn kat_introduction_schedule() {
    let (intro, fp_i, fp_r, seed) = (a32(2), a32(3), a32(4), a32(5));
    let (ss_r, ct_r, ek_r) = (a32(6), ct(7), ek(8));
    assert_eq!(
        kdf::intro_early_root(&intro, &fp_i, &fp_r, &seed)
            .unwrap()
            .expose()
            .to_vec(),
        kat("intro_early_root")
    );
    assert_eq!(
        kdf::intro_h1_key(&intro, &fp_i, &fp_r, &seed, &ss_r, &ct_r, &ek_r)
            .unwrap()
            .expose()
            .to_vec(),
        kat("intro_h1_key")
    );
    assert_eq!(
        kdf::intro_transcript(
            &pat(9, 1 + XWING_CT_LEN + AEAD_TAG_LEN),
            &pat(10, 1 + XWING_CT_LEN)
        )
        .unwrap()
        .to_vec(),
        kat("intro_transcript")
    );
    let (ss_i, ct_i, ek_i) = (a32(12), ct(13), ek(14));
    let s = IntroSecrets {
        seed: &seed,
        ss_r: &ss_r,
        ct_r: &ct_r,
        ek_r: &ek_r,
        ss_i: &ss_i,
        ct_i: &ct_i,
        ek_i: &ek_i,
    };
    assert_eq!(
        kdf::intro_root(&intro, &fp_i, &fp_r, &a32(11), &s)
            .unwrap()
            .expose()
            .to_vec(),
        kat("intro_root")
    );
    let (ki, kr) = kdf::intro_confirm_keys(&SecretBytes::new(a32(15))).unwrap();
    assert_eq!(ki.expose().to_vec(), kat("intro_confirm_i"));
    assert_eq!(kr.expose().to_vec(), kat("intro_confirm_r"));
}

#[test]
fn kat_cold_schedule() {
    let serial = 0x0102_0304;
    let fp_b = a32(16);
    let (ss1, ct1, mtk_ek) = (a32(17), ct(18), ek(19));
    assert_eq!(
        kdf::cold_first_key(&fp_b, serial, &ss1, &ct1, &mtk_ek)
            .unwrap()
            .expose()
            .to_vec(),
        kat("cold_first_key")
    );
    assert_eq!(
        kdf::cold_replay_id(&ct1).unwrap().to_vec(),
        kat("cold_replay_id")
    );
    assert_eq!(
        kdf::cold_transcript(&pat(20, 2500), &pat(21, 1 + XWING_CT_LEN))
            .unwrap()
            .to_vec(),
        kat("cold_transcript")
    );
    let (ss2, ct2, ek_a) = (a32(24), ct(25), ek(26));
    let s = ColdSecrets {
        serial,
        ss1: &ss1,
        ct1: &ct1,
        mtk_ek: &mtk_ek,
        ss2: &ss2,
        ct2: &ct2,
        ek_i: &ek_a,
    };
    let (fp_a, th) = (a32(22), a32(23));
    assert_eq!(
        kdf::cold_reply_key(&fp_a, &fp_b, &th, &s)
            .unwrap()
            .expose()
            .to_vec(),
        kat("cold_reply_key")
    );
    assert_eq!(
        kdf::cold_root(&fp_a, &fp_b, &th, &s)
            .unwrap()
            .expose()
            .to_vec(),
        kat("cold_root")
    );
    assert_eq!(
        kdf::cold_confirm_key(&SecretBytes::new(a32(27)))
            .unwrap()
            .expose()
            .to_vec(),
        kat("cold_confirm_key")
    );
}

#[test]
fn kat_group_chain_three_positions() {
    let mut ck = SecretBytes::new(a32(28));
    for n in 0..3 {
        let (mk, nonce, tag) = kdf::group_position(&ck).unwrap();
        assert_eq!(mk.expose().to_vec(), kat(&format!("group_mk_{n}")));
        assert_eq!(nonce.to_vec(), kat(&format!("group_nonce_{n}")));
        assert_eq!(tag.to_vec(), kat(&format!("group_tag_{n}")));
        ck = kdf::group_next(&ck).unwrap();
        assert_eq!(ck.expose().to_vec(), kat(&format!("group_ck_{}", n + 1)));
    }
}
