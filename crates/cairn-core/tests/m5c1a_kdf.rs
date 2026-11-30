//! M5 oracle (C1a), part 1: constants, labels, identifiers, roles and the key
//! schedule against independent known-answer values.
//!
//! AI-written 2026-11-30 (LLM council chair), no human review. Rule list:
//! `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §2 to §5. The known-answer values
//! below were computed by `scripts/m5c1a_kat.py` (python3.11 standard library
//! only; its HKDF reproduces the three RFC 5869 cases of
//! `crates/cairn-primitives/tests/vectors/hkdf_sha256_rfc5869.json`). Run:
//! `python3.11 -I scripts/m5c1a_kat.py`.

use cairn_core::labels;
use cairn_core::rekey::{
    ek_sender_of, kdf, object_id, Kind, ACK_LEN, CT_LEN, CT_OBJECT_LEN, EK_LEN, EK_OBJECT_LEN,
    MAC_LEN, PI, SEED_LEN,
};
use cairn_core::Role;
use cairn_primitives::SecretBytes;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn h32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

// Inputs, built exactly as `scripts/m5c1a_kat.py` builds them.
fn kat_b_init() -> SecretBytes<32> {
    SecretBytes::new(core::array::from_fn(|i| i as u8))
}
fn kat_ek() -> Vec<u8> {
    (0..1184).map(|i| ((i * 7 + 1) % 256) as u8).collect()
}
fn kat_ct() -> Vec<u8> {
    (0..1088).map(|i| ((i * 11 + 3) % 256) as u8).collect()
}
fn kat_ss() -> SecretBytes<32> {
    SecretBytes::new(core::array::from_fn(|i| 0x40 + i as u8))
}

// Output of `python3.11 -I scripts/m5c1a_kat.py`, 2026-11-30.
const A1_ROOT: &str = "92048e2b626363ab0ba51caf806b565e1987e22ef01caf3a2fd7332e88efa912";
const A1_MAC: &str = "500cdd7669d2781a68de043749f89a7d5635ed520adf81039c44e7c493a45c0e";
const MAC_EK_1: &str = "e47ca9e7541ca8f628324633d6bf6e921e0a99da55b2e6d1f495fd4b6952a40a";
const K_PQ_1: &str = "611eb248a3630a4ea38796f28ddca029b8914569c144b0c4678a004fcb045ac2";
const K_AUTH_1: &str = "f5074c2c5deb8451cc43f1478323b718395e109d157671fe797f02814644078b";
const A2_ROOT: &str = "e45aeb159fc50aee3c3adf9e9683fc8f5e9e13b8f063fbb9a15c5aae61aea7ac";
const A2_MAC: &str = "ea42dbb79cdebd84896052369ff520bb5b3786cf5b0d052295ddbdec59e6fd6f";
const MAC_CT_1: &str = "c72c10c7a06beea388f301ca5017f86c1190e571ebde838d4f6f3bf5b0104784";
const CONF_1: &str = "c6dc75a7edc3b49f43eefad544c290137e39cdf9f941be4b992cf8930e064a55";
const MAC_EK_2: &str = "53af62135da4d2fd197ca11231a11cc90b8316030bc74927c67b03e4e0e3ac4e";
const MAC_CT_1_OLD_KEYING: &str =
    "d06d680a146283af83428bf0e6ff8b5bb0877019583ca5d593b8d1b90ccbbeff";

fn auth(root: &str, mac: &str) -> kdf::Auth {
    kdf::Auth::from_keys(SecretBytes::new(h32(root)), SecretBytes::new(h32(mac)))
}

/// FIPS 203, Table 3, ML-KEM-768 row, <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>,
/// PDF SHA-256 fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac
/// (as recorded in crates/cairn-primitives/tests/vectors/SOURCE.md): ek 1184,
/// ct 1088; key-generation seed d || z = 64 bytes.
#[test]
fn m5c1a_sizes_match_fips203_table3_and_the_draft() {
    assert_eq!(EK_LEN, 1184);
    assert_eq!(CT_LEN, 1088);
    assert_eq!(SEED_LEN, 64);
    assert_eq!(MAC_LEN, 32);
    assert_eq!(EK_OBJECT_LEN, 1216);
    assert_eq!(CT_OBJECT_LEN, 1120);
    assert_eq!(ACK_LEN, 34);
}

#[test]
fn m5c1a_label_is_new_and_suffixes_are_prefix_free() {
    assert_eq!(PI, "cairn/v1/rekey_mlkem768_hmac-sha256");
    assert!(!labels::all().contains(&PI), "not a v0.3 §3 label");
    assert_ne!(
        PI,
        labels::LABEL_BRAID_INFO,
        "no Braid MAC verifies as a C1a MAC"
    );
    let suffixes = [
        ":auth-update",
        ":ek",
        ":key",
        ":auth-input",
        ":ct",
        ":confirm",
    ];
    for a in suffixes {
        for b in suffixes {
            if a != b {
                assert!(!b.starts_with(a), "{a} is a prefix of {b}");
            }
        }
    }
}

#[test]
fn m5c1a_object_id_layout() {
    assert_eq!(object_id(1, Kind::Ek), 4);
    assert_eq!(object_id(1, Kind::Ct), 5);
    assert_eq!(object_id(2, Kind::Ek), 8);
    assert_eq!(object_id(0x3FFF, Kind::Ct), 0xFFFD);
    assert_eq!(object_id(0x4001, Kind::Ek), 4, "14 epoch bits");
    assert_ne!(object_id(1, Kind::Ct), object_id(2, Kind::Ek));
}

#[test]
fn m5c1a_roles_alternate_by_epoch_parity() {
    assert_eq!(ek_sender_of(1), Role::I);
    assert_eq!(ek_sender_of(2), Role::R);
    assert_eq!(ek_sender_of(3), Role::I);
    assert_eq!(ek_sender_of(4), Role::R);
    assert_eq!(ek_sender_of(u64::MAX - 1), Role::R);
    assert_eq!(ek_sender_of(u64::MAX), Role::I);
}

#[test]
fn m5c1a_kat_a1_from_b_init_gives_mac_ek_1() {
    let a1 = kdf::init(&kat_b_init()).expect("A(1)");
    assert_eq!(kdf::mac_ek(&a1, 1, &kat_ek()).unwrap(), h32(MAC_EK_1));
    // The same from the authenticator keys the script printed.
    let a1k = auth(A1_ROOT, A1_MAC);
    assert_eq!(kdf::mac_ek(&a1k, 1, &kat_ek()).unwrap(), h32(MAC_EK_1));
}

#[test]
fn m5c1a_kat_k_pq_and_k_auth_bound_to_ek_and_ct() {
    let (k_pq, k_auth) = kdf::derive(&kat_ss(), 1, &kat_ek(), &kat_ct()).unwrap();
    assert_eq!(k_pq.expose(), &h32(K_PQ_1));
    assert_eq!(k_auth.expose(), &h32(K_AUTH_1));
    assert_ne!(
        k_pq.expose(),
        k_auth.expose(),
        "separate absorbed and authenticator keys"
    );
    // Binding: one byte of ek or ct, or the epoch, changes both keys.
    let mut ek2 = kat_ek();
    ek2[0] ^= 1;
    let mut ct2 = kat_ct();
    ct2[1087] ^= 1;
    for (e, ek, ct) in [
        (1, &ek2, &kat_ct()),
        (1, &kat_ek(), &ct2),
        (2, &kat_ek(), &kat_ct()),
    ] {
        let (p, a) = kdf::derive(&kat_ss(), e, ek, ct).unwrap();
        assert_ne!(p.expose(), &h32(K_PQ_1));
        assert_ne!(a.expose(), &h32(K_AUTH_1));
    }
}

#[test]
fn m5c1a_kat_update_then_mac_ct_conf_and_next_mac_ek() {
    let a1 = auth(A1_ROOT, A1_MAC);
    let a2 = kdf::update(&a1, 1, &SecretBytes::new(h32(K_AUTH_1))).unwrap();
    assert_eq!(kdf::mac_ct(&a2, 1, &kat_ct()).unwrap(), h32(MAC_CT_1));
    assert_eq!(kdf::conf(&a2, 1, &kat_ct()).unwrap(), h32(CONF_1));
    assert_eq!(kdf::mac_ek(&a2, 2, &kat_ek()).unwrap(), h32(MAC_EK_2));
    let a2k = auth(A2_ROOT, A2_MAC);
    assert_eq!(kdf::mac_ct(&a2k, 1, &kat_ct()).unwrap(), h32(MAC_CT_1));
}

#[test]
fn m5c1a_mac_ct_keyed_by_the_updated_authenticator_differs_from_old_keying() {
    let a1 = auth(A1_ROOT, A1_MAC);
    let a2 = auth(A2_ROOT, A2_MAC);
    assert_eq!(
        kdf::mac_ct(&a1, 1, &kat_ct()).unwrap(),
        h32(MAC_CT_1_OLD_KEYING)
    );
    assert_ne!(h32(MAC_CT_1), h32(MAC_CT_1_OLD_KEYING));
    assert_eq!(kdf::mac_ct(&a2, 1, &kat_ct()).unwrap(), h32(MAC_CT_1));
}

#[test]
fn m5c1a_domain_separation_between_the_three_macs_under_one_key() {
    let a2 = auth(A2_ROOT, A2_MAC);
    let ct = kat_ct();
    let t_ct = kdf::mac_ct(&a2, 1, &ct).unwrap();
    let t_conf = kdf::conf(&a2, 1, &ct).unwrap();
    let t_ek = kdf::mac_ek(&a2, 1, &ct).unwrap();
    assert_ne!(t_ct, t_conf);
    assert_ne!(t_ct, t_ek);
    assert_ne!(t_conf, t_ek);
    // The epoch is in every MAC.
    assert_ne!(kdf::mac_ct(&a2, 2, &ct).unwrap(), t_ct);
    assert_ne!(kdf::conf(&a2, 2, &ct).unwrap(), t_conf);
}
