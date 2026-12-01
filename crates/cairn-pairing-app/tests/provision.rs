//! Item 2: the app answers a KEY_REPORT with a CERT_INSTALL that cairn-core installs and
//! cairn-contacts accepts, and keeps the revocation preimage, whose REVOKE frame
//! cairn-contacts honours.
#![forbid(unsafe_code)]

mod common;

use cairn_contacts::{Contacts, RevocationOutcome};
use cairn_core::cert::{check_cert_install, device_fingerprint, CARD_LEN, CERT_LEN};
use cairn_core::controller::ControllerMsg;
use cairn_pairing_app::{AppError, Vault};
use cairn_primitives::{xwing, SecretBytes};
use common::*;

/// A node's static X-Wing key from a 32-byte seed, as the node derives it.
fn node_key(byte: u8) -> (SecretBytes<32>, [u8; xwing::PK_LEN]) {
    let seed = SecretBytes::new([byte; 32]);
    let (_, ek) = xwing::keygen_derand(&seed).expect("keygen");
    (seed, ek)
}

fn key_report(ek: &[u8; xwing::PK_LEN]) -> Vec<u8> {
    ControllerMsg::key_report(ek).encode()
}

fn cert_of(install: &[u8]) -> Vec<u8> {
    match ControllerMsg::parse_from_phone(install) {
        Ok(ControllerMsg::CertInstall(c)) => c.to_vec(),
        other => panic!("not a CERT_INSTALL: {other:?}"),
    }
}

#[test]
fn a_key_report_is_answered_with_a_certificate_core_installs() {
    let mut rng = LogRng::new(20);
    let mut v = Vault::create(&mut rng).unwrap();
    let (_, ek) = node_key(0x31);
    let install = v
        .on_key_report(&key_report(&ek), NOW, NOT_AFTER, &mut rng)
        .expect("provision");
    let cert = cert_of(&install);
    assert_eq!(cert.len(), CERT_LEN);
    let c = check_cert_install(&cert, &ek).expect("cairn-core installs it");
    assert_eq!(*c.card.identity_fp, v.fingerprint());
    assert_eq!(c.issued_at, NOW);
    assert_eq!(c.card.not_after, NOT_AFTER);
    let fp = device_fingerprint(&cert[..CARD_LEN]);
    assert_eq!(v.nodes().len(), 1);
    assert_eq!(v.nodes()[0].fingerprint, fp);
}

#[test]
fn contacts_accepts_the_certificate_and_honours_the_apps_revocation() {
    let mut rng = LogRng::new(21);
    let mut v = Vault::create(&mut rng).unwrap();
    let (seed_a, ek_a) = node_key(0x41);
    let (seed_b, ek_b) = node_key(0x42);
    let cert_a = cert_of(
        &v.on_key_report(&key_report(&ek_a), NOW, NOT_AFTER, &mut rng)
            .unwrap(),
    );
    let cert_b = cert_of(
        &v.on_key_report(&key_report(&ek_b), NOW, NOT_AFTER, &mut rng)
            .unwrap(),
    );
    let mut a = Contacts::new(&cert_a, &seed_a, NOW).expect("contacts takes A's cert");
    let mut b = Contacts::new(&cert_b, &seed_b, NOW).expect("contacts takes B's cert");
    let fp_a = b.check_certificate(&cert_a).expect("B checks A's cert");
    b.add_paired(&cert_a[..CARD_LEN]).expect("B adds A");

    let revoke_a = v
        .revocation_frame(&fp_a)
        .expect("the app holds A's preimage");
    assert_eq!(
        b.on_revocation(&revoke_a),
        Ok(RevocationOutcome::Removed(fp_a))
    );
    assert_eq!(a.on_revocation(&revoke_a), Ok(RevocationOutcome::OwnDevice));
}

#[test]
fn the_preimage_survives_seal_and_open_and_is_not_in_the_certificate() {
    let mut rng = LogRng::new(22);
    let mut v = Vault::create(&mut rng).unwrap();
    let (_, ek) = node_key(0x51);
    let cert = cert_of(
        &v.on_key_report(&key_report(&ek), NOW, NOT_AFTER, &mut rng)
            .unwrap(),
    );
    // Draws: Ed25519 seed, ML-DSA-65 seed, then the revocation preimage.
    let preimage = rng.draws[2].clone();
    assert_eq!(preimage.len(), 32);
    assert_eq!(find_window(&cert, &preimage), None);
    let fp = v.nodes()[0].fingerprint;
    let frame = v.revocation_frame(&fp).unwrap();
    assert_eq!(frame[1..], preimage[..]);
    let blob = v.seal(PASS, &mut rng).unwrap();
    assert_eq!(find_window(&blob, &preimage), None);
    let w = Vault::open(&blob, PASS).unwrap();
    assert_eq!(w.nodes(), v.nodes());
    assert_eq!(w.revocation_frame(&fp).unwrap(), frame);
}

#[test]
fn a_revocation_for_an_unknown_node_is_refused() {
    let mut rng = LogRng::new(23);
    let v = Vault::create(&mut rng).unwrap();
    assert_eq!(
        v.revocation_frame(&[9; 32]).err(),
        Some(AppError::UnknownNode)
    );
}

#[test]
fn anything_but_a_key_report_is_refused_and_changes_nothing() {
    let mut rng = LogRng::new(24);
    let mut v = Vault::create(&mut rng).unwrap();
    let (_, ek) = node_key(0x61);
    let good = key_report(&ek);
    let mut wrong_type = good.clone();
    wrong_type[0] = 0x04;
    let bad: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x01],
        good[..good.len() - 1].to_vec(),
        [good.clone(), vec![0]].concat(),
        wrong_type,
        vec![0x02; 6656],
    ];
    for msg in bad {
        assert_eq!(
            v.on_key_report(&msg, NOW, NOT_AFTER, &mut rng).err(),
            Some(AppError::KeyReport),
            "len {}",
            msg.len()
        );
    }
    assert!(v.nodes().is_empty());
}

#[test]
fn an_expiry_not_after_now_is_refused() {
    let mut rng = LogRng::new(25);
    let mut v = Vault::create(&mut rng).unwrap();
    let (_, ek) = node_key(0x71);
    for not_after in [0, NOW - 1, NOW] {
        assert_eq!(
            v.on_key_report(&key_report(&ek), NOW, not_after, &mut rng)
                .err(),
            Some(AppError::Expiry)
        );
    }
    assert!(v.nodes().is_empty());
}
