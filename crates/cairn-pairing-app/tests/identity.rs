//! Item 1: the identity is generated, sealed under a passphrase-derived key, exported
//! and imported, and wiped on drop.
#![forbid(unsafe_code)]

mod common;

use cairn_core::cert::{identity_fingerprint, IDENTITY_PK_LEN};
use cairn_pairing_app::vault::{KDF_IS_MEMORY_HARD, KDF_PLACEHOLDER, SEALED_HEADER_LEN};
use cairn_pairing_app::{AppError, OpticalSecret, Vault};
use common::*;

fn fresh(seed: u64) -> (Vault, LogRng) {
    let mut rng = LogRng::new(seed);
    let v = Vault::create(&mut rng).expect("create");
    (v, rng)
}

#[test]
fn the_identity_public_key_is_the_spec_frame_and_its_fingerprint_is_cores() {
    let (v, _) = fresh(1);
    assert_eq!(v.identity_public_key().len(), IDENTITY_PK_LEN);
    assert_eq!(v.identity_public_key()[..2], [0x01, 0x01]);
    assert_eq!(
        v.fingerprint(),
        identity_fingerprint(v.identity_public_key())
    );
}

#[test]
fn two_identities_from_two_sources_differ() {
    let (a, _) = fresh(1);
    let (b, _) = fresh(2);
    assert_ne!(a.fingerprint(), b.fingerprint());
}

#[test]
fn a_stuck_random_source_is_refused() {
    assert_eq!(
        Vault::create(&mut StuckRng).err(),
        Some(AppError::Rng),
        "an all-equal draw makes no identity"
    );
}

#[test]
fn seal_then_open_with_the_passphrase_gives_the_same_identity() {
    let (v, mut rng) = fresh(3);
    let blob = v.seal(PASS, &mut rng).expect("seal");
    let w = Vault::open(&blob, PASS).expect("open");
    assert_eq!(w.fingerprint(), v.fingerprint());
    assert_eq!(w.identity_public_key(), v.identity_public_key());
}

#[test]
fn the_sealed_blob_marks_its_kdf_as_the_placeholder() {
    let (v, mut rng) = fresh(4);
    let blob = v.seal(PASS, &mut rng).expect("seal");
    const { assert!(!KDF_IS_MEMORY_HARD, "Argon2id is not in the tree yet") };
    assert_eq!(&blob[..8], b"CAIRNVLT");
    assert_eq!(blob[8], 0x01, "format version");
    assert_eq!(blob[9], KDF_PLACEHOLDER);
    assert!(blob.len() > SEALED_HEADER_LEN);
}

#[test]
fn a_wrong_passphrase_is_refused() {
    let (v, mut rng) = fresh(5);
    let blob = v.seal(PASS, &mut rng).expect("seal");
    assert_eq!(
        Vault::open(&blob, b"correct horse battery stapl3").err(),
        Some(AppError::Unlock)
    );
}

#[test]
fn a_short_passphrase_is_refused_at_seal() {
    let (v, mut rng) = fresh(6);
    assert_eq!(
        v.seal(b"short", &mut rng).err(),
        Some(AppError::WeakPassphrase)
    );
}

#[test]
fn every_flipped_bit_of_the_blob_is_refused() {
    let (v, mut rng) = fresh(7);
    let blob = v.seal(PASS, &mut rng).expect("seal");
    for i in 0..blob.len() {
        let mut bad = blob.clone();
        bad[i] ^= 0x01;
        assert!(Vault::open(&bad, PASS).is_err(), "byte {i} flipped");
    }
}

#[test]
fn every_truncation_and_an_extension_is_refused() {
    let (v, mut rng) = fresh(8);
    let blob = v.seal(PASS, &mut rng).expect("seal");
    for n in 0..blob.len() {
        assert!(Vault::open(&blob[..n], PASS).is_err(), "prefix {n}");
    }
    let mut long = blob.clone();
    long.push(0);
    assert!(Vault::open(&long, PASS).is_err());
}

#[test]
fn two_seals_of_one_vault_differ() {
    let (v, mut rng) = fresh(9);
    let a = v.seal(PASS, &mut rng).expect("seal");
    let b = v.seal(PASS, &mut rng).expect("seal");
    assert_ne!(a, b, "fresh salt and nonce each time");
}

#[test]
fn the_sealed_blob_holds_no_window_of_the_identity_seeds() {
    let (v, mut rng) = fresh(10);
    // Vault::create draws the Ed25519 seed, then the ML-DSA-65 seed.
    let seeds = rng.draws[..2].concat();
    assert_eq!(seeds.len(), 64);
    let blob = v.seal(PASS, &mut rng).expect("seal");
    assert_eq!(find_window(&blob, &seeds), None);
}

#[test]
fn secrets_are_wiped_on_drop() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<Vault>();
    wiped_on_drop::<OpticalSecret>();
}
