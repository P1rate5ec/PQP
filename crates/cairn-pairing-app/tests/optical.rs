//! Item 3: the optical secret, as the 34-byte QR frame of spec §6.1 and as a typed code
//! with a check; PAIR_START and PEER_VERDICT from the phone.
#![forbid(unsafe_code)]

mod common;

use cairn_core::controller::{ControllerMsg, Mode, PAIR_START_LEN};
use cairn_pairing_app::optical::{CODE_SYMBOLS, QR_LEN};
use cairn_pairing_app::{phone, OpticalError, OpticalSecret, Vault};
use cairn_primitives::xwing;
use common::*;

fn secret(seed: u64) -> (OpticalSecret, Vec<u8>) {
    let mut rng = LogRng::new(seed);
    let os = OpticalSecret::generate(&mut rng).expect("generate");
    (os, rng.draws[0].clone())
}

#[test]
fn the_qr_bytes_are_the_spec_frame() {
    let (os, drawn) = secret(30);
    let qr = os.to_qr_bytes();
    assert_eq!(QR_LEN, 34);
    assert_eq!(qr.len(), 34);
    assert_eq!(qr[0], 0x01, "version");
    assert_eq!(qr[1], 0x01, "purpose: Cairn pairing");
    assert_eq!(qr[2..], drawn[..]);
    let back = OpticalSecret::from_qr_bytes(&qr[..]).expect("decode");
    assert_eq!(back.to_qr_bytes()[..], qr[..]);
}

#[test]
fn malformed_qr_bytes_are_refused() {
    let (os, _) = secret(31);
    let qr = os.to_qr_bytes().to_vec();
    for n in 0..=40usize {
        if n == QR_LEN {
            continue;
        }
        let mut b = qr.clone();
        b.resize(n, 0xAA);
        assert_eq!(
            OpticalSecret::from_qr_bytes(&b).err(),
            Some(OpticalError::Length),
            "len {n}"
        );
    }
    let mut v = qr.clone();
    v[0] = 0x02;
    assert_eq!(
        OpticalSecret::from_qr_bytes(&v).err(),
        Some(OpticalError::Version)
    );
    let mut p = qr.clone();
    p[1] = 0x00;
    assert_eq!(
        OpticalSecret::from_qr_bytes(&p).err(),
        Some(OpticalError::Purpose)
    );
    let mut z = qr.clone();
    z[2..].fill(0);
    assert_eq!(
        OpticalSecret::from_qr_bytes(&z).err(),
        Some(OpticalError::ZeroSecret)
    );
}

#[test]
fn the_code_round_trips_and_is_forgiving_about_case_and_lookalikes() {
    let (os, _) = secret(32);
    let code = os.to_code();
    let symbols: String = code.chars().filter(|c| *c != '-').collect();
    assert_eq!(symbols.len(), CODE_SYMBOLS);
    assert!(code
        .chars()
        .all(|c| c == '-' || c.is_ascii_uppercase() || c.is_ascii_digit()));
    let back = OpticalSecret::from_code(&code).expect("decode");
    assert_eq!(back.to_qr_bytes()[..], os.to_qr_bytes()[..]);
    // Lower case, spaces for dashes, O for 0 and L for 1 read the same.
    let sloppy: String = code
        .chars()
        .map(|c| match c {
            '-' => ' ',
            '0' => 'o',
            '1' => 'l',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    let back = OpticalSecret::from_code(&sloppy).expect("decode sloppy");
    assert_eq!(back.to_qr_bytes()[..], os.to_qr_bytes()[..]);
}

const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[test]
fn every_single_symbol_typo_is_caught() {
    let (os, _) = secret(33);
    let symbols: Vec<char> = os.to_code().chars().filter(|c| *c != '-').collect();
    for i in 0..symbols.len() {
        for c in ALPHABET.chars() {
            if c == symbols[i] {
                continue;
            }
            let mut t = symbols.clone();
            t[i] = c;
            let typed: String = t.into_iter().collect();
            assert!(
                OpticalSecret::from_code(&typed).is_err(),
                "symbol {i} -> {c}"
            );
        }
    }
    // Two adjacent symbols swapped.
    for i in 0..symbols.len() - 1 {
        if symbols[i] == symbols[i + 1] {
            continue;
        }
        let mut t = symbols.clone();
        t.swap(i, i + 1);
        let typed: String = t.into_iter().collect();
        assert!(OpticalSecret::from_code(&typed).is_err(), "swap {i}");
    }
}

#[test]
fn malformed_codes_are_refused_without_panicking() {
    let (os, _) = secret(34);
    let code: String = os.to_code().chars().filter(|c| *c != '-').collect();
    assert_eq!(
        OpticalSecret::from_code("").err(),
        Some(OpticalError::Length)
    );
    assert_eq!(
        OpticalSecret::from_code(&code[1..]).err(),
        Some(OpticalError::Length)
    );
    assert_eq!(
        OpticalSecret::from_code(&format!("{code}0")).err(),
        Some(OpticalError::Length)
    );
    for bad in ['U', '!', 'é', '\u{0}', '_'] {
        let mut t: Vec<char> = code.chars().collect();
        t[5] = bad;
        let typed: String = t.into_iter().collect();
        assert_eq!(
            OpticalSecret::from_code(&typed).err(),
            Some(OpticalError::Character),
            "{bad:?}"
        );
    }
    // Arbitrary strings of every length up to twice a code: an error or a value, never a panic.
    let mut rng = LogRng::new(35);
    for n in 0..2 * CODE_SYMBOLS {
        let mut raw = vec![0u8; n];
        cairn_pairing_app::RandomSource::fill(&mut rng, &mut raw).unwrap();
        let s: String = raw
            .iter()
            .map(|b| ALPHABET.as_bytes()[usize::from(b % 32)] as char)
            .collect();
        let _ = OpticalSecret::from_code(&s);
        let _ = OpticalSecret::from_qr_bytes(&raw);
        let _ = OpticalSecret::from_code(&String::from_utf8_lossy(&raw));
    }
}

#[test]
fn a_code_whose_padding_bits_are_set_is_refused() {
    let (os, _) = secret(36);
    let mut t: Vec<char> = os.to_code().chars().filter(|c| *c != '-').collect();
    let last = t.len() - 1;
    let v = ALPHABET.find(t[last]).unwrap();
    // The last symbol carries 4 padding bits in its low half.
    t[last] = ALPHABET.as_bytes()[v ^ 0x01] as char;
    let typed: String = t.into_iter().collect();
    assert_eq!(
        OpticalSecret::from_code(&typed).err(),
        Some(OpticalError::Padding)
    );
}

#[test]
fn pair_start_carries_the_secret_and_fresh_phone_entropy() {
    let (os, drawn) = secret(37);
    let mut rng = LogRng::new(38);
    let msg = phone::pair_start(os, &mut rng).expect("pair start");
    assert_eq!(msg.len(), 1 + PAIR_START_LEN);
    match ControllerMsg::parse_from_phone(&msg) {
        Ok(ControllerMsg::PairStart(s)) => {
            assert_eq!(s.mode, Mode::Optical);
            assert_eq!(s.os.expose()[..], drawn[..]);
            assert_eq!(s.phone_entropy.expose()[..], rng.draws[0][..]);
        }
        other => panic!("not a PAIR_START: {other:?}"),
    }
}

#[test]
fn peer_verdict_checks_the_certificate_and_the_clock() {
    let mut rng = LogRng::new(39);
    let mut v = Vault::create(&mut rng).unwrap();
    let (_, ek) = xwing::keygen_derand(&cairn_primitives::SecretBytes::new([3; 32])).unwrap();
    let install = v
        .on_key_report(
            &ControllerMsg::key_report(&ek).encode(),
            NOW,
            NOT_AFTER,
            &mut rng,
        )
        .unwrap();
    let mut peer_cert = install.clone();
    peer_cert[0] = 0x04; // PEER_CERT carries the same 6655 bytes
    assert_eq!(
        phone::peer_verdict(&peer_cert, NOW, false),
        vec![0x05, 0x01]
    );
    assert_eq!(phone::peer_verdict(&peer_cert, NOW, true), vec![0x05, 0x02]);
    assert_eq!(
        phone::peer_verdict(&peer_cert, NOT_AFTER, false),
        vec![0x05, 0x00]
    );
    let mut forged = peer_cert.clone();
    forged[5000] ^= 1;
    assert_eq!(phone::peer_verdict(&forged, NOW, false), vec![0x05, 0x00]);
    assert_eq!(phone::peer_verdict(&[0x04], NOW, false), vec![0x05, 0x00]);
    assert_eq!(phone::peer_verdict(&[], NOW, false), vec![0x05, 0x00]);
}
