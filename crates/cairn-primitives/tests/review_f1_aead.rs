//! Fix-round review finding F-1 (`stages/03_verify/output/2026-12-02-s1-netfix-review.md`),
//! the AEAD half: `aead::open_in_place` opens `ciphertext || tag` inside the
//! caller's buffer, so that opening a record makes no second copy of it.
//!
//! AI-written (Claude, review-fixes round of 2026-12-19), no human review.
#![forbid(unsafe_code)]

use cairn_primitives::{aead, PrimError, SecretBytes};

fn key() -> SecretBytes<32> {
    SecretBytes::new([0x6B; 32])
}

#[test]
fn f1_open_in_place_gives_what_open_gives_in_the_same_allocation() {
    let nonce = [7u8; 12];
    for len in [0usize, 1, 15, 16, 17, 212, 4000] {
        let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let sealed = aead::try_seal(&key(), &nonce, b"aad", &plain).unwrap();
        let mut buf = sealed.clone();
        let at = buf.as_ptr();
        aead::open_in_place(&key(), &nonce, b"aad", &mut buf).unwrap();
        assert_eq!(buf, aead::open(&key(), &nonce, b"aad", &sealed).unwrap());
        assert_eq!(buf, plain);
        assert_eq!(buf.as_ptr(), at, "len {len}: opened where it was");
    }
}

#[test]
fn f1_open_in_place_releases_nothing_on_failure() {
    let nonce = [7u8; 12];
    let sealed = aead::try_seal(&key(), &nonce, b"aad", b"the plaintext").unwrap();
    // A flipped bit anywhere, another nonce, another AAD: an error and an
    // empty buffer, never the plaintext or part of it.
    for bit in 0..sealed.len() * 8 {
        let mut buf = sealed.clone();
        buf[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            aead::open_in_place(&key(), &nonce, b"aad", &mut buf),
            Err(PrimError::AuthenticationFailed)
        );
        assert!(buf.is_empty(), "bit {bit}");
    }
    let mut buf = sealed.clone();
    assert!(aead::open_in_place(&key(), &[8u8; 12], b"aad", &mut buf).is_err());
    assert!(buf.is_empty());
    let mut buf = sealed.clone();
    assert!(aead::open_in_place(&key(), &nonce, b"aae", &mut buf).is_err());
    assert!(buf.is_empty());
    let mut short = vec![0u8; aead::TAG_LEN - 1];
    assert_eq!(
        aead::open_in_place(&key(), &nonce, b"aad", &mut short),
        Err(PrimError::InvalidLength)
    );
    assert!(short.is_empty());
}
