//! Tests that kill the mutants `make mutants GROUP=link` found surviving in the
//! link record functions (unit "B", 2026-12-11). AI-written, no human review.
//! The record rule is copied from draft
//! `docs/spec-drafts/v0.4/internet-slice.md` §5.3 (SHA-256
//! `674e889d7db97933ed55615085e850c65a22e8f025a20b03afa7a6ba525c85a3`):
//! `nonce = u32(0) || u64(counter)`, `AAD = u8(0x14) || u32(length)`, the
//! record limit 1048576, and the CELLS sizes `10 + n x 65543` of its last
//! paragraph.

use cairn_mailbox::link::{max_answer_len, open_record, seal_record};
use cairn_mailbox::wire;
use cairn_primitives::{aead, SecretBytes};

const LIMIT: usize = 1_048_576;
const OVERHEAD: usize = 1 + 16;

fn key() -> SecretBytes<32> {
    SecretBytes::new([0x6B; 32])
}

fn spec_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

fn spec_aad(len: usize) -> [u8; 5] {
    let mut a = [0x14u8; 5];
    a[1..].copy_from_slice(&(len as u32).to_be_bytes());
    a
}

/// A record body (msg and ciphertext) sealed by the rule as written.
fn spec_body(counter: u64, plaintext: &[u8], body_len: usize) -> Vec<u8> {
    let ct = aead::try_seal(&key(), &spec_nonce(counter), &spec_aad(body_len), plaintext).unwrap();
    let mut b = vec![0x14u8];
    b.extend_from_slice(&ct);
    b
}

#[test]
fn mut_link_record_uses_the_section_5_3_nonce_and_aad() {
    // link.rs:262 (nonce) and link.rs:269 (aad).
    let msg = seal_record(&key(), 7, b"request").unwrap();
    let len = u32::from_be_bytes(msg[..4].try_into().unwrap()) as usize;
    let body = &msg[4..];
    assert_eq!(body.len(), len);
    let opened = aead::open(&key(), &spec_nonce(7), &spec_aad(len), &body[1..]).unwrap();
    assert_eq!(opened, b"request");
    assert!(open_record(&key(), 6, body).is_none(), "another counter");
    let ours = spec_body(9, b"answer", 6 + OVERHEAD);
    assert_eq!(
        open_record(&key(), 9, &ours).as_deref(),
        Some(&b"answer"[..])
    );
}

#[test]
fn mut_link_open_record_bounds() {
    // link.rs:300.
    assert!(open_record(&key(), 0, &[]).is_none());
    assert!(open_record(&key(), 0, &[0x14; 16]).is_none());
    // The shortest record (empty plaintext, 17 bytes) opens.
    let empty = spec_body(0, b"", OVERHEAD);
    assert_eq!(empty.len(), OVERHEAD);
    assert_eq!(open_record(&key(), 0, &empty), Some(Vec::new()));
    // A body of exactly the limit opens; one byte more does not, even sealed right.
    let at = spec_body(1, &vec![5u8; LIMIT - OVERHEAD], LIMIT);
    assert_eq!(at.len(), LIMIT);
    assert_eq!(
        open_record(&key(), 1, &at).map(|p| p.len()),
        Some(LIMIT - OVERHEAD)
    );
    let past = spec_body(1, &vec![5u8; LIMIT + 1 - OVERHEAD], LIMIT + 1);
    assert!(open_record(&key(), 1, &past).is_none());
    // Another msg byte over a ciphertext that would verify: refused.
    let mut wrong = spec_body(2, b"x", 1 + OVERHEAD);
    wrong[0] = 0x15;
    assert!(open_record(&key(), 2, &wrong).is_none());
}

#[test]
fn mut_link_max_answer_len_follows_the_record_limit() {
    // link.rs:427 to 436.
    let fetch = |max_cells: u8| {
        let mut r = vec![0u8; wire::FETCH_LEN];
        r[0] = wire::OP_FETCH;
        r[wire::FETCH_LEN - 1] = max_cells;
        r
    };
    assert_eq!(max_answer_len(&fetch(1)), 10 + 65_543);
    assert_eq!(max_answer_len(&fetch(2)), 10 + 2 * 65_543);
    assert_eq!(max_answer_len(&fetch(15)), 10 + 15 * 65_543);
    assert_eq!(max_answer_len(&fetch(16)), LIMIT - OVERHEAD);
    assert_eq!(max_answer_len(&[0x01]), wire::CREATED_LEN);
}
