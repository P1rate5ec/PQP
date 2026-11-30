//! Oracle: certificates, cards, time and the contact table (draft §17.3, §17.4, §17.4.1).
//! AI-written, no human review.

mod common;
use cairn_contacts::*;
use common::*;

#[test]
fn own_node_starts_and_reports_its_fingerprint_and_time() {
    let d = Dev::new(1);
    let n = d.node();
    assert_eq!(n.fingerprint(), d.fp);
    assert_eq!(n.now(), NOW);
    assert_eq!(n.contact_count(), 0);
}

#[test]
fn own_node_refuses_a_seed_that_is_not_the_certificates_key() {
    let d = Dev::new(2);
    let other = Dev::new(3);
    assert!(matches!(
        Contacts::new(&d.cert, &SecretBytes::new(other.seed), NOW),
        Err(ContactError::KeyMismatch)
    ));
    // Control: the right seed starts.
    assert!(Contacts::new(&d.cert, &SecretBytes::new(d.seed), NOW).is_ok());
}

#[test]
fn own_node_refuses_an_expired_certificate() {
    let d = Dev::with_times(4, NOW - 10 * DAY, NOW);
    assert!(matches!(
        Contacts::new(&d.cert, &SecretBytes::new(d.seed), NOW),
        Err(ContactError::Expired)
    ));
    assert!(Contacts::new(&d.cert, &SecretBytes::new(d.seed), NOW - 1).is_ok());
}

#[test]
fn check_certificate_accepts_a_valid_peer_and_returns_its_fingerprint() {
    let me = Dev::new(5).node();
    let peer = Dev::new(6);
    assert_eq!(me.check_certificate(&peer.cert), Ok(peer.fp));
}

#[test]
fn check_certificate_rows_in_order() {
    let me = Dev::new(7).node();
    let peer = Dev::new(8);
    // CT-01: wrong version (byte 0 of the card).
    assert_eq!(
        me.check_certificate(&flip(&peer.cert, 0)),
        Err(ContactError::Malformed)
    );
    // CT-01: wrong suite (byte 1).
    assert_eq!(
        me.check_certificate(&flip(&peer.cert, 1)),
        Err(ContactError::Malformed)
    );
    // CT-02: identity_fp (card bytes 1218..1250) does not match the keys.
    assert_eq!(
        me.check_certificate(&flip(&peer.cert, 2 + XWING_EK_LEN)),
        Err(ContactError::IdentityMismatch)
    );
    // CT-03: a signed byte changed (xwing_ek), signatures fail.
    assert_eq!(
        me.check_certificate(&flip(&peer.cert, 10)),
        Err(ContactError::BadSignature)
    );
    // CT-03: the last byte (ML-DSA-65 signature) changed.
    assert_eq!(
        me.check_certificate(&flip(&peer.cert, CERT_LEN - 1)),
        Err(ContactError::BadSignature)
    );
    // CT-04: issued_at >= not_after, validly signed.
    let bad = Dev::with_times(9, NOW + 40 * DAY, NOW + 30 * DAY);
    assert_eq!(
        me.check_certificate(&bad.cert),
        Err(ContactError::IssuedNotBeforeExpiry)
    );
    // CT-05: expired at the node's time, validly signed.
    let old = Dev::with_times(10, NOW - 30 * DAY, NOW);
    assert_eq!(me.check_certificate(&old.cert), Err(ContactError::Expired));
}

#[test]
fn check_certificate_malformed_at_every_length() {
    let me = Dev::new(11).node();
    let peer = Dev::new(12);
    assert_eq!(me.check_certificate(&peer.cert), Ok(peer.fp));
    for len in (0..CERT_LEN)
        .step_by(37)
        .chain([CERT_LEN - 1, CERT_LEN + 1])
    {
        let mut b = peer.cert.clone();
        b.resize(len, 0);
        assert_eq!(
            me.check_certificate(&b),
            Err(ContactError::Malformed),
            "len {len}"
        );
    }
}

#[test]
fn time_is_a_high_water_mark_and_rollback_does_not_unexpire() {
    let d = Dev::new(13);
    let mut me = d.node();
    let peer = Dev::with_times(14, NOW - DAY, NOW + 10);
    assert_eq!(me.check_certificate(&peer.cert), Ok(peer.fp));
    me.advance_time(NOW + 10);
    assert_eq!(me.now(), NOW + 10);
    assert_eq!(me.check_certificate(&peer.cert), Err(ContactError::Expired));
    me.advance_time(NOW);
    assert_eq!(me.now(), NOW + 10, "a lower time is ignored");
    assert_eq!(me.check_certificate(&peer.cert), Err(ContactError::Expired));
}

#[test]
fn add_paired_round_trip_and_mark() {
    let mut me = Dev::new(15).node();
    let peer = Dev::new(16);
    assert_eq!(me.add_paired(&peer.card), Ok(peer.fp));
    assert_eq!(
        me.contact(&peer.fp),
        Some(ContactView {
            mark: Mark::Paired,
            has_card: true
        })
    );
    assert_eq!(me.contact_count(), 1);
}

#[test]
fn add_paired_refusals_change_nothing() {
    let d = Dev::new(17);
    let mut me = d.node();
    let peer = Dev::new(18);
    // CT-01 at every length but the right one, and for version and suite.
    for len in (0..CARD_LEN + 2)
        .step_by(43)
        .chain([CARD_LEN - 1, CARD_LEN + 1])
    {
        let mut c = peer.card.clone();
        c.resize(len, 0);
        if len != CARD_LEN {
            assert_eq!(me.add_paired(&c), Err(ContactError::Malformed), "len {len}");
        }
    }
    assert_eq!(
        me.add_paired(&flip(&peer.card, 0)),
        Err(ContactError::Malformed)
    );
    assert_eq!(
        me.add_paired(&flip(&peer.card, 1)),
        Err(ContactError::Malformed)
    );
    // CT-05.
    let old = Dev::with_times(19, NOW - 30 * DAY, NOW);
    assert_eq!(me.add_paired(&old.card), Err(ContactError::Expired));
    // CT-07.
    assert_eq!(me.add_paired(&d.card), Err(ContactError::OwnDevice));
    assert_eq!(me.contact_count(), 0);
    // CT-09 after a success.
    assert_eq!(me.add_paired(&peer.card), Ok(peer.fp));
    assert_eq!(me.add_paired(&peer.card), Err(ContactError::AlreadyContact));
    assert_eq!(me.contact_count(), 1);
}

#[test]
fn contact_limit_is_64() {
    let mut me = Dev::new(20).node();
    let id = Identity::new(20_000);
    for i in 0..CONTACT_LIMIT as u64 {
        let seed = cairn_primitives::hash::sha256(&[b"limit", &i.to_be_bytes()]);
        let (_, ek) = cairn_primitives::xwing::keygen_derand(&SecretBytes::new(seed)).unwrap();
        let card = make_card(&ek, &id.fp(), &[i as u8; 32], NOW + DAY);
        assert!(me.add_paired(&card).is_ok(), "contact {i}");
    }
    assert_eq!(CONTACT_LIMIT, 64);
    assert_eq!(me.contact_count(), 64);
    let extra = Dev::new(21);
    assert_eq!(me.add_paired(&extra.card), Err(ContactError::ContactLimit));
    assert_eq!(me.contact(&extra.fp), None);
}
