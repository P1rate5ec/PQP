//! Oracle: revocation by a 32-byte preimage (draft §17.5). AI-written, no human review.

mod common;
use cairn_contacts::*;
use cairn_primitives::xwing;
use common::*;

#[test]
fn revoke_frame_is_type_then_preimage() {
    let p = [0x5au8; 32];
    let f = revocation_frame(&p).unwrap();
    assert_eq!(f.len(), REVOKE_LEN);
    assert_eq!(f[0], 0x27);
    assert_eq!(&f[1..], &p);
}

#[test]
fn revoking_a_paired_contact_removes_it_and_blocks_its_card() {
    let mut me = Dev::new(100).node();
    let peer = Dev::new(101);
    assert_eq!(me.add_paired(&peer.card), Ok(peer.fp));
    let f = revocation_frame(&peer.preimage).unwrap();
    assert_eq!(
        me.on_revocation(&f),
        Ok(RevocationOutcome::Removed(peer.fp))
    );
    assert_eq!(me.contact(&peer.fp), None);
    assert_eq!(me.contact_count(), 0);
    // CT-06 for the card and the certificate from now on.
    assert_eq!(me.add_paired(&peer.card), Err(ContactError::Revoked));
    assert_eq!(me.check_certificate(&peer.cert), Err(ContactError::Revoked));
    // A repeat is recorded already.
    assert_eq!(me.on_revocation(&f), Ok(RevocationOutcome::AlreadyRecorded));
}

#[test]
fn an_unknown_revocation_is_recorded_and_blocks_a_later_card() {
    let mut me = Dev::new(102).node();
    let peer = Dev::new(103);
    let f = revocation_frame(&peer.preimage).unwrap();
    assert_eq!(me.on_revocation(&f), Ok(RevocationOutcome::Recorded));
    assert_eq!(me.add_paired(&peer.card), Err(ContactError::Revoked));
    // An unrelated card is still accepted.
    let other = Dev::new(104);
    assert_eq!(me.add_paired(&other.card), Ok(other.fp));
}

#[test]
fn revoking_the_own_device_stops_every_operation() {
    let d = Dev::new(105);
    let mut me = d.node();
    let peer = Dev::new(106);
    assert_eq!(me.add_paired(&peer.card), Ok(peer.fp));
    let f = revocation_frame(&d.preimage).unwrap();
    assert_eq!(me.on_revocation(&f), Ok(RevocationOutcome::OwnDevice));
    assert_eq!(me.contact(&peer.fp), None, "every contact erased");
    assert_eq!(me.contact_count(), 0);
    let other = Dev::new(107);
    assert_eq!(me.add_paired(&other.card), Err(ContactError::OwnRevoked));
    assert_eq!(
        me.check_certificate(&other.cert),
        Err(ContactError::OwnRevoked)
    );
    assert_eq!(me.on_revocation(&f), Err(ContactError::OwnRevoked));
    assert_eq!(
        me.begin_medium_term_key(&mut TestRng::new(1)),
        Err(ContactError::OwnRevoked)
    );
    assert!(matches!(
        me.on_cold_first(&[0x21u8; COLD_FIRST_FIXED + 1]),
        Err(ContactError::OwnRevoked)
    ));
}

#[test]
fn a_wrong_preimage_revokes_nothing() {
    let mut me = Dev::new(108).node();
    let peer = Dev::new(109);
    assert_eq!(me.add_paired(&peer.card), Ok(peer.fp));
    let mut p = peer.preimage;
    p[0] ^= 1;
    assert_eq!(
        me.on_revocation(&revocation_frame(&p).unwrap()),
        Ok(RevocationOutcome::Recorded)
    );
    assert!(me.contact(&peer.fp).is_some());
}

#[test]
fn malformed_revoke_at_every_length_changes_nothing() {
    let mut me = Dev::new(110).node();
    let peer = Dev::new(111);
    assert_eq!(me.add_paired(&peer.card), Ok(peer.fp));
    let f = revocation_frame(&peer.preimage).unwrap();
    for len in 0..=(REVOKE_LEN + 8) {
        if len == REVOKE_LEN {
            continue;
        }
        let mut g = f.clone();
        g.resize(len, 0);
        assert_eq!(
            me.on_revocation(&g),
            Err(ContactError::RevokeMalformed),
            "len {len}"
        );
    }
    let mut wrong_type = f.clone();
    wrong_type[0] = 0x28;
    assert_eq!(
        me.on_revocation(&wrong_type),
        Err(ContactError::RevokeMalformed)
    );
    assert!(me.contact(&peer.fp).is_some(), "nothing changed");
    assert_eq!(
        me.on_revocation(&f),
        Ok(RevocationOutcome::Removed(peer.fp))
    );
}

#[test]
fn revocation_records_are_a_fifo_of_128() {
    let mut me = Dev::new(112).node();
    let peer = Dev::new(113);
    assert_eq!(
        me.on_revocation(&revocation_frame(&peer.preimage).unwrap()),
        Ok(RevocationOutcome::Recorded)
    );
    // 127 more keep it; the 128th unrelated record evicts it (stated limit, §17.5).
    for i in 0..(REVOCATION_RECORDS as u32 - 1) {
        let mut p = [0u8; 32];
        p[..4].copy_from_slice(&i.to_be_bytes());
        assert_eq!(
            me.on_revocation(&revocation_frame(&p).unwrap()),
            Ok(RevocationOutcome::Recorded)
        );
    }
    assert_eq!(me.add_paired(&peer.card), Err(ContactError::Revoked));
    let mut p = [0xffu8; 32];
    p[0] = 0;
    assert_eq!(
        me.on_revocation(&revocation_frame(&p).unwrap()),
        Ok(RevocationOutcome::Recorded)
    );
    assert_eq!(me.add_paired(&peer.card), Ok(peer.fp));
}

// ---------------------------------------------------------------- review C-B1
//
// Any party controls its own card's `revocation_hash`, so M can copy X's public hash. A
// revocation removes every card the node holds that carries the hash, never only the first
// one found (draft §17.5 step 5, "every card", decision of 2026-11-30 S0-FIX).

/// M (paired first) carries X's hash; X is paired later; X's preimage arrives.
#[test]
fn a_revocation_removes_every_holder_of_the_hash() {
    let mut me = Dev::new(120).node();
    let x = Dev::new(121);
    let m = Dev::copying_revocation_hash(122, &revocation_hash_ref(&x.preimage));
    assert_eq!(me.add_paired(&m.card), Ok(m.fp));
    assert_eq!(me.add_paired(&x.card), Ok(x.fp));
    let f = revocation_frame(&x.preimage).unwrap();
    assert_eq!(
        me.on_revocation(&f),
        Ok(RevocationOutcome::RemovedSeveral(vec![m.fp, x.fp]))
    );
    assert_eq!(me.contact(&x.fp), None, "the revoked device is no contact");
    assert_eq!(
        me.contact(&m.fp),
        None,
        "the copier carries the revoked hash"
    );
    assert_eq!(me.contact_count(), 0);
    assert_eq!(me.add_paired(&x.card), Err(ContactError::Revoked));
    assert_eq!(me.add_paired(&m.card), Err(ContactError::Revoked));
    assert_eq!(me.on_revocation(&f), Ok(RevocationOutcome::AlreadyRecorded));
}

/// The same with X paired first: the order the cards arrived in does not matter.
#[test]
fn a_revocation_removes_every_holder_whatever_the_order() {
    let mut me = Dev::new(123).node();
    let x = Dev::new(124);
    let m = Dev::copying_revocation_hash(125, &revocation_hash_ref(&x.preimage));
    let other = Dev::new(126);
    assert_eq!(me.add_paired(&x.card), Ok(x.fp));
    assert_eq!(me.add_paired(&other.card), Ok(other.fp));
    assert_eq!(me.add_paired(&m.card), Ok(m.fp));
    assert_eq!(
        me.on_revocation(&revocation_frame(&x.preimage).unwrap()),
        Ok(RevocationOutcome::RemovedSeveral(vec![x.fp, m.fp]))
    );
    assert_eq!(me.contact(&x.fp), None);
    assert_eq!(me.contact(&m.fp), None);
    assert!(
        me.contact(&other.fp).is_some(),
        "an unrelated contact stays"
    );
    assert_eq!(me.contact_count(), 1);
}

/// A pending cold contact that copied the hash does not shield the paired device.
#[test]
fn a_revocation_removes_a_pending_cold_holder_and_the_paired_device() {
    let mut me = Dev::new(127).node();
    let x = Dev::new(128);
    let m = Dev::copying_revocation_hash(129, &revocation_hash_ref(&x.preimage));
    let (_, mtk_ek) = xwing::keygen_derand(&SecretBytes::new(mtk_seed(m.tag, 1))).unwrap();
    let mtk = m.mtk_object(1, NOW - DAY, NOW + 6 * DAY, &mtk_ek);
    assert!(me
        .cold_first(&m.card, &mtk, b"hello", &mut TestRng::new(9))
        .is_ok());
    assert!(me.contact(&m.fp).is_some(), "M is a pending cold contact");
    assert_eq!(me.add_paired(&x.card), Ok(x.fp));
    let out = me.on_revocation(&revocation_frame(&x.preimage).unwrap());
    assert_eq!(out, Ok(RevocationOutcome::RemovedSeveral(vec![x.fp, m.fp])));
    assert_eq!(me.contact(&x.fp), None, "the revoked device is no contact");
    assert_eq!(me.contact(&m.fp), None, "the pending copier is gone too");
}
