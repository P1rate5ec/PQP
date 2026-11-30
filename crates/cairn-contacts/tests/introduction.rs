//! Oracle: introductions (draft §17.7). AI-written, no human review.

mod common;
use cairn_contacts::kdf::{self, IntroSecrets};
use cairn_contacts::*;
use cairn_primitives::{aead, xwing};
use common::*;

const N0: [u8; 12] = [0u8; 12];

fn ct_of(frame: &[u8]) -> [u8; XWING_CT_LEN] {
    frame[1..1 + XWING_CT_LEN].try_into().unwrap()
}

/// Everything one introduction handshake produced.
struct Run {
    bob_is_i: bool,
    seed: [u8; 32],
    early_root: [u8; 32],
    h1: Vec<u8>,
    h2: Vec<u8>,
    h3: Vec<u8>,
    est_i: Established,
    est_r: Established,
}

/// Introduces Bob and Carol and checks the early outputs; stops before the cards.
fn introduce(t: &mut Trio, tag: u64) -> ([u8; 32], [u8; 32]) {
    let (mb, mc) =
        t.an.introduce(&t.bob.fp, &t.carol.fp, &mut TestRng::new(tag))
            .unwrap();
    // §17.7.1 layout.
    for (m, peer) in [(&mb, t.carol.fp), (&mc, t.bob.fp)] {
        assert_eq!(m.len(), INTRO_BODY_LEN);
        assert_eq!(m[0], 0x03);
        assert_eq!(m[1], 0x01);
        assert_eq!(&m[2..34], &peer);
    }
    assert_eq!(&mb[34..66], &mc[34..66], "one seed for both");
    let seed: [u8; 32] = mb[34..66].try_into().unwrap();
    let eb = t.bn.on_introduction(&t.alice.fp, &mb).unwrap();
    let ec = t.cn.on_introduction(&t.alice.fp, &mc).unwrap();
    let (lo, hi) = order(t.bob.fp, t.carol.fp);
    let early = kdf::intro_early_root(&t.alice.fp, &lo, &hi, &seed).unwrap();
    for (e, peer) in [(&eb, t.carol.fp), (&ec, t.bob.fp)] {
        assert_eq!(e.peer, peer);
        assert_eq!(
            e.mark,
            Mark::IntroducerCanRead {
                introducer: t.alice.fp
            }
        );
        assert_eq!(e.th, [0u8; 32]);
        assert_eq!(e.root, early);
    }
    let bob_is_i = t.bob.fp < t.carol.fp;
    assert_eq!(eb.role, if bob_is_i { Role::I } else { Role::R });
    assert_eq!(ec.role, if bob_is_i { Role::R } else { Role::I });
    assert_eq!(
        t.bn.contact(&t.carol.fp),
        Some(ContactView {
            mark: Mark::IntroducerCanRead {
                introducer: t.alice.fp
            },
            has_card: false
        })
    );
    (seed, *early.expose())
}

/// Runs a whole introduction between Bob and Carol, checking every frame against the
/// draft's formulas with the test's own copies of the static keys.
fn run(t: &mut Trio, tag: u64) -> Run {
    let (seed, early_root) = introduce(t, tag);
    let bob_is_i = t.bob.fp < t.carol.fp;
    let alice_fp = t.alice.fp;
    let (inode, rnode, idev, rdev) = if bob_is_i {
        (&mut t.bn, &mut t.cn, &t.bob, &t.carol)
    } else {
        (&mut t.cn, &mut t.bn, &t.carol, &t.bob)
    };
    // R gets I's card first: nothing to send.
    assert_eq!(
        rnode.on_intro_card(&idev.fp, &idev.card, &mut TestRng::new(tag + 1)),
        Ok(None)
    );
    // I gets R's card: INTRO_H1.
    let h1 = inode
        .on_intro_card(&rdev.fp, &rdev.card, &mut TestRng::new(tag + 2))
        .unwrap()
        .expect("I sends INTRO_H1");
    assert_eq!(h1.len(), INTRO_H1_LEN);
    assert_eq!(h1[0], 0x24);
    // Reference: R's static key opens the H1 tag under k_h1.
    let ct_r = ct_of(&h1);
    let ss_r = xwing::decaps(&rdev.static_dk(), &ct_r);
    let k_h1 = kdf::intro_h1_key(
        &alice_fp,
        &idev.fp,
        &rdev.fp,
        &seed,
        ss_r.expose(),
        &ct_r,
        &rdev.ek,
    )
    .unwrap();
    assert_eq!(
        aead::open(&k_h1, &N0, &h1[..1 + XWING_CT_LEN], &h1[1 + XWING_CT_LEN..]),
        Ok(vec![])
    );

    let h2 = match rnode
        .on_intro_frame(&h1, &mut TestRng::new(tag + 3))
        .unwrap()
    {
        IntroStep::Reply(h2) => h2,
        other => panic!("R answers H1 with H2, got {other:?}"),
    };
    assert_eq!(h2.len(), INTRO_H2_LEN);
    assert_eq!(h2[0], 0x25);
    let (est_i, h3) = match inode
        .on_intro_frame(&h2, &mut TestRng::new(tag + 4))
        .unwrap()
    {
        IntroStep::Done {
            established,
            reply: Some(h3),
        } => (established, h3),
        other => panic!("I completes on H2 and sends H3, got {other:?}"),
    };
    assert_eq!(h3.len(), INTRO_H3_LEN);
    assert_eq!(h3[0], 0x26);
    let est_r = match rnode
        .on_intro_frame(&h3, &mut TestRng::new(tag + 5))
        .unwrap()
    {
        IntroStep::Done {
            established,
            reply: None,
        } => established,
        other => panic!("R completes on H3, got {other:?}"),
    };

    // Reference: th, root and both confirmation tags.
    let ct_i = ct_of(&h2);
    let ss_i = xwing::decaps(&idev.static_dk(), &ct_i);
    let th = kdf::intro_transcript(&h1, &h2[..1 + XWING_CT_LEN]).unwrap();
    let s = IntroSecrets {
        seed: &seed,
        ss_r: ss_r.expose(),
        ct_r: &ct_r,
        ek_r: &rdev.ek,
        ss_i: ss_i.expose(),
        ct_i: &ct_i,
        ek_i: &idev.ek,
    };
    let root = kdf::intro_root(&alice_fp, &idev.fp, &rdev.fp, &th, &s).unwrap();
    let (k_ci, k_cr) = kdf::intro_confirm_keys(&root).unwrap();
    assert_eq!(
        aead::open(&k_cr, &N0, &th, &h2[1 + XWING_CT_LEN..]),
        Ok(vec![])
    );
    assert_eq!(aead::open(&k_ci, &N0, &th, &h3[1..]), Ok(vec![]));
    for (e, peer, role) in [(&est_i, rdev.fp, Role::I), (&est_r, idev.fp, Role::R)] {
        assert_eq!(e.peer, peer);
        assert_eq!(e.role, role);
        assert_eq!(e.th, th);
        assert_eq!(e.root, root);
        assert_eq!(
            e.mark,
            Mark::IntroducedBy {
                introducer: alice_fp
            }
        );
    }
    Run {
        bob_is_i,
        seed,
        early_root,
        h1,
        h2,
        h3,
        est_i,
        est_r,
    }
}

#[test]
fn introduction_round_trip_upgrades_both_marks_and_roots_agree() {
    let mut t = trio(200, 201, 202);
    let r = run(&mut t, 1000);
    assert_ne!(
        r.est_i.root.expose(),
        &r.early_root,
        "the handshake root is not the seed's"
    );
    for (node, peer) in [(&t.bn, t.carol.fp), (&t.cn, t.bob.fp)] {
        assert_eq!(
            node.contact(&peer),
            Some(ContactView {
                mark: Mark::IntroducedBy {
                    introducer: t.alice.fp
                },
                has_card: true
            })
        );
    }
    assert_eq!(t.bn.contact_count(), 2);
    let _ = (r.bob_is_i, r.seed, r.est_r);
}

#[test]
fn two_introductions_of_the_same_pair_give_unrelated_roots() {
    let mut t1 = trio(203, 204, 205);
    let mut t2 = trio(203, 204, 205);
    let a = run(&mut t1, 1100);
    let b = run(&mut t2, 1200);
    assert_ne!(a.seed, b.seed);
    assert_ne!(a.h1, b.h1, "fresh encapsulation");
    assert_ne!(a.h2, b.h2);
    assert_ne!(a.est_i.root, b.est_i.root);
    assert_ne!(a.early_root, b.early_root);
}

#[test]
fn introducer_refusals() {
    let mut t = trio(206, 207, 208);
    let stranger = Dev::new(209);
    let mut rng = TestRng::new(1);
    assert_eq!(
        t.an.introduce(&t.bob.fp, &stranger.fp, &mut rng),
        Err(ContactError::IntroNotPaired)
    );
    assert_eq!(
        t.an.introduce(&t.bob.fp, &t.bob.fp, &mut rng),
        Err(ContactError::IntroBadPeer)
    );
    assert_eq!(
        t.an.introduce(&t.bob.fp, &t.carol.fp, &mut FailRng),
        Err(ContactError::Entropy)
    );
    // Nothing changed: the introduction still works.
    let _ = run(&mut t, 1300);
}

#[test]
fn introduction_message_malformed_at_every_length() {
    let mut t = trio(210, 211, 212);
    let (mb, _) =
        t.an.introduce(&t.bob.fp, &t.carol.fp, &mut TestRng::new(2))
            .unwrap();
    for len in 0..=(INTRO_BODY_LEN + 4) {
        if len == INTRO_BODY_LEN {
            continue;
        }
        let mut b = mb.clone();
        b.resize(len, 0);
        assert!(
            matches!(
                t.bn.on_introduction(&t.alice.fp, &b),
                Err(ContactError::IntroMalformed)
            ),
            "len {len}"
        );
    }
    for at in [0, 1] {
        assert!(matches!(
            t.bn.on_introduction(&t.alice.fp, &flip(&mb, at)),
            Err(ContactError::IntroMalformed)
        ));
    }
    assert_eq!(t.bn.contact(&t.carol.fp), None);
    assert!(t.bn.on_introduction(&t.alice.fp, &mb).is_ok());
}

#[test]
fn forged_introductions_are_refused() {
    let mut t = trio(213, 214, 215);
    let dave = Dev::new(216);
    let (mb, _) =
        t.an.introduce(&t.bob.fp, &t.carol.fp, &mut TestRng::new(3))
            .unwrap();
    // IN-02: the same bytes arriving from a fingerprint that is not a Paired contact.
    assert!(matches!(
        t.bn.on_introduction(&dave.fp, &mb),
        Err(ContactError::IntroNotFromPaired)
    ));
    // IN-03: naming the receiver itself, or the introducer.
    let mut self_intro = mb.clone();
    self_intro[2..34].copy_from_slice(&t.bob.fp);
    assert!(matches!(
        t.bn.on_introduction(&t.alice.fp, &self_intro),
        Err(ContactError::IntroBadPeer)
    ));
    let mut intro_intro = mb.clone();
    intro_intro[2..34].copy_from_slice(&t.alice.fp);
    assert!(matches!(
        t.bn.on_introduction(&t.alice.fp, &intro_intro),
        Err(ContactError::IntroBadPeer)
    ));
    assert_eq!(t.bn.contact(&t.carol.fp), None, "nothing stored");
    // An introduced (not Paired) contact cannot introduce: after Bob and Carol complete,
    // Carol "introduces" Dave to Bob.
    let _ = run(&mut t, 1400);
    let mut via_carol = mb.clone();
    via_carol[2..34].copy_from_slice(&dave.fp);
    assert!(matches!(
        t.bn.on_introduction(&t.carol.fp, &via_carol),
        Err(ContactError::IntroNotFromPaired)
    ));
    // CT-09: introducing an existing contact again.
    assert!(matches!(
        t.bn.on_introduction(&t.alice.fp, &mb),
        Err(ContactError::AlreadyContact)
    ));
}

#[test]
fn introduction_of_a_revoked_device_is_refused() {
    let mut t = trio(217, 218, 219);
    let dave = Dev::new(220);
    assert_eq!(t.bn.add_paired(&dave.card), Ok(dave.fp));
    assert_eq!(t.an.add_paired(&dave.card), Ok(dave.fp));
    assert_eq!(
        t.bn.on_revocation(&revocation_frame(&dave.preimage).unwrap()),
        Ok(RevocationOutcome::Removed(dave.fp))
    );
    let (mb, _) =
        t.an.introduce(&t.bob.fp, &dave.fp, &mut TestRng::new(4))
            .unwrap();
    assert!(matches!(
        t.bn.on_introduction(&t.alice.fp, &mb),
        Err(ContactError::IntroPeerRevoked)
    ));
}

#[test]
fn introduction_at_the_contact_limit_is_refused() {
    let mut t = trio(221, 222, 223);
    for i in 0..(CONTACT_LIMIT as u64 - 1) {
        let d = Dev::new(30_000 + i);
        assert!(t.bn.add_paired(&d.card).is_ok());
    }
    assert_eq!(t.bn.contact_count(), CONTACT_LIMIT);
    let (mb, _) =
        t.an.introduce(&t.bob.fp, &t.carol.fp, &mut TestRng::new(5))
            .unwrap();
    assert!(matches!(
        t.bn.on_introduction(&t.alice.fp, &mb),
        Err(ContactError::ContactLimit)
    ));
}

#[test]
fn card_checks_in_order() {
    let mut t = trio(224, 225, 226);
    let dave = Dev::new(227);
    let mut rng = TestRng::new(6);
    // IN-05: no introduced entry for this fingerprint.
    assert_eq!(
        t.bn.on_intro_card(&t.carol.fp, &t.carol.card, &mut rng),
        Err(ContactError::IntroNoPending)
    );
    let _ = introduce(&mut t, 1500);
    // CT-01.
    assert_eq!(
        t.bn.on_intro_card(&t.carol.fp, &t.carol.card[..CARD_LEN - 1], &mut rng),
        Err(ContactError::Malformed)
    );
    assert_eq!(
        t.bn.on_intro_card(&t.carol.fp, &flip(&t.carol.card, 0), &mut rng),
        Err(ContactError::Malformed)
    );
    // IN-06: a valid card of another device, or one changed byte.
    assert_eq!(
        t.bn.on_intro_card(&t.carol.fp, &dave.card, &mut rng),
        Err(ContactError::IntroWrongFingerprint)
    );
    assert_eq!(
        t.bn.on_intro_card(&t.carol.fp, &flip(&t.carol.card, 100), &mut rng),
        Err(ContactError::IntroWrongFingerprint)
    );
    assert!(!t.bn.contact(&t.carol.fp).unwrap().has_card);
    // Entropy failure on the I side stores nothing; then the card is accepted.
    let bob_is_i = t.bob.fp < t.carol.fp;
    if bob_is_i {
        assert_eq!(
            t.bn.on_intro_card(&t.carol.fp, &t.carol.card, &mut FailRng),
            Err(ContactError::Entropy)
        );
        assert!(!t.bn.contact(&t.carol.fp).unwrap().has_card);
    }
    let out =
        t.bn.on_intro_card(&t.carol.fp, &t.carol.card, &mut rng)
            .unwrap();
    assert_eq!(out.is_some(), bob_is_i);
    assert!(t.bn.contact(&t.carol.fp).unwrap().has_card);
    // IN-05: a second card for the same entry.
    assert_eq!(
        t.bn.on_intro_card(&t.carol.fp, &t.carol.card, &mut rng),
        Err(ContactError::IntroNoPending)
    );
}

#[test]
fn expired_revoked_and_own_key_cards_are_refused() {
    // CT-05: Carol's card expires before it arrives.
    let alice = Dev::new(228);
    let bob = Dev::new(229);
    let carol = Dev::with_times(230, NOW - DAY, NOW + 100);
    let mut an = alice.node();
    let mut bn = bob.node();
    an.add_paired(&bob.card).unwrap();
    an.add_paired(&carol.card).unwrap();
    bn.add_paired(&alice.card).unwrap();
    let (mb, _) = an
        .introduce(&bob.fp, &carol.fp, &mut TestRng::new(7))
        .unwrap();
    bn.on_introduction(&alice.fp, &mb).unwrap();
    bn.advance_time(NOW + 100);
    assert_eq!(
        bn.on_intro_card(&carol.fp, &carol.card, &mut TestRng::new(8)),
        Err(ContactError::Expired)
    );

    // CT-06: Carol's preimage was broadcast before her card arrived.
    let mut t = trio(231, 232, 233);
    let _ = introduce(&mut t, 1600);
    assert_eq!(
        t.bn.on_revocation(&revocation_frame(&t.carol.preimage).unwrap()),
        Ok(RevocationOutcome::Recorded)
    );
    assert_eq!(
        t.bn.on_intro_card(&t.carol.fp, &t.carol.card, &mut TestRng::new(9)),
        Err(ContactError::Revoked)
    );

    // IN-07: a card carrying Bob's own static key under another identity.
    let mut t = trio(234, 235, 236);
    let mallory = Identity::new(237);
    let card_x = make_card(&t.bob.ek, &mallory.fp(), &[7u8; 32], NOW + DAY);
    let fp_x = cairn_core::cert::device_fingerprint(&card_x);
    assert_eq!(t.an.add_paired(&card_x), Ok(fp_x));
    let (mb, _) =
        t.an.introduce(&t.bob.fp, &fp_x, &mut TestRng::new(10))
            .unwrap();
    t.bn.on_introduction(&t.alice.fp, &mb).unwrap();
    assert_eq!(
        t.bn.on_intro_card(&fp_x, &card_x, &mut TestRng::new(11)),
        Err(ContactError::IntroOwnKey)
    );
}

#[test]
fn handshake_frames_malformed_at_every_length() {
    let mut t = trio(238, 239, 240);
    let r = run(&mut t, 1700);
    let mut rng = TestRng::new(12);
    for (frame, good) in [
        (&r.h1, INTRO_H1_LEN),
        (&r.h2, INTRO_H2_LEN),
        (&r.h3, INTRO_H3_LEN),
    ] {
        for len in (0..good + 3).filter(|l| *l != good) {
            let mut f = frame.clone();
            f.resize(len, 0);
            assert!(
                matches!(
                    t.bn.on_intro_frame(&f, &mut rng),
                    Err(ContactError::IntroFrameMalformed)
                ),
                "type {:02x} len {len}",
                frame[0]
            );
        }
    }
    let mut other = r.h3.clone();
    other[0] = 0x27;
    assert!(matches!(
        t.bn.on_intro_frame(&other, &mut rng),
        Err(ContactError::IntroFrameMalformed)
    ));
}

#[test]
fn tampered_and_replayed_handshake_frames_deliver_nothing() {
    let mut t = trio(241, 242, 243);
    let _ = introduce(&mut t, 1800);
    let bob_is_i = t.bob.fp < t.carol.fp;
    let (inode, rnode, idev, rdev) = if bob_is_i {
        (&mut t.bn, &mut t.cn, &t.bob, &t.carol)
    } else {
        (&mut t.cn, &mut t.bn, &t.carol, &t.bob)
    };
    let mut rng = TestRng::new(13);
    rnode.on_intro_card(&idev.fp, &idev.card, &mut rng).unwrap();
    let h1 = inode
        .on_intro_card(&rdev.fp, &rdev.card, &mut rng)
        .unwrap()
        .unwrap();
    // H1 changed in the ciphertext or the tag: IN-09, R unchanged.
    for at in [5, INTRO_H1_LEN - 1] {
        assert!(matches!(
            rnode.on_intro_frame(&flip(&h1, at), &mut rng),
            Err(ContactError::IntroNoMatch)
        ));
    }
    let IntroStep::Reply(h2) = rnode.on_intro_frame(&h1, &mut rng).unwrap() else {
        panic!("H2 expected")
    };
    // Replayed H1: R no longer waits for H1.
    assert!(matches!(
        rnode.on_intro_frame(&h1, &mut rng),
        Err(ContactError::IntroNoMatch)
    ));
    for at in [5, INTRO_H2_LEN - 1] {
        assert!(matches!(
            inode.on_intro_frame(&flip(&h2, at), &mut rng),
            Err(ContactError::IntroNoMatch)
        ));
    }
    let IntroStep::Done {
        reply: Some(h3), ..
    } = inode.on_intro_frame(&h2, &mut rng).unwrap()
    else {
        panic!("I completes")
    };
    assert!(matches!(
        inode.on_intro_frame(&h2, &mut rng),
        Err(ContactError::IntroNoMatch)
    ));
    assert!(matches!(
        rnode.on_intro_frame(&flip(&h3, 3), &mut rng),
        Err(ContactError::IntroNoMatch)
    ));
    assert!(matches!(
        rnode.contact(&idev.fp).unwrap().mark,
        Mark::IntroducerCanRead { .. }
    ));
    assert!(matches!(
        rnode.on_intro_frame(&h3, &mut rng),
        Ok(IntroStep::Done { reply: None, .. })
    ));
    assert!(matches!(
        rnode.on_intro_frame(&h3, &mut rng),
        Err(ContactError::IntroNoMatch)
    ));
}

#[test]
fn the_introducer_holding_the_seed_cannot_complete_the_handshake() {
    let mut t = trio(244, 245, 246);
    let (seed, _) = introduce(&mut t, 1900);
    let bob_is_i = t.bob.fp < t.carol.fp;
    let alice_fp = t.alice.fp;
    let (rnode, idev, rdev) = if bob_is_i {
        (&mut t.cn, &t.bob, &t.carol)
    } else {
        (&mut t.bn, &t.carol, &t.bob)
    };
    let mut rng = TestRng::new(14);
    rnode.on_intro_card(&idev.fp, &idev.card, &mut rng).unwrap();
    // Alice builds a valid H1 from the seed and R's public key.
    let (ct_r, ss_r) =
        xwing::encaps_derand(&rdev.ek, &SecretBytes::new([9u8; xwing::ENCAPS_SEED_LEN])).unwrap();
    let k_h1 = kdf::intro_h1_key(
        &alice_fp,
        &idev.fp,
        &rdev.fp,
        &seed,
        ss_r.expose(),
        &ct_r,
        &rdev.ek,
    )
    .unwrap();
    let mut h1 = vec![0x24];
    h1.extend_from_slice(&ct_r);
    let tag = aead::try_seal(&k_h1, &N0, &h1, &[]).unwrap();
    h1.extend_from_slice(&tag);
    let IntroStep::Reply(h2) = rnode.on_intro_frame(&h1, &mut rng).unwrap() else {
        panic!("R answers a valid H1")
    };
    // H2 encapsulates to I's static key, which Alice lacks: her best H3 guesses ss_I.
    let ct_i: [u8; XWING_CT_LEN] = h2[1..1 + XWING_CT_LEN].try_into().unwrap();
    let th = kdf::intro_transcript(&h1, &h2[..1 + XWING_CT_LEN]).unwrap();
    let guess = [0u8; 32];
    let s = IntroSecrets {
        seed: &seed,
        ss_r: ss_r.expose(),
        ct_r: &ct_r,
        ek_r: &rdev.ek,
        ss_i: &guess,
        ct_i: &ct_i,
        ek_i: &idev.ek,
    };
    let root = kdf::intro_root(&alice_fp, &idev.fp, &rdev.fp, &th, &s).unwrap();
    let (k_ci, _) = kdf::intro_confirm_keys(&root).unwrap();
    let mut h3 = vec![0x26];
    h3.extend_from_slice(&aead::try_seal(&k_ci, &N0, &th, &[]).unwrap());
    assert!(matches!(
        rnode.on_intro_frame(&h3, &mut rng),
        Err(ContactError::IntroNoMatch)
    ));
    assert_eq!(
        rnode.contact(&idev.fp).unwrap().mark,
        Mark::IntroducerCanRead {
            introducer: alice_fp
        },
        "the mark never upgrades on the introducer's frames"
    );
}

#[test]
fn revoking_the_introducer_drops_unfinished_introductions_only() {
    let mut t = trio(247, 248, 249);
    let dave = Dev::new(250);
    t.an.add_paired(&dave.card).unwrap();
    let _ = run(&mut t, 2000);
    let (mb, _) =
        t.an.introduce(&t.bob.fp, &dave.fp, &mut TestRng::new(15))
            .unwrap();
    t.bn.on_introduction(&t.alice.fp, &mb).unwrap();
    assert_eq!(t.bn.contact_count(), 3);
    assert_eq!(
        t.bn.on_revocation(&revocation_frame(&t.alice.preimage).unwrap()),
        Ok(RevocationOutcome::Removed(t.alice.fp))
    );
    assert_eq!(t.bn.contact(&t.alice.fp), None);
    assert_eq!(
        t.bn.contact(&dave.fp),
        None,
        "IntroducerCanRead(Alice) dropped"
    );
    assert_eq!(
        t.bn.contact(&t.carol.fp).map(|v| v.mark),
        Some(Mark::IntroducedBy {
            introducer: t.alice.fp
        }),
        "a completed introduction stays"
    );
    assert_eq!(t.bn.contact_count(), 1);
}
