//! Oracle: medium-term key and cold contact (draft §17.6, §17.8). AI-written, no human review.

mod common;
use cairn_contacts::kdf::{self, ColdSecrets};
use cairn_contacts::*;
use cairn_primitives::{aead, xwing};
use common::*;

const N0: [u8; 12] = [0u8; 12];
const HEAD: usize = 1 + XWING_CT_LEN;

/// A COLD_FIRST built by the test from public values only (what anyone can make).
fn seal_first(
    mtk_ek: &[u8; XWING_EK_LEN],
    to: &[u8; 32],
    serial: u32,
    plain: &[u8],
    r: u8,
) -> Vec<u8> {
    let (ct1, ss1) =
        xwing::encaps_derand(mtk_ek, &SecretBytes::new([r; xwing::ENCAPS_SEED_LEN])).unwrap();
    let k1 = kdf::cold_first_key(to, serial, ss1.expose(), &ct1, mtk_ek).unwrap();
    let mut f = vec![0x21];
    f.extend_from_slice(&ct1);
    let sealed = aead::try_seal(&k1, &N0, &f, plain).unwrap();
    f.extend_from_slice(&sealed);
    f
}

fn plain(card: &[u8], content: &[u8]) -> Vec<u8> {
    let mut p = card.to_vec();
    p.extend_from_slice(content);
    p
}

// ------------------------------------------------------------------ medium-term key

#[test]
fn medium_term_key_installs_and_is_the_draw_of_its_seed() {
    let ben = Dev::new(300);
    let mut bn = ben.node();
    assert!(bn.medium_term_serials().is_empty());
    let _ = install_mtk(&mut bn, &ben, 1, NOW - DAY, NOW + 6 * DAY);
    assert_eq!(bn.medium_term_serials(), vec![1]);
    assert_eq!(
        bn.begin_medium_term_key(&mut FailRng),
        Err(ContactError::Entropy)
    );
}

#[test]
fn medium_term_key_install_refusals_in_order() {
    let ben = Dev::new(301);
    let other = Dev::new(302);
    let mut bn = ben.node();
    // MK-07 with no pending seed, for an otherwise valid object.
    let stray = ben.mtk_object(1, NOW - DAY, NOW + DAY, &other.ek);
    assert_eq!(
        bn.install_medium_term_key(&stray),
        Err(ContactError::MtkNotPending)
    );

    let seed = mtk_seed(ben.tag, 1);
    let ek = bn
        .begin_medium_term_key(&mut ScriptRng::new(&seed))
        .unwrap();
    let good = ben.mtk_object(1, NOW - DAY, NOW + DAY, &ek);
    let cases: Vec<(Vec<u8>, ContactError)> = vec![
        (good[..MTK_LEN - 1].to_vec(), ContactError::MtkMalformed),
        ([good.clone(), vec![0]].concat(), ContactError::MtkMalformed),
        (flip(&good, 0), ContactError::MtkMalformed),
        (flip(&good, 1), ContactError::MtkMalformed),
        (
            ben.id.sign(
                LABEL_MTK,
                &ben.mtk_body(&other.fp, 1, NOW - DAY, NOW + DAY, &ek),
            ),
            ContactError::MtkWrongDevice,
        ),
        (
            other.id.sign(
                LABEL_MTK,
                &other.mtk_body(&ben.fp, 1, NOW - DAY, NOW + DAY, &ek),
            ),
            ContactError::MtkIdentityMismatch,
        ),
        (flip(&good, 34), ContactError::MtkBadSignature),
        (flip(&good, MTK_LEN - 1), ContactError::MtkBadSignature),
        (
            ben.id.sign(
                LABEL_CERT_FOR_TEST,
                &ben.mtk_body(&ben.fp, 1, NOW - DAY, NOW + DAY, &ek),
            ),
            ContactError::MtkBadSignature,
        ),
        (
            ben.mtk_object(1, NOW + DAY, NOW + DAY, &ek),
            ContactError::MtkBadLifetime,
        ),
        (
            ben.mtk_object(1, NOW - DAY, NOW - DAY + MTK_MAX_LIFETIME_S + 1, &ek),
            ContactError::MtkBadLifetime,
        ),
        (
            ben.mtk_object(1, NOW + 1, NOW + DAY, &ek),
            ContactError::MtkNotCurrent,
        ),
        (
            ben.mtk_object(1, NOW - DAY, NOW, &ek),
            ContactError::MtkNotCurrent,
        ),
        (
            ben.mtk_object(1, NOW - DAY, NOW + DAY, &ben.ek),
            ContactError::MtkSameAsStatic,
        ),
        (
            ben.mtk_object(1, NOW - DAY, NOW + DAY, &other.ek),
            ContactError::MtkNotPending,
        ),
    ];
    for (i, (obj, err)) in cases.iter().enumerate() {
        assert_eq!(bn.install_medium_term_key(obj), Err(*err), "case {i}");
    }
    assert!(bn.medium_term_serials().is_empty(), "nothing installed");
    // The longest allowed lifetime is accepted.
    let ok = ben.mtk_object(1, NOW - DAY, NOW - DAY + MTK_MAX_LIFETIME_S, &ek);
    assert_eq!(bn.install_medium_term_key(&ok), Ok(1));
    // MK-08: the serial must rise.
    for serial in [1, 0] {
        let ek = bn
            .begin_medium_term_key(&mut ScriptRng::new(&mtk_seed(9, serial)))
            .unwrap();
        let obj = ben.mtk_object(serial, NOW - DAY, NOW + DAY, &ek);
        assert_eq!(
            bn.install_medium_term_key(&obj),
            Err(ContactError::MtkSerial)
        );
    }
    assert_eq!(bn.medium_term_serials(), vec![1]);
}

/// The certificate label, used to show an object signed under another domain fails.
const LABEL_CERT_FOR_TEST: &str = cairn_core::labels::LABEL_CERT;

// ------------------------------------------------------------------ round trip

#[test]
fn cold_contact_round_trip_matches_the_draft_byte_for_byte() {
    let mut p = cold_pair(310, 311);
    let content = b"hello ben, it is ann";
    let f =
        p.an.cold_first(&p.ben.card, &p.mtk, content, &mut TestRng::new(1))
            .unwrap();
    assert_eq!(f.len(), COLD_FIRST_FIXED + content.len());
    assert_eq!(f[0], 0x21);
    // Reference decryption with the test's copy of Ben's medium-term key.
    let ct1: [u8; XWING_CT_LEN] = f[1..HEAD].try_into().unwrap();
    let ss1 = xwing::decaps(&p.mtk_dk, &ct1);
    let k1 = kdf::cold_first_key(&p.ben.fp, 1, ss1.expose(), &ct1, &p.mtk_ek).unwrap();
    assert_eq!(
        aead::open(&k1, &N0, &f[..HEAD], &f[HEAD..]),
        Ok(plain(&p.ann.card, content))
    );
    assert_eq!(
        p.an.contact(&p.ben.fp),
        Some(ContactView {
            mark: Mark::ColdUnverified,
            has_card: true
        })
    );

    assert_eq!(
        p.bn.on_cold_first(&f),
        Ok(ColdFirst {
            peer: p.ann.fp,
            content: content.to_vec()
        })
    );
    assert_eq!(
        p.bn.contact(&p.ann.fp).map(|v| v.mark),
        Some(Mark::ColdUnverified)
    );
    assert_eq!(p.bn.replay_cache_len(), 1);

    let reply = b"hi ann";
    let r =
        p.bn.cold_reply(&p.ann.fp, reply, &mut TestRng::new(2))
            .unwrap();
    assert_eq!(r.len(), COLD_REPLY_FIXED + reply.len());
    assert_eq!(r[0], 0x22);
    let ct2: [u8; XWING_CT_LEN] = r[1..HEAD].try_into().unwrap();
    let ss2 = xwing::decaps(&p.ann.static_dk(), &ct2);
    let th = kdf::cold_transcript(&f, &r[..HEAD]).unwrap();
    let s = ColdSecrets {
        serial: 1,
        ss1: ss1.expose(),
        ct1: &ct1,
        mtk_ek: &p.mtk_ek,
        ss2: ss2.expose(),
        ct2: &ct2,
        ek_i: &p.ann.ek,
    };
    let k2 = kdf::cold_reply_key(&p.ann.fp, &p.ben.fp, &th, &s).unwrap();
    assert_eq!(
        aead::open(&k2, &N0, &r[..HEAD], &r[HEAD..]),
        Ok(reply.to_vec())
    );
    let root = kdf::cold_root(&p.ann.fp, &p.ben.fp, &th, &s).unwrap();

    let cr = p.an.on_cold_reply(&r).unwrap();
    assert_eq!(cr.content, reply.to_vec());
    assert_eq!(cr.established.peer, p.ben.fp);
    assert_eq!(cr.established.role, Role::I);
    assert_eq!(cr.established.mark, Mark::ColdAuthenticated);
    assert_eq!(cr.established.th, th);
    assert_eq!(cr.established.root, root);
    assert_eq!(cr.confirm.len(), COLD_CONFIRM_LEN);
    assert_eq!(cr.confirm[0], 0x23);
    let k3 = kdf::cold_confirm_key(&root).unwrap();
    assert_eq!(aead::open(&k3, &N0, &th, &cr.confirm[1..]), Ok(vec![]));
    assert_eq!(
        p.an.contact(&p.ben.fp).map(|v| v.mark),
        Some(Mark::ColdAuthenticated)
    );
    assert_eq!(
        p.bn.contact(&p.ann.fp).map(|v| v.mark),
        Some(Mark::ColdUnverified)
    );

    let e = p.bn.on_cold_confirm(&cr.confirm).unwrap();
    assert_eq!(e.peer, p.ann.fp);
    assert_eq!(e.role, Role::R);
    assert_eq!(e.mark, Mark::ColdAuthenticated);
    assert_eq!(e.th, th);
    assert_eq!(e.root, root);
    assert_eq!(
        p.bn.contact(&p.ann.fp).map(|v| v.mark),
        Some(Mark::ColdAuthenticated)
    );
    assert_eq!(p.an.contact_count(), 1);
    assert_eq!(p.bn.contact_count(), 1);
}

#[test]
fn no_key_or_ciphertext_repeats_across_first_messages() {
    let mut p = cold_pair(312, 313);
    let bea = Dev::new(314);
    let mut bean = bea.node();
    let (mtk_bea, _, _) = install_mtk(&mut bean, &bea, 1, NOW - DAY, NOW + DAY);
    let mut rng = TestRng::new(3);
    let f1 =
        p.an.cold_first(&p.ben.card, &p.mtk, b"same", &mut rng)
            .unwrap();
    let f2 =
        p.an.cold_first(&bea.card, &mtk_bea, b"same", &mut rng)
            .unwrap();
    assert_ne!(f1[1..HEAD], f2[1..HEAD], "fresh encapsulation per message");
    assert_ne!(f1[HEAD..], f2[HEAD..]);
    // A second Ann with the same keys and the same content still differs (fresh draw).
    let mut p2 = cold_pair(312, 313);
    let f3 = p2
        .an
        .cold_first(&p2.ben.card, &p2.mtk, b"same", &mut TestRng::new(4))
        .unwrap();
    assert_ne!(f1, f3);
}

// ------------------------------------------------------------------ sender checks

#[test]
fn sender_refusals_in_order_store_nothing() {
    let mut p = cold_pair(315, 316);
    let carl = Dev::new(317);
    let mut rng = TestRng::new(5);
    let card = p.ben.card.clone();
    let mtk = p.mtk.clone();
    assert_eq!(
        p.an.cold_first(&card, &mtk, b"", &mut rng),
        Err(ContactError::ColdMalformed)
    );
    assert_eq!(
        p.an.cold_first(&card, &mtk, &[1u8; COLD_CONTENT_MAX + 1], &mut rng),
        Err(ContactError::ColdMalformed)
    );
    assert_eq!(
        p.an.cold_first(&card[..CARD_LEN - 1], &mtk, b"x", &mut rng),
        Err(ContactError::Malformed)
    );
    assert_eq!(
        p.an.cold_first(&p.ann.card.clone(), &mtk, b"x", &mut rng),
        Err(ContactError::OwnDevice)
    );
    // MTK checks against Ben's card.
    assert_eq!(
        p.an.cold_first(&carl.card, &mtk, b"x", &mut rng),
        Err(ContactError::MtkWrongDevice)
    );
    assert_eq!(
        p.an.cold_first(&card, &flip(&mtk, 40), b"x", &mut rng),
        Err(ContactError::MtkBadSignature)
    );
    let same = p.ben.mtk_object(2, NOW - DAY, NOW + DAY, &p.ben.ek);
    assert_eq!(
        p.an.cold_first(&card, &same, b"x", &mut rng),
        Err(ContactError::MtkSameAsStatic)
    );
    assert_eq!(
        p.an.cold_first(&card, &mtk, b"x", &mut FailRng),
        Err(ContactError::Entropy)
    );
    assert_eq!(p.an.contact(&p.ben.fp), None, "nothing stored");
    // The MTK expires before Ben's card: MK-06.
    p.an.advance_time(NOW + 6 * DAY);
    assert_eq!(
        p.an.cold_first(&card, &mtk, b"x", &mut rng),
        Err(ContactError::MtkNotCurrent)
    );
    // Ben's card expires: CT-05 comes before the MTK checks.
    p.an.advance_time(NOW + 30 * DAY);
    assert_eq!(
        p.an.cold_first(&card, &mtk, b"x", &mut rng),
        Err(ContactError::Expired)
    );
}

#[test]
fn sender_refuses_revoked_and_existing_contacts() {
    let mut p = cold_pair(318, 319);
    let mut rng = TestRng::new(6);
    let (card, mtk) = (p.ben.card.clone(), p.mtk.clone());
    assert!(p.an.cold_first(&card, &mtk, b"one", &mut rng).is_ok());
    assert_eq!(
        p.an.cold_first(&card, &mtk, b"two", &mut rng),
        Err(ContactError::AlreadyContact),
        "one pending first message per peer"
    );
    let mut q = cold_pair(320, 321);
    q.an.add_paired(&q.ben.card).unwrap();
    assert_eq!(
        q.an.cold_first(&q.ben.card.clone(), &q.mtk.clone(), b"x", &mut rng),
        Err(ContactError::AlreadyContact)
    );
    let mut r = cold_pair(322, 323);
    r.an.on_revocation(&revocation_frame(&r.ben.preimage).unwrap())
        .unwrap();
    assert_eq!(
        r.an.cold_first(&r.ben.card.clone(), &r.mtk.clone(), b"x", &mut rng),
        Err(ContactError::Revoked)
    );
}

// ------------------------------------------------------------------ receiver checks

#[test]
fn first_message_malformed_at_every_length() {
    let mut p = cold_pair(324, 325);
    let f =
        p.an.cold_first(&p.ben.card, &p.mtk, b"x", &mut TestRng::new(7))
            .unwrap();
    let max = COLD_FIRST_FIXED + COLD_CONTENT_MAX;
    let lens = (0..COLD_FIRST_FIXED + 1)
        .step_by(97)
        .chain([COLD_FIRST_FIXED, max + 1, max + 50]);
    for len in lens {
        let mut g = f.clone();
        g.resize(len, 0);
        assert_eq!(
            p.bn.on_cold_first(&g),
            Err(ContactError::ColdMalformed),
            "len {len}"
        );
    }
    let mut wrong = f.clone();
    wrong[0] = 0x22;
    assert_eq!(p.bn.on_cold_first(&wrong), Err(ContactError::ColdMalformed));
    // An over-long content, sealed correctly by anyone: CC-01.
    let long = seal_first(
        &p.mtk_ek,
        &p.ben.fp,
        1,
        &plain(&p.ann.card, &[7u8; COLD_CONTENT_MAX + 1]),
        1,
    );
    assert_eq!(p.bn.on_cold_first(&long), Err(ContactError::ColdMalformed));
    assert_eq!(p.bn.replay_cache_len(), 0);
    assert!(p.bn.on_cold_first(&f).is_ok());
}

#[test]
fn tampered_first_message_is_refused_and_does_not_poison_the_cache() {
    let mut p = cold_pair(326, 327);
    let f =
        p.an.cold_first(&p.ben.card, &p.mtk, b"x", &mut TestRng::new(8))
            .unwrap();
    for at in [1, HEAD - 1, HEAD + 5, f.len() - 1] {
        assert_eq!(
            p.bn.on_cold_first(&flip(&f, at)),
            Err(ContactError::ColdNoKey),
            "at {at}"
        );
    }
    assert_eq!(
        p.bn.replay_cache_len(),
        0,
        "refused frames add no replay entry"
    );
    assert_eq!(p.bn.contact(&p.ann.fp), None);
    assert!(
        p.bn.on_cold_first(&f).is_ok(),
        "the genuine frame still opens"
    );
    // A node holding no medium-term key opens nothing.
    let mut bare = Dev::new(328).node();
    assert_eq!(bare.on_cold_first(&f), Err(ContactError::ColdNoKey));
}

#[test]
fn first_message_card_checks_in_order() {
    let mut p = cold_pair(329, 330);
    let content = b"c";
    // CC-04: card version wrong inside the plaintext.
    let bad = seal_first(
        &p.mtk_ek,
        &p.ben.fp,
        1,
        &plain(&flip(&p.ann.card, 0), content),
        2,
    );
    assert_eq!(p.bn.on_cold_first(&bad), Err(ContactError::ColdBadCard));
    // CT-07: Ben's own card.
    let own = seal_first(&p.mtk_ek, &p.ben.fp, 1, &plain(&p.ben.card, content), 3);
    assert_eq!(p.bn.on_cold_first(&own), Err(ContactError::OwnDevice));
    // CT-09: the sender is already a contact.
    let carl = Dev::new(331);
    p.bn.add_paired(&carl.card).unwrap();
    let paired = seal_first(&p.mtk_ek, &p.ben.fp, 1, &plain(&carl.card, content), 4);
    assert_eq!(
        p.bn.on_cold_first(&paired),
        Err(ContactError::AlreadyContact)
    );
    // CT-06: the sender's preimage was broadcast.
    let dora = Dev::new(332);
    p.bn.on_revocation(&revocation_frame(&dora.preimage).unwrap())
        .unwrap();
    let revoked = seal_first(&p.mtk_ek, &p.ben.fp, 1, &plain(&dora.card, content), 5);
    assert_eq!(p.bn.on_cold_first(&revoked), Err(ContactError::Revoked));
    // CT-05: an expired sender card.
    let eve = Dev::with_times(333, NOW - DAY, NOW + 10);
    p.bn.advance_time(NOW + 10);
    let expired = seal_first(&p.mtk_ek, &p.ben.fp, 1, &plain(&eve.card, content), 6);
    assert_eq!(p.bn.on_cold_first(&expired), Err(ContactError::Expired));
    assert_eq!(p.bn.replay_cache_len(), 0);
    // A first message sealed for another recipient's fingerprint does not open (k1 binds fp_R).
    let misdirected = seal_first(&p.mtk_ek, &carl.fp, 1, &plain(&p.ann.card, content), 7);
    assert_eq!(
        p.bn.on_cold_first(&misdirected),
        Err(ContactError::ColdNoKey)
    );
    // A wrong serial in k1 does not open either.
    let wrong_serial = seal_first(&p.mtk_ek, &p.ben.fp, 2, &plain(&p.ann.card, content), 8);
    assert_eq!(
        p.bn.on_cold_first(&wrong_serial),
        Err(ContactError::ColdNoKey)
    );
}

#[test]
fn anyone_can_claim_a_card_but_cannot_confirm_it() {
    // Stated limit 1 (§17.8.6): Mallory sends a first message carrying Ann's card.
    let mut p = cold_pair(334, 335);
    let forged = seal_first(&p.mtk_ek, &p.ben.fp, 1, &plain(&p.ann.card, b"i am ann"), 9);
    assert_eq!(
        p.bn.on_cold_first(&forged),
        Ok(ColdFirst {
            peer: p.ann.fp,
            content: b"i am ann".to_vec()
        })
    );
    let r =
        p.bn.cold_reply(&p.ann.fp, b"who?", &mut TestRng::new(10))
            .unwrap();
    // Mallory knows ss1 (she made ct1) but not ss2 (encapsulated to Ann's static key).
    let ct1: [u8; XWING_CT_LEN] = forged[1..HEAD].try_into().unwrap();
    let (_, ss1) =
        xwing::encaps_derand(&p.mtk_ek, &SecretBytes::new([9u8; xwing::ENCAPS_SEED_LEN])).unwrap();
    let ct2: [u8; XWING_CT_LEN] = r[1..HEAD].try_into().unwrap();
    let th = kdf::cold_transcript(&forged, &r[..HEAD]).unwrap();
    let s = ColdSecrets {
        serial: 1,
        ss1: ss1.expose(),
        ct1: &ct1,
        mtk_ek: &p.mtk_ek,
        ss2: &[0u8; 32],
        ct2: &ct2,
        ek_i: &p.ann.ek,
    };
    let root = kdf::cold_root(&p.ann.fp, &p.ben.fp, &th, &s).unwrap();
    let mut c3 = vec![0x23];
    c3.extend_from_slice(
        &aead::try_seal(&kdf::cold_confirm_key(&root).unwrap(), &N0, &th, &[]).unwrap(),
    );
    assert_eq!(
        p.bn.on_cold_confirm(&c3).map(|e| e.peer),
        Err(ContactError::ColdNoMatch)
    );
    assert_eq!(
        p.bn.contact(&p.ann.fp).map(|v| v.mark),
        Some(Mark::ColdUnverified)
    );
    // The real Ann never sent anything, so she has no pending entry the reply could open.
    assert_eq!(
        p.an.on_cold_reply(&r).map(|c| c.content),
        Err(ContactError::ColdNoMatch)
    );
}

// ------------------------------------------------------------------ replay cache

#[test]
fn replay_within_the_cache_is_refused_and_delivers_nothing() {
    let mut p = cold_pair(336, 337);
    let f =
        p.an.cold_first(&p.ben.card, &p.mtk, b"once", &mut TestRng::new(11))
            .unwrap();
    assert!(p.bn.on_cold_first(&f).is_ok());
    assert_eq!(p.bn.on_cold_first(&f), Err(ContactError::ColdReplayed));
    let r =
        p.bn.cold_reply(&p.ann.fp, b"r", &mut TestRng::new(12))
            .unwrap();
    assert_eq!(p.bn.on_cold_first(&f), Err(ContactError::ColdReplayed));
    let _ = r;
}

#[test]
fn replay_after_eviction_has_the_stated_outcome() {
    let mut p = cold_pair(338, 339);
    let f =
        p.an.cold_first(&p.ben.card, &p.mtk, b"first", &mut TestRng::new(13))
            .unwrap();
    assert!(p.bn.on_cold_first(&f).is_ok());
    let mut rng = TestRng::new(14);
    let carl = Dev::new(340);
    // 128 first messages from Carl evict Ann's entry; each replaces Carl's unreplied entry.
    let flood = |bn: &mut Contacts, rng: &mut TestRng, ben: &Dev, mtk_ek: &[u8; XWING_EK_LEN]| {
        for _ in 0..REPLAY_CAP {
            let g = seal_first_rng(mtk_ek, ben, &carl.card, rng);
            assert!(bn.on_cold_first(&g).is_ok());
        }
    };
    flood(&mut p.bn, &mut rng, &p.ben, &p.mtk_ek);
    assert_eq!(p.bn.replay_cache_len(), REPLAY_CAP);
    // Evicted, key still held, Ann still unreplied: accepted again and delivered again.
    assert_eq!(
        p.bn.on_cold_first(&f),
        Ok(ColdFirst {
            peer: p.ann.fp,
            content: b"first".to_vec()
        })
    );
    // Within the cache again now.
    assert_eq!(p.bn.on_cold_first(&f), Err(ContactError::ColdReplayed));
    // After the reply and another eviction: CT-09.
    p.bn.cold_reply(&p.ann.fp, b"r", &mut rng).unwrap();
    flood(&mut p.bn, &mut rng, &p.ben, &p.mtk_ek);
    assert_eq!(p.bn.on_cold_first(&f), Err(ContactError::AlreadyContact));
    // After the key that opens it is erased: CC-03.
    let _ = install_mtk(&mut p.bn, &p.ben, 2, NOW - DAY, NOW + DAY);
    let _ = install_mtk(&mut p.bn, &p.ben, 3, NOW - DAY, NOW + DAY);
    assert_eq!(p.bn.medium_term_serials(), vec![3, 2]);
    assert_eq!(p.bn.on_cold_first(&f), Err(ContactError::ColdNoKey));
}

/// A first message carrying Carl's card, with fresh randomness.
fn seal_first_rng(
    ek: &[u8; XWING_EK_LEN],
    ben: &Dev,
    carl_card: &[u8],
    rng: &mut TestRng,
) -> Vec<u8> {
    let mut r = [0u8; xwing::ENCAPS_SEED_LEN];
    cairn_primitives::Entropy::fill(rng, &mut r).unwrap();
    let (ct1, ss1) = xwing::encaps_derand(ek, &SecretBytes::new(r)).unwrap();
    let k1 = kdf::cold_first_key(&ben.fp, 1, ss1.expose(), &ct1, ek).unwrap();
    let mut f = vec![0x21];
    f.extend_from_slice(&ct1);
    let sealed = aead::try_seal(&k1, &N0, &f, &plain(carl_card, b"flood")).unwrap();
    f.extend_from_slice(&sealed);
    f
}

// ------------------------------------------------------------------ rotation

#[test]
fn rotation_keeps_one_previous_key_then_refuses() {
    let mut p = cold_pair(341, 342);
    let dan = Dev::new(343);
    let mut dn = dan.node();
    let f_ann =
        p.an.cold_first(&p.ben.card, &p.mtk, b"under 1", &mut TestRng::new(15))
            .unwrap();
    let f_dan = dn
        .cold_first(&p.ben.card, &p.mtk, b"also under 1", &mut TestRng::new(16))
        .unwrap();
    let (mtk2, _, _) = install_mtk(&mut p.bn, &p.ben, 2, NOW - DAY, NOW + 6 * DAY);
    assert_eq!(p.bn.medium_term_serials(), vec![2, 1]);
    // Overlap: the previous key still opens.
    assert!(p.bn.on_cold_first(&f_ann).is_ok());
    let _ = install_mtk(&mut p.bn, &p.ben, 3, NOW - DAY, NOW + 6 * DAY);
    assert_eq!(p.bn.medium_term_serials(), vec![3, 2]);
    // Serial 1 erased: Dan's frame no longer opens.
    assert_eq!(p.bn.on_cold_first(&f_dan), Err(ContactError::ColdNoKey));
    // A frame under serial 2 still opens.
    let eve = Dev::new(344);
    let mut en = eve.node();
    let f_eve = en
        .cold_first(&p.ben.card, &mtk2, b"under 2", &mut TestRng::new(17))
        .unwrap();
    let g_eve = {
        let fay = Dev::new(345);
        let mut fnode = fay.node();
        fnode
            .cold_first(&p.ben.card, &mtk2, b"also 2", &mut TestRng::new(18))
            .unwrap()
    };
    assert!(p.bn.on_cold_first(&f_eve).is_ok());
    // Time passes the keys' not_after: every key is erased and nothing opens.
    p.bn.advance_time(NOW + 6 * DAY);
    assert!(p.bn.medium_term_serials().is_empty());
    assert_eq!(p.bn.on_cold_first(&g_eve), Err(ContactError::ColdNoKey));
}

// ------------------------------------------------------------------ reply and confirm

#[test]
fn reply_and_confirm_refusals() {
    let mut p = cold_pair(346, 347);
    let mut rng = TestRng::new(19);
    assert_eq!(
        p.bn.cold_reply(&p.ann.fp, b"r", &mut rng),
        Err(ContactError::ColdNoPending)
    );
    let f =
        p.an.cold_first(&p.ben.card, &p.mtk, b"x", &mut rng)
            .unwrap();
    p.bn.on_cold_first(&f).unwrap();
    assert_eq!(
        p.bn.cold_reply(&p.ann.fp, b"", &mut rng),
        Err(ContactError::ColdMalformed)
    );
    assert_eq!(
        p.bn.cold_reply(&p.ann.fp, b"r", &mut FailRng),
        Err(ContactError::Entropy)
    );
    let r = p.bn.cold_reply(&p.ann.fp, b"reply", &mut rng).unwrap();
    assert_eq!(
        p.bn.cold_reply(&p.ann.fp, b"again", &mut rng),
        Err(ContactError::ColdNoPending)
    );
    // COLD_REPLY: lengths, type, tampering.
    let max = COLD_REPLY_FIXED + COLD_CONTENT_MAX;
    for len in (0..COLD_REPLY_FIXED + 1)
        .step_by(61)
        .chain([COLD_REPLY_FIXED, max + 1])
    {
        let mut g = r.clone();
        g.resize(len, 0);
        assert!(
            matches!(p.an.on_cold_reply(&g), Err(ContactError::ColdMalformed)),
            "len {len}"
        );
    }
    let mut wrong = r.clone();
    wrong[0] = 0x21;
    assert!(matches!(
        p.an.on_cold_reply(&wrong),
        Err(ContactError::ColdMalformed)
    ));
    for at in [3, HEAD + 1, r.len() - 1] {
        assert!(matches!(
            p.an.on_cold_reply(&flip(&r, at)),
            Err(ContactError::ColdNoMatch)
        ));
    }
    assert_eq!(
        p.an.contact(&p.ben.fp).map(|v| v.mark),
        Some(Mark::ColdUnverified)
    );
    let c = p.an.on_cold_reply(&r).unwrap();
    assert!(
        matches!(p.an.on_cold_reply(&r), Err(ContactError::ColdNoMatch)),
        "replayed reply"
    );
    // COLD_CONFIRM.
    for len in (0..COLD_CONFIRM_LEN + 3).filter(|l| *l != COLD_CONFIRM_LEN) {
        let mut g = c.confirm.clone();
        g.resize(len, 0);
        assert!(
            matches!(p.bn.on_cold_confirm(&g), Err(ContactError::ColdMalformed)),
            "len {len}"
        );
    }
    let mut wrong = c.confirm.clone();
    wrong[0] = 0x26;
    assert!(matches!(
        p.bn.on_cold_confirm(&wrong),
        Err(ContactError::ColdMalformed)
    ));
    assert!(matches!(
        p.bn.on_cold_confirm(&flip(&c.confirm, 5)),
        Err(ContactError::ColdNoMatch)
    ));
    assert_eq!(
        p.bn.contact(&p.ann.fp).map(|v| v.mark),
        Some(Mark::ColdUnverified)
    );
    assert!(p.bn.on_cold_confirm(&c.confirm).is_ok());
    assert!(matches!(
        p.bn.on_cold_confirm(&c.confirm),
        Err(ContactError::ColdNoMatch)
    ));
}

#[test]
fn pending_incoming_cap_discards_the_oldest() {
    let mut p = cold_pair(348, 349);
    let mut senders = Vec::new();
    for i in 0..=(COLD_PENDING_CAP as u64) {
        let d = Dev::new(3_500 + i);
        let mut n = d.node();
        let f = n
            .cold_first(&p.ben.card, &p.mtk, b"hi", &mut TestRng::new(100 + i))
            .unwrap();
        assert!(p.bn.on_cold_first(&f).is_ok());
        senders.push(d);
    }
    assert_eq!(p.bn.contact(&senders[0].fp), None, "oldest discarded");
    assert_eq!(
        p.bn.cold_reply(&senders[0].fp, b"r", &mut TestRng::new(1)),
        Err(ContactError::ColdNoPending)
    );
    for d in &senders[1..] {
        assert_eq!(
            p.bn.contact(&d.fp).map(|v| v.mark),
            Some(Mark::ColdUnverified)
        );
    }
    assert_eq!(
        p.bn.contact_count(),
        0,
        "pending entries do not count toward the limit"
    );
}
