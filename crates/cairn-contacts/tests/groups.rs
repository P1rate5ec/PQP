//! Oracle: small sender-key groups (draft §17.9). AI-written, no human review.
#![allow(clippy::needless_range_loop)]

mod common;
use cairn_contacts::kdf;
use cairn_contacts::*;
use cairn_primitives::aead;
use common::*;

/// A group of `n` members, admin first, with every distribution delivered.
fn setup(n: u64, tag: u64) -> (Vec<[u8; 32]>, Vec<Group>, TestRng) {
    let fps: Vec<[u8; 32]> = (0..n).map(|i| gfp(tag * 100 + i)).collect();
    let mut rng = TestRng::new(tag);
    let admin = Group::create(&fps[0], &fps, &mut rng).unwrap();
    assert_eq!(admin.epoch(), 1);
    assert_eq!(admin.admin(), fps[0]);
    let mut gs = vec![admin];
    for fp in &fps[1..] {
        let body = gs[0].distribution_for(fp).unwrap();
        let g = Group::join(fp, &fps[0], &body, &mut rng).unwrap();
        assert_eq!(g.id(), gs[0].id());
        assert_eq!(g.admin(), fps[0]);
        gs.push(g);
    }
    deliver_all(&fps, &mut gs, &mut rng);
    (fps, gs, rng)
}

/// Every non-admin member sends its distribution to every other member.
fn deliver_all(fps: &[[u8; 32]], gs: &mut [Group], rng: &mut TestRng) {
    let n = fps.len();
    for x in 1..n {
        for y in 0..n {
            if x == y {
                continue;
            }
            let body = gs[x].distribution_for(&fps[y]).unwrap();
            assert_eq!(
                gs[y].on_distribution(&fps[x], &body, rng),
                Ok(GroupEvent::SenderKey)
            );
        }
    }
}

/// Removes member `idx` at the admin and runs the re-key; returns the survivors.
fn remove(
    fps: &[[u8; 32]],
    gs: Vec<Group>,
    idx: usize,
    rng: &mut TestRng,
) -> (Vec<[u8; 32]>, Vec<Group>, Group) {
    let mut gs = gs;
    gs[0].remove_member(&fps[idx], rng).unwrap();
    let removed = gs.remove(idx);
    let mut fps = fps.to_vec();
    fps.remove(idx);
    assert_eq!(gs[0].members(), {
        let mut m = fps.clone();
        m.sort();
        m
    });
    for y in 1..fps.len() {
        let body = gs[0].distribution_for(&fps[y]).unwrap();
        assert_eq!(
            gs[y].on_distribution(&fps[0], &body, rng),
            Ok(GroupEvent::Rekeyed)
        );
    }
    deliver_all(&fps, &mut gs, rng);
    (fps, gs, removed)
}

#[test]
fn every_member_reads_every_other_member() {
    let (fps, mut gs, _) = setup(4, 1);
    for s in 0..4 {
        let content = format!("from {s}").into_bytes();
        let frame = gs[s].seal(&content).unwrap();
        assert_eq!(frame.len(), GROUP_OVERHEAD + content.len());
        assert_eq!(frame[0], 0x28);
        for r in 0..4 {
            if r == s {
                assert_eq!(
                    gs[r].open(&frame),
                    Err(ContactError::GroupNoMatch),
                    "own frame"
                );
            } else {
                assert_eq!(gs[r].open(&frame), Ok((fps[s], content.clone())));
            }
        }
    }
}

#[test]
fn distribution_layout_and_frames_follow_the_draft() {
    let (fps, mut gs, _) = setup(3, 2);
    let body = gs[0].distribution_for(&fps[1]).unwrap();
    assert_eq!(body.len(), GROUP_DIST_FIXED + 32 * 3);
    assert_eq!(body[0], 0x04);
    assert_eq!(body[1], 0x01);
    assert_eq!(&body[2..18], &gs[0].id());
    assert_eq!(&body[18..22], &1u32.to_be_bytes());
    assert_eq!(body[22], 3);
    let mut sorted = fps.clone();
    sorted.sort();
    for (i, m) in sorted.iter().enumerate() {
        assert_eq!(&body[23 + 32 * i..55 + 32 * i], m);
    }
    let ck0: [u8; 32] = body[119..151].try_into().unwrap();
    assert_eq!(&body[151..155], &0u32.to_be_bytes(), "start at position 0");
    // Positions 0 and 1 of the admin's chain, opened by the test from the distributed key.
    let mut ck = SecretBytes::new(ck0);
    for (n, content) in [b"zero".as_slice(), b"one".as_slice()].iter().enumerate() {
        let frame = gs[0].seal(content).unwrap();
        let (mk, nonce, tag) = kdf::group_position(&ck).unwrap();
        assert_eq!(&frame[1..5], &tag, "position {n}");
        let mut aad = vec![0x28];
        aad.extend_from_slice(&tag);
        aad.extend_from_slice(&gs[0].id());
        aad.extend_from_slice(&1u32.to_be_bytes());
        aad.extend_from_slice(&fps[0]);
        assert_eq!(
            aead::open(&mk, &nonce, &aad, &frame[5..]),
            Ok(content.to_vec())
        );
        ck = kdf::group_next(&ck).unwrap();
    }
    // A later distribution carries the chain at the next position.
    let later = gs[0].distribution_for(&fps[2]).unwrap();
    assert_eq!(&later[119..151], ck.expose());
    assert_eq!(&later[151..155], &2u32.to_be_bytes());
}

#[test]
fn a_removed_member_cannot_read_the_next_message() {
    let (fps, gs, mut rng) = setup(4, 3);
    let (fps2, mut gs2, mut dave) = remove(&fps, gs, 3, &mut rng);
    assert_eq!(gs2[0].epoch(), 2);
    assert_eq!(gs2[1].epoch(), 2);
    assert_eq!(dave.epoch(), 1);
    // The admin's next message, and another member's after the re-key.
    let a = gs2[0].seal(b"after removal").unwrap();
    let b = gs2[1].seal(b"bob after removal").unwrap();
    assert_eq!(dave.open(&a), Err(ContactError::GroupNoMatch));
    assert_eq!(dave.open(&b), Err(ContactError::GroupNoMatch));
    assert_eq!(gs2[2].open(&a), Ok((fps2[0], b"after removal".to_vec())));
    assert_eq!(
        gs2[2].open(&b),
        Ok((fps2[1], b"bob after removal".to_vec()))
    );
    // No distribution goes to the removed device.
    assert_eq!(
        gs2[0].distribution_for(&fps[3]),
        Err(ContactError::GroupNotMember)
    );
    assert_eq!(
        gs2[1].distribution_for(&fps[3]),
        Err(ContactError::GroupNotMember)
    );
}

#[test]
fn old_epoch_frames_are_refused_after_the_rekey() {
    let (fps, mut gs, mut rng) = setup(3, 4);
    let old = gs[1].seal(b"epoch 1").unwrap();
    let (_, mut gs2, _) = remove(&fps, gs, 2, &mut rng);
    assert_eq!(gs2[0].open(&old), Err(ContactError::GroupNoMatch));
}

#[test]
fn nothing_is_delivered_twice_and_positions_never_repeat() {
    let (fps, mut gs, _) = setup(2, 5);
    let mut tags = std::collections::HashSet::new();
    let mut bodies = std::collections::HashSet::new();
    for _ in 0..64 {
        let f = gs[0].seal(b"same content").unwrap();
        assert!(tags.insert(f[1..5].to_vec()), "tag repeated");
        assert!(bodies.insert(f[5..].to_vec()), "ciphertext repeated");
        assert_eq!(gs[1].open(&f), Ok((fps[0], b"same content".to_vec())));
        assert_eq!(gs[1].open(&f), Err(ContactError::GroupNoMatch), "replay");
    }
}

#[test]
fn look_ahead_window_and_lost_positions() {
    let (fps, mut gs, _) = setup(2, 6);
    let frames: Vec<Vec<u8>> = (0..20)
        .map(|i| gs[0].seal(&[i as u8 + 1]).unwrap())
        .collect();
    // Position 16 is beyond next + 15.
    assert_eq!(gs[1].open(&frames[16]), Err(ContactError::GroupNoMatch));
    assert_eq!(gs[1].open(&frames[2]), Ok((fps[0], vec![3])));
    // Skipped positions below next are lost (stated).
    assert_eq!(gs[1].open(&frames[0]), Err(ContactError::GroupNoMatch));
    assert_eq!(gs[1].open(&frames[1]), Err(ContactError::GroupNoMatch));
    assert_eq!(gs[1].open(&frames[16]), Ok((fps[0], vec![17])));
    assert_eq!(gs[1].open(&frames[17]), Ok((fps[0], vec![18])));
}

#[test]
fn group_frame_malformed_or_tampered() {
    let (_, mut gs, _) = setup(2, 7);
    let f = gs[0].seal(b"x").unwrap();
    for len in 0..(GROUP_OVERHEAD + 1) {
        let mut g = f.clone();
        g.resize(len, 0);
        assert_eq!(
            gs[1].open(&g),
            Err(ContactError::GroupMalformed),
            "len {len}"
        );
    }
    let mut wrong = f.clone();
    wrong[0] = 0x21;
    assert_eq!(gs[1].open(&wrong), Err(ContactError::GroupMalformed));
    for at in [1, 5, f.len() - 1] {
        assert_eq!(
            gs[1].open(&flip(&f, at)),
            Err(ContactError::GroupNoMatch),
            "at {at}"
        );
    }
    assert!(gs[1].open(&f).is_ok(), "tampered copies changed nothing");
    assert_eq!(gs[0].seal(b""), Err(ContactError::GroupMalformed));
}

fn with_members(body: &[u8], members: &[[u8; 32]]) -> Vec<u8> {
    let mut out = body[..22].to_vec();
    out.push(members.len() as u8);
    for m in members {
        out.extend_from_slice(m);
    }
    // chain_key, start and the named admin (proposed ruling P2S-2: 32 + 4 + 32 bytes).
    out.extend_from_slice(&body[body.len() - 68..]);
    out
}

#[test]
fn distribution_refusals_in_order() {
    let (fps, mut gs, mut rng) = setup(3, 8);
    let stranger = gfp(999);
    // Bob's body for Carol, refreshed after Bob seals once (so not byte-identical to the
    // one Carol accepted).
    let _ = gs[1].seal(b"move on").unwrap();
    let body = gs[1].distribution_for(&fps[2]).unwrap();
    let good_len = body.len();
    for len in (0..good_len + 40).filter(|l| *l != good_len) {
        let mut b = body.clone();
        b.resize(len, 0);
        assert_eq!(
            gs[2].on_distribution(&fps[1], &b, &mut rng),
            Err(ContactError::GroupMalformed),
            "len {len}"
        );
    }
    for at in [0, 1] {
        assert_eq!(
            gs[2].on_distribution(&fps[1], &flip(&body, at), &mut rng),
            Err(ContactError::GroupMalformed)
        );
    }
    let mut epoch0 = body.clone();
    epoch0[18..22].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        gs[2].on_distribution(&fps[1], &epoch0, &mut rng),
        Err(ContactError::GroupMalformed)
    );
    // GR-11.
    assert_eq!(
        gs[2].on_distribution(&fps[1], &flip(&body, 5), &mut rng),
        Err(ContactError::GroupWrongGroup)
    );
    // GR-03: unsorted members; 17 members.
    let mut sorted = fps.clone();
    sorted.sort();
    let unsorted = with_members(&body, &[sorted[1], sorted[0], sorted[2]]);
    assert_eq!(
        gs[2].on_distribution(&fps[1], &unsorted, &mut rng),
        Err(ContactError::GroupBadMembers)
    );
    let mut many: Vec<[u8; 32]> = (0..14)
        .map(|i| gfp(5000 + i))
        .chain(fps.iter().copied())
        .collect();
    many.sort();
    assert_eq!(
        gs[2].on_distribution(&fps[1], &with_members(&body, &many), &mut rng),
        Err(ContactError::GroupBadMembers)
    );
    // GR-02: from a non-member, from itself, receiver not listed.
    assert_eq!(
        gs[2].on_distribution(&stranger, &body, &mut rng),
        Err(ContactError::GroupNotMember)
    );
    assert_eq!(
        gs[2].on_distribution(&fps[2], &body, &mut rng),
        Err(ContactError::GroupNotMember)
    );
    let mut no_carol: Vec<[u8; 32]> = vec![fps[0], fps[1], stranger];
    no_carol.sort();
    assert_eq!(
        gs[2].on_distribution(&fps[1], &with_members(&body, &no_carol), &mut rng),
        Err(ContactError::GroupNotMember)
    );
    // GR-03: a member not in the current group.
    let mut plus: Vec<[u8; 32]> = fps.iter().copied().chain([stranger]).collect();
    plus.sort();
    assert_eq!(
        gs[2].on_distribution(&fps[1], &with_members(&body, &plus), &mut rng),
        Err(ContactError::GroupBadMembers)
    );
    // GR-05: a higher epoch from a non-admin.
    let mut ahead = body.clone();
    ahead[18..22].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        gs[2].on_distribution(&fps[1], &ahead, &mut rng),
        Err(ContactError::GroupEpochAhead)
    );
    // GR-06: the same epoch with other members, or another chain for the same sender.
    let pair: Vec<[u8; 32]> = {
        let mut v = vec![fps[1], fps[2]];
        v.sort();
        v
    };
    assert_eq!(
        gs[2].on_distribution(&fps[1], &with_members(&body, &pair), &mut rng),
        Err(ContactError::GroupConflict)
    );
    assert_eq!(
        gs[2].on_distribution(&fps[1], &body, &mut rng),
        Err(ContactError::GroupConflict)
    );
    // Nothing changed: Bob's frames still open at Carol.
    let f = gs[1].seal(b"still").unwrap();
    assert_eq!(gs[2].open(&f), Ok((fps[1], b"still".to_vec())));
}

#[test]
fn duplicate_and_stale_distributions() {
    let (fps, mut gs, mut rng) = setup(4, 9);
    // Bob's body for Carol was accepted at setup; the identical bytes again are a duplicate.
    let again = gs[1].distribution_for(&fps[2]).unwrap();
    assert_eq!(
        gs[2].on_distribution(&fps[1], &again, &mut rng),
        Ok(GroupEvent::Duplicate)
    );
    // After the re-key, that epoch-1 body is stale (GR-04, checked before membership).
    let (fps2, mut gs2, _) = remove(&fps, gs, 3, &mut rng);
    assert_eq!(
        gs2[2].on_distribution(&fps2[1], &again, &mut rng),
        Err(ContactError::GroupStaleEpoch)
    );
}

#[test]
fn rekey_waits_for_the_admin() {
    let (fps, mut gs, mut rng) = setup(4, 11);
    gs[0].remove_member(&fps[3], &mut rng).unwrap();
    // Bob hears the admin first and re-keys; Carol has not heard the admin yet.
    let to_bob = gs[0].distribution_for(&fps[1]).unwrap();
    assert_eq!(
        gs[1].on_distribution(&fps[0], &to_bob, &mut rng),
        Ok(GroupEvent::Rekeyed)
    );
    let bob_to_carol = gs[1].distribution_for(&fps[2]).unwrap();
    assert_eq!(
        gs[2].on_distribution(&fps[1], &bob_to_carol, &mut rng),
        Err(ContactError::GroupEpochAhead)
    );
    assert_eq!(gs[2].epoch(), 1, "nothing changed");
    let to_carol = gs[0].distribution_for(&fps[2]).unwrap();
    assert_eq!(
        gs[2].on_distribution(&fps[0], &to_carol, &mut rng),
        Ok(GroupEvent::Rekeyed)
    );
    assert_eq!(
        gs[2].on_distribution(&fps[1], &bob_to_carol, &mut rng),
        Ok(GroupEvent::SenderKey)
    );
    let f = gs[1].seal(b"epoch 2").unwrap();
    assert_eq!(gs[2].open(&f), Ok((fps[1], b"epoch 2".to_vec())));
}

#[test]
fn removal_refusals_change_nothing() {
    let (fps, mut gs, mut rng) = setup(3, 12);
    assert_eq!(
        gs[1].remove_member(&fps[2], &mut rng),
        Err(ContactError::GroupNotAdmin)
    );
    assert_eq!(
        gs[0].remove_member(&fps[0], &mut rng),
        Err(ContactError::GroupNotMember)
    );
    assert_eq!(
        gs[0].remove_member(&gfp(4242), &mut rng),
        Err(ContactError::GroupNotMember)
    );
    assert_eq!(
        gs[0].remove_member(&fps[2], &mut FailRng),
        Err(ContactError::Entropy)
    );
    assert_eq!(gs[0].epoch(), 1);
    assert_eq!(gs[0].members().len(), 3);
    let f = gs[0].seal(b"same epoch").unwrap();
    assert_eq!(gs[2].open(&f), Ok((fps[0], b"same epoch".to_vec())));
    let (f2, mut g2, mut r2) = setup(2, 13);
    assert_eq!(
        g2[0].remove_member(&f2[1], &mut r2),
        Err(ContactError::GroupBadMembers)
    );
}

#[test]
fn create_and_join_refusals() {
    let mut rng = TestRng::new(14);
    let me = gfp(1);
    assert!(matches!(
        Group::create(&me, &[me], &mut rng),
        Err(ContactError::GroupBadMembers)
    ));
    let seventeen: Vec<[u8; 32]> = (0..17).map(gfp).collect();
    assert!(matches!(
        Group::create(&seventeen[1], &seventeen, &mut rng),
        Err(ContactError::GroupBadMembers)
    ));
    assert!(matches!(
        Group::create(&me, &[me, gfp(2), gfp(2)], &mut rng),
        Err(ContactError::GroupBadMembers)
    ));
    assert!(matches!(
        Group::create(&me, &[gfp(2), gfp(3)], &mut rng),
        Err(ContactError::GroupNotMember)
    ));
    assert!(matches!(
        Group::create(&me, &[me, gfp(2)], &mut FailRng),
        Err(ContactError::Entropy)
    ));
    let sixteen: Vec<[u8; 32]> = (0..16).map(gfp).collect();
    let admin = Group::create(&sixteen[0], &sixteen, &mut rng).unwrap();
    let body = admin.distribution_for(&sixteen[5]).unwrap();
    assert_eq!(body.len(), GROUP_DIST_FIXED + 32 * 16);
    // Join: own not listed; epoch 0; malformed.
    assert!(matches!(
        Group::join(&gfp(77), &sixteen[0], &body, &mut rng),
        Err(ContactError::GroupNotMember)
    ));
    let mut e0 = body.clone();
    e0[18..22].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        Group::join(&sixteen[5], &sixteen[0], &e0, &mut rng),
        Err(ContactError::GroupMalformed)
    ));
    assert!(matches!(
        Group::join(&sixteen[5], &sixteen[0], &body[..body.len() - 1], &mut rng),
        Err(ContactError::GroupMalformed)
    ));
    assert!(Group::join(&sixteen[5], &sixteen[0], &body, &mut rng).is_ok());
}

/// Review C-M1 (stage 0 exit review, 2026-11-30): a member that hears another member's
/// distribution before the admin's must still take the admin as admin, so a removal by the
/// admin re-keys it and the removed member cannot read its next frame. Proposed ruling
/// P2S-2 (not adopted): the distribution names the admin.
#[test]
fn c_m1_a_member_first_heard_from_a_non_admin_still_follows_the_admin() {
    let fps: Vec<[u8; 32]> = (0..3).map(|i| gfp(1500 + i)).collect();
    let mut rng = TestRng::new(15);
    let mut admin = Group::create(&fps[0], &fps, &mut rng).unwrap();
    let to_m1 = admin.distribution_for(&fps[1]).unwrap();
    let mut m1 = Group::join(&fps[1], &fps[0], &to_m1, &mut rng).unwrap();
    // M1's own distribution reaches M2 before the admin's.
    let m1_to_m2 = m1.distribution_for(&fps[2]).unwrap();
    let mut m2 = Group::join(&fps[2], &fps[1], &m1_to_m2, &mut rng).unwrap();
    assert_eq!(
        m2.admin(),
        fps[0],
        "the admin named in the frame, not the first sender"
    );
    let a_to_m2 = admin.distribution_for(&fps[2]).unwrap();
    assert_eq!(
        m2.on_distribution(&fps[0], &a_to_m2, &mut rng),
        Ok(GroupEvent::SenderKey)
    );
    let m2_to_a = m2.distribution_for(&fps[0]).unwrap();
    assert_eq!(
        admin.on_distribution(&fps[2], &m2_to_a, &mut rng),
        Ok(GroupEvent::SenderKey)
    );
    let m2_to_m1 = m2.distribution_for(&fps[1]).unwrap();
    assert_eq!(
        m1.on_distribution(&fps[2], &m2_to_m1, &mut rng),
        Ok(GroupEvent::SenderKey)
    );
    // The admin removes M1; M2 re-keys on the admin's epoch 2.
    admin.remove_member(&fps[1], &mut rng).unwrap();
    let rekey = admin.distribution_for(&fps[2]).unwrap();
    assert_eq!(
        m2.on_distribution(&fps[0], &rekey, &mut rng),
        Ok(GroupEvent::Rekeyed)
    );
    assert_eq!(m2.epoch(), 2);
    let after = m2.distribution_for(&fps[0]).unwrap();
    assert_eq!(
        admin.on_distribution(&fps[2], &after, &mut rng),
        Ok(GroupEvent::SenderKey)
    );
    let f = m2.seal(b"after removal").unwrap();
    assert_eq!(
        m1.open(&f),
        Err(ContactError::GroupNoMatch),
        "M1 cannot read M2's next frame"
    );
    assert_eq!(admin.open(&f), Ok((fps[2], b"after removal".to_vec())));
}

/// C-M1, proposed ruling P2S-2: the admin a distribution names is checked. Not a member:
/// GR-03; the receiver itself at join: GR-02; another admin than the group's: GR-06. Each
/// refusal changes nothing.
#[test]
fn c_m1_the_named_admin_is_checked() {
    let (fps, mut gs, mut rng) = setup(3, 16);
    let admin_at = |b: &[u8]| b.len() - FP_LEN;
    let body = gs[1].distribution_for(&fps[2]).unwrap();
    assert_eq!(
        &body[admin_at(&body)..],
        &fps[0],
        "the admin closes the frame"
    );
    let mut stranger = body.clone();
    let at = admin_at(&body);
    stranger[at..].copy_from_slice(&gfp(4321));
    assert!(matches!(
        Group::join(&fps[2], &fps[1], &stranger, &mut rng),
        Err(ContactError::GroupBadMembers)
    ));
    let mut own = body.clone();
    own[at..].copy_from_slice(&fps[2]);
    assert!(matches!(
        Group::join(&fps[2], &fps[1], &own, &mut rng),
        Err(ContactError::GroupNotMember)
    ));
    let _ = gs[1].seal(b"move on").unwrap();
    let fresh = gs[1].distribution_for(&fps[2]).unwrap();
    let mut other = fresh.clone();
    other[at..].copy_from_slice(&fps[1]);
    assert_eq!(
        gs[2].on_distribution(&fps[1], &other, &mut rng),
        Err(ContactError::GroupConflict)
    );
    assert_eq!(gs[2].admin(), fps[0]);
    let f = gs[0].seal(b"unchanged").unwrap();
    assert_eq!(gs[2].open(&f), Ok((fps[0], b"unchanged".to_vec())));
}
