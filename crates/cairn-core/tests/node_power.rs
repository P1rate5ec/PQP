//! Power loss through `Node`: specification §7.3 step 4 and §7.4 step 7
//! (commit before transmit, commit before deliver; R5), §13 M-08 and M-09.
//! The medium loses power at every mutation of one `send`, one `on_carrier`
//! and a whole conversation; after the reboot nothing is delivered twice and
//! no message entry is used for two different frames.
#![forbid(unsafe_code)]

mod node_support;

use std::collections::HashMap;

use cairn_core::node::Status;
use cairn_core::{CoreError, Fingerprint};
use node_support::*;

/// Tag of a frame (§7.1: bytes 1 to 4).
fn tag(frame: &[u8]) -> [u8; 4] {
    frame[1..5].try_into().unwrap()
}

/// Every frame a node released, by tag. Two different frames under one tag
/// would be one entry used twice (a byte-identical RESYNC retransmission is
/// the same frame).
#[derive(Default)]
struct Released(HashMap<[u8; 4], Vec<u8>>);

impl Released {
    fn add(&mut self, frames: &[Vec<u8>], context: &str) {
        for frame in frames {
            if let Some(old) = self.0.insert(tag(frame), frame.clone()) {
                assert_eq!(&old, frame, "{context}: one tag, two frames");
            }
        }
    }
}

fn store_failed(outputs: &[cairn_core::node::Output]) -> bool {
    statuses(outputs)
        .iter()
        .any(|(_, status)| *status == Status::StoreError)
}

/// One `send` with the medium failing at each of its mutations, plain and
/// torn: an `Err` releases nothing; after the reboot no entry is reused; a
/// frame that was released is delivered exactly once.
#[test]
fn send_outputs_only_after_commit() {
    let probe = {
        let (mut i, _r) = pair();
        // R7-C8: I's two statements of the exchange are frames of the
        // epoch too, so 30 user sends bring the probe to the 33rd frame.
        for _ in 0..30 {
            i.send(&fp(2), b"w").unwrap();
        }
        let before = i.medium().mutations();
        i.send(&fp(2), b"probe").unwrap();
        i.medium().mutations() - before
    };
    // Adjusted for M7 (owner's standing grant of 2026-11-22): M2's legacy send
    // committed the lease and the message separately (6 mutations); the new
    // API writes both in one commit (plan 1.5: one commit per call). This
    // send is the 33rd frame of the epoch, so it is also the ratchet proposal and
    // the commit writes the cold record too (§9.1 cadence (a), §8 step 2).
    assert!(
        probe >= 4,
        "the proposing send commits key slot, cold and hot record: {probe}"
    );
    for k in 0..probe {
        for torn in [false, true] {
            let context = format!("k {k} torn {torn}");
            let (mut i, mut r) = pair();
            let mut released = Released::default();
            for _ in 0..30 {
                let out = i.send(&fp(2), b"w").unwrap();
                released.add(&frames(&out), &context);
                feed(&mut r, &frames(&out));
            }
            let at = i.medium().mutations() + k;
            i.medium_mut().fail_at(at, torn);
            let probe_frames = match i.send(&fp(2), b"probe") {
                Ok(out) => frames(&out),
                Err(error) => {
                    assert!(
                        matches!(error, CoreError::Reject(_) | CoreError::Store(_)),
                        "{context}: {error:?}"
                    );
                    Vec::new()
                }
            };
            released.add(&probe_frames, &context);
            let (mut i, boot_out) = reboot(i, 40);
            released.add(&frames(&boot_out), &context);
            let mut bodies = delivered(&feed(&mut r, &frames(&boot_out)));
            bodies.extend(delivered(&feed(&mut r, &probe_frames)));
            // D-BOOT (owner's ruling 2026-11-30): the reboot owes a statement; user sends
            // are refused (K-09) until the peer has acknowledged it. Every frame of the
            // exchange is one more frame released (one entry, one frame) and read.
            let (seen_i, seen_r) = reopen_gates(&mut i, &mut r, fp(2), fp(1), 1_000);
            released.add(&frames(&seen_i), &context);
            bodies.extend(delivered(&seen_r));
            for n in 0..40u8 {
                let out = i.send(&fp(2), &[n]).unwrap();
                released.add(&frames(&out), &context);
                bodies.extend(delivered(&feed(&mut r, &frames(&out))));
            }
            let probes = bodies.iter().filter(|(_, body)| body == b"probe").count();
            assert_eq!(probes, usize::from(!probe_frames.is_empty()), "{context}");
            assert_eq!(bodies.len(), 40 + probes, "{context}");
        }
    }
}

/// One `on_carrier` with the medium failing at each of its mutations: a body
/// is delivered only after its commit, so after the reboot the same frame is
/// not delivered again; at most one delivery in all.
#[test]
fn on_carrier_delivers_only_after_commit() {
    let probe = {
        let (mut i, mut r) = pair();
        let frame = frames(&i.send(&fp(2), b"probe").unwrap());
        let before = r.medium().mutations();
        feed(&mut r, &frame);
        r.medium().mutations() - before
    };
    assert!(probe >= 3);
    for k in 0..probe {
        for torn in [false, true] {
            let (mut i, mut r) = pair();
            let frame = frames(&i.send(&fp(2), b"probe").unwrap());
            let at = r.medium().mutations() + k;
            r.medium_mut().fail_at(at, torn);
            let first = feed(&mut r, &frame);
            let early = delivered(&first).len();
            if early == 0 {
                assert!(store_failed(&first), "k {k}: a refusal is shown");
            }
            let (mut r, _) = reboot(r, 41);
            let late = delivered(&feed(&mut r, &frame)).len();
            assert!(early + late <= 1, "k {k} torn {torn}: delivered twice");
            if early == 1 {
                assert_eq!(late, 0, "k {k}: delivered before its commit");
            }
            let next = frames(&i.send(&fp(2), b"next").unwrap());
            assert_eq!(delivered(&feed(&mut r, &next)).len(), 1, "k {k}");
        }
    }
}

const MESSAGES: u8 = 20;

/// The conversation of [`conversation_survives_power_loss_at_every_mutation`]:
/// I and R take turns. A node whose medium fails is rebooted and the
/// conversation continues; a send that returned an error is offered again.
/// Returns the bodies delivered and the most mutations either medium made.
fn converse(fail: Option<(usize, u64)>) -> (Vec<(Fingerprint, Vec<u8>)>, u64) {
    let (i, r) = pair();
    let mut nodes = [Some(i), Some(r)];
    let ids = [fp(1), fp(2)];
    let mut released = [Released::default(), Released::default()];
    let mut sent: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    let mut bodies = Vec::new();
    let start = [
        nodes[0].as_ref().unwrap().medium().mutations(),
        nodes[1].as_ref().unwrap().medium().mutations(),
    ];
    if let Some((side, k)) = fail {
        let node = nodes[side].as_mut().unwrap();
        let at = node.medium().mutations() + k;
        node.medium_mut().fail_at(at, false);
    }
    let mut boots = 100u128;
    let context = format!("{fail:?}");
    let mut power_cycle = |nodes: &mut [Option<N>; 2],
                           side: usize,
                           released: &mut [Released; 2],
                           sent: &mut [Vec<Vec<u8>>; 2],
                           bodies: &mut Vec<(Fingerprint, Vec<u8>)>| {
        boots += 1;
        let (node, out) = reboot(nodes[side].take().unwrap(), boots);
        nodes[side] = Some(node);
        released[side].add(&frames(&out), &context);
        sent[side].extend(frames(&out));
        let got = feed(nodes[1 - side].as_mut().unwrap(), &frames(&out));
        bodies.extend(delivered(&got));
        let failed = store_failed(&got);
        // D-BOOT (owner's ruling 2026-11-30): the reboot owes a statement and user sends
        // are refused (K-09) until the peer has acknowledged it; the frames of that
        // exchange are released frames too (one entry, one frame) and may be replayed.
        let (a, b) = nodes.split_at_mut(1);
        let (seen_a, seen_b) = reopen_gates(
            a[0].as_mut().unwrap(),
            b[0].as_mut().unwrap(),
            ids[1],
            ids[0],
            1_000,
        );
        for (k, seen) in [seen_a, seen_b].iter().enumerate() {
            released[k].add(&frames(seen), &context);
            sent[k].extend(frames(seen));
            bodies.extend(delivered(seen));
        }
        failed
    };
    for m in 0..MESSAGES {
        let side = usize::from(m % 2);
        let body = vec![b'm', m];
        for _attempt in 0..3 {
            match nodes[side].as_mut().unwrap().send(&ids[1 - side], &body) {
                Ok(out) => {
                    released[side].add(&frames(&out), &context);
                    sent[side].extend(frames(&out));
                    let got = feed(nodes[1 - side].as_mut().unwrap(), &frames(&out));
                    bodies.extend(delivered(&got));
                    if store_failed(&got) {
                        let again = power_cycle(
                            &mut nodes,
                            1 - side,
                            &mut released,
                            &mut sent,
                            &mut bodies,
                        );
                        assert!(!again, "{context}: second failure");
                    }
                    break;
                }
                Err(_) => {
                    let again =
                        power_cycle(&mut nodes, side, &mut released, &mut sent, &mut bodies);
                    assert!(!again, "{context}: second failure");
                }
            }
        }
    }
    let used = nodes
        .iter()
        .zip(start)
        .map(|(node, start)| node.as_ref().unwrap().medium().mutations() - start)
        .max()
        .unwrap();
    // Both power down; every frame ever released is replayed to the peer. A
    // frame whose receipt commit was lost may be delivered now, once; a body
    // already delivered may not.
    for (side, slot) in nodes.iter_mut().enumerate() {
        let (node, _) = reboot(slot.take().unwrap(), 900 + side as u128);
        *slot = Some(node);
    }
    let in_conversation = bodies.len();
    for side in 0..2 {
        let got = feed(nodes[1 - side].as_mut().unwrap(), &sent[side]);
        bodies.extend(delivered(&got));
    }
    if fail.is_none() {
        assert_eq!(bodies.len(), in_conversation, "a replay was delivered");
    }
    assert!(
        bodies.len() <= in_conversation + 1,
        "{context}: more than one replay delivered"
    );
    // The session still works both ways, within the §7.6 liveness bound. The
    // boot RESYNCs of this last reboot were discarded, so a side may resume
    // beyond the peer's look-ahead (§7.5) until rules (b) and (g) heal it
    // (`rule_b.rs`, `HEAL_ROUNDS`). With one message per side per round, I
    // first, messages each way are delivered again within `HEAL_ROUNDS + 1`
    // rounds, and from then on every one. A message either delivers exactly
    // its own body from its sender or nothing, and no entry is used twice.
    // D-BOOT (owner's ruling 2026-11-30): both sides rebooted, so sends are refused
    // (K-09) until each boot's statement is acknowledged; the boot RESYNC is repeated
    // meanwhile (R1D), which heals a side beyond the look-ahead before the rounds begin.
    let (a, b) = nodes.split_at_mut(1);
    let (seen_a, seen_b) = reopen_gates(
        a[0].as_mut().unwrap(),
        b[0].as_mut().unwrap(),
        ids[1],
        ids[0],
        1_000,
    );
    for (k, seen) in [seen_a, seen_b].iter().enumerate() {
        released[k].add(&frames(seen), &context);
    }
    let mut healed = [None, None];
    for n in 1..=HEAL_ROUNDS + 1 {
        for side in 0..2 {
            let body = format!("after {side} {n}").into_bytes();
            let out = nodes[side]
                .as_mut()
                .unwrap()
                .send(&ids[1 - side], &body)
                .unwrap();
            released[side].add(&frames(&out), &context);
            let got = feed(nodes[1 - side].as_mut().unwrap(), &frames(&out));
            assert!(!store_failed(&got), "{context}: round {n}");
            let got = delivered(&got);
            if got.is_empty() {
                assert!(
                    healed[side].is_none(),
                    "{context}: side {side} round {n} lost after the heal in round {:?}",
                    healed[side]
                );
                continue;
            }
            assert_eq!(got, vec![(ids[side], body)], "{context}: round {n}");
            healed[side].get_or_insert(n);
        }
    }
    for (side, healed) in healed.iter().enumerate() {
        assert!(
            healed.is_some(),
            "{context}: side {side} delivered nothing within {} rounds",
            HEAL_ROUNDS + 1
        );
    }
    (bodies, used)
}

/// The §7.6 heal bound of `rule_b.rs` (`HEAL_ROUNDS`): rule (b) at the peer
/// within two blocks of its frames, then rule (g) within one more block.
const HEAL_ROUNDS: usize = 2 * 32 + 32;

/// Power loss at every mutation of either node during a conversation of 20
/// messages: reboot, continue; every body is delivered at most once, the
/// sessions keep working, and no entry is used for two frames.
#[test]
fn conversation_survives_power_loss_at_every_mutation() {
    let (bodies, used) = converse(None);
    assert_eq!(
        bodies.len(),
        usize::from(MESSAGES),
        "a clean run delivers all"
    );
    assert!(used > 40);
    for side in 0..2 {
        for k in 0..used {
            let (bodies, _) = converse(Some((side, k)));
            let mut seen = std::collections::HashSet::new();
            for (_, body) in &bodies {
                assert!(
                    seen.insert(body.clone()),
                    "side {side} k {k}: {body:?} twice"
                );
            }
            assert!(
                bodies.len() + 1 >= usize::from(MESSAGES),
                "side {side} k {k}: lost {} messages",
                usize::from(MESSAGES) - bodies.len()
            );
        }
    }
}
