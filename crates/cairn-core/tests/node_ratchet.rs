//! The ratchet through `Node` (M7; specification §9, rebuild plan 1.5 and
//! 1.6.4): two nodes whose sessions step in both directions under loss,
//! duplication and reordering, across power loss at every storage write of a
//! step, and across a reboot between a proposal and its answer. Positions are
//! read through `Node::sessions`.
#![forbid(unsafe_code)]

mod node_support;

use std::collections::{BTreeSet, HashMap};

use cairn_core::node::{Output, Status};
use cairn_core::{Fingerprint, RatchetState};
use node_support::*;

/// Frame types (§7.1 table of types).
const DATA_RK: u8 = 0x02;

const IDS: [u8; 2] = [1, 2];

fn cs(nodes: &[N; 2], side: usize) -> u32 {
    view(&nodes[side], fp(IDS[1 - side])).cs
}

fn ratchet(nodes: &[N; 2], side: usize) -> Option<RatchetState> {
    view(&nodes[side], fp(IDS[1 - side])).ratchet
}

fn is_proposal(frames: &[Vec<u8>]) -> bool {
    frames.last().is_some_and(|frame| frame[0] == DATA_RK)
}

/// Every frame one side released, by tag: one entry, one frame (a
/// byte-identical RESYNC retransmission is one frame).
#[derive(Default)]
struct Released(HashMap<[u8; 4], Vec<u8>>);

impl Released {
    fn add(&mut self, frames: &[Vec<u8>], context: &str) {
        for frame in frames {
            let tag = frame[1..5].try_into().unwrap();
            if let Some(old) = self.0.insert(tag, frame.clone()) {
                assert_eq!(&old, frame, "{context}: one entry, two frames");
            }
        }
    }
}

fn store_failed(outputs: &[Output]) -> bool {
    statuses(outputs)
        .iter()
        .any(|(_, status)| *status == Status::StoreError)
}

/// Three steps in each direction (six epochs) with loss, duplication and
/// reordering. Both sides end in the same epoch, no body is delivered twice
/// or out of thin air, no entry seals two frames, and nothing halts.
#[test]
fn two_nodes_step_three_times_each_way_under_loss_duplication_and_reordering() {
    for seed in 1..=4u64 {
        let context = format!("seed {seed}");
        let (i, r) = pair();
        let mut nodes = [i, r];
        let mut rng = XorShift(0x7a17_0000 + seed);
        let mut air: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
        let mut released = [Released::default(), Released::default()];
        let mut sent: [BTreeSet<Vec<u8>>; 2] = Default::default();
        let mut got: [BTreeSet<Vec<u8>>; 2] = Default::default();
        let mut stepped = [BTreeSet::new(), BTreeSet::new()];
        for n in 0..900u32 {
            let side = rng.below(2) as usize;
            let body = format!("{side} {n}").into_bytes();
            let out = nodes[side].send(&fp(IDS[1 - side]), &body).unwrap();
            sent[side].insert(body);
            released[side].add(&frames(&out), &context);
            air[side].extend(frames(&out));
            nodes[side].tick(u64::from(n) * 400);
            for from in 0..2 {
                // Deliver in a disturbed order: up to three frames wait, 15%
                // are lost, 10% arrive twice.
                while air[from].len() > 3 {
                    let at = rng.below(air[from].len() as u64) as usize;
                    let frame = air[from].remove(at);
                    let copies = match rng.below(100) {
                        0..15 => 0,
                        15..25 => 2,
                        _ => 1,
                    };
                    for _ in 0..copies {
                        let out = nodes[1 - from].on_carrier(&frame);
                        released[1 - from].add(&frames(&out), &context);
                        air[1 - from].extend(frames(&out));
                        for (peer, body) in delivered(&out) {
                            assert_eq!(peer, fp(IDS[from]), "{context}");
                            assert!(sent[from].contains(&body), "{context}");
                            assert!(got[from].insert(body), "{context}: delivered twice");
                        }
                        assert!(statuses(&out).is_empty(), "{context}: {:?}", statuses(&out));
                    }
                }
            }
            for (side, seen) in stepped.iter_mut().enumerate() {
                seen.insert(cs(&nodes, side));
            }
        }
        for side in 0..2 {
            let reached = cs(&nodes, side);
            // Epochs are made by I and R in turn, so six of them are three
            // steps proposed by each side.
            assert!(reached >= 6, "{context}: side {side} reached {reached}");
            let all: BTreeSet<u32> = (0..=reached).collect();
            assert_eq!(stepped[side], all, "{context}: no epoch is skipped");
            assert!(got[side].len() > 100, "{context}");
        }
        assert!(cs(&nodes, 0).abs_diff(cs(&nodes, 1)) <= 1, "{context}");
    }
}

/// Both sides at the end of I's 32nd message of epoch 0, everything delivered.
/// R7-C8: I's two statements of the exchange are frames of the epoch too, so
/// the 32nd frame is I's 30th user message.
fn before_proposal() -> [N; 2] {
    let (i, r) = pair();
    let mut nodes = [i, r];
    for n in 0..30u8 {
        let out = nodes[0].send(&fp(2), &[b'w', n]).unwrap();
        assert!(!is_proposal(&frames(&out)));
        let back = feed(&mut nodes[1], &frames(&out));
        assert_eq!(delivered(&back).len(), 1);
        feed(&mut nodes[0], &frames(&back));
    }
    let out = nodes[1].send(&fp(1), b"r0").unwrap();
    assert_eq!(delivered(&feed(&mut nodes[0], &frames(&out))).len(), 1);
    nodes
}

/// One step of the ratchet: I's proposal, R's acceptance, R's first message
/// under epoch 1, I's switch, and I's first message under epoch 1. `fail`
/// names the side, and the mutation counted from the start of the step. After
/// the failure the node boots from its medium and the conversation goes on.
/// Returns the mutations of each side during the step.
fn step_once(fail: Option<(usize, u64, bool)>) -> [u64; 2] {
    let context = format!("{fail:?}");
    let mut nodes = before_proposal();
    let mut released = [Released::default(), Released::default()];
    let mut got: Vec<(Fingerprint, Vec<u8>)> = Vec::new();
    let mut boots = 5_000u128;
    let start = [nodes[0].medium().mutations(), nodes[1].medium().mutations()];
    if let Some((side, k, torn)) = fail {
        nodes[side].medium_mut().fail_at(start[side] + k, torn);
    }
    let mut used = [0; 2];
    // The bodies each side offered and was told are sent.
    let mut offered: Vec<(Fingerprint, Vec<u8>)> = Vec::new();
    for n in 0..8u8 {
        for side in 0..2usize {
            let body = vec![b's', side as u8, n];
            let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
            for _attempt in 0..2 {
                match nodes[side].send(&fp(IDS[1 - side]), &body) {
                    Ok(out) => {
                        released[side].add(&frames(&out), &context);
                        queue.extend(frames(&out).into_iter().map(|f| (side, f)));
                        offered.push((fp(IDS[side]), body.clone()));
                        break;
                    }
                    Err(_) => {
                        boots += 1;
                        let out = power_cycle(&mut nodes, side, boots);
                        released[side].add(&frames(&out), &context);
                        queue.extend(frames(&out).into_iter().map(|f| (side, f)));
                        got.extend(reopen(&mut nodes, &mut released, &context));
                    }
                }
            }
            while !queue.is_empty() {
                let (from, frame) = queue.remove(0);
                let to = 1 - from;
                let out = nodes[to].on_carrier(&frame);
                released[to].add(&frames(&out), &context);
                got.extend(delivered(&out));
                queue.extend(frames(&out).into_iter().map(|f| (to, f)));
                if store_failed(&out) {
                    assert!(delivered(&out).is_empty(), "{context}: before its commit");
                    boots += 1;
                    let boot = power_cycle(&mut nodes, to, boots);
                    released[to].add(&frames(&boot), &context);
                    queue.extend(frames(&boot).into_iter().map(|f| (to, f)));
                    got.extend(reopen(&mut nodes, &mut released, &context));
                    // The same frame again: its commit landed or it did not.
                    let again = nodes[to].on_carrier(&frame);
                    released[to].add(&frames(&again), &context);
                    got.extend(delivered(&again));
                    queue.extend(frames(&again).into_iter().map(|f| (to, f)));
                }
            }
        }
        if n == 1 {
            used = [
                nodes[0].medium().mutations() - start[0],
                nodes[1].medium().mutations() - start[1],
            ];
        }
    }
    let unique: BTreeSet<_> = got.iter().collect();
    assert_eq!(unique.len(), got.len(), "{context}: delivered twice");
    for body in &got {
        assert!(offered.contains(body), "{context}: {body:?} was never sent");
    }
    // At most the one message whose receipt commit was cut is lost.
    assert!(
        got.len() + 1 >= offered.len(),
        "{context}: {} of {}",
        got.len(),
        offered.len()
    );
    for side in 0..2 {
        assert_eq!(cs(&nodes, side), 1, "{context}: side {side} stepped");
    }
    assert_eq!(ratchet(&nodes, 0), Some(RatchetState::Wait), "{context}");
    assert_eq!(ratchet(&nodes, 1), Some(RatchetState::Turn), "{context}");
    used
}

/// D-BOOT (owner's ruling 2026-11-30): after a reboot the session refuses user sends
/// (K-09) until the peer has acknowledged the boot's statement. Carries the ticks of both
/// nodes and every frame both ways until both may send; every frame is one more frame
/// released (one entry, one frame) and every body delivered is returned.
fn reopen(
    nodes: &mut [N; 2],
    released: &mut [Released; 2],
    context: &str,
) -> Vec<(Fingerprint, Vec<u8>)> {
    let (a, b) = nodes.split_at_mut(1);
    let (seen_a, seen_b) = reopen_gates(&mut a[0], &mut b[0], fp(IDS[1]), fp(IDS[0]), 1_000);
    released[0].add(&frames(&seen_a), context);
    released[1].add(&frames(&seen_b), context);
    let mut got = delivered(&seen_a);
    got.extend(delivered(&seen_b));
    got
}

/// Power loss of `side`.
fn power_cycle(nodes: &mut [N; 2], side: usize, start: u128) -> Vec<Output> {
    let spare = boot(medium(), 1).0;
    let old = std::mem::replace(&mut nodes[side], spare);
    let (node, out) = reboot(old, start);
    nodes[side] = node;
    out
}

/// Power lost at every storage write of a step, on either side, plain and
/// torn: both sides are in epoch 1 afterwards, nothing is delivered twice or
/// before its commit, and no entry seals two frames.
#[test]
fn a_step_survives_power_loss_at_every_storage_write() {
    let used = step_once(None);
    assert!(used[0] >= 6 && used[1] >= 6, "{used:?}");
    for (side, writes) in used.into_iter().enumerate() {
        for k in 0..writes {
            for torn in [false, true] {
                step_once(Some((side, k, torn)));
            }
        }
    }
}

/// I proposes and reboots before the answer: it is still Proposing, offers the
/// same proposal key again, accepts the answer to the first proposal, and no
/// secret or entry is used twice. The same with R rebooting after accepting.
#[test]
fn a_reboot_between_proposal_and_answer_keeps_the_step() {
    for reboot_r in [false, true] {
        let context = format!("R reboots {reboot_r}");
        let mut nodes = before_proposal();
        let mut released = [Released::default(), Released::default()];
        let proposal = frames(&nodes[0].send(&fp(2), b"proposal").unwrap());
        assert!(is_proposal(&proposal), "{context}");
        released[0].add(&proposal, &context);
        assert_eq!(ratchet(&nodes, 0), Some(RatchetState::Proposing));
        assert_eq!(cs(&nodes, 0), 0);

        let boot_i = power_cycle(&mut nodes, 0, 6_000);
        released[0].add(&frames(&boot_i), &context);
        assert_eq!(ratchet(&nodes, 0), Some(RatchetState::Proposing));
        assert_eq!(cs(&nodes, 0), 0, "{context}");

        let got = feed(&mut nodes[1], &proposal);
        assert_eq!(delivered(&got), vec![(fp(1), b"proposal".to_vec())]);
        assert_eq!(cs(&nodes, 1), 1, "{context}: R accepted");
        if reboot_r {
            let boot_r = power_cycle(&mut nodes, 1, 7_000);
            released[1].add(&frames(&boot_r), &context);
            assert!(
                frames(&boot_r).is_empty(),
                "{context}: the new sending chain sealed nothing (G8)"
            );
            assert_eq!(cs(&nodes, 1), 1, "{context}");
            assert_eq!(ratchet(&nodes, 1), Some(RatchetState::Turn));
        }
        // A second copy of the proposal changes nothing and is not delivered.
        assert!(delivered(&feed(&mut nodes[1], &proposal)).is_empty());

        let answer = frames(&nodes[1].send(&fp(1), b"answer").unwrap());
        released[1].add(&answer, &context);
        let got = feed(&mut nodes[0], &answer);
        assert_eq!(delivered(&got), vec![(fp(2), b"answer".to_vec())]);
        assert_eq!(cs(&nodes, 0), 1, "{context}: I switched");
        assert_eq!(ratchet(&nodes, 0), Some(RatchetState::Wait), "{context}");

        // Both directions work in epoch 1, also after both reboot.
        for (side, start) in [(0, 8_000), (1, 9_000)] {
            let out = power_cycle(&mut nodes, side, start);
            released[side].add(&frames(&out), &context);
            let back = feed(&mut nodes[1 - side], &frames(&out));
            released[1 - side].add(&frames(&back), &context);
            feed(&mut nodes[side], &frames(&back));
        }
        // D-BOOT (owner's ruling 2026-11-30): both rebooted; open the gates first.
        reopen(&mut nodes, &mut released, &context);
        for side in 0..2 {
            let out = nodes[side].send(&fp(IDS[1 - side]), b"epoch 1").unwrap();
            released[side].add(&frames(&out), &context);
            let got = feed(&mut nodes[1 - side], &frames(&out));
            assert_eq!(delivered(&got).len(), 1, "{context}: side {side}");
        }
    }
}

/// `send_position` moves to the next epoch with the step, so an identifier an
/// application derives from it never repeats.
#[test]
fn the_send_position_only_grows_across_steps() {
    let (i, r) = pair();
    let mut nodes = [i, r];
    let mut last = [(0, 0, 0); 2];
    for n in 0..200u32 {
        let side = (n % 2) as usize;
        let peer = fp(IDS[1 - side]);
        let at = nodes[side].send_position(&peer).unwrap();
        assert!(n < 2 || at > last[side], "{at:?} after {:?}", last[side]);
        last[side] = at;
        let out = nodes[side].send(&peer, &n.to_be_bytes()).unwrap();
        let back = feed(&mut nodes[1 - side], &frames(&out));
        feed(&mut nodes[side], &frames(&back));
    }
    assert!(last[0].0 >= 2 && last[1].0 >= 2, "{last:?}");
}
