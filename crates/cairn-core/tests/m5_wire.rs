//! M5-WIRE: the C1a rekey (draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md`)
//! wired into the session and the node. AI-written (2026-11-30), no human
//! review, no security claim.
//!
//! W1 the cold record holds the C1a record (codec version 3; a version-2
//! record is refused, S-02). W2 the session emits and accepts CHUNK and ACK
//! frames; every malformed one delivers nothing and leaves the rekey record
//! unchanged. W3 the node drives an epoch on its ticks. W4 two nodes heal
//! post-quantum in both directions over the lossy simulator after a state
//! copy. W5 power loss at every commit boundary of one epoch.
#![forbid(unsafe_code)]

mod caps_support;
mod node_support;

use std::collections::HashMap;

use cairn_core::node::{Output, Status};
use cairn_core::rekey::Phase;
use cairn_core::session::SessionState;
use cairn_core::{
    codec, seal_frame, CoreError, FailureId, FullSeed, NoAudit, Plain, Role, Session, MESHTASTIC,
};
use cairn_primitives::{x25519, CheckedEntropy, Entropy, PrimError, SecretBytes};
use cairn_sim::{Channel, ChannelConfig, LossModel};
use cairn_store::mem::MemMedium;
use cairn_store::Store;
use node_support as ns;

struct SeqEntropy {
    next: u128,
}

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.next += 1;
        let bytes = self.next.to_le_bytes();
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = bytes[i % 16] ^ (i as u8).wrapping_mul(31);
        }
        Ok(())
    }
}

struct Side {
    store: Store<MemMedium>,
    session: Session,
    rng: CheckedEntropy<SeqEntropy>,
}

impl Side {
    fn new(role: Role) -> Self {
        let start = match role {
            Role::I => 1,
            Role::R => 7_000,
        };
        let mut rng = CheckedEntropy::new(SeqEntropy { next: start });
        let (x0, x0_public) =
            x25519::keygen(&mut CheckedEntropy::new(SeqEntropy { next: 50 })).unwrap();
        let mut store = Store::format_keeping(MemMedium::new(8, 16), &mut rng).unwrap();
        let seed = FullSeed {
            role,
            s0: SecretBytes::new([0x31; 32]),
            th: [3; 32],
            fp_i: [1; 32],
            fp_r: [2; 32],
            x0_public,
            x0_secret: (role == Role::R).then_some(x0),
            b_init: SecretBytes::new([0x32; 32]),
        };
        let peer = match role {
            Role::I => [2; 32],
            Role::R => [1; 32],
        };
        Session::establish_full(&mut store, 0, peer, seed, MESHTASTIC, false, &mut rng).unwrap();
        let session =
            caps_support::exchanged::<_, SeqEntropy>(&mut store, 0, MESHTASTIC, &mut NoAudit)
                .unwrap();
        Side {
            store,
            session,
            rng,
        }
    }

    fn send(&mut self, body: &[u8]) -> Vec<Vec<u8>> {
        self.session
            .send_message(&mut self.store, body, 0, &mut NoAudit, Some(&mut self.rng))
            .unwrap()
            .frames
    }

    fn poll(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        self.session
            .poll(&mut self.store, now_ms, &mut NoAudit, Some(&mut self.rng))
            .map(|released| released.frames)
            .unwrap_or_default()
    }

    fn recv(&mut self, frame: &[u8]) -> Result<cairn_core::Released, CoreError> {
        self.session
            .on_frame(&mut self.store, frame, 0, &mut NoAudit, Some(&mut self.rng))
    }

    fn stored(&self) -> SessionState {
        let (hot, cold) = self.store.load_session(0).unwrap();
        codec::decode_state(&hot, &cold).unwrap()
    }

    fn cold(&self) -> Vec<u8> {
        self.store.load_session(0).unwrap().1
    }

    fn rekey(&self) -> (Phase, u64) {
        self.session
            .view()
            .braid
            .expect("a full session holds the rekey")
    }
}

/// Frames `from` released go to `to`; what `to` releases in answer goes back,
/// until nothing moves.
fn carry(from: &mut Side, to: &mut Side, frames: Vec<Vec<u8>>) {
    let mut queue: Vec<(bool, Vec<u8>)> = frames.into_iter().map(|f| (true, f)).collect();
    while let Some((forward, frame)) = queue.pop() {
        let released = if forward {
            to.recv(&frame)
        } else {
            from.recv(&frame)
        };
        if let Ok(released) = released {
            queue.extend(released.frames.into_iter().map(|f| (!forward, f)));
        }
    }
}

// ---- W1: the record ---------------------------------------------------------

#[test]
fn w1_the_cold_record_is_version_3_and_holds_the_c1a_record() {
    for (role, phase) in [(Role::I, Phase::Idle), (Role::R, Phase::AwaitEk)] {
        let side = Side::new(role);
        let cold = side.cold();
        assert_eq!(cold[0], 3, "{role:?}: cold record version 3 (M5-WIRE)");
        let stored = side.stored();
        let rekey = stored.cold.braid.as_ref().expect("the C1a record");
        assert_eq!((rekey.phase(), rekey.epoch()), (phase, 1), "{role:?}");
        assert_eq!(rekey.role(), role);
        assert_eq!(side.rekey(), (phase, 1));
    }
}

#[test]
fn w1_a_version_2_cold_record_is_refused_not_misread() {
    let side = Side::new(Role::I);
    let mut cold = side.cold();
    cold[0] = 2;
    assert!(matches!(
        codec::decode_cold(&cold),
        Err(CoreError::Reject(FailureId::S02))
    ));
}

// ---- W2: frames between two sessions -----------------------------------------

/// One whole epoch between two sessions, driven by `poll` (I requested
/// healing), then the absorbing classical step: both queues end empty.
#[test]
fn w2_one_epoch_between_two_sessions_then_absorbed() {
    let (mut i, mut r) = (Side::new(Role::I), Side::new(Role::R));
    i.session.request_healing();
    let mut now = 0u64;
    let mut kinds = Vec::new();
    for _ in 0..200 {
        now += 1_000;
        let out = i.poll(now);
        kinds.extend(out.iter().map(|f| (f[0], f.len())));
        carry(&mut i, &mut r, out);
        let out = r.poll(now);
        kinds.extend(out.iter().map(|f| (f[0], f.len())));
        carry(&mut r, &mut i, out);
        if i.rekey() == (Phase::AwaitEk, 2) && r.rekey() == (Phase::Idle, 2) {
            break;
        }
    }
    assert_eq!(i.rekey(), (Phase::AwaitEk, 2), "I completed epoch 1 (T4)");
    assert_eq!(r.rekey(), (Phase::Idle, 2), "R completed epoch 1 (T7)");
    assert!(
        kinds.iter().any(|(t, _)| *t == 0x03),
        "CHUNK frames were sent"
    );
    assert_eq!(i.session.view().queue_len, 1, "I holds K_pq(1), confirmed");
    assert_eq!(r.session.view().queue_len, 1, "R holds K_pq(1), confirmed");
    // I holds the turn at c = 0: its next send proposes with absorb = 1 (T10).
    let cs = i.session.view().cs;
    for n in 0..4u8 {
        let frames = i.send(&[0, n]);
        carry(&mut i, &mut r, frames);
        let frames = r.send(&[0, n]);
        carry(&mut r, &mut i, frames);
    }
    assert!(i.session.view().cs > cs, "the classical step ran");
    assert_eq!(i.session.view().queue_len, 0, "I's key was absorbed");
    assert_eq!(r.session.view().queue_len, 0, "R's key was absorbed");
    assert!(!i.session.view().halted && !r.session.view().halted);
}

/// I's next message entries, read from its stored state, as a forger who
/// holds them would use them.
fn next_entries(i: &Side, n: usize) -> Vec<cairn_core::Entry> {
    let mut stored = i.stored();
    (0..n)
        .map(|_| stored.hot.send.next_entry().unwrap().0)
        .collect()
}

/// A CHUNK plaintext: object_id, k, index, object_len, then `payload` bytes.
fn chunk(object_id: u16, k: u8, index: u8, object_len: u16, payload: usize) -> Vec<u8> {
    let mut c = object_id.to_be_bytes().to_vec();
    c.extend_from_slice(&[k, index]);
    c.extend_from_slice(&object_len.to_be_bytes());
    c.extend(std::iter::repeat_n(0x5a, payload));
    c
}

/// Every malformed CHUNK or ACK under a genuine entry: the entry is consumed,
/// nothing is delivered or released, the rekey record is unchanged.
#[test]
fn w2_malformed_chunks_and_acks_deliver_nothing() {
    let i = Side::new(Role::I);
    let mut r = Side::new(Role::R);
    let cases: Vec<(&str, Plain, FailureId)> = vec![
        // R awaits EK(1): k = 0 is C-02.
        (
            "k zero",
            Plain::Chunk {
                chunk: chunk(4, 0, 0, 1216, 206),
            },
            FailureId::C02,
        ),
        // Kind 2 is C-06.
        (
            "kind 2",
            Plain::Chunk {
                chunk: chunk(6, 6, 0, 1216, 206),
            },
            FailureId::C06,
        ),
        // An EK object of the wrong length is C-06.
        (
            "ek length",
            Plain::Chunk {
                chunk: chunk(4, 6, 0, 1215, 206),
            },
            FailureId::C06,
        ),
        // A CT chunk of epoch 1 while R awaits EK(1): Other, B-01.
        (
            "ct in AwaitEk",
            Plain::Chunk {
                chunk: chunk(5, 6, 0, 1120, 206),
            },
            FailureId::B01,
        ),
        // An EK chunk of epoch 7: Other, B-01.
        (
            "epoch 7",
            Plain::Chunk {
                chunk: chunk(28, 6, 0, 1216, 206),
            },
            FailureId::B01,
        ),
        // The v0.3 two-byte ACK: not 34 bytes, B-01.
        ("v0.3 ack", Plain::Ack { object_id: 5 }, FailureId::B01),
    ];
    let entries = next_entries(&i, cases.len());
    for ((what, plain, want), entry) in cases.into_iter().zip(entries) {
        let before = r.cold();
        let rekey_before = r.rekey();
        let frame = seal_frame(entry, &plain).unwrap();
        let result = r.recv(&frame);
        assert!(
            matches!(result, Err(CoreError::Reject(id)) if id == want),
            "{what}: {result:?}"
        );
        assert_eq!(r.cold(), before, "{what}: the cold record is unchanged");
        assert_eq!(r.rekey(), rekey_before, "{what}");
        assert!(!r.session.view().halted, "{what}: no halt");
        // The entry was consumed: the same frame again finds no entry.
        assert!(r.recv(&frame).is_err(), "{what}: entry consumed");
    }
}

// ---- W3: the node drives an epoch on ticks ------------------------------------

/// Ticks of both nodes every `step_ms`, every frame carried both ways
/// (through `lose` when given), until `done` or `rounds` ticks.
#[allow(clippy::too_many_arguments)]
fn run_ticks(
    i: &mut ns::N,
    r: &mut ns::N,
    now: &mut u64,
    step_ms: u64,
    rounds: usize,
    chans: &mut Option<[Channel; 2]>,
    log: &mut Vec<(usize, Vec<u8>)>,
    done: impl Fn(&ns::N, &ns::N) -> bool,
) {
    for _ in 0..rounds {
        if done(i, r) {
            return;
        }
        *now += step_ms;
        let out_i = i.tick(*now);
        let out_r = r.tick(*now);
        let mut queue: Vec<(usize, Vec<u8>)> = ns::frames(&out_i)
            .into_iter()
            .map(|f| (0, f))
            .chain(ns::frames(&out_r).into_iter().map(|f| (1, f)))
            .collect();
        while !queue.is_empty() {
            let (from, frame) = queue.remove(0);
            log.push((from, frame.clone()));
            let arrived = match chans.as_mut() {
                Some(chans) => {
                    chans[from].send(frame);
                    let mut got = Vec::new();
                    while let Some(f) = chans[from].deliver() {
                        got.push(f);
                    }
                    got
                }
                None => vec![frame],
            };
            for frame in arrived {
                let out = if from == 0 {
                    r.on_carrier(&frame)
                } else {
                    i.on_carrier(&frame)
                };
                queue.extend(ns::frames(&out).into_iter().map(|f| (1 - from, f)));
            }
        }
    }
}

fn rekey_of(node: &ns::N, peer: u8) -> (Phase, u64) {
    ns::view(node, ns::fp(peer)).braid.expect("rekey")
}

#[test]
fn w3_node_ticks_drive_an_epoch_after_200_user_frames() {
    let (mut i, mut r) = ns::pair();
    for n in 0..200u32 {
        let out = i.send(&ns::fp(2), &n.to_be_bytes()).unwrap();
        ns::feed(&mut r, &ns::frames(&out));
    }
    let mut now = 10_000u64;
    let mut log = Vec::new();
    run_ticks(
        &mut i,
        &mut r,
        &mut now,
        1_000,
        200,
        &mut None,
        &mut log,
        |i, r| rekey_of(i, 2).1 >= 2 && rekey_of(r, 1).1 >= 2,
    );
    assert_eq!(rekey_of(&i, 2), (Phase::AwaitEk, 2));
    assert_eq!(rekey_of(&r, 1), (Phase::Idle, 2));
    assert!(
        log.iter().any(|(from, f)| *from == 0 && f[0] == 0x03),
        "I sent EK chunks"
    );
    assert!(
        log.iter().any(|(from, f)| *from == 1 && f[0] == 0x03),
        "R sent CT chunks"
    );
    assert!(
        log.iter().any(|(from, f)| *from == 0 && f[0] == 0x04),
        "I sent the CONF ACK"
    );
}

// ---- W4: heal post-quantum in both directions over 20% loss -------------------

fn lossy(seed: u64) -> [Channel; 2] {
    let make = |d: u64| {
        Channel::new(ChannelConfig {
            loss: LossModel::Independent { loss_ppm: 200_000 },
            seed: seed.wrapping_add(d),
            max_reorder: 0,
            duplicate_ppm: 0,
            radio: None,
        })
    };
    [make(1), make(2)]
}

/// Bodies a node delivered or handed to the platform's inbox.
fn bodies(outputs: &[Output]) -> Vec<Vec<u8>> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Deliver { body, .. } | Output::Received { body, .. } => Some(body.clone()),
            _ => None,
        })
        .collect()
}

/// After a state copy of both nodes (twins built by the same calls), the two
/// nodes run rekey epochs 1 (I the ek sender) and 2 (R the ek sender) over
/// 20% loss, and each key is absorbed by a classical step. The copies, booted
/// with entropy of their own and fed every frame the real nodes sent, deliver
/// none of the messages sent after the heal, in either direction.
#[test]
fn w4_two_nodes_heal_post_quantum_in_both_directions_over_20pct_loss() {
    let (mut i, mut r) = ns::pair();
    let (copy_i, copy_r) = ns::pair();
    let mut chans = Some(lossy(42));
    let mut log: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut now = 10_000u64;
    i.request_healing(&ns::fp(2)).unwrap();
    for epoch in [1u64, 2] {
        run_ticks(
            &mut i,
            &mut r,
            &mut now,
            1_000,
            2_000,
            &mut chans,
            &mut log,
            |i, r| rekey_of(i, 2).1 > epoch && rekey_of(r, 1).1 > epoch,
        );
        assert!(
            rekey_of(&i, 2).1 > epoch && rekey_of(&r, 1).1 > epoch,
            "epoch {epoch} completed at both: I {:?}, R {:?}",
            rekey_of(&i, 2),
            rekey_of(&r, 1)
        );
        // Messages both ways until both queues are empty: the key was
        // absorbed by a classical step at both ends.
        for n in 0..200u32 {
            if ns::view(&i, ns::fp(2)).queue_len == 0 && ns::view(&r, ns::fp(1)).queue_len == 0 {
                break;
            }
            for (from, peer) in [(0usize, 2u8), (1, 1)] {
                let node = if from == 0 { &mut i } else { &mut r };
                if let Ok(out) = node.send(&ns::fp(peer), &n.to_be_bytes()) {
                    for frame in ns::frames(&out) {
                        log.push((from, frame.clone()));
                        let to = if from == 0 { &mut r } else { &mut i };
                        let chans = chans.as_mut().unwrap();
                        chans[from].send(frame);
                        while let Some(f) = chans[from].deliver() {
                            to.on_carrier(&f);
                        }
                    }
                }
            }
            run_ticks(
                &mut i,
                &mut r,
                &mut now,
                1_000,
                1,
                &mut chans,
                &mut log,
                |_, _| false,
            );
        }
        assert_eq!(
            ns::view(&i, ns::fp(2)).queue_len,
            0,
            "epoch {epoch}: I absorbed"
        );
        assert_eq!(
            ns::view(&r, ns::fp(1)).queue_len,
            0,
            "epoch {epoch}: R absorbed"
        );
        if epoch == 1 {
            r.request_healing(&ns::fp(1)).unwrap();
        }
    }
    // After the heal, one message each way, carried without loss.
    let mut after = Vec::new();
    for (from, peer, body) in [
        (0usize, 2u8, b"after-i".to_vec()),
        (1, 1, b"after-r".to_vec()),
    ] {
        let node = if from == 0 { &mut i } else { &mut r };
        let out = node.send(&ns::fp(peer), &body).unwrap();
        for frame in ns::frames(&out) {
            after.push((from, frame.clone()));
            log.push((from, frame));
        }
    }
    for (from, frame) in &after {
        let to = if *from == 0 { &mut r } else { &mut i };
        to.on_carrier(frame);
    }
    // The copies: RAM lost, entropy of their own, every frame of the log.
    let (mut copy_i, _) = ns::reboot(copy_i, 900_000);
    let (mut copy_r, _) = ns::reboot(copy_r, 950_000);
    let mut read_by_copy_i = Vec::new();
    let mut read_by_copy_r = Vec::new();
    for (from, frame) in &log {
        if *from == 0 {
            read_by_copy_r.extend(bodies(&copy_r.on_carrier(frame)));
        } else {
            read_by_copy_i.extend(bodies(&copy_i.on_carrier(frame)));
        }
    }
    let has = |seen: &[Vec<u8>], body: &[u8]| seen.iter().any(|b| b.ends_with(body));
    assert!(!has(&read_by_copy_r, b"after-i"), "I to R healed");
    assert!(!has(&read_by_copy_i, b"after-r"), "R to I healed");
}

// ---- W5: power loss at every commit boundary of one epoch -------------------

/// A whole epoch (I requested healing) with the medium of `side` losing power
/// at its `k`-th mutation, plain or torn. After the reboot the run goes on
/// (healing requested again if it had not started), with a user message from
/// each side every round, so that a spent allowance is refilled (draft T11);
/// the epoch completes at both, nothing halts, and no message entry sealed
/// two different frames.
fn epoch_with_power_loss(side: usize, k: Option<u64>, torn: bool) -> u64 {
    let (i, r) = ns::pair();
    let mut nodes = [Some(i), Some(r)];
    let peer = [ns::fp(2), ns::fp(1)];
    nodes[0]
        .as_mut()
        .unwrap()
        .request_healing(&peer[0])
        .unwrap();
    let start = nodes[side].as_ref().unwrap().medium().mutations();
    if let Some(k) = k {
        nodes[side]
            .as_mut()
            .unwrap()
            .medium_mut()
            .fail_at(start + k, torn);
    }
    let mut seen: HashMap<[u8; 4], Vec<u8>> = HashMap::new();
    let mut now = 10_000u64;
    let mut boots = 0u128;
    for round in 0..2_000u32 {
        let done = (0..2).all(|s| {
            let n = nodes[s].as_ref().unwrap();
            ns::view(n, peer[s]).braid.is_some_and(|(_, e)| e >= 2)
        });
        if done {
            break;
        }
        now += 1_000;
        let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
        for s in 0..2 {
            let out = nodes[s].as_mut().unwrap().tick(now);
            queue.extend(ns::frames(&out).into_iter().map(|f| (s, f)));
            if failed(&out) {
                boots += 1;
                reboot_side(&mut nodes, s, boots, &peer);
            }
        }
        for s in 0..2 {
            match nodes[s]
                .as_mut()
                .unwrap()
                .send(&peer[s], &round.to_be_bytes())
            {
                Ok(out) => queue.extend(ns::frames(&out).into_iter().map(|f| (s, f))),
                Err(CoreError::Reject(FailureId::M08)) => {
                    boots += 1;
                    reboot_side(&mut nodes, s, boots, &peer);
                }
                Err(_) => {}
            }
        }
        while !queue.is_empty() {
            let (from, frame) = queue.remove(0);
            let t: [u8; 4] = frame[1..5].try_into().unwrap();
            if let Some(old) = seen.insert(t, frame.clone()) {
                assert_eq!(old, frame, "side {side} k {k:?}: one tag, two frames");
            }
            let to = 1 - from;
            let out = nodes[to].as_mut().unwrap().on_carrier(&frame);
            queue.extend(ns::frames(&out).into_iter().map(|f| (to, f)));
            if failed(&out) {
                boots += 1;
                reboot_side(&mut nodes, to, boots, &peer);
            }
        }
    }
    for s in 0..2 {
        let n = nodes[s].as_ref().unwrap();
        let v = ns::view(n, peer[s]);
        assert!(!v.halted, "side {side} k {k:?} torn {torn}: {s} halted");
        assert!(
            v.braid.is_some_and(|(_, e)| e >= 2),
            "side {side} k {k:?} torn {torn}: node {s} at {:?}",
            v.braid
        );
    }
    nodes[side].as_ref().unwrap().medium().mutations() - start
}

fn failed(outputs: &[Output]) -> bool {
    outputs.iter().any(|o| {
        matches!(
            o,
            Output::Status {
                status: Status::StoreError,
                ..
            }
        )
    })
}

fn reboot_side(nodes: &mut [Option<ns::N>; 2], s: usize, boots: u128, peer: &[[u8; 32]; 2]) {
    let node = nodes[s].take().unwrap();
    let (mut node, _) = ns::reboot(node, 100_000 * (boots + 1) + s as u128);
    // RAM DUE is lost at a reboot; the application asks again.
    if s == 0 && ns::view(&node, peer[0]).braid == Some((Phase::Idle, 1)) {
        node.request_healing(&peer[0]).unwrap();
    }
    nodes[s] = Some(node);
}

#[test]
fn w5_power_loss_at_every_commit_boundary_of_one_epoch() {
    for side in 0..2 {
        let total = epoch_with_power_loss(side, None, false);
        assert!(total > 0);
        for k in 0..total {
            for torn in [false, true] {
                epoch_with_power_loss(side, Some(k), torn);
            }
        }
    }
}

// ---- W6: "healing stalled" is shown (council round 2, 2026-12-19) -------------
// AI-written, no human review. Draft §8 T13, §17 K7.

fn stalled_shown(outputs: &[Output], peer: u8) -> usize {
    ns::statuses(outputs)
        .iter()
        .filter(|s| **s == (Some(ns::fp(peer)), Status::HealingStalled))
        .count()
}

/// What node `from` output goes to the other node (unless `lost`), and the
/// answers go back, until nothing moves. Every output is kept in `seen`.
fn settle(
    nodes: &mut [&mut ns::N; 2],
    from: usize,
    out: Vec<Output>,
    lost: &dyn Fn(&[u8]) -> bool,
    seen: &mut [Vec<Output>; 2],
) {
    let mut queue: Vec<(usize, Vec<u8>)> =
        ns::frames(&out).into_iter().map(|f| (from, f)).collect();
    seen[from].extend(out);
    while !queue.is_empty() {
        let (from, frame) = queue.remove(0);
        if lost(&frame) {
            continue;
        }
        let out = nodes[1 - from].on_carrier(&frame);
        queue.extend(ns::frames(&out).into_iter().map(|f| (1 - from, f)));
        seen[1 - from].extend(out);
    }
}

/// An outsider drops every CHUNK frame (type byte 0x03, in clear). I sends
/// user messages; its epoch starts at 200 and never completes. The node shows
/// `Status::HealingStalled` for the peer at the 600th and the 1,200th user
/// frame and at no other time; nothing halts, nothing is lost, every message
/// is still delivered. R sent no user frame, so R shows nothing (K7: the
/// count is of this party's own user frames).
#[test]
fn w6_dropped_chunks_show_healing_stalled_every_600_user_frames() {
    let (mut i, mut r) = ns::pair();
    let chunk = |f: &[u8]| f.first() == Some(&0x03);
    let mut seen: [Vec<Output>; 2] = [Vec::new(), Vec::new()];
    let mut now = 10_000u64;
    let mut at = Vec::new();
    for n in 1..=1_200u32 {
        let out = i.send(&ns::fp(2), &n.to_be_bytes()).unwrap();
        settle(&mut [&mut i, &mut r], 0, out, &chunk, &mut seen);
        now += 1_000;
        let out = i.tick(now);
        settle(&mut [&mut i, &mut r], 0, out, &chunk, &mut seen);
        let out = r.tick(now);
        settle(&mut [&mut i, &mut r], 1, out, &chunk, &mut seen);
        if stalled_shown(&seen[0], 2) > at.len() {
            at.push(n);
        }
    }
    assert_eq!(at, vec![600, 1_200], "user frames at which I showed it");
    assert_eq!(
        stalled_shown(&seen[1], 1),
        0,
        "R sent nothing and shows nothing"
    );
    assert_eq!(
        rekey_of(&i, 2),
        (Phase::EkSending, 1),
        "no halt, no advance"
    );
    assert_eq!(rekey_of(&r, 1), (Phase::AwaitEk, 1));
    assert!(!failed(&seen[0]) && !failed(&seen[1]));
    assert_eq!(bodies(&seen[1]).len(), 1_200, "every message was delivered");
}

/// The count survives a power cut (it is the stored user-frame count), and a
/// boot past the threshold shows the status again once.
#[test]
fn w6_healing_stalled_is_shown_again_after_a_reboot() {
    let (mut i, mut r) = ns::pair();
    let chunk = |f: &[u8]| f.first() == Some(&0x03);
    let mut seen: [Vec<Output>; 2] = [Vec::new(), Vec::new()];
    let mut now = 10_000u64;
    for n in 1..=650u32 {
        let out = i.send(&ns::fp(2), &n.to_be_bytes()).unwrap();
        settle(&mut [&mut i, &mut r], 0, out, &chunk, &mut seen);
        now += 1_000;
        let out = i.tick(now);
        settle(&mut [&mut i, &mut r], 0, out, &chunk, &mut seen);
    }
    assert_eq!(stalled_shown(&seen[0], 2), 1);
    let (mut i, boot) = ns::reboot(i, 77_000);
    let mut after: [Vec<Output>; 2] = [Vec::new(), Vec::new()];
    settle(&mut [&mut i, &mut r], 0, boot, &chunk, &mut after);
    for _ in 0..5 {
        now += 1_000;
        let out = i.tick(now);
        settle(&mut [&mut i, &mut r], 0, out, &chunk, &mut after);
        let out = r.tick(now);
        settle(&mut [&mut i, &mut r], 1, out, &chunk, &mut after);
    }
    assert_eq!(stalled_shown(&after[0], 2), 1, "once after the boot");
}

/// The false-alarm check at the node: an honest lossless run with user
/// traffic both ways never shows the status, while epochs complete.
#[test]
fn w6_honest_traffic_never_shows_healing_stalled() {
    let (mut i, mut r) = ns::pair();
    let none = |_: &[u8]| false;
    let mut seen: [Vec<Output>; 2] = [Vec::new(), Vec::new()];
    let mut now = 10_000u64;
    for n in 1..=900u32 {
        let out = i.send(&ns::fp(2), &n.to_be_bytes()).unwrap();
        settle(&mut [&mut i, &mut r], 0, out, &none, &mut seen);
        let out = r.send(&ns::fp(1), &n.to_be_bytes()).unwrap();
        settle(&mut [&mut i, &mut r], 1, out, &none, &mut seen);
        now += 1_000;
        let out = i.tick(now);
        settle(&mut [&mut i, &mut r], 0, out, &none, &mut seen);
        let out = r.tick(now);
        settle(&mut [&mut i, &mut r], 1, out, &none, &mut seen);
    }
    assert_eq!(stalled_shown(&seen[0], 2), 0);
    assert_eq!(stalled_shown(&seen[1], 1), 0);
    assert!(rekey_of(&i, 2).1 >= 4, "epochs ran: {:?}", rekey_of(&i, 2));
    assert!(rekey_of(&r, 1).1 >= 4, "epochs ran: {:?}", rekey_of(&r, 1));
    assert!(!failed(&seen[0]) && !failed(&seen[1]));
}

// ---- W7: council finding 1, pinned as a limit (2026-12-19) --------------------
// AI-written, no human review. Draft §15: not fixed, stated.

/// The limit of draft §15 (council finding 1), pinned so that "healing
/// completed" is not read as more: after rekey epoch 1 completes, I proposes
/// the absorbing classical step (its key leaves the queue, T10), but while no
/// frame of R reaches it I keeps sealing under the old sending chain (v0.3
/// §9.1 "Repetition"). The first frame of R under the new epoch moves it.
/// Changing this needs a change to the frozen §9.1 and model queries first.
#[test]
fn w7_proposer_keeps_the_old_sending_chain_until_the_peer_answers_as_draft_15_says() {
    let (mut i, mut r) = (Side::new(Role::I), Side::new(Role::R));
    i.session.request_healing();
    let mut now = 0u64;
    for _ in 0..200 {
        now += 1_000;
        let out = i.poll(now);
        carry(&mut i, &mut r, out);
        let out = r.poll(now);
        carry(&mut r, &mut i, out);
        if i.rekey() == (Phase::AwaitEk, 2) && r.rekey() == (Phase::Idle, 2) {
            break;
        }
    }
    assert_eq!(i.session.view().queue_len, 1, "I holds K_pq(1), confirmed");
    let cs = i.session.view().cs;
    // The peer-to-proposer direction is dropped: R's answers are not carried.
    let mut withheld = Vec::new();
    for n in 0..20u8 {
        for frame in i.send(&[7, n]) {
            if let Ok(released) = r.recv(&frame) {
                withheld.extend(released.frames);
            }
        }
        assert_eq!(i.session.view().cs, cs, "frame {n}: still the old chain");
    }
    assert_eq!(
        i.session.view().queue_len,
        0,
        "the key left I's queue (T10)"
    );
    assert!(!i.session.view().halted && !r.session.view().halted);
    // One frame of R under the new epoch moves I's sending chain.
    let frames = r.send(&[8]);
    carry(&mut r, &mut i, frames);
    assert!(i.session.view().cs > cs, "I switched once R was heard");
}
