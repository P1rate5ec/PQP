//! §7.6 "When to send" rule (b), and the heal it drives with rule (g).
//!
//! Rule (b): "At the start of a block, when no authenticated frame has been
//! received from the peer since the previous block began" send a RESYNC.
//! Rulings G1 (revision7_rulings.md Part 3): "heard", for rule (b), is
//! "false at boot and at each block entry, true when a frame other than a
//! reopened kept RESYNC is accepted".
//!
//! Block arithmetic these tests pin. Rule (b) is evaluated at the start of
//! block k + 2, before its first entry is used. "The previous block" is
//! k + 1, and "since it began" means since block k + 1 was entered: the
//! commit of its lease, which comes with the first frame sealed in it (or the
//! RESYNC that announces it). So:
//! - a frame heard while the sender was in block k + 1 suppresses rule (b) at
//!   k + 2;
//! - a frame heard in block k, or after the last entry of block k was used but
//!   before block k + 1 was entered, does not: the RESYNC is due at k + 2;
//! - a frame heard in block k suppresses rule (b) at k + 1.
//!
//! "The start of a block" is every position whose next entry is entry 0 of a
//! block (§7.6 "At the start of a block (i = 0)"): also the position after the
//! 32nd entry of a block has been used, not only a block skipped to.
#![forbid(unsafe_code)]

#[cfg(feature = "test-hooks")]
mod m2_support;
mod node_support;

use std::collections::{BTreeSet, HashMap};

use cairn_core::{CapsFailure, CoreError};

#[cfg(feature = "test-hooks")]
use cairn_core::{resync_entry, NoAudit, Session};
#[cfg(feature = "test-hooks")]
use cairn_primitives::SecretBytes;
#[cfg(feature = "test-hooks")]
use m2_support::{expand, pair, recv, send, tag_of, SeqEntropy, St, SECRET};

/// Entries per block (§7.2: `entry(j, i)` for i = 0..31).
const BLOCK: usize = 32;

/// The tag `resync_entry(j)` of the i2r chain of epoch 0 (§7.6, §9.1 line 717).
#[cfg(feature = "test-hooks")]
fn i2r_resync_tag(j: u32) -> [u8; 4] {
    let rsk: [u8; 32] = expand(&SECRET, b"cairn/v1/resync/i2r");
    resync_entry(&SecretBytes::new(rsk), j).tag()
}

/// What the node does for one user message (`Node::send`): the RESYNC the
/// rules call for, then the message. Returns `(resync, message)`.
#[cfg(feature = "test-hooks")]
fn node_like_send(i: &mut Session, si: &mut St, body: &[u8]) -> (Option<Vec<u8>>, Vec<u8>) {
    let resync = i
        .take_resync::<_, SeqEntropy>(si, &mut NoAudit)
        .expect("take_resync");
    let message = send(i, si, body).expect("send");
    (resync, message)
}

/// I is in block 1 (announced by its first RESYNC), entry 0 not yet used.
/// R is untouched at (0, 0), so its DATA frames open at I (§7.5 look-ahead).
#[cfg(feature = "test-hooks")]
fn start() -> (St, Session, St, Session) {
    let (_rng, mut si, mut i, sr, r) = pair();
    let first = i
        .take_resync::<_, SeqEntropy>(&mut si, &mut NoAudit)
        .unwrap()
        .expect("the chain's first RESYNC announces block 1");
    assert_eq!(&first[1..5], &i2r_resync_tag(1)[..]);
    (si, i, sr, r)
}

/// Fill the rest of the block I is in with `n` sends; no RESYNC may come.
#[cfg(feature = "test-hooks")]
fn fill(i: &mut Session, si: &mut St, n: usize, label: &str) {
    for k in 0..n {
        let (resync, _) = node_like_send(i, si, b"i");
        assert!(resync.is_none(), "{label}: send {k} carried a RESYNC");
    }
}

/// The frame announcing block `j`, and I's next message is entry (j, 0).
#[cfg(feature = "test-hooks")]
fn assert_announces(resync: Option<Vec<u8>>, message: &[u8], j: u32, label: &str) {
    let resync = resync.unwrap_or_else(|| panic!("{label}: no RESYNC at the start of block {j}"));
    assert_eq!(resync[0], 0x05, "{label}: RESYNC type");
    assert_eq!(
        &resync[1..5],
        &i2r_resync_tag(j)[..],
        "{label}: announces {j}"
    );
    assert_eq!(
        &message[1..5],
        &tag_of(j, 0)[..],
        "{label}: next is ({j}, 0)"
    );
}

/// k = 1: I hears R while in block 1, then nothing during block 2. At the
/// start of block 2 no RESYNC (heard since block 1 began); at the start of
/// block 3 a RESYNC announcing block 3, and the next DATA is entry (3, 0).
#[cfg(feature = "test-hooks")]
#[test]
fn heard_in_block_k_silent_in_k_plus_1_resync_at_k_plus_2() {
    let (mut si, mut i, mut sr, mut r) = start();
    // Block 1 (k): first entry, then R's frame is heard, then the rest.
    let (resync, _) = node_like_send(&mut i, &mut si, b"i");
    assert!(
        resync.is_none(),
        "the announced block 1 needs no second RESYNC"
    );
    let from_r = send(&mut r, &mut sr, b"r").unwrap();
    assert_eq!(recv(&mut i, &mut si, &from_r).unwrap(), Some(b"r".to_vec()));
    fill(&mut i, &mut si, BLOCK - 1, "rest of block 1");
    // Start of block 2 (k + 1): heard since block 1 began, so no rule (b).
    let (resync, message) = node_like_send(&mut i, &mut si, b"i");
    assert!(
        resync.is_none(),
        "heard in block 1: no RESYNC at the start of block 2"
    );
    assert_eq!(&message[1..5], &tag_of(2, 0)[..]);
    // Block 2: nothing heard.
    fill(&mut i, &mut si, BLOCK - 1, "rest of block 2");
    // Start of block 3 (k + 2): nothing heard since block 2 began.
    let (resync, message) = node_like_send(&mut i, &mut si, b"i");
    assert_announces(resync, &message, 3, "silent block 2");
}

/// Control: a frame heard while I is in block k + 1 = 2 suppresses rule (b)
/// at the start of block 3.
#[cfg(feature = "test-hooks")]
#[test]
fn heard_in_block_k_plus_1_no_resync_at_k_plus_2() {
    let (mut si, mut i, mut sr, mut r) = start();
    // Block 1 (k): heard, so the start of block 2 needs no RESYNC either.
    fill(&mut i, &mut si, 1, "block 1");
    let from_r = send(&mut r, &mut sr, b"r0").unwrap();
    assert_eq!(
        recv(&mut i, &mut si, &from_r).unwrap(),
        Some(b"r0".to_vec())
    );
    fill(&mut i, &mut si, BLOCK - 1, "rest of block 1");
    // Block 2 (k + 1): its first entry, then R is heard.
    let (resync, _) = node_like_send(&mut i, &mut si, b"i");
    assert!(resync.is_none(), "heard in block 1: no RESYNC at block 2");
    let from_r = send(&mut r, &mut sr, b"r").unwrap();
    assert_eq!(recv(&mut i, &mut si, &from_r).unwrap(), Some(b"r".to_vec()));
    fill(&mut i, &mut si, BLOCK - 1, "rest of block 2");
    let (resync, message) = node_like_send(&mut i, &mut si, b"i");
    assert!(
        resync.is_none(),
        "heard in block 2: no RESYNC at the start of block 3"
    );
    assert_eq!(&message[1..5], &tag_of(3, 0)[..]);
}

/// A frame heard after the last entry of block 1 was used and before block 2
/// was entered lies before "the previous block began" at the start of block
/// 3: the RESYNC is due there.
#[cfg(feature = "test-hooks")]
#[test]
fn heard_between_blocks_k_and_k_plus_1_still_resync_at_k_plus_2() {
    let (mut si, mut i, mut sr, mut r) = start();
    fill(&mut i, &mut si, BLOCK, "block 1");
    let from_r = send(&mut r, &mut sr, b"r").unwrap();
    assert_eq!(recv(&mut i, &mut si, &from_r).unwrap(), Some(b"r".to_vec()));
    // Start of block 2: heard since block 1 began.
    let (resync, _) = node_like_send(&mut i, &mut si, b"i");
    assert!(
        resync.is_none(),
        "heard during block 1's span: no RESYNC at block 2"
    );
    fill(&mut i, &mut si, BLOCK - 1, "rest of block 2");
    let (resync, message) = node_like_send(&mut i, &mut si, b"i");
    assert_announces(resync, &message, 3, "heard only before block 2 was entered");
}

/// G1: a reopened kept RESYNC is not "heard". R's RESYNC is accepted in
/// block 1 (heard); its byte-identical retransmission during block 2 is not,
/// so the RESYNC is due at the start of block 3.
#[cfg(feature = "test-hooks")]
#[test]
fn a_reopened_kept_resync_is_not_heard() {
    let (mut si, mut i, mut sr, mut r) = start();
    let (resync, _) = node_like_send(&mut i, &mut si, b"i");
    assert!(resync.is_none());
    // Adjusted for M3 (ruling G6.1, owner's standing grant of 2026-11-22):
    // no rule (b) RESYNC at block 0, and R sends no hello, so a fresh R owes
    // none. R first fills its block 0 (frames never delivered); its RESYNC
    // at the start of block 1 is then owed by rule (b). The assertions below
    // are unchanged.
    for _ in 0..BLOCK {
        send(&mut r, &mut sr, b"r").unwrap();
    }
    let from_r = r
        .take_resync::<_, SeqEntropy>(&mut sr, &mut NoAudit)
        .unwrap()
        .expect("R's rule (b) RESYNC announcing block 1");
    assert_eq!(recv(&mut i, &mut si, &from_r), Ok(None));
    fill(&mut i, &mut si, BLOCK - 1, "rest of block 1");
    let (resync, _) = node_like_send(&mut i, &mut si, b"i");
    assert!(resync.is_none(), "R's RESYNC was heard in block 1");
    // The kept entry opens again and changes nothing (§7.6 receiver window).
    assert_eq!(recv(&mut i, &mut si, &from_r), Ok(None));
    fill(&mut i, &mut si, BLOCK - 1, "rest of block 2");
    let (resync, message) = node_like_send(&mut i, &mut si, b"i");
    assert_announces(
        resync,
        &message,
        3,
        "only a reopened kept RESYNC in block 2",
    );
}

/// Ruling G3: "Sealing a RESYNC for block j commits, in one commit and before
/// the frame is handed to the carrier: `send_lease = j + 1`". §7.6: "Each
/// resync entry is therefore used for at most one plaintext." Boot 1 seals
/// RESYNC(2); I then accepts R's frames into R's block 1, so its `ack_block`
/// changes; power is lost before I sends a message. Boot 2 must announce
/// block 3 under a new resync entry. Before the fix the second commit of
/// `take_resync` wrote the chain's own lease back (2), so boot 2 sealed
/// `resync_entry(2)` again over a different plaintext.
#[cfg(feature = "test-hooks")]
#[test]
fn a_boot_resync_leaves_the_lease_past_its_block() {
    let (mut rng, mut si, mut i, mut sr, mut r) = pair();
    let first = i
        .take_resync::<_, SeqEntropy>(&mut si, &mut NoAudit)
        .unwrap()
        .expect("block 1");
    assert_eq!(&first[1..5], &i2r_resync_tag(1)[..]);
    fill(&mut i, &mut si, 5, "block 1");
    drop(i);
    // Boot 1: the lease is 2, so the boot RESYNC announces block 2.
    let mut si = m2_support::reboot(si, &mut rng);
    let mut i = m2_support::reload(&si);
    let boot1 = i
        .take_resync::<_, SeqEntropy>(&mut si, &mut NoAudit)
        .unwrap()
        .expect("boot RESYNC");
    assert_eq!(&boot1[1..5], &i2r_resync_tag(2)[..], "boot 1 announces 2");
    // I accepts R's frames up to entry (1, 0): its b for R becomes 1.
    for n in 0..=BLOCK {
        let frame = send(&mut r, &mut sr, b"r").unwrap();
        if n == 0 || n == BLOCK {
            assert_eq!(recv(&mut i, &mut si, &frame).unwrap(), Some(b"r".to_vec()));
        }
    }
    drop(i);
    // Boot 2, no message sent since boot 1.
    let mut si = m2_support::reboot(si, &mut rng);
    let mut i = m2_support::reload(&si);
    let boot2 = i
        .take_resync::<_, SeqEntropy>(&mut si, &mut NoAudit)
        .unwrap()
        .expect("boot RESYNC");
    assert!(
        boot2[1..5] != boot1[1..5] || boot2 == boot1,
        "resync_entry(2) sealed over two different plaintexts"
    );
    assert_eq!(&boot2[1..5], &i2r_resync_tag(3)[..], "boot 2 announces 3");
    let message = send(&mut i, &mut si, b"after").unwrap();
    assert_eq!(&message[1..5], &tag_of(3, 0)[..]);
}

// ------------------------------------------------------------- node level

/// Bound on the R messages I can fail to deliver after R's lost boot RESYNC,
/// with one message per side per round, I first, and no loss.
///
/// - Rule (b) at I: I last heard R in some block k of I's chain. I sends at
///   most the rest of block k (at most 32 frames) and all of block k + 1 (32
///   frames) before the start of block k + 2, where rule (b) seals a RESYNC
///   carrying I's b for R's chain: at most 64 rounds after the reboot, the
///   RESYNC goes out in round 65 at the latest.
/// - Rule (g) at R: that RESYNC reports `ack_block` A with R's sending block
///   j >= A + 2, so R seals a RESYNC "at the next block start": at most 32
///   more R messages (the rest of R's block), the RESYNC going just before the
///   first message of the next block. It lies inside I's resync window (§7.6
///   claim (1)) and moves I's b there.
///
/// So at most R's messages of rounds 1 to 96 after the reboot are lost, and
/// every R message from round 97 on is delivered: two blocks of I's frames
/// and one more of R's after I's RESYNC reached it.
const HEAL_ROUNDS: usize = 2 * BLOCK + BLOCK;

/// Everything both sides sealed and delivered.
#[derive(Default)]
struct Log {
    sealed_by_i: Vec<Vec<u8>>,
    sealed_by_r: Vec<Vec<u8>>,
    got_at_i: Vec<Vec<u8>>,
    got_at_r: Vec<Vec<u8>>,
}

/// I sends `body` and R receives every frame I output.
fn i_sends(i: &mut node_support::N, r: &mut node_support::N, body: &[u8], log: &mut Log) {
    use node_support::{delivered, fp, frames};
    let out = i.send(&fp(2), body).expect("I sends");
    for frame in frames(&out) {
        log.sealed_by_i.push(frame.clone());
        for (_, body) in delivered(&r.on_carrier(&frame)) {
            log.got_at_r.push(body);
        }
    }
}

/// One round: I sends `i<n>`, then R sends `r<n>` and I receives every frame
/// R output. `true` when I delivered `r<n>`.
fn round(i: &mut node_support::N, r: &mut node_support::N, n: usize, log: &mut Log) -> bool {
    use node_support::{delivered, fp, frames};
    i_sends(i, r, format!("i{n}").as_bytes(), log);
    let body_r = format!("r{n}").into_bytes();
    // D-BOOT (owner's ruling 2026-11-30): after R's reboot its send is refused (K-09)
    // until I has acknowledged R's statement; a refused send releases nothing and
    // delivers nothing, which is the same as a message lost for the bound below.
    let out = match r.send(&fp(1), &body_r) {
        Ok(out) => out,
        Err(CoreError::Capability(CapsFailure::K09)) => Vec::new(),
        Err(other) => panic!("R sends: {other:?}"),
    };
    let mut now = Vec::new();
    for frame in frames(&out) {
        log.sealed_by_r.push(frame.clone());
        for (_, body) in delivered(&i.on_carrier(&frame)) {
            now.push(body);
        }
    }
    let ok = now.contains(&body_r);
    log.got_at_i.extend(now);
    ok
}

/// D-BOOT (owner's ruling 2026-11-30): both nodes tick at `t` and every frame is carried
/// both ways (the statements, and the boot RESYNC repeated byte for byte while the boot
/// is unacknowledged); everything is logged like the frames of `round`.
fn tick_both(i: &mut node_support::N, r: &mut node_support::N, t: u64, log: &mut Log) {
    use node_support::{delivered, frames};
    for r_ticks in [true, false] {
        let out = if r_ticks { r.tick(t) } else { i.tick(t) };
        let mut queue: Vec<(bool, Vec<u8>)> = frames(&out)
            .into_iter()
            .map(|frame| (r_ticks, frame))
            .collect();
        while !queue.is_empty() {
            let (from_r, frame) = queue.remove(0);
            if from_r {
                log.sealed_by_r.push(frame.clone());
            } else {
                log.sealed_by_i.push(frame.clone());
            }
            let out = if from_r {
                i.on_carrier(&frame)
            } else {
                r.on_carrier(&frame)
            };
            for (_, body) in delivered(&out) {
                if from_r {
                    log.got_at_i.push(body);
                } else {
                    log.got_at_r.push(body);
                }
            }
            queue.extend(frames(&out).into_iter().map(|frame| (!from_r, frame)));
        }
    }
}

/// 32 rounds: R has used every entry of its block 0 and I holds b = 0 for R.
/// R7-C8: R's statement of the exchange (`node_support::pair`) took the first
/// entry of its block 0, so 31 rounds use the rest.
/// With `frozen` I boots with a failed RNG test first, so it never proposes
/// (R-04: §9.2 sends DATA) and the epoch stays 0 for the whole run.
fn at_end_of_r_block_0(frozen: bool) -> (node_support::N, node_support::N, Log) {
    use node_support::{config, frames, SeqEntropy, N};
    let (mut i, mut r) = node_support::pair();
    let mut log = Log::default();
    if frozen {
        let mut failing = config();
        failing.rng_startup_test = |_| false;
        let medium = i.into_medium().reboot();
        let (booted, out) = N::boot(medium, SeqEntropy { next: 4_000 }, failing).unwrap();
        i = booted;
        log.sealed_by_i.extend(frames(&out));
        assert!(node_support::delivered(&node_support::feed(&mut r, &frames(&out))).is_empty());
    }
    // D-BOOT (owner's ruling 2026-11-30): I's boot owes a statement and I's sends are
    // refused (K-09) until R acknowledges it; R's answer takes entries of its block 0,
    // so the rounds below use that many fewer.
    let mut rounds = BLOCK - 1;
    if frozen {
        let (seen_i, seen_r) = node_support::reopen_gates(
            &mut i,
            &mut r,
            node_support::fp(2),
            node_support::fp(1),
            1_000,
        );
        log.sealed_by_i.extend(frames(&seen_i));
        log.sealed_by_r.extend(frames(&seen_r));
        rounds -= frames(&seen_r)
            .iter()
            .filter(|frame| frame[0] != 0x05)
            .count();
    }
    for n in 0..rounds {
        assert!(round(&mut i, &mut r, n, &mut log), "round {n}");
    }
    (i, r, log)
}

/// R loses power inside the send that enters its block 1, at each of that
/// send's mutations in turn: nothing is released. R boots, and its boot
/// RESYNC (§7.6 rule (a)) is dropped on the air. Where the lease of block 1
/// (`send_lease = 2`, §7.3 step 2) was committed, R resumes at block 2 = b + 2
/// for I, beyond I's look-ahead (§7.5), and only a RESYNC lets I recognise it
/// (the acceptance harness's seed 5048 reached this state). Then both sides
/// keep talking with no loss: within `HEAL_ROUNDS` I delivers R's messages
/// again, and from then on every one; no entry of either side is sealed
/// twice, no body is delivered twice, and every I message reaches R.
///
/// Adjusted for M7 (owner's standing grant of 2026-11-22): the node now runs
/// the ratchet, and I's proposal (its 33rd frame) moves R to a new sending
/// chain that I holds whole, which heals the link before rules (b) and (g)
/// do. Every assertion is kept in both runs; "some mutation left R beyond
/// I's look-ahead" is asserted where the epoch stays 0.
#[test]
fn a_lost_boot_resync_heals_through_rules_b_and_g() {
    assert!(
        heal_after_a_lost_boot_resync(true) > 0,
        "no mutation left R beyond I's look-ahead"
    );
}

/// The same with the ratchet running: healed within the same bound.
#[test]
fn a_lost_boot_resync_heals_with_the_ratchet_running() {
    heal_after_a_lost_boot_resync(false);
}

/// The number of mutations after which R's first message was not delivered.
fn heal_after_a_lost_boot_resync(frozen: bool) -> usize {
    use node_support::{fp, frames, reboot};
    let probe = {
        let (_i, mut r, _log) = at_end_of_r_block_0(frozen);
        let before = r.medium().mutations();
        r.send(&fp(1), b"probe").unwrap();
        r.medium().mutations() - before
    };
    let mut cut = 0usize;
    for k in 0..probe {
        let (mut i, mut r, mut log) = at_end_of_r_block_0(frozen);
        let at = r.medium().mutations() + k;
        r.medium_mut().fail_at(at, false);
        assert!(r.send(&fp(1), b"lost").is_err(), "k {k}: power loss");
        let (rebooted, out) = reboot(r, 5_000 + u128::from(k));
        r = rebooted;
        let boot = frames(&out);
        assert_eq!(boot.len(), 1, "k {k}: one boot RESYNC (rule (a))");
        log.sealed_by_r.extend(boot);
        // D-BOOT (owner's ruling 2026-11-30): R's statement after the lost boot RESYNC,
        // carried to I once: where R resumed beyond I's look-ahead (the cut) I cannot
        // open it, so no acknowledgement returns and R's gate stays shut.
        let at_r = log.sealed_by_r.len();
        let at_got = log.got_at_i.len() + log.got_at_r.len();
        tick_both(&mut i, &mut r, 1, &mut log);
        let statement = log.sealed_by_r.len() > at_r;
        assert!(
            statement,
            "k {k}: R's statement is released at its first tick"
        );
        assert_eq!(log.got_at_i.len() + log.got_at_r.len(), at_got, "k {k}");
        if r.max_user_body(&fp(1)).is_none() {
            cut += 1;
        }
        let initial = log.got_at_r.len();
        let mut first_delivered: Option<usize> = None;
        let total = HEAL_ROUNDS + 64;
        for n in 1..=total {
            // D-BOOT (owner's ruling 2026-11-30): ten seconds a round; the repeated boot
            // RESYNC (60 s) and the statements heal what the lost one left.
            tick_both(&mut i, &mut r, 1 + 10_000 * n as u64, &mut log);
            let ok = round(&mut i, &mut r, 1_000 + n, &mut log);
            match (first_delivered, ok) {
                (None, true) => first_delivered = Some(n),
                (Some(first), false) => {
                    panic!("k {k}: R's message of round {n} lost after the heal in round {first}")
                }
                _ => {}
            }
        }
        let first = first_delivered
            .unwrap_or_else(|| panic!("k {k}: I delivered none of R's {total} messages"));
        assert!(
            first <= HEAL_ROUNDS + 1,
            "k {k}: heal in round {first}, bound {} (rules (b) and (g))",
            HEAL_ROUNDS + 1
        );
        // No entry sealed twice: one tag, one frame. D-BOOT (owner's ruling 2026-11-30):
        // the boot RESYNC is repeated byte for byte while the boot is unacknowledged, so
        // the same frame may be released again; two different frames never share a tag.
        for (side, sealed) in [("I", &log.sealed_by_i), ("R", &log.sealed_by_r)] {
            let mut by_tag: HashMap<&[u8], &Vec<u8>> = HashMap::new();
            for frame in sealed {
                let old = by_tag.insert(&frame[1..5], frame);
                assert!(
                    old.is_none_or(|old| old == frame),
                    "k {k}: {side} sealed an entry twice"
                );
            }
        }
        for (side, got) in [("I", &log.got_at_i), ("R", &log.got_at_r)] {
            let unique: BTreeSet<&Vec<u8>> = got.iter().collect();
            assert_eq!(
                unique.len(),
                got.len(),
                "k {k}: {side} delivered a body twice"
            );
        }
        assert!(!log.got_at_i.contains(&b"lost".to_vec()), "k {k}");
        assert_eq!(
            log.got_at_r.len(),
            initial + total,
            "k {k}: every I message"
        );
    }
    cut
}

/// Finding M7-F1, fixed by ruling R7-C7. I is beyond R's look-ahead and hears
/// R. With frames in order rules (b) at R and (g) at I heal the link (the
/// control). When the radio always swaps a RESYNC with the message released
/// with it, the message opens first and moves b to its block. With line 604 as
/// written the RESYNC's entry was then below the window floor and no rule (g)
/// followed; with w = max(b, r + 1) (R7-C7) it is still in the window, so the
/// swapped link heals too.
fn heals(swap: bool) -> bool {
    use node_support::{delivered, feed, fp, frames, pair};
    let (mut i, mut r) = pair();
    for n in 0..100u8 {
        i.send(&fp(2), &[n, 1]).unwrap();
        let out = r.send(&fp(1), &[n, 9]).unwrap();
        feed(&mut i, &frames(&out));
    }
    let mut healed = false;
    for n in 0..128u8 {
        let mut from_r = frames(&r.send(&fp(1), &[n, 2]).unwrap());
        let mut from_i = frames(&i.send(&fp(2), &[n, 3]).unwrap());
        if swap {
            from_r.reverse();
            from_i.reverse();
        }
        feed(&mut i, &from_r);
        healed |= !delivered(&feed(&mut r, &from_i)).is_empty();
    }
    healed
}

#[test]
fn a_link_that_keeps_order_heals_from_beyond_the_look_ahead() {
    assert!(heals(false));
}

#[test]
fn a_link_that_swaps_each_resync_with_its_message_heals() {
    assert!(heals(true));
}
