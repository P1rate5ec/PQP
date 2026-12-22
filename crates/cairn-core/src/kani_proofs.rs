//! Bounded model-checking harnesses (`make kani`; compiled only by `cargo kani`).
//! AI-written, no human review, not a security claim: each harness checks its
//! property for every input inside the stated bound and nothing beyond it.
//! Cryptographic primitives are out of scope: no harness reaches a KDF, an
//! AEAD or a KEM, and keys are fixed zero bytes.

use alloc::vec::Vec;
use cairn_primitives::SecretBytes;

use crate::chain::{counter_at, SendChain, ENTRIES_PER_BLOCK, MAX_BLOCK};
use crate::error::{CoreError, FailureId, RuledFailure};
use crate::frame::{Entry, FrameType, Plain, ResyncFields};
use crate::ratchet::AbsorbQueue;
use crate::resync::{
    self, block_to_announce, DecisionPoint, LastResync, RecvResync, ReplyLimiter, Report,
    ResyncDecision, ResyncParams, ResyncReceipt, RuleSet, SendResync, SendResyncRam, SendView,
    WindowHit, RESYNC_FRAME_LEN,
};

/// Stub for `zeroize::optimization_barrier`, an empty inline-assembly
/// statement that Kani cannot model. The barrier only stops the optimiser
/// from removing a wipe; it reads and changes no value, so replacing it with
/// nothing changes nothing these harnesses check. Wiping is not checked here.
fn no_barrier<T: ?Sized>(_val: &T) {}

fn zero_entry() -> Entry {
    Entry::from_bytes(&[0u8; 48], false)
}

fn any_frame_type() -> FrameType {
    let code: u8 = kani::any();
    let ty = FrameType::from_code(code);
    kani::assume(ty.is_some());
    ty.unwrap_or(FrameType::Data)
}

// Unwind bound 50 where a harness drops a key: zeroize wipes a key (32
// bytes) or an entry (48 bytes) one byte per iteration, so the bound must
// pass 48; every loop of the code under test runs far fewer times.

// ---------------------------------------------------------------- frames ---

/// Longest plaintext the frame harness builds: the CHUNK floor of
/// `Plain::parse` (38) plus two, past every other length test (DATA_RK 33,
/// RESYNC 17, ACK 2).
const PLAIN_BOUND: usize = 40;

/// R9: `Plain::parse` never panics on any frame type and any plaintext of up
/// to 40 bytes, and every refusal is M-06 (the only failure it may report).
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn plain_parse_never_panics() {
    let ty = any_frame_type();
    let bytes: [u8; PLAIN_BOUND] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= PLAIN_BOUND);
    match Plain::parse(ty, &bytes[..len]) {
        Ok(plain) => {
            assert_eq!(plain.frame_type(), ty);
            kani::cover!(ty == FrameType::Chunk, "a CHUNK plaintext is accepted");
            // Not dropped: the wipe on drop is a byte loop over a symbolic
            // length that CBMC did not finish in 10 minutes; it is not what
            // this harness checks.
            core::mem::forget(plain);
        }
        Err(e) => assert_eq!(e, FailureId::M06),
    }
}

/// RESYNC and ACK plaintexts, every 17-byte and 2-byte input: an accepted
/// RESYNC carries exactly the four big-endian fields and the flag byte of
/// §7.1 (no field lost or invented, flag 0 or 1 only), and every ACK is
/// accepted with its big-endian object id. The parsed values are inspected
/// by reference and not dropped: `Plain`'s wiping drop has a byte loop over
/// a body whose length CBMC does not bound, and harnesses that dropped one
/// did not finish in 10 minutes.
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn plain_resync_ack_fields() {
    let r: [u8; 17] = kani::any();
    let parsed = Plain::parse(FrameType::Resync, &r);
    match &parsed {
        Ok(Plain::Resync(f)) => {
            assert!(r[16] <= 1);
            assert_eq!(f.epoch, u32::from_be_bytes([r[0], r[1], r[2], r[3]]));
            assert_eq!(f.block, u32::from_be_bytes([r[4], r[5], r[6], r[7]]));
            assert_eq!(f.ack_epoch, u32::from_be_bytes([r[8], r[9], r[10], r[11]]));
            assert_eq!(
                f.ack_block,
                u32::from_be_bytes([r[12], r[13], r[14], r[15]])
            );
            assert_eq!(f.capped, r[16] == 1);
        }
        Ok(_) => panic!("RESYNC parsed as another type"),
        Err(e) => assert!(*e == FailureId::M06 && r[16] > 1),
    }
    core::mem::forget(parsed);
    let a: [u8; 2] = kani::any();
    let parsed = Plain::parse(FrameType::Ack, &a);
    match &parsed {
        Ok(Plain::Ack { object_id }) => assert_eq!(*object_id, u16::from_be_bytes(a)),
        Ok(_) => panic!("ACK parsed as another type"),
        Err(_) => panic!("a 2-byte ACK was refused"),
    }
    core::mem::forget(parsed);
}

// ------------------------------------------------------- chain counters ---

/// §7.2 counter `n = 32 j + i`: for every block below 2^19 and index below
/// 32 the saturating arithmetic is exact, and two positions never share a
/// counter (no counter reuse inside the chain's range).
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn counter_exact_and_injective() {
    let (b1, i1, b2, i2): (u32, u8, u32, u8) = (kani::any(), kani::any(), kani::any(), kani::any());
    kani::assume(b1 < MAX_BLOCK && b2 < MAX_BLOCK);
    kani::assume(i1 < ENTRIES_PER_BLOCK && i2 < ENTRIES_PER_BLOCK);
    let n1 = counter_at(b1, i1);
    assert_eq!(
        u64::from(n1),
        u64::from(b1) * u64::from(ENTRIES_PER_BLOCK) + u64::from(i1)
    );
    if n1 == counter_at(b2, i2) {
        assert!(b1 == b2 && i1 == i2);
    }
}

/// `SendChain::next_position` for every block, index, entered flag and lease
/// and 0 or 1 held entries: no panic; a position it returns is below 2^19 and
/// never behind the chain (the same block with entries left, otherwise the
/// next one, at index 0); past the last block it is M-10.
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
#[kani::unwind(50)]
fn send_chain_next_position() {
    let block: u32 = kani::any();
    let index: u8 = kani::any();
    let entered: bool = kani::any();
    let lease: u32 = kani::any();
    let held: bool = kani::any();
    let mut entries = Vec::new();
    if held {
        entries.push(zero_entry());
    }
    let chain = SendChain::restored(
        0,
        block,
        index,
        entries,
        SecretBytes::new([0u8; 32]),
        entered,
        lease,
    );
    match chain.next_position() {
        Ok((at, i, enters)) => {
            assert!(at < MAX_BLOCK);
            if entered && held {
                assert!(at == block && i == index && !enters);
            } else {
                assert!(i == 0 && enters);
                assert!(at == block || (entered && u64::from(at) == u64::from(block) + 1));
            }
        }
        Err(e) => {
            assert!(matches!(e, CoreError::Reject(FailureId::M10)));
            assert!(u64::from(block) + 1 >= u64::from(MAX_BLOCK));
        }
    }
    // Not dropped: dropping the chain (its entries and key wiped) did not
    // finish in 7 minutes, and the wipe is not what this harness checks.
    core::mem::forget(chain);
}

/// R-05 and line 721: the absorb queue holds two keys, refuses a third
/// without change, and pops them oldest first, each exactly once. Popped
/// keys and the queue are not dropped (their wipe is not what this checks,
/// and dropping them did not finish in 10 minutes).
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
#[kani::unwind(50)]
fn absorb_queue_two_slots_fifo() {
    let (a, b, c): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    let mut queue = AbsorbQueue::new();
    let first = queue.push(a, SecretBytes::new([0u8; 32]), kani::any());
    let second = queue.push(b, SecretBytes::new([0u8; 32]), kani::any());
    let third = queue.push(c, SecretBytes::new([0u8; 32]), kani::any());
    assert!(first.is_ok() && second.is_ok());
    assert!(matches!(third, Err(RuledFailure::R05)));
    assert_eq!(queue.len(), 2);
    let p1 = queue.pop();
    let p2 = queue.pop();
    let p3 = queue.pop();
    assert!(matches!(p1, Some((epoch, _)) if epoch == a));
    assert!(matches!(p2, Some((epoch, _)) if epoch == b));
    assert!(p3.is_none());
    assert!(queue.is_empty());
    core::mem::forget((p1, p2, p3, queue));
}

// ---------------------------------------------------------------- resync ---

/// Any parameter set `ResyncParams::scaled` accepts (the specification's
/// values among them).
fn any_params() -> ResyncParams {
    let p = ResyncParams::scaled(
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    kani::assume(p.is_ok());
    p.unwrap_or_else(|_| ResyncParams::spec())
}

fn any_view() -> SendView {
    SendView {
        epoch: kani::any(),
        block: kani::any(),
        index: kani::any(),
        entered: kani::any(),
        lease: kani::any(),
    }
}

fn any_send_state() -> SendResync {
    let last = if kani::any() {
        Some(LastResync {
            frame: [0u8; RESYNC_FRAME_LEN],
            ack_epoch: kani::any(),
            ack_block: kani::any(),
            capped: kani::any(),
        })
    } else {
        None
    };
    SendResync {
        announced: kani::any(),
        last,
        sealed_since: kani::any(),
        acked: kani::any(),
    }
}

/// G3 and G5 for every accepted parameter set and every u32 position and
/// state: no panic or overflow, and a fresh block is at least 1, after the
/// announced block, and below `max_block`.
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn resync_fresh_block_in_range() {
    let p = any_params();
    let v = any_view();
    let st = any_send_state();
    let _ = resync::gate(&p, &v, &st);
    if let Some(block) = resync::fresh_block(&p, &v, &st) {
        kani::cover!(true, "a fresh block is given");
        assert!(block >= 1);
        assert!(block > st.announced);
        assert!(block < p.max_block);
    }
}

/// G6 to G9 for the specification's parameters and every u32 position,
/// state, report, owed set and decision point: no panic or overflow, and a
/// fresh RESYNC is at a block after the announced one, below 2^19.
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn resync_decide_never_panics() {
    let p = ResyncParams::spec();
    let v = any_view();
    let st = any_send_state();
    let ram = SendResyncRam::default();
    let report = Report {
        ack_epoch: kani::any(),
        ack_block: kani::any(),
    };
    let at = match kani::any::<u8>() % 4 {
        0 => DecisionPoint::Load,
        1 => DecisionPoint::BlockStart,
        2 => DecisionPoint::Reply,
        _ => DecisionPoint::Poll,
    };
    let decision = resync::decide(&p, &v, &st, &ram, report, RuleSet(kani::any()), at);
    if let ResyncDecision::Fresh { block, .. } = decision {
        kani::cover!(true, "a fresh RESYNC is decided");
        assert!(block >= 1 && block > st.announced && block < p.max_block);
    }
}

/// §7.6 receiver window, R7-08 and R7-C7, for every accepted parameter set
/// and every u32 state, chain position, hit and RESYNC fields: no panic or
/// overflow; an accepted fresh RESYNC lies in the window, raises `r` to at
/// least its block, never jumps past `b + window` or `max_block`; and the
/// same fresh RESYNC presented again is refused (a resync entry is not
/// accepted twice).
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn resync_on_resync_accepts_once() {
    let p = any_params();
    let st = RecvResync {
        opened: kani::any(),
        kept: kani::any(),
    };
    let epoch: u32 = kani::any();
    let b: u32 = kani::any();
    let j: u32 = kani::any();
    let hit = if kani::any() {
        WindowHit::Fresh(j)
    } else {
        WindowHit::Kept(j)
    };
    let fields = ResyncFields {
        epoch: kani::any(),
        block: kani::any(),
        ack_epoch: kani::any(),
        ack_block: kani::any(),
        capped: kani::any(),
    };
    match resync::on_resync(&p, &st, epoch, b, hit, &fields) {
        Ok((next, ResyncReceipt::Accepted { jump_to })) => {
            assert!(matches!(hit, WindowHit::Fresh(_)));
            assert!(j < p.max_block && fields.ack_block < p.max_block);
            assert!(u64::from(j) >= u64::from(b));
            assert!(u64::from(j) <= u64::from(b) + u64::from(p.window));
            assert!(next.opened >= st.opened && next.opened >= j && next.kept == j);
            kani::cover!(jump_to.is_some(), "an accepted RESYNC moves the position");
            if let Some(to) = jump_to {
                assert!(to == j && u64::from(to) > u64::from(b) + 1);
            }
            assert!(resync::on_resync(&p, &next, epoch, b, hit, &fields).is_err());
        }
        Ok((next, ResyncReceipt::ReopenedKept)) => {
            assert!(matches!(hit, WindowHit::Kept(_)));
            assert!(j != 0 && j == st.kept && next == st);
        }
        Err(e) => assert_eq!(e, FailureId::M07),
    }
}

/// Line 600: the announced block is never 0 and never behind the current one,
/// for every u32 block.
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn resync_announce_never_zero() {
    let current: u32 = kani::any();
    let start: bool = kani::any();
    let block = block_to_announce(current, start);
    assert!(block >= 1 && block >= current);
}

/// R7-24 reply limiter, three readings anywhere in u64: no panic or
/// overflow; the first reply is allowed; two granted replies in a row with
/// no backward reading between are at least 60 s apart, and the third at
/// least 120 s after the second.
#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn reply_limiter_spacing() {
    let (t1, t2, t3): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    let mut limiter = ReplyLimiter::new();
    assert!(limiter.allow(t1));
    let g2 = limiter.allow(t2);
    if g2 {
        assert!(t2 >= t1 && t2 - t1 >= 60_000);
    }
    let g3 = limiter.allow(t3);
    kani::cover!(g2 && g3, "three replies are granted");
    if g2 && g3 {
        assert!(t3 >= t2 && t3 - t2 >= 120_000);
    }
}
