//! Resync of specification §7.6: the kept M2 entry derivation and announce
//! rule, and the type definitions of the rebuild (plan 2026-11-21, 1.6.1).
//!
//! This file is protected from the F0 Stage C commit on. Behaviour is in
//! `resync/sender.rs` and `resync/receiver.rs` (delegation rule of 1.6). M2's
//! `ResyncSend`, `ResyncWindow` and `ResyncAccept` are in `resync/legacy.rs`,
//! a `pub(crate)` module declared from the mutable `session.rs` (so that this
//! file needs no change when M3 deletes it). A RESYNC announces the block it starts and never
//! announces block 0. `u32` values inside the KDF info are big-endian, the same
//! order as every other integer in the specification.

use alloc::vec::Vec;
use cairn_primitives::{hkdf_expand_sha256, SecretBytes};
use zeroize::Zeroize;

use crate::error::FailureId;
use crate::frame::{Entry, ResyncFields, FRAME_OVERHEAD};
use crate::labels::LABEL_RESYNC_MSG;

mod receiver;
mod sender;

/// Line 606's pacing, also used by the repeat of the boot RESYNC (D-BOOT,
/// R1D; draft `capabilities.md` §7.8.5 "After a boot").
pub(crate) use sender::{next_gap, FIRST_GAP_MS};

/// Rules (a) to (g) of §7.6, the Phase 1 plan's names. M2's resync sender
/// (`resync/legacy.rs`) uses the same type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResyncRule {
    Boot,
    QuietBlock,
    ReportStale,
    Hello,
    Capped,
    Reply,
    PeerBehind,
}

/// `Expand(RSK, "cairn/v1/resync/msg" || u32be(block), 48)`.
pub fn resync_entry(rsk: &SecretBytes<32>, block: u32) -> Entry {
    let mut info = Vec::with_capacity(LABEL_RESYNC_MSG.len() + 4);
    info.extend_from_slice(LABEL_RESYNC_MSG.as_bytes());
    info.extend_from_slice(&block.to_be_bytes());
    let mut out = [0u8; 48];
    if hkdf_expand_sha256(rsk, &info, &mut out).is_err() {
        out.zeroize();
        return Entry::from_bytes(&[0u8; 48], true);
    }
    let entry = Entry::from_bytes(&out, true);
    out.zeroize();
    entry
}

/// The block a RESYNC would announce. Never 0. Mid-block moves to the next block.
pub fn block_to_announce(current: u32, at_block_start: bool) -> u32 {
    let block = if at_block_start {
        current
    } else {
        current.saturating_add(1)
    };
    if block == 0 {
        1
    } else {
        block
    }
}

/// RAM only. R7-24: reference reading (the timer at the last reply or the
/// last backward step), current interval, next grant. Methods `new`, `allow`,
/// `reset` and `Default` are in `resync/sender.rs` (M2 bodies in F0, R7-24 from M3).
pub struct ReplyLimiter {
    reference_ms: Option<u64>,
    interval_ms: u64,
    next_ok_ms: Option<u64>,
}

/// The constants of §7.6 and §7.2 the machine uses. `spec()` returns the real
/// values; `scaled` exists for m3-cap-liveness-exhaustive-small (R7-02).
/// Methods in `resync/sender.rs`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResyncParams {
    /// Line 53.
    pub entries_per_block: u32,
    /// Line 603, the 240 of "j >= A + 240".
    pub cap: u32,
    /// Line 603, the 255 of "j = A + 255".
    pub headroom_top: u32,
    /// Line 604, the 256 of "b + 256".
    pub window: u32,
    /// Line 602 rule (c), the 64.
    pub stale: u32,
    /// Line 602 rule (g), the 2 of "j >= A + 2".
    pub behind: u32,
    /// Line 560, 2^19.
    pub max_block: u32,
}

/// G1, stored per sending chain (hot).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SendResync {
    /// a; 0 = none.
    pub announced: u32,
    /// F.
    pub last: Option<LastResync>,
    /// m.
    pub sealed_since: bool,
    /// A.
    pub acked: u32,
}

/// The RESYNC as sent (F) and its report and flag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LastResync {
    pub frame: [u8; RESYNC_FRAME_LEN],
    pub ack_epoch: u32,
    pub ack_block: u32,
    pub capped: bool,
}

/// Bytes of a RESYNC frame: the frame overhead plus the §7.1 RESYNC plaintext
/// (`epoch` 4, `block` 4, `ack_epoch` 4, `ack_block` 4, `flags` 1, the fields of
/// [`ResyncFields`]). Checked against `spec::frame_total` by a conformance test.
pub const RESYNC_FRAME_LEN: usize = FRAME_OVERHEAD + 4 + 4 + 4 + 4 + 1;

/// G1, RAM per sending chain.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SendResyncRam {
    pub boot_due: bool,
    pub heard: bool,
    pub rule_g_block: Option<u32>,
    pub rule_g_owed: u32,
    pub reply_owed: u32,
}

/// The sending chain as the resync machine sees it: positions only, no keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SendView {
    pub epoch: u32,
    pub block: u32,
    pub index: u32,
    pub entered: bool,
    pub lease: u32,
}

/// The report (G1): E and b of the chain the report names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Report {
    pub ack_epoch: u32,
    pub ack_block: u32,
}

/// One bit per [`ResyncRule`]; one fresh RESYNC serves all (G5 last item).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RuleSet(pub u8);

/// G2; R7-33; counter exhausted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MessageGate {
    Open,
    Capped,
    Limit,
    Spent,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResyncDecision {
    Nothing,
    /// Seal at `block` (G3, G4, G5).
    Fresh {
        block: u32,
        capped: bool,
        report: Report,
        rules: RuleSet,
    },
    /// F byte-identical (G7 item 3, G6 item 2, G9).
    Retransmit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecisionPoint {
    Load,
    BlockStart,
    Reply,
    Poll,
}

/// G1, stored per live receive chain (hot).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RecvResync {
    /// r; 0 = none.
    pub opened: u32,
    /// k; 0 = none.
    pub kept: u32,
}

/// RAM tags of one live chain's window (G12): the tags of `resync_entry(j)`
/// for j in w ..= min(b + window, max_block - 1), and of k. Built once per
/// change of b or r. Methods in `resync/receiver.rs`.
pub struct WindowTags {
    tags: Vec<([u8; 4], WindowHit)>,
    expands: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WindowHit {
    Fresh(u32),
    Kept(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResyncReceipt {
    Accepted { jump_to: Option<u32> },
    ReopenedKept,
}

/// Before any message entry is used.
pub fn gate(p: &ResyncParams, v: &SendView, st: &SendResync) -> MessageGate {
    sender::gate(p, v, st)
}

/// G2.
pub fn is_capped(p: &ResyncParams, v: &SendView, st: &SendResync) -> bool {
    sender::is_capped(p, v, st)
}

/// G5; `None` at the chain limit (G3).
pub fn fresh_block(p: &ResyncParams, v: &SendView, st: &SendResync) -> Option<u32> {
    sender::fresh_block(p, v, st)
}

/// G6 to G9.
pub fn decide(
    p: &ResyncParams,
    v: &SendView,
    st: &SendResync,
    ram: &SendResyncRam,
    report: Report,
    owed: RuleSet,
    at: DecisionPoint,
) -> ResyncDecision {
    sender::decide(p, v, st, ram, report, owed, at)
}

/// G3 fields; the lease is set by `Session`.
pub fn sealed(st: &SendResync, block: u32, last: LastResync) -> SendResync {
    sender::sealed(st, block, last)
}

/// m = 1.
pub fn message_sealed(st: &SendResync) -> SendResync {
    sender::message_sealed(st)
}

/// Line 605 A test.
pub fn on_peer_ack(st: &SendResync, ack: Report, sending_epoch: u32) -> SendResync {
    sender::on_peer_ack(st, ack, sending_epoch)
}

/// G14: A = 0, no a, no F, m = 0.
pub fn chain_replaced() -> SendResync {
    sender::chain_replaced()
}

/// R7-08 checks then line 605 (position) and G1 (r, k). `Err` is M-07; the
/// entry is consumed either way.
pub fn on_resync(
    p: &ResyncParams,
    st: &RecvResync,
    chain_epoch: u32,
    b: u32,
    hit: WindowHit,
    fields: &ResyncFields,
) -> Result<(RecvResync, ResyncReceipt), FailureId> {
    receiver::on_resync(p, st, chain_epoch, b, hit, fields)
}

/// R7-08 (ii): an M-05 or M-06 drop of a frame opened by a resync entry raises r.
pub fn on_resync_entry_dropped(st: &RecvResync, block: u32) -> RecvResync {
    receiver::on_resync_entry_dropped(st, block)
}

/// G12: a message frame from block `frame_block` clears k only if `frame_block >= k`.
pub fn on_message_frame(st: &RecvResync, frame_block: u32) -> RecvResync {
    receiver::on_message_frame(st, frame_block)
}
