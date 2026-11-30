//! Behaviour of the §7.6 sender (plan 2026-11-21, 1.6.1; rulings G1 to G11,
//! R7-24). Every function is pure: it reads its inputs by shared reference
//! and returns the decision or the next state; `Session` applies it.
//!
//! All block arithmetic is exact (`u64`), never wrapping or saturating
//! (Stage C ruling 1 of 2026-11-23): `is_capped` is `n >= A + cap` over the
//! integers, and no function returns a block of 0 or of `max_block` or more.

use super::{
    DecisionPoint, LastResync, MessageGate, ReplyLimiter, Report, ResyncDecision, ResyncParams,
    ResyncRule, RuleSet, SendResync, SendResyncRam, SendView,
};
use crate::chain::{ENTRIES_PER_BLOCK, MAX_BLOCK};
use crate::error::{CoreError, FailureId};

/// Line 606: "at most one reply per 60 seconds".
pub(crate) const FIRST_GAP_MS: u64 = 60_000;
/// Line 606: "up to one hour".
const HOUR_MS: u64 = 3_600_000;
/// Line 606's listed first-hour times (0, 60, 180, 420, 900, 1,860 s): the
/// gap after the 960 s gap is one hour.
const GAP_BEFORE_HOUR_MS: u64 = 960_000;

/// `a + b` over the integers: two `u32` values never reach `u64::MAX`, so
/// the saturating form is exact and only satisfies the arithmetic lint.
pub(super) fn wide(a: u32, b: u32) -> u64 {
    u64::from(a).saturating_add(u64::from(b))
}

/// The gap after a reply, given the gap in force before it (line 606).
pub(crate) fn next_gap(gap: u64) -> u64 {
    if gap >= GAP_BEFORE_HOUR_MS {
        HOUR_MS
    } else {
        gap.saturating_mul(2).min(HOUR_MS)
    }
}

/// R7-24. `reference_ms` is the reading at the last reply or the last
/// backward step (`None` before the first reply); `interval_ms` is the gap in
/// force; `next_ok_ms` is the reading from which the next reply is allowed,
/// `None` after a first reply when the sum left the timer's range ("not yet").
impl ReplyLimiter {
    pub fn new() -> Self {
        Self {
            reference_ms: None,
            interval_ms: FIRST_GAP_MS,
            next_ok_ms: None,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// `true` when a reply is allowed now. A reading below the reference
    /// moves the reference there and measures the current interval again from
    /// it; equal and later readings before the next grant change nothing.
    pub fn allow(&mut self, monotonic_ms: u64) -> bool {
        if let Some(reference) = self.reference_ms {
            if monotonic_ms < reference {
                self.reference_ms = Some(monotonic_ms);
                self.next_ok_ms = monotonic_ms.checked_add(self.interval_ms);
                return false;
            }
            match self.next_ok_ms {
                Some(at) if monotonic_ms >= at => {}
                _ => return false,
            }
            self.interval_ms = next_gap(self.interval_ms);
        } else {
            self.interval_ms = FIRST_GAP_MS;
        }
        self.reference_ms = Some(monotonic_ms);
        self.next_ok_ms = monotonic_ms.checked_add(self.interval_ms);
        true
    }
}

impl Default for ReplyLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl ResyncParams {
    /// The constants of the specification: line 53 (32 entries per block,
    /// `chain::ENTRIES_PER_BLOCK`), line 603 (A + 240, A + 255), line 604
    /// (b + 256), line 602 (64 for rule (c), A + 2 for rule (g)) and line
    /// 560 (2^19, `chain::MAX_BLOCK`). The conformance package checks them
    /// against the text.
    pub fn spec() -> Self {
        Self {
            entries_per_block: u32::from(ENTRIES_PER_BLOCK),
            cap: 240,
            headroom_top: 255,
            window: 256,
            stale: 64,
            behind: 2,
            max_block: MAX_BLOCK,
        }
    }

    /// `Err(CoreError::Reject(FailureId::S02))` unless cap >= 4,
    /// 3 <= stale < cap, cap + 2 <= headroom_top, window == headroom_top + 1,
    /// behind >= 1, max_block > headroom_top, and (fail closed beyond the
    /// list) at least one entry per block and max_block at most 2^19.
    pub fn scaled(
        entries_per_block: u32,
        cap: u32,
        headroom_top: u32,
        stale: u32,
        behind: u32,
        max_block: u32,
    ) -> Result<Self, CoreError> {
        let refuse = Err(CoreError::Reject(FailureId::S02));
        let Some(window) = headroom_top.checked_add(1) else {
            return refuse;
        };
        let ok = entries_per_block >= 1
            && cap >= 4
            && stale >= 3
            && stale < cap
            && u64::from(cap) + 2 <= u64::from(headroom_top)
            && behind >= 1
            && max_block > headroom_top
            && max_block <= MAX_BLOCK;
        if !ok {
            return refuse;
        }
        Ok(Self {
            entries_per_block,
            cap,
            headroom_top,
            window,
            stale,
            behind,
            max_block,
        })
    }
}

/// The bit of `rule` in a [`RuleSet`]: the n-th variant in declaration order
/// (decisions.md 2026-11-23, M3 item 3).
fn bit(rule: ResyncRule) -> u8 {
    1u8 << (rule as u8)
}

fn has(set: RuleSet, rule: ResyncRule) -> bool {
    set.0 & bit(rule) != 0
}

/// The next message entry `(n, i)` of the chain (G2: after a boot it is
/// `(send_lease, 0)`, which the session's chain stands at).
fn next_entry(p: &ResyncParams, v: &SendView) -> (u64, u64) {
    let block = u64::from(v.block);
    if !v.entered {
        (block, 0)
    } else if v.index >= p.entries_per_block {
        (block + 1, 0)
    } else {
        (block, u64::from(v.index))
    }
}

/// G1 derived: F is current (F stored and m = 0).
fn current(st: &SendResync) -> bool {
    st.last.is_some() && !st.sealed_since
}

/// G1 derived: a capped announcement (F current and flagged).
fn capped_announcement(st: &SendResync) -> bool {
    current(st) && st.last.is_some_and(|last| last.capped)
}

/// G1 derived: news (no F, or the report differs from F's).
fn news(st: &SendResync, report: Report) -> bool {
    match st.last {
        None => true,
        Some(last) => (last.ack_epoch, last.ack_block) != (report.ack_epoch, report.ack_block),
    }
}

/// G6 item 2: the chain stands at (a, 0) with F current.
fn at_announced(p: &ResyncParams, v: &SendView, st: &SendResync) -> bool {
    let (n, i) = next_entry(p, v);
    i == 0 && st.announced != 0 && n == u64::from(st.announced) && current(st)
}

/// Before any message entry is used: the counter limit first (M-10), then
/// the cap (G2). LIMIT (R7-33) is a state of M4's ratchet, which reads the
/// position itself (`SessionView::limit`); this gate never returns it
/// (decisions.md 2026-11-23, M3 Stage D item 1).
pub(super) fn gate(p: &ResyncParams, v: &SendView, st: &SendResync) -> MessageGate {
    let (n, _) = next_entry(p, v);
    if n >= u64::from(p.max_block) {
        MessageGate::Spent
    } else if is_capped(p, v, st) {
        MessageGate::Capped
    } else {
        MessageGate::Open
    }
}

/// G2: the next message entry is the first entry of a block n >= A + cap.
pub(super) fn is_capped(p: &ResyncParams, v: &SendView, st: &SendResync) -> bool {
    let (n, i) = next_entry(p, v);
    i == 0 && n >= wide(st.acked, p.cap)
}

/// G5 and G3: mid-block the next block; at an announced block start with F
/// current the next block; at (0, 0) block 1; otherwise the block itself;
/// never a block at or below a, never `max_block` or more. The session keeps
/// the chain at or past its lease (G2 after a boot), and `seal_resync`
/// refuses a block below the lease besides (fail closed).
pub(super) fn fresh_block(p: &ResyncParams, v: &SendView, st: &SendResync) -> Option<u32> {
    let (n, i) = next_entry(p, v);
    let announced = u64::from(st.announced);
    let mut block = if i > 0 || (st.announced != 0 && n == announced && current(st)) {
        n.saturating_add(1)
    } else {
        n
    };
    // Block 0 is never announced (line 600).
    block = block.max(1);
    if block <= announced || block >= u64::from(p.max_block) {
        return None;
    }
    u32::try_from(block).ok()
}

/// A fresh RESYNC at the block G5 gives, or F when none is left (G3).
fn fresh(
    p: &ResyncParams,
    v: &SendView,
    st: &SendResync,
    report: Report,
    rules: RuleSet,
) -> ResyncDecision {
    match fresh_block(p, v, st) {
        Some(block) => ResyncDecision::Fresh {
            block,
            capped: u64::from(block) >= wide(st.acked, p.cap),
            report,
            rules,
        },
        None if current(st) => ResyncDecision::Retransmit,
        None => ResyncDecision::Nothing,
    }
}

/// G6 to G9. The owed rules are the bits of `owed`; the caller sets the
/// matching fields of `ram` as well (decisions.md 2026-11-23, M3 item 4),
/// and the bits decide.
pub(super) fn decide(
    p: &ResyncParams,
    v: &SendView,
    st: &SendResync,
    _ram: &SendResyncRam,
    report: Report,
    owed: RuleSet,
    at: DecisionPoint,
) -> ResyncDecision {
    let (n, i) = next_entry(p, v);
    let mut owed = owed.0;
    if i == 0 && n == 0 {
        // G6 item 1: rule (b) is not evaluated at block 0 of a chain.
        owed &= !bit(ResyncRule::QuietBlock);
    }
    if is_capped(p, v, st) {
        if !capped_announcement(st) {
            // G7 item 1: rule (e).
            let rules = RuleSet(owed | bit(ResyncRule::Capped));
            return fresh(p, v, st, report, rules);
        }
        let set = RuleSet(owed);
        let room =
            fresh_block(p, v, st).is_some_and(|j| u64::from(j) <= wide(st.acked, p.headroom_top));
        let c_or_f = has(set, ResyncRule::ReportStale) || has(set, ResyncRule::Reply);
        if c_or_f && news(st, report) && room {
            // G7 item 2.
            return fresh(p, v, st, report, set);
        }
        // G7 item 3: F byte-identical; rule (a) stays due (G8).
        return if owed != 0 || at == DecisionPoint::Poll {
            ResyncDecision::Retransmit
        } else {
            ResyncDecision::Nothing
        };
    }
    if owed == 0 {
        return ResyncDecision::Nothing;
    }
    let set = RuleSet(owed);
    let reply_or_g = bit(ResyncRule::Reply) | bit(ResyncRule::PeerBehind);
    if owed & !reply_or_g == 0 && has(set, ResyncRule::Reply) {
        // G9: F only if current, reporting the same, with the present flag
        // (not capped here, so unflagged).
        let same = current(st)
            && st.last.is_some_and(|last| {
                (last.ack_epoch, last.ack_block) == (report.ack_epoch, report.ack_block)
                    && !last.capped
            });
        return if same {
            ResyncDecision::Retransmit
        } else {
            fresh(p, v, st, report, set)
        };
    }
    if owed == bit(ResyncRule::PeerBehind) {
        // G6 item 2: at (a, 0) with F current, F again; otherwise at the
        // next block start.
        if at_announced(p, v, st) {
            return ResyncDecision::Retransmit;
        }
        if at != DecisionPoint::BlockStart {
            return ResyncDecision::Nothing;
        }
    }
    fresh(p, v, st, report, set)
}

/// G3: a = block, F = `last`, m = 0; A unchanged.
pub(super) fn sealed(st: &SendResync, block: u32, last: LastResync) -> SendResync {
    SendResync {
        announced: block,
        last: Some(last),
        sealed_since: false,
        acked: st.acked,
    }
}

/// m = 1.
pub(super) fn message_sealed(st: &SendResync) -> SendResync {
    SendResync {
        sealed_since: true,
        ..st.clone()
    }
}

/// Line 605: raise A to `ack_block` if `ack_epoch` is the sending epoch and
/// `ack_block` is larger. A report at or past 2^19 never raises A (Stage C
/// ruling 1: no chain can report such a block).
pub(super) fn on_peer_ack(st: &SendResync, ack: Report, sending_epoch: u32) -> SendResync {
    let mut next = st.clone();
    if ack.ack_epoch == sending_epoch && ack.ack_block > st.acked && ack.ack_block < MAX_BLOCK {
        next.acked = ack.ack_block;
    }
    next
}

/// G14: A = 0, no a, no F, m = 0.
pub(super) fn chain_replaced() -> SendResync {
    SendResync {
        announced: 0,
        last: None,
        sealed_since: false,
        acked: 0,
    }
}
