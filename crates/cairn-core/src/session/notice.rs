//! What a session hands to its caller (plan 2026-11-21, 1.5). Type
//! definitions only; protected from the F0 Stage C commit on.
//!
//! `Body`'s accessors and its `Debug` are here because they are the type's
//! contract (a body zeroizes on drop and never prints its bytes), not session
//! behaviour.

use alloc::vec::Vec;
use zeroize::Zeroizing;

/// What a session hands to its caller, in transmission order.
#[derive(Debug, Default)]
pub struct Released {
    /// Sealing order = transmission order.
    pub frames: Vec<Vec<u8>>,
    /// A user body.
    pub deliver: Option<Body>,
    pub notices: Vec<Notice>,
}

/// A delivered user body. Zeroizes on drop; `Debug` prints its length only.
pub struct Body(Zeroizing<Vec<u8>>);

impl Body {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for Body {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Body({} bytes)", self.0.len())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Notice {
    /// R7-37 hint: the session may now accept messages; read `SessionView.capped`.
    /// Carried iff the session was capped before the call and is not capped
    /// after the call's last successful commit; never by a failed call, a
    /// halting call or a reopened kept RESYNC. Only the receipt commit of an
    /// accepted fresh RESYNC that raises A, or of a frame that replaces the
    /// sending chain, produces it (1.5 item 2).
    CapReleased,
    /// R7-37 hint: `Session::load`, iff `send_lease >= A + 240` for the current
    /// sending chain (stored state, G2); never for a halted or lost session.
    CappedAtLoad,
    /// R7-26: `Session::load` of a record with halted = 1.
    HaltedAtLoad,
    /// R7-14, and `CommitFailed` when an emission commit fails after the receipt commit (B1).
    ShowError(ShowError),
    /// §7.4 step 7: the caller commits the global table (Section 6, Q-5).
    PromoteToPaired,
    /// Draft C1a §8 T13 (council round 2; AI-written, no human review): no
    /// rekey epoch completed for a further 600 user-body frames this party
    /// sent. From `poll` only; never with a halt. Not authenticated and
    /// names no cause.
    HealingStalled,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShowError {
    /// R-04.
    RatchetRngFailed,
    BraidDueRngFailed,
    BraidSlotRngFailed,
    /// M-08, M-09.
    CommitFailed,
}
