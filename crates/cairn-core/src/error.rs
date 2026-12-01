//! Failure ids of specification §13, and the errors the core returns.
//!
//! A failure carries an id and nothing else: no plaintext, no key, no frame.

use cairn_primitives::PrimError;
use cairn_store::StoreError;

use crate::caps::CapsFailure;

/// One row of §13. `as_str` is the id as the table prints it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FailureId {
    M01,
    M02,
    M03,
    M04,
    M05,
    M06,
    M07,
    M08,
    M09,
    M10,
    R01,
    R02,
    R03,
    R04,
    B01,
    B02,
    B03,
    B04,
    B05,
    C01,
    C02,
    C03,
    C04,
    C05,
    C06,
    C07,
    C08,
    P01,
    P02,
    P03,
    P04,
    P05,
    P06,
    P07,
    P08,
    P09,
    P10,
    P11,
    P12,
    P13,
    P14,
    P15,
    S01,
    S02,
    S03,
    S04,
}

impl FailureId {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureId::M01 => "M-01",
            FailureId::M02 => "M-02",
            FailureId::M03 => "M-03",
            FailureId::M04 => "M-04",
            FailureId::M05 => "M-05",
            FailureId::M06 => "M-06",
            FailureId::M07 => "M-07",
            FailureId::M08 => "M-08",
            FailureId::M09 => "M-09",
            FailureId::M10 => "M-10",
            FailureId::R01 => "R-01",
            FailureId::R02 => "R-02",
            FailureId::R03 => "R-03",
            FailureId::R04 => "R-04",
            FailureId::B01 => "B-01",
            FailureId::B02 => "B-02",
            FailureId::B03 => "B-03",
            FailureId::B04 => "B-04",
            FailureId::B05 => "B-05",
            FailureId::C01 => "C-01",
            FailureId::C02 => "C-02",
            FailureId::C03 => "C-03",
            FailureId::C04 => "C-04",
            FailureId::C05 => "C-05",
            FailureId::C06 => "C-06",
            FailureId::C07 => "C-07",
            FailureId::C08 => "C-08",
            FailureId::P01 => "P-01",
            FailureId::P02 => "P-02",
            FailureId::P03 => "P-03",
            FailureId::P04 => "P-04",
            FailureId::P05 => "P-05",
            FailureId::P06 => "P-06",
            FailureId::P07 => "P-07",
            FailureId::P08 => "P-08",
            FailureId::P09 => "P-09",
            FailureId::P10 => "P-10",
            FailureId::P11 => "P-11",
            FailureId::P12 => "P-12",
            FailureId::P13 => "P-13",
            FailureId::P14 => "P-14",
            FailureId::P15 => "P-15",
            FailureId::S01 => "S-01",
            FailureId::S02 => "S-02",
            FailureId::S03 => "S-03",
            FailureId::S04 => "S-04",
        }
    }

    pub fn all() -> &'static [FailureId] {
        &ALL
    }
}

const ALL: [FailureId; 46] = [
    FailureId::M01,
    FailureId::M02,
    FailureId::M03,
    FailureId::M04,
    FailureId::M05,
    FailureId::M06,
    FailureId::M07,
    FailureId::M08,
    FailureId::M09,
    FailureId::M10,
    FailureId::R01,
    FailureId::R02,
    FailureId::R03,
    FailureId::R04,
    FailureId::B01,
    FailureId::B02,
    FailureId::B03,
    FailureId::B04,
    FailureId::B05,
    FailureId::C01,
    FailureId::C02,
    FailureId::C03,
    FailureId::C04,
    FailureId::C05,
    FailureId::C06,
    FailureId::C07,
    FailureId::C08,
    FailureId::P01,
    FailureId::P02,
    FailureId::P03,
    FailureId::P04,
    FailureId::P05,
    FailureId::P06,
    FailureId::P07,
    FailureId::P08,
    FailureId::P09,
    FailureId::P10,
    FailureId::P11,
    FailureId::P12,
    FailureId::P13,
    FailureId::P14,
    FailureId::P15,
    FailureId::S01,
    FailureId::S02,
    FailureId::S03,
    FailureId::S04,
];

/// Why the core refused. No variant carries key material or plaintext.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CoreError {
    NotImplemented,
    Reject(FailureId),
    Store(StoreError),
    Prim(PrimError),
    BodyEmpty,
    BodyTooLong,
    QueueFull,
    UnknownPeer,
    Halted,
    Pending,
    /// R7-37, M-10 at the cap: returned by `send_message` only after the status checks
    /// (`Halted`, `Pending`) and the body checks (`BodyEmpty`, `BodyTooLong`), with no
    /// change to the store or to any RAM field. Shown "waiting for peer"; the level is
    /// `SessionView.capped`. No message is held anywhere in the core.
    Capped,
    /// The halting event's own result (D-14); every later call gets `Halted`.
    HaltedBy(HaltCause),
    /// R7-12: the turn holder's SEND at c = 2^32 - 1 that cannot be sent; no state change.
    EpochLimit,
    /// R7-C8 (draft §7.8.6): a capability row. From a receipt after the commit
    /// that consumed the entry (K-01 to K-03, K-05, K-07, K-09), or before any
    /// trial with nothing changed (K-04); from a send refused by the exchange
    /// gate (K-09), before any change.
    Capability(CapsFailure),
    /// R7-C11 H-04 (draft `docs/spec-drafts/v0.4/inbox.md` §8.6.5): the
    /// platform's `NodeConfig::inbox` can hold no body. `Node::boot` refuses
    /// it before any store access.
    InboxConfig,
}

/// Ruled failure rows that the frozen §13 table does not hold (plan
/// 2026-11-21, 1.6.5; Q-6): R-05 (decision of 2026-11-20, a third queued
/// Braid key) and R-06 (R7-12). They move into [`FailureId`] when a
/// specification revision adds the rows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuledFailure {
    R05,
    R06,
    /// M5-WIRE: B-06 of the C1a rule list (draft
    /// `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §10, a CONF that fails in
    /// CtSending), a new row the frozen table does not hold.
    B06,
}

/// Why a session halted (R7-26): a §13 row or a ruled row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HaltCause {
    Table(FailureId),
    Ruled(RuledFailure),
}
