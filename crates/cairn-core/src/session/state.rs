//! The persisted state of one session and its RAM half (plan 2026-11-21,
//! 1.1, 1.6.4). Types only; protected from the F0 Stage C commit on.
//!
//! `SessionState` is what the version-2 codec encodes: `hot` into the hot
//! record (record id 2s+1), `cold` into the cold record (2s+2). The store adds
//! the cold key, slot and generation to the hot plaintext itself; the core
//! never encodes them. `FullSeed` and `SessionView` are here because tests build
//! and compare them (Stage C B5). The RAM half (`SessionRam`, `RamDelta`) is
//! in the mutable `session/ram.rs` (Stage C B9).

use alloc::vec::Vec;
use cairn_primitives::SecretBytes;

use crate::braid::BraidHot;
use crate::caps::CapsState;
use crate::chain::{RecvChain, SendChain};
use crate::ratchet::{AbsorbQueue, RatchetCold, RatchetState};
use crate::rekey::{Phase, Rekey};
use crate::resync::{RecvResync, SendResync};
use crate::skipped::Skipped;
use crate::{Fingerprint, Role};

pub struct SessionState {
    pub hot: HotState,
    pub cold: ColdState,
}

/// Hot fields, in the byte order of the record (1.1, 1.3).
pub struct HotState {
    /// The current sending chain (M2 layout, first in the record).
    pub send: SendChain,
    pub send_resync: SendResync,
    pub send_rsk: SecretBytes<32>,
    /// Present exactly in Proposing (cross-record check, 1.3).
    pub proposed: Option<ProposedChain>,
    /// The current receive chain (R7-07 item 1; M2 layout).
    pub recv: RecvChain,
    pub recv_resync: RecvResync,
    pub recv_rsk: SecretBytes<32>,
    /// The retained chain and the ahead chains, at most 2 in all, at most one retained.
    pub others: Vec<OtherRecvChain>,
    pub counters: SessionCounters,
    pub skipped: Skipped,
}

/// G1 last paragraph, §9.1: its keys, position (0, 0), `send_lease` 0, A = 0
/// and nothing else.
pub struct ProposedChain {
    pub epoch: u32,
    pub chain_key: SecretBytes<32>,
    pub rsk: SecretBytes<32>,
}

pub struct OtherRecvChain {
    pub role: ChainRole,
    pub chain: RecvChain,
    /// Ahead chains only: their resync part and `RSK` (a retained chain has none, G14).
    pub resync: Option<(RecvResync, SecretBytes<32>)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChainRole {
    Retained,
    Ahead,
}

/// No `Default` (N13): `halted` is set only by the constructors and the decoder.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionCounters {
    pub halted: bool,
    /// Rule (a) cadence count; zero at a sending-epoch change (R7-25).
    pub cadence_a: u16,
    /// Retention count (R7-07); zero when a chain becomes current.
    pub retention: u16,
    pub braid: BraidHot,
    /// R7-C8: the capability state (draft §7.8.7); the default is "no state".
    pub caps: CapsState,
}

/// Cold fields (1.1).
pub struct ColdState {
    pub role: Role,
    pub th: [u8; 32],
    pub fp_i: Fingerprint,
    pub fp_r: Fingerprint,
    /// `None` only for sessions made by the legacy constructors (1.9).
    pub ratchet: Option<RatchetCold>,
    pub queue: AbsorbQueue,
    /// The post-quantum rekey, C1a (M5-WIRE, draft
    /// `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §6), which replaced the v0.3
    /// Braid slots (AI council ruling of 2026-11-30). The field keeps its
    /// name, as the rule list keeps the component name "braid" (§4). `None`
    /// only for sessions made by the legacy constructors (1.9).
    pub braid: Option<Rekey>,
}

/// Everything pairing hands to `Session::establish_full` (1.6.4).
pub struct FullSeed {
    pub role: Role,
    pub s0: SecretBytes<32>,
    pub th: [u8; 32],
    pub fp_i: Fingerprint,
    pub fp_r: Fingerprint,
    pub x0_public: [u8; 32],
    /// R only.
    pub x0_secret: Option<SecretBytes<32>>,
    pub b_init: SecretBytes<32>,
}

/// How a conformance test or the node reads a session's state (1.6.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionView {
    pub halted: bool,
    /// Authoritative cap level (R7-37), G2, from stored state: the next
    /// message entry is the first entry of a block n >= A + 240. Right after
    /// `load` the next entry is `(send_lease, 0)`, so this is then
    /// `send_lease >= A + 240`.
    pub capped: bool,
    /// Authoritative LIMIT refusal level (R7-33), from stored state: true iff a
    /// SEND now would be refused for LIMIT, that is, the next message entry is
    /// at or past block 2^19 - 1 and either the ratchet is Wait, or no entry of
    /// block 2^19 - 1 remains; false in Turn and in Proposing while entries of
    /// that block remain, where a SEND is the proposal or repeats it.
    pub limit: bool,
    pub ratchet: Option<RatchetState>,
    pub cs: u32,
    /// The C1a rekey's phase and epoch (M5-WIRE; the field keeps its name).
    pub braid: Option<(Phase, u64)>,
    /// The absorb queue, not messages.
    pub queue_len: u8,
}
