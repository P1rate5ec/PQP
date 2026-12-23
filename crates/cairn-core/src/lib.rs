#![no_std]
#![forbid(unsafe_code)]
//! Message frames, the double ratchet's hash chain, and an epoch-0 session.
//!
//! Chain and frame code does not touch the store, a clock or entropy. The
//! epoch-0 [`session`] commits through [`cairn_store::Store`] and releases a
//! frame or a delivery only after that commit returns. [`node::Node`] holds
//! every session of a device over one store and constructs the one checked
//! entropy source.

extern crate alloc;

pub mod audit;
pub mod braid;
pub mod caps;
pub mod cert;
pub mod chain;
pub mod codec;
pub mod combine;
pub mod controller;
pub mod error;
pub mod fastlink;
pub mod frame;
pub mod labels;
pub mod node;
#[cfg(feature = "pairing")]
pub mod pairing;
pub mod profile;
pub mod ratchet;
pub mod rekey;
pub mod resync;
pub mod session;
pub mod skipped;

#[cfg(kani)]
mod kani_proofs;

pub use audit::{Audit, AuditEvent, NoAudit};
pub use braid::{kdf_ok, Authenticator};
pub use caps::{Capabilities, CapsFailure, CapsState, CapsView, Limits, Statement};
pub use chain::{EntryRef, RecvChain, SendChain};
pub use combine::{combine, Component};
pub use error::{CoreError, FailureId, HaltCause, RuledFailure};
pub use fastlink::{fast_link_record, next_fast_link, split_fast_link, FAST_LINK_BATCH};
pub use frame::{
    open_frame, seal_frame, source_fits, Entry, FrameType, Plain, ResyncFields, MAX_CANDIDATES,
};
pub use labels::{
    all as all_labels, LABEL_CHAIN_I2R, LABEL_CHAIN_NEXT, LABEL_CHAIN_R2I, LABEL_MSG,
};
pub use profile::{Profile, FAST_LINK, MESHCORE, MESHTASTIC, RETICULUM};
pub use ratchet::{epoch_keys, step, AbsorbQueue, EpochKeys, RatchetState};
pub use resync::{block_to_announce, resync_entry, ReplyLimiter, ResyncRule};
pub use session::{
    Body, Diagnostics, FullSeed, Notice, Released, Session, SessionSeed, SessionView, ShowError,
};
pub use skipped::Skipped;

/// Device fingerprint, 32 bytes (§5).
pub type Fingerprint = [u8; 32];

/// Pairing role (§6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    I,
    R,
}

/// Direction of a chain (§1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    I2R,
    R2I,
}
