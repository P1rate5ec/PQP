#![no_std]
#![forbid(unsafe_code)]
//! Experimental mailbox client of the Cairn internet slice (plan units S1-U1
//! and S1-REST).
//!
//! **Experimental: do not rely on this for safety.** No link; control messages
//! are built and accepted but not carried by the core; never reviewed by a
//! cryptographer or by a human. The API target is
//! in `stages/02_build/loop/s1/progress.md`.

extern crate alloc;

pub mod cell;
pub mod client;
pub mod control;
pub mod invite;
pub mod layer;
pub mod link;
pub mod transport;
pub mod trust;
pub mod wire;

#[cfg(kani)]
mod kani_proofs;

/// The disposition the node returns for each offered frame (plan unit
/// S1-U1a), re-exported for callers that implement [`CoreSink`].
pub use cairn_core::node::Disposition;
pub use cell::{
    cell_digest, open_cell, recv_verifier, seal_cell, send_verifier, CellKeys, DeriveError,
    OpenError, QueueShape, SealError, CELL_OVERHEAD, MIN_FRAME_LEN,
};
pub use client::{
    put_frame, ClientError, CoreSink, CycleEnd, CycleReport, DeleteCommit, PutError, PutOutcome,
    QueueClient, RecvQueue,
};
pub use link::{
    fetch_relay_key, open_relay_link, relay_key_hash, ByteStream, LinkError, OwnedLink,
    RelayDialer, SecureLink, StreamError,
};
pub use transport::{Transport, TransportError};
/// Re-exported so a host crate can wipe a buffer that carries a capability
/// (the in-process link's log) without a dependency of its own.
pub use zeroize::Zeroize;
