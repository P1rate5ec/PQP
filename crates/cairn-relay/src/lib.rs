#![forbid(unsafe_code)]
//! Experimental self-hosted relay of the Cairn internet slice (plan unit
//! S1-U1). Host only.
//!
//! **Experimental: do not rely on this for safety.** In-memory store, no link;
//! never reviewed by a cryptographer. The API
//! target is in `stages/02_build/loop/s1/progress.md`.

pub mod link;
pub mod net;
pub mod relay;
pub mod server;
pub mod store;

pub use link::{InProcessLink, SharedRelay};
pub use relay::{Budget, IdSource, Policy, Relay, RelayError};
pub use server::{InProcessStream, LinkClose, LinkServer, RelayKey, RequestHandler};
pub use store::{
    Change, CrashPoint, CreateRequest, MemStore, QueueRecord, Store, StoreError, StoredCell,
};
