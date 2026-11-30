#![no_std]
#![forbid(unsafe_code)]
//! The gateway's application logic for offline bitcoin over Cairn (unit
//! B0-U5 of `docs/superpowers/plans/2026-11-30-offline-bitcoin.md`), behind
//! a [`ChainBackend`] trait, with an in-memory [`mock::MockChain`].
//!
//! **AI-written, unreviewed, regtest only.** No daemon, no network, no
//! session: messages arrive as bytes from an in-process caller. The gateway
//! refuses to start unless its backend reports chain `regtest` and the
//! regtest genesis hash, and answers nothing for any other network.

extern crate alloc;

pub mod mock;

use alloc::vec::Vec;

use cairn_btc::codec::{CodecError, Message};
use cairn_btc::hash::Hash32;
use cairn_btc::tx::{OutPoint, Transaction};

/// What a backend did with a submitted transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    Accepted,
    AlreadyKnown,
    /// It spends an outpoint another transaction (in the mempool, with a fee
    /// it does not beat, or in a block) already spends.
    Conflict,
    RefusedInvalid,
    RefusedFeerate,
}

/// A merkle proof of a transaction in the backend's best chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inclusion {
    pub height: u32,
    pub branch: Vec<Hash32>,
    pub position: u32,
    pub raw: Vec<u8>,
}

/// What the backend knows about a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Included(Inclusion),
    Pending,
    Unknown,
    /// Replaced, or made invalid, by a conflicting transaction: its bytes,
    /// and its proof when it is in a block.
    Replaced { by: Vec<u8>, mined: Option<Inclusion> },
}

/// The gateway's view of its own node (a `bitcoind` later; a mock in B0).
pub trait ChainBackend {
    /// The node's chain name (`getblockchaininfo` "chain" in Bitcoin Core).
    fn chain_name(&self) -> &str;
    fn genesis_hash(&self) -> Hash32;
    fn submit(&mut self, tx: &Transaction, raw: &[u8]) -> SubmitOutcome;
    fn tip(&self) -> (u32, Hash32);
    fn header_at(&self, height: u32) -> Option<[u8; 80]>;
    fn lookup(&self, txid: &Hash32) -> Lookup;
    /// The transaction that created `outpoint`.
    fn funding(&self, outpoint: &OutPoint) -> Lookup;
    /// sat/kvB.
    fn mempool_min_feerate(&self) -> u32;
}

/// Gateway limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayConfig {
    /// Requests per peer per window.
    pub per_peer_limit: u32,
    /// Window length, in the caller's clock units.
    pub window: u64,
    /// Peers tracked at once; a new peer beyond it is refused.
    pub max_peers: usize,
    /// Txids remembered for deduplication (oldest forgotten first).
    pub max_seen: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayError {
    /// The backend is not a regtest node with the regtest genesis.
    NotRegtest,
    Config,
    Decode(CodecError),
    /// A network this gateway does not serve, on a kind with no refusal
    /// outcome.
    Network,
    /// A kind a gateway does not answer.
    UnexpectedKind,
    RateLimited,
    PeerTableFull,
}

/// The gateway.
pub struct Gateway<B: ChainBackend> {
    backend: B,
}

impl<B: ChainBackend> Gateway<B> {
    pub fn new(backend: B, _config: GatewayConfig) -> Result<Gateway<B>, GatewayError> {
        let _ = backend;
        Err(GatewayError::NotRegtest)
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// One message from `peer` at `now`; the reply to send back, if any.
    pub fn on_message(&mut self, _peer: u64, _now: u64, _bytes: &[u8]) -> Result<Vec<u8>, GatewayError> {
        let _ = Message::decode;
        Err(GatewayError::UnexpectedKind)
    }
}
