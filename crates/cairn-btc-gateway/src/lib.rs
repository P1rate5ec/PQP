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

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use cairn_btc::chain::{Header, REGTEST_GENESIS_HASH};
use cairn_btc::codec::{
    Body, CodecError, Message, Network, ProofOutcome, ProofReply, ProofTarget, RelayOutcome,
    MAX_HEADERS,
};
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
    Replaced {
        by: Vec<u8>,
        mined: Option<Inclusion>,
    },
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
    /// Peers tracked at once. A new peer beyond it takes the slot of a peer
    /// idle in the current window, or is refused when every peer is active.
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

/// Double SHA-256 of a counter: unique placeholder ids for the mock's
/// coinbases.
fn sha256d_u32(n: u32) -> Hash32 {
    cairn_btc::hash::sha256d(&n.to_le_bytes())
}

struct PeerSlot {
    peer: u64,
    window: u64,
    count: u32,
}

/// The gateway.
pub struct Gateway<B: ChainBackend> {
    backend: B,
    config: GatewayConfig,
    /// Txids this gateway submitted and its node took (oldest first).
    seen: VecDeque<Hash32>,
    peers: Vec<PeerSlot>,
}

impl<B: ChainBackend> Gateway<B> {
    /// Refuses to start unless the backend reports chain `regtest` and the
    /// regtest genesis hash (copied from Bitcoin Core, `cairn_btc::chain`).
    pub fn new(backend: B, config: GatewayConfig) -> Result<Gateway<B>, GatewayError> {
        if config.per_peer_limit == 0
            || config.window == 0
            || config.max_peers == 0
            || config.max_seen == 0
        {
            return Err(GatewayError::Config);
        }
        if backend.chain_name() != "regtest" || backend.genesis_hash() != REGTEST_GENESIS_HASH {
            return Err(GatewayError::NotRegtest);
        }
        Ok(Gateway {
            backend,
            config,
            seen: VecDeque::new(),
            peers: Vec::new(),
        })
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Count one request from `peer`; false when over its limit.
    fn admit(&mut self, peer: u64, now: u64) -> Result<bool, GatewayError> {
        let window = now / self.config.window;
        let slot = match self.peers.iter().position(|p| p.peer == peer) {
            Some(k) => &mut self.peers[k],
            None => {
                if self.peers.len() >= self.config.max_peers {
                    // Evict a peer with no request in this window: its count
                    // would reset at its next request anyway, so no limit
                    // is lost. Peers active in this window stay.
                    let idle = self
                        .peers
                        .iter()
                        .position(|p| p.window != window)
                        .ok_or(GatewayError::PeerTableFull)?;
                    self.peers.swap_remove(idle);
                }
                self.peers.push(PeerSlot {
                    peer,
                    window,
                    count: 0,
                });
                let last = self.peers.len() - 1;
                &mut self.peers[last]
            }
        };
        if slot.window != window {
            slot.window = window;
            slot.count = 0;
        }
        if slot.count >= self.config.per_peer_limit {
            return Ok(false);
        }
        slot.count += 1;
        Ok(true)
    }

    fn report(
        &self,
        network: Network,
        id: u64,
        txid: Hash32,
        outcome: RelayOutcome,
    ) -> Result<Vec<u8>, GatewayError> {
        let (tip_height, tip_hash) = self.backend.tip();
        let body = Body::RelayReport {
            txid,
            outcome,
            mempool_min_feerate: self.backend.mempool_min_feerate(),
            tip_height,
            tip_hash,
        };
        Message { network, id, body }
            .encode()
            .map_err(GatewayError::Decode)
    }

    /// One message from `peer` at `now`; the reply to send back. A message
    /// that does not decode, or a kind a gateway does not answer, gets no
    /// reply.
    pub fn on_message(
        &mut self,
        peer: u64,
        now: u64,
        bytes: &[u8],
    ) -> Result<Vec<u8>, GatewayError> {
        let msg = Message::decode(bytes).map_err(GatewayError::Decode)?;
        match msg.body {
            Body::RelayRequest { tx } => {
                if msg.network != Network::Regtest {
                    return self.report(msg.network, msg.id, [0; 32], RelayOutcome::RefusedNetwork);
                }
                if !self.admit(peer, now)? {
                    return self.report(
                        msg.network,
                        msg.id,
                        [0; 32],
                        RelayOutcome::RefusedRateLimited,
                    );
                }
                self.relay(msg.id, &tx)
            }
            Body::ProofRequest {
                target,
                best_height,
                best_hash,
            } => {
                if msg.network != Network::Regtest {
                    return Err(GatewayError::Network);
                }
                if !self.admit(peer, now)? {
                    return Err(GatewayError::RateLimited);
                }
                let lookup = match target {
                    ProofTarget::Txid(t) => self.backend.lookup(&t),
                    ProofTarget::Outpoint { txid, vout } => {
                        self.backend.funding(&OutPoint { txid, vout })
                    }
                };
                let reply = self.proof_reply(lookup, best_height, best_hash);
                Message {
                    network: msg.network,
                    id: msg.id,
                    body: Body::ProofReply(reply),
                }
                .encode()
                .map_err(GatewayError::Decode)
            }
            _ => Err(GatewayError::UnexpectedKind),
        }
    }

    fn relay(&mut self, id: u64, raw: &[u8]) -> Result<Vec<u8>, GatewayError> {
        let tx = match Transaction::parse(raw) {
            Ok(t) => t,
            Err(_) => {
                return self.report(Network::Regtest, id, [0; 32], RelayOutcome::RefusedInvalid)
            }
        };
        let txid = tx.txid();
        if self.seen.contains(&txid) {
            // A copy: never submitted again; the node's current view decides.
            let outcome = match self.backend.lookup(&txid) {
                Lookup::Replaced { .. } => RelayOutcome::Conflict,
                _ => RelayOutcome::AlreadyKnown,
            };
            return self.report(Network::Regtest, id, txid, outcome);
        }
        let outcome = match self.backend.submit(&tx, raw) {
            SubmitOutcome::Accepted => RelayOutcome::Accepted,
            SubmitOutcome::AlreadyKnown => RelayOutcome::AlreadyKnown,
            SubmitOutcome::Conflict => RelayOutcome::Conflict,
            SubmitOutcome::RefusedInvalid => RelayOutcome::RefusedInvalid,
            SubmitOutcome::RefusedFeerate => RelayOutcome::RefusedFeerate,
        };
        if matches!(outcome, RelayOutcome::Accepted | RelayOutcome::AlreadyKnown) {
            if self.seen.len() >= self.config.max_seen {
                self.seen.pop_front();
            }
            self.seen.push_back(txid);
        }
        self.report(Network::Regtest, id, txid, outcome)
    }

    /// Headers from where the requester's best header is on this chain
    /// (height 1 if it is not), at most `MAX_HEADERS`.
    fn headers_for(&self, best_height: u32, best_hash: Hash32) -> (u32, Vec<[u8; 80]>) {
        let on_chain = self
            .backend
            .header_at(best_height)
            .map(|h| Header::parse(&h).hash() == best_hash)
            .unwrap_or(false);
        let start = if on_chain {
            best_height.saturating_add(1)
        } else {
            1
        };
        let (tip, _) = self.backend.tip();
        let mut headers = Vec::new();
        let mut h = start;
        while h <= tip && headers.len() < MAX_HEADERS {
            match self.backend.header_at(h) {
                Some(b) => headers.push(b),
                None => break,
            }
            h += 1;
        }
        if headers.is_empty() {
            (0, headers)
        } else {
            (start, headers)
        }
    }

    fn proof_reply(&self, lookup: Lookup, best_height: u32, best_hash: Hash32) -> ProofReply {
        let empty = |outcome| ProofReply {
            outcome,
            start_height: 0,
            headers: Vec::new(),
            block_height: 0,
            branch: Vec::new(),
            position: 0,
            tx: Vec::new(),
        };
        let with = |outcome, inc: Inclusion| {
            let (start_height, headers) = self.headers_for(best_height, best_hash);
            ProofReply {
                outcome,
                start_height,
                headers,
                block_height: inc.height,
                branch: inc.branch,
                position: inc.position,
                tx: inc.raw,
            }
        };
        match lookup {
            Lookup::Included(inc) if inc.height >= 1 => with(ProofOutcome::Included, inc),
            Lookup::Included(_) | Lookup::Unknown => empty(ProofOutcome::Unknown),
            Lookup::Pending => empty(ProofOutcome::Pending),
            Lookup::Replaced {
                by,
                mined: Some(inc),
            } if inc.height >= 1 => with(ProofOutcome::Conflict, Inclusion { raw: by, ..inc }),
            Lookup::Replaced { by, .. } => ProofReply {
                tx: by,
                ..empty(ProofOutcome::Conflict)
            },
        }
    }
}
