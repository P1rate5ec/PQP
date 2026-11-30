//! An in-memory regtest chain for tests: mines blocks, keeps a mempool with
//! first-seen and full replace-by-fee, reports conflicts. (Red stub.)

use alloc::vec::Vec;

use cairn_btc::hash::Hash32;
use cairn_btc::tx::{OutPoint, Transaction};

use crate::{ChainBackend, Lookup, SubmitOutcome};

pub struct MockChain {
    submissions: usize,
}

impl MockChain {
    /// A regtest chain at its genesis, mempool minimum 1000 sat/kvB.
    pub fn regtest() -> MockChain {
        MockChain { submissions: 0 }
    }
    /// A chain that reports another name or genesis (to test the start check).
    pub fn with_identity(_name: &'static str, _genesis: Hash32) -> MockChain {
        MockChain { submissions: 0 }
    }
    /// Calls to `submit` so far.
    pub fn submissions(&self) -> usize {
        self.submissions
    }
    /// Mine a block holding a new transaction that pays `amounts` to
    /// `script`; returns its bytes.
    pub fn fund(&mut self, _script: &[u8], _amounts: &[u64]) -> Vec<u8> {
        Vec::new()
    }
    /// Mine a block with the mempool's transactions; returns its height.
    pub fn mine(&mut self) -> u32 {
        0
    }
    /// Mine a block holding `raw` (sent to a miner by another path) and the
    /// mempool transactions that do not conflict with it.
    pub fn mine_external(&mut self, _raw: &[u8]) -> u32 {
        0
    }
}

impl ChainBackend for MockChain {
    fn chain_name(&self) -> &str {
        ""
    }
    fn genesis_hash(&self) -> Hash32 {
        [0; 32]
    }
    fn submit(&mut self, _tx: &Transaction, _raw: &[u8]) -> SubmitOutcome {
        self.submissions += 1;
        SubmitOutcome::RefusedInvalid
    }
    fn tip(&self) -> (u32, Hash32) {
        (0, [0; 32])
    }
    fn header_at(&self, _height: u32) -> Option<[u8; 80]> {
        None
    }
    fn lookup(&self, _txid: &Hash32) -> Lookup {
        Lookup::Unknown
    }
    fn funding(&self, _outpoint: &OutPoint) -> Lookup {
        Lookup::Unknown
    }
    fn mempool_min_feerate(&self) -> u32 {
        0
    }
}
