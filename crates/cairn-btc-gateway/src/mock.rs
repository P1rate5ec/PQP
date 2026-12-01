//! An in-memory regtest chain for tests: mines blocks, keeps a mempool with
//! first-seen and full replace-by-fee (a replacement must pay more fee than
//! everything it evicts; BIP-125's other rules are not modelled), and reports
//! conflicts, including a submitted transaction whose input a mined block
//! already spends. It checks no signature and no script.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use cairn_btc::chain::{
    merkle_branch, merkle_root, mine, ChainParams, Header, REGTEST_GENESIS_HASH,
};
use cairn_btc::hash::Hash32;
use cairn_btc::tx::{OutPoint, Transaction};

use crate::{ChainBackend, Inclusion, Lookup, SubmitOutcome};

struct Block {
    header: [u8; 80],
    /// Coinbase id placeholder first, then the transactions.
    txids: Vec<Hash32>,
    txs: Vec<(Transaction, Vec<u8>)>,
}

pub struct MockChain {
    name: &'static str,
    genesis: Hash32,
    params: ChainParams,
    blocks: Vec<Block>,
    mempool: Vec<(Transaction, Vec<u8>, u64)>,
    utxo: BTreeMap<OutPoint, u64>,
    /// Outpoints spent in a block, by which txid.
    spent: BTreeMap<OutPoint, Hash32>,
    /// Evicted txid to the txid that evicted it.
    replaced: BTreeMap<Hash32, Hash32>,
    submissions: usize,
    counter: u32,
    min_feerate: u32,
}

impl MockChain {
    /// A regtest chain at its genesis, mempool minimum 1000 sat/kvB.
    pub fn regtest() -> MockChain {
        MockChain::with_identity("regtest", REGTEST_GENESIS_HASH)
    }

    /// A chain that reports another name or genesis (to test the start check).
    pub fn with_identity(name: &'static str, genesis: Hash32) -> MockChain {
        let params = ChainParams::regtest();
        let g = Block {
            header: params.genesis,
            txids: vec![],
            txs: vec![],
        };
        MockChain {
            name,
            genesis,
            params,
            blocks: vec![g],
            mempool: vec![],
            utxo: BTreeMap::new(),
            spent: BTreeMap::new(),
            replaced: BTreeMap::new(),
            submissions: 0,
            counter: 0,
            min_feerate: 1_000,
        }
    }

    /// Calls to `submit` so far.
    pub fn submissions(&self) -> usize {
        self.submissions
    }

    /// Mine a block holding a new coinbase-like transaction that pays
    /// `amounts` to `script`; returns its bytes.
    pub fn fund(&mut self, script: &[u8], amounts: &[u64]) -> Vec<u8> {
        self.counter += 1;
        let mut raw = 2u32.to_le_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(5);
        raw.push(4);
        raw.extend_from_slice(&self.counter.to_le_bytes());
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(amounts.len() as u8);
        for a in amounts {
            raw.extend_from_slice(&a.to_le_bytes());
            raw.push(script.len() as u8);
            raw.extend_from_slice(script);
        }
        raw.extend_from_slice(&[0; 4]);
        // The bytes above always parse; if they did not, nothing is mined.
        if let Ok(tx) = Transaction::parse(&raw) {
            self.mine_with(vec![(tx, raw.clone())]);
        }
        raw
    }

    /// Mine a block with the mempool's transactions; returns its height.
    pub fn mine(&mut self) -> u32 {
        let txs: Vec<(Transaction, Vec<u8>)> =
            self.mempool.drain(..).map(|(t, r, _)| (t, r)).collect();
        self.mine_with(txs)
    }

    /// Mine a block holding `raw` (sent to a miner by another path) and the
    /// mempool transactions that do not conflict with it. None (nothing
    /// mined) when `raw` does not parse.
    pub fn mine_external(&mut self, raw: &[u8]) -> Option<u32> {
        let tx = Transaction::parse(raw).ok()?;
        let mut txs = vec![(tx.clone(), raw.to_vec())];
        for (t, r, _) in core::mem::take(&mut self.mempool) {
            if t.conflicts_with(&tx) {
                self.replaced.insert(t.txid(), tx.txid());
            } else {
                txs.push((t, r));
            }
        }
        Some(self.mine_with(txs))
    }

    fn mine_with(&mut self, txs: Vec<(Transaction, Vec<u8>)>) -> u32 {
        self.counter += 1;
        let mut txids = vec![crate::sha256d_u32(self.counter)];
        for (t, _) in &txs {
            for i in &t.inputs {
                self.utxo.remove(&i.prevout);
                if !t.is_coinbase() {
                    self.spent.insert(i.prevout, t.txid());
                }
            }
            for (v, o) in t.outputs.iter().enumerate() {
                self.utxo.insert(
                    OutPoint {
                        txid: t.txid(),
                        vout: v as u32,
                    },
                    o.value,
                );
            }
            txids.push(t.txid());
        }
        let prev = self
            .blocks
            .last()
            .map(|b| Header::parse(&b.header).hash())
            .unwrap_or([0; 32]);
        let mut h = Header {
            version: 0x2000_0000,
            prev,
            merkle_root: merkle_root(&txids).unwrap_or([0; 32]),
            time: 1_296_688_602 + 600 * self.blocks.len() as u32,
            bits: self.params.required_bits,
            nonce: 0,
        };
        // Regtest's target is half the hash space: a nonce is found at once;
        // if every nonce failed, the next second is tried.
        while !mine(&mut h, &self.params) {
            h.time = h.time.wrapping_add(1);
            h.nonce = 0;
        }
        self.blocks.push(Block {
            header: h.encode(),
            txids,
            txs,
        });
        (self.blocks.len() - 1) as u32
    }

    fn inclusion(&self, txid: &Hash32) -> Option<Inclusion> {
        for (height, b) in self.blocks.iter().enumerate() {
            if let Some(k) = b.txids.iter().position(|t| t == txid) {
                return Some(Inclusion {
                    height: height as u32,
                    branch: merkle_branch(&b.txids, k)?,
                    position: k as u32,
                    raw: b.txs.get(k.checked_sub(1)?)?.1.clone(),
                });
            }
        }
        None
    }

    fn raw_of(&self, txid: &Hash32) -> Option<Vec<u8>> {
        if let Some(i) = self.inclusion(txid) {
            return Some(i.raw);
        }
        self.mempool
            .iter()
            .find(|(t, _, _)| t.txid() == *txid)
            .map(|(_, r, _)| r.clone())
    }
}

impl ChainBackend for MockChain {
    fn chain_name(&self) -> &str {
        self.name
    }

    fn genesis_hash(&self) -> Hash32 {
        self.genesis
    }

    fn submit(&mut self, tx: &Transaction, raw: &[u8]) -> SubmitOutcome {
        self.submissions += 1;
        let id = tx.txid();
        if self.inclusion(&id).is_some() || self.mempool.iter().any(|(t, _, _)| t.txid() == id) {
            return SubmitOutcome::AlreadyKnown;
        }
        if tx.is_coinbase() {
            return SubmitOutcome::RefusedInvalid;
        }
        // An input a mined block already spends: a conflict, remembered so
        // the next lookup answers with the mined double spend and its proof
        // (B0-U7), as a node with a transaction index could.
        if let Some(by) = tx
            .inputs
            .iter()
            .find_map(|i| self.spent.get(&i.prevout).copied())
        {
            self.replaced.insert(id, by);
            return SubmitOutcome::Conflict;
        }
        let mut sum: u64 = 0;
        for i in &tx.inputs {
            match self.utxo.get(&i.prevout) {
                Some(v) => sum = sum.saturating_add(*v),
                None => return SubmitOutcome::RefusedInvalid,
            }
        }
        let Some(fee) = sum.checked_sub(tx.output_sum()) else {
            return SubmitOutcome::RefusedInvalid;
        };
        if u128::from(fee) * 1000 < u128::from(self.min_feerate) * tx.vsize() as u128 {
            return SubmitOutcome::RefusedFeerate;
        }
        let conflicting: u64 = self
            .mempool
            .iter()
            .filter(|(t, _, _)| t.conflicts_with(tx))
            .map(|(_, _, f)| *f)
            .sum();
        let any_conflict = self.mempool.iter().any(|(t, _, _)| t.conflicts_with(tx));
        if any_conflict {
            if fee <= conflicting {
                return SubmitOutcome::Conflict;
            }
            let mut kept = Vec::new();
            for entry in core::mem::take(&mut self.mempool) {
                if entry.0.conflicts_with(tx) {
                    self.replaced.insert(entry.0.txid(), id);
                } else {
                    kept.push(entry);
                }
            }
            self.mempool = kept;
        }
        self.mempool.push((tx.clone(), raw.to_vec(), fee));
        SubmitOutcome::Accepted
    }

    fn tip(&self) -> (u32, Hash32) {
        let h = self
            .blocks
            .last()
            .map(|b| Header::parse(&b.header).hash())
            .unwrap_or([0; 32]);
        ((self.blocks.len() - 1) as u32, h)
    }

    fn header_at(&self, height: u32) -> Option<[u8; 80]> {
        self.blocks.get(height as usize).map(|b| b.header)
    }

    fn lookup(&self, txid: &Hash32) -> Lookup {
        if let Some(i) = self.inclusion(txid) {
            return Lookup::Included(i);
        }
        if self.mempool.iter().any(|(t, _, _)| t.txid() == *txid) {
            return Lookup::Pending;
        }
        // Follow the replacements to the last one (bounded by their number).
        let mut cur = match self.replaced.get(txid) {
            Some(n) => *n,
            None => return Lookup::Unknown,
        };
        for _ in 0..self.replaced.len() {
            match self.replaced.get(&cur) {
                Some(n) => cur = *n,
                None => break,
            }
        }
        match self.raw_of(&cur) {
            Some(by) => Lookup::Replaced {
                by,
                mined: self.inclusion(&cur),
            },
            None => Lookup::Unknown,
        }
    }

    fn funding(&self, outpoint: &OutPoint) -> Lookup {
        match self.lookup(&outpoint.txid) {
            Lookup::Included(i) => match Transaction::parse(&i.raw) {
                Ok(t) if (outpoint.vout as usize) < t.outputs.len() => Lookup::Included(i),
                _ => Lookup::Unknown,
            },
            Lookup::Pending => Lookup::Pending,
            _ => Lookup::Unknown,
        }
    }

    fn mempool_min_feerate(&self) -> u32 {
        self.min_feerate
    }
}
