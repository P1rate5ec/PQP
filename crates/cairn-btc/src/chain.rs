//! B0-U3: block headers checked by proof of work, a bounded regtest header
//! chain, and merkle branches.
//!
//! Rules copied from Bitcoin Core at commit
//! `1ea904d983f8841c28cb8240c576e46ac2efe529` (fetched 2026-11-30):
//! `src/pow.cpp` (SHA-256
//! `cad89cf4d7b99f3f6d3e93393febe523133320a5f4e92a61c8179bb5ac526a8a`:
//! `DeriveTarget`, `CheckProofOfWorkImpl`, `GetNextWorkRequired`),
//! `src/arith_uint256.cpp` (SHA-256
//! `0bf5e52d78e6454c566b46675903d0980e7905b4c03f91cabb1be110ad9818f5`:
//! `SetCompact`), `src/consensus/merkle.cpp` (SHA-256
//! `abf9241785afd4b08735fde46ce9cabde9140331e061ed7e4ea74eb7f14b0af4`:
//! `ComputeMerkleRoot`, the duplicate-last-node rule and CVE-2012-2459), and
//! `src/kernel/chainparams.cpp` (SHA-256
//! `cfadf1478377c32625280520655b598674e6d487f08d7f7a80ac69252104b5e1`:
//! class `CRegTestParams`). `GetBlockProof` (work of a header) follows
//! `src/chain.cpp`'s formula `(~target / (target + 1)) + 1`, checked here
//! against an independent python3.11 computation.
//!
//! **Regtest proof of work has no security value**
//! ([`ChainParams::work_is_security`] is false): its target is half the hash
//! space. Mainnet parameters are not in this crate. Not implemented (B0):
//! the median-time-past and future-time rules on header timestamps.

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::codec::MAX_BRANCH;
use crate::hash::{sha256d, sha256d_parts, Hash32};
use crate::tx::Transaction;

/// A 256-bit unsigned integer (targets and chain work), least significant
/// limb first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct U256(pub [u64; 4]);

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const MAX: U256 = U256([u64::MAX; 4]);

    pub fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }

    /// From 32 big-endian bytes.
    pub fn from_be_bytes(b: &[u8; 32]) -> U256 {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            let at = 24 - 8 * i;
            *limb = u64::from_be_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
        }
        U256(l)
    }

    /// From 32 little-endian bytes (a hash read as a number, as Core's
    /// `UintToArith256` does).
    pub fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            *limb = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap_or([0; 8]));
        }
        U256(l)
    }

    fn overflowing_add(self, o: U256) -> (U256, bool) {
        let mut r = [0u64; 4];
        let mut carry = false;
        for (i, limb) in r.iter_mut().enumerate() {
            let (s1, c1) = self.0[i].overflowing_add(o.0[i]);
            let (s2, c2) = s1.overflowing_add(u64::from(carry));
            *limb = s2;
            carry = c1 || c2;
        }
        (U256(r), carry)
    }

    pub fn saturating_add(self, o: U256) -> U256 {
        match self.overflowing_add(o) {
            (r, false) => r,
            (_, true) => U256::MAX,
        }
    }

    fn wrapping_sub(self, o: U256) -> U256 {
        let mut r = [0u64; 4];
        let mut borrow = false;
        for (i, limb) in r.iter_mut().enumerate() {
            let (d1, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
            *limb = d2;
            borrow = b1 || b2;
        }
        U256(r)
    }

    fn not(self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    /// Shift left by one; returns the bit shifted out.
    fn shl1(&mut self) -> bool {
        let out = self.0[3] >> 63 == 1;
        for i in (1..4).rev() {
            self.0[i] = (self.0[i] << 1) | (self.0[i - 1] >> 63);
        }
        self.0[0] <<= 1;
        out
    }

    /// Shift left by `n` bits (bits shifted out are lost).
    fn shl(mut self, n: u32) -> U256 {
        for _ in 0..n.min(256) {
            self.shl1();
        }
        self
    }

    /// Long division; `d` zero gives zero.
    fn div(self, d: U256) -> U256 {
        if d == U256::ZERO {
            return U256::ZERO;
        }
        let mut q = U256::ZERO;
        let mut r = U256::ZERO;
        for i in (0..256).rev() {
            let carry = r.shl1();
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if carry || r >= d {
                r = r.wrapping_sub(d);
                q.0[i / 64] |= 1 << (i % 64);
            }
        }
        q
    }
}

/// An 80-byte block header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub prev: Hash32,
    pub merkle_root: Hash32,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap_or([0; 4]))
}

impl Header {
    pub fn parse(b: &[u8; 80]) -> Header {
        let mut prev = [0u8; 32];
        prev.copy_from_slice(&b[4..36]);
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&b[36..68]);
        Header {
            version: le32(&b[0..4]),
            prev,
            merkle_root,
            time: le32(&b[68..72]),
            bits: le32(&b[72..76]),
            nonce: le32(&b[76..80]),
        }
    }

    pub fn encode(&self) -> [u8; 80] {
        let mut b = [0u8; 80];
        b[0..4].copy_from_slice(&self.version.to_le_bytes());
        b[4..36].copy_from_slice(&self.prev);
        b[36..68].copy_from_slice(&self.merkle_root);
        b[68..72].copy_from_slice(&self.time.to_le_bytes());
        b[72..76].copy_from_slice(&self.bits.to_le_bytes());
        b[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        b
    }

    /// Double SHA-256 of the 80 bytes (internal byte order).
    pub fn hash(&self) -> Hash32 {
        sha256d(&self.encode())
    }
}

/// The target `bits` encodes, or None when Bitcoin Core's `DeriveTarget`
/// would refuse it (negative, zero, overflow, above `pow_limit`).
pub fn target_from_compact(bits: u32, pow_limit: &U256) -> Option<U256> {
    let size = bits >> 24;
    let mut word = bits & 0x007f_ffff;
    let target = if size <= 3 {
        word >>= 8 * (3 - size);
        U256::from_u64(u64::from(word))
    } else {
        U256::from_u64(u64::from(word)).shl(8 * (size - 3))
    };
    let negative = word != 0 && bits & 0x0080_0000 != 0;
    let overflow =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    if negative || overflow || target == U256::ZERO || target > *pow_limit {
        return None;
    }
    Some(target)
}

/// Whether the header's hash is at most its own target (Core's
/// `CheckProofOfWorkImpl`).
pub fn check_pow(h: &Header, pow_limit: &U256) -> bool {
    match target_from_compact(h.bits, pow_limit) {
        Some(t) => U256::from_le_bytes(&h.hash()) <= t,
        None => false,
    }
}

/// Work of one header with these bits: `(~target / (target + 1)) + 1`;
/// zero for bits that do not decode.
pub fn header_work(bits: u32) -> U256 {
    match target_from_compact(bits, &U256::MAX) {
        Some(t) => {
            let (d, _) = t.overflowing_add(U256::from_u64(1));
            t.not().div(d).saturating_add(U256::from_u64(1))
        }
        None => U256::ZERO,
    }
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    }
}

/// 64 hex digits to 32 bytes, in the order written.
const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// 64 hex digits in Bitcoin's display order to internal order.
const fn hex32_display(s: &str) -> [u8; 32] {
    let d = hex32(s);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = d[31 - i];
        i += 1;
    }
    out
}

// Copied from `CRegTestParams` (chainparams.cpp, commit and SHA-256 above):
// `CreateGenesisBlock(1296688602, 2, 0x207fffff, 1, 50 * COIN)`, the asserted
// merkle root and genesis hash, and `consensus.powLimit`.
const REGTEST_GENESIS_TIME: u32 = 1296688602;
const REGTEST_GENESIS_NONCE: u32 = 2;
const REGTEST_GENESIS_BITS: u32 = 0x207fffff;
const REGTEST_GENESIS_VERSION: u32 = 1;
const REGTEST_GENESIS_MERKLE: [u8; 32] =
    hex32_display("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
/// The regtest genesis hash (internal order); a gateway refuses to start
/// unless its node reports it.
pub const REGTEST_GENESIS_HASH: [u8; 32] =
    hex32_display("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
const REGTEST_POW_LIMIT: [u8; 32] =
    hex32("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

/// Chain parameters. Only regtest exists in this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub pow_limit: U256,
    /// Regtest has `fPowNoRetargeting` and `fPowAllowMinDifficultyBlocks`
    /// set and its genesis at the limit, so `GetNextWorkRequired` gives the
    /// genesis bits to every header.
    pub required_bits: u32,
    pub genesis: [u8; 80],
}

impl ChainParams {
    pub fn regtest() -> ChainParams {
        let genesis = Header {
            version: REGTEST_GENESIS_VERSION,
            prev: [0u8; 32],
            merkle_root: REGTEST_GENESIS_MERKLE,
            time: REGTEST_GENESIS_TIME,
            bits: REGTEST_GENESIS_BITS,
            nonce: REGTEST_GENESIS_NONCE,
        };
        ChainParams {
            pow_limit: U256::from_be_bytes(&REGTEST_POW_LIMIT),
            required_bits: REGTEST_GENESIS_BITS,
            genesis: genesis.encode(),
        }
    }

    pub fn genesis_hash(&self) -> Hash32 {
        sha256d(&self.genesis)
    }

    /// Whether proof of work on this chain has any security value. Always
    /// false: the only chain here is regtest.
    pub fn work_is_security(&self) -> bool {
        false
    }
}

/// Grind the nonce (from its current value) until the header meets its own
/// target. False if no nonce does.
pub fn mine(h: &mut Header, params: &ChainParams) -> bool {
    loop {
        if check_pow(h, &params.pow_limit) {
            return true;
        }
        if h.nonce == u32::MAX {
            return false;
        }
        h.nonce += 1;
    }
}

/// Why headers or a query were refused. A refused batch changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    Empty,
    /// The first header's parent is not held.
    Unlinked,
    /// A header's parent is not the header before it.
    BadLink,
    Pow,
    /// Bits other than the chain's.
    Bits,
    /// The branch has no more work than the chain held.
    LessWork,
    /// The chain held has less than the configured minimum work.
    BelowMinimumWork,
    NotInChain,
    /// A capacity of zero.
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MerkleError {
    Mismatch,
    /// The proved node is the right child of an equal pair: the duplicate
    /// of the last node, not a transaction (CVE-2012-2459).
    DuplicateNode,
    /// Position not below 2^branch length.
    Position,
    TooDeep,
    /// A transaction of 64 bytes without witness could be an inner node.
    SixtyFourByteTx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    Chain(ChainError),
    Merkle(MerkleError),
}

/// Result of an accepted batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub tip_height: u32,
    /// Whether headers held were replaced.
    pub reorg: bool,
}

fn next_level(level: &[Hash32]) -> Vec<Hash32> {
    level
        .chunks(2)
        .map(|p| {
            let right = p.get(1).unwrap_or(&p[0]);
            sha256d_parts(&[&p[0], right])
        })
        .collect()
}

/// Merkle root of the txids (Core's `ComputeMerkleRoot`); None when empty.
pub fn merkle_root(txids: &[Hash32]) -> Option<Hash32> {
    let mut level = txids.to_vec();
    if level.is_empty() {
        return None;
    }
    while level.len() > 1 {
        level = next_level(&level);
    }
    Some(level[0])
}

/// The sibling hashes, leaf level first, proving `txids[index]`.
pub fn merkle_branch(txids: &[Hash32], index: usize) -> Option<Vec<Hash32>> {
    if index >= txids.len() {
        return None;
    }
    let mut level = txids.to_vec();
    let mut i = index;
    let mut out = Vec::new();
    while level.len() > 1 {
        out.push(*level.get(i ^ 1).unwrap_or(&level[i]));
        level = next_level(&level);
        i >>= 1;
    }
    Some(out)
}

/// Fold a branch from a leaf. Refuses a right child equal to its sibling.
pub fn root_from_branch(
    leaf: Hash32,
    branch: &[Hash32],
    position: u32,
) -> Result<Hash32, MerkleError> {
    if branch.len() > MAX_BRANCH {
        return Err(MerkleError::TooDeep);
    }
    if u64::from(position) >= 1u64 << branch.len() {
        return Err(MerkleError::Position);
    }
    let mut h = leaf;
    for (level, sib) in branch.iter().enumerate() {
        if (position >> level) & 1 == 1 {
            if *sib == h {
                return Err(MerkleError::DuplicateNode);
            }
            h = sha256d_parts(&[sib, &h]);
        } else {
            h = sha256d_parts(&[&h, sib]);
        }
    }
    Ok(h)
}

/// Check that `tx` is at `position` under `merkle_root`.
pub fn verify_tx_in_block(
    tx: &Transaction,
    branch: &[Hash32],
    position: u32,
    merkle_root: &Hash32,
) -> Result<(), MerkleError> {
    if tx.base_size() == 64 {
        return Err(MerkleError::SixtyFourByteTx);
    }
    if root_from_branch(tx.txid(), branch, position)? != *merkle_root {
        return Err(MerkleError::Mismatch);
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct Entry {
    header: Header,
    hash: Hash32,
    /// Work from the checkpoint to this header, both included.
    work: U256,
}

/// A bounded header chain from a checkpoint: the best chain seen, by work.
/// When it holds more than `cap` headers the oldest are dropped.
#[derive(Clone, Debug)]
pub struct HeaderChain {
    params: ChainParams,
    base_height: u32,
    entries: Vec<Entry>,
    min_work: U256,
    cap: usize,
}

impl HeaderChain {
    /// Start from a checkpoint header, trusted as given, at
    /// `checkpoint_height`. Queries are refused while the chain's work is
    /// below `min_work`.
    pub fn new(
        params: ChainParams,
        checkpoint_height: u32,
        checkpoint: [u8; 80],
        min_work: U256,
        cap: usize,
    ) -> Result<HeaderChain, ChainError> {
        if cap == 0 {
            return Err(ChainError::Capacity);
        }
        let header = Header::parse(&checkpoint);
        if header.bits != params.required_bits {
            return Err(ChainError::Bits);
        }
        if !check_pow(&header, &params.pow_limit) {
            return Err(ChainError::Pow);
        }
        let entry = Entry {
            header,
            hash: header.hash(),
            work: header_work(header.bits),
        };
        Ok(HeaderChain {
            params,
            base_height: checkpoint_height,
            entries: alloc::vec![entry],
            min_work,
            cap,
        })
    }

    /// A regtest chain from its genesis.
    pub fn regtest(min_work: U256, cap: usize) -> Result<HeaderChain, ChainError> {
        let p = ChainParams::regtest();
        let g = p.genesis;
        HeaderChain::new(p, 0, g, min_work, cap)
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    fn tip(&self) -> &Entry {
        // Never empty: built with one entry, truncated to at least the fork
        // entry, pruned to `cap` >= 1.
        &self.entries[self.entries.len() - 1]
    }

    /// Accept a batch of headers whose first header's parent is held. The
    /// batch replaces the headers after that parent only if the result has
    /// more work than the chain held. A refused batch changes nothing.
    pub fn accept(&mut self, headers: &[[u8; 80]]) -> Result<Accepted, ChainError> {
        let parsed: Vec<Header> = headers.iter().map(Header::parse).collect();
        let first = parsed.first().ok_or(ChainError::Empty)?;
        let mut idx = self
            .entries
            .iter()
            .position(|e| e.hash == first.prev)
            .ok_or(ChainError::Unlinked)?;
        // Skip headers already held after the parent.
        let mut i = 0;
        while i < parsed.len()
            && idx + 1 < self.entries.len()
            && self.entries[idx + 1].hash == parsed[i].hash()
        {
            i += 1;
            idx += 1;
        }
        if i == parsed.len() {
            return Ok(Accepted {
                tip_height: self.tip_height(),
                reorg: false,
            });
        }
        let mut prev = self.entries[idx].hash;
        let mut work = self.entries[idx].work;
        let mut new = Vec::new();
        for h in &parsed[i..] {
            if h.prev != prev {
                return Err(ChainError::BadLink);
            }
            if h.bits != self.params.required_bits {
                return Err(ChainError::Bits);
            }
            if !check_pow(h, &self.params.pow_limit) {
                return Err(ChainError::Pow);
            }
            work = work.saturating_add(header_work(h.bits));
            prev = h.hash();
            new.push(Entry {
                header: *h,
                hash: prev,
                work,
            });
        }
        if work <= self.tip().work {
            return Err(ChainError::LessWork);
        }
        let reorg = idx + 1 < self.entries.len();
        self.entries.truncate(idx + 1);
        self.entries.extend(new);
        if self.entries.len() > self.cap {
            let drop = self.entries.len() - self.cap;
            self.entries.drain(..drop);
            self.base_height = self.base_height.saturating_add(drop as u32);
        }
        Ok(Accepted {
            tip_height: self.tip_height(),
            reorg,
        })
    }

    pub fn tip_height(&self) -> u32 {
        self.base_height
            .saturating_add((self.entries.len() - 1) as u32)
    }

    pub fn tip_hash(&self) -> Hash32 {
        self.tip().hash
    }

    /// Height of the oldest header held.
    pub fn base_height(&self) -> u32 {
        self.base_height
    }

    /// Work from the checkpoint to the tip.
    pub fn total_work(&self) -> U256 {
        self.tip().work
    }

    pub fn header_at(&self, height: u32) -> Option<Header> {
        let k = height.checked_sub(self.base_height)? as usize;
        self.entries.get(k).map(|e| e.header)
    }

    pub fn height_of(&self, hash: &Hash32) -> Option<u32> {
        let k = self.entries.iter().position(|e| e.hash == *hash)?;
        Some(self.base_height.saturating_add(k as u32))
    }

    fn usable(&self) -> Result<(), ChainError> {
        if self.total_work() < self.min_work {
            return Err(ChainError::BelowMinimumWork);
        }
        Ok(())
    }

    /// Depth of a held header: 1 for the tip.
    pub fn depth_of(&self, hash: &Hash32) -> Result<u32, ChainError> {
        self.usable()?;
        let h = self.height_of(hash).ok_or(ChainError::NotInChain)?;
        Ok(self.tip_height() - h + 1)
    }

    /// Check that `tx` is in the block held at `block_height`; returns that
    /// block's hash and depth.
    pub fn prove(
        &self,
        tx: &Transaction,
        block_height: u32,
        branch: &[Hash32],
        position: u32,
    ) -> Result<(Hash32, u32), ProofError> {
        self.usable().map_err(ProofError::Chain)?;
        let header = self
            .header_at(block_height)
            .ok_or(ProofError::Chain(ChainError::NotInChain))?;
        verify_tx_in_block(tx, branch, position, &header.merkle_root)
            .map_err(ProofError::Merkle)?;
        Ok((header.hash(), self.tip_height() - block_height + 1))
    }
}
