//! B0-U3: block headers checked by proof of work, a bounded regtest header
//! chain, and merkle branches. (Red stub: every check refuses.)

use alloc::vec::Vec;

use crate::hash::Hash32;
use crate::tx::Transaction;

/// A 256-bit unsigned integer (targets and chain work).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const MAX: U256 = U256([u64::MAX; 4]);
    pub fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }
    pub fn from_be_bytes(_b: &[u8; 32]) -> U256 {
        U256::ZERO
    }
    pub fn from_le_bytes(_b: &[u8; 32]) -> U256 {
        U256::ZERO
    }
    pub fn saturating_add(self, _o: U256) -> U256 {
        self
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

impl Header {
    pub fn parse(_b: &[u8; 80]) -> Header {
        Header { version: 0, prev: [0; 32], merkle_root: [0; 32], time: 0, bits: 0, nonce: 0 }
    }
    pub fn encode(&self) -> [u8; 80] {
        [0; 80]
    }
    pub fn hash(&self) -> Hash32 {
        [0; 32]
    }
}

/// The target `bits` encodes, or None when Bitcoin Core's `DeriveTarget`
/// would refuse it (negative, zero, overflow, above `pow_limit`).
pub fn target_from_compact(_bits: u32, _pow_limit: &U256) -> Option<U256> {
    None
}

/// Whether the header's hash is at most its own target.
pub fn check_pow(_h: &Header, _pow_limit: &U256) -> bool {
    false
}

/// Work of one header with these bits (Core's `GetBlockProof`).
pub fn header_work(_bits: u32) -> U256 {
    U256::ZERO
}

/// Chain parameters. Only regtest exists in this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub pow_limit: U256,
    pub required_bits: u32,
    pub genesis: [u8; 80],
}

impl ChainParams {
    pub fn regtest() -> ChainParams {
        ChainParams { pow_limit: U256::ZERO, required_bits: 0, genesis: [0; 80] }
    }
    pub fn genesis_hash(&self) -> Hash32 {
        [0; 32]
    }
    /// Whether proof of work on this chain has any security value.
    pub fn work_is_security(&self) -> bool {
        true
    }
}

/// Grind the nonce until the header meets its target. False if no nonce does.
pub fn mine(_h: &mut Header, _params: &ChainParams) -> bool {
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    Empty,
    Unlinked,
    BadLink,
    Pow,
    Bits,
    LessWork,
    BelowMinimumWork,
    NotInChain,
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MerkleError {
    Mismatch,
    DuplicateNode,
    Position,
    TooDeep,
    SixtyFourByteTx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    Chain(ChainError),
    Merkle(MerkleError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub tip_height: u32,
    pub reorg: bool,
}

pub fn merkle_root(_txids: &[Hash32]) -> Option<Hash32> {
    None
}
pub fn merkle_branch(_txids: &[Hash32], _index: usize) -> Option<Vec<Hash32>> {
    None
}
pub fn root_from_branch(_leaf: Hash32, _branch: &[Hash32], _position: u32) -> Result<Hash32, MerkleError> {
    Err(MerkleError::Mismatch)
}
pub fn verify_tx_in_block(
    _tx: &Transaction,
    _branch: &[Hash32],
    _position: u32,
    _merkle_root: &Hash32,
) -> Result<(), MerkleError> {
    Err(MerkleError::Mismatch)
}

/// A bounded header chain from a checkpoint.
#[derive(Clone, Debug)]
pub struct HeaderChain {
    params: ChainParams,
}

impl HeaderChain {
    pub fn new(
        params: ChainParams,
        _checkpoint_height: u32,
        _checkpoint: [u8; 80],
        _min_work: U256,
        _cap: usize,
    ) -> Result<HeaderChain, ChainError> {
        let _ = params;
        Err(ChainError::Pow)
    }
    pub fn regtest(min_work: U256, cap: usize) -> Result<HeaderChain, ChainError> {
        let p = ChainParams::regtest();
        let g = p.genesis;
        HeaderChain::new(p, 0, g, min_work, cap)
    }
    pub fn params(&self) -> &ChainParams {
        &self.params
    }
    pub fn accept(&mut self, _headers: &[[u8; 80]]) -> Result<Accepted, ChainError> {
        Err(ChainError::Empty)
    }
    pub fn tip_height(&self) -> u32 {
        0
    }
    pub fn tip_hash(&self) -> Hash32 {
        [0; 32]
    }
    pub fn base_height(&self) -> u32 {
        0
    }
    pub fn total_work(&self) -> U256 {
        U256::ZERO
    }
    pub fn header_at(&self, _height: u32) -> Option<Header> {
        None
    }
    pub fn height_of(&self, _hash: &Hash32) -> Option<u32> {
        None
    }
    pub fn depth_of(&self, _hash: &Hash32) -> Result<u32, ChainError> {
        Err(ChainError::NotInChain)
    }
    pub fn prove(
        &self,
        _tx: &Transaction,
        _block_height: u32,
        _branch: &[Hash32],
        _position: u32,
    ) -> Result<(Hash32, u32), ProofError> {
        Err(ProofError::Chain(ChainError::NotInChain))
    }
}
