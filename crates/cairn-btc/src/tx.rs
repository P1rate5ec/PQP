//! B0-U2: finalized transaction check. A strict parser of the BIP-144 and
//! legacy serializations, txid and wtxid, BIP-141 weight, and the payee's
//! check of a PayOffer against its PayRequest.
//!
//! Sources (fetched 2026-11-30, bitcoin/bips commit
//! `fdcd8024595bc1e97db73883e716dbb91627c371`): BIP-141
//! (`bip-0141.mediawiki`, SHA-256
//! `d72409335872a32494f75e7547589abf4b3b23b6beebe6bc6999c7a84b135e2c`:
//! weight, virtual size, txid and wtxid) and BIP-144 (`bip-0144.mediawiki`,
//! SHA-256 `7a8e28a18939bf4523b11170eb7988559db3937bd5f49d0afd210e5cb7d6963b`:
//! marker 0x00, flag 0x01, witness after the outputs).
//!
//! Signatures are not checked here (B0). A transaction that passes is one
//! that claims to pay the request, nothing more.

use alloc::vec::Vec;

use crate::codec::{AckOutcome, PayRequest};
use crate::hash::Hash32;

/// A previous output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

/// One input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prevout: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

/// One output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

/// A parsed transaction with its hashes and sizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
    segwit: bool,
    txid: Hash32,
    wtxid: Hash32,
    base_size: usize,
    total_size: usize,
}

/// Why a serialization was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxError {
    Truncated,
    Trailing,
    /// A compact size not in its shortest form.
    NonCanonical,
    NoInputs,
    NoOutputs,
    /// Marker 0x00 followed by a flag other than 0x01.
    BadFlag,
    /// Witness serialization with every witness empty.
    SuperfluousWitness,
    /// An output above `MAX_MONEY`, or their sum above it.
    Value,
    /// Two inputs spend one outpoint.
    DuplicateInput,
}

impl Transaction {
    /// Parse one whole transaction. Never panics.
    pub fn parse(_bytes: &[u8]) -> Result<Transaction, TxError> {
        Err(TxError::Truncated)
    }

    /// Hash of the serialization without witness (internal byte order).
    pub fn txid(&self) -> Hash32 {
        self.txid
    }

    /// Hash of the full serialization (equals the txid without witness).
    pub fn wtxid(&self) -> Hash32 {
        self.wtxid
    }

    /// Whether the input used the BIP-144 serialization.
    pub fn is_segwit(&self) -> bool {
        self.segwit
    }

    /// Bytes of the serialization without witness.
    pub fn base_size(&self) -> usize {
        self.base_size
    }

    /// Bytes of the full serialization.
    pub fn total_size(&self) -> usize {
        self.total_size
    }

    /// BIP-141 weight: base size × 3 + total size.
    pub fn weight(&self) -> usize {
        0
    }

    /// BIP-141 virtual size: weight / 4, rounded up.
    pub fn vsize(&self) -> usize {
        0
    }

    /// Sum of the output values (within `MAX_MONEY`, checked at parse).
    pub fn output_sum(&self) -> u64 {
        0
    }

    /// Whether this is a coinbase (one input spending the null outpoint).
    pub fn is_coinbase(&self) -> bool {
        false
    }
}

/// The feerate of an offer, when it can be known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feerate {
    /// The input amounts are not known yet (no funding proof): shown as such.
    Unknown,
    /// Satoshis per 1000 virtual bytes, rounded down.
    Known(u64),
}

/// An offer that passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferCheck {
    pub txid: Hash32,
    /// Index of the first output that pays the request in full.
    pub output: usize,
    pub feerate: Feerate,
}

/// Why an offer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferError {
    Malformed(TxError),
    /// Not the BIP-144 serialization.
    NotSegwit,
    /// An input with no witness: its txid can be changed by anyone.
    LegacyInput,
    Coinbase,
    /// No output pays the request's script.
    WrongScript,
    /// Outputs pay the script, none at least the amount.
    Underpaid,
    /// `now` is after the request's expiry.
    Expired,
    FeerateTooLow,
    /// The input amounts given do not fit the transaction (count, sum above
    /// `MAX_MONEY`, or below the outputs).
    InputAmounts,
}

impl OfferError {
    /// The PayAck outcome a payee sends for this refusal.
    pub fn ack(self) -> AckOutcome {
        AckOutcome::Malformed
    }
}

/// The payee's check of an offered transaction against its request.
/// `prevout_amounts`, when known (from funding proofs), are the amounts of
/// the outputs the inputs spend, in input order.
pub fn check_offer(
    _request: &PayRequest,
    _tx: &[u8],
    _now: u32,
    _prevout_amounts: Option<&[u64]>,
) -> Result<OfferCheck, OfferError> {
    Err(OfferError::Malformed(TxError::Truncated))
}
