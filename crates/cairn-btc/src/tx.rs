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

use crate::codec::{AckOutcome, PayRequest, MAX_MONEY};
use crate::hash::{sha256d, sha256d_parts, Hash32};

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
    pub fn parse(bytes: &[u8]) -> Result<Transaction, TxError> {
        let mut r = Reader { b: bytes, at: 0 };
        let version = r.u32()?;
        let segwit = r.peek()? == 0x00;
        if segwit {
            r.take(1)?;
            if r.u8()? != 0x01 {
                return Err(TxError::BadFlag);
            }
        }
        let body_start = r.at;
        let n_in = r.compact()?;
        if n_in == 0 {
            return Err(TxError::NoInputs);
        }
        let mut inputs = Vec::new();
        for _ in 0..n_in {
            let txid = r.array()?;
            let vout = r.u32()?;
            let n = r.compact()?;
            let script_sig = r.take(n)?.to_vec();
            let sequence = r.u32()?;
            inputs.push(TxIn {
                prevout: OutPoint { txid, vout },
                script_sig,
                sequence,
                witness: Vec::new(),
            });
        }
        let n_out = r.compact()?;
        if n_out == 0 {
            return Err(TxError::NoOutputs);
        }
        let mut outputs = Vec::new();
        let mut sum: u64 = 0;
        for _ in 0..n_out {
            let value = r.u64()?;
            if value > MAX_MONEY {
                return Err(TxError::Value);
            }
            sum = sum
                .checked_add(value)
                .filter(|s| *s <= MAX_MONEY)
                .ok_or(TxError::Value)?;
            let n = r.compact()?;
            outputs.push(TxOut {
                value,
                script_pubkey: r.take(n)?.to_vec(),
            });
        }
        let body_end = r.at;
        if segwit {
            let mut any = false;
            for input in inputs.iter_mut() {
                let items = r.compact()?;
                for _ in 0..items {
                    let n = r.compact()?;
                    input.witness.push(r.take(n)?.to_vec());
                }
                any |= items != 0;
            }
            if !any {
                return Err(TxError::SuperfluousWitness);
            }
        }
        let lock_time = r.u32()?;
        if r.at != bytes.len() {
            return Err(TxError::Trailing);
        }
        let mut seen: Vec<OutPoint> = inputs.iter().map(|i| i.prevout).collect();
        seen.sort_unstable();
        if seen.windows(2).any(|w| w[0] == w[1]) {
            return Err(TxError::DuplicateInput);
        }
        let end = bytes.len();
        let body = &bytes[body_start..body_end];
        let txid = sha256d_parts(&[&bytes[..4], body, &bytes[end - 4..]]);
        let wtxid = if segwit { sha256d(bytes) } else { txid };
        Ok(Transaction {
            version,
            inputs,
            outputs,
            lock_time,
            segwit,
            txid,
            wtxid,
            base_size: 8 + body.len(),
            total_size: end,
        })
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
        self.base_size * 3 + self.total_size
    }

    /// BIP-141 virtual size: weight / 4, rounded up.
    pub fn vsize(&self) -> usize {
        self.weight().div_ceil(4)
    }

    /// Sum of the output values (within `MAX_MONEY`, checked at parse).
    pub fn output_sum(&self) -> u64 {
        self.outputs.iter().map(|o| o.value).sum()
    }

    /// Whether this is a coinbase (one input spending the null outpoint).
    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1
            && self.inputs[0].prevout.txid == [0u8; 32]
            && self.inputs[0].prevout.vout == u32::MAX
    }

    /// Whether any input of `self` spends an outpoint that an input of
    /// `other` spends.
    pub fn conflicts_with(&self, other: &Transaction) -> bool {
        self.inputs
            .iter()
            .any(|a| other.inputs.iter().any(|b| a.prevout == b.prevout))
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
    /// Not final at the payee's next block: an absolute lock time above its
    /// tip, or any time-based lock time (no median time past offline).
    NotFinal,
    /// A BIP-68 relative lock time is enabled on an input.
    RelativeLock,
}

impl OfferError {
    /// The PayAck outcome a payee sends for this refusal.
    pub fn ack(self) -> AckOutcome {
        match self {
            OfferError::WrongScript => AckOutcome::WrongScript,
            OfferError::Underpaid => AckOutcome::Underpaid,
            OfferError::Expired => AckOutcome::Expired,
            OfferError::FeerateTooLow => AckOutcome::FeerateTooLow,
            _ => AckOutcome::Malformed,
        }
    }
}

/// The payee's check of an offered transaction against its request.
/// `now` is the payee's clock (for the request's expiry); `tip_height` is the
/// height of the payee's best checked header (for the lock time).
/// `prevout_amounts`, when known, are the amounts of the outputs the inputs
/// spend, in input order.
pub fn check_offer(
    request: &PayRequest,
    tx: &[u8],
    now: u32,
    tip_height: u32,
    prevout_amounts: Option<&[u64]>,
) -> Result<OfferCheck, OfferError> {
    let tx = Transaction::parse(tx).map_err(OfferError::Malformed)?;
    check_parsed_offer(request, &tx, now, tip_height, prevout_amounts)
}

/// [`check_offer`] on a transaction already parsed.
pub fn check_parsed_offer(
    request: &PayRequest,
    tx: &Transaction,
    now: u32,
    tip_height: u32,
    prevout_amounts: Option<&[u64]>,
) -> Result<OfferCheck, OfferError> {
    if !tx.is_segwit() {
        return Err(OfferError::NotSegwit);
    }
    if tx.is_coinbase() {
        return Err(OfferError::Coinbase);
    }
    if tx.inputs.iter().any(|i| i.witness.is_empty()) {
        return Err(OfferError::LegacyInput);
    }
    if now > request.expiry {
        return Err(OfferError::Expired);
    }
    check_final(tx, tip_height)?;
    let paying = |o: &TxOut| o.script_pubkey.as_slice() == request.script.as_slice();
    if !tx.outputs.iter().any(paying) {
        return Err(OfferError::WrongScript);
    }
    let output = tx
        .outputs
        .iter()
        .position(|o| paying(o) && o.value >= request.amount)
        .ok_or(OfferError::Underpaid)?;
    let feerate = match prevout_amounts {
        None => Feerate::Unknown,
        Some(amounts) => offer_feerate(request, tx, amounts)?,
    };
    Ok(OfferCheck {
        txid: tx.txid(),
        output,
        feerate,
    })
}

/// `LOCKTIME_THRESHOLD{500'000'000}`, copied from Bitcoin Core
/// `src/script/script.h` (bitcoin/bitcoin `1ea904d983f8841c28cb8240c576e46ac2efe529`,
/// SHA-256 `ac53d94d54419a642a70640d88fee69ff86b45d492427a0738a29da4e241dea3`):
/// lock times below it are block heights, at or above it times.
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;
/// `SEQUENCE_FINAL{0xffffffff}` and `SEQUENCE_LOCKTIME_DISABLE_FLAG{1U << 31}`,
/// copied from Bitcoin Core `src/primitives/transaction.h`, same commit
/// (SHA-256 `d7702643079dece1da925871be4e0786d861caea0235a138eef73c6bdc804e4a`).
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;
pub const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;

/// Refuse what nodes would refuse as non-final in the payee's next block
/// (B-M1). Absolute lock: Bitcoin Core `IsFinalTx` (`src/consensus/tx_verify.cpp`,
/// same commit, SHA-256
/// `45de31c846d87b202b46f1e314cbd07869c0b3e598cdc7b18342e2fe24de3fc0`) with
/// `nBlockHeight` the tip + 1; a time-based lock is refused outright, since
/// an offline payee has no median time past (fail closed). Relative lock:
/// BIP-68 (bitcoin/bips `fdcd8024595bc1e97db73883e716dbb91627c371`,
/// `bip-0068.mediawiki`, SHA-256
/// `ec5a50cc66fff7b4e4bc1f2e24587d7876649d1b5329ef73ffa2e5a3f647281b`) applies
/// to version >= 2 (as unsigned); any input with the disable flag clear is
/// refused, whatever its value.
fn check_final(tx: &Transaction, tip_height: u32) -> Result<(), OfferError> {
    if tx.version >= 2
        && tx
            .inputs
            .iter()
            .any(|i| i.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0)
    {
        return Err(OfferError::RelativeLock);
    }
    let all_final = tx.inputs.iter().all(|i| i.sequence == SEQUENCE_FINAL);
    let lock = tx.lock_time;
    if lock == 0 || all_final || (lock < LOCKTIME_THRESHOLD && lock <= tip_height) {
        Ok(())
    } else {
        Err(OfferError::NotFinal)
    }
}

/// The feerate of `tx` given its input amounts, refused below the request's
/// minimum.
pub fn offer_feerate(
    request: &PayRequest,
    tx: &Transaction,
    amounts: &[u64],
) -> Result<Feerate, OfferError> {
    let rate = feerate_of(tx, amounts).ok_or(OfferError::InputAmounts)?;
    if rate.fee_x1000 < u128::from(request.min_feerate) * rate.vsize {
        return Err(OfferError::FeerateTooLow);
    }
    Ok(Feerate::Known((rate.fee_x1000 / rate.vsize) as u64))
}

struct Rate {
    fee_x1000: u128,
    vsize: u128,
}

/// Fee × 1000 and vsize, or None when the amounts do not fit the inputs.
fn feerate_of(tx: &Transaction, amounts: &[u64]) -> Option<Rate> {
    if amounts.len() != tx.inputs.len() {
        return None;
    }
    let mut sum: u64 = 0;
    for a in amounts {
        sum = sum.checked_add(*a).filter(|s| *s <= MAX_MONEY)?;
    }
    let fee = sum.checked_sub(tx.output_sum())?;
    Some(Rate {
        fee_x1000: u128::from(fee) * 1000,
        vsize: tx.vsize().max(1) as u128,
    })
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TxError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or(TxError::Truncated)?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn peek(&self) -> Result<u8, TxError> {
        self.b.get(self.at).copied().ok_or(TxError::Truncated)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], TxError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, TxError> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, TxError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, TxError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// A compact size in its shortest form, at most the bytes left (every
    /// counted element takes at least one byte), so no count can make a
    /// large allocation.
    fn compact(&mut self) -> Result<usize, TxError> {
        let first = self.u8()?;
        let (v, min) = match first {
            0xFD => (u64::from(u16::from_le_bytes(self.array()?)), 0xFD),
            0xFE => (u64::from(u32::from_le_bytes(self.array()?)), 0x1_0000),
            0xFF => (u64::from_le_bytes(self.array()?), 0x1_0000_0000),
            n => return Ok(usize::from(n)),
        };
        if v < min {
            return Err(TxError::NonCanonical);
        }
        let left = (self.b.len() - self.at) as u64;
        if v > left {
            return Err(TxError::Truncated);
        }
        Ok(v as usize)
    }
}
