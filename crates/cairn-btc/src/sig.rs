//! Signature checks: every input of an offered transaction must carry a
//! valid signature for the output it spends, so "Offered" and "Funded" show
//! the payer could spend those coins (regtest only; no security claim).
//!
//! Supported spent outputs, all native segwit, fail closed on anything else:
//! P2WPKH, P2WSH of a single key (`<33-byte key> OP_CHECKSIG`), and P2TR key
//! path. ECDSA signatures must be strict DER, low S, compressed keys, hash
//! type `SIGHASH_ALL`; Taproot signatures `SIGHASH_DEFAULT` (64 bytes) or
//! `SIGHASH_ALL` (65 bytes), no annex. Other hash types do not commit to the
//! whole transaction and are refused for an offer.
//!
//! Sources (bitcoin/bips `fdcd8024595bc1e97db73883e716dbb91627c371`, fetched
//! 2026-11-30): BIP-143 (`bip-0143.mediawiki`, SHA-256
//! `62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec`: the
//! digest, the P2WPKH scriptCode `0x1976a914{20-byte-pubkey-hash}88ac`,
//! compressed keys only); BIP-341 (`bip-0341.mediawiki`, SHA-256
//! `463690d4c409587759c0ff6e8b8fc3a2bf6cb2cdda0c06ff193d317e0ed898ec`:
//! SigMsg, the defined hash types, 64/65-byte signatures, the annex);
//! BIP-340 (`bip-0340.mediawiki`, SHA-256
//! `17d64d6dc6bc97f4ecf178697bf810b92aa2a9e41ef13db809c25bc44a9b8109`: tagged
//! hashes); Bitcoin Core `src/script/interpreter.cpp` at bitcoin/bitcoin
//! `1ea904d983f8841c28cb8240c576e46ac2efe529` (SHA-256
//! `2ab0e483f929e5250dae98c8f219978b5a12ef825c51200d45ec8452d340db6f`:
//! `IsValidSignatureEncoding`, ported below line by line). Output script
//! prefixes `0x00 0x14`, `0x00 0x20` and `0x51 0x20` are as in the BIP-143
//! and BIP-341 vectors. ECDSA and BIP-340 arithmetic is RustCrypto `k256`.

use alloc::vec::Vec;

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256};

use crate::hash::{sha256, sha256d, Hash32};
use crate::tx::{Transaction, TxOut};

/// Hash types (BIP-143 examples, BIP-341 "SigMsg").
pub const SIGHASH_DEFAULT: u8 = 0x00;
pub const SIGHASH_ALL: u8 = 0x01;
pub const SIGHASH_NONE: u8 = 0x02;
pub const SIGHASH_SINGLE: u8 = 0x03;
pub const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// Why an input's signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigError {
    /// No input at that index.
    NoInput,
    /// The spent outputs are not one per input.
    SpentCount,
    /// The spent output is not P2WPKH, P2WSH single-key or P2TR.
    Unsupported,
    /// A native segwit input with a non-empty scriptSig.
    ScriptSig,
    /// The witness does not have the spend's shape (an annex included).
    Witness,
    /// The key or script does not hash to the spent output's program.
    Program,
    /// Not a valid compressed (ECDSA) or x-only (Taproot) key.
    PubKey,
    /// Not strict DER, or R or S not a scalar in 1..n.
    Der,
    /// S above half the group order.
    HighS,
    /// A hash type this check refuses, or one BIP-341 leaves undefined.
    SighashType,
    BadSignature,
}

/// The first input that failed, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputError {
    pub index: usize,
    pub error: SigError,
}

fn put_compact(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xFC => out.push(n as u8),
        0xFD..=0xFFFF => {
            out.push(0xFD);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(0xFE);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xFF);
            out.extend_from_slice(&(n as u64).to_le_bytes());
        }
    }
}

fn put_txout(out: &mut Vec<u8>, o: &TxOut) {
    out.extend_from_slice(&o.value.to_le_bytes());
    put_compact(out, o.script_pubkey.len());
    out.extend_from_slice(&o.script_pubkey);
}

fn outpoints(tx: &Transaction) -> Vec<u8> {
    let mut b = Vec::new();
    for i in &tx.inputs {
        b.extend_from_slice(&i.prevout.txid);
        b.extend_from_slice(&i.prevout.vout.to_le_bytes());
    }
    b
}

fn sequences(tx: &Transaction) -> Vec<u8> {
    tx.inputs
        .iter()
        .flat_map(|i| i.sequence.to_le_bytes())
        .collect()
}

fn all_outputs(tx: &Transaction) -> Vec<u8> {
    let mut b = Vec::new();
    for o in &tx.outputs {
        put_txout(&mut b, o);
    }
    b
}

/// BIP-143 digest of input `index`. `script_code` is without its length
/// prefix; `hash_type` is the 4-byte field. None when there is no such input.
pub fn bip143_sighash(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    amount: u64,
    hash_type: u32,
) -> Option<Hash32> {
    let input = tx.inputs.get(index)?;
    let acp = hash_type & u32::from(SIGHASH_ANYONECANPAY) != 0;
    let base = hash_type & 0x1f;
    let single = base == u32::from(SIGHASH_SINGLE);
    let none = base == u32::from(SIGHASH_NONE);
    let hash_prevouts = if acp {
        [0; 32]
    } else {
        sha256d(&outpoints(tx))
    };
    let hash_sequence = if acp || single || none {
        [0; 32]
    } else {
        sha256d(&sequences(tx))
    };
    let hash_outputs = if !single && !none {
        sha256d(&all_outputs(tx))
    } else if single && index < tx.outputs.len() {
        let mut b = Vec::new();
        put_txout(&mut b, &tx.outputs[index]);
        sha256d(&b)
    } else {
        [0; 32]
    };
    let mut pre = Vec::new();
    pre.extend_from_slice(&tx.version.to_le_bytes());
    pre.extend_from_slice(&hash_prevouts);
    pre.extend_from_slice(&hash_sequence);
    pre.extend_from_slice(&input.prevout.txid);
    pre.extend_from_slice(&input.prevout.vout.to_le_bytes());
    put_compact(&mut pre, script_code.len());
    pre.extend_from_slice(script_code);
    pre.extend_from_slice(&amount.to_le_bytes());
    pre.extend_from_slice(&input.sequence.to_le_bytes());
    pre.extend_from_slice(&hash_outputs);
    pre.extend_from_slice(&tx.lock_time.to_le_bytes());
    pre.extend_from_slice(&hash_type.to_le_bytes());
    Some(sha256d(&pre))
}

/// BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg).
fn tagged_hash(tag: &[u8], msg: &[u8]) -> Hash32 {
    let t = sha256(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

/// BIP-341 key path digest of input `index` (`ext_flag` 0, no annex):
/// hash_TapSighash(0x00 || SigMsg(hash_type, 0)). `spent` are the outputs
/// every input spends, in input order.
pub fn bip341_sighash(
    tx: &Transaction,
    index: usize,
    spent: &[TxOut],
    hash_type: u8,
) -> Result<Hash32, SigError> {
    let input = tx.inputs.get(index).ok_or(SigError::NoInput)?;
    if spent.len() != tx.inputs.len() {
        return Err(SigError::SpentCount);
    }
    if !matches!(hash_type, 0x00..=0x03 | 0x81..=0x83) {
        return Err(SigError::SighashType);
    }
    let acp = hash_type & SIGHASH_ANYONECANPAY != 0;
    let base = hash_type & 3;
    if base == SIGHASH_SINGLE && index >= tx.outputs.len() {
        return Err(SigError::SighashType);
    }
    let mut m = Vec::new();
    m.push(0x00); // epoch
    m.push(hash_type);
    m.extend_from_slice(&tx.version.to_le_bytes());
    m.extend_from_slice(&tx.lock_time.to_le_bytes());
    if !acp {
        m.extend_from_slice(&sha256(&outpoints(tx)));
        let amounts: Vec<u8> = spent.iter().flat_map(|o| o.value.to_le_bytes()).collect();
        m.extend_from_slice(&sha256(&amounts));
        let mut scripts = Vec::new();
        for o in spent {
            put_compact(&mut scripts, o.script_pubkey.len());
            scripts.extend_from_slice(&o.script_pubkey);
        }
        m.extend_from_slice(&sha256(&scripts));
        m.extend_from_slice(&sha256(&sequences(tx)));
    }
    if base != SIGHASH_NONE && base != SIGHASH_SINGLE {
        m.extend_from_slice(&sha256(&all_outputs(tx)));
    }
    m.push(0x00); // spend_type: ext_flag 0, no annex
    if acp {
        let o = &spent[index];
        m.extend_from_slice(&input.prevout.txid);
        m.extend_from_slice(&input.prevout.vout.to_le_bytes());
        m.extend_from_slice(&o.value.to_le_bytes());
        put_compact(&mut m, o.script_pubkey.len());
        m.extend_from_slice(&o.script_pubkey);
        m.extend_from_slice(&input.sequence.to_le_bytes());
    } else {
        m.extend_from_slice(&(index as u32).to_le_bytes());
    }
    if base == SIGHASH_SINGLE {
        let mut b = Vec::new();
        put_txout(&mut b, &tx.outputs[index]);
        m.extend_from_slice(&sha256(&b));
    }
    Ok(tagged_hash(b"TapSighash", &m))
}

/// Bitcoin Core `IsValidSignatureEncoding`, line by line: strict DER
/// followed by one hash type byte.
fn valid_signature_encoding(sig: &[u8]) -> bool {
    let n = sig.len();
    if !(9..=73).contains(&n) {
        return false;
    }
    if sig[0] != 0x30 {
        return false;
    }
    if usize::from(sig[1]) != n - 3 {
        return false;
    }
    let len_r = usize::from(sig[3]);
    if 5 + len_r >= n {
        return false;
    }
    let len_s = usize::from(sig[5 + len_r]);
    if len_r + len_s + 7 != n {
        return false;
    }
    if sig[2] != 0x02 {
        return false;
    }
    if len_r == 0 {
        return false;
    }
    if sig[4] & 0x80 != 0 {
        return false;
    }
    if len_r > 1 && sig[4] == 0x00 && sig[5] & 0x80 == 0 {
        return false;
    }
    if sig[len_r + 4] != 0x02 {
        return false;
    }
    if len_s == 0 {
        return false;
    }
    if sig[len_r + 6] & 0x80 != 0 {
        return false;
    }
    if len_s > 1 && sig[len_r + 6] == 0x00 && sig[len_r + 7] & 0x80 == 0 {
        return false;
    }
    true
}

/// A strict-DER positive integer as 32 big-endian bytes, if it fits.
fn scalar_bytes(v: &[u8]) -> Option<[u8; 32]> {
    let v = match v {
        [0x00, rest @ ..] if !rest.is_empty() => rest,
        _ => v,
    };
    if v.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Some(out)
}

/// Check an ECDSA signature (strict DER plus its hash type byte) by a
/// compressed key over a 32-byte digest. Returns the hash type byte; the
/// caller decides which types it accepts. Order: encoding, key, low S,
/// then the curve check.
pub fn check_ecdsa(pubkey: &[u8], digest: &Hash32, sig: &[u8]) -> Result<u8, SigError> {
    if !valid_signature_encoding(sig) {
        return Err(SigError::Der);
    }
    let len_r = usize::from(sig[3]);
    let len_s = usize::from(sig[5 + len_r]);
    let r = scalar_bytes(&sig[4..4 + len_r]).ok_or(SigError::Der)?;
    let s = scalar_bytes(&sig[6 + len_r..6 + len_r + len_s]).ok_or(SigError::Der)?;
    let signature = k256::ecdsa::Signature::from_scalars(r, s).map_err(|_| SigError::Der)?;
    if pubkey.len() != 33 || !matches!(pubkey[0], 0x02 | 0x03) {
        return Err(SigError::PubKey);
    }
    let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| SigError::PubKey)?;
    if signature.normalize_s() != signature {
        return Err(SigError::HighS);
    }
    key.verify_prehash(digest, &signature)
        .map_err(|_| SigError::BadSignature)?;
    Ok(sig[sig.len() - 1])
}

fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    Ripemd160::digest(sha256(data)).into()
}

/// A BIP-143 input: the signature must verify and use SIGHASH_ALL.
fn verify_v0(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    amount: u64,
    pubkey: &[u8],
    sig: &[u8],
) -> Result<(), SigError> {
    // The digest needs the hash type; take it from the last byte, then
    // insist on SIGHASH_ALL only after the signature checks out, so a valid
    // signature of another type is named for what it is.
    let ht = *sig.last().ok_or(SigError::Der)?;
    let digest =
        bip143_sighash(tx, index, script_code, amount, u32::from(ht)).ok_or(SigError::NoInput)?;
    let ht = check_ecdsa(pubkey, &digest, sig)?;
    if ht != SIGHASH_ALL {
        return Err(SigError::SighashType);
    }
    Ok(())
}

/// Verify input `index` of `tx` against the outputs every input spends
/// (`spent`, in input order). Fails closed on anything not listed in the
/// module header.
pub fn verify_input(tx: &Transaction, index: usize, spent: &[TxOut]) -> Result<(), SigError> {
    let input = tx.inputs.get(index).ok_or(SigError::NoInput)?;
    if spent.len() != tx.inputs.len() {
        return Err(SigError::SpentCount);
    }
    let out = &spent[index];
    let spk = out.script_pubkey.as_slice();
    let w = &input.witness;
    match spk {
        [0x00, 0x14, program @ ..] if program.len() == 20 => {
            if !input.script_sig.is_empty() {
                return Err(SigError::ScriptSig);
            }
            let [sig, pubkey] = w.as_slice() else {
                return Err(SigError::Witness);
            };
            if pubkey.len() != 33 || !matches!(pubkey[0], 0x02 | 0x03) {
                return Err(SigError::PubKey);
            }
            let pkh = hash160(pubkey);
            if pkh.as_slice() != program {
                return Err(SigError::Program);
            }
            let mut code = Vec::with_capacity(25);
            code.extend_from_slice(&[0x76, 0xa9, 0x14]);
            code.extend_from_slice(&pkh);
            code.extend_from_slice(&[0x88, 0xac]);
            verify_v0(tx, index, &code, out.value, pubkey, sig)
        }
        [0x00, 0x20, program @ ..] if program.len() == 32 => {
            if !input.script_sig.is_empty() {
                return Err(SigError::ScriptSig);
            }
            let [sig, script] = w.as_slice() else {
                return Err(SigError::Witness);
            };
            if sha256(script).as_slice() != program {
                return Err(SigError::Program);
            }
            // Single key only: <push 33> <compressed key> OP_CHECKSIG.
            let pubkey = match script.as_slice() {
                [0x21, key @ .., 0xac] if key.len() == 33 => key,
                _ => return Err(SigError::Unsupported),
            };
            verify_v0(tx, index, script, out.value, pubkey, sig)
        }
        [0x51, 0x20, key @ ..] if key.len() == 32 => {
            if !input.script_sig.is_empty() {
                return Err(SigError::ScriptSig);
            }
            // Key path only: exactly one item. Two or more is a script path
            // or carries an annex: refused.
            let [sig] = w.as_slice() else {
                return Err(SigError::Witness);
            };
            let (sig64, ht) = match sig.len() {
                64 => (&sig[..], SIGHASH_DEFAULT),
                65 if sig[64] != SIGHASH_DEFAULT => (&sig[..64], sig[64]),
                65 => return Err(SigError::SighashType),
                _ => return Err(SigError::Witness),
            };
            let digest = bip341_sighash(tx, index, spent, ht)?;
            let vk = k256::schnorr::VerifyingKey::from_slice(key).map_err(|_| SigError::PubKey)?;
            let s =
                k256::schnorr::Signature::from_slice(sig64).map_err(|_| SigError::BadSignature)?;
            vk.verify_raw(&digest, &s)
                .map_err(|_| SigError::BadSignature)?;
            if ht != SIGHASH_DEFAULT && ht != SIGHASH_ALL {
                return Err(SigError::SighashType);
            }
            Ok(())
        }
        _ => Err(SigError::Unsupported),
    }
}

/// Verify every input; the first failure, by index.
pub fn verify_inputs(tx: &Transaction, spent: &[TxOut]) -> Result<(), InputError> {
    for index in 0..tx.inputs.len() {
        verify_input(tx, index, spent).map_err(|error| InputError { index, error })?;
    }
    Ok(())
}
