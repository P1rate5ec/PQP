//! Signature checks (stub; RED).

use crate::hash::Hash32;
use crate::tx::{Transaction, TxOut};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigError {
    NoInput,
    SpentCount,
    Unsupported,
    ScriptSig,
    Witness,
    Program,
    PubKey,
    Der,
    HighS,
    SighashType,
    BadSignature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputError {
    pub index: usize,
    pub error: SigError,
}

pub fn bip143_sighash(_: &Transaction, _: usize, _: &[u8], _: u64, _: u32) -> Option<Hash32> {
    Some([0; 32])
}

pub fn bip341_sighash(_: &Transaction, _: usize, _: &[TxOut], _: u8) -> Result<Hash32, SigError> {
    Ok([0; 32])
}

pub fn check_ecdsa(_: &[u8], _: &Hash32, _: &[u8]) -> Result<u8, SigError> {
    Err(SigError::Unsupported)
}

pub fn verify_input(_: &Transaction, _: usize, _: &[TxOut]) -> Result<(), SigError> {
    Err(SigError::Unsupported)
}

pub fn verify_inputs(_: &Transaction, _: &[TxOut]) -> Result<(), InputError> {
    Err(InputError { index: 0, error: SigError::Unsupported })
}
