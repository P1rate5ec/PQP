//! B0-U4: the payee's status ladder (plan section 3.5; draft
//! `docs/spec-drafts/v0.4/btc-app.md` section 3). (Red stub.)

use alloc::string::String;
use alloc::vec::Vec;

use crate::chain::{HeaderChain, ProofError};
use crate::codec::{PayRequest, RelayOutcome};
use crate::hash::Hash32;
use crate::tx::{Feerate, OfferError, TxError};

/// Depths the app requires. Both at least 1; no default is shipped
/// (owner's decision O-B9 for the final depth).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// k: how deep each funding block must be for "Funded at h".
    pub funding_depth: u32,
    /// How deep the payment's block must be for "Final".
    pub final_depth: u32,
}

/// What the payee is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Offered,
    FundedAt(u32),
    Relayed,
    Confirmed(u32),
    Final,
    Conflicted,
}

impl Step {
    /// The step's name as shown.
    pub fn label(&self) -> String {
        String::new()
    }

    /// The step's evidence and meaning, as shown beside the label.
    pub fn evidence(&self) -> &'static str {
        ""
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LadderError {
    Offer(OfferError),
    Malformed(TxError),
    /// The record is Conflicted; nothing more is taken.
    Terminal,
    /// The evidence names another transaction.
    WrongTx,
    Proof(ProofError),
    /// The transaction funds none of the payment's inputs.
    NotFunding,
    /// The transaction spends none of the payment's inputs, or is the payment.
    NotAConflict,
    FeerateTooLow,
    Duplicate,
    Full,
    UnknownId,
    Policy,
}

/// One payment record.
#[derive(Clone, Debug)]
pub struct Payment {
    id: u64,
}

impl Payment {
    /// Record a PayOffer that passes the offer check.
    pub fn offer(id: u64, _request: PayRequest, _tx: &[u8], _now: u32) -> Result<Payment, LadderError> {
        let _ = id;
        Err(LadderError::Offer(OfferError::Malformed(TxError::Truncated)))
    }
    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn txid(&self) -> Hash32 {
        [0; 32]
    }
    pub fn feerate(&self) -> Feerate {
        Feerate::Unknown
    }
    /// A gateway said "conflict"; shown as a note, never as Conflicted.
    pub fn conflict_reported(&self) -> bool {
        false
    }
    /// The step, from the evidence held and the chain as it is now.
    pub fn step(&self, _chain: &HeaderChain, _policy: &Policy) -> Step {
        Step::Final
    }
    pub fn on_funding_proof(
        &mut self,
        _chain: &HeaderChain,
        _funding_tx: &[u8],
        _block_height: u32,
        _branch: &[Hash32],
        _position: u32,
    ) -> Result<(), LadderError> {
        Ok(())
    }
    pub fn on_relay_report(&mut self, _txid: Hash32, _outcome: RelayOutcome) -> Result<(), LadderError> {
        Ok(())
    }
    pub fn on_inclusion_proof(
        &mut self,
        _chain: &HeaderChain,
        _tx: &[u8],
        _block_height: u32,
        _branch: &[Hash32],
        _position: u32,
    ) -> Result<(), LadderError> {
        Ok(())
    }
    pub fn on_conflict_proof(
        &mut self,
        _chain: &HeaderChain,
        _other_tx: &[u8],
        _block_height: u32,
        _branch: &[Hash32],
        _position: u32,
    ) -> Result<(), LadderError> {
        Ok(())
    }
}

/// A bounded set of payment records, one per request id.
#[derive(Clone, Debug)]
pub struct Ladder {
    records: Vec<Payment>,
}

impl Ladder {
    pub fn new(_policy: Policy, _cap: usize) -> Result<Ladder, LadderError> {
        Err(LadderError::Policy)
    }
    pub fn policy(&self) -> Policy {
        Policy { funding_depth: 0, final_depth: 0 }
    }
    pub fn add(&mut self, _p: Payment) -> Result<(), LadderError> {
        Err(LadderError::Full)
    }
    pub fn get(&self, _id: u64) -> Option<&Payment> {
        self.records.first()
    }
    pub fn get_mut(&mut self, _id: u64) -> Option<&mut Payment> {
        None
    }
    pub fn step(&self, _id: u64, _chain: &HeaderChain) -> Result<Step, LadderError> {
        Err(LadderError::UnknownId)
    }
}
