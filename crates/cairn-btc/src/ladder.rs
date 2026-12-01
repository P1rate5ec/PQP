//! B0-U4: the payee's status ladder (plan section 3.5; draft
//! `docs/spec-drafts/v0.4/btc-app.md` section 3).
//!
//! A record holds evidence only: each piece is checked when it arrives
//! (offer check, merkle branch to a header the payee's own chain holds) and
//! the step shown is derived from that evidence and the chain as it is now.
//! So a reorganisation that removes a block lowers the step it supported:
//! the one downward move, besides Conflicted, which is terminal. Nothing
//! below Final is ever shown as paid or settled. Signatures are not checked
//! in B0, and regtest proof of work has no security value.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::chain::{HeaderChain, ProofError};
use crate::codec::{AckOutcome, Network, PayRequest, RelayOutcome};
use crate::sig::InputError;
use crate::hash::Hash32;
use crate::tx::{
    check_parsed_offer, offer_feerate, Feerate, OfferError, Transaction, TxError, TxOut,
};

/// Depths the app requires. Both at least 1; no default is shipped
/// (owner's decision O-B9 for the final depth).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// k: how deep each funding block must be for "Funded at h".
    pub funding_depth: u32,
    /// How deep the payment's block must be for "Final".
    pub final_depth: u32,
}

impl Policy {
    fn valid(&self) -> bool {
        self.funding_depth >= 1 && self.final_depth >= 1
    }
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
        match self {
            Step::Offered => "Offered".into(),
            Step::FundedAt(h) => format!("Funded at {h}"),
            Step::Relayed => "Relayed".into(),
            Step::Confirmed(n) => format!("Confirmed {n}"),
            Step::Final => "Final".into(),
            Step::Conflicted => "Conflicted".into(),
        }
    }

    /// The step's evidence and meaning, as shown beside the label.
    pub fn evidence(&self) -> &'static str {
        match self {
            Step::Offered => "Regtest only, no real money. The payer sent a transaction that claims to pay this request; signatures unchecked. Not money.",
            Step::FundedAt(_) => {
                "Regtest only, no real money. The coins it spends existed at this height, by proofs checked here; signatures unchecked. Does not mean they are still unspent."
            }
            Step::Relayed => "Regtest only, no real money. Funded, and one gateway says its node accepted it; signatures unchecked here. Its word only; it can still be replaced.",
            Step::Confirmed(_) => "Regtest only, no real money. In a block of the best chain this device has checked, this many deep.",
            Step::Final => "Regtest only, no real money. Confirmed at the depth the app's policy requires, which the app treats as settled; regtest proof of work has no security value, so anyone can make such a chain.",
            Step::Conflicted => "Regtest only, no real money. A checked proof shows another transaction spending its coins. This payment failed.",
        }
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
    /// An input's signature does not verify against the output it spends.
    Signature(InputError),
    /// A funding proof shows an output other than the one the payer stated.
    SpentMismatch,
}

impl LadderError {
    /// The PayAck outcome the payee sends the payer for this refusal, when
    /// it is a refusal of the offer itself (stub).
    pub fn ack(&self) -> Option<AckOutcome> {
        None
    }
}

/// The PayAck message for a refused offer, or None (stub).
pub fn refusal(_network: Network, _id: u64, _e: &LadderError) -> Option<Vec<u8>> {
    None
}

/// One payment record.
#[derive(Clone, Debug)]
pub struct Payment {
    id: u64,
    request: PayRequest,
    tx: Transaction,
    /// Per input: the block (hash, height) holding its funding transaction,
    /// and the funded amount.
    funding: Vec<Option<(Hash32, u32, u64)>>,
    feerate: Feerate,
    relayed: bool,
    conflict_reported: bool,
    confirmed_in: Option<Hash32>,
    conflicted: bool,
}

fn parse(raw: &[u8]) -> Result<Transaction, LadderError> {
    Transaction::parse(raw).map_err(LadderError::Malformed)
}

impl Payment {
    /// Record a PayOffer that passes the offer check at `now`.
    pub fn offer(
        id: u64,
        request: PayRequest,
        tx: &[u8],
        spent: &[TxOut],
        tip_height: u32,
        now: u32,
    ) -> Result<Payment, LadderError> {
        let _ = (spent, tip_height);
        let tx =
            Transaction::parse(tx).map_err(|e| LadderError::Offer(OfferError::Malformed(e)))?;
        check_parsed_offer(&request, &tx, now, 0, None).map_err(LadderError::Offer)?;
        let funding = alloc::vec![None; tx.inputs.len()];
        Ok(Payment {
            id,
            request,
            tx,
            funding,
            feerate: Feerate::Unknown,
            relayed: false,
            conflict_reported: false,
            confirmed_in: None,
            conflicted: false,
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn txid(&self) -> Hash32 {
        self.tx.txid()
    }

    /// Known once every input's funding is proved.
    pub fn feerate(&self) -> Feerate {
        self.feerate
    }

    /// A gateway said "conflict"; shown as a note, never as Conflicted.
    pub fn conflict_reported(&self) -> bool {
        self.conflict_reported
    }

    /// A gateway said "accepted" or "already known", and no gateway has
    /// said "conflict" since: shown as a note. It gives the step Relayed only
    /// once the record is Funded.
    pub fn relay_reported(&self) -> bool {
        self.relayed
    }

    /// The step, from the evidence held and the chain as it is now.
    pub fn step(&self, chain: &HeaderChain, policy: &Policy) -> Step {
        if self.conflicted {
            return Step::Conflicted;
        }
        if let Some(Ok(depth)) = self.confirmed_in.map(|h| chain.depth_of(&h)) {
            return if depth >= policy.final_depth {
                Step::Final
            } else {
                Step::Confirmed(depth)
            };
        }
        let mut height = 0;
        for f in &self.funding {
            match f {
                Some((hash, h, _)) if matches!(chain.depth_of(hash), Ok(d) if d >= policy.funding_depth) =>
                {
                    height = height.max(*h);
                }
                _ => return Step::Offered,
            }
        }
        // B-M2: a gateway's word ranks above Funded only on top of Funded's
        // own evidence; without it, the report is a note (relay_reported).
        if self.relayed {
            return Step::Relayed;
        }
        Step::FundedAt(height)
    }

    fn live(&self) -> Result<(), LadderError> {
        if self.conflicted {
            Err(LadderError::Terminal)
        } else {
            Ok(())
        }
    }

    /// A funding transaction and its merkle branch to the block held at
    /// `block_height`. Funds every input that spends one of its outputs.
    /// When that completes the inputs, the feerate becomes known and must be
    /// at least the request's minimum, or nothing is recorded.
    pub fn on_funding_proof(
        &mut self,
        chain: &HeaderChain,
        funding_tx: &[u8],
        block_height: u32,
        branch: &[Hash32],
        position: u32,
    ) -> Result<(), LadderError> {
        self.live()?;
        let f = parse(funding_tx)?;
        let fid = f.txid();
        let mut funding = self.funding.clone();
        let mut any = false;
        for (k, input) in self.tx.inputs.iter().enumerate() {
            if input.prevout.txid != fid {
                continue;
            }
            let out = f
                .outputs
                .get(input.prevout.vout as usize)
                .ok_or(LadderError::NotFunding)?;
            funding[k] = Some(([0u8; 32], block_height, out.value));
            any = true;
        }
        if !any {
            return Err(LadderError::NotFunding);
        }
        let (hash, _) = chain
            .prove(&f, block_height, branch, position)
            .map_err(LadderError::Proof)?;
        for (k, slot) in funding.iter_mut().enumerate() {
            if self.tx.inputs[k].prevout.txid == fid {
                if let Some(entry) = slot.as_mut() {
                    entry.0 = hash;
                }
            }
        }
        let mut feerate = self.feerate;
        let amounts: Option<Vec<u64>> = funding.iter().map(|f| f.map(|(_, _, v)| v)).collect();
        if let Some(amounts) = amounts {
            feerate = offer_feerate(&self.request, &self.tx, &amounts).map_err(|e| match e {
                OfferError::FeerateTooLow => LadderError::FeerateTooLow,
                e => LadderError::Offer(e),
            })?;
        }
        self.funding = funding;
        self.feerate = feerate;
        Ok(())
    }

    /// A gateway's RelayReport for this transaction.
    pub fn on_relay_report(
        &mut self,
        txid: Hash32,
        outcome: RelayOutcome,
    ) -> Result<(), LadderError> {
        self.live()?;
        if txid != self.txid() {
            return Err(LadderError::WrongTx);
        }
        match outcome {
            // After a conflict report, no gateway's "accepted" restores
            // Relayed (B-M2); only proofs move the record on.
            RelayOutcome::Accepted | RelayOutcome::AlreadyKnown => {
                self.relayed = !self.conflict_reported
            }
            RelayOutcome::Conflict => {
                self.conflict_reported = true;
                self.relayed = false;
            }
            _ => {}
        }
        Ok(())
    }

    /// This transaction and its merkle branch to the block held at
    /// `block_height`.
    pub fn on_inclusion_proof(
        &mut self,
        chain: &HeaderChain,
        tx: &[u8],
        block_height: u32,
        branch: &[Hash32],
        position: u32,
    ) -> Result<(), LadderError> {
        self.live()?;
        let t = parse(tx)?;
        if t.txid() != self.txid() {
            return Err(LadderError::WrongTx);
        }
        let (hash, _) = chain
            .prove(&t, block_height, branch, position)
            .map_err(LadderError::Proof)?;
        self.confirmed_in = Some(hash);
        Ok(())
    }

    /// Another transaction spending one of this one's inputs, and its merkle
    /// branch to the block held at `block_height`. Terminal.
    pub fn on_conflict_proof(
        &mut self,
        chain: &HeaderChain,
        other_tx: &[u8],
        block_height: u32,
        branch: &[Hash32],
        position: u32,
    ) -> Result<(), LadderError> {
        self.live()?;
        let t = parse(other_tx)?;
        if t.txid() == self.txid() || !t.conflicts_with(&self.tx) {
            return Err(LadderError::NotAConflict);
        }
        chain
            .prove(&t, block_height, branch, position)
            .map_err(LadderError::Proof)?;
        self.conflicted = true;
        Ok(())
    }
}

/// A bounded set of payment records, one per request id.
#[derive(Clone, Debug)]
pub struct Ladder {
    policy: Policy,
    cap: usize,
    records: Vec<Payment>,
}

impl Ladder {
    pub fn new(policy: Policy, cap: usize) -> Result<Ladder, LadderError> {
        if !policy.valid() || cap == 0 {
            return Err(LadderError::Policy);
        }
        Ok(Ladder {
            policy,
            cap,
            records: Vec::new(),
        })
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// Add a record; a request id is taken once.
    pub fn add(&mut self, p: Payment) -> Result<(), LadderError> {
        if self.get(p.id).is_some() {
            return Err(LadderError::Duplicate);
        }
        if self.records.len() >= self.cap {
            return Err(LadderError::Full);
        }
        self.records.push(p);
        Ok(())
    }

    pub fn get(&self, id: u64) -> Option<&Payment> {
        self.records.iter().find(|p| p.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Payment> {
        self.records.iter_mut().find(|p| p.id == id)
    }

    pub fn step(&self, id: u64, chain: &HeaderChain) -> Result<Step, LadderError> {
        self.get(id)
            .map(|p| p.step(chain, &self.policy))
            .ok_or(LadderError::UnknownId)
    }
}
