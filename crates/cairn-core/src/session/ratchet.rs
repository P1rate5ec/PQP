//! The §9 ratchet machine composed into the session (plan 2026-11-21, 1.7
//! send step 4 and receive step 5). `crate::ratchet::on_event` decides; it is
//! pure, so it runs before anything is changed and a refusal or a halt leaves
//! nothing to undo. This file reads the stored state into it and applies what
//! it decides, in place, for the caller's single commit (1.5). The chain
//! changes it names are in `session/epochs.rs`.

use cairn_primitives::{CheckedEntropy, Entropy};
use zeroize::Zeroize;

use super::commit::Undo;
use super::{place, Session};
use crate::chain::MAX_BLOCK;
use crate::error::{CoreError, FailureId, HaltCause};
use crate::frame::Plain;
use crate::ratchet::{
    RatchetCtx, RatchetEffect, RatchetEvent, RatchetOutcome, RatchetState, RefuseReason,
};
use crate::ShowError;

/// An outcome of the machine while the session holds it. However it goes,
/// applied or dropped on an error path, the whole buffer of its effects is
/// zeroed before it is given back: the elements (a step's `EpochKeys` among
/// them), and the bytes of a smaller effect that were never its fields nor
/// written by it, which may hold a stack copy of those keys (M7FR-2, line 612
/// and R10).
pub(super) struct Row(RatchetOutcome);

impl core::ops::Deref for Row {
    type Target = RatchetOutcome;

    fn deref(&self) -> &RatchetOutcome {
        &self.0
    }
}

impl Drop for Row {
    fn drop(&mut self) {
        let effects = &mut self.0.effects;
        effects.clear();
        effects.spare_capacity_mut().zeroize();
    }
}

/// The frame a send seals.
pub(super) enum Seal {
    /// DATA under the current sending chain.
    Data,
    /// DATA_RK carrying `x` and `absorb` (a proposal or its repeat).
    Rk { x: [u8; 32], absorb: bool },
    /// M5-WIRE: a CHUNK or ACK of the C1a rekey, its plaintext as given. No
    /// ratchet row runs for it.
    Control(crate::frame::FrameType),
}

/// What the ratchet decided for a SEND (1.7 send step 4).
pub(super) enum SendPlan {
    /// Turn at LIMIT with the RNG test failed: nothing is sealed and nothing
    /// is committed, only the error is shown (R7-33, M4b ruling 10).
    Nothing(ShowError),
    Frame {
        seal: Seal,
        /// R-04: DATA went out instead of a proposal (R7-14).
        notice: Option<ShowError>,
    },
}

impl Session {
    /// The LIMIT condition (R7-33): the next message entry lies in block
    /// 2^19 - 1, or no entry is left. Read from the stored position, so a
    /// reboot cannot lose it.
    pub(super) fn send_limit(&self) -> bool {
        match self.state.hot.send.next_position() {
            Ok((block, _, _)) => block.saturating_add(1) >= MAX_BLOCK,
            Err(_) => true,
        }
    }

    /// R7-12: the turn holder at c = 2^32 - 1 that finds LIMIT. Its SEND is
    /// `EpochLimit` from the machine, also when no entry is left.
    pub(super) fn at_epoch_limit(&self) -> bool {
        self.state
            .cold
            .ratchet
            .as_ref()
            .is_some_and(|r| r.cs == u32::MAX && r.state == RatchetState::Turn)
            && self.send_limit()
    }

    /// The machine over the stored ratchet. `None` for a session made by
    /// `establish`, which holds no ratchet (1.9). Changes nothing.
    fn ratchet_event<E: Entropy>(
        &self,
        event: RatchetEvent<'_>,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Option<Row>, CoreError> {
        let cold = &self.state.cold;
        let Some(ratchet) = cold.ratchet.as_ref() else {
            return Ok(None);
        };
        let ctx = RatchetCtx {
            limit: self.send_limit(),
            frames_in_epoch: self.state.hot.counters.cadence_a,
            rng_ok: rng.is_some(),
        };
        let queue = self.absorb_view()?;
        crate::ratchet::on_event(
            ratchet, &queue, &ctx, cold.role, &cold.fp_i, &cold.fp_r, &cold.th, event, rng,
        )
        .map(|outcome| Some(Row(outcome)))
    }

    /// Step 4 of a send. A refusal (`Reject(M10)` at Wait/LIMIT, `EpochLimit`
    /// at Turn/LIMIT with c = 2^32 - 1) changes nothing. With a proposal due,
    /// its chains, `RK_(c+1)` and `x_(c+1)` are in place when this returns.
    pub(super) fn ratchet_send<E: Entropy>(
        &mut self,
        rng: Option<&mut CheckedEntropy<E>>,
        undo: Option<&mut Undo>,
    ) -> Result<SendPlan, CoreError> {
        let Some(outcome) = self.ratchet_event(RatchetEvent::Send, rng)? else {
            return Ok(SendPlan::Frame {
                seal: Seal::Data,
                notice: None,
            });
        };
        let mut seal = None;
        let mut notice = None;
        for effect in &outcome.effects {
            match effect {
                RatchetEffect::Refuse(RefuseReason::RePairInPerson) => {
                    return Err(CoreError::EpochLimit)
                }
                RatchetEffect::Refuse(_) => return Err(CoreError::Reject(FailureId::M10)),
                RatchetEffect::ShowError(error) => notice = Some(*error),
                RatchetEffect::SendData => seal = Some(Seal::Data),
                RatchetEffect::SendProposal { x, absorb } => {
                    seal = Some(Seal::Rk {
                        x: *x,
                        absorb: *absorb,
                    });
                }
                // A SEND never switches and never halts (N11).
                _ => {}
            }
        }
        match (seal, notice) {
            (Some(seal), notice) => {
                self.apply_ratchet::<E>(outcome, undo)?;
                Ok(SendPlan::Frame { seal, notice })
            }
            (None, Some(error)) => Ok(SendPlan::Nothing(error)),
            (None, None) => Err(CoreError::Reject(FailureId::M10)),
        }
    }

    /// Step 5 of a receipt: the row of a frame opened under `epoch`. Pure. A
    /// receipt draws no entropy.
    pub(super) fn ratchet_frame<E: Entropy>(
        &self,
        epoch: u32,
        plain: &Plain,
    ) -> Result<Option<Row>, CoreError> {
        let event = match plain {
            Plain::DataRk {
                ratchet_pk, absorb, ..
            } => RatchetEvent::RxProposal {
                epoch,
                x: ratchet_pk,
                absorb: *absorb,
            },
            _ => RatchetEvent::RxData { epoch },
        };
        self.ratchet_event::<E>(event, None)
    }

    /// The halt an outcome asks for, if any: nothing else of it is applied.
    pub(super) fn halt_of(outcome: Option<&Row>) -> Option<HaltCause> {
        outcome?.effects.iter().find_map(|effect| match effect {
            RatchetEffect::Halt(cause) => Some(*cause),
            _ => None,
        })
    }

    /// Apply an outcome in place: the chains in the order the machine lists
    /// its effects, then the cold fields. Every secret is moved, never copied
    /// (N5); what is replaced is wiped where it lay (`RK_c`, `x_c`, the popped
    /// key). The cold record is written by the caller's commit iff a cold
    /// field changed (`cold_dirty`, §8 commit step 2); `undo`, when given,
    /// first takes a wiped copy of that record, so a failed commit can put it
    /// back (1.5).
    pub(super) fn apply_ratchet<E: Entropy>(
        &mut self,
        mut row: Row,
        undo: Option<&mut Undo>,
    ) -> Result<(), CoreError> {
        let outcome = &mut row.0;
        let state = outcome.state.take();
        let cs = outcome.cs.take();
        let rk = outcome.rk.take();
        let peer_x = outcome.peer_x.take();
        let own = outcome.own.take();
        let pop = outcome.pop;
        let proposes = outcome
            .effects
            .iter()
            .any(|effect| matches!(effect, RatchetEffect::SendProposal { .. }));
        let effects = &mut outcome.effects;
        let changed = state.is_some()
            || cs.is_some()
            || rk.is_some()
            || peer_x.is_some()
            || own.is_some()
            || pop;
        if let Some(undo) = undo.filter(|_| changed) {
            undo.save_cold(&self.state.cold)?;
        }
        for effect in effects.iter_mut() {
            match effect {
                RatchetEffect::Stepped { next_epoch, keys } => {
                    self.step_chains(*next_epoch, keys)?;
                }
                RatchetEffect::Switched { cs } => self.switch_sending(*cs)?,
                _ => {}
            }
        }
        let cold = &mut self.state.cold;
        let Some(ratchet) = cold.ratchet.as_mut() else {
            return Err(CoreError::Reject(FailureId::S02));
        };
        if let Some(state) = state {
            ratchet.state = state;
        }
        if let Some(cs) = cs {
            ratchet.cs = cs;
        }
        if let Some(rk) = rk {
            ratchet.rk = rk;
        }
        if let Some((x, absorb)) = peer_x {
            ratchet.peer_x = Some(x);
            ratchet.peer_absorb = absorb;
        }
        if let Some(own) = own {
            place::put(&mut ratchet.own, own);
        }
        // M5-WIRE: a key the ratchet absorbed came from the absorb view;
        // the hook-placed queue first, else the rekey's one key, popped by
        // T10 (this party proposes) or T8/T9 (it accepted the peer's).
        let rekey_pop = pop && cold.queue.is_empty();
        if pop && !rekey_pop {
            drop(cold.queue.pop());
        }
        self.cold_dirty |= changed;
        if rekey_pop {
            self.pop_rekey_key::<E>(proposes)?;
        }
        Ok(())
    }
}
