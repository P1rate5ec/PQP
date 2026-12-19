//! The RESYNCs a call owes after its main step (plan 2026-11-21, 1.5 B1,
//! 1.7 receive steps 11 and 12): the obligations a receipt leaves, the
//! emission commit, `poll`, and the boot RESYNC of `load` (G8).

use alloc::vec::Vec;
use cairn_primitives::{CheckedEntropy, Entropy};
use cairn_store::{Medium, SessionStatus, Store};

use super::sync::{bit, has, Applied};
use super::{Notice, Released, Session, ShowError};
use crate::audit::Audit;
use crate::error::{CoreError, FailureId};
use crate::resync::{DecisionPoint, ResyncDecision, ResyncRule};

impl Session {
    /// After an accepted frame other than a reopened kept RESYNC: rule (c)
    /// (G10) and the deferred boot RESYNC once not capped (G8).
    pub(super) fn receipt_rules(&self, owed: u8) -> u8 {
        let mut owed = owed;
        if self.rule_c_due() {
            owed |= bit(ResyncRule::ReportStale);
        }
        if self.sync.boot_due && !self.capped_now() {
            owed |= bit(ResyncRule::Boot);
        }
        owed
    }

    /// The emission commit (1.7 receive step 12, B1): the decision at `Reply`
    /// for what the receipt left owed. A fresh RESYNC is committed on its
    /// own; if that commit fails the state is the receipt's, nothing is
    /// released and `ShowError(CommitFailed)` is added.
    pub(super) fn emit<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        owed: u8,
        audit: &mut dyn Audit,
        released: &mut Released,
    ) {
        let set = self.with_capped_bit(owed);
        if set == 0 {
            return;
        }
        let decision = self.decide_now(set, DecisionPoint::Reply);
        let served = self.serves_rule_g(&decision);
        match self.release_decision::<M, E>(store, decision, audit) {
            Ok(frames) => released.frames.extend(frames),
            Err(_) => released
                .notices
                .push(Notice::ShowError(ShowError::CommitFailed)),
        }
        if has(owed, ResyncRule::PeerBehind) && !served {
            self.rule_g_pending();
        }
    }

    /// A decision carried out: a fresh RESYNC sealed and committed on its
    /// own (on failure the state is put back and nothing is released), F
    /// byte-identically, or nothing.
    pub(super) fn release_decision<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        decision: ResyncDecision,
        audit: &mut dyn Audit,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        let before = self.snapshot()?;
        let ram = self.sync;
        let result = match self.apply_decision(decision, audit.wants_digests()) {
            Ok(Some(Applied::Fresh(frame, event))) => self
                .stage_hot(alloc::vec![frame], event.into_iter().collect(), false)
                .and_then(|staged| {
                    self.commit_and_release::<M, E>(store, staged, None, FailureId::M08, audit)
                })
                .map(|released| released.frames),
            Ok(Some(Applied::Again(frame))) => return Ok(alloc::vec![frame]),
            Ok(None) => return Ok(Vec::new()),
            Err(error) => Err(error),
        };
        if result.is_err() {
            self.restore(&before);
            self.sync = ram;
        }
        result
    }

    /// Owed RESYNCs (rules (a), (c) and (d) while due) and, while capped,
    /// rule (e) or F byte-identically (G7; decisions.md 2026-11-23, M3 item
    /// 5). An uncapped session with nothing owed seals and writes nothing.
    ///
    /// # Errors
    /// `Halted`, `Pending`, before anything; `Reject(M08)` or `Store(e)` when
    /// the commit of a fresh RESYNC fails, with nothing released and
    /// `encode_state()` unchanged.
    ///
    /// R7-C8 (draft §7.8.5 "Sending"): a full session's owed statement or
    /// answer leaves here, after any RESYNC, as an application message
    /// through the §9.2 SEND row. When the statement's commit fails after
    /// RESYNCs were committed, those RESYNCs are released and the statement
    /// stays due; with no RESYNC the statement's error is returned. When that
    /// commit stopped the store (`Reject(M08)`), the released RESYNCs come
    /// with `ShowError(CommitFailed)`, as on the reply path (M-08, ruling of
    /// 2026-11-30); a refusal or a store already stopped adds nothing.
    pub fn poll<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        monotonic_ms: u64,
        audit: &mut dyn Audit,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        let mut rng = rng;
        let mut released = self.poll_resync::<M, E>(store, monotonic_ms, audit)?;
        match self.poll_statement::<M, E>(store, monotonic_ms, audit, rng.as_deref_mut()) {
            Ok(statement) => {
                released.frames.extend(statement.frames);
                released.notices.extend(statement.notices);
                // M5-WIRE: the rekey's DUE, REFILL and paced SLOT.
                match self.poll_rekey::<M, E>(store, audit, rng) {
                    Ok(rekey) => {
                        released.frames.extend(rekey.frames);
                        released.notices.extend(rekey.notices);
                    }
                    Err(error) if released.frames.is_empty() => return Err(error),
                    // W-1: the halt is committed. A halted session sends
                    // nothing (§10.3), so what this poll sealed before it
                    // is dropped and the caller reports the halt.
                    Err(error @ CoreError::HaltedBy(_)) => return Err(error),
                    Err(CoreError::Reject(FailureId::M08)) => released
                        .notices
                        .push(Notice::ShowError(ShowError::CommitFailed)),
                    Err(_) => {}
                }
                Ok(released)
            }
            Err(error) if released.frames.is_empty() => Err(error),
            Err(CoreError::Reject(FailureId::M08)) => {
                released
                    .notices
                    .push(Notice::ShowError(ShowError::CommitFailed));
                Ok(released)
            }
            Err(_) => Ok(released),
        }
    }

    /// `poll` without statements: the RESYNC rules alone (the install's
    /// hello, rebuild plan; a statement leaves at a later tick).
    ///
    /// # Errors
    /// As `poll`.
    pub(crate) fn poll_resync<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        monotonic_ms: u64,
        audit: &mut dyn Audit,
    ) -> Result<Released, CoreError> {
        if self.refuses_all() {
            return Err(CoreError::Halted);
        }
        if self.status == SessionStatus::Pending {
            return Err(CoreError::Pending);
        }
        self.tick(monotonic_ms);
        let rules = self.poll_rules();
        #[cfg(feature = "test-hooks")]
        let rules = rules | self.deferred;
        let owed = self.with_capped_bit(rules);
        if owed == 0 && !self.capped_now() {
            // D-BOOT, R1D (draft §7.8.5 "After a boot").
            return Ok(Released {
                frames: self.boot_resync_again(),
                ..Released::default()
            });
        }
        let decision = self.decide_now(owed, DecisionPoint::Poll);
        let mut frames = self.release_decision::<M, E>(store, decision, audit)?;
        if frames.is_empty() {
            // D-BOOT, R1D: nothing else released (never while capped).
            frames = self.boot_resync_again();
        }
        #[cfg(feature = "test-hooks")]
        {
            self.deferred = 0;
        }
        Ok(Released {
            frames,
            deliver: None,
            notices: Vec::new(),
        })
    }

    /// G8 at `load`: rule (a) (and rule (c) from stored state, N10) decided
    /// at `Load`. A fresh RESYNC is committed before it is released; while
    /// capped with a capped announcement nothing is released (decisions.md
    /// 2026-11-23, M3 item 6).
    pub(super) fn boot_resync<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        audit: &mut dyn Audit,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        let mut owed = 0u8;
        if self.sync.boot_due {
            owed |= bit(ResyncRule::Boot);
        }
        if self.rule_c_due() {
            owed |= bit(ResyncRule::ReportStale);
        }
        let owed = self.with_capped_bit(owed);
        if owed == 0 {
            return Ok(Vec::new());
        }
        match self.decide_now(owed, DecisionPoint::Load) {
            decision @ ResyncDecision::Fresh { .. } => {
                self.release_decision::<M, E>(store, decision, audit)
            }
            ResyncDecision::Retransmit | ResyncDecision::Nothing => Ok(Vec::new()),
        }
    }
}
