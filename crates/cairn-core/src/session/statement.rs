//! Capability statements in a full session (proposed ruling R7-C8; draft
//! `docs/spec-drafts/v0.4/capabilities.md` §7.8): the application envelope
//! on receipt, the exchange gate, the limits a send obeys, the statement a
//! node's tick releases, and the restatement at load.
//!
//! The stored half is `state.hot.counters.caps`, written by the commit of the
//! call that changes it. This file holds the RAM half (draft §7.8.7: the
//! resend interval, the answer owed, the K-04 count and its "shown" mark, the
//! K-08 "shown" mark), changed only after a commit succeeded.

use alloc::vec::Vec;
use cairn_primitives::{CheckedEntropy, Entropy};
use cairn_store::{Medium, SessionStatus, Store};
use zeroize::Zeroizing;

use super::{Released, Session};
use crate::audit::Audit;
use crate::caps::{
    self, decode_statement, encode_statement, CapsFailure, CapsView, Judged, Limits, APP_CAPS,
    APP_TYPE_LEN, APP_USER, RESEND_CEILING_MS, RESEND_GAP_MS,
};
use crate::error::CoreError;
use crate::frame::Plain;
use crate::resync::{self, MessageGate};

/// RAM only; restarts at boot (draft §7.8.5 "Sending", §7.8.7).
#[derive(Clone, Copy, Debug)]
pub(super) struct CapsRam {
    /// The configured base resend interval (`NodeConfig::caps_resend_gap_ms`).
    base_gap_ms: u64,
    /// The interval now: the base, doubling after each resend to the ceiling.
    gap_ms: u64,
    /// When this session last released a statement frame.
    last_sent_ms: Option<u64>,
    /// An accepted statement asked for an answer (§7.8.5 "Acknowledgement").
    reply_owed: bool,
    /// The owed statement is due at the next poll, whatever the interval
    /// (K-06, and K-04, K-05 or a K-09 send while owed).
    due_now: bool,
    /// K-04 frames refused since load (`CapsView::oversize_frames`).
    oversize: u32,
    /// K-04 was shown and no frame of this session was accepted since.
    oversize_shown: bool,
    /// K-08 was shown at this boot.
    k08_shown: bool,
    /// When a K-09-refused send last made the statement due (C8O-23).
    gated_due_ms: Option<u64>,
    /// A row for the node to show for this peer, taken by `take_caps_shown`.
    shown: Option<CapsFailure>,
    /// D-BOOT (draft §7.8.5 "After a boot"): the generation stated at this
    /// boot's load, 0 when the load owed no boot RESYNC. RAM only.
    boot_gen: u32,
    /// R1D: the announced block the repeat runs for (its pacing is
    /// `Session::boot_again`).
    again_block: u32,
    /// Internet-slice draft §1.2: the node is configured with a mailbox
    /// layer (`NodeConfig::mailbox_control`), so the own statement carries
    /// feature bit 0. Set at creation and at load, never after.
    mailbox: bool,
    /// Contacts draft §7.8.1 change (P2S-1): the node runs a contacts layer
    /// (`NodeConfig::contacts`), so types 0x03 and 0x04 are taken for it.
    /// RAM only, stated nowhere; set by the node after creation and load.
    contacts: bool,
}

impl Default for CapsRam {
    fn default() -> Self {
        Self {
            base_gap_ms: RESEND_GAP_MS,
            gap_ms: RESEND_GAP_MS,
            last_sent_ms: None,
            reply_owed: false,
            due_now: false,
            oversize: 0,
            oversize_shown: false,
            k08_shown: false,
            gated_due_ms: None,
            shown: None,
            boot_gen: 0,
            again_block: 0,
            mailbox: false,
            contacts: false,
        }
    }
}

/// What the envelope checks of §7.8.1 and the rows of §7.8.6 decided for one
/// authentic DATA or DATA_RK frame, before any §9 row.
pub(super) enum App {
    /// Not a full session, or not a message frame: v0.3 bodies.
    Legacy,
    /// A DATA_RK frame with an empty body: no application message.
    Empty,
    /// A user message with content: delivered after the commit.
    User,
    /// An empty user message: M-06 (draft "Application types").
    EmptyUser,
    /// A valid statement and what accepting it decides.
    Statement { judged: Judged, wants_ack: bool },
    /// Internet-slice draft §1.1: a mailbox control message with content,
    /// own feature bit 0 set: handed to the mailbox layer after the commit.
    Control,
    /// Contacts draft §7.8.1 change (P2S-1): type 0x03 or 0x04 on a node with
    /// a contacts layer, handed to it after the commit with its type byte.
    Contact,
    /// Dropped before any §9 row: the row, and whether it is counted.
    Refuse(CapsFailure, bool),
}

impl Session {
    /// The configured base resend interval (`NodeConfig::caps_resend_gap_ms`).
    pub(crate) fn set_caps_resend_gap(&mut self, gap_ms: u64) {
        self.caps.base_gap_ms = gap_ms;
        self.caps.gap_ms = gap_ms;
    }

    /// Internet-slice draft §1.2: whether this node states feature bit 0.
    /// Called before `restate_at_load` and before a creation's commit.
    pub(super) fn set_mailbox_control(&mut self, mailbox: bool) {
        self.caps.mailbox = mailbox;
    }

    /// Contacts draft §7.8.1 change (P2S-1): whether types 0x03 and 0x04 are
    /// taken for the node's contacts layer.
    pub(crate) fn set_contacts(&mut self, contacts: bool) {
        self.caps.contacts = contacts;
    }

    /// Whether this session takes contacts messages (P2S-1).
    pub(super) fn contacts_on(&self) -> bool {
        self.caps.contacts
    }

    /// What this side states (draft §7.8.2 "What a side states", with
    /// feature bit 0 of the internet-slice draft §1.2).
    pub(super) fn own_caps(&self) -> caps::Capabilities {
        caps::Capabilities::of(&self.profile).with_mailbox_control(self.caps.mailbox)
    }

    /// Internet-slice draft §1.1: the refusals of `send_control` that come
    /// before any change, after `Halted` and `Pending`: K-10 while either
    /// side's feature bit 0 is clear (the peer's is read from its accepted
    /// statement; none accepted is clear), then an empty content, then
    /// `BodyTooLong` when `1 + len(content)` exceeds B (§7.8.4). Not K-09.
    pub(super) fn control_send_check(&self, content: &[u8]) -> Result<(), CoreError> {
        let st = &self.state.hot.counters.caps;
        let peer_bit = st.peer_caps().is_some_and(|peer| peer.mailbox_control());
        if !self.is_full() || !st.own.mailbox_control() || !peer_bit {
            return Err(CoreError::Capability(CapsFailure::K10));
        }
        if content.is_empty() {
            return Err(CoreError::BodyEmpty);
        }
        if content.len() > self.caps_limits().max_user_body {
            return Err(CoreError::BodyTooLong);
        }
        Ok(())
    }

    /// The capability state of a full session; `None` for a legacy one.
    pub fn capabilities(&self) -> Option<CapsView> {
        if !self.is_full() {
            return None;
        }
        let st = self.state.hot.counters.caps;
        Some(CapsView {
            own_generation: st.own_generation,
            own: st.own,
            peer: st.peer_caps().map(|peer| (st.peer_generation, peer)),
            acked: st.acked,
            limits: self.caps_limits(),
            oversize_frames: self.caps.oversize,
        })
    }

    /// The largest user content a send takes now: `None` for a legacy
    /// session or while the exchange gate refuses sends (K-09), after a boot
    /// too until its statement is acknowledged.
    pub fn max_user_body(&self) -> Option<usize> {
        let st = self.state.hot.counters.caps;
        (self.is_full() && st.send_open() && !self.boot_owed())
            .then(|| self.caps_limits().max_user_body)
    }

    /// D-BOOT (draft §7.8.5 "After a boot"): the generation this boot
    /// stated is not yet acknowledged by the peer.
    pub(super) fn boot_owed(&self) -> bool {
        let g = self.caps.boot_gen;
        g != 0 && self.state.hot.counters.caps.acked < g
    }

    /// R1D (draft §7.8.5 "After a boot"): while this boot is owed and the
    /// session is not capped, the last RESYNC again, byte for byte, at line
    /// 606's pacing (60 s, doubling, up to one hour) from the first poll
    /// after its block was announced; the acknowledgement that opens the
    /// gate stops it. Nothing is sealed or written. Called by `poll` when
    /// it releases no other RESYNC.
    pub(super) fn boot_resync_again(&mut self) -> Vec<Vec<u8>> {
        if !self.boot_owed() || self.capped_now() {
            return Vec::new();
        }
        let st = &self.state.hot.send_resync;
        let (Some(last), announced) = (st.last.as_ref(), st.announced) else {
            return Vec::new();
        };
        if announced == 0 {
            return Vec::new();
        }
        let frame = last.frame.to_vec();
        let now = self.now_ms;
        if self.caps.again_block != announced {
            // The block's own RESYNC is the reply at 0 s of line 606's
            // pacing; the repeats follow at 60 s, 180 s, 420 s, ...
            self.caps.again_block = announced;
            self.boot_again.reset();
            let _ = self.boot_again.allow(now);
            return Vec::new();
        }
        if !self.boot_again.allow(now) {
            return Vec::new();
        }
        alloc::vec![frame]
    }

    /// Draft §7.8.4: this side's profile and the peer's accepted statement.
    pub(super) fn caps_limits(&self) -> Limits {
        let own = caps::Capabilities::of(&self.profile);
        let peer = self.state.hot.counters.caps.peer_caps();
        caps::limits(&own, peer.as_ref())
    }

    /// The refusals of a full session's user send (draft §7.8.5 gate,
    /// §7.8.4): K-09 before the peer acknowledged a statement, then
    /// `BodyTooLong` above the limit. The refusal after a boot is
    /// `send_check`'s last (§7.8.5 "After a boot").
    pub(super) fn caps_send_check(&self, body: &[u8]) -> Result<(), CoreError> {
        if !self.state.hot.counters.caps.send_open() {
            return Err(CoreError::Capability(CapsFailure::K09));
        }
        if body.len() > self.caps_limits().max_user_body {
            return Err(CoreError::BodyTooLong);
        }
        Ok(())
    }

    /// C8O-23 (controller's ruling; draft §7.8.5 "Sending"): a send refused
    /// by K-09 makes the owed statement due at the next tick, at most once
    /// per base resend interval since the last statement this rule made due.
    /// RAM only.
    pub(super) fn note_gated_send(&mut self, now_ms: u64) {
        if !self.state.hot.counters.caps.owed() {
            return;
        }
        let base = self.caps.base_gap_ms;
        let passed = self
            .caps
            .gated_due_ms
            .is_none_or(|last| now_ms < last || now_ms.saturating_sub(last) >= base);
        if passed {
            self.caps.gated_due_ms = Some(now_ms);
            self.caps.due_now = true;
        }
    }

    /// The user body wrapped as an application message (§7.8.1).
    pub(super) fn user_message(body: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(body.len().saturating_add(APP_TYPE_LEN)));
        out.push(APP_USER);
        out.extend_from_slice(body);
        out
    }

    /// §7.8.1 and §7.8.6 on an authentic frame's plaintext, before any §9
    /// row (draft "Changes", §7.4 step 6). Pure.
    pub(super) fn app_check(&self, plain: &Plain) -> App {
        if !self.is_full() {
            return App::Legacy;
        }
        let body = match plain {
            Plain::Data { body } | Plain::DataRk { body, .. } => body,
            _ => return App::Legacy,
        };
        let Some(&ty) = body.first() else {
            return App::Empty;
        };
        let own = caps::Capabilities::of(&self.profile);
        if body.len() > usize::from(own.max_body) {
            return App::Refuse(CapsFailure::K05, true);
        }
        let st = &self.state.hot.counters.caps;
        let content = body.get(APP_TYPE_LEN..).unwrap_or_default();
        match ty {
            APP_USER if content.is_empty() => App::EmptyUser,
            APP_USER if !st.receive_open() => App::Refuse(CapsFailure::K09, true),
            APP_USER => App::User,
            APP_CAPS => match decode_statement(content) {
                Err(CapsFailure::K02) => App::Refuse(CapsFailure::K02, false),
                Err(row) => App::Refuse(row, true),
                Ok(statement) => {
                    let judged = caps::judge(st, &statement);
                    if judged.refused {
                        App::Refuse(CapsFailure::K03, false)
                    } else {
                        App::Statement {
                            judged,
                            wants_ack: statement.wants_ack,
                        }
                    }
                }
            },
            // Internet-slice draft §1.1: with the own bit clear, K-07 below.
            caps::APP_MAILBOX if st.own.mailbox_control() => {
                if content.is_empty() {
                    App::Refuse(CapsFailure::K11, true)
                } else {
                    App::Control
                }
            }
            // Contacts draft §7.8.1 change (P2S-1): with the node's contacts
            // layer off, K-07 below, as C8 says.
            caps::APP_INTRODUCTION | caps::APP_GROUP_KEY if self.caps.contacts => App::Contact,
            _ => App::Refuse(CapsFailure::K07, true),
        }
    }

    /// After the commit that dropped a frame as `row`: a K-05 while the own
    /// statement is owed makes it due (draft §7.8.5 "Receiving frames").
    pub(super) fn after_refused(&mut self, row: CapsFailure) {
        if row == CapsFailure::K05 && self.state.hot.counters.caps.owed() {
            self.caps.due_now = true;
        }
    }

    /// After the commit that accepted a statement: the answer owed, the
    /// restatement due, the row to show. `boot_owed`: this boot was owed
    /// before the statement; then a K-06 restatement becomes the generation
    /// the gate waits for, since the acknowledgement that moved the own
    /// generation names a statement made before the boot (§7.8.5 "After a
    /// boot").
    pub(super) fn after_statement(&mut self, judged: &Judged, wants_ack: bool, boot_owed: bool) {
        if judged.accepted && wants_ack {
            self.caps.reply_owed = true;
        }
        if judged.restate_now {
            self.caps.due_now = true;
            if boot_owed {
                self.caps.boot_gen = self.state.hot.counters.caps.own_generation;
            }
        }
        match judged.shown {
            Some(CapsFailure::K08) => self.show_k08(),
            Some(row) => self.caps.shown = Some(row),
            None => {}
        }
    }

    /// K-08 is shown once per session per boot.
    fn show_k08(&mut self) {
        if !core::mem::replace(&mut self.caps.k08_shown, true) {
            self.caps.shown = Some(CapsFailure::K08);
        }
    }

    /// A frame of this session was accepted: K-04 may be shown again.
    pub(super) fn caps_accepted(&mut self) {
        self.caps.oversize_shown = false;
    }

    /// K-04 (draft §7.8.6): a frame longer than this side's own `max_frame`
    /// under a tag this session holds. Nothing stored changes and no entry
    /// is used. Counted; `true` when it is to be shown (once until a frame of
    /// this session is accepted). An owed statement becomes due.
    pub(crate) fn note_oversize(&mut self) -> bool {
        self.caps.oversize = self.caps.oversize.saturating_add(1);
        if self.state.hot.counters.caps.owed() {
            self.caps.due_now = true;
        }
        !core::mem::replace(&mut self.caps.oversize_shown, true)
    }

    /// The row this session asks the node to show, if any.
    pub(crate) fn take_caps_shown(&mut self) -> Option<CapsFailure> {
        self.caps.shown.take()
    }

    /// Draft §7.8.5 "Change": a session loaded with a profile whose
    /// statement differs from the stored own fields states generation + 1
    /// with the new fields (in RAM; the next commit writes it, at the latest
    /// the one that seals the statement). At 2^32 - 1: K-08, nothing new.
    ///
    /// D-BOOT (§7.8.5 "After a boot"): with `boot_gate` (the node's load,
    /// `load_served`), a load that owes a boot RESYNC (the chain sealed
    /// anything before, G8; called after `boot`) states generation + 1
    /// whether the profile changed or not, and sends stay refused until the
    /// peer acknowledges that generation. Without it (the bare
    /// `Session::load`) only a changed profile is stated.
    pub(super) fn restate_at_load(&mut self, boot_gate: bool) {
        if !self.is_full() {
            return;
        }
        let want = self.own_caps();
        let boot = boot_gate && self.sync.boot_due;
        let st = &mut self.state.hot.counters.caps;
        if st.own_generation == 0 || (st.own == want && !boot) {
            return;
        }
        if st.own_generation == u32::MAX {
            self.show_k08();
            return;
        }
        st.own_generation = st.own_generation.saturating_add(1);
        st.own = want;
        if boot {
            self.caps.boot_gen = st.own_generation;
        }
    }

    /// Whether a statement leaves at a poll at `now_ms` (draft §7.8.5
    /// "Sending", "Acknowledgement").
    fn statement_due(&self, now_ms: u64) -> bool {
        let st = &self.state.hot.counters.caps;
        if st.own_generation == 0 {
            return false;
        }
        if self.caps.reply_owed {
            return true;
        }
        if !st.owed() {
            return false;
        }
        if self.caps.due_now {
            return true;
        }
        self.caps
            .last_sent_ms
            .is_none_or(|last| now_ms < last || now_ms.saturating_sub(last) >= self.caps.gap_ms)
    }

    /// The node's periodic poll of statements (draft §7.8.5 "Sending"): an
    /// owed statement or an answer, sent as an application message through
    /// the §9.2 SEND row like a user body, with the block-start RESYNC it
    /// needs, all released after the one commit. Held while capped or spent.
    /// Called by `poll` only, after its RESYNCs (`Node::tick` polls; `load`
    /// and the install's hello release no statement).
    ///
    /// # Errors
    /// As `send_message` from the ratchet on, with nothing released and the
    /// state put back.
    pub(crate) fn poll_statement<M: Medium, E: Entropy>(
        &mut self,
        store: &mut Store<M>,
        now_ms: u64,
        audit: &mut dyn Audit,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Released, CoreError> {
        if !self.is_full() || self.refuses_all() || self.status != SessionStatus::Paired {
            return Ok(Released::default());
        }
        if !self.statement_due(now_ms) {
            return Ok(Released::default());
        }
        let gate = resync::gate(
            &Self::params(),
            &self.send_view(),
            &self.state.hot.send_resync,
        );
        let may_send = match gate {
            MessageGate::Open | MessageGate::Limit => true,
            MessageGate::Spent => self.at_epoch_limit(),
            MessageGate::Capped => false,
        };
        if !may_send {
            return Ok(Released::default());
        }
        self.tick(now_ms);
        let statement = self.state.hot.counters.caps.statement();
        let mut body = Vec::with_capacity(APP_TYPE_LEN + caps::STATEMENT_LEN);
        body.push(APP_CAPS);
        body.extend_from_slice(&encode_statement(&statement));
        let mut undo = self.undo_point()?;
        let result = self.send_staged::<M, E>(store, &body, audit, rng, &mut undo);
        if result.is_err() {
            self.roll_back(undo);
        }
        self.ensure_window();
        if let Ok(released) = &result {
            if !released.frames.is_empty() {
                self.statement_sent(now_ms);
            }
        }
        result
    }

    /// RAM after a committed statement frame: a timer-driven resend doubles
    /// the interval up to the ceiling, except while this boot is owed, when
    /// it keeps the base interval (§7.8.5 "After a boot"); the answer and the
    /// due mark are served.
    fn statement_sent(&mut self, now_ms: u64) {
        let boot_owed = self.boot_owed();
        let ram = &mut self.caps;
        let resend = ram.last_sent_ms.is_some() && !ram.reply_owed && !ram.due_now;
        if resend && boot_owed {
            ram.gap_ms = ram.base_gap_ms;
        } else if resend {
            let ceiling = RESEND_CEILING_MS.max(ram.base_gap_ms);
            ram.gap_ms = ram.gap_ms.saturating_mul(2).min(ceiling);
        }
        ram.last_sent_ms = Some(now_ms);
        ram.reply_owed = false;
        ram.due_now = false;
    }
}
