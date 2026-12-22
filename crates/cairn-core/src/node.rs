//! The node: every session of one device over one store (plan Task 15, as
//! amended by the rebuild plan's Q-1, Q-3, Q-5 and Q-10).
//!
//! This is the one place a checked entropy source is constructed (threat
//! T7): [`Node::boot`] wraps the platform source, and every later draw goes
//! through that value. Every frame and every body the node outputs was
//! committed by the call that produced it (§7.3 step 4, §7.4 step 7); a
//! failure outputs nothing that depends on it.
//!
//! Every session is one `Session::establish_full_as` made: it runs the
//! classical ratchet of §9, and every call of the node is one call of the
//! session API of rebuild plan 1.6.4 (`load_served`, `on_frame_shared`,
//! `send_message`, `poll`). Stored records without a ratchet (the retired
//! epoch-0 path) are not served. `node/rows.rs` holds the table and session
//! rows, `node/carrier.rs` the traffic.
//!
//! With the feature `pairing` the node also runs the controller link and the
//! pairing link (`wiring.rs`: §5 provisioning, §6.1, §6.2, §6.4, §12 after
//! Done). The C1a post-quantum rekey (M5-WIRE) runs in each session:
//! [`Node::tick`] polls its chunks, a CHUNK or ACK frame is tried like any
//! other, and [`Node::request_healing`] asks for an epoch. What it does not
//! do yet: a message queue, which Phase 1 does not have (Q-1, R7-37): a `send` to a capped
//! session returns [`CoreError::Capped`] and the node keeps no copy of the
//! body.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use cairn_primitives::{CheckedEntropy, Entropy};
use cairn_store::{
    BootReport, KeptMedium, Medium, SessionStatus, SessionTable, Store, StoreError, MAX_SESSIONS,
};
use zeroize::Zeroize;

use crate::audit::{Audit, NoAudit};
use crate::caps::{CapsFailure, CapsView};
use crate::error::{CoreError, FailureId};
use crate::profile::Profile;
use crate::session::{Diagnostics, Session, SessionView};
use crate::Fingerprint;
use outputs::Outputs;
use rows::{Held, Row};

mod carrier;
mod inbox;
mod outputs;
mod rows;
#[cfg(feature = "pairing")]
mod wiring;
#[cfg(feature = "pairing")]
pub use wiring::PairingSaveGate;

/// Bytes of each of the two startup-test draws. This build's choice, not a
/// specification value: the startup test's parameters are a Phase 3 choice
/// (§6.5, §15). Two draws let the continuous test's repeat check run once.
const STARTUP_SAMPLE: usize = 32;

/// Node settings. `max_queued` of the Phase 1 plan is gone: the node holds no
/// message queue (rebuild plan Q-1, R7-37).
#[derive(Clone, Copy, Debug)]
pub struct NodeConfig {
    pub profile: Profile,
    /// §12 busy-mesh pacing. Not read yet: chunk pacing comes with `slot`.
    pub busy_mesh: bool,
    /// Q-3: the least time between two boot RESYNCs that [`Node::tick`]
    /// releases. Boot releases the first one at once.
    pub boot_resync_gap_ms: u64,
    /// §7.6 "Send cap": a capped sender retransmits its last RESYNC "at the
    /// carrier's pacing". The least time [`Node::tick`] leaves between two
    /// frames of a capped session. 60 seconds by default, the interval of the
    /// reply rule (f): a peer answers no more often than that.
    pub capped_resync_gap_ms: u64,
    /// R7-C8 (draft §7.8.3): the base interval between two statement frames
    /// of a session whose statement is not acknowledged; it doubles after
    /// each resend up to one hour. 60 seconds by default. RAM only.
    pub caps_resend_gap_ms: u64,
    /// The platform's RNG startup test (§6.5), run at every boot on two
    /// draws taken through the checked source. Its parameters are a Phase 3
    /// choice; the continuous test of `CheckedEntropy` runs on every draw.
    pub rng_startup_test: fn(&[u8]) -> bool,
    /// R7-C11 (draft `docs/spec-drafts/v0.4/inbox.md` §8.6): receipt-durable
    /// delivery. `None` (the default) keeps v0.3's delivery; a body already
    /// held in a record is still released and removed (§8.6.5).
    pub inbox: Option<InboxConfig>,
    /// Internet-slice draft §1.2 (`docs/spec-drafts/v0.4/internet-slice.md`,
    /// a proposal, AI-written, no human review): the node is configured with
    /// a mailbox layer. Its sessions then state feature bit 0, accept
    /// application type 0x02 for [`Node::take_controls`] and may
    /// [`Node::send_control`]. `false` (the default) keeps C8: 0x02 is K-07.
    pub mailbox_control: bool,
    /// Contacts draft §7.8.1 change (`docs/spec-drafts/v0.4/contacts.md`,
    /// P2-SESSION, proposed ruling P2S-1, not adopted; AI-written, no human
    /// review): the node runs a contacts layer. Its full sessions then accept
    /// application types 0x03 (introduction) and 0x04 (group sender key) for
    /// [`Node::take_contact_messages`], never as user messages, and may
    /// [`Node::send_contact`]. `false` (the default) keeps C8: both are K-07.
    pub contacts: bool,
}

/// The inbox's one setting (draft §8.6.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InboxConfig {
    /// The largest core hot bytes a hot record slot of this platform holds,
    /// excluding the 27-byte record frame and the 46-byte hot envelope: a
    /// slot holds this plus 73 bytes. The platform's word; the node cannot
    /// measure it.
    pub record_plaintext_bytes: u32,
}

impl Default for InboxConfig {
    /// v0.3 §8 line 687, "Record size bound": "at most 11,932 bytes of
    /// plaintext (2 x 1,700 + 3 x 1,616 + 3,584 + 100)" (draft §8.6.4,
    /// "default 11,932").
    fn default() -> Self {
        Self {
            record_plaintext_bytes: 2 * 1_700 + 3 * 1_616 + 3_584 + 100,
        }
    }
}

impl InboxConfig {
    /// The largest content a new body may have (draft §8.6.4: `11 + len <=
    /// record_plaintext_bytes - hot_bound()`), or `None` when no body could
    /// be held (H-04).
    fn budget(self) -> Option<usize> {
        let figure = usize::try_from(self.record_plaintext_bytes).ok()?;
        let room = figure.checked_sub(crate::codec::hot_bound())?;
        if room < crate::session::inbox::LEAST_HELD {
            return None;
        }
        room.checked_sub(crate::session::inbox::WRAPPER_FIXED)
    }
}

/// Draft §8.6.2 "Identifier", Total: `th || dir || epoch || counter`.
pub const INBOX_ID_LEN: usize = crate::session::inbox::ID_LEN;

/// The identifier of a held body (draft §8.6.2): `th` (32) `|| dir` (1)
/// `|| epoch` (u32 big-endian) `|| counter` (u32 big-endian) of the entry
/// that opened it. Computed by the receiver; never carried by any frame.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct InboxId(pub [u8; INBOX_ID_LEN]);

/// What [`Node::kept`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeptReport {
    /// A loaded session holds a body under exactly that id; it is marked.
    Marked,
    /// Nothing is held under that id; nothing changed.
    NotHeld,
}

impl NodeConfig {
    /// `profile`, no busy-mesh pacing, a 1-second boot RESYNC gap, a 60-second
    /// gap between frames of a capped session and a startup test that adds
    /// nothing to the continuous test.
    #[must_use]
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            busy_mesh: false,
            boot_resync_gap_ms: 1_000,
            capped_resync_gap_ms: 60_000,
            caps_resend_gap_ms: 60_000,
            rng_startup_test: no_extra_test,
            inbox: None,
            mailbox_control: false,
            contacts: false,
        }
    }
}

fn no_extra_test(_sample: &[u8]) -> bool {
    true
}

/// What a call asks the platform to do. A `Carrier` frame and a `Deliver`
/// body are output only after the commit that records them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Output {
    Carrier {
        peer: Fingerprint,
        frame: Vec<u8>,
    },
    Deliver {
        peer: Fingerprint,
        body: Vec<u8>,
    },
    Status {
        peer: Option<Fingerprint>,
        status: Status,
    },
    /// Bytes for the pairing link: §6.2 pairing link records, or §12 fast
    /// link records once this device's pairing run reached Done (§6.2,
    /// revision 6).
    PairingLink(Vec<u8>),
    /// One controller message for this node's phone (§6.1), `msg_type ||
    /// body`; the controller link's own framing delimits it.
    Controller(Vec<u8>),
    /// R7-C11 (draft §8.6.3): a user message the session holds, output after
    /// the receipt commit that holds it returned and again at every boot
    /// that loads it, always under the same `id`. The platform stores `body`
    /// durably, then calls [`Node::kept`]; until then the session accepts
    /// no frame (H-05). `body` is the content without its type byte.
    Received {
        peer: Fingerprint,
        id: InboxId,
        body: Vec<u8>,
    },
}

/// Internet-slice draft §1.1 (a proposal; AI-written, no human review): the
/// content of one mailbox control message (application type 0x02, without
/// its type byte), for the mailbox layer. Taken with
/// [`Node::take_controls`]; never an [`Output`], so the platform cannot show
/// it as a user message. The core does not parse it. It can hold the
/// mailbox layer's secrets: the taker wipes it.
#[derive(Clone, PartialEq, Eq)]
pub struct Control {
    pub peer: Fingerprint,
    pub content: Vec<u8>,
}

impl core::fmt::Debug for Control {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Control({} bytes)", self.content.len())
    }
}

/// The most control messages a node holds for [`Node::take_controls`]; a
/// node policy, not a wire value. One more drops the oldest (see there).
pub const MAX_HELD_CONTROLS: usize = 64;

/// What the node did with one carrier frame (draft §1.3), computed from the
/// path the frame took and what its receipt commit did. Exactly one per frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disposition {
    /// This frame's receipt commit returned, or it reopened a kept RESYNC
    /// entry that commits nothing (§7.4 step 7): the frame's entry is
    /// consumed or deliberately reopened. Also a frame refused by a row that
    /// erases its entry and commits (M-05 to M-07, the erasing K-rows). A
    /// later store error in the same call does not change it.
    Accepted,
    /// No session holds the frame's tag, or it is shorter than a frame or of
    /// an unknown type, or CHUNK or ACK (M-01 to M-03). Nothing committed.
    NoTag,
    /// A held entry was tried or named and the frame was refused with nothing
    /// committed and the entries kept (M-04, K-04, a refusal after AEAD-Open
    /// that the session rolled back).
    Kept,
    /// The receipt commit of an authentic frame was tried and did not return
    /// (M-09, a refused commit, a stopped store). The stored state may
    /// already be the new one if the failure came at the commit's last step;
    /// the entry may then be consumed although this value is reported.
    NotCommitted,
}

/// What the phone shows (§6.1 RESULT and the §13 actions).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// §7.6 send cap: the session cannot send until the peer is heard.
    WaitingForPeer,
    /// R7-37: the session was capped and may now accept messages. A hint;
    /// [`SessionRow::capped`] is the level.
    CapReleased,
    /// The session halted (§10.3): only a new pairing in person helps.
    RePairInPerson,
    /// §13 S-01, S-02: the session did not load, or holds no ratchet. Its row
    /// and records stay until DELETE_SESSION or a new pairing.
    SessionLost,
    /// §6.5, P-10: the RNG startup test failed; R-04, with the peer: a ratchet
    /// proposal could not be made.
    RngError,
    /// §13 M-08, M-09, S-04: a store commit failed.
    StoreError,
    PairingFailed(FailureId),
    /// A pairing ended on a §6.4 Fail row that has no §13 row: CANCEL, a
    /// START during the run, or an internal refusal.
    PairingStopped,
    /// A controller message refused outside a pairing: P-11 (§6.1), P-13
    /// (CERT_INSTALL, the previous certificate kept) or P-14.
    Refused(FailureId),
    Paired,
    Pending,
    /// R7-C8: a capability row of draft §7.8.6 for this peer (K-01 to K-09).
    /// K-04 is not authenticated: its text must not blame the peer. K-09 says
    /// that the exchange with this contact is not complete.
    Capability(CapsFailure),
    /// R7-C11 H-05 (draft §8.6.5): "waiting for the platform to store a
    /// message". Not authenticated: its text must not blame the peer.
    Unkept,
    /// R7-C11 H-01: "message not held": a body above the budget, delivered
    /// as in v0.3 (`Deliver`), lost at a cut as in v0.3.
    NotHeld,
    /// R7-C11 §8.6.6 (ruling of 2026-11-29, item O-6): a held body discarded
    /// with its session, shown for the peer by [`Node::delete_session`], by a
    /// replacing pairing and, on R, by the promotion that supersedes the old
    /// row (owed until the next call that shows the promotion, and at the
    /// latest the next [`Node::tick`]), when the removed row held a body the
    /// platform had not signalled. It is shown only after the removing commit
    /// returned. Not shown, and open: a deletion, a replacing pairing or a
    /// promotion whose commit outcome is unknown (the store stopped), a row
    /// that did not load, and residual O6-R3-3 recorded in
    /// `stages/00_design/output/decisions.md` (the list of owed discards is
    /// RAM, so a reboot before an owed discard is shown loses it).
    InboxDiscarded,
    /// Draft C1a §8 T13, §17 K7 (council round 2; AI-written, no human
    /// review): post-quantum healing with this peer has not completed an
    /// epoch for a further 600 user messages sent to it. The session keeps
    /// working. Not authenticated: its text must not blame the peer or name
    /// an attack (a quiet peer and a lossy path look the same).
    HealingStalled,
}

/// The status a new session is saved with (§6.4: R Pending, I Paired).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InstallStatus {
    Pending,
    Paired,
}

/// One row of the session table, as the node runs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionRow {
    pub peer: Fingerprint,
    /// The loaded session's status; `Lost` for a row lost or refused at this
    /// boot; the table's for a row out of service for this boot.
    pub status: SessionStatus,
    /// The session's levels and ratchet position; `None` for a row not served.
    pub view: Option<SessionView>,
}

impl SessionRow {
    /// §7.6 send cap (R7-37): the authoritative level.
    #[must_use]
    pub fn capped(&self) -> bool {
        self.view.is_some_and(|view| view.capped)
    }

    /// R7-33: a send now would be refused for LIMIT.
    #[must_use]
    pub fn limit(&self) -> bool {
        self.view.is_some_and(|view| view.limit)
    }
}

pub struct Node<M: Medium, E: Entropy> {
    store: Store<M>,
    rng: CheckedEntropy<E>,
    config: NodeConfig,
    rng_ok: bool,
    /// One per session index.
    rows: Vec<Row>,
    /// Boot RESYNCs sealed and committed at boot, not yet released (Q-3).
    held: VecDeque<Held>,
    /// R7-C11 O-6 (residuals O6-R3-1, O6-R3-2): one peer per unmarked body
    /// a returned promotion commit removed whose `Status::InboxDiscarded` was
    /// not output yet. Tied to no row, so removing a row drops nothing; each
    /// entry is output once, by the next call that shows a promotion,
    /// installs or deletes for its peer, and at the latest by the next
    /// [`Node::tick`] (O6L-1). At most `MAX_SESSIONS`.
    owed_discards: Vec<Fingerprint>,
    /// Internet-slice draft §1.1: control messages whose receipt commit
    /// returned, not yet taken by the mailbox layer. RAM only; at most
    /// [`MAX_HELD_CONTROLS`]. Wiped when dropped.
    controls: VecDeque<(Fingerprint, zeroize::Zeroizing<Vec<u8>>)>,
    /// P2S-1: contacts messages for [`Node::take_contact_messages`].
    contact_msgs: VecDeque<(Fingerprint, zeroize::Zeroizing<Vec<u8>>)>,
    last_release_ms: Option<u64>,
    /// The last value of [`Node::tick`]: rate only (§7.6).
    now_ms: u64,
    audit: Box<dyn Audit>,
    /// The controller link and the pairing link.
    #[cfg(feature = "pairing")]
    wiring: wiring::Wiring,
}

impl<M: Medium, E: Entropy> Node<M, E> {
    /// Run the RNG startup test, boot the store (§8), or format a blank
    /// medium, load every listed session, which seals one boot RESYNC per Paired
    /// session (§7.6 rule (a), R7-01, G8). The first is returned; [`Node::tick`]
    /// releases the rest (Q-3).
    ///
    /// # Errors
    /// [`FailureId::P10`] when the medium is blank and the RNG test failed (a
    /// record is created only after the test passed, §8); a store error when
    /// the global record does not boot (S-01 is [`StoreError::Lost`], also for
    /// a medium that holds sessions and cannot be formatted, R7-21).
    pub fn boot(
        medium: M,
        entropy: E,
        config: NodeConfig,
    ) -> Result<(Self, Vec<Output>), CoreError> {
        Self::boot_with_audit(medium, entropy, config, Box::new(NoAudit))
    }

    /// [`Node::boot`] with the audit hook in place from the start, so that
    /// the boot RESYNCs' `Sealed` events reach it (a harness that watches
    /// resync entries across reboots, S1 review N1).
    ///
    /// # Errors
    /// As [`Node::boot`].
    pub fn boot_with_audit(
        medium: M,
        entropy: E,
        config: NodeConfig,
        audit: Box<dyn Audit>,
    ) -> Result<(Self, Vec<Output>), CoreError> {
        // R7-C11 H-04: a configuration that can hold no body, refused before
        // any store access.
        if config.inbox.is_some_and(|inbox| inbox.budget().is_none()) {
            return Err(CoreError::InboxConfig);
        }
        let mut rng = CheckedEntropy::new(entropy);
        let rng_ok = startup_test(&mut rng, config.rng_startup_test);
        let mut outputs = Outputs::new();
        if !rng_ok {
            outputs.status(None, Status::RngError);
        }
        let store = match Store::boot_keeping(medium, &mut rng) {
            Ok((store, _report)) => store,
            Err(kept) if kept.error == StoreError::Lost => {
                if !rng_ok {
                    return Err(CoreError::Reject(FailureId::P10));
                }
                match Store::format_keeping(kept.medium, &mut rng) {
                    Ok(store) => store,
                    Err(kept) if kept.error == StoreError::Unavailable => {
                        return Err(CoreError::Store(StoreError::Lost))
                    }
                    Err(kept) => return Err(CoreError::Store(kept.error)),
                }
            }
            Err(kept) => return Err(CoreError::Store(kept.error)),
        };
        #[cfg(feature = "pairing")]
        let wiring = wiring::Wiring::load(store.secret_settings());
        let mut node = Self {
            store,
            rng,
            config,
            rng_ok,
            rows: (0..MAX_SESSIONS).map(|_| Row::default()).collect(),
            held: VecDeque::new(),
            owed_discards: Vec::with_capacity(MAX_SESSIONS),
            controls: VecDeque::new(),
            contact_msgs: VecDeque::new(),
            last_release_ms: None,
            now_ms: 0,
            audit,
            #[cfg(feature = "pairing")]
            wiring,
        };
        node.load_rows(&mut outputs);
        node.release_next_held(&mut outputs);
        Ok((node, outputs.into_vec()))
    }

    /// Every row of the table with the status the node runs it under, and the
    /// levels of 1.5 (capped, LIMIT) of each served session. Read only.
    pub fn sessions(&self) -> Vec<SessionRow> {
        (0..MAX_SESSIONS)
            .filter_map(|index| {
                let (peer, _) = self.entry(index)?;
                Some(SessionRow {
                    peer,
                    status: self.status_at(index)?,
                    view: self.session(index).map(Session::view),
                })
            })
            .collect()
    }

    /// The epoch, block and index of the entry the next [`Node::send`] to
    /// `peer` would use; `None` for an unknown peer, a session not loaded, or
    /// the counter limit. Read only. Every entry already used, before or
    /// after a boot, is below it, so an application can derive identifiers
    /// from it that never repeat within the session (the wallet link's ferry
    /// does). A proposal made by that send opens no new position: it goes out
    /// under the sending epoch (§9.2).
    pub fn send_position(&self, peer: &Fingerprint) -> Option<(u32, u32, u8)> {
        self.session(self.send_row_of(peer)?)?.next_send_position()
    }

    /// The pairing transcript hash `th` (§6) of the session [`Node::send`]
    /// to `peer` would use; `None` for an unknown peer or a session not
    /// loaded. Read only, and public (§9 keeps `th` with `fp_I` and `fp_R` as
    /// the session's public pairing values): it is new at every pairing run,
    /// so an application can tell a new session with the same peer from the
    /// one it started with (the wallet link binds each ferry to it). It
    /// carries no key material.
    pub fn session_th(&self, peer: &Fingerprint) -> Option<[u8; 32]> {
        let index = self.send_row_of(peer)?;
        self.session(index).map(Session::transcript_hash)
    }

    /// R7-C8: the capability state of the session [`Node::send`] to `peer`
    /// would use; `None` for an unknown peer or a session not loaded.
    pub fn capabilities(&self, peer: &Fingerprint) -> Option<CapsView> {
        self.session(self.send_row_of(peer)?)?.capabilities()
    }

    /// R7-C8 (draft §7.8.4): the largest user body [`Node::send`] to `peer`
    /// takes now; `None` for an unknown peer, a session not loaded, or while
    /// the exchange gate refuses sends (K-09).
    pub fn max_user_body(&self, peer: &Fingerprint) -> Option<usize> {
        self.session(self.send_row_of(peer)?)?.max_user_body()
    }

    /// M5-WIRE: the user asks for post-quantum healing with `peer` (draft
    /// §8 DUE, "a user request"). RAM only: the next [`Node::tick`] starts a
    /// rekey epoch when this side is the ek sender in Idle, or later when it
    /// becomes one; a reboot forgets the request.
    ///
    /// # Errors
    /// `UnknownPeer` for a peer with no loaded session.
    pub fn request_healing(&mut self, peer: &Fingerprint) -> Result<(), CoreError> {
        let index = self.send_row_of(peer).ok_or(CoreError::UnknownPeer)?;
        let session = self
            .rows
            .get_mut(index)
            .and_then(|row| row.session.as_mut())
            .ok_or(CoreError::UnknownPeer)?;
        session.request_healing();
        Ok(())
    }

    /// The §13 "count" diagnostics of a loaded session.
    pub fn diagnostics(&self, peer: &Fingerprint) -> Option<Diagnostics> {
        self.session(self.row_of(peer)?).map(Session::diagnostics)
    }

    /// R7-C11 H-01 (draft §8.6.4, §8.6.5; INB-R-5): how many user bodies
    /// above the inbox budget the session of `peer` delivered as in v0.3
    /// since it was loaded (RAM only, 0 at each load and with the inbox
    /// off). `None` for an unknown peer or a session not loaded. While a
    /// replacing pairing lists the peer twice, the row [`Node::send`] uses
    /// (the old, not Pending, one) is read. Read only.
    pub fn inbox_not_held(&self, peer: &Fingerprint) -> Option<u32> {
        self.session(self.send_row_of(peer)?)
            .map(Session::inbox_not_held)
    }

    /// `false` when the RNG startup test of this boot failed or the continuous
    /// test refused a draw since (§6.5).
    pub fn rng_ok(&self) -> bool {
        self.rng_ok
    }

    /// The audit hook of plan Task 17. Events carry digests, never keys.
    pub fn set_audit(&mut self, audit: Box<dyn Audit>) {
        self.audit = audit;
    }

    /// R7-C11 (draft §8.6.3 item 4): the platform has stored the body it was
    /// given under `id` durably. Commits nothing. When a loaded session
    /// holds a body under exactly that id, its RAM mark is set (again, if it
    /// was set) and the body is removed by that session's next commit, at
    /// the latest by the next [`Node::tick`]; otherwise nothing changes. The
    /// mark is lost at a reboot, whose boot releases the body again.
    pub fn kept(&mut self, id: InboxId) -> KeptReport {
        for row in &mut self.rows {
            if let Some(session) = row.session.as_mut() {
                if session.mark_kept(&id.0) {
                    return KeptReport::Marked;
                }
            }
        }
        KeptReport::NotHeld
    }

    /// Internet-slice draft §1.1: every mailbox control message accepted
    /// since the last call, oldest first, each after the receipt commit
    /// that consumed its entry. The mailbox layer calls this after each
    /// `on_carrier`. RAM only: a reboot before the call loses them, and
    /// when more than [`MAX_HELD_CONTROLS`] wait the oldest is dropped; in
    /// both cases the sender's mailbox layer, never acknowledged, sends its
    /// state again (draft §1.1, §2.3 "owed"). Empty on a node without
    /// `mailbox_control`.
    pub fn take_controls(&mut self) -> Vec<Control> {
        self.controls
            .drain(..)
            .map(|(peer, content)| Control {
                peer,
                content: content.to_vec(),
            })
            .collect()
    }

    /// Contacts draft §7.8.1 change (P2S-1): every contacts application
    /// message (types 0x03 and 0x04) accepted since the last call, oldest
    /// first, each after the receipt commit that consumed its entry, with
    /// its type byte. RAM only, as [`Node::take_controls`]: a reboot before
    /// the call loses them, and past [`MAX_HELD_CONTROLS`] the oldest is
    /// dropped. They can hold secrets (an introduction seed, a chain key):
    /// the taker wipes them. Empty on a node without `contacts`.
    pub fn take_contact_messages(&mut self) -> Vec<Control> {
        self.contact_msgs
            .drain(..)
            .map(|(peer, content)| Control {
                peer,
                content: content.to_vec(),
            })
            .collect()
    }

    /// The inbox budget of this configuration (`None` with the inbox off).
    fn inbox_budget(&self) -> Option<usize> {
        self.config.inbox.and_then(InboxConfig::budget)
    }

    /// The medium, for a test that counts mutations.
    pub fn medium(&self) -> &M {
        self.store.medium()
    }

    /// The medium, for a test that arms a fault.
    pub fn medium_mut(&mut self) -> &mut M {
        self.store.medium_mut()
    }

    /// Power loss: RAM is gone, the medium is kept.
    pub fn into_medium(self) -> M {
        self.store.into_medium()
    }
}

/// The holder's store calls (ruling R7-C9 item 8, U6 design note 9.2).
///
/// A holder of messages (`cairn-delivery`'s outbox, R7-37) keeps its own
/// [`Store`] on a flash region of its own, and that store draws randomness to
/// boot, format, commit its table, create and delete rows. These six methods
/// make exactly one such call each, on the holder's store, with this node's
/// checked source. No reference to the source leaves this file (threat T7):
/// each method takes the holder's medium or store and returns only the
/// store's own result. The node's own store is never reachable through them
/// while the node runs: each takes the holder's medium by value or the
/// holder's store.
///
/// Each refuses with [`StoreError::Entropy`], touching nothing, while
/// [`Node::rng_ok`] is false (§6.5, §8 line 665: a record is created only
/// after the RNG test passed); the two that take a medium return it inside
/// [`KeptMedium`], so it is never dropped. A draw the continuous test refuses
/// (`StoreError::Entropy` from the store) clears `rng_ok`, as in
/// [`Node::install_session`].
impl<M: Medium, E: Entropy> Node<M, E> {
    /// [`Store::boot_keeping`] of a holder's region.
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false; otherwise the
    /// store's, with the medium.
    pub fn holder_boot<HM: Medium>(
        &mut self,
        medium: HM,
    ) -> Result<(Store<HM>, BootReport), KeptMedium<HM>> {
        if !self.rng_ok {
            return Err(KeptMedium {
                error: StoreError::Entropy,
                medium,
            });
        }
        let result = Store::boot_keeping(medium, &mut self.rng);
        if let Err(kept) = &result {
            self.note_store_error(kept.error);
        }
        result
    }

    /// [`Store::format_keeping`] of a holder's region: only a blank medium or
    /// an interrupted first format (R7-21).
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false; otherwise the
    /// store's, with the medium.
    pub fn holder_format<HM: Medium>(&mut self, medium: HM) -> Result<Store<HM>, KeptMedium<HM>> {
        if !self.rng_ok {
            return Err(KeptMedium {
                error: StoreError::Entropy,
                medium,
            });
        }
        let result = Store::format_keeping(medium, &mut self.rng);
        if let Err(kept) = &result {
            self.note_store_error(kept.error);
        }
        result
    }

    /// [`Store::commit_table`] of a holder's store.
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false; otherwise the
    /// store's.
    pub fn holder_commit_table<HM: Medium>(
        &mut self,
        store: &mut Store<HM>,
        table: &SessionTable,
    ) -> Result<(), StoreError> {
        if !self.rng_ok {
            return Err(StoreError::Entropy);
        }
        let result = store.commit_table(table, &mut self.rng);
        self.note_result(result)
    }

    /// [`Store::create_session`] of a holder's store.
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false; otherwise the
    /// store's.
    pub fn holder_create<HM: Medium>(
        &mut self,
        store: &mut Store<HM>,
        s: u8,
        fingerprint: [u8; 32],
        status: SessionStatus,
        hot: &[u8],
        cold: &[u8],
    ) -> Result<(), StoreError> {
        if !self.rng_ok {
            return Err(StoreError::Entropy);
        }
        let result = store.create_session(s, fingerprint, status, hot, cold, &mut self.rng);
        self.note_result(result)
    }

    /// [`Store::delete_session`] of a holder's store.
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false; otherwise the
    /// store's.
    pub fn holder_delete<HM: Medium>(
        &mut self,
        store: &mut Store<HM>,
        s: u8,
    ) -> Result<(), StoreError> {
        if !self.rng_ok {
            return Err(StoreError::Entropy);
        }
        let result = store.delete_session(s, &mut self.rng);
        self.note_result(result)
    }

    /// Fill a holder's 16-byte identifier from the checked source.
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false, `out` untouched; or
    /// when the continuous test refuses the draw, which clears `rng_ok` and
    /// zeroes `out`.
    pub fn holder_id(&mut self, out: &mut [u8; 16]) -> Result<(), StoreError> {
        if !self.rng_ok {
            return Err(StoreError::Entropy);
        }
        if self.rng.fill(out).is_err() {
            out.zeroize();
            self.rng_ok = false;
            return Err(StoreError::Entropy);
        }
        Ok(())
    }

    /// The narrow draw of the internet-slice draft §1.3 (S1D-29): 32 bytes
    /// from the checked source, for the mailbox layer's `recv_cap` and
    /// `queue_secret` and the link client's handshake randomness. The
    /// caller owns `out` and wipes it.
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false, `out` untouched; or
    /// when the continuous test refuses the draw, which clears `rng_ok` and
    /// zeroes `out`.
    pub fn holder_draw32(&mut self, out: &mut [u8; 32]) -> Result<(), StoreError> {
        if !self.rng_ok {
            return Err(StoreError::Entropy);
        }
        if self.rng.fill(out).is_err() {
            out.zeroize();
            self.rng_ok = false;
            return Err(StoreError::Entropy);
        }
        Ok(())
    }

    /// P2-SESSION (proposed ruling P2S-1, not adopted): one operation of the
    /// contacts layer (draft §17) run on this node's checked source, so that
    /// randomness still enters the node at one place (threat T7) and §17
    /// draws pass the continuous test. The source is lent to `f` for the call
    /// only; `f` returns its result and whether a draw failed, which clears
    /// `rng_ok` until the next boot's test (§6.5), as a refused draw of the
    /// store does.
    ///
    /// # Errors
    /// [`StoreError::Entropy`] while `rng_ok()` is false, `f` not called.
    pub fn with_checked_draws<R>(
        &mut self,
        f: impl FnOnce(&mut CheckedEntropy<E>) -> (R, bool),
    ) -> Result<R, StoreError> {
        if !self.rng_ok {
            return Err(StoreError::Entropy);
        }
        let (result, failed) = f(&mut self.rng);
        if failed {
            self.rng_ok = false;
        }
        Ok(result)
    }

    fn note_result(&mut self, result: Result<(), StoreError>) -> Result<(), StoreError> {
        if let Err(error) = result {
            self.note_store_error(error);
        }
        result
    }

    /// §6.5: a draw the continuous test refused blocks every later draw
    /// until the next boot's test.
    fn note_store_error(&mut self, error: StoreError) {
        if error == StoreError::Entropy {
            self.rng_ok = false;
        }
    }
}

/// §6.5 startup test: two draws through the checked source (stuck and
/// repeated output fail there) and the platform's own test on each.
fn startup_test<E: Entropy>(rng: &mut CheckedEntropy<E>, platform: fn(&[u8]) -> bool) -> bool {
    let mut ok = true;
    let mut sample = [0u8; STARTUP_SAMPLE];
    for _ in 0..2 {
        if rng.fill(&mut sample).is_err() || !platform(&sample) {
            ok = false;
        }
    }
    sample.zeroize();
    ok
}

/// Test fixture only (ruling F0-D1, decisions.md 2026-11-29, second run): a
/// checked source over a test's own seeded `Entropy`, for
/// `session/inbox_guard_tests.rs`, which rule D-1 keeps from constructing
/// one itself. Not in any non-test build.
#[cfg(test)]
pub(crate) fn test_checked_entropy<E: Entropy>(entropy: E) -> CheckedEntropy<E> {
    CheckedEntropy::new(entropy)
}
