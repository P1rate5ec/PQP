//! The mailbox layer of one session (unit S1-REST): the mailbox state and its
//! generations (draft `docs/spec-drafts/v0.4/internet-slice.md` section 2.3),
//! queue creation (4.1), rotation with a bounded overlap (6.3), the sender's
//! rule (2.3, 6.2), the retention report (Q-07) and the mailbox session record
//! (7.4), committed through a [`Region`] at the points of 7.5.
//!
//! Also (2026-12-22): the committed delete list (M8, 4.6 step 6), withdrawal
//! (M4, 6.3) and the forced rotation with its bound (Q-05, Q-10, 6.3).
//! Withdrawal and the forced rotation are explicit calls: nothing starts them
//! by itself (the draft is not ruled; see the session page of 2026-12-22).
//!
//! **Experimental: do not rely on this for safety.** AI-written, no human
//! review. Not built here: a deleted or replaced session (M9, M10), D-09,
//! D-10, the RAM send queue (7.2), resend intervals.

use crate::cell::{recv_verifier, send_verifier, CellKeys, QueueShape};
use crate::client::{
    put_frame, ClientError, CoreSink, CycleEnd, DeleteCommit, PutError, PutOutcome,
};
use crate::client::{QueueClient, RecvQueue};
use crate::control::{
    self, read_addr, read_descriptor, state_digest, write_addr, Addr, ControlError, ControlMessage,
    Descriptor, MailboxState, NO_UPPER_BOUND, SUITE,
};
use crate::link::{open_relay_link, LinkError, RelayDialer};
use crate::transport::Transport;
#[cfg(feature = "test-hooks")]
use crate::transport::TransportError;
use crate::wire::{self, CreateFields, Malformed, Reader, Response};
use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_primitives::SecretBytes;
use zeroize::Zeroize;

/// Rotation margin: rotate when a queue's lifetime left is below 7 days
/// (draft 6.3, Decision (v0.4 draft)).
pub const ROTATION_MARGIN_S: u32 = 7 * 86_400;
/// Overlap bound: 72 hours (draft 6.3, Decision (v0.4 draft)).
pub const OVERLAP_BOUND_S: u32 = 72 * 3_600;
/// A queue is abandoned when `create_attempts` reaches 16 with no CREATED
/// (draft 4.1, Decision (v0.4 draft)).
pub const CREATE_ATTEMPTS_MAX: u8 = 16;
/// At most two receive queues per session (draft 6.3).
pub const QUEUES_MAX: usize = 2;
/// At most one forced rotation per session per hour (draft 6.3, Decision
/// (v0.4 draft), reversible).
pub const FORCED_ROTATION_INTERVAL_S: u32 = 3_600;
/// After three forced rotations in a row on one relay with no successful
/// FETCH between them, no queue is created there until the user acts (draft
/// 6.3, Q-10).
pub const FORCED_ROTATIONS_MAX: u8 = 3;
/// What the user is shown for Q-10 (draft 6.3).
pub const RELAY_LOSES_QUEUES_SHOWN: &str = "the mailbox at this relay keeps losing queues";
/// `pending_delete` holds at most 16 entries (draft 7.4: "u8 m (0 to 16)").
const PENDING_DELETE_MAX: usize = 16;
/// Mailbox session record version (draft 7.4: "0x01").
const RECORD_VERSION: u8 = 0x01;
/// `peer_state` "none yet" (draft 7.4).
const PEER_NONE_YET: u8 = 0x00;

/// The mailbox region (draft 7.4): one record per session, replaced whole by
/// each commit.
pub trait Region {
    /// Writes `record` durably, or refuses with nothing written.
    ///
    /// # Errors
    /// `Refused` with nothing written; `PowerLost` when the device lost power
    /// in the commit (the record may or may not have landed; the caller stops
    /// and the next boot reads what the region holds).
    fn commit(&mut self, record: &[u8]) -> Result<(), RegionError>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegionError {
    Refused,
    PowerLost,
}

/// The node's checked source, for `recv_cap` and `queue_secret` (draft 1.3:
/// a 32-byte draw that refuses while the RNG test has failed).
pub trait Draw32 {
    fn draw32(&mut self) -> Option<SecretBytes<32>>;
}

/// What a new queue is asked for (draft 4.2 CREATE, 4.5) and where it is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct QueueConfig {
    /// The relay's pin, from this side's own configuration (draft 5.1).
    pub relay_key_hash: [u8; 32],
    pub addr: Addr,
    pub cell_len: u16,
    pub quota_cells: u16,
    pub retention_s: u32,
    pub lifetime_s: u32,
    pub token: Vec<u8>,
}

/// A receive queue's state (draft 7.4 "Frame: mailbox queue entry").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QueueState {
    Creating = 0x01,
    Live = 0x02,
    Overlap = 0x03,
    Closing = 0x04,
    Destroying = 0x05,
}

impl QueueState {
    fn from_byte(b: u8) -> Option<QueueState> {
        Some(match b {
            0x01 => QueueState::Creating,
            0x02 => QueueState::Live,
            0x03 => QueueState::Overlap,
            0x04 => QueueState::Closing,
            0x05 => QueueState::Destroying,
            _ => return None,
        })
    }
}

/// Why a step of the layer stopped. Every error changes nothing in the region
/// unless it says so.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MbxError {
    /// D-01 or D-02 (draft 8.1).
    Control(ControlError),
    /// D-03: an older generation, or an equal one with other fields.
    D03,
    /// D-06: the own generation cannot move.
    D06,
    /// A planned rotation waits while a queue is not `Live` (draft 6.3 guard).
    RotationWaits,
    /// The checked source refused a draw.
    Draw,
    /// The queue configuration is out of the draft's range.
    Config,
    /// The region refused the commit; nothing changed.
    Store,
    /// Power was lost in a commit: stop; boot again from the region.
    PowerLost,
    /// A request or its answer was lost.
    Link,
    /// RATE or BUSY (Q-04).
    Backoff,
    /// A malformed or unexpected answer (Q-01).
    BadResponse,
    /// The stored record cannot be read (draft 7.4): unavailable, never reset.
    Unreadable,
    /// No queue is `Creating`.
    NoCreating,
    /// CONFLICT or REFUSED (Q-08): the queue and its secrets were erased.
    CreateRefused,
    /// 16 attempts with no CREATED (Q-09): the queue was erased.
    CreateAbandoned,
    /// The frame cannot be sealed (too short, or a primitive refused).
    Frame,
    /// Q-11 (draft 5.1, 8.3): no pin is configured for the relay: no CREATE
    /// was sent, nothing was committed. Shown as [`NO_PIN_SHOWN`].
    NoPin,
    /// A withdrawal waits while a queue is `Creating` (proposed ruling of
    /// 2026-12-22: its CREATED would state a DESCRIPTOR again).
    WithdrawalWaits,
    /// No `Live` queue was answered NOQUEUE in this boot: no forced rotation.
    NoGoneQueue,
    /// A forced rotation within an hour of the last one (draft 6.3 bound).
    ForcedRotationWaits,
    /// Q-10: no queue is created on this relay until the user acts. Shown as
    /// [`RELAY_LOSES_QUEUES_SHOWN`].
    RelayLosesQueues,
}

/// What the user is shown for Q-11 (draft 8.3, row Q-11).
pub const NO_PIN_SHOWN: &str = "the mailbox's key is not set";

impl MbxError {
    /// The text the user is shown for this error, where the draft gives one.
    #[must_use]
    pub fn shown(self) -> Option<&'static str> {
        match self {
            MbxError::NoPin => Some(NO_PIN_SHOWN),
            MbxError::RelayLosesQueues => Some(RELAY_LOSES_QUEUES_SHOWN),
            _ => None,
        }
    }
}

/// Where the layer's requests go: one transport per queue operation batch
/// (draft 5.4), opened for a relay address and pin.
trait Links {
    /// The pin a CREATE at `addr` goes out under, or why none is sent: the
    /// queue's stored pin, which the linked path also requires to be this
    /// node's configured pin for `addr` (Q-11).
    fn create_pin(&self, addr: &Addr, stored: &[u8; 32]) -> Result<[u8; 32], MbxError>;
    /// A transport for one batch of requests to the relay at `addr`.
    fn batch<'b>(
        &'b mut self,
        addr: &Addr,
        pin: &[u8; 32],
    ) -> Result<Box<dyn Transport + 'b>, MbxError>;
}

/// The caller's transport for every batch (the layer's original API, kept
/// for the in-process tests; it carries no link of its own). Behind
/// `test-hooks` since fix-round review F-7, so a node build can only reach a
/// relay through `*_linked` (Q-11).
#[cfg(feature = "test-hooks")]
struct Plain<'t, 'u>(&'t mut (dyn Transport + 'u));

#[cfg(feature = "test-hooks")]
struct Reborrow<'t, 'u>(&'t mut (dyn Transport + 'u));

#[cfg(feature = "test-hooks")]
impl Transport for Reborrow<'_, '_> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.0.exchange(request)
    }
    fn exchange_within(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, TransportError> {
        self.0.exchange_within(request, max_answer)
    }
    fn end_batch(&mut self) {
        self.0.end_batch();
    }
}

#[cfg(feature = "test-hooks")]
impl Links for Plain<'_, '_> {
    fn create_pin(&self, _addr: &Addr, stored: &[u8; 32]) -> Result<[u8; 32], MbxError> {
        Ok(*stored)
    }
    fn batch<'b>(
        &'b mut self,
        _addr: &Addr,
        _pin: &[u8; 32],
    ) -> Result<Box<dyn Transport + 'b>, MbxError> {
        Ok(Box::new(Reborrow(&mut *self.0)))
    }
}

/// A fresh link per batch, opened with the pin (draft 5.4).
struct Dialed<'d> {
    dialer: &'d mut dyn RelayDialer,
    draw: &'d mut dyn Draw32,
}

impl Links for Dialed<'_> {
    fn create_pin(&self, addr: &Addr, stored: &[u8; 32]) -> Result<[u8; 32], MbxError> {
        match self.dialer.configured_pin(addr) {
            None => Err(MbxError::NoPin),
            Some(pin) if pin == *stored => Ok(pin),
            // The configuration changed since the queue was begun.
            Some(_) => Err(MbxError::Config),
        }
    }
    fn batch<'b>(
        &'b mut self,
        addr: &Addr,
        pin: &[u8; 32],
    ) -> Result<Box<dyn Transport + 'b>, MbxError> {
        match open_relay_link(self.dialer, addr, Some(pin), self.draw) {
            Ok(link) => Ok(Box::new(link)),
            Err(LinkError::Q11) => Err(MbxError::NoPin),
            Err(_) => Err(MbxError::Link),
        }
    }
}

impl From<ClientError> for MbxError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Link => MbxError::Link,
            ClientError::BadResponse => MbxError::BadResponse,
            ClientError::Commit => MbxError::Store,
        }
    }
}

/// What accepting a valid control message did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Accepted {
    /// D-05: this side's region went back; the own generation moved past the
    /// peer's acknowledgement. Show: "messages sent to this device through
    /// the mailbox before now may have been lost".
    pub own_rollback: bool,
}

/// What a put came to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Put {
    /// STORED (`dup` when the relay already held the cell): the frame is taken.
    Stored { dup: bool },
    /// Not taken; the frame stays with the sender.
    Wait(Wait),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wait {
    /// The peer's highest accepted state is NONE, or none yet.
    NoDescriptor,
    /// Marked unusable by Q-02 or D-03 until a higher generation is accepted.
    Unusable,
    /// The sender's clock is past the descriptor's `not_after`.
    Expired,
    /// NOQUEUE (Q-02): the descriptor is marked unusable from now on.
    NoQueue,
    /// QUOTA (Q-03).
    Quota,
    /// RATE or BUSY (Q-04).
    Backoff,
    /// Longer than `cell_len - 30`: never put into this queue.
    FrameTooLong,
}

/// A receive queue whose fetch cycle failed in a poll (review S-M1): the poll
/// went on with the other queues.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QueueFailure {
    pub recv_id: [u8; 16],
    pub state: QueueState,
    pub error: MbxError,
}

/// One poll of every receive queue.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PollReport {
    /// Cells the relay confirmed erased.
    pub deleted: usize,
    /// Q-07: messages that "may have been lost at the mailbox", shown now.
    pub lost_shown: u32,
    /// The `Live` queue's lifetime left is below the rotation margin.
    pub rotation_due: bool,
    /// A frame came back `NotCommitted`; the poll stopped (draft 4.6 step 4).
    pub not_committed: bool,
    /// The queues whose fetch cycle failed, in the record's order.
    pub failed: Vec<QueueFailure>,
}

/// One receive queue as the record holds it (draft 7.4).
#[derive(Debug)]
struct OwnQueue {
    state: QueueState,
    create_attempts: u8,
    recv_cap: SecretBytes<32>,
    queue_secret: SecretBytes<32>,
    recv_id: [u8; 16],
    send_id: [u8; 16],
    cell_len: u16,
    quota_cells: u16,
    retention_s: u32,
    lifetime_s: u32,
    expired_seen: u32,
    relay_key_hash: [u8; 32],
    token: Vec<u8>,
    addr: Addr,
}

/// The mailbox session record (draft 7.4).
#[derive(Debug)]
struct Record {
    peer_fp: [u8; 32],
    th: [u8; 32],
    own_gen: u32,
    acked: u32,
    own_state: MailboxState,
    peer_gen: u32,
    /// `None`: none yet (generation 0).
    peer_state: Option<MailboxState>,
    queues: Vec<OwnQueue>,
    /// Point M8's list (draft 7.4 `pending_delete`): (recv_id, seq, digest).
    pending_delete: Vec<([u8; 16], u64, [u8; 32])>,
}

fn write_state(state: &MailboxState, out: &mut Vec<u8>) {
    out.push(state.kind());
    state.write_fields(out);
}

fn read_state(r: &mut Reader<'_>, tag: u8) -> Result<MailboxState, Malformed> {
    match tag {
        control::KIND_NONE => Ok(MailboxState::None),
        control::KIND_DESCRIPTOR => Ok(MailboxState::Descriptor(read_descriptor(r)?)),
        _ => Err(Malformed),
    }
}

fn secret(r: &mut Reader<'_>) -> Result<SecretBytes<32>, Malformed> {
    let mut raw: [u8; 32] = r.array()?;
    let s = SecretBytes::new(raw);
    raw.zeroize();
    Ok(s)
}

impl Record {
    /// The record's bytes (draft 7.4). They hold secrets: the caller wipes them.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.peer_fp);
        out.extend_from_slice(&self.th);
        out.extend_from_slice(&self.own_gen.to_be_bytes());
        out.extend_from_slice(&self.acked.to_be_bytes());
        write_state(&self.own_state, &mut out);
        out.extend_from_slice(&self.peer_gen.to_be_bytes());
        match &self.peer_state {
            None => out.push(PEER_NONE_YET),
            Some(state) => write_state(state, &mut out),
        }
        out.push(u8::try_from(self.queues.len()).unwrap_or(u8::MAX));
        for q in &self.queues {
            out.push(q.state as u8);
            out.push(q.create_attempts);
            out.extend_from_slice(q.recv_cap.expose());
            out.extend_from_slice(q.queue_secret.expose());
            out.extend_from_slice(&q.recv_id);
            out.extend_from_slice(&q.send_id);
            out.extend_from_slice(&q.cell_len.to_be_bytes());
            out.extend_from_slice(&q.quota_cells.to_be_bytes());
            out.extend_from_slice(&q.retention_s.to_be_bytes());
            out.extend_from_slice(&q.lifetime_s.to_be_bytes());
            out.extend_from_slice(&q.expired_seen.to_be_bytes());
            out.extend_from_slice(&q.relay_key_hash);
            out.push(u8::try_from(q.token.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(&q.token);
            write_addr(&q.addr, &mut out);
        }
        // pending_delete: point M8's list (draft 7.4).
        out.push(u8::try_from(self.pending_delete.len()).unwrap_or(u8::MAX));
        for (recv_id, seq, digest) in &self.pending_delete {
            out.extend_from_slice(recv_id);
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(digest);
        }
        out
    }

    /// Strict: anything this build cannot read is refused (draft 7.4).
    fn decode(bytes: &[u8]) -> Result<Record, Malformed> {
        let mut r = Reader::new(bytes);
        if r.u8()? != RECORD_VERSION {
            return Err(Malformed);
        }
        let peer_fp = r.array()?;
        let th = r.array()?;
        let own_gen = r.u32()?;
        let acked = r.u32()?;
        let tag = r.u8()?;
        let own_state = read_state(&mut r, tag)?;
        let peer_gen = r.u32()?;
        let peer_state = match r.u8()? {
            PEER_NONE_YET => None,
            tag => Some(read_state(&mut r, tag)?),
        };
        // Generations: own 1 or more, acked not above own, peer state iff peer_gen.
        if own_gen == 0 || acked > own_gen || (peer_gen == 0) != peer_state.is_none() {
            return Err(Malformed);
        }
        let count = usize::from(r.u8()?);
        if count > QUEUES_MAX {
            return Err(Malformed);
        }
        let mut queues = Vec::with_capacity(count);
        for _ in 0..count {
            let state = QueueState::from_byte(r.u8()?).ok_or(Malformed)?;
            let create_attempts = r.u8()?;
            let recv_cap = secret(&mut r)?;
            let queue_secret = secret(&mut r)?;
            let recv_id = r.array()?;
            let send_id = r.array()?;
            let cell_len = r.u16()?;
            let quota_cells = r.u16()?;
            let retention_s = r.u32()?;
            let lifetime_s = r.u32()?;
            let expired_seen = r.u32()?;
            let relay_key_hash = r.array()?;
            let token_len = usize::from(r.u8()?);
            if token_len > wire::TOKEN_MAX {
                return Err(Malformed);
            }
            let token = r.take(token_len)?.to_vec();
            let addr = read_addr(&mut r)?;
            queues.push(OwnQueue {
                state,
                create_attempts,
                recv_cap,
                queue_secret,
                recv_id,
                send_id,
                cell_len,
                quota_cells,
                retention_s,
                lifetime_s,
                expired_seen,
                relay_key_hash,
                token,
                addr,
            });
        }
        // pending_delete: at most 16 entries, each naming a queue of this
        // record that has identifiers (a list of a removed queue is dropped
        // in the commit that removes it).
        let m = usize::from(r.u8()?);
        if m > PENDING_DELETE_MAX {
            return Err(Malformed);
        }
        let mut pending_delete = Vec::with_capacity(m);
        for _ in 0..m {
            let recv_id: [u8; 16] = r.array()?;
            let seq = r.u64()?;
            let digest: [u8; 32] = r.array()?;
            if !queues
                .iter()
                .any(|q| q.state != QueueState::Creating && q.recv_id == recv_id)
            {
                return Err(Malformed);
            }
            pending_delete.push((recv_id, seq, digest));
        }
        r.finished()?;
        Ok(Record {
            peer_fp,
            th,
            own_gen,
            acked,
            own_state,
            peer_gen,
            peer_state,
            queues,
            pending_delete,
        })
    }

    /// Drops delete-list entries of queues the record no longer holds with
    /// identifiers: they can never be sent.
    fn prune_pending(&mut self) {
        let queues = &self.queues;
        self.pending_delete.retain(|(id, _, _)| {
            queues
                .iter()
                .any(|q| q.state != QueueState::Creating && q.recv_id == *id)
        });
    }

    /// A second copy, through the encoding (so every record held is one the
    /// region could hold).
    fn duplicate(&self) -> Result<Record, MbxError> {
        let mut bytes = self.encode();
        let out = Record::decode(&bytes).map_err(|_| MbxError::Unreadable);
        bytes.zeroize();
        out
    }
}

/// The draft's ranges for a new queue (4.2 CREATE).
fn check_config(cfg: &QueueConfig) -> Result<(), MbxError> {
    if cfg.cell_len < wire::MIN_CELL_LEN
        || cfg.quota_cells == 0
        || cfg.retention_s == 0
        || cfg.lifetime_s == 0
        || cfg.token.len() > wire::TOKEN_MAX
    {
        return Err(MbxError::Config);
    }
    Ok(())
}

/// A new queue `Creating` with fresh `recv_cap` and `queue_secret` and
/// `create_attempts` = 1 (draft 4.1, M1). Nothing is committed here.
fn new_creating(draw: &mut dyn Draw32, cfg: &QueueConfig) -> Result<OwnQueue, MbxError> {
    let recv_cap = draw.draw32().ok_or(MbxError::Draw)?;
    let queue_secret = draw.draw32().ok_or(MbxError::Draw)?;
    Ok(OwnQueue {
        state: QueueState::Creating,
        create_attempts: 1,
        recv_cap,
        queue_secret,
        recv_id: [0; 16],
        send_id: [0; 16],
        cell_len: cfg.cell_len,
        quota_cells: cfg.quota_cells,
        retention_s: cfg.retention_s,
        lifetime_s: cfg.lifetime_s,
        expired_seen: 0,
        relay_key_hash: cfg.relay_key_hash,
        token: cfg.token.clone(),
        addr: cfg.addr.clone(),
    })
}

/// The mailbox layer of one session.
pub struct Mailbox {
    session: u32,
    rec: Record,
    /// RAM: the peer acknowledged the own generation with a matching digest
    /// in this boot (draft 2.3).
    confirmed: bool,
    /// RAM: the peer's descriptor is marked unusable (Q-02, D-03).
    peer_unusable: bool,
    /// RAM: the `Creating` queue's committed attempt has not been sent yet.
    create_fresh: bool,
    /// RAM: when each `Overlap` queue entered the overlap (restarted at boot).
    overlap_since: Vec<([u8; 16], u32)>,
    /// RAM: one client per queue with identifiers (the deleted-digest sets).
    clients: Vec<QueueClient>,
    /// RAM: the committed delete list is still to be sent (draft 4.6 step 6:
    /// at boot, before anything else).
    boot_delete_owed: bool,
    /// RAM: the `Live` queue the relay answered NOQUEUE on FETCH or DELETE in
    /// this boot (Q-05).
    gone_live: Option<[u8; 16]>,
    /// RAM: when the last forced rotation was committed (draft 6.3 bound).
    last_forced: Option<u32>,
    /// RAM: forced rotations in a row per relay (by its pin) with no
    /// successful FETCH there between them (draft 6.3, Q-10; 7.4 "the
    /// forced-rotation counter").
    forced_runs: Vec<([u8; 32], u8)>,
}

/// Commits a page's delete list in the mailbox region (M8) for the client.
struct RegionLists<'a> {
    rec: &'a mut Record,
    region: &'a mut dyn Region,
    error: Option<MbxError>,
}

impl DeleteCommit for RegionLists<'_> {
    fn commit_delete_list(&mut self, recv_id: &[u8; 16], list: &[(u64, [u8; 32])]) -> bool {
        let mut next = match self.rec.duplicate() {
            Ok(next) => next,
            Err(e) => {
                self.error = Some(e);
                return false;
            }
        };
        next.pending_delete = list.iter().map(|(seq, d)| (*recv_id, *seq, *d)).collect();
        if next.pending_delete.len() > PENDING_DELETE_MAX {
            self.error = Some(MbxError::Unreadable);
            return false;
        }
        let mut bytes = next.encode();
        let result = self.region.commit(&bytes);
        bytes.zeroize();
        match result {
            Ok(()) => {
                *self.rec = next;
                true
            }
            Err(RegionError::Refused) => {
                self.error = Some(MbxError::Store);
                false
            }
            Err(RegionError::PowerLost) => {
                self.error = Some(MbxError::PowerLost);
                false
            }
        }
    }
}

impl core::fmt::Debug for Mailbox {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mailbox")
            .field("session", &self.session)
            .field("own_gen", &self.rec.own_gen)
            .field("peer_gen", &self.rec.peer_gen)
            .finish_non_exhaustive()
    }
}

impl Mailbox {
    /// A session the layer first sees: own state NONE at generation 1, owed
    /// (draft 2.3, Creation), committed before it is returned.
    ///
    /// # Errors
    /// `Store` or `PowerLost` from the commit.
    pub fn create(
        session: u32,
        peer_fp: [u8; 32],
        th: [u8; 32],
        region: &mut dyn Region,
    ) -> Result<Mailbox, MbxError> {
        let rec = Record {
            peer_fp,
            th,
            own_gen: 1,
            acked: 0,
            own_state: MailboxState::None,
            peer_gen: 0,
            peer_state: None,
            queues: Vec::new(),
            pending_delete: Vec::new(),
        };
        let mut mbx = Mailbox::from_record(session, rec, 0)?;
        let next = mbx.rec.duplicate()?;
        mbx.commit(region, next)?;
        Ok(mbx)
    }

    /// The layer after a boot, from the region's record. `now` restarts the
    /// overlap bound of an `Overlap` queue (RAM only, draft 7.4).
    ///
    /// # Errors
    /// `Unreadable` for a record this build cannot read: the session's mailbox
    /// is unavailable, never reset to generation 1 (draft 7.4).
    pub fn boot(session: u32, record: &[u8], now: u32) -> Result<Mailbox, MbxError> {
        let rec = Record::decode(record).map_err(|_| MbxError::Unreadable)?;
        Mailbox::from_record(session, rec, now)
    }

    fn from_record(session: u32, rec: Record, now: u32) -> Result<Mailbox, MbxError> {
        let overlap_since = rec
            .queues
            .iter()
            .filter(|q| q.state == QueueState::Overlap)
            .map(|q| (q.recv_id, now))
            .collect();
        let mut mbx = Mailbox {
            session,
            rec,
            confirmed: false,
            peer_unusable: false,
            create_fresh: false,
            overlap_since,
            clients: Vec::new(),
            boot_delete_owed: true,
            gone_live: None,
            last_forced: None,
            forced_runs: Vec::new(),
        };
        mbx.sync_clients().map_err(|_| MbxError::Unreadable)?;
        Ok(mbx)
    }

    /// Keeps one client per queue that has identifiers, keeping existing
    /// clients (their deleted-digest sets) and dropping those of removed queues.
    fn sync_clients(&mut self) -> Result<(), MbxError> {
        let live: Vec<[u8; 16]> = self
            .rec
            .queues
            .iter()
            .filter(|q| q.state != QueueState::Creating)
            .map(|q| q.recv_id)
            .collect();
        self.clients.retain(|c| live.contains(&c.recv_id()));
        for q in &self.rec.queues {
            if q.state == QueueState::Creating
                || self.clients.iter().any(|c| c.recv_id() == q.recv_id)
            {
                continue;
            }
            let keys = CellKeys::derive(&q.queue_secret).map_err(|_| MbxError::Frame)?;
            self.clients.push(QueueClient::new(
                RecvQueue {
                    session: self.session,
                    recv_id: q.recv_id,
                    recv_cap: SecretBytes::new(*q.recv_cap.expose()),
                    keys,
                    shape: QueueShape {
                        send_id: q.send_id,
                        cell_len: q.cell_len,
                    },
                },
                wire::MAX_PAGE,
            ));
        }
        self.overlap_since.retain(|(id, _)| {
            self.rec
                .queues
                .iter()
                .any(|q| q.recv_id == *id && q.state == QueueState::Overlap)
        });
        Ok(())
    }

    /// Commits `next` and only then makes it the layer's state (commit before
    /// anything is acted on, draft 7.5).
    fn commit(&mut self, region: &mut dyn Region, mut next: Record) -> Result<(), MbxError> {
        next.prune_pending();
        let mut bytes = next.encode();
        let result = region.commit(&bytes);
        bytes.zeroize();
        match result {
            Ok(()) => {
                self.rec = next;
                self.sync_clients()
            }
            Err(RegionError::Refused) => Err(MbxError::Store),
            Err(RegionError::PowerLost) => Err(MbxError::PowerLost),
        }
    }

    #[must_use]
    pub fn own_generation(&self) -> u32 {
        self.rec.own_gen
    }

    #[must_use]
    pub fn acked(&self) -> u32 {
        self.rec.acked
    }

    #[must_use]
    pub fn peer_generation(&self) -> u32 {
        self.rec.peer_gen
    }

    /// The receive queues' states, in the record's order.
    #[must_use]
    pub fn queue_states(&self) -> Vec<QueueState> {
        self.rec.queues.iter().map(|q| q.state).collect()
    }

    /// Entries of the committed delete list (point M8, draft 7.4).
    #[must_use]
    pub fn pending_delete_len(&self) -> usize {
        self.rec.pending_delete.len()
    }

    /// The own state is NONE (draft 2.3: at creation, or after a withdrawal).
    #[must_use]
    pub fn own_state_is_none(&self) -> bool {
        matches!(self.rec.own_state, MailboxState::None)
    }

    /// The relay answered NOQUEUE on the FETCH or DELETE of the `Live` queue
    /// in this boot (Q-05): a forced rotation may replace it.
    #[must_use]
    pub fn live_queue_gone(&self) -> bool {
        self.gone_live.is_some()
    }

    /// Q-10: queue creation on the relay with this pin is stopped.
    fn relay_stopped(&self, relay_key_hash: &[u8; 32]) -> bool {
        self.forced_runs
            .iter()
            .any(|(h, n)| h == relay_key_hash && *n >= FORCED_ROTATIONS_MAX)
    }

    /// The user acted on Q-10 for the relay with this pin: queues may be
    /// created there again, and its run of forced rotations starts anew.
    pub fn user_allows_relay(&mut self, relay_key_hash: &[u8; 32]) {
        self.forced_runs.retain(|(h, _)| h != relay_key_hash);
    }

    /// The own state is owed while the peer has not acknowledged the own
    /// generation, or has not confirmed it in this boot (draft 2.3).
    #[must_use]
    pub fn owed(&self) -> bool {
        self.rec.acked < self.rec.own_gen || !self.confirmed
    }

    /// The control message this side sends now: its own state, with the
    /// acknowledgement of the peer's (draft 2.1, 2.3). It holds the own
    /// `queue_secret`: the caller sends it inside the session only, and wipes it.
    #[must_use]
    pub fn control_message(&self) -> Vec<u8> {
        let ack_digest = match &self.rec.peer_state {
            Some(state) => state_digest(self.rec.peer_gen, state),
            None => [0; 8],
        };
        control::encode(&ControlMessage {
            wants_ack: self.owed(),
            generation: self.rec.own_gen,
            ack_generation: self.rec.peer_gen,
            ack_digest,
            state: self.rec.own_state.duplicate(),
        })
    }

    /// Accepts a peer's control message (draft 2.2, 2.3 steps 1 to 4).
    ///
    /// # Errors
    /// `Control(D01 | D02)` and nothing changes; `D03` (an own rollback found
    /// in the same message is still committed first); `D06`; `Store` or
    /// `PowerLost` from the commit, and then nothing is acted on.
    pub fn accept_control(
        &mut self,
        region: &mut dyn Region,
        bytes: &[u8],
    ) -> Result<Accepted, MbxError> {
        let msg = control::parse(bytes).map_err(MbxError::Control)?;
        let mut next = self.rec.duplicate()?;
        let a = msg.ack_generation;
        // Step 1: own rollback.
        let own_digest = state_digest(next.own_gen, &next.own_state);
        let digest_matches = SecretBytes::new(own_digest) == SecretBytes::new(msg.ack_digest);
        let mut own_rollback = false;
        let mut confirm = false;
        if a > next.own_gen || (a == next.own_gen && !digest_matches) {
            if a == u32::MAX {
                return Err(MbxError::D06);
            }
            next.own_gen = a + 1;
            next.acked = a;
            own_rollback = true;
        } else if a == next.own_gen {
            confirm = true;
        }
        // Step 2: order.
        let g = msg.generation;
        let conflict = g == next.peer_gen
            && next
                .peer_state
                .as_ref()
                .is_some_and(|s| !s.same_fields(&msg.state));
        let refused = g < next.peer_gen || conflict;
        let mut higher = false;
        if !refused {
            // Step 3.
            if g > next.peer_gen {
                next.peer_gen = g;
                next.peer_state = Some(msg.state);
                higher = true;
            }
            if a > next.acked && a <= next.own_gen {
                next.acked = a;
            }
        }
        // Step 4: commit before anything is acted on.
        let changed = {
            let mut old = self.rec.encode();
            let mut new = next.encode();
            let changed = old != new;
            old.zeroize();
            new.zeroize();
            changed
        };
        if changed {
            self.commit(region, next)?;
        }
        if own_rollback {
            self.confirmed = false;
        } else if confirm {
            self.confirmed = true;
        }
        if higher {
            self.peer_unusable = false;
        }
        if conflict {
            self.peer_unusable = true;
        }
        if refused {
            return Err(MbxError::D03);
        }
        Ok(Accepted { own_rollback })
    }

    /// Step 1 of a planned rotation (draft 6.3), or the first queue: draws
    /// `recv_cap` and `queue_secret` and commits the new queue `Creating` with
    /// `create_attempts` = 1 (M1).
    ///
    /// # Errors
    /// `RotationWaits` while a queue is not `Live`; `D06` at the last
    /// generation; `Config`; `Draw`; `Store` or `PowerLost`.
    pub fn begin_rotation(
        &mut self,
        region: &mut dyn Region,
        draw: &mut dyn Draw32,
        cfg: &QueueConfig,
    ) -> Result<(), MbxError> {
        if self.rec.queues.len() >= QUEUES_MAX
            || self.rec.queues.iter().any(|q| q.state != QueueState::Live)
        {
            return Err(MbxError::RotationWaits);
        }
        if self.rec.own_gen == u32::MAX {
            return Err(MbxError::D06);
        }
        check_config(cfg)?;
        if self.relay_stopped(&cfg.relay_key_hash) {
            return Err(MbxError::RelayLosesQueues);
        }
        let mut next = self.rec.duplicate()?;
        next.queues.push(new_creating(draw, cfg)?);
        self.commit(region, next)?;
        self.create_fresh = true;
        Ok(())
    }

    /// Withdrawal (draft 6.3 "Withdrawal", S1D-13): one commit (M4) of the own
    /// state NONE at generation + 1, owed, and the `Live` queue `Overlap`;
    /// the queue is then closed, drained and destroyed by [`Mailbox::poll`]
    /// as in 6.3 steps 4 to 6. With the own state NONE and no `Live` queue,
    /// there is nothing to withdraw: nothing is committed.
    ///
    /// # Errors
    /// `WithdrawalWaits` while a queue is `Creating`; `D06` at the last
    /// generation; `Store` or `PowerLost`. Nothing changes on an error.
    pub fn withdraw(&mut self, region: &mut dyn Region, now: u32) -> Result<(), MbxError> {
        if self.creating().is_some() {
            return Err(MbxError::WithdrawalWaits);
        }
        let live = self
            .rec
            .queues
            .iter()
            .find(|q| q.state == QueueState::Live)
            .map(|q| q.recv_id);
        if live.is_none() && self.own_state_is_none() {
            return Ok(());
        }
        let mut next = self.rec.duplicate()?;
        next.own_gen = next.own_gen.checked_add(1).ok_or(MbxError::D06)?;
        next.own_state = MailboxState::None;
        for q in &mut next.queues {
            if q.state == QueueState::Live {
                q.state = QueueState::Overlap;
            }
        }
        self.commit(region, next)?;
        if let Some(id) = live {
            self.overlap_since.push((id, now));
        }
        Ok(())
    }

    /// A forced rotation (draft 6.3 "Forced rotation", Q-05) after the relay
    /// answered NOQUEUE on the FETCH or DELETE of the `Live` queue in this
    /// boot: in one commit (M1 of the forced rotation) the gone queue is
    /// removed with its secrets and a new queue is `Creating`, so the count
    /// does not rise; then [`Mailbox::create_queue`] as for any rotation.
    /// The own state still names the gone queue until M2. If a planned
    /// rotation's queue is already `Creating`, it becomes the replacement and
    /// nothing new is drawn (proposed ruling of 2026-12-22).
    ///
    /// Bound (draft 6.3, Decision (v0.4 draft)): at most one per session per
    /// [`FORCED_ROTATION_INTERVAL_S`]; after [`FORCED_ROTATIONS_MAX`] in a
    /// row on one relay with no successful FETCH there between them, no
    /// queue is created on that relay until [`Mailbox::user_allows_relay`].
    ///
    /// # Errors
    /// `NoGoneQueue`; `ForcedRotationWaits`; `RelayLosesQueues` (Q-10, shown);
    /// `D06`; `Config`; `Draw`; `Store` or `PowerLost`. Nothing changes on an
    /// error.
    pub fn force_rotation(
        &mut self,
        region: &mut dyn Region,
        draw: &mut dyn Draw32,
        cfg: &QueueConfig,
        now: u32,
    ) -> Result<(), MbxError> {
        let gone = self.gone_live.ok_or(MbxError::NoGoneQueue)?;
        let gone_relay = self
            .rec
            .queues
            .iter()
            .find(|q| q.state == QueueState::Live && q.recv_id == gone)
            .map(|q| q.relay_key_hash)
            .ok_or(MbxError::NoGoneQueue)?;
        if let Some(last) = self.last_forced {
            if now < last.saturating_add(FORCED_ROTATION_INTERVAL_S) {
                return Err(MbxError::ForcedRotationWaits);
            }
        }
        if self.rec.own_gen == u32::MAX {
            return Err(MbxError::D06);
        }
        check_config(cfg)?;
        if self.relay_stopped(&cfg.relay_key_hash) {
            return Err(MbxError::RelayLosesQueues);
        }
        let mut next = self.rec.duplicate()?;
        next.queues
            .retain(|q| !(q.state == QueueState::Live && q.recv_id == gone));
        let fresh = self.creating().is_none();
        if fresh {
            next.queues.push(new_creating(draw, cfg)?);
        }
        if next.queues.len() > QUEUES_MAX {
            return Err(MbxError::RotationWaits);
        }
        self.commit(region, next)?;
        self.gone_live = None;
        self.last_forced = Some(now);
        match self.forced_runs.iter_mut().find(|(h, _)| *h == gone_relay) {
            Some((_, n)) => *n = n.saturating_add(1),
            None => self.forced_runs.push((gone_relay, 1)),
        }
        if fresh {
            self.create_fresh = true;
        }
        Ok(())
    }

    fn creating(&self) -> Option<usize> {
        self.rec
            .queues
            .iter()
            .position(|q| q.state == QueueState::Creating)
    }

    /// Erases the `Creating` queue and its secrets in one commit (Q-08, Q-09).
    fn abandon(&mut self, region: &mut dyn Region, index: usize) -> Result<(), MbxError> {
        let mut next = self.rec.duplicate()?;
        if index < next.queues.len() {
            next.queues.remove(index);
        }
        self.commit(region, next)
    }

    /// Step 2 of a rotation (draft 4.1, 6.3): CREATE for the `Creating` queue.
    /// Every request after the first commits `create_attempts` + 1 before it is
    /// sent. On CREATED, one commit (M2): the queue `Live`, the old `Live` queue
    /// `Overlap`, and the own state DESCRIPTOR of the new queue at generation
    /// + 1, with `not_after` the clock plus the lifetime left.
    ///
    /// # Errors
    /// `NoCreating`; `Link` or `Backoff` (retry later); `CreateRefused` and
    /// `CreateAbandoned` (the queue was erased); `BadResponse`; `Store` or
    /// `PowerLost`.
    #[cfg(feature = "test-hooks")]
    pub fn create_queue(
        &mut self,
        region: &mut dyn Region,
        link: &mut dyn Transport,
        now: u32,
    ) -> Result<(), MbxError> {
        self.create_queue_via(region, &mut Plain(link), now)
    }

    /// [`Mailbox::create_queue`] through a link opened with this node's
    /// configured pin for the queue's relay (draft 5.1, 5.4). With no
    /// configured pin, `NoPin` (Q-11): nothing is dialed, sent or committed.
    ///
    /// # Errors
    /// As [`Mailbox::create_queue`], and `NoPin`; `Config` when the configured
    /// pin is not the one the queue was begun with; `Link` when the link does
    /// not open.
    pub fn create_queue_linked(
        &mut self,
        region: &mut dyn Region,
        dialer: &mut dyn RelayDialer,
        draw: &mut dyn Draw32,
        now: u32,
    ) -> Result<(), MbxError> {
        self.create_queue_via(region, &mut Dialed { dialer, draw }, now)
    }

    fn create_queue_via(
        &mut self,
        region: &mut dyn Region,
        links: &mut dyn Links,
        now: u32,
    ) -> Result<(), MbxError> {
        let index = self.creating().ok_or(MbxError::NoCreating)?;
        let (addr, pin) = {
            let q = self.rec.queues.get(index).ok_or(MbxError::NoCreating)?;
            (
                q.addr.clone(),
                links.create_pin(&q.addr, &q.relay_key_hash)?,
            )
        };
        if !self.create_fresh {
            let attempts = self.rec.queues.get(index).map_or(0, |q| q.create_attempts);
            if attempts >= CREATE_ATTEMPTS_MAX {
                self.abandon(region, index)?;
                return Err(MbxError::CreateAbandoned);
            }
            let mut next = self.rec.duplicate()?;
            if let Some(q) = next.queues.get_mut(index) {
                q.create_attempts = attempts + 1;
            }
            self.commit(region, next)?;
        }
        self.create_fresh = false;
        let q = self.rec.queues.get(index).ok_or(MbxError::NoCreating)?;
        let keys = CellKeys::derive(&q.queue_secret).map_err(|_| MbxError::Frame)?;
        let requested = (q.cell_len, q.quota_cells, q.retention_s, q.lifetime_s);
        let attempts = q.create_attempts;
        let mut request = wire::create_request(&CreateFields {
            recv_verifier: recv_verifier(&q.recv_cap),
            send_verifier: send_verifier(keys.send_cap()),
            cell_len: q.cell_len,
            quota_cells: q.quota_cells,
            retention_s: q.retention_s,
            lifetime_s: q.lifetime_s,
            token: q.token.clone(),
        })
        .ok_or(MbxError::Config)?;
        let answer = match links.batch(&addr, &pin) {
            Ok(mut link) => link.exchange(&request).map_err(|_| MbxError::Link),
            Err(e) => Err(e),
        };
        request.zeroize();
        let retry = |this: &mut Mailbox, region: &mut dyn Region, e: MbxError| {
            if attempts >= CREATE_ATTEMPTS_MAX {
                this.abandon(region, index)?;
                return Err(MbxError::CreateAbandoned);
            }
            Err(e)
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(MbxError::NoPin) => return Err(MbxError::NoPin),
            Err(_) => return retry(self, region, MbxError::Link),
        };
        match wire::parse_response(&answer, requested.0) {
            Ok(Response::Created {
                recv_id,
                send_id,
                cell_len,
                quota_cells,
                retention_s,
                lifetime_s,
                remaining_s,
            }) => {
                // The relay never raises a value and never changes cell_len.
                if cell_len != requested.0
                    || quota_cells == 0
                    || quota_cells > requested.1
                    || retention_s > requested.2
                    || lifetime_s > requested.3
                    || recv_id == send_id
                {
                    return Err(MbxError::BadResponse);
                }
                self.created(region, index, recv_id, send_id, remaining_s, now)
            }
            Ok(Response::Conflict | Response::Refused) => {
                self.abandon(region, index)?;
                Err(MbxError::CreateRefused)
            }
            Ok(Response::Busy | Response::Rate { .. }) => retry(self, region, MbxError::Backoff),
            _ => Err(MbxError::BadResponse),
        }
    }

    /// M2 (draft 7.5).
    fn created(
        &mut self,
        region: &mut dyn Region,
        index: usize,
        recv_id: [u8; 16],
        send_id: [u8; 16],
        remaining_s: u32,
        now: u32,
    ) -> Result<(), MbxError> {
        let mut next = self.rec.duplicate()?;
        let mut old_live = None;
        for (i, q) in next.queues.iter_mut().enumerate() {
            if i != index && q.state == QueueState::Live {
                q.state = QueueState::Overlap;
                old_live = Some(q.recv_id);
            }
        }
        let q = next.queues.get_mut(index).ok_or(MbxError::NoCreating)?;
        q.state = QueueState::Live;
        q.create_attempts = 0;
        q.recv_id = recv_id;
        q.send_id = send_id;
        let not_after = now.saturating_add(remaining_s).clamp(1, NO_UPPER_BOUND - 1);
        next.own_state = MailboxState::Descriptor(Descriptor {
            not_after,
            suite: SUITE,
            cell_len: q.cell_len,
            relay_key_hash: q.relay_key_hash,
            send_id,
            queue_secret: SecretBytes::new(*q.queue_secret.expose()),
            addr: q.addr.clone(),
        });
        next.own_gen = next.own_gen.checked_add(1).ok_or(MbxError::D06)?;
        self.commit(region, next)?;
        if let Some(id) = old_live {
            self.overlap_since.push((id, now));
        }
        Ok(())
    }

    /// One poll (draft 4.6, 6.3 steps 4 to 6): a fetch cycle on every queue
    /// that is `Live`, `Overlap` or `Closing`; Q-07; then CLOSE of an `Overlap`
    /// queue once the peer acknowledged the own generation or the overlap
    /// bound passed (M5); `Destroying` for a `Closing` queue found empty, or
    /// whose FETCH the relay answered NOQUEUE (M6); DESTROY and removal (M7).
    /// NOQUEUE on any other queue's FETCH is listed as `BadResponse`.
    ///
    /// A queue whose fetch cycle fails (a request error: `Link`,
    /// `BadResponse`, `Backoff`, ...) does not stop the poll: it is listed in
    /// `PollReport::failed` and the other queues are fetched (review S-M1).
    ///
    /// # Errors
    /// `Link` or `BadResponse` from a request when every queue's fetch cycle
    /// failed (the first queue's error), or from a CLOSE or DESTROY; `Store`
    /// or `PowerLost` from a commit. What was committed before the error stays.
    #[cfg(feature = "test-hooks")]
    pub fn poll(
        &mut self,
        region: &mut dyn Region,
        link: &mut dyn Transport,
        core: &mut dyn CoreSink,
        now: u32,
    ) -> Result<PollReport, MbxError> {
        self.poll_via(region, &mut Plain(link), core, now)
    }

    /// [`Mailbox::poll`] with one link per queue batch (draft 5.4), each
    /// opened with the pin the queue was created under. A queue whose link
    /// does not open is listed in `PollReport::failed` like a failed cycle.
    ///
    /// # Errors
    /// As [`Mailbox::poll`].
    pub fn poll_linked(
        &mut self,
        region: &mut dyn Region,
        dialer: &mut dyn RelayDialer,
        draw: &mut dyn Draw32,
        core: &mut dyn CoreSink,
        now: u32,
    ) -> Result<PollReport, MbxError> {
        self.poll_via(region, &mut Dialed { dialer, draw }, core, now)
    }

    /// Where queue `recv_id`'s relay is and its pin.
    fn relay_of(&self, recv_id: &[u8; 16]) -> Result<(Addr, [u8; 32]), MbxError> {
        self.rec
            .queues
            .iter()
            .find(|q| q.recv_id == *recv_id && q.state != QueueState::Creating)
            .map(|q| (q.addr.clone(), q.relay_key_hash))
            .ok_or(MbxError::Unreadable)
    }

    fn poll_via(
        &mut self,
        region: &mut dyn Region,
        links: &mut dyn Links,
        core: &mut dyn CoreSink,
        now: u32,
    ) -> Result<PollReport, MbxError> {
        let mut report = PollReport::default();
        let fetched: Vec<([u8; 16], QueueState)> = self
            .rec
            .queues
            .iter()
            .filter(|q| {
                matches!(
                    q.state,
                    QueueState::Live | QueueState::Overlap | QueueState::Closing
                )
            })
            .map(|q| (q.recv_id, q.state))
            .collect();
        let attempted = fetched.len();
        // Draft 4.6 step 6: at boot, a committed delete list is sent as
        // DELETE before anything else. A queue whose list could not be sent
        // is not fetched in this poll.
        let unsent = self.resend_committed_list(region, links, core, &mut report)?;
        for (recv_id, state) in fetched {
            if unsent.contains(&recv_id) {
                continue;
            }
            let (addr, pin) = self.relay_of(&recv_id)?;
            let position = self
                .clients
                .iter()
                .position(|c| c.recv_id() == recv_id)
                .ok_or(MbxError::Unreadable)?;
            // The client is taken out while its cycle runs, so that its
            // delete lists can be committed in this layer's record (M8).
            let mut client = self.clients.remove(position);
            let mut lists = RegionLists {
                rec: &mut self.rec,
                region: &mut *region,
                error: None,
            };
            let polled = match links.batch(&addr, &pin) {
                Ok(mut link) => client.poll_committed(&mut *link, core, &mut lists),
                Err(e) => {
                    lists.error = Some(e);
                    Err(ClientError::Commit)
                }
            };
            let commit_error = lists.error;
            self.clients.insert(position, client);
            let cycle = match polled {
                Ok(cycle) => cycle,
                Err(ClientError::Commit) => {
                    let error = commit_error.unwrap_or(MbxError::Store);
                    if matches!(
                        error,
                        MbxError::Store | MbxError::PowerLost | MbxError::Unreadable
                    ) {
                        // A failed M8 commit: no DELETE was sent; stop.
                        return Err(error);
                    }
                    report.failed.push(QueueFailure {
                        recv_id,
                        state,
                        error,
                    });
                    continue;
                }
                Err(e) => {
                    report.failed.push(QueueFailure {
                        recv_id,
                        state,
                        error: MbxError::from(e),
                    });
                    continue;
                }
            };
            report.deleted += cycle.deleted;
            if cycle.end == CycleEnd::NotServed {
                continue;
            }
            if cycle.end == CycleEnd::NoQueue {
                self.queue_gone(region, &recv_id, state, &mut report)?;
                continue;
            }
            if cycle.remaining_s.is_some() {
                // A successful FETCH on this relay ends its run of forced
                // rotations (draft 6.3, Q-10).
                if let Ok((_, pin)) = self.relay_of(&recv_id) {
                    self.forced_runs
                        .retain(|(h, n)| *h != pin || *n >= FORCED_ROTATIONS_MAX);
                }
            }
            self.note_expired(region, &recv_id, cycle.expired_total, &mut report)?;
            if state == QueueState::Live && cycle.remaining_s.is_some_and(|r| r < ROTATION_MARGIN_S)
            {
                report.rotation_due = true;
            }
            if cycle.end == CycleEnd::NotCommitted {
                report.not_committed = true;
                return Ok(report);
            }
            // Draft 6.3 step 5: fetched until CELLS returns 0 cells. Read
            // strictly: the queue held no cell at all when the cycle began, so a
            // kept frame is never destroyed with its queue (it waits for its
            // turn or for retention).
            if state == QueueState::Closing && cycle.end == CycleEnd::Drained && cycle.fetched == 0
            {
                self.set_state(region, &recv_id, QueueState::Destroying)?;
            }
        }
        if attempted > 0 && report.failed.len() == attempted {
            if let Some(first) = report.failed.first() {
                return Err(first.error);
            }
        }
        // Step 4: CLOSE the old queue, then commit Closing (M5).
        let acknowledged = self.rec.acked >= self.rec.own_gen;
        let overlapping: Vec<[u8; 16]> = self
            .rec
            .queues
            .iter()
            .filter(|q| q.state == QueueState::Overlap)
            .map(|q| q.recv_id)
            .collect();
        for recv_id in overlapping {
            let since = self
                .overlap_since
                .iter()
                .find(|(id, _)| *id == recv_id)
                .map_or(now, |(_, t)| *t);
            if !acknowledged && now < since.saturating_add(OVERLAP_BOUND_S) {
                continue;
            }
            let (addr, pin) = self.relay_of(&recv_id)?;
            let mut link = links.batch(&addr, &pin)?;
            self.client(&recv_id)?.close(&mut *link)?;
            drop(link);
            self.set_state(region, &recv_id, QueueState::Closing)?;
        }
        // Step 6: DESTROY, then erase the queue and its secrets (M7).
        let destroying: Vec<[u8; 16]> = self
            .rec
            .queues
            .iter()
            .filter(|q| q.state == QueueState::Destroying)
            .map(|q| q.recv_id)
            .collect();
        for recv_id in destroying {
            let (addr, pin) = self.relay_of(&recv_id)?;
            let mut link = links.batch(&addr, &pin)?;
            self.client(&recv_id)?.destroy(&mut *link)?;
            drop(link);
            let mut next = self.rec.duplicate()?;
            next.queues.retain(|q| q.recv_id != recv_id);
            self.commit(region, next)?;
        }
        Ok(report)
    }

    /// NOQUEUE on the FETCH or DELETE of a queue. S-M1, harden later (unit
    /// s1-rest of 2026-12-19): the relay no longer has the queue, so it holds
    /// no cell to drain. For a `Closing` queue that is step 5's "0 cells": on
    /// to `Destroying` (step 6 takes NOQUEUE as done). For the `Live` queue
    /// it is Q-05: the queue is marked gone (RAM) for
    /// [`Mailbox::force_rotation`], and still reported failed. Any other
    /// state is a failure as before.
    fn queue_gone(
        &mut self,
        region: &mut dyn Region,
        recv_id: &[u8; 16],
        state: QueueState,
        report: &mut PollReport,
    ) -> Result<(), MbxError> {
        if state == QueueState::Closing {
            return self.set_state(region, recv_id, QueueState::Destroying);
        }
        if state == QueueState::Live {
            self.gone_live = Some(*recv_id);
        }
        report.failed.push(QueueFailure {
            recv_id: *recv_id,
            state,
            error: MbxError::BadResponse,
        });
        Ok(())
    }

    /// Sends the committed delete list once per boot, before any FETCH (draft
    /// 4.6 step 6), while the node serves the session (4.6 step 1). Returns
    /// the queues whose list could not be sent; they are listed failed and
    /// the list is sent again at the next poll.
    fn resend_committed_list(
        &mut self,
        region: &mut dyn Region,
        links: &mut dyn Links,
        core: &mut dyn CoreSink,
        report: &mut PollReport,
    ) -> Result<Vec<[u8; 16]>, MbxError> {
        let mut unsent = Vec::new();
        if !self.boot_delete_owed || !core.serves(self.session) {
            return Ok(unsent);
        }
        let mut ids: Vec<[u8; 16]> = Vec::new();
        for (id, _, _) in &self.rec.pending_delete {
            if !ids.contains(id) {
                ids.push(*id);
            }
        }
        for recv_id in ids {
            let list: Vec<(u64, [u8; 32])> = self
                .rec
                .pending_delete
                .iter()
                .filter(|(id, _, _)| *id == recv_id)
                .map(|(_, seq, d)| (*seq, *d))
                .collect();
            let state = self
                .rec
                .queues
                .iter()
                .find(|q| q.recv_id == recv_id && q.state != QueueState::Creating)
                .map(|q| q.state)
                .ok_or(MbxError::Unreadable)?;
            // A `Destroying` queue is destroyed whole (draft 6.3 step 6): its
            // list need not be sent.
            if state == QueueState::Destroying {
                continue;
            }
            let (addr, pin) = self.relay_of(&recv_id)?;
            let sent = match links.batch(&addr, &pin) {
                Ok(mut link) => {
                    let client = self
                        .clients
                        .iter_mut()
                        .find(|c| c.recv_id() == recv_id)
                        .ok_or(MbxError::Unreadable)?;
                    client
                        .resend_delete(&mut *link, &list)
                        .map_err(MbxError::from)
                }
                Err(e) => Err(e),
            };
            match sent {
                Ok(Some(n)) => report.deleted += n,
                Ok(None) => {
                    unsent.push(recv_id);
                    self.queue_gone(region, &recv_id, state, report)?;
                }
                Err(error) => {
                    unsent.push(recv_id);
                    report.failed.push(QueueFailure {
                        recv_id,
                        state,
                        error,
                    });
                }
            }
        }
        if unsent.is_empty() {
            self.boot_delete_owed = false;
        }
        Ok(unsent)
    }

    fn client(&self, recv_id: &[u8; 16]) -> Result<&QueueClient, MbxError> {
        self.clients
            .iter()
            .find(|c| c.recv_id() == *recv_id)
            .ok_or(MbxError::Unreadable)
    }

    fn set_state(
        &mut self,
        region: &mut dyn Region,
        recv_id: &[u8; 16],
        state: QueueState,
    ) -> Result<(), MbxError> {
        let mut next = self.rec.duplicate()?;
        for q in &mut next.queues {
            if q.recv_id == *recv_id && q.state != QueueState::Creating {
                q.state = state;
            }
        }
        self.commit(region, next)
    }

    /// Q-07: shows the rise of `expired_total` over `expired_seen`, then
    /// commits `expired_seen` (a power loss shows a loss twice, never not at all).
    fn note_expired(
        &mut self,
        region: &mut dyn Region,
        recv_id: &[u8; 16],
        expired_total: Option<u32>,
        report: &mut PollReport,
    ) -> Result<(), MbxError> {
        let Some(total) = expired_total else {
            return Ok(());
        };
        let seen = self
            .rec
            .queues
            .iter()
            .find(|q| q.recv_id == *recv_id)
            .map_or(total, |q| q.expired_seen);
        if total <= seen {
            return Ok(());
        }
        report.lost_shown = report.lost_shown.saturating_add(total - seen);
        let mut next = self.rec.duplicate()?;
        for q in &mut next.queues {
            if q.recv_id == *recv_id {
                q.expired_seen = total;
            }
        }
        self.commit(region, next)
    }

    /// Puts one frame into the queue of the peer's highest accepted DESCRIPTOR
    /// (draft 2.3 "The sender never goes back", 3.3, 6.2), if it may be used.
    /// No commit: a cell is a function of the frame and the queue (draft 7.5).
    ///
    /// # Errors
    /// `Frame` for a frame that cannot be sealed (too short, a primitive);
    /// `Link`; `BadResponse`.
    #[cfg(feature = "test-hooks")]
    pub fn put(
        &mut self,
        link: &mut dyn Transport,
        frame: &[u8],
        now: u32,
    ) -> Result<Put, MbxError> {
        self.put_via(&mut Plain(link), frame, now)
    }

    /// [`Mailbox::put`] through a link opened with the pin of the peer's
    /// DESCRIPTOR (draft 5.1: a sender takes the pin from the DESCRIPTOR),
    /// one link per put (draft 5.4).
    ///
    /// # Errors
    /// As [`Mailbox::put`]; `Link` also when the link does not open.
    pub fn put_linked(
        &mut self,
        dialer: &mut dyn RelayDialer,
        draw: &mut dyn Draw32,
        frame: &[u8],
        now: u32,
    ) -> Result<Put, MbxError> {
        self.put_via(&mut Dialed { dialer, draw }, frame, now)
    }

    fn put_via(&mut self, links: &mut dyn Links, frame: &[u8], now: u32) -> Result<Put, MbxError> {
        let Some(MailboxState::Descriptor(d)) = &self.rec.peer_state else {
            return Ok(Put::Wait(Wait::NoDescriptor));
        };
        if d.not_after != NO_UPPER_BOUND && now > d.not_after {
            return Ok(Put::Wait(Wait::Expired));
        }
        if self.peer_unusable {
            return Ok(Put::Wait(Wait::Unusable));
        }
        let keys = CellKeys::derive(&d.queue_secret).map_err(|_| MbxError::Frame)?;
        let shape = QueueShape {
            send_id: d.send_id,
            cell_len: d.cell_len,
        };
        let outcome = match links.batch(&d.addr, &d.relay_key_hash) {
            Ok(mut link) => put_frame(&mut *link, &shape, &keys, frame),
            Err(_) => Err(PutError::Link),
        };
        match outcome {
            Ok(PutOutcome::Stored { dup }) => Ok(Put::Stored { dup }),
            Ok(PutOutcome::NoQueue) => {
                self.peer_unusable = true;
                Ok(Put::Wait(Wait::NoQueue))
            }
            Ok(PutOutcome::Quota) => Ok(Put::Wait(Wait::Quota)),
            Ok(PutOutcome::Backoff) => Ok(Put::Wait(Wait::Backoff)),
            Err(PutError::FrameTooLong) => Ok(Put::Wait(Wait::FrameTooLong)),
            Err(PutError::Link) => Err(MbxError::Link),
            Err(PutError::BadResponse) => Err(MbxError::BadResponse),
            Err(PutError::FrameTooShort | PutError::CellLen | PutError::Primitive) => {
                Err(MbxError::Frame)
            }
        }
    }
}
