//! The mailbox carrier of the acceptance harness (plan unit S1-U1): one relay
//! per conversation, one queue per direction, created through the in-process
//! transport, replaces the per-direction `cairn-sim` channel.
//!
//! Queue `d` is written by side `d` and read by side `1 - d`. The harness draws
//! each queue's `queue_secret` and `recv_cap` from its own seeded stream (never
//! from a node's entropy) and installs them directly: control messages and
//! descriptors are a later unit (S1-U3). Experimental: no claim of safety.
//!
//! The cell `internet-tcp` (review finding N-3) runs the same carrier with the
//! relay behind the link on 127.0.0.1 TCP (`cairn_relay::net`): every client
//! transport is a link opened with the relay's pin, and every byte the
//! relay's sockets read and wrote is scanned for each queue's capabilities at
//! the end of the conversation.

use std::collections::{HashMap, HashSet};

use cairn_core::node::Disposition;
use cairn_mailbox::layer::Draw32;
use cairn_mailbox::wire::{self, CreateFields, Response};
use cairn_mailbox::{
    cell_digest, open_cell, put_frame, recv_verifier, seal_cell, send_verifier, CellKeys, PutError,
    PutOutcome, QueueClient, QueueShape, RecvQueue, Transport, TransportError,
};
use cairn_primitives::{hash, SecretBytes};
use cairn_relay::net::{serve_loopback_with_tap, DrawFactory, LoopbackServer, TcpTransport};
use cairn_relay::{IdSource, InProcessLink, MemStore, Policy, Relay, RelayKey, SharedRelay, Store};
use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::sync::{Arc, Mutex};

/// A queue holds 1024 cells (draft 4.5: "`quota_cells` 1024").
const QUOTA_CELLS: u16 = 1024;
/// A stored cell is kept 14 days (draft 4.5: "`retention_s` 14 days").
const RETENTION_S: u32 = 14 * SECONDS_PER_DAY;
/// A queue accepts PUT for 30 days (draft 4.5: "`lifetime_s` 30 days").
const LIFETIME_S: u32 = 30 * SECONDS_PER_DAY;
const SECONDS_PER_DAY: u32 = 86_400;
/// `max_cells` of every FETCH: the draft's largest page (draft 4.2 FETCH).
const MAX_CELLS: u8 = wire::MAX_PAGE;
/// Mixed into the scenario seed for the harness's own stream.
const STREAM: u64 = 0x4D41_494C_424F_5853;

/// What the end audit found a still-held cell to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldClass {
    /// Its frame was accepted and the cell was never deleted although the
    /// client had every chance: a violation (`CellNeverDeleted`).
    NeverDeleted,
    /// Its frame was accepted and deleted; the sender re-put a byte-identical
    /// copy after the reader REBOOTED, so the reader's deleted-digest set (RAM)
    /// was gone. Allowed, counted apart (draft 4.6, first kind of residue). A
    /// copy re-put with no reader reboot since the delete is `NeverDeleted`.
    RePutResidue,
    /// A frame lost for good: power was cut in its receipt's commit and the
    /// core's answer at the frame's FIRST re-offer after the reboot was
    /// `NoTag`, so the cut left the entry consumed (state saved, body never
    /// released; the cell still opens but the core will not accept it). It is
    /// still `NoTag` at the end. Allowed, counted apart (spec v0.3 7.4).
    LostAtCommit,
    /// Never accepted, and either the core accepts it when offered at the end,
    /// or it met a power cut and was never offered again afterwards: the
    /// client skipped it. A violation (`CellNotReoffered`).
    NotReoffered,
    /// Never accepted and not explained: a violation (`CellNeverAccepted`).
    NeverAccepted,
}

/// A cell still held at the relay at the end of a conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldCell {
    /// The queue: written by side `queue`, read by side `1 - queue`.
    pub queue: u8,
    pub seq: u64,
    /// The frame was accepted by the core (earlier, or at the end audit).
    pub accepted: bool,
    /// The cell holds a frame lost at a power cut in its receipt's commit
    /// (`HeldClass::LostAtCommit`). The field keeps its first name, "in
    /// doubt", because committed tests read it.
    pub in_doubt: bool,
    /// The frame carries an application message (DATA, DATA_RK or CHUNK), not
    /// an ACK or a RESYNC.
    pub is_message: bool,
    pub class: HeldClass,
}

/// A held cell as the relay has it, with what the harness knows of its frame.
#[derive(Clone, Debug)]
pub struct HeldFrame {
    pub queue: u8,
    pub seq: u64,
    pub cell_digest: [u8; 32],
    /// The opened frame; `None` when the cell does not open.
    pub frame: Option<Vec<u8>>,
    /// The core accepted this frame at an earlier offer.
    pub accepted: bool,
    /// The power loss that met this frame's offer, when one did.
    pub cut: Option<CutRecord>,
    /// The cell was stored, deleted, and stored again.
    pub reput: bool,
    /// The reader rebooted between the delete of this cell and the re-put of
    /// the copy that is held now.
    pub rebooted_before_reput: bool,
}

/// A power loss that met a frame's offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutRecord {
    /// The medium mutation index, 0-based within the call, the cut struck at.
    /// Kept for the planted fault G1 and for diagnosis; the audit does not
    /// read it.
    pub index: u64,
    /// What the core said at the frame's first offer after the reboot that
    /// followed the cut: `Accepted` or `NoTag`, or `Kept` recorded as
    /// [`FinalOffer::Other`] (ruling R67-1); `NotCommitted` leaves it open.
    pub first_reoffer: Option<FinalOffer>,
}

/// Record the core's answer at a frame's first re-offer after the reboot
/// (ruling R67-1 of 2026-11-29, `stages/00_design/output/decisions.md`): the
/// first answer other than `NotCommitted` is kept. `Kept` is recorded as
/// [`FinalOffer::Other`], never left open and never excused, so a first
/// `Kept` and a later `NoTag` fall to `HeldClass::NeverAccepted`. A record
/// already filled, and `NotCommitted`, change nothing.
pub fn note_reoffer(record: &mut CutRecord, disposition: Disposition) {
    if record.first_reoffer.is_some() {
        return;
    }
    record.first_reoffer = match disposition {
        Disposition::Accepted => Some(FinalOffer::Accepted),
        Disposition::NoTag => Some(FinalOffer::NoTag),
        Disposition::Kept => Some(FinalOffer::Other),
        Disposition::NotCommitted => None,
    };
}

/// What the core said when the end audit offered a held frame once more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalOffer {
    Accepted,
    NoTag,
    /// `Kept`, `NotCommitted`, or no call could run.
    Other,
}

/// The rule of the end audit for one held cell (plan S1-U1 pass rule, with
/// review findings S1B-1, S1B-4, S1B-5 and S1B-6, and ruling R67-1).
///
/// The class of a frame that met a power cut comes from the core's answer at
/// the frame's first re-offer after the reboot, which is exact: `NoTag` means
/// the cut left the entry consumed. No commit length is assumed. A first
/// `Kept` is recorded (as `FinalOffer::Other`, [`note_reoffer`]) and never
/// excused: with an end `NoTag` the cell is `HeldClass::NeverAccepted`, not
/// `LostAtCommit`.
#[must_use]
pub fn classify(held: &HeldFrame, final_offer: Option<FinalOffer>) -> HeldClass {
    if held.accepted {
        return if held.reput && held.rebooted_before_reput {
            HeldClass::RePutResidue
        } else {
            HeldClass::NeverDeleted
        };
    }
    match (final_offer, held.cut) {
        (Some(FinalOffer::Accepted), _) => HeldClass::NotReoffered,
        (
            Some(FinalOffer::NoTag),
            Some(CutRecord {
                first_reoffer: Some(FinalOffer::NoTag),
                ..
            }),
        ) => HeldClass::LostAtCommit,
        (
            Some(FinalOffer::NoTag),
            Some(CutRecord {
                first_reoffer: None,
                ..
            }),
        ) => HeldClass::NotReoffered,
        _ => HeldClass::NeverAccepted,
    }
}

/// The relay's `recv_id` and `send_id` come from a counter, so a run is
/// reproducible.
struct CounterIds(u64);

impl IdSource for CounterIds {
    fn draw_id(&mut self) -> [u8; 16] {
        self.0 += 1;
        let mut id = [0u8; 16];
        id[8..].copy_from_slice(&self.0.to_be_bytes());
        id
    }
}

/// What the harness installed for one queue (test values).
struct QueueSetup {
    recv_id: [u8; 16],
    recv_cap: [u8; 32],
    queue_secret: [u8; 32],
    shape: QueueShape,
}

impl QueueSetup {
    fn keys(&self) -> Result<CellKeys, String> {
        CellKeys::derive(&SecretBytes::new(self.queue_secret)).map_err(|e| format!("derive: {e:?}"))
    }
}

/// What one PUT attempt of the outbox came to.
pub enum PutStep {
    Stored,
    /// QUOTA, BUSY, RATE, NOQUEUE or a lost link: the frame stays queued.
    Retry,
    /// The frame can never be put (too long or too short): dropped and counted.
    Dropped,
}

/// How the sender re-releases frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReputPolicy {
    Never,
    /// An honest sender in a seeded minority of conversations: some deleted
    /// cells are put again at once, some after the reader's next reboot.
    Seeded,
    /// Planted fault G2: every deleted cell, at once.
    Every,
}

/// A frame to put again, once the reader has rebooted past `after_epoch` when
/// that is set.
struct PendingReput {
    frame: Vec<u8>,
    after_epoch: Option<u64>,
    /// The reader has rebooted past `after_epoch`; the copy goes at the next
    /// round, so that the frames the node released are the first the rebooted
    /// reader offers to the core, as in a run with no re-put.
    armed: bool,
}

/// What the relay side does to one client's requests and answers (review
/// finding S1B-13): in a seeded minority of conversations it returns the cells
/// of a FETCH page in a changed order, and it handles a PUT twice.
pub struct ChaosState {
    reorder_pages: bool,
    duplicate_puts: bool,
    rng: ChaCha8Rng,
    /// FETCH pages returned with their cells in descending sequence order. A
    /// client must refuse such a page (draft 8.3 Q-06) and act on nothing in it.
    pub permuted: u64,
    /// FETCH pages returned without their lowest cell, which a later FETCH
    /// then returns: the core sees that cell after higher ones.
    pub held_back: u64,
    /// PUTs the relay handled twice.
    pub duplicated: u64,
}

impl ChaosState {
    fn new(seed: u64, reorder_pages: bool, duplicate_puts: bool) -> ChaosState {
        ChaosState {
            reorder_pages,
            duplicate_puts,
            rng: ChaCha8Rng::seed_from_u64(seed),
            permuted: 0,
            held_back: 0,
            duplicated: 0,
        }
    }

    fn coin(&mut self, one_in: u32) -> bool {
        self.rng.next_u32().is_multiple_of(one_in)
    }

    /// A page answer (status, `remaining_s`, `expired_total`, count, then
    /// `seq || cell` entries) with its entries reversed, or without the first
    /// one; any other answer unchanged.
    fn change_page(&mut self, answer: Vec<u8>, cell_len: u16) -> Vec<u8> {
        let entry = wire::SEQ_LEN + usize::from(cell_len);
        let count = answer
            .get(wire::CELLS_FIXED_LEN - 1)
            .copied()
            .map(usize::from);
        let well_formed = answer.first() == Some(&wire::ST_CELLS)
            && count.is_some_and(|c| c >= 2 && answer.len() == wire::CELLS_FIXED_LEN + c * entry);
        if !well_formed || !self.coin(REORDER_ONE_IN) {
            return answer;
        }
        let (head, body) = answer.split_at(wire::CELLS_FIXED_LEN);
        let mut entries: Vec<&[u8]> = body.chunks(entry).collect();
        let mut out = head.to_vec();
        if self.coin(2) {
            entries.reverse();
            self.permuted += 1;
        } else {
            entries.remove(0);
            self.held_back += 1;
            if let Some(count_byte) = out.get_mut(wire::CELLS_FIXED_LEN - 1) {
                *count_byte = count_byte.saturating_sub(1);
            }
        }
        for e in entries {
            out.extend_from_slice(e);
        }
        out
    }
}

/// What the relay's misbehaviour came to in one conversation (review S1B-13).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayChaos {
    /// FETCH pages returned with their cells in descending order; the client
    /// refused each.
    pub pages_reversed: u64,
    /// FETCH pages returned without their lowest cell, served by a later FETCH.
    pub pages_held_back: u64,
    /// PUTs the relay handled twice.
    pub puts_duplicated: u64,
}

/// One client's link with the relay's misbehaviour of [`ChaosState`] applied.
pub struct ChaosLink<'a> {
    pub inner: &'a mut dyn Transport,
    pub state: &'a mut ChaosState,
    pub cell_len: u16,
}

impl Transport for ChaosLink<'_> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.exchange_within(request, usize::MAX)
    }

    fn end_batch(&mut self) {
        self.inner.end_batch();
    }

    /// The caller's bound on the answer goes on to the transport under
    /// test (fix-round review F-1).
    fn exchange_within(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, TransportError> {
        let op = request.first().copied();
        if op == Some(wire::OP_PUT) && self.state.duplicate_puts && self.state.coin(DUP_PUT_ONE_IN)
        {
            let first = self.inner.exchange(request)?;
            let _ = self.inner.exchange(request);
            self.state.duplicated += 1;
            return Ok(first);
        }
        let answer = self.inner.exchange_within(request, max_answer)?;
        if op == Some(wire::OP_FETCH) && self.state.reorder_pages {
            return Ok(self.state.change_page(answer, self.cell_len));
        }
        Ok(answer)
    }
}

/// Of the multi-cell FETCH pages of a reordering relay, one in this many is changed.
const REORDER_ONE_IN: u32 = 3;
/// Of the PUTs of a duplicating relay, one in this many is handled twice.
const DUP_PUT_ONE_IN: u32 = 3;
/// One conversation in this many has a relay that changes FETCH pages.
const REORDER_CONVERSATION_ONE_IN: u32 = 5;
/// One conversation in this many has a relay that handles PUTs twice.
const DUP_CONVERSATION_ONE_IN: u32 = 5;

/// Mixed into the scenario seed for the choices of the re-putting sender.
const CHAOS_STREAM: u64 = 0x5245_5055_5453_4E44;
/// One conversation in this many has a re-putting sender.
const REPUT_ONE_IN: u32 = 4;
/// Of the cells such a sender sees deleted, one in this many is put again.
const REPUT_CELL_ONE_IN: u32 = 3;

pub struct Mailbox {
    relay: SharedRelay,
    setups: [QueueSetup; 2],
    put_keys: [CellKeys; 2],
    put_links: [Box<dyn Transport>; 2],
    poll_links: [Box<dyn Transport>; 2],
    /// Cell `internet-tcp`: the loopback server and its tap of every byte its
    /// sockets read and wrote.
    tcp: Option<(LoopbackServer, Tap)>,
    clients: [QueueClient; 2],
    /// Per queue: SHA-256 of every frame the core accepted from it.
    accepted: [HashSet<[u8; 32]>; 2],
    /// Per queue: SHA-256 of every frame whose offer a power loss cut.
    cut: [HashMap<[u8; 32], CutRecord>; 2],
    /// Per queue: cells stored, deleted and stored again.
    reput: [HashSet<[u8; 32]>; 2],
    /// Per queue: how many times the reader's client was rebuilt after a node
    /// reboot (its deleted-digest set lost).
    client_epoch: [u64; 2],
    /// Per queue: the reader's `client_epoch` when it last deleted the cell.
    deleted_epoch: [HashMap<[u8; 32], u64>; 2],
    /// Per queue: re-put cells the reader had rebooted since deleting.
    reput_after_reboot: [HashSet<[u8; 32]>; 2],
    /// Per queue: cell digest to frame digest of every cell the relay stored.
    puts: [HashMap<[u8; 32], [u8; 32]>; 2],
    /// The sender re-releases frames the relay stored and the reader deleted
    /// (draft 4.6 allows it): in a minority of conversations by seed, and in
    /// every one under planted fault G2.
    reput_policy: ReputPolicy,
    /// The harness's own stream for the choices above.
    chaos_rng: ChaCha8Rng,
    /// Per side: the relay's misbehaviour on that side's reads and writes.
    chaos: [ChaosState; 2],
    /// Frame by cell digest of every cell put while a re-put is possible.
    released: [HashMap<[u8; 32], Vec<u8>>; 2],
    /// Per queue: frames waiting to be put again.
    pending_reput: [Vec<PendingReput>; 2],
    /// Frames refused as too long or too short for the cell (zero required).
    pub oversize: u64,
    /// Harness failures that must never happen on an in-process link.
    pub failures: Vec<String>,
}

fn create(link: &mut dyn Transport, setup: &QueueSetup) -> Result<QueueSetup, String> {
    let keys = setup.keys()?;
    let request = wire::create_request(&CreateFields {
        recv_verifier: recv_verifier(&SecretBytes::new(setup.recv_cap)),
        send_verifier: send_verifier(keys.send_cap()),
        cell_len: setup.shape.cell_len,
        quota_cells: QUOTA_CELLS,
        retention_s: RETENTION_S,
        lifetime_s: LIFETIME_S,
        token: Vec::new(),
    })
    .ok_or("CREATE not encodable")?;
    let answer = link
        .exchange(&request)
        .map_err(|e| format!("CREATE: {e:?}"))?;
    match wire::parse_response(&answer, setup.shape.cell_len) {
        Ok(Response::Created {
            recv_id,
            send_id,
            cell_len,
            quota_cells,
            ..
        }) if cell_len == setup.shape.cell_len && quota_cells == QUOTA_CELLS => Ok(QueueSetup {
            recv_id,
            recv_cap: setup.recv_cap,
            queue_secret: setup.queue_secret,
            shape: QueueShape { send_id, cell_len },
        }),
        other => Err(format!("CREATE answered {other:?}")),
    }
}

fn client(setup: &QueueSetup, side: usize) -> Result<QueueClient, String> {
    Ok(QueueClient::new(
        RecvQueue {
            session: u32::try_from(side).map_err(|_| "side".to_string())?,
            recv_id: setup.recv_id,
            recv_cap: SecretBytes::new(setup.recv_cap),
            keys: setup.keys()?,
            shape: setup.shape,
        },
        MAX_CELLS,
    ))
}

impl Mailbox {
    /// One relay and two queues, `cell_len` each: at least the receiving
    /// side's profile `max_frame` + 30, so every frame the core seals fits a
    /// cell (plan S1-U1 "Cell length"). `seed` is the conversation's.
    ///
    /// # Errors
    /// A reason when the relay refuses a CREATE or an answer is not as expected.
    pub fn new(seed: u64, max_frame: usize) -> Result<Mailbox, String> {
        Mailbox::new_on(seed, max_frame, false)
    }

    /// As [`Mailbox::new`], for the cell `internet-tcp`: the relay behind the
    /// link on 127.0.0.1, every transport a pinned link over TCP. The queues,
    /// the misbehaviour and every choice of the harness are those of
    /// [`Mailbox::new`] for the same seed.
    ///
    /// # Errors
    /// As [`Mailbox::new`], and a bind that fails.
    pub fn new_tcp(seed: u64, max_frame: usize) -> Result<Mailbox, String> {
        Mailbox::new_on(seed, max_frame, true)
    }

    fn new_on(seed: u64, max_frame: usize, over_tcp: bool) -> Result<Mailbox, String> {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ STREAM);
        let relay: SharedRelay = Arc::new(Mutex::new(Relay::new(
            MemStore::new(),
            Box::new(CounterIds(0)),
        )));
        relay
            .lock()
            .map_err(|_| "relay lock".to_string())?
            .set_policy(Policy::default());
        // `cell_len` is at least the frame plus the cell's overhead (R7-C10 item 8).
        let cell_len = max_frame
            .checked_add(cairn_mailbox::CELL_OVERHEAD)
            .and_then(|n| u16::try_from(n).ok())
            .map(|n| n.max(wire::MIN_CELL_LEN))
            .ok_or("cell_len does not fit a u16")?;
        let (tcp, mut links) = if over_tcp {
            let rig = tcp_links(seed, &relay)?;
            (Some((rig.server, rig.tap)), rig.links)
        } else {
            let links: Vec<Box<dyn Transport>> = (0..5)
                .map(|_| Box::new(InProcessLink::new(relay.clone())) as Box<dyn Transport>)
                .collect();
            (None, links)
        };
        let mut next = || links.pop().ok_or_else(|| "links".to_string());
        let mut admin = next()?;
        let draw = |rng: &mut ChaCha8Rng| {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            bytes
        };
        let mut made = Vec::new();
        for _ in 0..2 {
            let wanted = QueueSetup {
                recv_id: [0; 16],
                recv_cap: draw(&mut rng),
                queue_secret: draw(&mut rng),
                shape: QueueShape {
                    send_id: [0; 16],
                    cell_len,
                },
            };
            made.push(create(&mut *admin, &wanted)?);
            // One link per queue operation batch (draft 5.4, fix-round
            // review F-3): the two queues are not created on one link.
            admin.end_batch();
        }
        let (Some(q1), Some(q0)) = (made.pop(), made.pop()) else {
            return Err("two queues".into());
        };
        let setups = [q0, q1];
        let mut chaos_rng = ChaCha8Rng::seed_from_u64(seed ^ CHAOS_STREAM);
        let reput_policy = if chaos_rng.next_u32().is_multiple_of(REPUT_ONE_IN) {
            ReputPolicy::Seeded
        } else {
            ReputPolicy::Never
        };
        let reorder_pages = chaos_rng
            .next_u32()
            .is_multiple_of(REORDER_CONVERSATION_ONE_IN);
        let duplicate_puts = chaos_rng.next_u32().is_multiple_of(DUP_CONVERSATION_ONE_IN);
        let chaos = [0u64, 1].map(|side| {
            ChaosState::new(
                seed ^ CHAOS_STREAM ^ (side + 1).wrapping_mul(0x9E37_79B9),
                reorder_pages,
                duplicate_puts,
            )
        });
        let put_keys = [setups[0].keys()?, setups[1].keys()?];
        Ok(Mailbox {
            clients: [client(&setups[1], 0)?, client(&setups[0], 1)?],
            put_links: [next()?, next()?],
            poll_links: [next()?, next()?],
            tcp,
            relay,
            setups,
            put_keys,
            accepted: [HashSet::new(), HashSet::new()],
            cut: [HashMap::new(), HashMap::new()],
            reput: [HashSet::new(), HashSet::new()],
            client_epoch: [0; 2],
            deleted_epoch: [HashMap::new(), HashMap::new()],
            reput_after_reboot: [HashSet::new(), HashSet::new()],
            puts: [HashMap::new(), HashMap::new()],
            reput_policy,
            chaos_rng,
            chaos,
            released: [HashMap::new(), HashMap::new()],
            pending_reput: [Vec::new(), Vec::new()],
            oversize: 0,
            failures: Vec::new(),
        })
    }

    /// A node's power loss: its queue client, with the RAM deleted-digest set,
    /// is rebuilt. The relay is not touched.
    pub fn reset_client(&mut self, side: usize) {
        let queue = 1 - (side & 1);
        self.client_epoch[queue] += 1;
        self.rebuild_client(side);
    }

    fn rebuild_client(&mut self, side: usize) {
        let queue = 1 - (side & 1);
        match client(&self.setups[queue], side & 1) {
            Ok(fresh) => self.clients[side & 1] = fresh,
            Err(reason) => self.failures.push(reason),
        }
    }

    /// Planted fault G2 (build review): the sender puts every cell the reader
    /// deleted once more.
    pub fn plant_reput_every(&mut self) {
        self.reput_policy = ReputPolicy::Every;
    }

    /// Whether this conversation's sender ever re-puts a cell.
    #[must_use]
    pub fn reputs(&self) -> bool {
        self.reput_policy != ReputPolicy::Never
    }

    /// FETCH pages the relay returned to reader `side` with their cells in
    /// descending order (the client must refuse each).
    #[must_use]
    pub fn permuted_pages(&self, side: usize) -> u64 {
        self.chaos[side & 1].permuted
    }

    /// What the relay's misbehaviour came to in this conversation.
    #[must_use]
    pub fn chaos_counts(&self) -> RelayChaos {
        let sum = |f: fn(&ChaosState) -> u64| self.chaos.iter().map(f).sum();
        RelayChaos {
            pages_reversed: sum(|c| c.permuted),
            pages_held_back: sum(|c| c.held_back),
            puts_duplicated: sum(|c| c.duplicated),
        }
    }

    /// The cells the relay holds in `queue` now (digests).
    #[must_use]
    pub fn held_digests(&self, queue: usize) -> HashSet<[u8; 32]> {
        let Ok(relay) = self.relay.lock() else {
            return HashSet::new();
        };
        relay
            .store()
            .find_by_recv_id(&self.setups[queue & 1].recv_id)
            .map(|r| r.cells.iter().map(|c| c.digest).collect())
            .unwrap_or_default()
    }

    /// Reader `side` finished a fetch cycle that began with `before` held in
    /// its queue: every cell gone since was deleted. A deleted cell whose frame
    /// was accepted, and that was not re-put before, is queued for a re-put
    /// when the sender re-releases frames.
    pub fn note_cycle(&mut self, side: usize, before: &HashSet<[u8; 32]>) {
        let queue = 1 - (side & 1);
        let now = self.held_digests(queue);
        let mut gone: Vec<[u8; 32]> = before.difference(&now).copied().collect();
        gone.sort_unstable();
        for cell in gone {
            // The epoch is read before the cycle's trailing client reset, so a
            // node reboot during the cycle counts as one after this delete.
            self.deleted_epoch[queue].insert(cell, self.client_epoch[queue]);
            let accepted = self.puts[queue]
                .get(&cell)
                .is_some_and(|frame| self.accepted[queue].contains(frame));
            if !accepted || self.reput[queue].contains(&cell) {
                continue;
            }
            let wanted = match self.reput_policy {
                ReputPolicy::Never => false,
                ReputPolicy::Every => true,
                ReputPolicy::Seeded => self.chaos_rng.next_u32().is_multiple_of(REPUT_CELL_ONE_IN),
            };
            if !wanted {
                continue;
            }
            let later = self.reput_policy == ReputPolicy::Seeded
                && self.chaos_rng.next_u32().is_multiple_of(2);
            if let Some(frame) = self.released[queue].get(&cell) {
                self.pending_reput[queue].push(PendingReput {
                    frame: frame.clone(),
                    after_epoch: later.then_some(self.client_epoch[queue]),
                    armed: false,
                });
            }
        }
    }

    /// Puts the frames queued for a re-put; returns whether a cell was stored.
    pub fn flush_reputs(&mut self, side: usize) -> bool {
        let side = side & 1;
        let mut progress = false;
        for mut pending in std::mem::take(&mut self.pending_reput[side]) {
            if pending
                .after_epoch
                .is_some_and(|epoch| self.client_epoch[side] <= epoch)
            {
                // The reader has not rebooted since: wait for it.
                self.pending_reput[side].push(pending);
                continue;
            }
            if pending.after_epoch.is_some() && !pending.armed {
                pending.armed = true;
                self.pending_reput[side].push(pending);
                continue;
            }
            match self.put(side, &pending.frame) {
                PutStep::Stored => progress = true,
                PutStep::Retry => self.pending_reput[side].push(pending),
                PutStep::Dropped => {}
            }
        }
        progress
    }

    /// Planted fault G2: reader `side`'s client loses its deleted-digest set
    /// although the node did not reboot.
    pub fn forget_deleted_set(&mut self, side: usize) {
        self.rebuild_client(side);
    }

    /// Puts one frame the node of `side` released into its queue.
    pub fn put(&mut self, side: usize, frame: &[u8]) -> PutStep {
        let side = side & 1;
        let shape = self.setups[side].shape;
        let mut link = ChaosLink {
            inner: &mut *self.put_links[side],
            state: &mut self.chaos[side],
            cell_len: shape.cell_len,
        };
        let result = put_frame(&mut link, &shape, &self.put_keys[side], frame);
        // Each put is its own batch (draft 5.4; F-3, F-4: no idle link).
        link.end_batch();
        match result {
            Ok(PutOutcome::Stored { dup }) => {
                match seal_cell(&self.put_keys[side], &shape, frame) {
                    Ok(cell) => {
                        let digest = cell_digest(&cell);
                        if !dup && self.puts[side].contains_key(&digest) {
                            self.reput[side].insert(digest);
                            let deleted = self.deleted_epoch[side].get(&digest).copied();
                            if deleted.is_some_and(|epoch| self.client_epoch[side] > epoch) {
                                self.reput_after_reboot[side].insert(digest);
                            }
                        }
                        self.puts[side].insert(digest, hash::sha256(&[frame]));
                        if self.reputs() {
                            self.released[side].insert(digest, frame.to_vec());
                        }
                    }
                    Err(e) => self.failures.push(format!("reseal: {e:?}")),
                }
                PutStep::Stored
            }
            Ok(PutOutcome::Quota | PutOutcome::Backoff | PutOutcome::NoQueue)
            | Err(PutError::Link) => PutStep::Retry,
            Err(PutError::FrameTooLong | PutError::FrameTooShort) => {
                self.oversize += 1;
                PutStep::Dropped
            }
            Err(e) => {
                self.failures.push(format!("put: {e:?}"));
                PutStep::Dropped
            }
        }
    }

    /// Everything a poll of reader `side` needs, split so the node can be
    /// borrowed meanwhile: its client, its link, the set it records accepted
    /// frames in, and the queue's identifiers (for a planted fault).
    pub fn poll_parts(&mut self, side: usize) -> PollParts<'_> {
        let side = side & 1;
        let queue = 1 - side;
        let setup = &self.setups[queue];
        PollParts {
            client: &mut self.clients[side],
            link: &mut *self.poll_links[side],
            chaos: &mut self.chaos[side],
            accepted: &mut self.accepted[queue],
            cut: &mut self.cut[queue],
            recv_id: setup.recv_id,
            recv_cap: setup.recv_cap,
            cell_len: setup.shape.cell_len,
        }
    }

    /// The end audit's input: every cell still held, with what the harness
    /// knows of its frame.
    #[must_use]
    pub fn held_frames(&self) -> Vec<HeldFrame> {
        let Ok(relay) = self.relay.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (queue, setup) in self.setups.iter().enumerate() {
            let Some(record) = relay.store().find_by_recv_id(&setup.recv_id) else {
                continue;
            };
            let Ok(keys) = setup.keys() else { continue };
            for stored in &record.cells {
                let frame = open_cell(&keys, &setup.shape, &stored.cell).ok();
                let frame_digest = frame.as_ref().map(|f| hash::sha256(&[f]));
                out.push(HeldFrame {
                    queue: queue as u8,
                    seq: stored.seq,
                    cell_digest: stored.digest,
                    accepted: frame_digest.is_some_and(|d| self.accepted[queue].contains(&d)),
                    cut: frame_digest.and_then(|d| self.cut[queue].get(&d).copied()),
                    reput: self.reput[queue].contains(&stored.digest),
                    rebooted_before_reput: self.reput_after_reboot[queue].contains(&stored.digest),
                    frame,
                });
            }
        }
        out
    }

    /// Queues with a stored cell that is gone from the relay although its
    /// frame was never accepted: one entry per such cell. The delete rule
    /// forbids it.
    #[must_use]
    pub fn gone_unaccepted(&self) -> Vec<u8> {
        let Ok(relay) = self.relay.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (queue, setup) in self.setups.iter().enumerate() {
            let held: HashSet<[u8; 32]> = relay
                .store()
                .find_by_recv_id(&setup.recv_id)
                .map(|r| r.cells.iter().map(|c| c.digest).collect())
                .unwrap_or_default();
            let mut gone: Vec<(&[u8; 32], &[u8; 32])> = self.puts[queue]
                .iter()
                .filter(|(cell, _)| !held.contains(*cell))
                .collect();
            gone.sort();
            for (_, frame) in gone {
                if !self.accepted[queue].contains(frame) {
                    out.push(queue as u8);
                }
            }
        }
        out
    }
}

impl Mailbox {
    /// Cell `internet-tcp`: the bytes the relay's sockets read and wrote, and
    /// how many times a queue's `recv_cap` or `send_cap` occurs in them (any
    /// occurrence is a capability in the clear). `None` in process.
    #[must_use]
    pub fn wire_scan(&self) -> Option<(u64, usize)> {
        let (_, tap) = self.tcp.as_ref()?;
        let bytes = tap.lock().ok()?.clone();
        let mut needles: Vec<[u8; 32]> = Vec::new();
        for (setup, keys) in self.setups.iter().zip(&self.put_keys) {
            needles.push(setup.recv_cap);
            needles.push(*keys.send_cap().expose());
        }
        let found = needles
            .iter()
            .map(|n| bytes.windows(n.len()).filter(|w| w == n).count())
            .sum();
        Some((u64::try_from(bytes.len()).unwrap_or(u64::MAX), found))
    }
}

/// Mixed into the scenario seed for the link's draws (cell `internet-tcp`).
const LINK_STREAM: u64 = 0x4C49_4E4B_5443_5021;

/// The node's draws for a link, from the harness's seeded stream (the cell
/// `internet-tcp` only; a node's own entropy is never used).
struct SeededDraws(ChaCha8Rng);

impl Draw32 for SeededDraws {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        let mut out = [0u8; 32];
        self.0.fill_bytes(&mut out);
        Some(SecretBytes::new(out))
    }
}

/// The tap of every byte the loopback relay's sockets read and wrote.
type Tap = Arc<Mutex<Vec<u8>>>;

/// The loopback relay behind the link, its tap, and five pinned transports
/// to it (the admin's, then two put and two poll transports).
struct TcpRig {
    server: LoopbackServer,
    tap: Tap,
    links: Vec<Box<dyn Transport>>,
}

fn tcp_links(seed: u64, relay: &SharedRelay) -> Result<TcpRig, String> {
    let mut key_rng = ChaCha8Rng::seed_from_u64(seed ^ LINK_STREAM);
    let mut key_seed = [0u8; 32];
    key_rng.fill_bytes(&mut key_seed);
    let key = Arc::new(RelayKey::from_seed(SecretBytes::new(key_seed)));
    let pin = key.key_hash();
    let connections = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let draws: DrawFactory = Arc::new(move || {
        let n = connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::new(SeededDraws(ChaCha8Rng::seed_from_u64(
            seed ^ LINK_STREAM ^ (n + 1).wrapping_mul(0xA24B_AED4_963E_E407),
        )))
    });
    let tap = Arc::new(Mutex::new(Vec::new()));
    let server = serve_loopback_with_tap(relay.clone(), key, draws, 0, tap.clone())
        .map_err(|e| format!("loopback bind: {e}"))?;
    let port = server.port();
    let links = (0u64..5)
        .map(|i| {
            let rng = ChaCha8Rng::seed_from_u64(seed ^ LINK_STREAM ^ (i + 1).wrapping_mul(0x9E37));
            Box::new(TcpTransport::new(
                port,
                Some(pin),
                Box::new(SeededDraws(rng)),
            )) as Box<dyn Transport>
        })
        .collect();
    Ok(TcpRig { server, tap, links })
}

pub struct PollParts<'a> {
    pub client: &'a mut QueueClient,
    pub link: &'a mut dyn Transport,
    pub chaos: &'a mut ChaosState,
    pub accepted: &'a mut HashSet<[u8; 32]>,
    pub cut: &'a mut HashMap<[u8; 32], CutRecord>,
    pub recv_id: [u8; 16],
    pub recv_cap: [u8; 32],
    pub cell_len: u16,
}

/// Planted fault `DeleteBeforeCommit`: a client that sends DELETE for a page as
/// soon as it has read it, before it offers any frame to the core. Without a
/// power loss the frames are still offered from memory and nothing shows; with
/// one inside the receive, the frame is lost for good.
pub struct DeleteBeforeCommitLink<'a> {
    pub inner: &'a mut dyn Transport,
    pub recv_id: [u8; 16],
    pub recv_cap: [u8; 32],
    pub cell_len: u16,
}

impl Transport for DeleteBeforeCommitLink<'_> {
    fn end_batch(&mut self) {
        self.inner.end_batch();
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        let answer = self.inner.exchange(request)?;
        if request.first() == Some(&wire::OP_FETCH) {
            if let Ok(Response::Cells { cells, .. }) = wire::parse_response(&answer, self.cell_len)
            {
                let entries: Vec<(u64, [u8; 32])> = cells
                    .iter()
                    .map(|(seq, cell)| (*seq, cell_digest(cell)))
                    .collect();
                if let Some(delete) = wire::delete_request(&self.recv_id, &self.recv_cap, &entries)
                {
                    let _ = self.inner.exchange(&delete);
                }
            }
        }
        Ok(answer)
    }
}
