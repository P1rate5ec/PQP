//! The conversation driver: two nodes, one lossy channel per direction, or
//! (carrier `Mailbox`) a relay and a queue client per direction.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use cairn_airtime::LoraParams;
use std::collections::VecDeque;

use cairn_core::controller::{ControllerMsg, PairResult};
use cairn_core::frame::FrameType;
use cairn_core::node::{Disposition, Node, NodeConfig, Output, Status};
use cairn_core::{Audit, AuditEvent, CapsFailure, CoreError, Fingerprint, Role, MESHTASTIC};
use cairn_mailbox::{ClientError, CoreSink, Transport};
use cairn_primitives::{Entropy, PrimError};
use cairn_sim::phone::Phone;
use cairn_sim::{Channel, ChannelConfig, LossModel};
use cairn_store::mem::MemMedium;
use cairn_store::SessionStatus;
use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

pub use cairn_core::controller::Mode;

use crate::checker::{check, Event, UnreadClass, Violation, CADENCE_FRAMES};
use crate::mailbox::{
    classify, note_reoffer, ChaosLink, CutRecord, DeleteBeforeCommitLink, FinalOffer, HeldCell,
    HeldClass, Mailbox, PutStep, RelayChaos,
};
use crate::scenario::{Scenario, Step, PQ_LONG_SENDS};

const GAP_MS: u64 = 1_000;
/// The probe phase's step after its first 60 rounds (U11).
const PROBE_LATE_STEP_MS: u64 = 10_000;
/// The node time the probe phase may take before an unsent probe is a
/// violation: rules (b) and (g) of 7.6 heal a direction whose boot RESYNC
/// was lost at the statement pace, about 30 minutes (U11 trace).
pub const PROBE_BOUND_MS: u64 = 45 * 60_000;
const STEP_MS: u64 = 400;
/// Meshtastic header bytes added to every frame on the air.
const HEADER_LEN: u8 = 16;
/// Test phones' certificate validity window and clock (as the wiring tests).
const ISSUED_AT: u64 = 1_000;
const NOT_AFTER: u64 = 4_000_000_000;
const PHONE_NOW: u64 = 2_000_000;
/// The optical secret both phones share in optical mode.
const OS: [u8; 32] = [0x5C; 32];

/// How far a frame may be overtaken in every lossy part and in the drain.
const MAX_REORDER: usize = 2;

/// The node's seeded entropy; the bytes both nodes drew are counted.
struct SeededEntropy(ChaCha8Rng, Rc<Cell<u64>>);

impl Entropy for SeededEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.0.fill_bytes(out);
        self.1.set(self.1.get() + out.len() as u64);
        Ok(())
    }
}

type N = Node<MemMedium, SeededEntropy>;
type Tap = Rc<RefCell<Vec<AuditEvent>>>;

struct TapAudit(Tap);

impl Audit for TapAudit {
    fn event(&mut self, event: AuditEvent) {
        self.0.borrow_mut().push(event);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub sent: u64,
    pub delivered: u64,
    pub capped: u64,
    pub send_errors: u64,
    pub reboots: u64,
    pub power_losses: u64,
    pub frames: u64,
    /// Ratchet steps both sides completed (§9): the lower of the two final
    /// sending epochs.
    pub steps: u64,
    /// I sealed more message frames under epoch 0 than the §9.1 cadence lets
    /// pass without a proposal: this conversation must step.
    pub long: bool,
    /// M5-WIRE: C1a rekey epochs both sides completed: the lower of the two
    /// final rekey epochs, less one (epoch 1 is the first, not completed).
    pub pq_epochs: u64,
    /// M5-WIRE: each side's application sent at least
    /// [`crate::scenario::PQ_LONG_SENDS`] user messages: this conversation
    /// must complete a rekey epoch ([`pq_missed`]).
    pub pq_long: bool,
    /// PQ-LIVE: the conversation was long enough for a rekey epoch
    /// (`pq_long`) and had completed none when its script and the drain's
    /// first exchange were over ([`pq_slow_allowed`] bounds how many of a
    /// cell's long conversations may be so).
    pub pq_slow: bool,
    /// PQ-LIVE: rounds of the lossless tail a slow conversation was given
    /// (at most [`PQ_TAIL_ROUNDS`]; 0 when there was no tail).
    pub pq_tail_rounds: u64,
    /// Drain rounds (one message per side each) before both had heard the other.
    pub drain_rounds: u64,
    /// The users kept the devices connected after pairing (see
    /// [`stays_connected`]).
    pub stayed_connected: bool,
    /// Stayed connected, and both send gates were open when the link closed:
    /// the capability exchange finished over the pairing link.
    pub exchanged_on_link: bool,
    /// Sends refused by the exchange gate (K-09), each send counted once.
    pub k09_refused: u64,
    /// Node time from the start of the drain's probe phase until both probes
    /// were sent, or the phase's bound when a probe was never sent (U11). A
    /// wait at the bound means the wait reached the bound: the second probe
    /// may still have gone out in the last round; it comes with a violation
    /// when a probe was not sent or not delivered. The
    /// smallest wait the phase records is one step, 1,000 ms; 0 means the
    /// run never reached the probe phase (the pairing or the mailbox failed
    /// first), not a quick wait.
    pub probe_wait_ms: u64,
    /// U11: user messages (drain messages and probes included) for which
    /// `send` returned Ok, whose message frame the channel handed to the
    /// peer node at least once, every such handing-over to a node that
    /// served the session in a call that did not end in a store failure (an
    /// injected power loss), and that the peer had not delivered when the
    /// run ended. A message handed over even once in a call that ended in a
    /// store failure, or to a node that did not serve the session, is never
    /// counted, whatever arrives later (a later duplicate the core refuses
    /// included): a frame cut at its receipt's commit is a loss spec 7.4
    /// allows. A frame lost before or by the channel (channel loss, a
    /// `Step::Outage`, a drain fault, a lost boot RESYNC's step) is not an
    /// arrival; each message counts at most once. Counted on the sim carrier
    /// only: always 0 on the mailbox carrier. Every run reports it as
    /// [`Violation::ArrivedUnread`] (U11-STRICT).
    pub arrived_unread: usize,
    /// U11-STRICT: the part of `arrived_unread` in the class
    /// `UnreadClass::OvertakenResync`: when the message's frame was handed to
    /// the peer, a RESYNC frame its sender had put on the channel earlier had
    /// not yet been handed to the peer, and was handed to it later.
    pub arrived_unread_overtaken: usize,
    /// accept-scale: every message `send` accepted that the peer never
    /// delivered, sorted by reason ([`NotDelivered`]). Host-side bookkeeping
    /// only: no verdict reads it.
    pub not_delivered: NotDelivered,
}

/// accept-scale (AI-written, no human review): why each message `send`
/// accepted (`Stats::sent`) was never delivered to the peer's application.
/// Each such message is in exactly one field; `sent - delivered` equals the
/// sum when every one was sorted. Reads what the driver already follows and
/// changes no verdict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotDelivered {
    /// Sim carrier: no frame of it was ever handed to the peer node (channel
    /// loss, a `Step::Outage`, a drain fault). Spec v0.3 §7.6, claim (1):
    /// loss delays or loses traffic; nothing retransmits a message frame.
    pub lost_on_carrier: u64,
    /// A frame of it was handed to the peer in a call that ended in a store
    /// failure (an injected power cut in its receipt's commit): on the sim
    /// carrier as `Stats::arrived_unread` excludes it; on the mailbox carrier
    /// a held cell of class `HeldClass::LostAtCommit`. Spec v0.3 §7.4 step 7
    /// (commit before deliver; a cut may lose the body, never deliver twice).
    pub cut_at_receipt: u64,
    /// Sim carrier: handed over only while the peer node was down or did not
    /// serve the session: spec v0.3 §7.4 step 3 (no held tag, M-03).
    pub peer_not_serving: u64,
    /// Sim carrier: arrived while the peer served the session and was never
    /// read: `Stats::arrived_unread`, a violation (U11-STRICT).
    pub arrived_unread: u64,
    /// No reason found: counted so a scale run shows it; never silently
    /// excused (the scale table prints it beside the violations).
    pub unclassified: u64,
}

impl NotDelivered {
    /// Every message counted, in all fields.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.lost_on_carrier
            + self.cut_at_receipt
            + self.peer_not_serving
            + self.arrived_unread
            + self.unclassified
    }

    /// Field-wise sum.
    pub fn add(&mut self, other: &NotDelivered) {
        self.lost_on_carrier += other.lost_on_carrier;
        self.cut_at_receipt += other.cut_at_receipt;
        self.peer_not_serving += other.peer_not_serving;
        self.arrived_unread += other.arrived_unread;
        self.unclassified += other.unclassified;
    }
}

/// How long the conversations of a cell waited, in node time, for the probe
/// phase to send both probes (see [`summarize_waits`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitSummary {
    /// The largest `Stats::probe_wait_ms` of the cell; 0 for an empty cell.
    pub longest_ms: u64,
    /// Conversations whose `probe_wait_ms` is above 60,000 ms (60,000 itself
    /// is not over a minute).
    pub over_minute: usize,
    /// Conversations whose `probe_wait_ms` equals [`PROBE_BOUND_MS`]: the
    /// wait reached the bound. That comes with a violation when a probe was
    /// not sent or not delivered; a second probe sent in the last round also
    /// waits exactly the bound, with no violation.
    pub at_bound: usize,
    /// Conversations whose `probe_wait_ms` is 0: the run never reached the
    /// probe phase (the pairing or the mailbox failed first), not a quick wait.
    pub not_reached: usize,
}

/// M5-WIRE: a conversation long enough to complete a C1a rekey epoch
/// (`Stats::pq_long`) that completed none. The `pq` cell counts it as a
/// violation, as a long conversation that never stepped the classical ratchet
/// is one. PQ-LIVE: `pq_epochs` is read after the lossless tail
/// ([`PQ_TAIL_ROUNDS`]) that a conversation with no epoch inside its script
/// is given, so this is the rekey that is stuck, not the one still waiting
/// for its REFILL when the script ended.
#[must_use]
pub fn pq_missed(stats: &Stats) -> bool {
    stats.pq_long && stats.pq_epochs == 0
}

/// PQ-LIVE: the most rounds (one user message a side, loss off) the drain
/// gives a long conversation that has completed no rekey epoch. Draft
/// `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8 T11: a spent allowance is
/// refilled after 200 user-body frames of the party that spent it; only one
/// party emits at a time (§5), and on a lossless link one allowance carries
/// its object (§12: 10 and 11 chunks for k = 6). The second 200 are for the
/// chunk pace and for a boot gate still shut when the tail begins (§11; the
/// statement is sent again after 60 s, one round is 1 s).
pub const PQ_TAIL_ROUNDS: u64 = 400;

/// PQ-LIVE: how many of `long` conversations may be slow (`Stats::pq_slow`)
/// before the cell fails: 4.41% of them, rounded down. Draft §12, Meshtastic
/// row at 20% loss: one pair of allowances (10 + 11) completes with
/// probability 0.9559; a long conversation with no epoch inside its script
/// had at least its first pair fail. Power losses (the cell has one or two
/// per conversation) are not in the draft's figure; the run of 2026-12-11
/// measured 69 slow in 25,000 conversations (0.28%).
#[must_use]
pub fn pq_slow_allowed(long: u64) -> u64 {
    const PER_10K: u64 = 441;
    long / 10_000 * PER_10K + long % 10_000 * PER_10K / 10_000
}

/// Summarises `Stats::probe_wait_ms` over the conversations of a cell. An
/// empty input gives `WaitSummary::default()`.
pub fn summarize_waits<'a>(stats: impl IntoIterator<Item = &'a Stats>) -> WaitSummary {
    let mut out = WaitSummary::default();
    for s in stats {
        let w = s.probe_wait_ms;
        out.longest_ms = out.longest_ms.max(w);
        out.over_minute += usize::from(w > 60_000);
        out.at_bound += usize::from(w == PROBE_BOUND_MS);
        out.not_reached += usize::from(w == 0);
    }
    out
}

/// An accepted user message the harness follows for `Stats::arrived_unread`.
struct Tracked {
    from: u8,
    body: Vec<u8>,
    /// A frame of it was handed to the peer node while that node served the
    /// session, in a call that did not end in a store failure.
    arrived: bool,
    /// A frame of it was handed to the peer node in a call that ended in a
    /// store failure, or while that node did not serve the session: never
    /// counted.
    excluded: bool,
    /// accept-scale: of `excluded`, handed over in a call that ended in a
    /// store failure.
    cut: bool,
    /// accept-scale: of `excluded`, handed over while the peer node was down
    /// or did not serve the session.
    not_serving: bool,
    /// How many RESYNC frames its sender had put on the channel when this
    /// message's frame went on it: the sender's RESYNCs `0..resync_before`
    /// were transmitted earlier.
    resync_before: usize,
    /// At its arrival: the sender's earlier RESYNCs not yet handed to the
    /// peer. If one of them is handed over later, the message overtook it
    /// (`UnreadClass::OvertakenResync`).
    overtook: Vec<usize>,
}

/// How the drain delivers. The run that is judged uses the default; faults
/// are for the sensitivity tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Drain {
    pub fault: Option<DrainFault>,
}

/// A fault a test puts into the drain. Nothing else uses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainFault {
    /// Every frame this side sends is lost, silently.
    DropFrom(u8),
    /// Every RESYNC frame this side sends is lost, silently.
    DropResyncsFrom(u8),
    /// The RESYNC frames released by the drain's own reboot of a node whose
    /// medium is still armed are lost before the channel; nothing else is
    /// dropped (what the drain before U11-DRAIN-FIX did to seeds 1005047 and
    /// 3002023).
    LoseBootResync,
    /// Review G-M1, a planted never-read source: the peer reads the first
    /// message this side sends, but the harness loses that delivery before
    /// the application sees it. Applies in every phase, not only the drain.
    LoseFirstDeliveryFrom(u8),
    /// PQ-LIVE: the drain gives no lossless tail to a long conversation that
    /// completed no rekey epoch (the judgment before 2026-12-19).
    NoPqTail,
}

pub struct Outcome {
    pub events: Vec<Event>,
    pub violations: Vec<Violation>,
    pub stats: Stats,
    /// Human-readable trace; filled only when `verbose`.
    pub log: Vec<String>,
    /// The pairing mode this conversation used (chosen by seed).
    pub pairing_mode: Mode,
    /// Mailbox carrier: the cells the relay still held at the end (empty on the
    /// sim carrier).
    pub held: Vec<HeldCell>,
    /// Mailbox carrier: what the relay's seeded misbehaviour came to (zero on
    /// the sim carrier).
    pub relay_chaos: RelayChaos,
    /// Cell `internet-tcp`: bytes the relay's sockets read and wrote, all
    /// scanned for the queues' capabilities (zero on the other carriers).
    pub wire_scanned: u64,
}

/// What carries the frames between the two nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// One lossy `cairn-sim` channel per direction (today's cells).
    Sim,
    /// One in-memory relay and its queue client per direction (cell
    /// `internet-basic`); the scenario's loss model is not used.
    Mailbox,
    /// As `Mailbox`, with the relay behind the link on 127.0.0.1 TCP and
    /// every client transport a pinned link (cell `internet-tcp`, review
    /// finding N-3). A capability found on the socket is a violation.
    MailboxTcp,
}

/// A fault a test plants in the mailbox carrier. Nothing else uses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxFault {
    /// The client sends DELETE for a page before it offers it to the core.
    DeleteBeforeCommit,
    /// The client treats `NoTag` and `Kept` as `Accepted`: the cell is deleted
    /// although the frame was never accepted.
    DeleteOnNoTag,
    /// F1: a frame that met a power loss during its offer is never offered to
    /// the core again (the client is told `NoTag` for it).
    NeverReofferCut,
    /// F2: the first frame accepted after each reboot is reported `Kept` to
    /// the client, so its cell is never deleted.
    KeepFirstAcceptedAfterReboot,
    /// F3: the first frame offered after each reboot is dropped for good by
    /// the core (often the frame whose commit the power loss cut).
    CoreDropsFirstAfterReboot,
    /// F4: as F3, but never a frame whose commit a power loss cut.
    CoreDropsFirstNonCutAfterReboot,
    /// F5: `NotCommitted` in a call that rebooted is reported to the client as
    /// `Accepted`, so the cell is deleted.
    CutReportedAccepted,
    /// G1 (build review): a frame whose offer met a power cut at medium
    /// mutation index 2 or later is never offered to the core again.
    NeverReofferCutLate,
    /// G2 (build review): the sender puts every cell the reader deleted once
    /// more, and the reader's client never keeps its deleted-digest set.
    ReputEveryAndForgetSet,
    /// R67 plant: at a cut frame's FIRST re-offer after the reboot, the
    /// harness answers `Kept` instead of offering it to the core, and every
    /// later offer of that frame is answered `NoTag` without offering it (the
    /// frame is dropped for good, though the cut consumed nothing).
    FirstReofferKeptThenDropped,
}

/// The first medium mutation index at which fault G1 stops offering a frame.
const G1_MIN_CUT_INDEX: u64 = 2;

/// Half the seeds pair optically, half by short authentication string.
#[must_use]
pub fn pairing_mode(seed: u64) -> Mode {
    if seed.is_multiple_of(2) {
        Mode::Optical
    } else {
        Mode::Sas
    }
}

/// Three of every four seeds keep the devices connected after pairing (the
/// exchange runs over the link); one in four part early (the exchange runs by
/// carrier). Independent of [`pairing_mode`]: that uses bit 0 of the seed, this
/// uses bits 1 and 2, so every window of 8 consecutive seeds holds both kinds
/// in both pairing modes.
#[must_use]
pub fn stays_connected(seed: u64) -> bool {
    (seed >> 1) % 4 != 3
}

/// A fault a test plants in the link phase. Nothing else uses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkFault {
    /// The link ticks are skipped for a conversation that stays connected.
    SkipTicks,
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Optical => "optical",
        Mode::Sas => "sas",
    }
}

fn name(side: usize) -> char {
    if side == 0 {
        'I'
    } else {
        'R'
    }
}

fn radio() -> Option<(LoraParams, u8)> {
    Some((
        LoraParams {
            sf: 9,
            bw_hz: 125_000,
            cr: 1,
            preamble_symbols: 8,
            crc_on: true,
            explicit_header: true,
        },
        HEADER_LEN,
    ))
}

enum Op {
    Send(Vec<u8>),
    Carrier(Vec<u8>),
    Tick,
    /// A record from the open pairing link.
    Link(Vec<u8>),
}

struct Driver {
    seed: u64,
    nodes: [Option<N>; 2],
    fps: [Fingerprint; 2],
    chans: [Channel; 2],
    taps: [Tap; 2],
    armed: [bool; 2],
    events: Vec<Event>,
    stats: Stats,
    log: Option<Vec<String>>,
    now_ms: u64,
    boots: u64,
    next_idx: [u32; 2],
    oversize_old: u64,
    arrived: u64,
    epochs: [u32; 2],
    drain: Drain,
    draining: bool,
    /// PQ-LIVE: user messages each side sent in the lossless tail.
    pq_tail_sent: [u64; 2],
    drawn: Rc<Cell<u64>>,
    /// The pairing link is still open: a tick's carrier frames are dropped
    /// (the link record holds the same sealed frame) and its link records are
    /// collected in `link_out`.
    link_open: bool,
    link_out: Vec<(usize, Vec<u8>)>,
    /// The mailbox carrier, when the conversation runs on it.
    mb: Option<Mailbox>,
    /// The conversation runs on the mailbox carrier. `mb` is taken out of the
    /// driver while a queue client runs, so this flag, not `mb`, says which
    /// carrier frames go to.
    mailbox_mode: bool,
    /// Frames each node released that are not yet in the relay (RAM; a node's
    /// reboot does not clear it: it stands for the transport's own retry).
    outbox: [VecDeque<Vec<u8>>; 2],
    mb_fault: Option<MailboxFault>,
    /// Planted-fault state, per node: a reboot happened and no frame was
    /// offered since (F3, F4) or accepted since (F2).
    fault_offer_pending: [bool; 2],
    fault_accept_pending: [bool; 2],
    /// F3, F4, and the R67 plant: frames the core was made to drop
    /// (SHA-256).
    fault_dropped: std::collections::HashSet<[u8; 32]>,
    /// The disposition of the last carrier frame offered to a node.
    last_disposition: Option<Disposition>,
    /// A node rebooted since its queue client last ran: the client is rebuilt.
    client_reset: [bool; 2],
    /// Per node: the medium mutation index the armed power loss strikes at.
    cut_at: [Option<u64>; 2],
    /// Per node: whether the armed power loss tears its mutation (kept so a
    /// `Step::Reboot` can re-arm the fault on the rebooted medium).
    cut_torn: [bool; 2],
    held: Vec<HeldCell>,
    /// A one-way outage (`Step::Outage`): every frame this side sends is
    /// lost, until a send of the other side is refused at the send cap.
    lost_from: Option<usize>,
    /// `Step::Reboot` with `lose_boot_resync`, set only while that reboot
    /// runs: the first RESYNC frame the boot itself releases (its boot
    /// RESYNC) is lost before the channel. A boot that releases none drops
    /// nothing, later or ever.
    lose_resync: [bool; 2],
    /// `DrainFault::LoseFirstDeliveryFrom` has struck.
    delivery_lost: bool,
    /// Every user message `send` accepted (sim carrier only), and the map
    /// from each of its message frames to its index.
    tracked: Vec<Tracked>,
    tracked_frames: std::collections::HashMap<Vec<u8>, usize>,
    /// Per side: every distinct RESYNC frame it put on the channel (sim
    /// carrier), in order, and whether it was handed to the peer since.
    ///
    /// The stated limit of the class rule: a RESYNC frame is numbered once,
    /// by its bytes, when it first goes on the sim channel (a copy dropped
    /// before the channel, by an outage, a drain fault or a lose-boot step,
    /// is not numbered), and a later byte-identical copy counts as that same
    /// RESYNC. So a message sent after a copy that the channel lost, and
    /// handed to the peer before a later identical copy arrives, is classed
    /// `OvertakenResync` although every copy the peer received was sent after
    /// the message. No run is known to show it.
    resyncs: [Vec<bool>; 2],
    resync_frames: std::collections::HashMap<Vec<u8>, (usize, usize)>,
    /// accept-scale, mailbox carrier: every message `send` accepted (sender,
    /// body), the SHA-256 of each of its message frames, and the SHA-256 of
    /// every held frame the end audit sorted `HeldClass::LostAtCommit`.
    mb_tracked: Vec<(u8, Vec<u8>)>,
    mb_tracked_frames: std::collections::HashMap<[u8; 32], usize>,
    lost_at_commit: std::collections::HashSet<[u8; 32]>,
}

/// A DATA, DATA_RK or CHUNK frame: one that carries an application message.
fn is_message_frame(frame: &[u8]) -> bool {
    frame
        .first()
        .copied()
        .and_then(FrameType::from_code)
        .is_some_and(|kind| matches!(kind, FrameType::Data | FrameType::DataRk | FrameType::Chunk))
}

fn channels(seed: u64, loss: LossModel, dup_ppm: u32, max_reorder: usize) -> [Channel; 2] {
    let make = |d: u64| {
        Channel::new(ChannelConfig {
            loss,
            seed: seed.wrapping_add(d.wrapping_mul(0x9E37_79B9)),
            max_reorder,
            duplicate_ppm: dup_ppm,
            radio: radio(),
        })
    };
    [make(1), make(2)]
}

impl Driver {
    /// Medium mutations node `side` has made since it booted (0 when it is
    /// not running).
    fn mutations(&self, side: usize) -> u64 {
        self.nodes[side]
            .as_ref()
            .map_or(0, |node| node.medium().mutations())
    }

    fn say(&mut self, line: impl FnOnce() -> String) {
        if let Some(log) = self.log.as_mut() {
            log.push(line());
        }
    }

    /// Boot a node; with `tap`, its audit hook is in place from the start,
    /// so the boot RESYNCs' seals are seen.
    fn boot_node(&mut self, medium: MemMedium, tap: Option<Tap>) -> Option<(N, Vec<Output>)> {
        self.boots += 1;
        let rng =
            ChaCha8Rng::seed_from_u64(self.seed ^ self.boots.wrapping_mul(0xA5A5_A5A5_1234_5677));
        let mut config = NodeConfig::new(MESHTASTIC);
        config.boot_resync_gap_ms = GAP_MS;
        let entropy = SeededEntropy(rng, self.drawn.clone());
        match tap {
            Some(tap) => N::boot_with_audit(medium, entropy, config, Box::new(TapAudit(tap))),
            None => N::boot(medium, entropy, config),
        }
        .ok()
    }

    /// Record one call's (or one boot's) audit events. A `Sealed` event of a
    /// call whose commit failed released nothing and is not kept.
    fn record_audit(&mut self, side: usize, audit: Vec<AuditEvent>, keep_sealed: bool) {
        for event in audit {
            match event {
                AuditEvent::Sealed {
                    session,
                    dir,
                    epoch,
                    counter,
                    resync: false,
                    ..
                } if keep_sealed => {
                    self.events.push(Event::Sealed {
                        node: side as u8,
                        session,
                        dir,
                        epoch,
                        counter,
                    });
                }
                AuditEvent::Sealed {
                    session,
                    dir,
                    epoch,
                    counter,
                    resync: true,
                    frame_digest,
                    ..
                } if keep_sealed => {
                    self.events.push(Event::ResyncSealed {
                        node: side as u8,
                        session,
                        dir,
                        epoch,
                        block: counter,
                        frame_digest,
                    });
                }
                AuditEvent::Opened {
                    resync,
                    reopen_of_kept,
                    ..
                } => self.events.push(Event::Opened {
                    node: side as u8,
                    resync,
                    reopen_of_kept,
                }),
                _ => {}
            }
        }
    }

    fn transmit(&mut self, side: usize, frame: Vec<u8>) {
        self.stats.frames += 1;
        self.events.push(Event::Frame { checked: true });
        if self.lost_from == Some(side) {
            return;
        }
        if self.lose_resync[side] && frame.first() == Some(&FrameType::Resync.code()) {
            self.say(|| format!("      {}'s boot RESYNC is lost", name(side)));
            return;
        }
        if self.draining {
            let resync = frame.first() == Some(&FrameType::Resync.code());
            let dropped = match self.drain.fault {
                Some(DrainFault::DropFrom(from)) => usize::from(from & 1) == side,
                Some(DrainFault::DropResyncsFrom(from)) => usize::from(from & 1) == side && resync,
                Some(
                    DrainFault::LoseBootResync
                    | DrainFault::LoseFirstDeliveryFrom(_)
                    | DrainFault::NoPqTail,
                )
                | None => false,
            };
            if dropped {
                return;
            }
        }
        if self.mailbox_mode {
            self.outbox[side].push_back(frame);
            return;
        }
        self.note_transmitted(side, &frame);
        let _ = self.chans[side].send_checked(frame);
    }

    /// A frame goes on `side`'s channel: a RESYNC is numbered, a followed
    /// message notes how many RESYNCs of its sender went before it.
    fn note_transmitted(&mut self, side: usize, frame: &[u8]) {
        if frame.first() == Some(&FrameType::Resync.code()) {
            if !self.resync_frames.contains_key(frame) {
                let id = self.resyncs[side].len();
                self.resyncs[side].push(false);
                self.resync_frames.insert(frame.to_vec(), (side, id));
            }
        } else if let Some(&index) = self.tracked_frames.get(frame) {
            self.tracked[index].resync_before = self.resyncs[side].len();
        }
    }

    /// One call into a node, its audit events and outputs recorded. A
    /// commit failure (power loss) reboots the node from its kept medium.
    fn call(&mut self, side: usize, op: Op) -> Result<(), CoreError> {
        let peer = self.fps[1 - side];
        // A followed message frame handed to the node, and whether the node
        // serves the session (read before the call, which may change that).
        let arriving = match &op {
            Op::Carrier(frame) if !self.tracked_frames.is_empty() => self
                .tracked_frames
                .get(frame)
                .copied()
                .map(|index| (index, self.serves(side))),
            _ => None,
        };
        if let Op::Carrier(frame) = &op {
            if let Some(&(from, id)) = self.resync_frames.get(frame) {
                if from == 1 - side {
                    self.resyncs[from][id] = true;
                }
            }
        }
        let Some(node) = self.nodes[side].as_mut() else {
            if let Some((index, _)) = arriving {
                self.tracked[index].excluded = true;
                self.tracked[index].not_serving = true;
            }
            return Ok(());
        };
        self.taps[side].borrow_mut().clear();
        self.events.push(Event::Call { node: side as u8 });
        let result = match &op {
            Op::Send(body) => node.send(&peer, body),
            Op::Carrier(frame) => {
                let (outputs, disposition) = node.on_carrier_with_disposition(frame);
                self.last_disposition = Some(disposition);
                Ok(outputs)
            }
            Op::Tick => Ok(node.tick(self.now_ms)),
            Op::Link(record) => Ok(node.on_pairing_link(record)),
        };
        let audit: Vec<AuditEvent> = self.taps[side].borrow_mut().drain(..).collect();
        let mut store_failed = matches!(
            result,
            Err(CoreError::Store(_) | CoreError::Reject(_) | CoreError::Halted)
        );
        if let Ok(outputs) = &result {
            store_failed |= outputs.iter().any(|o| {
                matches!(
                    o,
                    Output::Status {
                        status: Status::StoreError,
                        ..
                    }
                )
            });
        }
        // A Sealed event of a call whose commit failed released nothing.
        let keep_sealed = result.is_ok() && !store_failed;
        self.record_audit(side, audit, keep_sealed);
        if let Op::Send(body) = &op {
            if result.is_ok() {
                self.stats.sent += 1;
                self.events.push(Event::Sent {
                    from: side as u8,
                    body: body.clone(),
                });
            }
        }
        if let (Op::Send(body), Ok(outputs)) = (&op, &result) {
            if !self.mailbox_mode {
                self.track(side, body, outputs);
            } else {
                self.track_mailbox(side, body, outputs);
            }
        }
        if let Some((index, serving)) = arriving {
            if serving && !store_failed {
                if !self.tracked[index].arrived {
                    let from = usize::from(self.tracked[index].from & 1);
                    let before = self.tracked[index].resync_before;
                    let pending: Vec<usize> =
                        (0..before).filter(|&id| !self.resyncs[from][id]).collect();
                    self.tracked[index].overtook = pending;
                }
                self.tracked[index].arrived = true;
            } else {
                self.tracked[index].excluded = true;
                if store_failed {
                    self.tracked[index].cut = true;
                } else {
                    self.tracked[index].not_serving = true;
                }
            }
        }
        if let (Op::Send(_), Err(CoreError::Capability(CapsFailure::K09))) = (&op, &result) {
            self.events.push(Event::SendRefusedK09 { from: side as u8 });
        }
        if let Ok(outputs) = &result {
            self.handle(side, outputs);
        }
        if store_failed {
            self.reboot(side);
        }
        self.watch_epoch(side);
        result.map(|_| ())
    }

    /// Follow a message `send` accepted: its message frames (DATA, DATA_RK,
    /// CHUNK) among the call's carrier outputs. A boot RESYNC or block-start
    /// RESYNC released by the same call is not the message.
    fn track(&mut self, side: usize, body: &[u8], outputs: &[Output]) {
        let index = self.tracked.len();
        self.tracked.push(Tracked {
            from: side as u8,
            body: body.to_vec(),
            arrived: false,
            excluded: false,
            cut: false,
            not_serving: false,
            resync_before: 0,
            overtook: Vec::new(),
        });
        for output in outputs {
            if let Output::Carrier { frame, .. } = output {
                let message = frame
                    .first()
                    .copied()
                    .and_then(FrameType::from_code)
                    .is_some_and(|kind| {
                        matches!(kind, FrameType::Data | FrameType::DataRk | FrameType::Chunk)
                    });
                if message {
                    self.tracked_frames.insert(frame.clone(), index);
                }
            }
        }
    }

    /// accept-scale, mailbox carrier: follow a message `send` accepted by the
    /// SHA-256 of each of its message frames. Kept apart from `tracked`,
    /// which the never-read count reads on the sim carrier only.
    fn track_mailbox(&mut self, side: usize, body: &[u8], outputs: &[Output]) {
        let index = self.mb_tracked.len();
        self.mb_tracked.push((side as u8, body.to_vec()));
        for output in outputs {
            if let Output::Carrier { frame, .. } = output {
                if is_message_frame(frame) {
                    self.mb_tracked_frames
                        .insert(cairn_primitives::hash::sha256(&[frame]), index);
                }
            }
        }
    }

    /// accept-scale: every message `send` accepted that the peer never
    /// delivered, by reason ([`NotDelivered`]). Read at the end of the run;
    /// changes nothing.
    fn not_delivered(&self) -> NotDelivered {
        let delivered: std::collections::HashSet<(u8, &[u8])> = self
            .events
            .iter()
            .filter_map(|event| match event {
                Event::Delivered { to, body } => Some((*to, body.as_slice())),
                _ => None,
            })
            .collect();
        let mut out = NotDelivered::default();
        let followed = if self.mailbox_mode {
            let cut: std::collections::HashSet<usize> = self
                .lost_at_commit
                .iter()
                .filter_map(|digest| self.mb_tracked_frames.get(digest).copied())
                .collect();
            for (index, (from, body)) in self.mb_tracked.iter().enumerate() {
                if delivered.contains(&(1 - (from & 1), body.as_slice())) {
                    continue;
                }
                if cut.contains(&index) {
                    out.cut_at_receipt += 1;
                } else {
                    out.unclassified += 1;
                }
            }
            self.mb_tracked.len() as u64
        } else {
            for message in &self.tracked {
                let from = message.from & 1;
                if delivered.contains(&(1 - from, message.body.as_slice())) {
                    continue;
                }
                if message.cut {
                    out.cut_at_receipt += 1;
                } else if message.not_serving {
                    out.peer_not_serving += 1;
                } else if message.arrived {
                    out.arrived_unread += 1;
                } else {
                    out.lost_on_carrier += 1;
                }
            }
            self.tracked.len() as u64
        };
        // Every accepted send must be followed; any gap is shown, not hidden.
        out.unclassified += self.stats.sent.abs_diff(followed);
        out
    }

    /// `Stats::arrived_unread` by sending side and class (dead direction,
    /// then overtaken RESYNC): messages that arrived, were never handed over
    /// in a cut call or to a node not serving, and that the peer never
    /// delivered.
    fn arrived_unread(&self) -> [[usize; 2]; 2] {
        let delivered: std::collections::HashSet<(u8, &[u8])> = self
            .events
            .iter()
            .filter_map(|event| match event {
                Event::Delivered { to, body } => Some((*to, body.as_slice())),
                _ => None,
            })
            .collect();
        let mut by = [[0usize; 2]; 2];
        for message in &self.tracked {
            let from = message.from & 1;
            if message.arrived
                && !message.excluded
                && !delivered.contains(&(1 - from, message.body.as_slice()))
            {
                let side = usize::from(from);
                let overtaken = message.overtook.iter().any(|&id| self.resyncs[side][id]);
                by[side][usize::from(overtaken)] += 1;
            }
        }
        by
    }

    /// The session's sending epoch, recorded when it changed.
    fn watch_epoch(&mut self, side: usize) {
        let Some(cs) = self.epoch(side) else {
            return;
        };
        if cs != self.epochs[side] {
            self.epochs[side] = cs;
            self.events.push(Event::Epoch {
                node: side as u8,
                cs,
            });
            self.say(|| format!("      ratchet: {} is in epoch {cs}", name(side)));
        }
    }

    /// M5-WIRE: the C1a rekey epoch of node `side`'s session.
    fn pq_epoch(&self, side: usize) -> Option<u64> {
        let peer = self.fps[1 - side];
        let rows = self.nodes[side].as_ref()?.sessions();
        let row = rows.into_iter().find(|row| row.peer == peer)?;
        Some(row.view?.braid?.1)
    }

    fn epoch(&self, side: usize) -> Option<u32> {
        let peer = self.fps[1 - side];
        let rows = self.nodes[side].as_ref()?.sessions();
        let row = rows.into_iter().find(|row| row.peer == peer)?;
        Some(row.view?.cs)
    }

    /// `DrainFault::LoseFirstDeliveryFrom`: true once, for the first
    /// delivery to `side` of a followed message from the planted side.
    fn planted_loss(&mut self, side: usize, body: &[u8]) -> bool {
        let Some(DrainFault::LoseFirstDeliveryFrom(from)) = self.drain.fault else {
            return false;
        };
        let from = from & 1;
        let hit = !self.delivery_lost
            && side == usize::from(1 - from)
            && self
                .tracked
                .iter()
                .any(|t| t.from & 1 == from && t.body == body);
        self.delivery_lost |= hit;
        hit
    }

    fn handle(&mut self, side: usize, outputs: &[Output]) {
        for output in outputs {
            match output {
                // While the link is open the same sealed frame is on the link.
                Output::Carrier { .. } if self.link_open => {}
                Output::Carrier { frame, .. } => self.transmit(side, frame.clone()),
                Output::PairingLink(record) if self.link_open => {
                    self.link_out.push((side, record.clone()));
                }
                Output::Deliver { body, .. } if self.planted_loss(side, body) => {
                    self.say(|| format!("      {}'s delivery is lost (planted)", name(side)));
                }
                Output::Deliver { body, .. } => {
                    self.stats.delivered += 1;
                    self.events.push(Event::Delivered {
                        to: side as u8,
                        body: body.clone(),
                    });
                    let text = String::from_utf8_lossy(body)
                        .trim_end_matches('~')
                        .trim_end()
                        .to_string();
                    self.say(|| format!("      {} receives  {text}", name(side)));
                }
                Output::Status { status, .. } => {
                    if matches!(status, Status::RePairInPerson | Status::SessionLost) {
                        self.events.push(Event::Halted { node: side as u8 });
                    }
                }
                // After the link closes its records are not carried anywhere;
                // controller messages only occur during setup, which `pair` routes.
                Output::PairingLink(_) | Output::Controller(_) => {}
                // R7-C11: the harness runs every node with the inbox off, so
                // no body is ever held and this is unreachable. Until the
                // checker's own unit (I-U3) judges held bodies, one seen here
                // is a harness error, reported as a failed run.
                Output::Received { .. } => self.events.push(Event::MailboxFailed {
                    reason: format!(
                        "harness error: Output::Received on side {side} with the inbox off"
                    ),
                }),
            }
        }
    }

    fn reboot(&mut self, side: usize) {
        self.stats.reboots += 1;
        self.events.push(Event::Booted { node: side as u8 });
        if self.armed[side] {
            self.stats.power_losses += 1;
        }
        self.armed[side] = false;
        self.client_reset[side] = true;
        self.fault_offer_pending[side] = true;
        self.fault_accept_pending[side] = true;
        let Some(node) = self.nodes[side].take() else {
            return;
        };
        let medium = node.into_medium().reboot();
        self.taps[side].borrow_mut().clear();
        self.events.push(Event::Call { node: side as u8 });
        let tap = self.taps[side].clone();
        match self.boot_node(medium, Some(tap)) {
            Some((node, outputs)) => {
                // The boot RESYNCs' seals, kept as a call's are: not when a
                // boot commit failed.
                let audit: Vec<AuditEvent> = self.taps[side].borrow_mut().drain(..).collect();
                let keep_sealed = !outputs.iter().any(|o| {
                    matches!(
                        o,
                        Output::Status {
                            status: Status::StoreError,
                            ..
                        }
                    )
                });
                self.record_audit(side, audit, keep_sealed);
                self.nodes[side] = Some(node);
                self.say(|| {
                    format!(
                        "      {} lost power and rebooted from its medium",
                        name(side)
                    )
                });
                self.handle(side, &outputs);
            }
            None => self.events.push(Event::BootFailed { node: side as u8 }),
        }
    }

    fn pump(&mut self) {
        if self.mailbox_mode {
            self.pump_mailbox();
            return;
        }
        let mut frames = 0u32;
        loop {
            let mut any = false;
            for d in 0..2 {
                while let Some(frame) = self.chans[d].deliver() {
                    any = true;
                    frames += 1;
                    self.arrived += 1;
                    if frames > 20_000 {
                        self.events.push(Event::Livelock);
                        return;
                    }
                    let _ = self.call(1 - d, Op::Carrier(frame));
                }
            }
            if !any {
                break;
            }
        }
    }

    /// Whether node `side` serves its session with the peer: Paired or Pending,
    /// loaded (not halted, not unavailable).
    fn serves(&self, side: usize) -> bool {
        let peer = self.fps[1 - side];
        self.nodes[side].as_ref().is_some_and(|node| {
            node.sessions().iter().any(|row| {
                row.peer == peer
                    && matches!(row.status, SessionStatus::Paired | SessionStatus::Pending)
                    && row.view.is_some()
            })
        })
    }

    fn outbox_len(&self) -> usize {
        self.outbox[0].len() + self.outbox[1].len()
    }

    /// Puts what each node released into its queue, then lets each node's
    /// queue client fetch and offer, until nothing moves. A cycle that only
    /// re-offers kept frames is not progress; a deletion or a new frame is.
    fn pump_mailbox(&mut self) {
        for round in 0..20_000u32 {
            let mut progress = false;
            for side in 0..2 {
                progress |= self.flush_outbox(side);
            }
            for side in 0..2 {
                progress |= self.poll_side(side);
            }
            if !progress {
                return;
            }
            if round == 19_999 {
                self.events.push(Event::Livelock);
            }
        }
    }

    fn flush_outbox(&mut self, side: usize) -> bool {
        let mut progress = false;
        let Some(mb) = self.mb.as_mut() else {
            return false;
        };
        // The reader's reboot loses its deleted-digest set at once: a copy put
        // now meets a client without it.
        let reader = 1 - side;
        if std::mem::take(&mut self.client_reset[reader]) {
            mb.reset_client(reader);
        }
        while let Some(frame) = self.outbox[side].front() {
            match mb.put(side, frame) {
                PutStep::Stored => progress = true,
                PutStep::Dropped => {}
                PutStep::Retry => break,
            }
            self.outbox[side].pop_front();
        }
        progress |= mb.flush_reputs(side);
        progress
    }

    /// One fetch cycle of reader `side`'s queue client over its in-process
    /// link; the node is the client's `CoreSink`. Returns whether anything
    /// moved: a cell deleted or a frame the node released in answer.
    fn poll_side(&mut self, side: usize) -> bool {
        let Some(mut mb) = self.mb.take() else {
            return false;
        };
        if std::mem::take(&mut self.client_reset[side]) {
            mb.reset_client(side);
        }
        let before = self.outbox_len();
        let fault = self.mb_fault;
        let held_before = mb.held_digests(1 - side);
        let permuted_before = mb.permuted_pages(side);
        let parts = mb.poll_parts(side);
        let mut sink = Sink {
            driver: self,
            side,
            accepted: parts.accepted,
            cut: parts.cut,
            fault,
        };
        let result = match fault {
            Some(MailboxFault::DeleteBeforeCommit) => {
                let mut link = DeleteBeforeCommitLink {
                    inner: parts.link,
                    recv_id: parts.recv_id,
                    recv_cap: parts.recv_cap,
                    cell_len: parts.cell_len,
                };
                let result = parts.client.poll(&mut link, &mut sink);
                link.end_batch();
                result
            }
            Some(_) | None => {
                let mut link = ChaosLink {
                    inner: parts.link,
                    state: parts.chaos,
                    cell_len: parts.cell_len,
                };
                // A poll cycle is one batch (draft 5.4; F-3, F-4).
                let result = parts.client.poll(&mut link, &mut sink);
                link.end_batch();
                result
            }
        };
        let mut progress = false;
        match result {
            Ok(report) => progress |= report.deleted > 0,
            // The relay returned a page with its cells out of order and the
            // client refused it, as draft 8.3 Q-06 says: the next cycle asks
            // again.
            Err(ClientError::BadResponse) if mb.permuted_pages(side) > permuted_before => {
                progress = true;
            }
            Err(error) => mb.failures.push(format!("poll of side {side}: {error:?}")),
        }
        mb.note_cycle(side, &held_before);
        if fault == Some(MailboxFault::ReputEveryAndForgetSet) {
            mb.forget_deleted_set(side);
        }
        // A power loss during the cycle lost the client's RAM.
        if std::mem::take(&mut self.client_reset[side]) {
            mb.reset_client(side);
        }
        progress |= self.outbox_len() > before;
        self.mb = Some(mb);
        progress
    }

    fn tick_both(&mut self) {
        for side in 0..2 {
            let _ = self.call(side, Op::Tick);
        }
    }

    /// The users keep the devices connected (R7-C8 rule 10): ticks of I, R and
    /// I at time 0, each tick's link records going to the other node, its
    /// carrier frames dropped. Then the link closes.
    fn link_exchange(&mut self, fault: Option<LinkFault>) {
        self.events.push(Event::StayedConnected);
        self.stats.stayed_connected = true;
        self.say(|| "-- the devices stay connected: exchange over the pairing link".to_string());
        if fault != Some(LinkFault::SkipTicks) {
            self.link_open = true;
            for side in [0, 1, 0] {
                let _ = self.call(side, Op::Tick);
                // A record is received before the next tick; a receipt that
                // itself puts records on the link is answered in turn.
                for _ in 0..16 {
                    let records = std::mem::take(&mut self.link_out);
                    if records.is_empty() {
                        break;
                    }
                    for (from, record) in records {
                        let _ = self.call(1 - from, Op::Link(record));
                    }
                }
            }
            self.link_open = false;
        }
        let open = [0, 1].map(|side| {
            self.nodes[side]
                .as_ref()
                .is_some_and(|node| node.max_user_body(&self.fps[1 - side]).is_some())
        });
        self.stats.exchanged_on_link = open == [true, true] && fault.is_none();
        self.events.push(Event::LinkGates { open });
        self.say(|| format!("-- link closed: gates open I {} R {}", open[0], open[1]));
    }

    fn body(&mut self, side: usize, len: usize) -> Vec<u8> {
        let idx = self.next_idx[side];
        self.next_idx[side] += 1;
        let mut body = format!("{}#{idx:04} ", name(side)).into_bytes();
        while body.len() < len {
            body.push(b'~');
        }
        body
    }

    fn send_step(&mut self, side: usize, len: usize) {
        let body = self.body(side, len);
        let text = String::from_utf8_lossy(&body)
            .trim_end_matches('~')
            .trim_end()
            .to_string();
        let sent_before = self.chans[0].sent() + self.chans[1].sent();
        let arrived_before = self.arrived;
        // A send refused after a power loss is offered again once, as the
        // application would; a send at the cap is not retried.
        for attempt in 0..2 {
            match self.call(side, Op::Send(body.clone())) {
                Ok(()) => {
                    self.say(|| format!("{} sends      {text}", name(side)));
                    break;
                }
                Err(CoreError::Capability(CapsFailure::K09)) => {
                    self.stats.k09_refused += 1;
                    self.say(|| {
                        format!(
                            "{} cannot send {text}: the capability exchange is not complete (K-09)",
                            name(side)
                        )
                    });
                    break;
                }
                Err(CoreError::Capped) => {
                    self.stats.capped += 1;
                    self.say(|| {
                        format!(
                            "{} cannot send {text}: waiting for the peer to be heard",
                            name(side)
                        )
                    });
                    if self.lost_from == Some(1 - side) {
                        self.lost_from = None;
                        self.say(|| {
                            format!(
                                "-- outage over: {}'s frames are carried again",
                                name(1 - side)
                            )
                        });
                    }
                    break;
                }
                Err(error) => {
                    self.stats.send_errors += 1;
                    self.say(|| {
                        format!(
                            "{} send of {text} failed ({error:?}); nothing was sent",
                            name(side)
                        )
                    });
                    if attempt == 1 {
                        break;
                    }
                }
            }
        }
        self.pump();
        let sent = self.chans[0].sent() + self.chans[1].sent() - sent_before;
        let arrived = self.arrived - arrived_before;
        let lost = sent.saturating_sub(arrived);
        if lost > 0 {
            self.say(|| format!("      radio: {sent} frames sent, {arrived} arrived, {lost} lost"));
        }
    }

    fn run_steps(&mut self, steps: &[Step]) {
        for step in steps {
            self.now_ms += STEP_MS;
            self.tick_both();
            self.pump();
            match *step {
                Step::Send { side, len } => self.send_step(usize::from(side & 1), len),
                Step::PowerLoss { side, after, torn } => {
                    let side = usize::from(side & 1);
                    if let Some(node) = self.nodes[side].as_mut() {
                        let at = node.medium().mutations() + after;
                        self.cut_at[side] = Some(at);
                        self.cut_torn[side] = torn;
                        node.medium_mut().fail_at(at, torn);
                        self.armed[side] = true;
                    }
                }
                Step::Outage { lost_from } => {
                    let side = usize::from(lost_from & 1);
                    self.lost_from = Some(side);
                    self.say(|| {
                        format!(
                            "-- outage: every frame {} sends is lost until {} is capped",
                            name(side),
                            name(1 - side)
                        )
                    });
                }
                Step::Wait { ms } => {
                    let end = self.now_ms.saturating_add(ms);
                    while self.now_ms < end {
                        self.now_ms = self.now_ms.saturating_add(GAP_MS).min(end);
                        self.tick_both();
                        self.pump();
                    }
                }
                Step::Reboot {
                    side,
                    lose_boot_resync,
                } => {
                    let side = usize::from(side & 1);
                    self.lose_resync[side] = lose_boot_resync;
                    self.say(|| {
                        format!(
                            "-- {} is power-cycled{}",
                            name(side),
                            if lose_boot_resync {
                                "; its boot RESYNC will be lost"
                            } else {
                                ""
                            }
                        )
                    });
                    // A clean power cycle: not a power loss, and a fault a
                    // `Step::PowerLoss` armed stays armed on the rebooted medium.
                    let armed = std::mem::take(&mut self.armed[side]);
                    self.reboot(side);
                    // The boot's own outputs went out inside `reboot`.
                    self.lose_resync[side] = false;
                    if armed {
                        if let (Some(at), Some(node)) =
                            (self.cut_at[side], self.nodes[side].as_mut())
                        {
                            // The boot's own writes may have passed it: then
                            // it strikes at the next one.
                            let at = at.max(node.medium().mutations());
                            self.cut_at[side] = Some(at);
                            node.medium_mut().fail_at(at, self.cut_torn[side]);
                            self.armed[side] = true;
                        }
                    }
                }
            }
        }
        // An outage the cap never ended ends with the steps: the drain runs
        // on links that carry both ways.
        if self.lost_from.take().is_some() {
            self.say(|| "-- outage over: the steps ended before the cap".to_string());
        }
    }

    #[allow(clippy::needless_range_loop)]
    fn drain(&mut self, loss_free_seed: u64) {
        self.say(|| "-- drain: loss off, one probe each way".to_string());
        // Frames still in flight arrive over the lossy channels; then loss is
        // switched off, so the boot RESYNCs of the reboots below are not lost.
        self.pump();
        self.oversize_old = self.chans[0].oversize() + self.chans[1].oversize();
        let lossless = LossModel::Independent { loss_ppm: 0 };
        if !self.mailbox_mode {
            self.chans = channels(loss_free_seed, lossless, 0, MAX_REORDER);
        }
        // A medium still armed to fail would break the drain: power it first.
        for side in 0..2 {
            if self.armed[side] {
                self.lose_resync[side] = self.drain.fault == Some(DrainFault::LoseBootResync);
                self.reboot(side);
                self.lose_resync[side] = false;
            }
        }
        self.pump();
        self.draining = true;
        // Controller's ruling: spec 7.6 recovers a dead direction only through
        // traffic, so with loss off both sides alternate messages until each
        // has delivered one the peer sent after the drain began, or 128 each.
        let drain_start = self.events.len();
        for round in 0..128u64 {
            let heard = |events: &[Event], side: u8| {
                let prefix = format!("{}-d", name(usize::from(1 - side)));
                events[drain_start..].iter().any(|e| {
                    matches!(e, Event::Delivered { to, body }
                        if *to == side && body.starts_with(prefix.as_bytes()))
                })
            };
            if heard(&self.events, 0) && heard(&self.events, 1) {
                break;
            }
            self.stats.drain_rounds = round + 1;
            self.now_ms += GAP_MS;
            self.tick_both();
            self.pump();
            for side in 0..2 {
                let body = format!("{}-d{round}", name(side)).into_bytes();
                let _ = self.call(side, Op::Send(body));
                self.pump();
            }
        }
        self.pq_tail();
        let mut probed = [false; 2];
        let probe_start = self.now_ms;
        self.stats.probe_wait_ms = PROBE_BOUND_MS;
        for round in 0u64.. {
            let step = if round < 60 {
                GAP_MS
            } else {
                PROBE_LATE_STEP_MS
            };
            if self.now_ms - probe_start + step > PROBE_BOUND_MS {
                break;
            }
            self.now_ms += step;
            self.tick_both();
            self.pump();
            for side in 0..2 {
                if probed[side] {
                    continue;
                }
                let body = format!("{}-probe", name(side)).into_bytes();
                // A refused send is tried again next round; `tick` polls every
                // paired session, so no reboot is needed.
                if self.call(side, Op::Send(body.clone())).is_ok() {
                    probed[side] = true;
                    self.events.push(Event::ProbeSent {
                        from: side as u8,
                        body,
                    });
                    // `call` recorded it as an ordinary send too.
                }
                self.pump();
            }
            if probed == [true, true] && self.stats.probe_wait_ms == PROBE_BOUND_MS {
                self.stats.probe_wait_ms = self.now_ms - probe_start;
            }
            if probed == [true, true] && round >= 2 {
                break;
            }
        }
        for side in 0..2 {
            if !probed[side] {
                self.events.push(Event::ProbeUnsent { from: side as u8 });
            }
        }
        self.pump();
        for side in 0..2 {
            if let Some(node) = self.nodes[side].as_ref() {
                if node
                    .sessions()
                    .iter()
                    .any(|row| matches!(row.status, SessionStatus::Halted | SessionStatus::Lost))
                {
                    self.events.push(Event::Halted { node: side as u8 });
                }
            }
        }
        let mut oversize = self.oversize_old + self.chans[0].oversize() + self.chans[1].oversize();
        self.audit_held_cells();
        if let Some(mb) = self.mb.as_ref() {
            oversize += mb.oversize;
            for queue in mb.gone_unaccepted() {
                self.events.push(Event::MailboxGoneUnaccepted { queue });
            }
            for reason in &mb.failures {
                self.events.push(Event::MailboxFailed {
                    reason: reason.clone(),
                });
            }
        }
        self.events.push(Event::Oversize(oversize));
        for side in 0..2 {
            if let Some(cs) = self.epoch(side) {
                self.events.push(Event::Epoch {
                    node: side as u8,
                    cs,
                });
            }
        }
        self.events.push(Event::DrainEnd);
    }
}

impl Driver {
    /// User messages `side`'s application has sent so far.
    fn sent_by(&self, side: usize) -> u64 {
        self.events
            .iter()
            .filter(|e| matches!(e, Event::Sent { from, .. } if usize::from(*from) == side))
            .count() as u64
    }

    /// C1a rekey epochs both sides have completed.
    fn pq_done(&self) -> u64 {
        let pq = [0, 1].map(|side| self.pq_epoch(side).unwrap_or(1));
        pq[0].min(pq[1]).saturating_sub(1)
    }

    /// PQ-LIVE: the lossless tail of a slow conversation. Runs in the drain,
    /// loss off, before the probes: a conversation that will count as long
    /// (each side's sends so far and its probe reach [`PQ_LONG_SENDS`]) and
    /// has completed no rekey epoch goes on, one user message a side per
    /// round, until both sides have completed one or [`PQ_TAIL_ROUNDS`]
    /// rounds have passed. The tail's messages are ordinary sends, judged
    /// like every other; they do not count toward `pq_long`.
    fn pq_tail(&mut self) {
        let long = (0..2).all(|side| self.sent_by(side) + 1 >= PQ_LONG_SENDS);
        if !long || self.pq_done() > 0 {
            return;
        }
        self.stats.pq_slow = true;
        if self.drain.fault == Some(DrainFault::NoPqTail) {
            return;
        }
        self.say(|| {
            "-- pq tail: no rekey epoch yet; loss off, one message each way per round".to_string()
        });
        let tail_start = self.events.len();
        for round in 0..PQ_TAIL_ROUNDS {
            if self.pq_done() > 0 {
                break;
            }
            self.stats.pq_tail_rounds = round + 1;
            self.now_ms += GAP_MS;
            self.tick_both();
            self.pump();
            for side in 0..2 {
                let body = format!("{}-t{round}", name(side)).into_bytes();
                let _ = self.call(side, Op::Send(body));
                self.pump();
            }
        }
        // The tail's sends, as `sent_by` counts them (an `Ok` with no node
        // records no `Sent` event).
        for (side, n) in self.pq_tail_sent.iter_mut().enumerate() {
            *n = self.events[tail_start..]
                .iter()
                .filter(|e| matches!(e, Event::Sent { from, .. } if usize::from(*from) == side))
                .count() as u64;
        }
        let rounds = self.stats.pq_tail_rounds;
        let done = self.pq_done();
        self.say(|| format!("-- pq tail over: {rounds} rounds, {done} rekey epochs completed"));
    }

    /// The end audit of the mailbox carrier (review findings S1B-1, S1B-4).
    /// After the lossless drain every cell still held has its frame offered
    /// to its node once more, straight to the core and not through the queue
    /// client, in sequence order and in passes while one is accepted. The rule
    /// that sorts each cell is [`classify`].
    fn audit_held_cells(&mut self) {
        let Some(mb) = self.mb.as_ref() else {
            return;
        };
        let held = mb.held_frames();
        let mut last: std::collections::HashMap<(u8, u64), FinalOffer> =
            std::collections::HashMap::new();
        let mut taken: std::collections::HashSet<(u8, u64)> = std::collections::HashSet::new();
        for _ in 0..=held.len() {
            let mut progress = false;
            for cell in held.iter().filter(|h| !h.accepted) {
                let key = (cell.queue, cell.seq);
                let Some(frame) = cell.frame.as_ref() else {
                    continue;
                };
                if taken.contains(&key) {
                    continue;
                }
                // R67 plant: a frame it dropped never reaches the core again,
                // the end audit's offer included.
                if self.mb_fault == Some(MailboxFault::FirstReofferKeptThenDropped)
                    && self
                        .fault_dropped
                        .contains(&cairn_primitives::hash::sha256(&[frame]))
                {
                    last.insert(key, FinalOffer::NoTag);
                    continue;
                }
                let side = usize::from(1 - (cell.queue & 1));
                self.last_disposition = None;
                let _ = self.call(side, Op::Carrier(frame.clone()));
                let offer = match self.last_disposition.take() {
                    Some(Disposition::Accepted) => FinalOffer::Accepted,
                    Some(Disposition::NoTag) => FinalOffer::NoTag,
                    _ => FinalOffer::Other,
                };
                if offer == FinalOffer::Accepted {
                    taken.insert(key);
                    progress = true;
                }
                last.insert(key, offer);
            }
            if !progress {
                break;
            }
        }
        for cell in &held {
            let key = (cell.queue, cell.seq);
            let class = classify(cell, last.get(&key).copied());
            if class == HeldClass::LostAtCommit {
                if let Some(frame) = cell.frame.as_ref() {
                    self.lost_at_commit
                        .insert(cairn_primitives::hash::sha256(&[frame]));
                }
            }
            let event = match class {
                HeldClass::NeverDeleted => Event::MailboxNeverDeleted { queue: cell.queue },
                HeldClass::NotReoffered => Event::MailboxNotReoffered { queue: cell.queue },
                HeldClass::LostAtCommit => Event::MailboxLostAtCommit { queue: cell.queue },
                HeldClass::RePutResidue => Event::MailboxHeld {
                    queue: cell.queue,
                    accepted: true,
                },
                HeldClass::NeverAccepted => Event::MailboxHeld {
                    queue: cell.queue,
                    accepted: false,
                },
            };
            self.events.push(event);
            let is_message = cell
                .frame
                .as_deref()
                .and_then(|frame| frame.first().copied())
                .and_then(FrameType::from_code)
                .is_some_and(|kind| {
                    matches!(kind, FrameType::Data | FrameType::DataRk | FrameType::Chunk)
                });
            self.held.push(HeldCell {
                queue: cell.queue,
                seq: cell.seq,
                accepted: cell.accepted || taken.contains(&key),
                in_doubt: class == HeldClass::LostAtCommit,
                is_message,
                class,
            });
        }
    }
}

/// The node as its queue client sees it: whether it serves the session, and the
/// receive path of one frame with the disposition the core returns.
struct Sink<'a> {
    driver: &'a mut Driver,
    side: usize,
    /// SHA-256 of every frame the core accepted from this queue.
    accepted: &'a mut std::collections::HashSet<[u8; 32]>,
    /// SHA-256 of every frame whose offer a power loss cut, with the cut's
    /// index within the call and the core's first answer after the reboot.
    cut: &'a mut std::collections::HashMap<[u8; 32], CutRecord>,
    fault: Option<MailboxFault>,
}

impl CoreSink for Sink<'_> {
    fn serves(&self, _session: u32) -> bool {
        self.driver.serves(self.side)
    }

    fn offer(&mut self, _session: u32, frame: &[u8]) -> Disposition {
        // Power was lost earlier in this cycle: the client's RAM is gone, so
        // nothing more is offered and nothing more is deleted on its word.
        if self.driver.client_reset[self.side] {
            return Disposition::NotCommitted;
        }
        let before_digest = cairn_primitives::hash::sha256(&[frame]);
        // R67 plant: a cut frame's first re-offer is answered `Kept` without
        // the core. The answer then goes through the general recording below,
        // as a real answer would; the frame is dropped for good (`NoTag`).
        let planted_kept = self.fault == Some(MailboxFault::FirstReofferKeptThenDropped)
            && self
                .cut
                .get(&before_digest)
                .is_some_and(|record| record.first_reoffer.is_none());
        if self.fault == Some(MailboxFault::NeverReofferCut)
            && self.cut.contains_key(&before_digest)
        {
            return Disposition::NoTag;
        }
        if self.fault == Some(MailboxFault::NeverReofferCutLate)
            && self
                .cut
                .get(&before_digest)
                .is_some_and(|record| record.index >= G1_MIN_CUT_INDEX)
        {
            return Disposition::NoTag;
        }
        let drops = match self.fault {
            Some(MailboxFault::CoreDropsFirstAfterReboot) => true,
            Some(MailboxFault::CoreDropsFirstNonCutAfterReboot) => {
                !self.cut.contains_key(&before_digest)
            }
            _ => false,
        };
        // A frame the core already accepted (a re-put copy) is not one the core
        // can still drop: it does not use up the fault's "first frame".
        if drops
            && !self.accepted.contains(&before_digest)
            && std::mem::take(&mut self.driver.fault_offer_pending[self.side])
        {
            self.driver.fault_dropped.insert(before_digest);
        }
        if !planted_kept && self.driver.fault_dropped.contains(&before_digest) {
            return Disposition::NoTag;
        }
        self.driver.last_disposition = None;
        let mutations_before = self.driver.mutations(self.side);
        let disposition = if planted_kept {
            self.driver.fault_dropped.insert(before_digest);
            Disposition::Kept
        } else {
            self.driver.arrived += 1;
            let _ = self.driver.call(self.side, Op::Carrier(frame.to_vec()));
            // A call that did not run (a node that failed to boot) committed nothing.
            self.driver
                .last_disposition
                .take()
                .unwrap_or(Disposition::NotCommitted)
        };
        let digest = cairn_primitives::hash::sha256(&[frame]);
        if disposition == Disposition::Accepted {
            self.accepted.insert(digest);
        }
        if disposition == Disposition::NotCommitted && self.driver.client_reset[self.side] {
            // The power went during this frame's offer. The core's answer at
            // the frame's first offer after the reboot decides, later, what its
            // cell is (`classify`); the index is kept for planted fault G1.
            let at = self.driver.cut_at[self.side].unwrap_or(mutations_before);
            self.cut.insert(
                digest,
                CutRecord {
                    index: at.saturating_sub(mutations_before),
                    first_reoffer: None,
                },
            );
        } else if let Some(record) = self.cut.get_mut(&digest) {
            note_reoffer(record, disposition);
        }
        if self.fault == Some(MailboxFault::KeepFirstAcceptedAfterReboot)
            && disposition == Disposition::Accepted
            && std::mem::take(&mut self.driver.fault_accept_pending[self.side])
        {
            return Disposition::Kept;
        }
        if self.fault == Some(MailboxFault::CutReportedAccepted)
            && disposition == Disposition::NotCommitted
            && self.driver.client_reset[self.side]
        {
            return Disposition::Accepted;
        }
        // Planted fault: the client is told Accepted for a frame that was not.
        // The audit above still records what the core said.
        if self.fault == Some(MailboxFault::DeleteOnNoTag)
            && matches!(disposition, Disposition::NoTag | Disposition::Kept)
        {
            return Disposition::Accepted;
        }
        disposition
    }
}

fn controller_msgs(outputs: &[Output]) -> Vec<Vec<u8>> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Controller(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

fn results(outputs: &[Output]) -> Vec<PairResult> {
    controller_msgs(outputs)
        .iter()
        .filter_map(|m| match ControllerMsg::parse_from_node(m) {
            Ok(ControllerMsg::Result(r)) => Some(r),
            _ => None,
        })
        .collect()
}

/// KEY_REPORT out, CERT_INSTALL in: the node holds its certificate.
fn provision(node: &mut N, phone: &mut Phone) -> Result<(), String> {
    let report = node
        .key_report()
        .map_err(|e| format!("key report: {e:?}"))?;
    let msgs = controller_msgs(&report);
    let [msg] = msgs.as_slice() else {
        return Err("key report: not exactly one message".into());
    };
    let install = phone
        .on_key_report(msg, ISSUED_AT, NOT_AFTER)
        .ok_or("the phone refused the KEY_REPORT")?;
    let out = node.on_controller(&install);
    if out.iter().any(|o| matches!(o, Output::Status { .. })) {
        return Err(format!("CERT_INSTALL refused: {out:?}"));
    }
    node.fingerprint()
        .map(|_| ())
        .ok_or_else(|| "no fingerprint after CERT_INSTALL".into())
}

enum Ev {
    Link(usize, Vec<u8>),
    Ctl(usize, Vec<u8>),
}

/// Pair the two provisioned nodes over a lossless in-memory pairing link, R's
/// phone starting first. In sas mode both users confirm when the digits match.
/// The hello that promotes R travels on the same link after Done.
fn pair(
    nodes: &mut [N; 2],
    phones: &mut [Phone; 2],
    mode: Mode,
) -> Result<[Vec<PairResult>; 2], String> {
    let os = if mode == Mode::Optical { OS } else { [0; 32] };
    nodes[0].set_pairing_role(Role::I);
    nodes[1].set_pairing_role(Role::R);
    let mut sas: [Option<u32>; 2] = [None, None];
    let mut got: [Vec<PairResult>; 2] = [Vec::new(), Vec::new()];
    let mut queue = VecDeque::new();
    let (start_r, _) = phones[1].pair_start(mode.byte(), &os);
    let (start_i, _) = phones[0].pair_start(mode.byte(), &os);
    queue.push_back(Ev::Ctl(1, start_r));
    queue.push_back(Ev::Ctl(0, start_i));
    let mut confirmed = false;
    let mut steps = 0u32;
    loop {
        while let Some(ev) = queue.pop_front() {
            steps += 1;
            if steps > 10_000 {
                return Err("pairing did not settle".into());
            }
            let (to, out) = match ev {
                Ev::Link(to, bytes) => (to, nodes[to].on_pairing_link(&bytes)),
                Ev::Ctl(to, bytes) => (to, nodes[to].on_controller(&bytes)),
            };
            got[to].extend(results(&out));
            for o in &out {
                match o {
                    Output::PairingLink(b) => queue.push_back(Ev::Link(1 - to, b.clone())),
                    Output::Controller(m) => match ControllerMsg::parse_from_node(m) {
                        Ok(ControllerMsg::PeerCert(cert)) => {
                            let v = phones[to].peer_verdict(&cert[..], PHONE_NOW, false);
                            queue.push_back(Ev::Ctl(to, v));
                        }
                        Ok(ControllerMsg::SasShow(v)) => sas[to] = Some(v),
                        Ok(_) => {}
                        Err(e) => return Err(format!("bad controller message: {e:?}")),
                    },
                    _ => {}
                }
            }
        }
        if mode == Mode::Sas && !confirmed {
            if let [Some(a), Some(b)] = sas {
                confirmed = true;
                let v = u8::from(a == b);
                queue.push_back(Ev::Ctl(1, phones[1].user_verdict(v)));
                queue.push_back(Ev::Ctl(0, phones[0].user_verdict(v)));
                continue;
            }
        }
        break;
    }
    Ok(got)
}

/// Provision both nodes and pair them; leaves the nodes in the driver.
fn setup(driver: &mut Driver, mode: Mode) -> Result<(), String> {
    let seed = driver.seed;
    let a = driver
        .boot_node(MemMedium::new(8, 32), None)
        .ok_or("I failed to boot")?
        .0;
    let b = driver
        .boot_node(MemMedium::new(8, 32), None)
        .ok_or("R failed to boot")?
        .0;
    let mut nodes = [a, b];
    let mut phones = [
        Phone::from_seed(seed ^ 0x5048_4F4E_4549),
        Phone::from_seed(seed ^ 0x5048_4F4E_4552),
    ];
    for side in 0..2 {
        provision(&mut nodes[side], &mut phones[side])
            .map_err(|e| format!("provisioning {}: {e}", name(side)))?;
    }
    driver.say(|| "-- I and R provisioned (a test phone issued each certificate)".to_string());
    let got = pair(&mut nodes, &mut phones, mode)?;
    let (Some(fi), Some(fr)) = (nodes[0].fingerprint(), nodes[1].fingerprint()) else {
        return Err("a node lost its fingerprint".into());
    };
    let paired = |n: &N, peer| {
        let rows = n.sessions().into_iter().map(|row| (row.peer, row.status));
        rows.eq([(peer, SessionStatus::Paired)])
    };
    if got[0].contains(&PairResult::Failed) || got[1].contains(&PairResult::Failed) {
        return Err(format!("RESULT failed (I {:?}, R {:?})", got[0], got[1]));
    }
    if !paired(&nodes[0], fr) {
        return Err(format!("I is not Paired with R (I results {:?})", got[0]));
    }
    if !paired(&nodes[1], fi) {
        return Err(format!(
            "R was not promoted to Paired by the hello (R results {:?})",
            got[1]
        ));
    }
    let [mut a, mut b] = nodes;
    driver.fps = [fi, fr];
    driver.say(|| format!("-- paired ({m}), trust: {m}", m = mode_name(mode)));
    driver.say(|| "-- R promoted by hello".to_string());
    a.set_audit(Box::new(TapAudit(driver.taps[0].clone())));
    b.set_audit(Box::new(TapAudit(driver.taps[1].clone())));
    driver.nodes = [Some(a), Some(b)];
    Ok(())
}

/// Run one scenario and check it. `verbose` fills [`Outcome::log`].
#[must_use]
pub fn run(scenario: &Scenario, verbose: bool) -> Outcome {
    run_with(scenario, verbose, Drain::default())
}

/// [`run`] with another drain.
#[must_use]
pub fn run_with(scenario: &Scenario, verbose: bool, drain: Drain) -> Outcome {
    run_faulted(scenario, verbose, drain, None)
}

/// [`run_with`] with a fault planted in the link phase.
#[must_use]
pub fn run_faulted(
    scenario: &Scenario,
    verbose: bool,
    drain: Drain,
    link_fault: Option<LinkFault>,
) -> Outcome {
    run_on(scenario, verbose, drain, link_fault, Carrier::Sim, None)
}

/// The same as [`run`]: since U11-STRICT every run reports the never-read
/// class. The name stays for its callers.
#[must_use]
pub fn run_strict(scenario: &Scenario, verbose: bool) -> Outcome {
    run(scenario, verbose)
}

/// One [`Violation::ArrivedUnread`] per sending side and class with a count
/// above 0: side 0 first, dead direction before overtaken RESYNC.
fn arrived_unread_violations(by: [[usize; 2]; 2]) -> Vec<Violation> {
    let mut out = Vec::new();
    for from in 0..2u8 {
        for (class, count) in [UnreadClass::DeadDirection, UnreadClass::OvertakenResync]
            .into_iter()
            .zip(by[usize::from(from)])
        {
            if count > 0 {
                out.push(Violation::ArrivedUnread { from, class, count });
            }
        }
    }
    out
}

/// [`run`] on another carrier: `Carrier::Sim` is exactly `run`.
#[must_use]
pub fn run_carrier(scenario: &Scenario, verbose: bool, carrier: Carrier) -> Outcome {
    run_on(scenario, verbose, Drain::default(), None, carrier, None)
}

/// The mailbox carrier with a fault planted in its queue client.
#[must_use]
pub fn run_mailbox_faulted(scenario: &Scenario, verbose: bool, fault: MailboxFault) -> Outcome {
    run_on(
        scenario,
        verbose,
        Drain::default(),
        None,
        Carrier::Mailbox,
        Some(fault),
    )
}

fn run_on(
    scenario: &Scenario,
    verbose: bool,
    drain: Drain,
    link_fault: Option<LinkFault>,
    carrier: Carrier,
    mb_fault: Option<MailboxFault>,
) -> Outcome {
    let mode = pairing_mode(scenario.seed);
    let mut driver = Driver {
        seed: scenario.seed,
        nodes: [None, None],
        fps: [[0; 32]; 2],
        chans: channels(
            scenario.seed,
            scenario.loss,
            scenario.duplicate_ppm,
            MAX_REORDER,
        ),
        taps: [
            Rc::new(RefCell::new(Vec::new())),
            Rc::new(RefCell::new(Vec::new())),
        ],
        armed: [false; 2],
        events: Vec::new(),
        stats: Stats::default(),
        log: verbose.then(Vec::new),
        now_ms: 0,
        boots: 0,
        next_idx: [0; 2],
        oversize_old: 0,
        arrived: 0,
        epochs: [0; 2],
        drain,
        draining: false,
        pq_tail_sent: [0; 2],
        drawn: Rc::new(Cell::new(0)),
        link_open: false,
        link_out: Vec::new(),
        mb: None,
        mailbox_mode: carrier != Carrier::Sim,
        outbox: [VecDeque::new(), VecDeque::new()],
        mb_fault,
        fault_offer_pending: [false; 2],
        fault_accept_pending: [false; 2],
        fault_dropped: std::collections::HashSet::new(),
        last_disposition: None,
        client_reset: [false; 2],
        cut_at: [None; 2],
        cut_torn: [false; 2],
        held: Vec::new(),
        lost_from: None,
        lose_resync: [false; 2],
        delivery_lost: false,
        tracked: Vec::new(),
        tracked_frames: std::collections::HashMap::new(),
        resyncs: [Vec::new(), Vec::new()],
        resync_frames: std::collections::HashMap::new(),
        mb_tracked: Vec::new(),
        mb_tracked_frames: std::collections::HashMap::new(),
        lost_at_commit: std::collections::HashSet::new(),
    };
    if carrier != Carrier::Sim {
        let made = if carrier == Carrier::MailboxTcp {
            Mailbox::new_tcp(scenario.seed, MESHTASTIC.max_frame)
        } else {
            Mailbox::new(scenario.seed, MESHTASTIC.max_frame)
        };
        match made {
            Ok(mut mb) => {
                if mb_fault == Some(MailboxFault::ReputEveryAndForgetSet) {
                    mb.plant_reput_every();
                }
                driver.mb = Some(mb);
            }
            Err(reason) => driver.events.push(Event::MailboxFailed { reason }),
        }
    }
    if driver
        .events
        .iter()
        .any(|e| matches!(e, Event::MailboxFailed { .. }))
    {
        // No relay, no conversation: the failure is the outcome.
    } else if let Err(reason) = setup(&mut driver, mode) {
        driver.say(|| format!("-- PAIRING FAILED: {reason}"));
        driver.events.push(Event::PairingFailed { reason });
    } else {
        if stays_connected(scenario.seed) {
            driver.link_exchange(link_fault);
        }
        driver.run_steps(&scenario.steps);
        driver.drain(scenario.seed ^ 0xD4A1_4E00);
    }
    // Cell `internet-tcp`: no capability may cross the socket in the clear.
    let wire = driver.mb.as_ref().and_then(Mailbox::wire_scan);
    if let Some((_, found)) = wire.filter(|(_, found)| *found > 0) {
        driver.events.push(Event::MailboxFailed {
            reason: format!("{found} capabilities in the clear on the socket"),
        });
    }
    let mut violations = check(&driver.events);
    driver.stats.steps = u64::from(driver.epochs[0].min(driver.epochs[1]));
    let first = driver.events.iter().filter(|event| {
        matches!(
            event,
            Event::Sealed {
                node: 0,
                epoch: 0,
                ..
            }
        )
    });
    driver.stats.long = first.count() as u64 > CADENCE_FRAMES;
    // M5-WIRE: completed C1a rekey epochs and the pq length rule. PQ-LIVE:
    // the messages of the lossless tail do not make a conversation long.
    driver.stats.pq_epochs = driver.pq_done();
    driver.stats.pq_long = (0..2).all(|side| {
        driver
            .sent_by(side)
            .saturating_sub(driver.pq_tail_sent[side])
            >= PQ_LONG_SENDS
    });
    driver.stats.pq_slow &= driver.stats.pq_long;
    // U11-STRICT: the never-read class, after every other violation.
    let by = driver.arrived_unread();
    driver.stats.arrived_unread = by[0][0] + by[0][1] + by[1][0] + by[1][1];
    driver.stats.arrived_unread_overtaken = by[0][1] + by[1][1];
    violations.extend(arrived_unread_violations(by));
    driver.stats.not_delivered = driver.not_delivered();
    Outcome {
        events: driver.events,
        violations,
        stats: driver.stats,
        log: driver.log.unwrap_or_default(),
        pairing_mode: mode,
        held: driver.held,
        relay_chaos: driver
            .mb
            .as_ref()
            .map(Mailbox::chaos_counts)
            .unwrap_or_default(),
        wire_scanned: wire.map_or(0, |(bytes, _)| bytes),
    }
}
