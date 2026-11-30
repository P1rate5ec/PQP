//! The invariant checker: a pure function from an event stream to violations.

use std::collections::{HashMap, HashSet};

use cairn_core::ratchet::turn_holder;
use cairn_core::{Dir, Role};

/// §9.1 cadence (a): the turn holder proposes once it has sealed 32 frames
/// under its sending epoch (`cairn-core`, `ratchet/machine.rs`,
/// `CADENCE_FRAMES`). Message seals only: the 33rd is the proposal.
pub const CADENCE_FRAMES: u64 = 32;

/// What the driver observed, in order. `node` is 0 (I) or 1 (R).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A message frame sealed by a call that succeeded (the audit hook).
    Sealed {
        node: u8,
        session: [u8; 32],
        dir: Dir,
        epoch: u32,
        counter: u32,
    },
    /// A fresh RESYNC seal (the audit hook), by a call or a boot that
    /// succeeded: the resync entry of `block` and the digest of the frame.
    ResyncSealed {
        node: u8,
        session: [u8; 32],
        dir: Dir,
        epoch: u32,
        block: u32,
        frame_digest: [u8; 32],
    },
    /// The start of one call into node `node` (or of its boot): the
    /// `Opened` and `Delivered` events up to the next one are that call's.
    Call { node: u8 },
    /// A frame opened and committed (the audit hook, emitted after the commit).
    Opened {
        node: u8,
        resync: bool,
        reopen_of_kept: bool,
    },
    /// The application's `send` returned Ok for this body.
    Sent { from: u8, body: Vec<u8> },
    /// `Output::Deliver` reached the application of node `to`.
    Delivered { to: u8, body: Vec<u8> },
    /// A frame was handed to a channel, by `send_checked` or not.
    Frame { checked: bool },
    /// The sending epoch of node `node`'s session, when it changed and once at
    /// the end of the conversation.
    Epoch { node: u8, cs: u32 },
    /// A session was reported halted or lost.
    Halted { node: u8 },
    /// Frames the channels refused as oversize (zero is required).
    Oversize(u64),
    /// The probe message `from` sent after the drain.
    ProbeSent { from: u8, body: Vec<u8> },
    /// The probe `from` could not send even after the drain.
    ProbeUnsent { from: u8 },
    /// The drain is over; probe delivery is judged here.
    DrainEnd,
    /// The delivery loop did not settle.
    Livelock,
    /// A node failed to boot from its kept medium.
    BootFailed { node: u8 },
    /// Provisioning or pairing did not end with both sessions Paired.
    PairingFailed { reason: String },
    /// The users kept the devices connected after pairing (ruling R7-C8,
    /// rule 10): the link ticks were run before the lossy carrier started.
    StayedConnected,
    /// After the link ticks of a stay-connected conversation: whether each
    /// node's send gate was open (`max_user_body(peer)` is `Some`).
    LinkGates { open: [bool; 2] },
    /// The application's `send` was refused by the exchange gate (K-09).
    SendRefusedK09 { from: u8 },
    /// Mailbox carrier, end audit: a cell the relay still holds in `queue`
    /// (queue `d` is written by side `d`); `accepted` says whether the cell
    /// opens and its frame was one the core accepted.
    MailboxHeld { queue: u8, accepted: bool },
    /// Mailbox carrier, end audit: a cell held in `queue` whose frame was
    /// accepted and never deleted although the client had every chance.
    MailboxNeverDeleted { queue: u8 },
    /// Mailbox carrier, end audit: a cell held in `queue` whose frame was
    /// never accepted, yet the core accepted it when offered at the end.
    MailboxNotReoffered { queue: u8 },
    /// Mailbox carrier, end audit: a message lost for good because power was
    /// cut in the last step of its receipt's commit (spec v0.3 7.4); allowed,
    /// counted by the caller, never a violation.
    MailboxLostAtCommit { queue: u8 },
    /// Mailbox carrier, end audit: a cell the relay stored in `queue` is gone
    /// although its frame was never accepted by the core (the delete rule of
    /// draft 4.6 forbids it).
    MailboxGoneUnaccepted { queue: u8 },
    /// Mailbox carrier: the harness's own relay or client failed where an
    /// in-process link cannot fail.
    MailboxFailed { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    SealedTwice {
        node: u8,
        dir: Dir,
        epoch: u32,
        counter: u32,
    },
    /// One resync entry sealed two different frames (a byte-identical
    /// retransmission is one frame).
    ResyncEntryReused {
        node: u8,
        dir: Dir,
        epoch: u32,
        block: u32,
    },
    DeliveredTwice {
        to: u8,
        body: Vec<u8>,
    },
    DeliveredUnsent {
        to: u8,
        body: Vec<u8>,
    },
    /// A Deliver output by a call in which no frame was opened and
    /// committed for it: every `Opened` is emitted after the receive commit,
    /// so a body released without its commit has none in its call.
    DeliverBeforeCommit {
        to: u8,
    },
    ProbeNotDelivered {
        from: u8,
    },
    ProbeUnsent {
        from: u8,
    },
    SessionHalted {
        node: u8,
    },
    /// The turn holder of `epoch` sealed more frames under it than the cadence
    /// allows before a proposal, its probe (the last of them) reached the
    /// peer, and the peer is still not past `epoch`.
    NeverStepped {
        epoch: u32,
    },
    /// A node's sending epoch went back.
    EpochWentBack {
        node: u8,
    },
    Oversize(u64),
    UncheckedSend,
    Livelock,
    BootFailed {
        node: u8,
    },
    PairingFailed {
        reason: String,
    },
    /// A conversation that stayed connected had this node's send gate shut
    /// after the link ticks (the exchange did not finish over the link).
    LinkGateShut {
        node: u8,
    },
    /// A conversation that stayed connected had its first lossy send refused
    /// with K-09.
    LinkFirstSendRefused {
        from: u8,
    },
    /// Mailbox carrier: a cell held at the end of the conversation whose frame
    /// the core never accepted (draft 4.6: only accepted frames' cells may
    /// be gone, and only they may stay as residue).
    CellNeverAccepted {
        queue: u8,
    },
    /// Mailbox carrier: a cell the relay stored is gone and its frame was never
    /// accepted: a deletion the delete rule forbids.
    CellDeletedUnaccepted {
        queue: u8,
    },
    /// Mailbox carrier: a cell held at the end whose frame was accepted and
    /// whose DELETE the client had every chance to send.
    CellNeverDeleted {
        queue: u8,
    },
    /// Mailbox carrier: a cell held at the end whose frame was never offered
    /// again after it could have been accepted: the core takes it at the end
    /// audit.
    CellNotReoffered {
        queue: u8,
    },
    MailboxFailed {
        reason: String,
    },
    /// U11: `count` user messages `from` sent (send returned Ok) had their
    /// frame handed to the peer node while it served the session, and the
    /// peer never delivered them (`Stats::arrived_unread`, by sender and
    /// class). The driver adds it after every other violation (side 0
    /// first, dead direction before overtaken RESYNC); [`check`] itself
    /// never does, since the class needs the driver's frame tracking.
    ArrivedUnread {
        from: u8,
        class: UnreadClass,
        count: usize,
    },
}

/// Whether the runner prints the `VIOLATION seed ...` line of a conversation
/// with these violations, after `already_printed` such lines in its cell: a
/// conversation with any violation other than `ArrivedUnread` always (no
/// limit); one with never-read cases only while fewer than 10 were printed,
/// since each of its cases has its own `UNREAD` line.
#[must_use]
pub fn violation_line_is_printed(already_printed: usize, violations: &[Violation]) -> bool {
    violations
        .iter()
        .any(|violation| !matches!(violation, Violation::ArrivedUnread { .. }))
        || already_printed < 10
}

/// The class of a message that reached the peer and was never read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadClass {
    /// No RESYNC of the sender overtaken: the peer could not read the
    /// sender's frames (for example after a lost boot RESYNC).
    DeadDirection,
    /// When the message's frame was handed to the peer, a RESYNC frame its
    /// sender had put on the channel earlier had not yet been handed to the
    /// peer, and was handed to it later: the message overtook it.
    OvertakenResync,
}

impl UnreadClass {
    /// The name in the known list and in the runner's `UNREAD` lines.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            UnreadClass::DeadDirection => "dead-direction",
            UnreadClass::OvertakenResync => "overtaken-resync",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "dead-direction" => Some(UnreadClass::DeadDirection),
            "overtaken-resync" => Some(UnreadClass::OvertakenResync),
            _ => None,
        }
    }
}

/// One never-read case of one conversation: an `ArrivedUnread` entry with
/// its seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnreadCase {
    pub seed: u64,
    pub from: u8,
    pub class: UnreadClass,
    pub count: usize,
}

/// One case line of the known list, parsed: `loss=40 model=bursty
/// seed=4011 from=I class=dead-direction count=65` (every key once, any
/// order). `None` for anything else.
fn parse_known(line: &str) -> Option<(u8, bool, UnreadCase)> {
    let mut fields: [Option<&str>; 6] = [None; 6];
    for token in line.split_whitespace() {
        let (key, value) = token.split_once('=')?;
        let at = ["loss", "model", "seed", "from", "class", "count"]
            .iter()
            .position(|known| *known == key)?;
        if fields[at].replace(value).is_some() {
            return None;
        }
    }
    let [loss, model, seed, from, class, count] = fields;
    let bursty = match model? {
        "bursty" => true,
        "independent" => false,
        _ => return None,
    };
    let from = match from? {
        "I" => 0,
        "R" => 1,
        _ => return None,
    };
    Some((
        loss?.parse().ok()?,
        bursty,
        UnreadCase {
            seed: seed?.parse().ok()?,
            from,
            class: UnreadClass::from_name(class?)?,
            count: count?.parse().ok()?,
        },
    ))
}

/// The runner's decision on one cell (U11-STRICT): its exit code and the
/// lines to print. `cases` are the cell's never-read cases, `other` whether
/// the cell had any other violation, `known` the known list, `loss` and
/// `bursty` the cell, `seeds` its seed range.
///
/// - 1: another violation; or a case not in the list with every field equal
///   (the count included); or a listed case of this cell inside `seeds` that
///   did not occur; or a list line that does not parse, or that repeats the
///   seed, side and class of an earlier line of the same cell (`KNOWN LIST
///   ERROR` with the later line, whatever the counts).
/// - 3: the only violations are never-read cases and every one is listed.
/// - 0: no case, no other violation, nothing listed missing.
///
/// Lines: `UNREAD loss=40% model=bursty seed=4011 from=I
/// class=dead-direction count=65 known` (`NEW` for a case not listed), then
/// `KNOWN CASE NOT SEEN: <the list's line>` for each listed case missing,
/// and `KNOWN LIST ERROR: <line>` for a line that does not parse.
#[must_use]
pub fn unread_outcome(
    cases: &[UnreadCase],
    other_violations: bool,
    known: &str,
    loss: u8,
    bursty: bool,
    seeds: std::ops::Range<u64>,
) -> (i32, Vec<String>) {
    let model = if bursty { "bursty" } else { "independent" };
    judge_unread(
        cases,
        other_violations,
        known,
        loss,
        bursty,
        &format!("loss={loss}% model={model}"),
        seeds,
    )
}

/// The decision on a cell that has no known list, the capped cell (U11
/// ruling, fail closed): `unread_outcome` against an empty list, so no case
/// is ever `known` and every case exits 1, whatever `known_unread.txt` holds.
/// The cases' lines name the cell, `UNREAD cell=capped seed=1 from=I
/// class=dead-direction count=3 NEW`, so such a line cannot be pasted into the
/// list as a lossy line: its `cell` key does not parse there, and the list
/// would fail with `KNOWN LIST ERROR`.
#[must_use]
pub fn unread_outcome_unlisted(
    cases: &[UnreadCase],
    other_violations: bool,
    cell: &str,
) -> (i32, Vec<String>) {
    // The empty list: loss, model and seed range select nothing from it.
    judge_unread(
        cases,
        other_violations,
        "",
        0,
        false,
        &format!("cell={cell}"),
        0..0,
    )
}

/// The cells of the held-out file, in its order (U11-EXIT-PREP).
const HELDOUT_CELLS: [&str; 6] = [
    "loss20-independent",
    "loss20-bursty",
    "loss40-independent",
    "loss40-bursty",
    "capped",
    "internet-basic",
];

/// The six base seeds of `heldout_seeds.txt` (U11-EXIT-PREP), in the order of
/// its cells: the four lossy cells, then `capped` and `internet-basic`. Lines
/// that are empty or start with `#` are skipped; every other line is `CELL
/// SEED`. `Err` names the first fault: a cell out of order, missing or extra,
/// a seed that is not a decimal `u64`, or a seed given twice (fail closed).
pub fn heldout_seeds(file: &str) -> Result<[u64; 6], String> {
    let mut seeds = [0u64; 6];
    let mut at = 0usize;
    for line in file.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [cell, seed] = fields[..] else {
            return Err(format!("HELD-OUT FILE ERROR: {line}"));
        };
        if HELDOUT_CELLS.get(at) != Some(&cell) {
            return Err(format!("HELD-OUT FILE ERROR: {line}"));
        }
        let seed = seed
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| seed.parse::<u64>().ok())
            .flatten()
            .ok_or_else(|| format!("HELD-OUT FILE ERROR: {line}"))?;
        if seeds[..at].contains(&seed) {
            return Err(format!("HELD-OUT FILE ERROR: seed given twice: {line}"));
        }
        seeds[at] = seed;
        at += 1;
    }
    if at != HELDOUT_CELLS.len() {
        return Err(format!(
            "HELD-OUT FILE ERROR: {at} cells, {} expected",
            HELDOUT_CELLS.len()
        ));
    }
    Ok(seeds)
}

/// The suites the last merged file holds, one line each (U11-BASELINE).
const LAST_MERGED_SUITES: [&str; 2] = ["smoke", "accept"];

/// The lines a suite run prints before its `accept suite NAME: exit N` line
/// (U11-BASELINE, the CTO's ruling of 2026-11-30): the last merged figure of
/// `suite` from `file` (`last_merged.txt`, one line per suite, `NAME MESSAGES
/// CONVERSATIONS DATE`), `LAST MERGED FIGURE: silent loss, M messages in C
/// conversations (DATE)`, then this run's never-read totals against it:
///
/// - equal in both: `Ok` with the figure line only;
/// - above in messages or in conversations: a rise, a regression (the CTO's
///   ruling of 04:57): `Err` with the figure line and `RISE OVER THE LAST
///   MERGED FIGURE: m messages in c conversations`, and the run exits 1,
///   never 3;
/// - otherwise below in either number: `Ok` with the figure line and `BELOW
///   THE LAST MERGED FIGURE: m messages in c conversations`; the exit code is
///   unchanged and the file is not rewritten (only a merge changes it, in its
///   own reviewed commit).
///
/// `Ok` leaves the run's exit code as it is; on `Err` the run prints the lines
/// and exits 1.
///
/// # Errors
///
/// A rise, as above. A faulty file (fail closed; the run exits 1): only the
/// file-error lines, no figure line, every fault as a line
/// `LAST MERGED FILE ERROR: ...`, the line that does not parse (a name other
/// than `smoke` or `accept`, a number that is not decimal digits or does not
/// fit, a date that is not `YYYY-MM-DD`, a field missing or extra), the later
/// line of a suite given twice, each suite with no line, and a `suite` the
/// file cannot hold. Blank lines, `#` comments, surrounding spaces and any
/// order are accepted.
pub fn last_merged_report(
    suite: &str,
    messages: u64,
    conversations: u64,
    file: &str,
) -> Result<Vec<String>, Vec<String>> {
    let mut found: [Option<(u64, u64, &str)>; 2] = [None, None];
    let mut faults = Vec::new();
    for line in file.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_last_merged(line) {
            Some((at, figure)) => match found.get_mut(at) {
                Some(slot) if slot.is_none() => *slot = Some(figure),
                _ => faults.push(format!("LAST MERGED FILE ERROR: {line}")),
            },
            None => faults.push(format!("LAST MERGED FILE ERROR: {line}")),
        }
    }
    for (name, figure) in LAST_MERGED_SUITES.iter().zip(found.iter()) {
        if figure.is_none() {
            faults.push(format!(
                "LAST MERGED FILE ERROR: no line for the suite {name}"
            ));
        }
    }
    let asked = LAST_MERGED_SUITES.iter().position(|name| *name == suite);
    if asked.is_none() {
        faults.push(format!(
            "LAST MERGED FILE ERROR: the file holds no suite {suite:?}, only smoke and accept"
        ));
    }
    let figure = asked.and_then(|at| found.get(at).copied().flatten());
    match figure {
        Some((at_messages, at_conversations, date)) if faults.is_empty() => {
            let mut lines = vec![format!(
                "LAST MERGED FIGURE: silent loss, {at_messages} messages in {at_conversations} conversations ({date})"
            )];
            if messages > at_messages || conversations > at_conversations {
                lines.push(format!(
                    "RISE OVER THE LAST MERGED FIGURE: {messages} messages in {conversations} conversations"
                ));
                return Err(lines);
            }
            if messages < at_messages || conversations < at_conversations {
                lines.push(format!(
                    "BELOW THE LAST MERGED FIGURE: {messages} messages in {conversations} conversations"
                ));
            }
            Ok(lines)
        }
        _ => Err(faults),
    }
}

/// One line of the last merged file: the suite's index in
/// `LAST_MERGED_SUITES` and its messages, conversations and date. `None`
/// unless it is exactly four fields, a known suite name, two decimal numbers
/// that fit in `u64` and a date `YYYY-MM-DD` (month 01 to 12, day 01 to 31).
fn parse_last_merged(line: &str) -> Option<(usize, (u64, u64, &str))> {
    let mut fields = line.split_whitespace();
    let (name, messages, conversations, date) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    if fields.next().is_some() {
        return None;
    }
    let at = LAST_MERGED_SUITES.iter().position(|known| *known == name)?;
    let number = |text: &str| -> Option<u64> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    };
    let digits = |text: &str| -> Option<u32> { u32::try_from(number(text)?).ok() };
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    digits(date.get(0..4)?)?;
    let month = digits(date.get(5..7)?)?;
    let day = digits(date.get(8..10)?)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some((at, (number(messages)?, number(conversations)?, date)))
}

/// `unread_outcome` with the cell's label for its `UNREAD` lines.
fn judge_unread(
    cases: &[UnreadCase],
    other_violations: bool,
    known: &str,
    loss: u8,
    bursty: bool,
    label: &str,
    seeds: std::ops::Range<u64>,
) -> (i32, Vec<String>) {
    let mut listed: Vec<(&str, UnreadCase)> = Vec::new();
    let mut lines = Vec::new();
    let mut failed = other_violations;
    for line in known.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_known(line) {
            Some((at_loss, at_bursty, case)) => {
                if at_loss == loss && at_bursty == bursty {
                    // One line per seed, side and class: a repeat is an error.
                    let twice = listed.iter().any(|(_, entry)| {
                        (entry.seed, entry.from, entry.class) == (case.seed, case.from, case.class)
                    });
                    if twice {
                        failed = true;
                        lines.push(format!("KNOWN LIST ERROR: {line}"));
                    } else {
                        listed.push((line, case));
                    }
                }
            }
            None => {
                failed = true;
                lines.push(format!("KNOWN LIST ERROR: {line}"));
            }
        }
    }
    for case in cases {
        let known = listed.iter().any(|(_, entry)| entry == case);
        failed |= !known;
        lines.push(format!(
            "UNREAD {label} seed={} from={} class={} count={} {}",
            case.seed,
            if case.from & 1 == 0 { "I" } else { "R" },
            case.class.name(),
            case.count,
            if known { "known" } else { "NEW" },
        ));
    }
    for (line, entry) in &listed {
        if seeds.contains(&entry.seed) && !cases.contains(entry) {
            failed = true;
            lines.push(format!("KNOWN CASE NOT SEEN: {line}"));
        }
    }
    let code = if failed {
        1
    } else if cases.is_empty() {
        0
    } else {
        3
    };
    (code, lines)
}

/// One entry of one session of one node: (node, session, direction, epoch,
/// counter or block).
type EntryKey = (u8, [u8; 32], u8, u32, u32);

fn dir_code(dir: Dir) -> u8 {
    match dir {
        Dir::I2R => 0,
        Dir::R2I => 1,
    }
}

/// Every violation in the stream, in order of discovery. A clean stream
/// returns an empty list.
#[must_use]
pub fn check(events: &[Event]) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut sealed: HashSet<EntryKey> = HashSet::new();
    let mut sent: [HashSet<Vec<u8>>; 2] = [HashSet::new(), HashSet::new()];
    let mut delivered: HashSet<(u8, Vec<u8>)> = HashSet::new();
    let mut probes: HashMap<u8, Vec<u8>> = HashMap::new();
    let mut resyncs: HashMap<EntryKey, [u8; 32]> = HashMap::new();
    // `Opened` events of the current call of each node not yet matched by a
    // Deliver of that call.
    let mut opened = [0u64; 2];
    let mut epochs = [0u32; 2];
    let mut per_epoch: HashMap<(u8, u32), u64> = HashMap::new();
    // A conversation that stayed connected: its first send is still to come.
    let mut first_send_pending = false;
    for event in events {
        match event {
            Event::ResyncSealed {
                node,
                session,
                dir,
                epoch,
                block,
                frame_digest,
            } => {
                let key = (*node, *session, dir_code(*dir), *epoch, *block);
                if let Some(earlier) = resyncs.insert(key, *frame_digest) {
                    if earlier != *frame_digest {
                        out.push(Violation::ResyncEntryReused {
                            node: *node,
                            dir: *dir,
                            epoch: *epoch,
                            block: *block,
                        });
                    }
                }
            }
            Event::Call { node } => opened[usize::from(*node & 1)] = 0,
            Event::Sealed {
                node,
                session,
                dir,
                epoch,
                counter,
            } => {
                *per_epoch.entry((*node & 1, *epoch)).or_default() += 1;
                if !sealed.insert((*node, *session, dir_code(*dir), *epoch, *counter)) {
                    out.push(Violation::SealedTwice {
                        node: *node,
                        dir: *dir,
                        epoch: *epoch,
                        counter: *counter,
                    });
                }
            }
            Event::Opened {
                node,
                resync,
                reopen_of_kept,
            } => {
                if !*resync && !*reopen_of_kept {
                    opened[usize::from(*node & 1)] += 1;
                }
            }
            Event::Sent { from, body } => {
                first_send_pending = false;
                sent[usize::from(*from & 1)].insert(body.clone());
            }
            Event::Delivered { to, body } => {
                let side = usize::from(*to & 1);
                match opened[side].checked_sub(1) {
                    Some(left) => opened[side] = left,
                    None => out.push(Violation::DeliverBeforeCommit { to: *to }),
                }
                if !delivered.insert((*to, body.clone())) {
                    out.push(Violation::DeliveredTwice {
                        to: *to,
                        body: body.clone(),
                    });
                }
                if !sent[1 - side].contains(body) {
                    out.push(Violation::DeliveredUnsent {
                        to: *to,
                        body: body.clone(),
                    });
                }
            }
            Event::Frame { checked } => {
                if !checked {
                    out.push(Violation::UncheckedSend);
                }
            }
            Event::Epoch { node, cs } => {
                let at = &mut epochs[usize::from(*node & 1)];
                if *cs < *at {
                    out.push(Violation::EpochWentBack { node: *node });
                }
                *at = *cs;
            }
            Event::Halted { node } => out.push(Violation::SessionHalted { node: *node }),
            Event::Oversize(n) => {
                if *n != 0 {
                    out.push(Violation::Oversize(*n));
                }
            }
            Event::ProbeSent { from, body } => {
                sent[usize::from(*from & 1)].insert(body.clone());
                probes.insert(*from, body.clone());
            }
            Event::ProbeUnsent { from } => out.push(Violation::ProbeUnsent { from: *from }),
            Event::DrainEnd => {
                let mut froms: Vec<_> = probes.keys().copied().collect();
                froms.sort_unstable();
                for from in froms {
                    let body = &probes[&from];
                    if !delivered.contains(&(1 - (from & 1), body.clone())) {
                        out.push(Violation::ProbeNotDelivered { from });
                        continue;
                    }
                    let epoch = epochs[usize::from(from & 1)];
                    let holder = match turn_holder(epoch) {
                        Role::I => 0,
                        Role::R => 1,
                    };
                    let frames = per_epoch.get(&(from & 1, epoch)).copied();
                    if from & 1 == holder
                        && frames.is_some_and(|n| n > CADENCE_FRAMES)
                        && epochs[usize::from(1 - (from & 1))] <= epoch
                    {
                        out.push(Violation::NeverStepped { epoch });
                    }
                }
            }
            Event::Livelock => out.push(Violation::Livelock),
            Event::BootFailed { node } => out.push(Violation::BootFailed { node: *node }),
            Event::PairingFailed { reason } => out.push(Violation::PairingFailed {
                reason: reason.clone(),
            }),
            Event::StayedConnected => first_send_pending = true,
            Event::LinkGates { open } => {
                for (node, is_open) in open.iter().enumerate() {
                    if !is_open {
                        out.push(Violation::LinkGateShut { node: node as u8 });
                    }
                }
            }
            Event::SendRefusedK09 { from } => {
                if std::mem::take(&mut first_send_pending) {
                    out.push(Violation::LinkFirstSendRefused { from: *from });
                }
            }
            Event::MailboxHeld { queue, accepted } => {
                if !accepted {
                    out.push(Violation::CellNeverAccepted { queue: *queue });
                }
            }
            Event::MailboxNeverDeleted { queue } => {
                out.push(Violation::CellNeverDeleted { queue: *queue });
            }
            Event::MailboxNotReoffered { queue } => {
                out.push(Violation::CellNotReoffered { queue: *queue });
            }
            Event::MailboxLostAtCommit { .. } => {}
            Event::MailboxGoneUnaccepted { queue } => {
                out.push(Violation::CellDeletedUnaccepted { queue: *queue });
            }
            Event::MailboxFailed { reason } => out.push(Violation::MailboxFailed {
                reason: reason.clone(),
            }),
        }
    }
    out
}
