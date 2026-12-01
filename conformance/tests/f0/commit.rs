//! F0 units: the single commit and release (plan 2026-11-21, 1.4, 1.4a,
//! 1.5, 4.1 "Commit and release").
//!
//! A failure point is a medium mutation of the call under test, armed with
//! `MemMedium::fail_at(mutations() + k, torn)` for every `k` below the
//! mutation count of the same call on an identical, deterministic pair, and
//! for both a refused and a torn program. Whether the failure point was
//! after §8 commit step 3 is read from the medium's program log: a complete
//! `WriteRecord` of the hot record during the call.

use std::collections::{HashMap, HashSet};

use cairn_conformance::spec;
use cairn_core::codec::{decode_state, encode_state};
use cairn_core::{
    resync_entry, seal_frame, AuditEvent, CoreError, FailureId, Plain, Profile, Released,
    ResyncFields, SendChain, Session, FAST_LINK, MESHCORE, MESHTASTIC, RETICULUM,
};
use cairn_primitives::SecretBytes;
use cairn_store::mem::ReadFault;
use cairn_store::StoreError;

use crate::support::*;

const M08: CoreError = CoreError::Reject(FailureId::M08);
const M09: CoreError = CoreError::Reject(FailureId::M09);
const WARM: u32 = 5;
pub const PROFILES: [Profile; 4] = [MESHTASTIC, MESHCORE, RETICULUM, FAST_LINK];

fn send_with(
    p: &mut Pair,
    from_i: bool,
    body: &[u8],
    audit: &mut Events,
) -> Result<Released, CoreError> {
    let (s, st) = if from_i {
        (&mut p.i, &mut p.si)
    } else {
        (&mut p.r, &mut p.sr)
    };
    s.send_message::<_, Seq>(st, body, 0, audit, None)
}

fn recv_with(
    p: &mut Pair,
    at_i: bool,
    frame: &[u8],
    audit: &mut Events,
) -> Result<Released, CoreError> {
    let (s, st) = if at_i {
        (&mut p.i, &mut p.si)
    } else {
        (&mut p.r, &mut p.sr)
    };
    s.on_frame::<_, Seq>(st, frame, 0, audit, None)
}

/// `WARM` exchanges each way through the new API, audited into `audit`.
/// Every frame a send releases is delivered in order (the RESYNC of rules (b)
/// and (d) first, M3), and the last one, the message, delivers its body.
fn warm(p: &mut Pair, audit: &mut Events) {
    for n in 0..WARM {
        for from_i in [true, false] {
            let body = format!("warm {}{n}", if from_i { "i" } else { "r" });
            let frames = message_frames(&must(
                send_with(p, from_i, body.as_bytes(), audit),
                "warm send",
            ));
            forward(&frames, Some(body.as_bytes()), "warm receive", |f| {
                recv_with(p, !from_i, f, audit)
            });
        }
    }
}

/// Unit `f0-ram-equals-store-after-failed-commit` and its neighbours: the
/// store after `Session::load`, given the decoded records it held before.
/// If `load` released no frame, the store is unchanged. If it released one,
/// that frame is a boot RESYNC (ruling G8) at block j = the stored
/// `send_lease`, and the store differs from before by exactly the G3 seal
/// committed in one commit: `send_lease = j + 1`, a = j, F = the frame, m = 0,
/// with the chain at (j, 0); every other field is equal. `dir` names the
/// sending chain ("i2r" or "r2i") of the epoch-0 sessions these units use.
fn assert_load_effect(
    pre: &(Vec<u8>, Vec<u8>),
    store: &St,
    released: &Released,
    dir: &str,
    what: &str,
) {
    let post = records(store, 0);
    assert_eq!(delivered(released), None, "{what}: load delivers nothing");
    if released.frames.is_empty() {
        assert_eq!(
            &post, pre,
            "{what}: load released nothing and changed nothing"
        );
        return;
    }
    assert_eq!(
        released.frames.len(),
        1,
        "{what}: load released one boot RESYNC: {released:?}"
    );
    let frame = &released.frames[0];
    assert!(is_resync(frame), "{what}: load released a RESYNC");
    let mut want = must(decode_state(&pre.0, &pre.1), what);
    let got = must(decode_state(&post.0, &post.1), what);
    let (epoch, _, _) = want.hot.send.position();
    let j = want.hot.send.send_lease();
    assert!(j >= 1, "{what}: no RESYNC for block 0 (G3)");
    // F is the frame released, and it is RESYNC(j) under resync_entry(j)
    // with the report and flag F records (G3, §7.6).
    let last = got
        .hot
        .send_resync
        .last
        .unwrap_or_else(|| panic!("{what}: F stored"));
    assert_eq!(
        &last.frame[..],
        &frame[..],
        "{what}: F = the frame released"
    );
    let own = seal_frame(
        resync_entry(&want.hot.send_rsk, j),
        &Plain::Resync(ResyncFields {
            epoch,
            block: j,
            ack_epoch: last.ack_epoch,
            ack_block: last.ack_block,
            capped: last.capped,
        }),
    )
    .unwrap();
    assert_eq!(&own, frame, "{what}: the frame is RESYNC(send_lease)");
    want.hot.send_resync.announced = j;
    want.hot.send_resync.last = Some(last);
    want.hot.send_resync.sealed_since = false;
    // The chain at (j, 0) as the sealed RESYNC(j) leaves it: block j either
    // not entered yet (its key held) or entered with all of its entries.
    let per_block = u8::try_from(entries_per_block()).unwrap();
    let chain = if got.hot.send.entered() {
        let entries = (0..per_block)
            .map(|i| cairn_core::Entry::from_bytes(&spec_entry(dir, j, i), false))
            .collect();
        SendChain::restored(
            epoch,
            j,
            0,
            entries,
            SecretBytes::new(block_key(dir, j + 1)),
            true,
            j + 1,
        )
    } else {
        SendChain::restored(
            epoch,
            j,
            0,
            Vec::new(),
            SecretBytes::new(block_key(dir, j)),
            false,
            j + 1,
        )
    };
    assert_eq!(epoch, 0, "{what}: the epoch-0 chain of these units");
    want.hot.send = chain;
    let (hot, cold) = must(encode_state(&want), what);
    assert_eq!(
        post,
        (hot.to_vec(), cold.to_vec()),
        "{what}: the store after load = before plus exactly the G3 boot seal"
    );
}

const BODY: &[u8] = b"the call under test";

/// Mutations and resulting state of the successful call on a reference pair.
struct Reference {
    mutations: u64,
    committed: (Vec<u8>, Vec<u8>),
}

fn reference_send() -> Reference {
    let mut p = legacy_pair(MESHTASTIC);
    let mut audit = Events::default();
    warm(&mut p, &mut audit);
    let m0 = p.si.medium().mutations();
    must(send_with(&mut p, true, BODY, &mut audit), "reference send");
    let mutations = p.si.medium().mutations() - m0;
    assert!(mutations > 0, "a send commits (§8)");
    Reference {
        mutations,
        committed: encoded(&p.i),
    }
}

fn reference_receive() -> (Reference, Vec<u8>) {
    let mut p = legacy_pair(MESHTASTIC);
    let mut audit = Events::default();
    warm(&mut p, &mut audit);
    let frame = one_frame(&must(
        send_with(&mut p, true, BODY, &mut audit),
        "reference send",
    ));
    let m0 = p.sr.medium().mutations();
    let got = must(
        recv_with(&mut p, false, &frame, &mut audit),
        "reference receive",
    );
    assert_eq!(delivered(&got).as_deref(), Some(BODY));
    let mutations = p.sr.medium().mutations() - m0;
    assert!(mutations > 0, "a receipt commits (§8)");
    (
        Reference {
            mutations,
            committed: encoded(&p.r),
        },
        frame,
    )
}

/// One failed call and what the test saw.
struct Run {
    what: String,
    result: Result<Released, CoreError>,
    before: (Vec<u8>, Vec<u8>),
    after_call: (Vec<u8>, Vec<u8>),
    hot_done: bool,
    /// Events emitted during the failed call.
    call_events: Vec<AuditEvent>,
    /// Events of the warm-up (before the failed call).
    warm_events: Vec<AuditEvent>,
    pair: Pair,
    frame: Option<Vec<u8>>,
}

fn failed_send(k: u64, torn: bool) -> Run {
    let mut p = legacy_pair(MESHTASTIC);
    let mut audit = Events::default();
    warm(&mut p, &mut audit);
    let warm_events = audit.take();
    let before = encoded(&p.i);
    let m0 = p.si.medium().mutations();
    let mark = p.si.medium().op_log().len();
    p.si.medium_mut().fail_at(m0 + k, torn);
    let result = send_with(&mut p, true, BODY, &mut audit);
    let hot_done = hot_written(&p.si.medium().op_log()[mark..], hot_id(0));
    let after_call = encoded(&p.i);
    Run {
        what: format!("send, mutation {k}, torn {torn}"),
        result,
        before,
        after_call,
        hot_done,
        call_events: audit.take(),
        warm_events,
        pair: p,
        frame: None,
    }
}

fn failed_receive(k: u64, torn: bool, frame: &[u8]) -> Run {
    let mut p = legacy_pair(MESHTASTIC);
    let mut audit = Events::default();
    warm(&mut p, &mut audit);
    let f = one_frame(&must(send_with(&mut p, true, BODY, &mut audit), "send"));
    assert_eq!(f, frame, "the pairs are deterministic");
    let warm_events = audit.take();
    let before = encoded(&p.r);
    let m0 = p.sr.medium().mutations();
    let mark = p.sr.medium().op_log().len();
    p.sr.medium_mut().fail_at(m0 + k, torn);
    let result = recv_with(&mut p, false, frame, &mut audit);
    let hot_done = hot_written(&p.sr.medium().op_log()[mark..], hot_id(0));
    let after_call = encoded(&p.r);
    Run {
        what: format!("receive, mutation {k}, torn {torn}"),
        result,
        before,
        after_call,
        hot_done,
        call_events: audit.take(),
        warm_events,
        pair: p,
        frame: Some(frame.to_vec()),
    }
}

fn send_runs() -> (Reference, Vec<Run>) {
    let r = reference_send();
    let runs = (0..r.mutations)
        .flat_map(|k| [false, true].map(|torn| failed_send(k, torn)))
        .collect();
    (r, runs)
}

fn receive_runs() -> (Reference, Vec<Run>) {
    let (r, frame) = reference_receive();
    let runs = (0..r.mutations)
        .flat_map(|k| [false, true].map(|torn| failed_receive(k, torn, &frame)))
        .collect();
    (r, runs)
}

fn assert_err(result: &Result<Released, CoreError>, want: CoreError, what: &str) {
    match result {
        Err(e) => assert_eq!(*e, want, "{what}"),
        Ok(released) => panic!("{what}: Ok({released:?}) from a failed commit"),
    }
}

/// Unit `f0-no-release-before-commit-send`.
pub fn f0_no_release_before_commit_send() {
    let (_, runs) = send_runs();
    for run in &runs {
        assert_err(&run.result, M08, &run.what);
        assert!(
            !run.call_events
                .iter()
                .any(|e| matches!(e, AuditEvent::Sealed { .. })),
            "{}: a Sealed event for a failed commit",
            run.what
        );
    }
}

/// Unit `f0-no-release-before-commit-receive`.
pub fn f0_no_release_before_commit_receive() {
    let (_, runs) = receive_runs();
    for run in runs {
        assert_err(&run.result, M09, &run.what);
        let mut p = run.pair;
        p.sr = reboot(p.sr, &mut p.rng);
        let (mut r, _) = must(load(&mut p.sr, 0, MESHTASTIC), &run.what);
        let again = on_frame(&mut r, &mut p.sr, run.frame.as_deref().unwrap());
        let body = again.as_ref().ok().and_then(delivered);
        if run.hot_done {
            assert_eq!(
                body, None,
                "{}: a committed receipt delivers nothing again",
                run.what
            );
        } else {
            assert_eq!(
                body.as_deref(),
                Some(BODY),
                "{}: delivered exactly once after the reboot",
                run.what
            );
        }
    }
}

/// Unit `f0-ram-equals-store-after-failed-commit`.
pub fn f0_ram_equals_store_after_failed_commit() {
    let (sref, sends) = send_runs();
    let (rref, receives) = receive_runs();
    for (reference, runs, at_i) in [(sref, sends, true), (rref, receives, false)] {
        for run in runs {
            assert!(run.result.is_err(), "{}: nothing released", run.what);
            assert_eq!(
                run.after_call, run.before,
                "{}: encode_state() unchanged by the call",
                run.what
            );
            let mut p = run.pair;
            let store = if at_i { &mut p.si } else { &mut p.sr };
            let fresh = new_store(&mut p.rng);
            let taken = std::mem::replace(store, fresh);
            *store = reboot(taken, &mut p.rng);
            let want = if run.hot_done {
                &reference.committed
            } else {
                &run.before
            };
            // The store after `Store::boot`, before `Session::load` (which may
            // commit the G8 boot RESYNC).
            let stored = records(store, 0);
            must(decode_state(&stored.0, &stored.1), &run.what);
            assert_eq!(
                &stored, want,
                "{}: the store holds the committed state exactly when step 3 completed ({})",
                run.what, run.hot_done
            );
            let (loaded, released) = must(load(store, 0, MESHTASTIC), &run.what);
            let dir = if at_i { "i2r" } else { "r2i" };
            assert_load_effect(want, store, &released, dir, &run.what);
            assert_eq!(
                encoded(&loaded),
                records(store, 0),
                "{}: RAM equals the store after load",
                run.what
            );
        }
    }
}

/// Unit `f0-read-error-during-commit-is-failed-commit`. The fallible-read API
/// has landed (`ReadFault`), so the plan's interim `fail_at` is not used. The
/// fault is on storage the commit reads: the key slot of the hot record's
/// current wrapping key, which the commit locates before its first program
/// (§8). The commit is not required to read more than that.
pub fn f0_read_error_during_commit_is_failed_commit() {
    let mut p = legacy_pair(MESHTASTIC);
    let mut audit = Events::default();
    warm(&mut p, &mut audit);
    p.si = reboot(p.si, &mut p.rng);
    let (mut i, _) = must(load(&mut p.si, 0, MESHTASTIC), "load");
    let before = encoded(&i);
    for at in current_key_slots(p.si.medium(), hot_id(0)) {
        p.si.medium_mut().fail_reads(ReadFault::KeySlot(at));
    }
    let result = send_msg(&mut i, &mut p.si, BODY);
    assert_err(
        &result,
        M08,
        "send with an unreadable key slot of the hot record",
    );
    assert!(p.si.poisoned().is_some(), "the store is stopped");
    assert_eq!(encoded(&i), before, "RAM unchanged");
    // 1.4a: a store already stopped refuses without trying; not a failed commit.
    let writes = p.si.medium().mutations();
    match send_msg(&mut i, &mut p.si, BODY) {
        Err(CoreError::Store(_)) => {}
        other => panic!("send on a stopped store: {other:?}, expected Err(Store(_))"),
    }
    assert_eq!(p.si.medium().mutations(), writes, "nothing written");
    assert_eq!(encoded(&i), before, "RAM unchanged");
    drop(i);
    let mut store = reboot(p.si, &mut p.rng);
    // The stored records before the final `load`, which may commit the G8
    // boot RESYNC.
    assert_eq!(records(&store, 0), before, "the state before the call");
    let (loaded, released) = must(load(&mut store, 0, MESHTASTIC), "the session is not lost");
    assert_load_effect(&before, &store, &released, "i2r", "final load");
    assert_eq!(encoded(&loaded), records(&store, 0), "RAM equals the store");
}

/// The entry digest of every `Sealed` event, message and RESYNC alike.
fn entry_digest(e: &AuditEvent) -> Option<[u8; 32]> {
    match e {
        AuditEvent::Sealed { entry_digest, .. } => Some(*entry_digest),
        _ => None,
    }
}

/// A `Sealed` event of a message frame (not a RESYNC).
fn is_message_seal(e: &AuditEvent) -> bool {
    matches!(e, AuditEvent::Sealed { resync: false, .. })
}

/// Unit `f0-audit-events-only-after-commit` (N6).
pub fn f0_audit_events_only_after_commit() {
    let (_, sends) = send_runs();
    let (_, receives) = receive_runs();
    for run in sends.into_iter().chain(receives) {
        assert!(run.result.is_err(), "{}", run.what);
        let after: Vec<&AuditEvent> = run
            .call_events
            .iter()
            .filter(|e| is_post_commit(e))
            .collect();
        assert!(
            after.is_empty(),
            "{}: {after:?} for a failed commit",
            run.what
        );
        let at_i = run.frame.is_none();
        let mut p = run.pair;
        let mut audit = Events::default();
        let mut sealed: Vec<[u8; 32]> = run.warm_events.iter().filter_map(entry_digest).collect();
        let mut message_seals = run
            .warm_events
            .iter()
            .filter(|e| is_message_seal(e))
            .count();
        // `load` is audited too, so a G8 boot RESYNC's entry joins the
        // uniqueness check below.
        if at_i {
            p.si = reboot(p.si, &mut p.rng);
            p.i = must(
                Session::load::<_, Seq>(&mut p.si, 0, MESHTASTIC, false, &mut audit, None),
                &run.what,
            )
            .0;
            must(send_with(&mut p, true, BODY, &mut audit), &run.what);
        } else {
            p.sr = reboot(p.sr, &mut p.rng);
            p.r = must(
                Session::load::<_, Seq>(&mut p.sr, 0, MESHTASTIC, false, &mut audit, None),
                &run.what,
            )
            .0;
            let _ = recv_with(&mut p, false, run.frame.as_deref().unwrap(), &mut audit);
            must(send_with(&mut p, false, BODY, &mut audit), &run.what);
        }
        let later = audit.take();
        sealed.extend(later.iter().filter_map(entry_digest));
        message_seals += later.iter().filter(|e| is_message_seal(e)).count();
        // `failed_receive` seals BODY before it takes `warm_events`.
        let warm_sealed = run
            .warm_events
            .iter()
            .filter(|e| is_message_seal(e))
            .count();
        let expected_warm = 2 * WARM as usize + usize::from(!at_i);
        assert_eq!(
            warm_sealed, expected_warm,
            "{}: one message Sealed per warm send",
            run.what
        );
        assert_eq!(
            message_seals,
            expected_warm + 1,
            "{}: the resend has exactly one message Sealed",
            run.what
        );
        let unique: HashSet<[u8; 32]> = sealed.iter().copied().collect();
        assert_eq!(
            unique.len(),
            sealed.len(),
            "{}: an entry in two Sealed events",
            run.what
        );
    }
}

/// Offset and length of `tag` in the §7.1 message frame.
fn frame_tag_at() -> (usize, usize) {
    field_at("message", "tag")
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Node {
    I,
    R,
}

struct Conversation {
    p: Pair,
    fail: Option<(Node, u64, bool)>,
    rebooted: bool,
    /// (sender, RESYNC?, tag) -> frame bytes.
    sealed: HashMap<(Node, bool, Vec<u8>), Vec<u8>>,
    delivered: HashMap<Node, Vec<Vec<u8>>>,
}

impl Conversation {
    fn store(&mut self, n: Node) -> &mut St {
        match n {
            Node::I => &mut self.p.si,
            Node::R => &mut self.p.sr,
        }
    }

    /// An error is accepted only from the armed node, before its reboot.
    fn expect_power_loss(&self, n: Node, e: CoreError, what: &str) {
        if self.rebooted || self.fail.map(|f| f.0) != Some(n) {
            panic!("{what}: {e:?} without a power loss on {n:?}");
        }
    }

    fn reboot_node(&mut self, n: Node, what: &str) {
        assert!(!self.rebooted, "{what}: one power loss per run");
        assert_eq!(
            self.fail.map(|f| f.0),
            Some(n),
            "{what}: only the armed node fails"
        );
        self.rebooted = true;
        let fresh = new_store(&mut self.p.rng);
        let taken = std::mem::replace(self.store(n), fresh);
        let mut store = reboot(taken, &mut self.p.rng);
        let (s, released) = must(load(&mut store, 0, MESHTASTIC), what);
        *self.store(n) = store;
        match n {
            Node::I => self.p.i = s,
            Node::R => self.p.r = s,
        }
        // The frames `load` released (the G8 boot RESYNC, M3) reach the peer
        // before anything else is sent.
        assert_eq!(delivered(&released), None, "{what}: load delivers nothing");
        for frame in &released.frames {
            assert!(is_resync(frame), "{what}: load releases RESYNC frames only");
            self.note_sealed(n, frame, what);
        }
        for frame in &released.frames {
            self.deliver_control(n, frame, what, 0);
        }
    }

    /// Delivers a RESYNC frame from `from` to its peer, which delivers no
    /// body; whatever the receipt releases goes back the same way. A power
    /// loss at the receiver reboots it and the frame is offered again.
    fn deliver_control(&mut self, from: Node, frame: &[u8], what: &str, depth: u32) {
        assert!(depth < 16, "{what}: RESYNC frames answered without end");
        let to = peer(from);
        let released = match self.recv(to, frame) {
            Ok(released) => released,
            Err(e) => {
                self.expect_power_loss(to, e, what);
                self.reboot_node(to, what);
                match self.recv(to, frame) {
                    Ok(released) => released,
                    Err(_) => return,
                }
            }
        };
        assert!(
            !self.note_delivered(to, &released, what),
            "{what}: a RESYNC delivered a body"
        );
        self.answer(to, &released, what, depth + 1);
    }

    /// The frames a receipt at `at` released, sealed by `at` and sent to its peer.
    fn answer(&mut self, at: Node, released: &Released, what: &str, depth: u32) {
        for frame in &released.frames {
            assert!(
                is_resync(frame),
                "{what}: a receipt releases RESYNC frames only"
            );
            self.note_sealed(at, frame, what);
        }
        for frame in &released.frames {
            self.deliver_control(at, frame, what, depth);
        }
    }

    fn send(&mut self, from: Node, body: &[u8]) -> Result<Released, CoreError> {
        let p = &mut self.p;
        match from {
            Node::I => send_msg(&mut p.i, &mut p.si, body),
            Node::R => send_msg(&mut p.r, &mut p.sr, body),
        }
    }

    fn recv(&mut self, at: Node, frame: &[u8]) -> Result<Released, CoreError> {
        let p = &mut self.p;
        match at {
            Node::I => on_frame(&mut p.i, &mut p.si, frame),
            Node::R => on_frame(&mut p.r, &mut p.sr, frame),
        }
    }

    /// Records a frame `from` sealed, keyed by its sender, its kind (message
    /// or RESYNC entry) and its tag. A second frame under one key must be the
    /// same frame (a byte-identical retransmission), never a second plaintext.
    fn note_sealed(&mut self, from: Node, frame: &[u8], what: &str) {
        let (at, len) = frame_tag_at();
        let key = (from, is_resync(frame), frame[at..at + len].to_vec());
        if let Some(old) = self.sealed.get(&key) {
            assert_eq!(
                old, frame,
                "{what}: two plaintexts sealed under one entry ({key:?})"
            );
        }
        self.sealed.insert(key, frame.to_vec());
    }

    fn note_delivered(&mut self, at: Node, released: &Released, what: &str) -> bool {
        if let Some(body) = delivered(released) {
            let all = self.delivered.entry(at).or_default();
            assert!(!all.contains(&body), "{what}: a body delivered twice");
            all.push(body);
            true
        } else {
            false
        }
    }

    /// One message from `from` to its peer, with recovery from the armed power
    /// loss. Every frame the send releases is forwarded in order: RESYNC
    /// frames first (rules (b) and (d), M3), the message last.
    fn exchange(&mut self, from: Node, body: &[u8]) {
        let to = peer(from);
        let what = format!("{:?} {from:?} {}", self.fail, String::from_utf8_lossy(body));
        let frames = match self.send(from, body) {
            Ok(released) => message_frames(&released),
            Err(e) => {
                self.expect_power_loss(from, e, &what);
                self.reboot_node(from, &what);
                message_frames(&must(self.send(from, body), &what))
            }
        };
        for frame in &frames {
            self.note_sealed(from, frame, &what);
        }
        let sent_after_reboot = self.rebooted;
        let (frame, control) = frames.split_last().expect("frames of a send");
        for resync in control {
            self.deliver_control(from, resync, &what, 0);
        }
        match self.recv(to, frame) {
            Ok(released) => {
                let got = self.note_delivered(to, &released, &what);
                assert!(
                    got || !sent_after_reboot,
                    "{what}: a body sent after the reboot was not delivered"
                );
                self.answer(to, &released, &what, 0);
            }
            Err(e) => {
                self.expect_power_loss(to, e, &what);
                self.reboot_node(to, &what);
                if let Ok(released) = self.recv(to, frame) {
                    self.note_delivered(to, &released, &what);
                    self.answer(to, &released, &what, 0);
                }
            }
        }
    }
}

fn peer(n: Node) -> Node {
    match n {
        Node::I => Node::R,
        Node::R => Node::I,
    }
}

const FRAMES_EACH_WAY: u32 = 70;

fn conversation(fail: Option<(Node, u64, bool)>) -> (u64, u64) {
    let mut c = Conversation {
        p: legacy_pair(MESHTASTIC),
        fail,
        rebooted: false,
        sealed: HashMap::new(),
        delivered: HashMap::new(),
    };
    let start = (c.p.si.medium().mutations(), c.p.sr.medium().mutations());
    if let Some((node, k, torn)) = fail {
        let base = if node == Node::I { start.0 } else { start.1 };
        c.store(node).medium_mut().fail_at(base + k, torn);
    }
    for n in 0..FRAMES_EACH_WAY {
        c.exchange(Node::I, format!("i{n}").as_bytes());
        c.exchange(Node::R, format!("r{n}").as_bytes());
    }
    (
        c.p.si.medium().mutations() - start.0,
        c.p.sr.medium().mutations() - start.1,
    )
}

/// Unit `f0-power-loss-at-every-mutation`. B4's "no RESYNC sealed" held on
/// the F0 baseline only: under M3 a send may release a RESYNC before its
/// message (rules (b), (d)) and `load` seals the G8 boot RESYNC, so every
/// released frame is forwarded in order and every RESYNC entry is checked for
/// single use like a message entry (decisions.md, 2026-11-23, items 1 and 5).
pub fn f0_power_loss_at_every_mutation() {
    let (mi, mr) = conversation(None);
    assert!(
        FRAMES_EACH_WAY as usize > 2 * entries_per_block(),
        "the script crosses two block boundaries"
    );
    for (node, total) in [(Node::I, mi), (Node::R, mr)] {
        for k in 0..total {
            for torn in [false, true] {
                conversation(Some((node, k, torn)));
            }
        }
    }
}

/// Unit `f0-legacy-adapters-equivalent`. Pair b (new API) delivers every
/// frame of `send_message`; pair a (legacy) calls `take_resync` before each
/// `send`, the node's order (item 10), and delivers its frame first. The
/// frame sequences are compared byte for byte, and the records.
///
/// One exception, for the F0 baseline only: there `send_message` applies no
/// RESYNC rule, while the legacy `take_resync` of a fresh I still fires M2's
/// rule (b) at block 0 (which G6.1 forbids). So when I's very first
/// `send_message` releases the message alone, pair a skips that one
/// `take_resync`. Under M3 the first send carries the rule (d) hello and the
/// exception never applies; rule (d) itself is `m3-rule-d-hello`.
pub fn f0_legacy_adapters_equivalent() {
    let mut a = legacy_pair(MESHTASTIC);
    let mut b = legacy_pair(MESHTASTIC);
    for n in 0..200u32 {
        for from_i in [true, false] {
            let body = format!("{} {n}", if from_i { "i" } else { "r" });
            let what = format!("frame {body}");
            let (sb, stb, rb, rstb) = if from_i {
                (&mut b.i, &mut b.si, &mut b.r, &mut b.sr)
            } else {
                (&mut b.r, &mut b.sr, &mut b.i, &mut b.si)
            };
            let fb = message_frames(&must(send_msg(sb, stb, body.as_bytes()), &what));
            let db = delivered(&forward(&fb, None, &what, |f| on_frame(rb, rstb, f)));
            let (sa, sta, ra, rsta) = if from_i {
                (&mut a.i, &mut a.si, &mut a.r, &mut a.sr)
            } else {
                (&mut a.r, &mut a.sr, &mut a.i, &mut a.si)
            };
            let baseline_first = n == 0 && from_i && fb.len() == 1;
            // Pair a in the node's order: the RESYNC the rules owe first
            // (item 10), delivered before the message.
            let mut fa = Vec::new();
            let owed = if baseline_first {
                None
            } else {
                must(sa.take_resync::<_, Seq>(sta, &mut NoAuditSink), &what)
            };
            if let Some(resync) = owed {
                let got = must(
                    ra.recv::<_, Seq>(rsta, &resync, &mut NoAuditSink, None),
                    &what,
                );
                assert_eq!(got, None, "{what}: a RESYNC delivers no body");
                fa.push(resync);
            }
            let message = must(
                sa.send::<_, Seq>(sta, body.as_bytes(), &mut NoAuditSink, None),
                &what,
            );
            let da = must(
                ra.recv::<_, Seq>(rsta, &message, &mut NoAuditSink, None),
                &what,
            );
            fa.push(message);
            assert_eq!(fa, fb, "{what}: byte-identical frame sequences");
            assert_eq!(da, db, "{what}: the same delivery");
            assert_eq!(records(&a.si, 0), records(&b.si, 0), "{what}: I's records");
            assert_eq!(records(&a.sr, 0), records(&b.sr, 0), "{what}: R's records");
        }
    }
}

/// R7-11's sender limit: frame limit minus the message overhead and the
/// DATA_RK plaintext's fixed fields (frame tables of §7.1).
fn sender_limit(profile: &Profile) -> usize {
    profile.max_frame - spec::frame_total("message") - spec::frame_total("DATA_RK plaintext")
}

/// Unit `f0-epoch0-send-body-limit` (R7-11, D-16).
pub fn f0_epoch0_send_body_limit() {
    for profile in PROFILES {
        let limit = sender_limit(&profile);
        let what = profile.name;
        // New API.
        let mut p = legacy_pair(profile);
        let before = (encoded(&p.i), p.si.medium().mutations(), records(&p.si, 0));
        let long = vec![0x42; limit + 1];
        match send_msg(&mut p.i, &mut p.si, &long) {
            Err(e) => assert_eq!(e, CoreError::BodyTooLong, "{what}: limit + 1"),
            Ok(_) => panic!("{what}: send_message accepted limit + 1 = {}", limit + 1),
        }
        assert_eq!(
            (encoded(&p.i), p.si.medium().mutations(), records(&p.si, 0)),
            before,
            "{what}: store unchanged"
        );
        // The message at the limit is the last frame; any frame before it is
        // a RESYNC (rule (d) for this fresh I, M3).
        let frames = message_frames(&must(
            send_msg(&mut p.i, &mut p.si, &vec![0x41; limit]),
            what,
        ));
        let message = frames.last().unwrap();
        assert_eq!(
            frame_type(message),
            type_code("DATA"),
            "{what}: a DATA frame"
        );
        assert_eq!(
            message.len(),
            overhead() + limit,
            "{what}: the message carries the body at the limit"
        );
        // Legacy `send`.
        let mut p = legacy_pair(profile);
        let mutations = p.si.medium().mutations();
        let stored = records(&p.si, 0);
        match p.i.send::<_, Seq>(&mut p.si, &long, &mut NoAuditSink, None) {
            Err(e) => assert_eq!(e, CoreError::BodyTooLong, "{what}: legacy limit + 1"),
            Ok(_) => panic!("{what}: legacy send accepted limit + 1 = {}", limit + 1),
        }
        assert_eq!(
            p.si.medium().mutations(),
            mutations,
            "{what}: legacy, no write"
        );
        assert_eq!(records(&p.si, 0), stored, "{what}: legacy, store unchanged");
        must(
            p.i.send::<_, Seq>(&mut p.si, &vec![0x41; limit], &mut NoAuditSink, None),
            what,
        );
    }
}

/// Unit `m2-receiver-accepts-data-body-to-frame-limit` (R7-11, line 504).
pub fn m2_receiver_accepts_data_body_to_frame_limit() {
    for profile in PROFILES {
        let body = vec![0x52; profile.max_frame - spec::frame_total("message")];
        let frame = data_under(&spec_entry("i2r", 0, 0), &body);
        assert_eq!(
            frame.len(),
            profile.max_frame,
            "{}: a frame at the limit",
            profile.name
        );
        let mut p = legacy_pair(profile);
        let got = must(on_frame(&mut p.r, &mut p.sr, &frame), profile.name);
        assert_eq!(delivered(&got), Some(body), "{}: delivered", profile.name);
    }
}

/// Unit `f0-next-block-drop-is-consumed` (plan 4 conventions "Consumed", B5;
/// §13 M-05; Stage C B2). A RESYNC plaintext sealed under the message entry
/// (1, 0) of block b + 1 is dropped as M-05, and the drop consumes the entry
/// exactly as accepting a genuine frame under it would: the receiver advances.
pub fn f0_next_block_drop_is_consumed() {
    let entry = spec_entry("i2r", 1, 0);
    let forged = cairn_core::seal_frame(
        cairn_core::Entry::from_bytes(&entry, false),
        &cairn_core::Plain::Resync(cairn_core::ResyncFields {
            epoch: 0,
            block: 1,
            ack_epoch: 0,
            ack_block: 0,
            capped: false,
        }),
    )
    .unwrap();
    let mut dropped = legacy_pair(MESHTASTIC);
    let before = encoded(&dropped.r);
    assert_err(
        &on_frame(&mut dropped.r, &mut dropped.sr, &forged),
        CoreError::Reject(FailureId::M05),
        "M-05 under (1, 0)",
    );
    let mut taken = legacy_pair(MESHTASTIC);
    let got = must(
        on_frame(&mut taken.r, &mut taken.sr, &data_under(&entry, b"x")),
        "genuine (1, 0)",
    );
    assert_eq!(delivered(&got).as_deref(), Some(&b"x"[..]));
    assert_ne!(encoded(&dropped.r), before, "the drop consumed the entry");
    assert_eq!(
        encoded(&dropped.r),
        encoded(&taken.r),
        "consumed = the advance of §7.5"
    );
    assert_eq!(records(&dropped.sr, 0), encoded(&dropped.r), "committed");
}

/// Unit `f0-refused-commit-is-store-error` (plan 1.4a, mutation 13; Stage E
/// review of PR #28). A commit the store refuses without writing (the
/// session's row was deleted while the `Session` was held, so
/// `commit_session` returns `NoSuchSession` and does not stop the store) is
/// `Err(Store(e))`, not `Reject(on_fail)`: nothing is released and nothing
/// changes in RAM or in the store. Both the send and the receive path.
pub fn f0_refused_commit_is_store_error() {
    let mut p = legacy_pair(MESHTASTIC);
    let mut audit = Events::default();
    warm(&mut p, &mut audit);
    let frame = one_frame(&must(send_with(&mut p, true, BODY, &mut audit), "send"));
    for at_i in [true, false] {
        let what = if at_i { "send at I" } else { "receive at R" };
        {
            let (store, rng) = if at_i {
                (&mut p.si, &mut p.rng)
            } else {
                (&mut p.sr, &mut p.rng)
            };
            store
                .delete_session(0, rng)
                .unwrap_or_else(|e| panic!("{what}: delete_session: {e:?}"));
            assert!(
                store.poisoned().is_none(),
                "{what}: the delete stops nothing"
            );
        }
        let session = if at_i { &p.i } else { &p.r };
        let before = encoded(session);
        let store = if at_i { &p.si } else { &p.sr };
        let writes = store.medium().mutations();
        audit.take();
        let result = if at_i {
            send_with(&mut p, true, BODY, &mut audit)
        } else {
            recv_with(&mut p, false, &frame, &mut audit)
        };
        match result {
            Err(CoreError::Store(StoreError::NoSuchSession)) => {}
            other => panic!("{what}: {other:?}, expected Err(Store(NoSuchSession))"),
        }
        let (session, store) = if at_i { (&p.i, &p.si) } else { (&p.r, &p.sr) };
        assert_eq!(
            store.medium().mutations(),
            writes,
            "{what}: nothing written"
        );
        assert!(
            store.poisoned().is_none(),
            "{what}: the store is not stopped"
        );
        assert_eq!(encoded(session), before, "{what}: RAM unchanged");
        assert!(
            !audit.take().iter().any(is_post_commit),
            "{what}: a post-commit event for a refused commit"
        );
    }
}

// Unit `f0-full-session-chunk-ack-not-implemented` is retired (M5-WIRE,
// lead's ruling of 2026-11-30); its replacements are
// `node_refusals::malformed_chunk_and_ack_frames_deliver_nothing` and
// `m5_wire::w2_malformed_chunks_and_acks_deliver_nothing` (crates/cairn-core/tests).
