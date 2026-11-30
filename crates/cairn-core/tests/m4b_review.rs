//! M4b, Stage E (independent review): experiments on the session wiring of the
//! ratchet, beyond the frozen oracle. Refused commits that wrote nothing, drops
//! and halts inside the look-ahead block of an ahead chain, cold programs and
//! erasures counted over ten steps, and a seeded conversation with loss,
//! reordering, duplication, reboots, power loss, refused commits and a failed
//! random source. Every frame a test seals is one the peer could have sealed:
//! its key is read from the receiver's stored record.
#![forbid(unsafe_code)]

mod caps_support;

use std::collections::{HashMap, HashSet};

use cairn_core::session::{ChainRole, SessionState};
use cairn_core::{
    codec, open_frame, resync_entry, seal_frame, Audit, AuditEvent, CoreError, Entry, EntryRef,
    FailureId, FullSeed, HaltCause, Notice, Plain, RatchetState, Released, ResyncFields, Role,
    Session, ShowError, Skipped, MESHTASTIC,
};
use cairn_primitives::hash::sha256;
use cairn_primitives::{x25519, CheckedEntropy, Entropy, PrimError, SecretBytes};
use cairn_store::mem::{MemMedium, MemOp};
use cairn_store::{Medium, MediumError, RecordSlot, SlotAddr, Store, KEY_SLOT_LEN};

const COLD_ID: u16 = 2;

struct SeqEntropy(u128);

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.0 += 1;
        let bytes = sha256(&[&self.0.to_le_bytes()]);
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = bytes[i % 32] ^ (i / 32) as u8;
        }
        Ok(())
    }
}

/// `MemMedium` that can refuse the next key-slot program: the commit then
/// fails before anything is written, and the store is not stopped (1.4a).
struct Flaky {
    inner: MemMedium,
    refuse_next: bool,
}

impl Medium for Flaky {
    fn key_slots(&self) -> Result<Vec<(SlotAddr, [u8; KEY_SLOT_LEN])>, MediumError> {
        self.inner.key_slots()
    }
    fn write_key_slot(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in_sector_of: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if std::mem::take(&mut self.refuse_next) {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner.write_key_slot(bytes, not_in_sector_of)
    }
    fn write_key_slot_avoiding(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in_sector_of: Option<SlotAddr>,
        prefer_not_in_sector_of: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if std::mem::take(&mut self.refuse_next) {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner
            .write_key_slot_avoiding(bytes, not_in_sector_of, prefer_not_in_sector_of)
    }
    fn destroy_key_slot(&mut self, at: SlotAddr) -> Result<(), MediumError> {
        self.inner.destroy_key_slot(at)
    }
    fn record_ids(&self) -> Result<Vec<u16>, MediumError> {
        self.inner.record_ids()
    }
    fn read_record(&self, id: u16, slot: RecordSlot) -> Result<Option<Vec<u8>>, MediumError> {
        self.inner.read_record(id, slot)
    }
    fn write_record(&mut self, id: u16, slot: RecordSlot, b: &[u8]) -> Result<(), MediumError> {
        self.inner.write_record(id, slot, b)
    }
    fn destroy_record(&mut self, id: u16, slot: RecordSlot) -> Result<(), MediumError> {
        self.inner.destroy_record(id, slot)
    }
}

#[derive(Default)]
struct Seen(Vec<AuditEvent>);

impl Audit for Seen {
    fn event(&mut self, e: AuditEvent) {
        self.0.push(e);
    }
}

struct Side {
    store: Store<Flaky>,
    session: Session,
    rng: CheckedEntropy<SeqEntropy>,
    audit: Seen,
    ms: u64,
}

fn medium() -> Flaky {
    Flaky {
        inner: MemMedium::new(8, 16),
        refuse_next: false,
    }
}

impl Side {
    fn new(role: Role, seed_no: u128) -> Self {
        let mut rng = CheckedEntropy::new(SeqEntropy(seed_no << 32));
        let (x0, x0_public) = x25519::keygen(&mut CheckedEntropy::new(SeqEntropy(50))).unwrap();
        let mut store = Store::format_keeping(medium(), &mut rng).unwrap();
        let seed = FullSeed {
            role,
            s0: SecretBytes::new([0x31; 32]),
            th: [3; 32],
            fp_i: [1; 32],
            fp_r: [2; 32],
            x0_public,
            x0_secret: (role == Role::R).then_some(x0),
            b_init: SecretBytes::new([0x32; 32]),
        };
        let peer = match role {
            Role::I => [2; 32],
            Role::R => [1; 32],
        };
        Session::establish_full(&mut store, 0, peer, seed, MESHTASTIC, false, &mut rng).unwrap();
        // R7-C8 (design note section 13, category 1): the exchange completed
        // before the first user message, as stored state; both sides state
        // the same profile, so the peer's fields are this side's own.
        let session = caps_support::exchanged::<_, SeqEntropy>(
            &mut store,
            0,
            MESHTASTIC,
            &mut Seen::default(),
        )
        .unwrap();
        Side {
            store,
            session,
            rng,
            audit: Seen::default(),
            ms: 0,
        }
    }

    fn try_send(&mut self, body: &[u8], with_rng: bool) -> Result<Released, CoreError> {
        let rng = with_rng.then_some(&mut self.rng);
        self.session
            .send_message(&mut self.store, body, self.ms, &mut self.audit, rng)
    }

    fn send(&mut self, body: &[u8]) -> Vec<Vec<u8>> {
        self.try_send(body, true).unwrap().frames
    }

    /// D-BOOT (owner's ruling 2026-11-30): after a boot the session refuses user sends
    /// (K-09) until the peer has acknowledged the boot's statement. A send that is
    /// so refused must write nothing; the statement the poll then releases (the
    /// boot RESYNC and the statement, the proposal when one is due) stands for it.
    fn send_or_state(&mut self, body: &[u8]) -> Vec<Vec<u8>> {
        let before = (self.encoded(), self.raw());
        match self.try_send(body, true) {
            Ok(released) => released.frames,
            Err(CoreError::Capability(cairn_core::CapsFailure::K09)) => {
                assert_eq!(
                    before,
                    (self.encoded(), self.raw()),
                    "a K-09 refusal writes nothing"
                );
                self.poll().unwrap().frames
            }
            Err(e) => panic!("{e:?}"),
        }
    }

    fn recv(&mut self, frame: &[u8]) -> Result<Released, CoreError> {
        self.session.on_frame(
            &mut self.store,
            frame,
            self.ms,
            &mut self.audit,
            Some(&mut self.rng),
        )
    }

    fn poll(&mut self) -> Result<Released, CoreError> {
        self.session.poll(
            &mut self.store,
            self.ms,
            &mut self.audit,
            Some(&mut self.rng),
        )
    }

    /// Delivers `frames` in order; the frames the calls release.
    fn take(&mut self, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for frame in frames {
            out.extend(self.recv(frame).unwrap().frames);
        }
        out
    }

    fn boot(&mut self) {
        let mut spare = CheckedEntropy::new(SeqEntropy(7));
        let blank = Store::format_keeping(medium(), &mut spare).unwrap();
        let old = std::mem::replace(&mut self.store, blank).into_medium();
        let again = Flaky {
            inner: old.inner.reboot(),
            refuse_next: false,
        };
        let booted = Store::boot(again, &mut self.rng);
        self.store = booted.unwrap_or_else(|_| panic!("the store boots")).0;
    }

    fn load(&mut self) -> Released {
        self.boot();
        let (session, released) = Session::load(
            &mut self.store,
            0,
            MESHTASTIC,
            false,
            &mut self.audit,
            Some(&mut self.rng),
        )
        .unwrap();
        self.session = session;
        released
    }

    /// The legacy `Session::reload`, which seals nothing.
    #[cfg(feature = "test-hooks")]
    fn reload(&mut self) -> Released {
        self.boot();
        self.session = Session::reload(&self.store, 0, MESHTASTIC).unwrap();
        Released::default()
    }

    /// Without `test-hooks` there is no `Session::reload` (M7): the same boot
    /// through `Session::load`, which returns its boot RESYNC.
    #[cfg(not(feature = "test-hooks"))]
    fn reload(&mut self) -> Released {
        self.load()
    }

    /// Both records' plaintexts as the store holds them.
    fn raw(&self) -> (Vec<u8>, Vec<u8>) {
        let (hot, cold) = self.store.load_session(0).unwrap();
        (hot.to_vec(), cold.to_vec())
    }

    fn stored(&self) -> SessionState {
        let (hot, cold) = self.raw();
        codec::decode_state(&hot, &cold).unwrap()
    }

    fn encoded(&self) -> (Vec<u8>, Vec<u8>) {
        let (hot, cold) = self.session.encode_state().unwrap();
        (hot.to_vec(), cold.to_vec())
    }

    fn log_len(&self) -> usize {
        self.store.medium().inner.op_log().len()
    }

    fn cold_programs(&self, from: usize) -> usize {
        let log = self.store.medium().inner.op_log();
        log[from..]
            .iter()
            .filter(
                |op| matches!(op, MemOp::WriteRecord { record_id, .. } if *record_id == COLD_ID),
            )
            .count()
    }

    fn mutations(&self) -> u64 {
        self.store.medium().inner.mutations()
    }

    /// Puts `key`, confirmed, into the stored absorb queue, and reloads.
    fn queue_key(&mut self, epoch: u64, key: [u8; 32]) -> Released {
        let mut state = self.stored();
        let queue = &mut state.cold.queue;
        queue.push(epoch, SecretBytes::new(key), true).unwrap();
        let (hot, cold) = codec::encode_state(&state).unwrap();
        self.store
            .commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
            .unwrap();
        self.reload()
    }
}

/// D-BOOT (owner's ruling 2026-11-30): carries both sides' polls and every reply both
/// ways until quiet, so the statements of a boot are acknowledged and the gate is open.
fn settle(a: &mut Side, b: &mut Side) {
    // A frame the peer cannot open (M-03: lost earlier frames) is dropped, as on air.
    fn give(x: &mut Side, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for frame in frames {
            match x.recv(frame) {
                Ok(released) => out.extend(released.frames),
                Err(CoreError::Reject(FailureId::M03)) => {}
                Err(other) => panic!("{other:?}"),
            }
        }
        out
    }
    for _ in 0..40 {
        if a.session.max_user_body().is_some() && b.session.max_user_body().is_some() {
            return;
        }
        // Statements are resent every 60 s while a boot is owed.
        a.ms += 60_000;
        b.ms += 60_000;
        let (to_b, to_a) = (a.poll().unwrap().frames, b.poll().unwrap().frames);
        let (now_a, now_b) = (give(a, &to_a), give(b, &to_b));
        let (more_b, more_a) = (give(a, &now_b), give(b, &now_a));
        assert!(more_a.len() + more_b.len() < 8);
    }
}

/// `settle` for the two sides of a conversation; the statements it carried were sealed
/// and delivered there, so the audit trails of both are emptied.
fn settle_pair(s: &mut [Side; 2]) {
    let (a, b) = s.split_at_mut(1);
    settle(&mut a[0], &mut b[0]);
    a[0].audit.0.clear();
    b[0].audit.0.clear();
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn is_rk(frames: &[Vec<u8>]) -> bool {
    frames.last().is_some_and(|f| f[0] == 0x02)
}

/// `from` sends until its frame is a DATA_RK; what comes before is delivered.
fn until_proposal(from: &mut Side, to: &mut Side) -> Vec<Vec<u8>> {
    for n in 0..60u8 {
        let frames = from.send(&[n, 1]);
        if is_rk(&frames) {
            return frames;
        }
        let back = to.take(&frames);
        from.take(&back);
    }
    panic!("no proposal");
}

fn roles(state: &SessionState) -> Vec<(ChainRole, u32)> {
    let others = state.hot.others.iter();
    others.map(|o| (o.role, o.chain.epoch())).collect()
}

/// The entry the peer would use at `at` of the ahead chain `x` holds.
fn ahead_entry(x: &Side, at: EntryRef) -> Entry {
    let mut state = x.stored();
    let ahead = state
        .hot
        .others
        .iter_mut()
        .find(|o| o.role == ChainRole::Ahead)
        .unwrap();
    ahead.chain.take(at, &mut Skipped::new()).unwrap()
}

/// I proposes epoch 1 (undelivered frames returned), so I holds an ahead chain.
fn proposing_i() -> (Side, Side, Vec<Vec<u8>>) {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    let proposal = until_proposal(&mut i, &mut r);
    (i, r, proposal)
}

// ---------------------------------------------------------------------------
// Refusals that write nothing.
// ---------------------------------------------------------------------------

/// 1.4a, 1.5: a commit the store refuses without writing changes nothing, the
/// store is not stopped, and the retried call draws a new x and ends in a
/// session both sides can use. The refused proposal, its chains, its window
/// and its entry must not survive in RAM.
#[test]
fn a_refused_step_commit_is_undone_and_can_be_retried() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    for n in 0..32u8 {
        let frames = i.send(&[n]);
        let back = r.take(&frames);
        i.take(&back);
    }
    let before = (i.encoded(), i.raw(), i.session.tags());
    i.store.medium_mut().refuse_next = true;
    let refused = i.try_send(b"refused", true);
    assert!(matches!(refused, Err(CoreError::Store(_))), "{refused:?}");
    assert!(i.store.poisoned().is_none());
    assert_eq!(before, (i.encoded(), i.raw(), i.session.tags()));
    assert_eq!(i.session.view().ratchet, Some(RatchetState::Turn));
    let proposal = i.send(b"proposal");
    assert!(is_rk(&proposal));
    // The acceptance, refused once and redelivered.
    let before = (r.encoded(), r.raw(), r.session.tags());
    let (last, first) = proposal.split_last().unwrap();
    r.take(first);
    let before = if first.is_empty() {
        before
    } else {
        (r.encoded(), r.raw(), r.session.tags())
    };
    r.store.medium_mut().refuse_next = true;
    assert!(matches!(r.recv(last), Err(CoreError::Store(_))));
    assert_eq!(before, (r.encoded(), r.raw(), r.session.tags()));
    let released = r.recv(last).unwrap();
    assert_eq!(released.deliver.unwrap().as_bytes(), b"proposal");
    assert_eq!(r.session.view().cs, 1);
    // The switch, refused once and redelivered. Its RESYNC window works too.
    let answer = r.send(b"answer");
    let before = (i.encoded(), i.raw(), i.session.tags());
    let (last, first) = answer.split_last().unwrap();
    assert!(first.is_empty());
    i.store.medium_mut().refuse_next = true;
    assert!(matches!(i.recv(last), Err(CoreError::Store(_))));
    assert_eq!(before, (i.encoded(), i.raw(), i.session.tags()));
    i.recv(last).unwrap();
    assert_eq!(i.session.view().cs, 1);
    let frames = i.send(b"under one");
    r.take(&frames);
    assert_eq!(r.stored().hot.recv.epoch(), 1);
}

/// The window of an ahead chain belongs to the keys that were committed: a
/// RESYNC under the ahead chain opens after a refused proposal was retried.
#[test]
fn the_ahead_window_is_that_of_the_committed_proposal() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    for n in 0..32u8 {
        let frames = i.send(&[n]);
        let back = r.take(&frames);
        i.take(&back);
    }
    for _ in 0..3 {
        i.store.medium_mut().refuse_next = true;
        assert!(i.try_send(b"refused", true).is_err());
    }
    let proposal = i.send(b"proposal");
    r.take(&proposal);
    r.send(b"lost");
    // R reboots: its boot RESYNC is sealed in the new chain (epoch 1).
    let boot = r.load().frames;
    assert_eq!(boot.len(), 1);
    i.recv(&boot[0]).unwrap();
    assert_eq!(i.session.view().ratchet, Some(RatchetState::Wait));
    assert_eq!(i.session.view().cs, 1);
}

/// Plan 1.1, §8 line 627: a step that was undone owes no cold write. The next
/// commit (a DATA sent without a random source)
/// programs the cold record never; the retried proposal does
/// it once. The same for a refused acceptance.
#[test]
fn a_refused_step_leaves_no_cold_write_owed() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    for n in 0..32u8 {
        let frames = i.send(&[n]);
        let back = r.take(&frames);
        i.take(&back);
    }
    i.store.medium_mut().refuse_next = true;
    assert!(i.try_send(b"refused", true).is_err());
    let at = i.log_len();
    let data = i.try_send(b"no source", false).unwrap().frames;
    assert_eq!(data.last().unwrap()[0], 0x01);
    assert_eq!(i.cold_programs(at), 0, "a DATA after an undone proposal");
    r.take(&data);
    let at = i.log_len();
    let proposal = i.send(b"proposal");
    assert!(is_rk(&proposal));
    assert_eq!(i.cold_programs(at), 1);
    r.store.medium_mut().refuse_next = true;
    assert!(r.recv(proposal.last().unwrap()).is_err());
    let at = r.log_len();
    let data = r.send(b"still under epoch 0");
    assert_eq!(data.last().unwrap()[0], 0x01);
    assert_eq!(r.cold_programs(at), 0, "a DATA after an undone acceptance");
    let at = r.log_len();
    r.take(&proposal);
    assert_eq!(r.cold_programs(at), 1);
}

/// G8, G14, 1.6.4: a capped proposer whose sending chain is replaced by a
/// RESYNC under the ahead chain (not by a message) is told, once, that the
/// cap was released.
#[test]
fn a_resync_that_replaces_a_capped_chain_reports_the_release() {
    let (mut i, mut r, proposal) = proposing_i();
    let mut capped = false;
    for n in 0..9000u32 {
        match i.try_send(&n.to_be_bytes(), true) {
            Ok(_) => {}
            Err(CoreError::Capped) => {
                capped = true;
                break;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    assert!(capped && i.session.view().capped);
    r.take(&proposal);
    // R sends one message that is lost and reboots, so its boot RESYNC under
    // epoch 1 is the first frame of that chain I sees.
    r.send(b"lost");
    let boot = r.load().frames;
    assert_eq!((boot.len(), boot[0][0]), (1, 0x05));
    let released = i.recv(&boot[0]).unwrap();
    assert_eq!(i.session.view().cs, 1);
    assert!(!i.session.view().capped);
    let told = released
        .notices
        .iter()
        .filter(|n| matches!(n, Notice::CapReleased))
        .count();
    assert_eq!(told, 1, "{:?}", released.notices);
    i.try_send(b"again", true).unwrap();
}

/// R7-26 (iii), 1.4a: a halting commit that was refused without writing leaves
/// the session as it was; the second copy of the frame halts it.
#[test]
fn a_refused_halting_commit_delivers_nothing_and_the_second_copy_halts() {
    let (mut i, _r, _) = proposing_i();
    let entry = ahead_entry(&i, EntryRef { ahead: 1, index: 3 });
    let (_, x) = x25519::keygen(&mut CheckedEntropy::new(SeqEntropy(90))).unwrap();
    let frame = seal_frame(
        entry,
        &Plain::DataRk {
            ratchet_pk: x,
            absorb: true,
            body: b"\x00never".to_vec(), // R7-C8: a user message (0x00)
        },
    )
    .unwrap();
    let before = (i.encoded(), i.raw());
    i.store.medium_mut().refuse_next = true;
    assert!(matches!(i.recv(&frame), Err(CoreError::Store(_))));
    assert_eq!(before, (i.encoded(), i.raw()));
    assert!(matches!(
        i.recv(&frame),
        Err(CoreError::HaltedBy(HaltCause::Table(FailureId::R02)))
    ));
    assert!(i.session.view().halted);
}

// ---------------------------------------------------------------------------
// Drops and halts in the look-ahead block of an ahead chain.
// ---------------------------------------------------------------------------

/// Puts `hot` back as the stored record, with `cold` unchanged, and reloads.
/// Used to make several held entries carry one tag, which no honest traffic
/// does.
fn commit_hot(x: &mut Side, hot: &[u8]) {
    let (_, cold) = x.raw();
    x.store
        .commit_session::<SeqEntropy>(0, hot, Some(&cold), None)
        .unwrap();
    x.reload();
}

/// Writes tag `to` over the tag `from` of one entry of a stored record.
fn set_tag(hot: &mut [u8], from: [u8; 4], to: [u8; 4]) {
    let at: Vec<usize> = (0..hot.len() - 3)
        .filter(|&n| hot[n..n + 4] == from)
        .collect();
    assert_eq!(at.len(), 1, "a tag that occurs once in the record");
    hot[at[0]..at[0] + 4].copy_from_slice(&to);
}

/// R7-27 (message candidates): table order is by (epoch, counter). The entry
/// of the lowest counter, kept in the skipped rows, is tried first even when
/// four entries of the live block carry the same tag; a live chain read before
/// the rows would use up the four trials.
#[test]
fn the_lowest_counter_is_tried_first_among_five_message_entries() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    let sent: Vec<Vec<u8>> = (0..33u8)
        .map(|n| r.send(&[n]).last().unwrap().clone())
        .collect();
    i.recv(&sent[32]).unwrap();
    let state = i.stored();
    assert_eq!(state.hot.skipped.len(), 32);
    let tag: [u8; 4] = sent[3][1..5].try_into().unwrap();
    let live: Vec<[u8; 4]> = state
        .hot
        .recv
        .tags()
        .iter()
        .filter(|(_, at)| at.ahead == 0)
        .map(|(tag, _)| *tag)
        .take(4)
        .collect();
    assert_eq!(live.len(), 4);
    let (mut hot, _) = i.raw();
    for old in live {
        set_tag(&mut hot, old, tag);
    }
    commit_hot(&mut i, &hot);
    let got = i.recv(&sent[3]).unwrap();
    assert_eq!(got.deliver.unwrap().as_bytes(), &[3u8]);
}

/// R7-27 (resync candidates): within one chain the lowest block is tried
/// first. The kept block k and a fresh block j share a tag (found by a
/// birthday search in the chain's own RSK), and three message entries carry
/// it too, so one resync trial is left and it must be k's.
#[test]
fn the_lowest_block_is_tried_first_among_resync_entries() {
    let mut i = Side::new(Role::I, 1);
    let (mut hot, _) = i.raw();
    let state = i.stored();
    let rsk = &state.hot.recv_rsk;
    let mut seen: HashMap<[u8; 4], u32> = HashMap::new();
    let mut pair = None;
    for block in 1..1u32 << 18 {
        let tag = resync_entry(rsk, block).tag();
        if let Some(k) = seen.insert(tag, block) {
            pair = Some((k, block, tag));
            break;
        }
    }
    let (k, j, tag) = pair.expect("two blocks of this RSK share a tag");
    // recv chain: epoch, b, BK, count, then (index, entry) times n, then RSK,
    // r, k (codec/hot.rs `put_recv`, `put_recv_resync`).
    let rsk_at = (0..hot.len())
        .find(|&n| hot[n..].starts_with(rsk.expose()))
        .unwrap();
    let per = |n: usize| {
        [1usize, 2]
            .into_iter()
            .find(|width| {
                let start = rsk_at.checked_sub(40 + width + n * 49);
                start.is_some_and(|at| {
                    hot[at..at + 8] == [0; 8]
                        && hot[at + 40..at + 40 + width]
                            .iter()
                            .fold(0usize, |a, b| a * 256 + usize::from(*b))
                            == n
                })
            })
            .map(|width| rsk_at - (40 + width + n * 49))
    };
    let n = state
        .hot
        .recv
        .tags()
        .iter()
        .filter(|(_, at)| at.ahead == 0)
        .count();
    let start = per(n).expect("the receive chain, epoch 0 and block 0");
    hot[start + 4..start + 8].copy_from_slice(&(j - 1).to_be_bytes());
    let r_at = rsk_at + 32;
    hot[r_at..r_at + 4].copy_from_slice(&k.to_be_bytes());
    hot[r_at + 4..r_at + 8].copy_from_slice(&k.to_be_bytes());
    let live: Vec<[u8; 4]> = state
        .hot
        .recv
        .tags()
        .iter()
        .filter(|(_, at)| at.ahead == 0)
        .map(|(tag, _)| *tag)
        .take(3)
        .collect();
    for old in live {
        set_tag(&mut hot, old, tag);
    }
    commit_hot(&mut i, &hot);
    let fields = ResyncFields {
        epoch: 0,
        block: k,
        ack_epoch: 0,
        ack_block: 0,
        capped: false,
    };
    let frame = seal_frame(resync_entry(rsk, k), &Plain::Resync(fields)).unwrap();
    let opened = i.recv(&frame);
    assert!(
        opened.is_ok(),
        "the kept block {k} opens before {j}: {opened:?}"
    );
}

/// §8 step 2, plan 1.9: the legacy send writes the cold record with a
/// proposal, as the hot record names it. A reboot after it loads, and the
/// session goes on in the epoch the proposal made.
#[cfg(feature = "test-hooks")]
#[test]
fn a_legacy_proposal_is_durable_in_both_records() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    let mut proposal = None;
    for n in 0..40u8 {
        let frame = i
            .session
            .send(&mut i.store, &[0x00, n], &mut i.audit, Some(&mut i.rng))
            .unwrap();
        if frame[0] == 0x02 {
            proposal = Some(frame);
            break;
        }
        let back = r.recv(&frame).unwrap().frames;
        i.take(&back);
    }
    let proposal = proposal.expect("the legacy send proposes");
    let state = i.stored();
    let ratchet = state.cold.ratchet.unwrap();
    assert!(ratchet.own.is_some());
    assert!(state.hot.proposed.is_some() || !roles_of(&i).is_empty());
    i.reload();
    assert_eq!(i.session.view().ratchet, Some(RatchetState::Proposing));
    r.recv(&proposal).unwrap();
    let answer = r.send(b"answer");
    i.take(&answer);
    assert_eq!(i.session.view().cs, 1);
}

#[cfg(feature = "test-hooks")]
fn roles_of(x: &Side) -> Vec<(ChainRole, u32)> {
    roles(&x.stored())
}

/// G12, R7-07: a late message of the retained epoch does not touch the resync
/// state of the current chain. The kept RESYNC of epoch 1 reopens after a
/// message of epoch 0 from a block at or above it.
#[test]
fn a_late_retained_message_keeps_the_kept_resync_of_the_current_chain() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    let sent: Vec<Vec<u8>> = (0..40u8)
        .map(|n| r.send(&[n]).last().unwrap().clone())
        .collect();
    for (n, frame) in sent.iter().enumerate() {
        if n != 36 {
            i.recv(frame).unwrap();
        }
    }
    let proposal = until_proposal(&mut i, &mut r);
    r.take(&proposal);
    let under_one = r.send(b"r1");
    i.take(&under_one);
    assert_eq!(roles(&i.stored()), [(ChainRole::Retained, 0)]);
    let boot = r.load().frames;
    assert_eq!(boot.len(), 1);
    i.recv(&boot[0]).unwrap();
    let kept = i.stored().hot.recv_resync.kept;
    assert_eq!(kept, 1);
    let late = i.recv(&sent[36]).unwrap();
    assert_eq!(late.deliver.unwrap().as_bytes(), &[36u8]);
    assert_eq!(i.stored().hot.recv_resync.kept, kept);
    i.recv(&boot[0]).unwrap();
}

/// Puts `state` in the store as it is, with nothing checked by the caller,
/// and loads the session from it through the decoder.
fn commit_state(x: &mut Side, state: &SessionState) {
    let (hot, cold) = codec::encode_state(state).unwrap();
    x.store
        .commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
        .unwrap();
    x.reload();
}

/// R9, §9.2 line 749: the sending chain becomes current only for the epoch
/// that was proposed. A record whose proposed chain names another epoch is
/// refused at the switch, and nothing changes; the proposed keys are not used
/// under an epoch they were not derived for.
#[test]
fn a_switch_to_an_epoch_that_was_not_proposed_is_refused() {
    let (mut i, mut r, proposal) = proposing_i();
    r.take(&proposal);
    let answer = r.send(b"answer");
    let mut state = i.stored();
    state.hot.proposed.as_mut().unwrap().epoch = 9;
    commit_state(&mut i, &state);
    let before = (i.encoded(), i.raw());
    let error = i.recv(answer.last().unwrap());
    assert!(
        matches!(error, Err(CoreError::Reject(FailureId::S02))),
        "{error:?}"
    );
    assert_eq!(before, (i.encoded(), i.raw()));
    assert_eq!(i.session.view().cs, 0);
}

/// R9, line 737: a second chain for an epoch that is already held is never
/// made. The record holds an ahead chain for c + 1 although the ratchet is in
/// Turn at c with no proposal; the next proposal is refused and undone.
#[test]
fn a_proposal_for_an_epoch_already_held_is_refused() {
    let (mut i, _r, _) = proposing_i();
    let mut state = i.stored();
    state.hot.proposed = None;
    let ratchet = state.cold.ratchet.as_mut().unwrap();
    ratchet.state = RatchetState::Turn;
    ratchet.own = None;
    commit_state(&mut i, &state);
    assert_eq!(i.session.view().ratchet, Some(RatchetState::Turn));
    let before = (i.encoded(), i.raw());
    // D-BOOT (owner's ruling 2026-11-30): the reload is a boot, so the send is refused
    // by K-09 first, writing nothing; S-02 cannot be acknowledged away, because the
    // boot's own statement is the proposal, and the poll that composes it is refused.
    let error = i.try_send(b"proposal", true);
    if cfg!(feature = "test-hooks") {
        // The legacy `Session::reload` is no boot: nothing is owed and S-02 answers.
        assert!(
            matches!(error, Err(CoreError::Reject(FailureId::S02))),
            "{error:?}"
        );
    } else {
        assert!(
            matches!(
                error,
                Err(CoreError::Capability(cairn_core::CapsFailure::K09))
            ),
            "{error:?}"
        );
        assert_eq!(before, (i.encoded(), i.raw()));
        let error = i.poll();
        assert!(
            matches!(error, Err(CoreError::Reject(FailureId::S02))),
            "{error:?}"
        );
    }
    assert_eq!(before, (i.encoded(), i.raw()));
    assert_eq!(roles(&i.stored()), [(ChainRole::Ahead, 1)]);
}

/// R7-07 (chains within cs-1 to cs+1, 64 frames): an advance by two epochs
/// keeps the chain between them. I sends a message under epoch 1 that is
/// late; R's first accepted frame after epoch 0 is I's under epoch 2, and the
/// late one still opens.
#[test]
fn an_advance_by_two_epochs_retains_the_chain_between() {
    let (mut i, mut r, proposal) = proposing_i();
    r.take(&proposal);
    let under_one = r.send(b"r1");
    assert!(!is_rk(&under_one));
    i.take(&under_one);
    assert_eq!(i.session.view().cs, 1);
    let late = i.send(b"late").last().unwrap().clone();
    i.queue_key(1, [0xB1; 32]);
    r.queue_key(1, [0xB1; 32]);
    let second = until_proposal_from(&mut r, &mut i);
    i.take(&second);
    assert_eq!(i.session.view().cs, 2);
    // D-BOOT (owner's ruling 2026-11-30): I was reloaded too; its first frame under 2 is its statement.
    let two = i.send_or_state(b"under two").last().unwrap().clone();
    assert_eq!(r.stored().hot.recv.epoch(), 0);
    r.recv(&two).unwrap();
    assert_eq!(r.stored().hot.recv.epoch(), 2);
    assert_eq!(roles(&r.stored()), [(ChainRole::Retained, 1)]);
    let opened = r.recv(&late).unwrap();
    assert_eq!(opened.deliver.unwrap().as_bytes(), b"late");
}

/// R's next send is its proposal; nothing else of it is delivered first.
fn until_proposal_from(r: &mut Side, i: &mut Side) -> Vec<Vec<u8>> {
    // D-BOOT (owner's ruling 2026-11-30): both sides were reloaded; R's first send
    // after the boot is its statement, which is the proposal when R holds the turn.
    let frames = r.send_or_state(b"two");
    if is_rk(&frames) {
        return frames;
    }
    i.take(&frames);
    let frames = r.send_or_state(b"two again");
    assert!(is_rk(&frames));
    frames
}

/// 1.5, G8: a refused acceptance puts back the RAM the switch reset. R owes
/// its boot RESYNC (it was loaded by `reload`); the proposal it accepts is
/// refused, so R is still in epoch 0 and its next poll owes the RESYNC.
#[cfg(feature = "test-hooks")]
#[test]
fn a_refused_acceptance_keeps_the_boot_resync_owed() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    for n in 0..4u8 {
        let frames = r.send(&[n]);
        i.take(&frames);
    }
    let proposal = until_proposal(&mut i, &mut r);
    r.reload();
    r.store.medium_mut().refuse_next = true;
    assert!(matches!(
        r.recv(proposal.last().unwrap()),
        Err(CoreError::Store(_))
    ));
    assert_eq!(r.session.view().cs, 0);
    let polled = r.poll().unwrap().frames;
    assert_eq!((polled.len(), polled[0][0]), (1, 0x05));
    i.recv(&polled[0]).unwrap();
    r.take(&proposal);
    assert_eq!(r.session.view().cs, 1);
}

/// R7-26 (i), §9.2 Halted: the legacy receive path stores the halt too. After
/// `reload`, and after `load`, the session is Halted, offers no tag and
/// refuses every frame and message.
#[cfg(feature = "test-hooks")]
#[test]
fn a_halt_on_the_legacy_receive_path_is_stored() {
    let (mut i, _r, _) = proposing_i();
    let entry = ahead_entry(&i, EntryRef { ahead: 0, index: 3 });
    let (_, x) = x25519::keygen(&mut CheckedEntropy::new(SeqEntropy(90))).unwrap();
    let frame = seal_frame(
        entry,
        &Plain::DataRk {
            ratchet_pk: x,
            absorb: true,
            body: b"\x00never".to_vec(), // R7-C8: a user message (0x00)
        },
    )
    .unwrap();
    let result = i
        .session
        .recv::<Flaky, SeqEntropy>(&mut i.store, &frame, &mut i.audit, None);
    assert!(result.is_err(), "{result:?}");
    assert!(i.stored().hot.counters.halted, "stored, not in RAM only");
    i.reload();
    assert!(i.session.view().halted && i.session.tags().is_empty());
    assert!(matches!(i.recv(&frame), Err(CoreError::Halted)));
    assert!(matches!(i.try_send(b"no", true), Err(CoreError::Halted)));
    let released = i.load();
    assert_eq!(released.notices, [Notice::HaltedAtLoad]);
    assert!(i.session.tags().is_empty());
}

/// R7-26 (i) and B5: a halting proposal in block 1 of the ahead chain is
/// Halted after `reload` and after `load`, contributes no tag, and its body is
/// never delivered, at every power-loss point of the consuming commit.
#[test]
fn a_halt_in_the_look_ahead_block_of_an_ahead_chain_is_durable() {
    let mut total = None;
    let mut fault = 0u64;
    let mut landed = (0, 0);
    loop {
        let torn = fault % 2 == 1;
        let at = fault / 2;
        if total.is_some_and(|n| at > n) {
            break;
        }
        fault += 1;
        let (mut i, _r, _) = proposing_i();
        let entry = ahead_entry(
            &i,
            EntryRef {
                ahead: 1,
                index: 31,
            },
        );
        let (_, x) = x25519::keygen(&mut CheckedEntropy::new(SeqEntropy(90))).unwrap();
        let frame = seal_frame(
            entry,
            &Plain::DataRk {
                ratchet_pk: x,
                absorb: true,
                body: b"\x00never".to_vec(), // R7-C8: a user message (0x00)
            },
        )
        .unwrap();
        let start = i.mutations();
        if total.is_none() {
            assert!(matches!(i.recv(&frame), Err(CoreError::HaltedBy(_))));
            total = Some(i.mutations() - start);
            let state = i.stored();
            assert!(state.hot.counters.halted);
            assert_eq!(roles(&state), [(ChainRole::Ahead, 1)]);
            assert_eq!(state.hot.recv.epoch(), 0);
            i.reload();
            assert!(i.session.view().halted && i.session.tags().is_empty());
            let released = i.load();
            assert_eq!(released.notices, [Notice::HaltedAtLoad]);
            assert!(released.frames.is_empty() && i.session.tags().is_empty());
            assert!(matches!(i.recv(&frame), Err(CoreError::Halted)));
            assert!(matches!(i.try_send(b"no", true), Err(CoreError::Halted)));
            fault = 0;
            continue;
        }
        i.store.medium_mut().inner.fail_at(start + at, torn);
        let result = i.recv(&frame);
        if at < total.unwrap() {
            // M-09, never a body, and nothing more until the boot.
            assert!(
                matches!(result, Err(CoreError::Reject(FailureId::M09))),
                "{result:?}"
            );
            assert!(matches!(i.recv(&frame), Err(CoreError::Halted)));
            assert!(matches!(i.try_send(b"no", true), Err(CoreError::Halted)));
        }
        i.load();
        if i.session.view().halted {
            landed.0 += 1;
            assert!(i.session.tags().is_empty());
        } else {
            landed.1 += 1;
            // Not landed: the entry is held and the second copy halts.
            assert!(matches!(i.recv(&frame), Err(CoreError::HaltedBy(_))));
        }
    }
    assert!(landed.0 > 0 && landed.1 > 0, "{landed:?}");
}

/// R7-08, B5: an authentic frame that does not parse (M-06) in block 1 of the
/// ahead chain consumes its entry and moves that chain's b, without making its
/// epoch current. After a reboot the chain still reads block 0 (skipped),
/// block 1 and block 2, the switch happens on the first accepted frame, and a
/// replay is M-03.
#[test]
fn a_drop_in_the_look_ahead_block_of_an_ahead_chain_keeps_the_chain_usable() {
    let (mut i, mut r, proposal) = proposing_i();
    let entry = ahead_entry(&i, EntryRef { ahead: 1, index: 0 });
    let frame = seal_frame(entry, &Plain::Data { body: Vec::new() }).unwrap();
    assert!(matches!(
        i.recv(&frame),
        Err(CoreError::Reject(FailureId::M06))
    ));
    let state = i.stored();
    assert_eq!(state.hot.recv.epoch(), 0);
    assert_eq!(roles(&state), [(ChainRole::Ahead, 1)]);
    assert_eq!(state.hot.others[0].chain.current_block(), 1);
    assert_eq!(state.hot.skipped.len(), 32);
    assert_eq!(state.hot.counters.retention, {
        // A drop is not an accepted frame.
        let (j, _, _) = proposing_i();
        j.stored().hot.counters.retention
    });
    assert_eq!(i.session.view().ratchet, Some(RatchetState::Proposing));
    i.load();
    assert!(matches!(
        i.recv(&frame),
        Err(CoreError::Reject(FailureId::M03))
    ));
    r.take(&proposal);
    let first = r.send(b"skipped entry (0, 0)");
    let out = i.recv(first.last().unwrap()).unwrap();
    assert_eq!(out.deliver.unwrap().as_bytes(), b"skipped entry (0, 0)");
    assert_eq!(i.session.view().cs, 1);
    let state = i.stored();
    assert_eq!(state.hot.recv.epoch(), 1);
    assert_eq!(state.hot.recv.current_block(), 1);
    assert!(matches!(
        i.recv(first.last().unwrap()),
        Err(CoreError::Reject(FailureId::M03))
    ));
    let next = r.send(b"(0, 1)");
    i.take(&next);
}

/// R7-08 (ii): a RESYNC-typed frame under a message entry of the ahead chain
/// (M-05) consumes the entry only; nothing switches.
#[test]
fn a_source_mismatch_under_an_ahead_chain_does_not_switch() {
    let (mut i, _r, _) = proposing_i();
    let entry = ahead_entry(&i, EntryRef { ahead: 0, index: 5 });
    let fields = ResyncFields {
        epoch: 1,
        block: 1,
        ack_epoch: 0,
        ack_block: 0,
        capped: true,
    };
    let frame = seal_frame(entry, &Plain::Resync(fields)).unwrap();
    assert!(matches!(
        i.recv(&frame),
        Err(CoreError::Reject(FailureId::M05))
    ));
    let state = i.stored();
    assert_eq!(state.hot.recv.epoch(), 0);
    assert_eq!(i.session.view().ratchet, Some(RatchetState::Proposing));
    // A message-typed frame under a resync entry of the ahead chain: M-05, r.
    let rsk = state.hot.others[0].resync.as_ref().unwrap();
    let frame = seal_frame(
        resync_entry(&rsk.1, 9),
        &Plain::Data {
            body: b"x".to_vec(),
        },
    )
    .unwrap();
    assert!(matches!(
        i.recv(&frame),
        Err(CoreError::Reject(FailureId::M05))
    ));
    let state = i.stored();
    assert_eq!(state.hot.others[0].resync.as_ref().unwrap().0.opened, 9);
    assert_eq!(state.hot.recv_resync.opened, 0);
    assert_eq!(i.session.view().ratchet, Some(RatchetState::Proposing));
}

// ---------------------------------------------------------------------------
// Ten steps: cold programs and erasure points.
// ---------------------------------------------------------------------------

/// Plan 1.1, §8 line 627, line 721, line 723, line 757: over ten steps, three
/// of which absorb a key, the cold record is programmed by the proposal, the
/// acceptance and the switch only, once each; after each of those commits the
/// superseded secrets are in neither stored plaintext.
#[test]
fn ten_steps_write_the_cold_record_thirty_times_and_erase_what_they_replace() {
    let (mut i, mut r) = (Side::new(Role::I, 1), Side::new(Role::R, 2));
    let start = (i.log_len(), r.log_len());
    let mut events = 0;
    let mut absorbed = 0u32;
    for step in 1..=10u32 {
        let expect_key = [1, 2, 6].contains(&step);
        if expect_key {
            let at = (i.log_len(), r.log_len());
            let key = [0xA1 + absorbed as u8; 32];
            // D-BOOT (owner's ruling 2026-11-30): a reload is a boot, and the boot's
            // statement is owed until acknowledged. The proposer reloads here; the
            // acceptor reloads just before it accepts, so each side's first frame
            // after the boot is its statement (the proposal, for the proposer).
            if step % 2 == 1 {
                i.queue_key(u64::from(absorbed + 1), key);
            } else {
                r.queue_key(u64::from(absorbed + 1), key);
            }
            // The fixture's own cold writes.
            events += i.cold_programs(at.0) + r.cold_programs(at.1);
        }
        let (p, q) = match step % 2 {
            1 => (&mut i, &mut r),
            _ => (&mut r, &mut i),
        };
        // Ordinary traffic writes no cold record; the proposal writes one.
        let mut proposal = None;
        for n in 0..40u8 {
            let before = (p.raw(), p.stored(), p.log_len());
            let frames = p.send_or_state(&[step as u8, n, 1]);
            if is_rk(&frames) {
                assert_eq!(p.cold_programs(before.2), 1, "step {step}: the proposal");
                let (hot, cold) = p.raw();
                let old = before.1.cold.ratchet.as_ref().unwrap();
                assert!(contains(&before.0 .1, old.rk.expose()));
                assert!(!contains(&hot, old.rk.expose()) && !contains(&cold, old.rk.expose()));
                let popped = before.1.cold.queue.len() - p.stored().cold.queue.len();
                let key = [0xA1 + absorbed as u8; 32];
                assert_eq!(popped, usize::from(expect_key), "step {step}");
                assert_eq!(contains(&before.0 .1, &key), expect_key, "step {step}");
                assert!(!contains(&hot, &key) && !contains(&cold, &key));
                proposal = Some((frames, popped));
                break;
            }
            assert_eq!(p.cold_programs(before.2), 0, "step {step}: DATA sent");
            let at = q.log_len();
            let back = q.take(&frames);
            assert_eq!(q.cold_programs(at), 0, "step {step}: DATA received");
            p.take(&back);
        }
        let (frames, popped) = proposal.unwrap_or_else(|| panic!("step {step}: no proposal"));
        events += 1;
        // A repeat writes none; the acceptance writes one.
        let at = p.log_len();
        // D-BOOT (owner's ruling 2026-11-30): after a boot the repeat is the statement's
        // resend 60 s later (a poll), the gate being shut until the peer answers.
        p.ms += 60_000;
        let repeat = p.send_or_state(&[step as u8, 99]);
        assert!(is_rk(&repeat));
        assert_eq!(p.cold_programs(at), 0, "step {step}: the repeat");
        let at_q = q.log_len();
        if expect_key {
            let key = [0xA1 + absorbed as u8; 32];
            q.queue_key(u64::from(absorbed + 1), key);
            events += q.cold_programs(at_q);
        }
        let (before, at) = ((q.raw(), q.stored()), q.log_len());
        let old = before.1.cold.ratchet.as_ref().unwrap();
        let own = old.own.as_ref().unwrap();
        assert!(contains(&before.0 .1, own.x.expose()));
        q.take(&frames);
        assert_eq!(q.cold_programs(at), 1, "step {step}: the acceptance");
        events += 1;
        let (hot, cold) = q.raw();
        for (secret, what) in [
            (old.rk.expose(), "RK_c"),
            (own.x.expose(), "x_c"),
            (before.1.hot.send_rsk.expose(), "the old sending RSK"),
        ] {
            assert!(
                !contains(&hot, secret) && !contains(&cold, secret),
                "{what}"
            );
        }
        if popped == 1 {
            let key = [0xA1 + absorbed as u8; 32];
            assert!(contains(&before.0 .1, &key) && !contains(&cold, &key));
            absorbed += 1;
        }
        let at = q.log_len();
        q.take(&repeat);
        assert_eq!(q.cold_programs(at), 0, "step {step}: the repeat received");
        // The first frame under the new epoch switches the proposer.
        let answer = q.send_or_state(&[step as u8, 50]);
        let (before, at) = (p.stored(), p.log_len());
        p.take(&answer);
        assert_eq!(p.cold_programs(at), 1, "step {step}: the switch");
        events += 1;
        let (hot, cold) = p.raw();
        for (secret, what) in [
            (before.hot.send_rsk.expose(), "the old sending RSK"),
            (before.hot.recv_rsk.expose(), "the retained chain's RSK"),
        ] {
            assert!(
                !contains(&hot, secret) && !contains(&cold, secret),
                "{what}"
            );
        }
        // x_(c+1) is kept until the proposal for c+2 (line 757).
        assert!(p.stored().cold.ratchet.unwrap().own.is_some());
        let under = p.send(&[step as u8, 51]);
        let before = q.stored();
        q.take(&under);
        let (hot, _) = q.raw();
        assert!(!contains(&hot, before.hot.recv_rsk.expose()));
        settle(&mut i, &mut r);
        assert_eq!((i.session.view().cs, r.session.view().cs), (step, step));
    }
    assert_eq!(absorbed, 3);
    let programs = i.cold_programs(start.0) + r.cold_programs(start.1);
    assert_eq!(programs, events);
}

// ---------------------------------------------------------------------------
// A seeded conversation.
// ---------------------------------------------------------------------------

struct Walk(u64);

impl Walk {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// What the stored state must satisfy after every commit (R7-07, lines 586 and
/// 590, line 687), and secrets that left it.
fn check_state(x: &Side, gone: &mut HashSet<[u8; 32]>, prev: &mut Option<SessionState>, at: &str) {
    let (hot, cold) = x.raw();
    let state = codec::decode_state(&hot, &cold).unwrap_or_else(|e| panic!("{at}: {e:?}"));
    let again = codec::encode_state(&state).unwrap();
    assert_eq!(
        (again.0.as_slice(), again.1.as_slice()),
        (&hot[..], &cold[..])
    );
    let ratchet = state.cold.ratchet.as_ref().unwrap();
    let mut epochs: Vec<u32> = roles(&state).iter().map(|(_, e)| *e).collect();
    epochs.push(state.hot.recv.epoch());
    let unique: HashSet<u32> = epochs.iter().copied().collect();
    assert_eq!(unique.len(), epochs.len(), "{at}: one chain per epoch");
    for e in &epochs {
        assert!(ratchet.cs.abs_diff(*e) <= 1, "{at}: {epochs:?}");
    }
    let mut kept = state.hot.skipped.len();
    for (role, e) in roles(&state) {
        match role {
            ChainRole::Retained => assert_eq!(e + 1, state.hot.recv.epoch(), "{at}"),
            ChainRole::Ahead => assert!(e > state.hot.recv.epoch(), "{at}"),
        }
    }
    for other in &state.hot.others {
        if other.role == ChainRole::Retained {
            let tags = other.chain.tags();
            kept += tags.iter().filter(|(_, at)| at.ahead == 0).count();
            assert!(state.hot.counters.retention < 64, "{at}");
        }
    }
    assert!(kept <= 64, "{at}: {kept} skipped and retained entries");
    for (_, epoch, _) in state.hot.skipped.tags() {
        assert!(unique.contains(&epoch), "{at}: a row of no held epoch");
    }
    if let Some(old) = prev.as_ref() {
        let was = old.cold.ratchet.as_ref().unwrap();
        if was.rk.expose() != ratchet.rk.expose() {
            gone.insert(*was.rk.expose());
        }
        if let (Some(x), None) = (&was.own, &ratchet.own) {
            gone.insert(*x.x.expose());
        }
        if old.hot.send.position().0 != state.hot.send.position().0 {
            gone.insert(*old.hot.send_rsk.expose());
        }
        if old.hot.recv.epoch() != state.hot.recv.epoch() {
            gone.insert(*old.hot.recv_rsk.expose());
        }
        assert!(was.cs <= ratchet.cs, "{at}: cs went back");
    }
    for secret in gone.iter() {
        assert!(
            !contains(&hot, secret) && !contains(&cold, secret),
            "{at}: an erased secret is stored"
        );
    }
    *prev = Some(state);
}

#[derive(Default)]
struct Books {
    /// Entry digest of every released seal, with its frame's digest.
    seals: HashMap<[u8; 32], [u8; 32]>,
    sent: [HashSet<Vec<u8>>; 2],
    delivered: [HashSet<Vec<u8>>; 2],
    steps: u32,
    faults: u32,
    refused: u32,
    rng_failed: u32,
}

impl Books {
    fn released(&mut self, side: &mut Side, released: &Released, at: &str) {
        let events = std::mem::take(&mut side.audit.0);
        let out: HashSet<[u8; 32]> = released.frames.iter().map(|f| sha256(&[f])).collect();
        let mut sealed = HashSet::new();
        for event in events {
            if let AuditEvent::Sealed {
                entry_digest,
                frame_digest,
                ..
            } = event
            {
                assert!(out.contains(&frame_digest), "{at}: sealed, not released");
                sealed.insert(frame_digest);
                let first = self.seals.insert(entry_digest, frame_digest);
                assert!(
                    first.is_none_or(|f| f == frame_digest),
                    "{at}: one entry sealed two frames"
                );
            }
        }
        for frame in &released.frames {
            assert!(
                frame[0] == 0x05 || sealed.contains(&sha256(&[frame])),
                "{at}: a released message frame that was not sealed in this call"
            );
        }
    }
}

/// One run; returns the books and the two final classical epochs.
/// D-BOOT: the records a K-03 refusal must leave, from the records before it:
/// the same state with exactly one entry taken, the one the refused frame
/// used (an entry `before` holds and `after` does not: in the current receive
/// chain, another receive chain or the skipped keys).
fn k03_expected(
    before: &(Vec<u8>, Vec<u8>),
    after: &(Vec<u8>, Vec<u8>),
    at: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mut state = codec::decode_state(&before.0, &before.1).unwrap();
    let now = codec::decode_state(&after.0, &after.1).unwrap();
    assert_eq!(state.hot.others.len(), now.hot.others.len(), "{at}");
    let mut gone = 0;
    for (tag, at_ref) in state.hot.recv.tags() {
        if !now.hot.recv.tags().contains(&(tag, at_ref)) {
            gone += 1;
            state.hot.recv.take(at_ref, &mut state.hot.skipped).unwrap();
        }
    }
    for i in 0..state.hot.others.len() {
        for (tag, at_ref) in state.hot.others[i].chain.tags() {
            if !now.hot.others[i].chain.tags().contains(&(tag, at_ref)) {
                gone += 1;
                let skipped = &mut state.hot.skipped;
                state.hot.others[i].chain.take(at_ref, skipped).unwrap();
            }
        }
    }
    let kept = now.hot.skipped.tags();
    for (tag, epoch, counter) in state.hot.skipped.tags() {
        if !kept.contains(&(tag, epoch, counter)) {
            gone += 1;
            assert!(state.hot.skipped.take(epoch, counter), "{at}");
        }
    }
    assert_eq!(
        gone, 1,
        "{at}: K-03 consumes exactly the refused frame's entry"
    );
    let (hot, cold) = codec::encode_state(&state).unwrap();
    (hot.to_vec(), cold.to_vec())
}

fn conversation(seed: u64, moves: u32) -> (Books, u32) {
    let mut w = Walk(seed);
    let mut s = [
        Side::new(Role::I, u128::from(seed) * 2 + 1),
        Side::new(Role::R, u128::from(seed) * 2 + 2),
    ];
    let mut net: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()]; // frames towards side k
    let mut gone = [HashSet::new(), HashSet::new()];
    let mut prev = [None, None];
    let mut books = Books::default();
    let mut next_key = 1u64;
    let mut body_no = 0u32;
    for n in 0..moves {
        let k = w.below(2) as usize;
        let peer = 1 - k;
        s[k].ms += w.below(40_000);
        let action = w.below(100);
        let at = format!("seed {seed} move {n} side {k} action {action}");
        // A fault armed for this call.
        let fault = w.below(100);
        let before = s[k].encoded();
        let mutations = s[k].mutations();
        if fault < 4 {
            let torn = w.chance(50);
            let depth = w.below(5);
            s[k].store
                .medium_mut()
                .inner
                .fail_at(mutations + depth, torn);
        } else if fault < 8 {
            s[k].store.medium_mut().refuse_next = true;
        }
        let result = match action {
            0..=44 => {
                body_no += 1;
                let body = format!("{k}:{body_no}").into_bytes();
                let with_rng = !w.chance(10);
                let result = s[k].try_send(&body, with_rng);
                if let Ok(released) = &result {
                    if !released.frames.is_empty() {
                        books.sent[k].insert(body);
                    }
                    if released
                        .notices
                        .contains(&Notice::ShowError(ShowError::RatchetRngFailed))
                    {
                        assert!(!with_rng, "{at}");
                        books.rng_failed += 1;
                    }
                }
                result
            }
            45..=89 if !net[k].is_empty() => {
                let at_index = match w.chance(75) {
                    true => 0,
                    false => w.below(net[k].len() as u64) as usize,
                };
                let frame = match w.chance(88) {
                    true => net[k].remove(at_index),
                    false => net[k][at_index].clone(),
                };
                let result = s[k].recv(&frame);
                if let Ok(released) = &result {
                    if let Some(body) = &released.deliver {
                        let body = body.as_bytes().to_vec();
                        assert!(books.sent[peer].contains(&body), "{at}: not sent");
                        assert!(books.delivered[k].insert(body), "{at}: delivered twice");
                    }
                }
                result
            }
            90..=92 => {
                if !net[k].is_empty() {
                    let lost = w.below(net[k].len() as u64) as usize;
                    net[k].remove(lost);
                }
                Ok(Released::default())
            }
            93..=94 => s[k].poll(),
            95 => {
                net[k].clear();
                Ok(Released::default())
            }
            96..=97 => {
                s[k].audit.0.clear();
                let released = s[k].load();
                net[peer].extend(released.frames.clone());
                books.released(&mut s[k], &released, &at);
                settle_pair(&mut s);
                check_state(&s[k], &mut gone[k], &mut prev[k], &at);
                continue;
            }
            98 => {
                let room = s.iter().all(|x| x.stored().cold.queue.len() < 2);
                let idle = s.iter().all(|x| x.store.poisoned().is_none());
                if room && idle {
                    for (j, x) in s.iter_mut().enumerate() {
                        x.store.medium_mut().inner.fail_at(u64::MAX, false);
                        x.store.medium_mut().refuse_next = false;
                        let booted = x.queue_key(next_key, sha256(&[&next_key.to_be_bytes()]));
                        books.released(x, &booted, &at);
                        net[1 - j].extend(booted.frames);
                    }
                    settle_pair(&mut s);
                    for (j, x) in s.iter().enumerate() {
                        check_state(x, &mut gone[j], &mut prev[j], &at);
                    }
                    next_key += 1;
                }
                Ok(Released::default())
            }
            _ => Ok(Released::default()),
        };
        s[k].store.medium_mut().refuse_next = false;
        let poisoned = s[k].store.poisoned().is_some();
        match result {
            Ok(released) => {
                books.released(&mut s[k], &released, &at);
                net[peer].extend(released.frames);
                if !poisoned && s[k].mutations() > mutations && action != 98 {
                    assert_eq!(s[k].encoded(), s[k].raw(), "{at}: RAM and store");
                    check_state(&s[k], &mut gone[k], &mut prev[k], &at);
                }
            }
            Err(error) => {
                s[k].audit
                    .0
                    .retain(|e| matches!(e, AuditEvent::Sealed { .. }));
                assert!(
                    s[k].audit.0.is_empty(),
                    "{at}: sealed event of a failed call"
                );
                // D-BOOT (owner's ruling 2026-11-30): statements now flow, and a statement
                // the receiver refuses (K-03: an older one) is dropped with its entry
                // consumed in a commit, by design (draft 7.8.5: the commit that dropped a
                // frame as a row). Exactly that changes: one skipped key, the frame's, is
                // gone; every other byte of both records is as before, and RAM and store
                // agree. Every other error changes nothing.
                if matches!(error, CoreError::Capability(cairn_core::CapsFailure::K03)) {
                    assert_eq!(s[k].encoded(), s[k].raw(), "{at}: RAM and store");
                    assert_eq!(
                        k03_expected(&before, &s[k].encoded(), &at),
                        s[k].encoded(),
                        "{at}: K-03 changed more than its consumed key"
                    );
                } else {
                    assert_eq!(before, s[k].encoded(), "{at}: {error:?} changed the state");
                }
                match error {
                    CoreError::Reject(FailureId::M03 | FailureId::M04) => {}
                    CoreError::Reject(FailureId::M08 | FailureId::M09) => {
                        assert!(poisoned, "{at}");
                        books.faults += 1;
                    }
                    CoreError::Store(_) => books.refused += 1,
                    CoreError::Capped => {}
                    // D-BOOT (owner's ruling 2026-11-30): a send after a reboot is refused
                    // until the peer acknowledges the boot's statement; the refusal changed
                    // nothing (asserted above) and the polls carry the statements.
                    CoreError::Capability(
                        cairn_core::CapsFailure::K09 | cairn_core::CapsFailure::K03,
                    ) => {}
                    other => panic!("{at}: {other:?}"),
                }
            }
        }
        s[k].audit.0.clear();
        if poisoned || s[k].store.medium().inner.mutations() > mutations && fault < 4 {
            let released = s[k].load();
            net[peer].extend(released.frames.clone());
            books.released(&mut s[k], &released, &at);
            settle_pair(&mut s);
            check_state(&s[k], &mut gone[k], &mut prev[k], &at);
        } else {
            s[k].store.medium_mut().inner.fail_at(u64::MAX, false);
        }
        while net[k].len() > 60 {
            net[k].remove(0);
        }
    }
    // Lossless from here: the session must still live in both directions.
    for q in &mut net {
        q.clear();
    }
    let mut last = [false, false];
    for n in 0..400u32 {
        for k in 0..2 {
            s[k].ms += 120_000;
            let body = format!("{k}:end {n}").into_bytes();
            let mut frames = match s[k].try_send(&body, true) {
                Ok(released) => {
                    books.released(&mut s[k], &released, "end");
                    released.frames
                }
                Err(CoreError::Capped) => s[k].poll().unwrap().frames,
                // D-BOOT (owner's ruling 2026-11-30): the statement of a boot goes out by
                // poll until the peer's answer reopens the gate.
                Err(CoreError::Capability(cairn_core::CapsFailure::K09)) => {
                    settle_pair(&mut s);
                    let released = s[k].try_send(&body, true).unwrap();
                    books.released(&mut s[k], &released, "end");
                    released.frames
                }
                Err(other) => panic!("seed {seed} end {n}: {other:?}"),
            };
            last[k] = false;
            let mut to = 1 - k;
            while !frames.is_empty() {
                let mut back = Vec::new();
                for frame in &frames {
                    match s[to].recv(frame) {
                        Ok(released) => {
                            if let Some(b) = &released.deliver {
                                assert!(books.delivered[to].insert(b.as_bytes().to_vec()));
                                last[k] |= to == 1 - k && b.as_bytes() == body;
                            }
                            back.extend(released.frames);
                        }
                        Err(CoreError::Reject(FailureId::M03)) => {}
                        Err(other) => panic!("seed {seed} end {n}: {other:?}"),
                    }
                }
                frames = back;
                to = 1 - to;
            }
            s[k].audit.0.clear();
            s[1 - k].audit.0.clear();
        }
    }
    assert!(
        last[0] && last[1],
        "seed {seed}: a direction is dead: {last:?}"
    );
    let cs = [s[0].session.view().cs, s[1].session.view().cs];
    assert!(cs[0].abs_diff(cs[1]) <= 1, "seed {seed}: {cs:?}");
    books.steps = cs[0].min(cs[1]);
    (books, cs[0])
}

/// R5, R9, M2, R3 over seeded conversations: no entry seals two frames, no
/// body is delivered twice or from nowhere, nothing honest halts, an error
/// changes nothing, RAM and store agree after every commit, the held chains
/// and skipped rows keep R7-07 and line 586, erased secrets stay erased, and
/// both directions live when the loss stops.
#[test]
fn seeded_conversations_keep_every_session_rule() {
    let (mut steps, mut faults, mut refused, mut rng_failed, mut bodies) = (0, 0, 0, 0, 0);
    for seed in 0..24u64 {
        // D-BOOT (owner's ruling 2026-11-30): 2000 moves instead of 700, as sends after a
        // reboot are refused until its statement is acknowledged; the floors are unchanged.
        let (books, _) = conversation(0xC41B_0000 + seed, 2000);
        steps += books.steps;
        faults += books.faults;
        refused += books.refused;
        rng_failed += books.rng_failed;
        bodies += books.delivered[0].len() + books.delivered[1].len();
    }
    println!("steps {steps} faults {faults} refused {refused} rng {rng_failed} bodies {bodies}");
    assert!(steps >= 24 * 4, "{steps}");
    assert!(faults >= 100 && refused >= 100, "{faults} {refused}");
    assert!(rng_failed >= 10, "{rng_failed}");
}

/// The fixture reads what a frame is only through its type byte; make sure the
/// helper that opens one agrees, so `is_rk` is not vacuous.
#[test]
fn the_proposal_the_fixture_sees_opens_as_a_proposal() {
    let (_i, mut r, proposal) = proposing_i();
    let state = r.stored();
    let tag: [u8; 4] = proposal.last().unwrap()[1..5].try_into().unwrap();
    let (_, at) = *state.hot.recv.tags().iter().find(|t| t.0 == tag).unwrap();
    let entry = state.hot.recv.peek(at).unwrap();
    let (_, ty, bytes) = open_frame(&[entry], proposal.last().unwrap()).unwrap();
    let plain = Plain::parse(ty, &bytes).unwrap();
    assert!(matches!(plain, Plain::DataRk { absorb: false, .. }));
    r.take(&proposal);
}
