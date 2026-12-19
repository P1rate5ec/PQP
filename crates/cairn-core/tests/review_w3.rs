//! M5-WIRE review finding W-3 (`stages/03_verify/output/2026-12-02-m5wire-review.md`):
//! (a) a rekey commit the store refuses with nothing written (1.4a: no
//! power loss, the store goes on) leaves RAM equal to the store, at T1, T2,
//! T6, the T4 receipt and the T4 ACK emission, and no message entry ever
//! seals two different frames; (b) a halt reached through `on_frame` (B-02,
//! B-04) stores a Halted C1a record, whose secrets the decoder requires to
//! be zero. These kill the review's mutants H7 and R2.
//!
//! AI-written (Claude, review-fixes round of 2026-12-19), no human review.
//! B-06 through `on_frame` is not covered here: no public call seals a
//! 34-byte ACK under a chosen entry. It takes the same halt branch
//! (`session/receive.rs`, "halt_cause") as B-02 and B-04.
#![forbid(unsafe_code)]

mod caps_support;

use std::collections::HashMap;

use cairn_chunk::Chunker;
use cairn_core::rekey::{object_id, Fail, Kind, Phase};
use cairn_core::session::SessionState;
use cairn_core::{
    codec, seal_frame, CoreError, FailureId, FullSeed, HaltCause, NoAudit, Plain, Released, Role,
    Session, MESHTASTIC,
};
use cairn_primitives::{x25519, CheckedEntropy, Entropy, PrimError, SecretBytes};
use cairn_store::mem::MemMedium;
use cairn_store::{Medium, MediumError, RecordSlot, SlotAddr, Store, KEY_SLOT_LEN};

struct SeqEntropy {
    next: u128,
}

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.next += 1;
        let bytes = self.next.to_le_bytes();
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = bytes[i % 16] ^ (i as u8).wrapping_mul(31);
        }
        Ok(())
    }
}

/// `MemMedium` that refuses one key-slot program, the one after `skip` more
/// have succeeded: that commit fails with nothing written and the store goes
/// on (1.4a), as in `m7_slice_review.rs`.
struct Flaky {
    inner: MemMedium,
    skip: Option<u32>,
    fired: bool,
}

impl Flaky {
    fn refused(&mut self) -> bool {
        match self.skip {
            None => false,
            Some(0) => {
                self.skip = None;
                self.fired = true;
                true
            }
            Some(n) => {
                self.skip = Some(n - 1);
                false
            }
        }
    }
}

impl Medium for Flaky {
    fn key_slots(&self) -> Result<Vec<(SlotAddr, [u8; KEY_SLOT_LEN])>, MediumError> {
        self.inner.key_slots()
    }
    fn write_key_slot(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if self.refused() {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner.write_key_slot(bytes, not_in)
    }
    fn write_key_slot_avoiding(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in: Option<SlotAddr>,
        prefer_not: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if self.refused() {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner
            .write_key_slot_avoiding(bytes, not_in, prefer_not)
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

struct Side {
    store: Store<Flaky>,
    session: Session,
    rng: CheckedEntropy<SeqEntropy>,
}

impl Side {
    fn new(role: Role) -> Self {
        let start = match role {
            Role::I => 1,
            Role::R => 7_000,
        };
        let mut rng = CheckedEntropy::new(SeqEntropy { next: start });
        let (x0, x0_public) =
            x25519::keygen(&mut CheckedEntropy::new(SeqEntropy { next: 50 })).unwrap();
        let medium = Flaky {
            inner: MemMedium::new(8, 16),
            skip: None,
            fired: false,
        };
        let mut store = Store::format_keeping(medium, &mut rng).unwrap();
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
        let session =
            caps_support::exchanged::<_, SeqEntropy>(&mut store, 0, MESHTASTIC, &mut NoAudit)
                .unwrap();
        Side {
            store,
            session,
            rng,
        }
    }

    fn poll(&mut self, now_ms: u64) -> Result<Released, CoreError> {
        self.session
            .poll(&mut self.store, now_ms, &mut NoAudit, Some(&mut self.rng))
    }

    fn recv(&mut self, frame: &[u8]) -> Result<Released, CoreError> {
        self.session
            .on_frame(&mut self.store, frame, 0, &mut NoAudit, Some(&mut self.rng))
    }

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

    fn rekey(&self) -> (Phase, u64) {
        self.session.view().braid.expect("rekey")
    }

    /// Arms a refusal of the key-slot program after `skip` more.
    fn arm(&mut self, skip: u32) {
        let medium = self.store.medium_mut();
        medium.skip = Some(skip);
        medium.fired = false;
    }

    /// Disarms; whether the refusal fired.
    fn disarm(&mut self) -> bool {
        let medium = self.store.medium_mut();
        medium.skip = None;
        core::mem::take(&mut medium.fired)
    }
}

/// What a refusal interrupted: the side, its phase before the call, the
/// phase after, and whether the call was a poll.
type Hit = (usize, Phase, Phase, bool);

/// Where a run refuses a commit: the side, its phase before the call,
/// whether the call is a poll, which commit of the call (0 is the first),
/// and whether only the first such call is refused.
type Target = (usize, Phase, bool, u32, bool);

struct Run {
    sides: [Side; 2],
    seen: HashMap<[u8; 4], Vec<u8>>,
    hits: Vec<Hit>,
    target: Target,
}

impl Run {
    fn note(&mut self, from: usize, frames: &[Vec<u8>]) {
        for frame in frames {
            let tag: [u8; 4] = frame[1..5].try_into().unwrap();
            if let Some(old) = self.seen.insert(tag, frame.clone()) {
                assert_eq!(&old, frame, "side {from}: one tag, two frames");
            }
        }
    }

    /// One call at side `s`, with a commit refused when it is the target;
    /// then (when the refusal fired) the same call again, as the next tick
    /// or a radio duplicate would be. RAM equals the store after each.
    fn call(&mut self, s: usize, now: u64, frame: Option<&[u8]>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let before = self.sides[s].rekey().0;
        let (side, phase, poll, skip, once) = self.target;
        let aimed = side == s && phase == before && poll == frame.is_none();
        if aimed && !(once && !self.hits.is_empty()) {
            self.sides[s].arm(skip);
        }
        for attempt in 0..2 {
            let side = &mut self.sides[s];
            let result = match frame {
                Some(frame) => side.recv(frame),
                None => side.poll(now),
            };
            let fired = side.disarm();
            assert_eq!(
                side.encoded(),
                side.raw(),
                "side {s} {before:?} attempt {attempt} fired {fired}: RAM equals the store"
            );
            assert!(!side.session.view().halted);
            let after = side.rekey().0;
            if let Ok(released) = result {
                self.note(s, &released.frames);
                out.extend(released.frames);
            }
            if !fired {
                break;
            }
            self.hits.push((s, before, after, frame.is_none()));
        }
        out
    }

    /// One epoch with commits refused at `target`, to both sides at epoch 2.
    /// Returns what the refusals interrupted.
    fn epoch(target: Target) -> Vec<Hit> {
        let mut run = Run {
            sides: [Side::new(Role::I), Side::new(Role::R)],
            seen: HashMap::new(),
            hits: Vec::new(),
            target,
        };
        run.sides[0].session.request_healing();
        let mut now = 10_000u64;
        for _ in 0..400 {
            if run.sides.iter().all(|side| side.rekey().1 >= 2) {
                break;
            }
            now += 1_000;
            let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
            for s in 0..2 {
                let frames = run.call(s, now, None);
                queue.extend(frames.into_iter().map(|f| (s, f)));
            }
            while !queue.is_empty() {
                let (from, frame) = queue.remove(0);
                let frames = run.call(1 - from, now, Some(&frame));
                queue.extend(frames.into_iter().map(|f| (1 - from, f)));
            }
        }
        assert_eq!(run.sides[0].rekey(), (Phase::AwaitEk, 2), "{target:?}");
        assert_eq!(run.sides[1].rekey(), (Phase::Idle, 2), "{target:?}");
        run.hits
    }
}

/// H7: a refused commit (not a power loss) at the first poll's RESYNC, at
/// T1, at T2 after T1 in one poll, at a later EK chunk, at T6, at a receipt on each side, and at the
/// T4 ACK emission after its receipt. RAM equals the store after every call
/// (asserted in `Run::call`), the epoch still completes, and no tag seals
/// two frames. The reassembler is RAM, so a refused receipt costs the chunks
/// pushed so far; that is why a receipt is refused once, not every time.
#[test]
fn w3_a_refused_rekey_commit_leaves_ram_equal_to_the_store() {
    use Phase::{AwaitEk, CtReceiving, EkReceived, EkSending, Idle};
    let cases: [(Target, Hit); 8] = [
        // The first poll commits a RESYNC, then T1, then T2 with chunk 0.
        ((0, Idle, true, 0, true), (0, Idle, Idle, true)), // the RESYNC
        ((0, Idle, true, 1, true), (0, Idle, Idle, true)), // T1
        ((0, Idle, true, 2, true), (0, Idle, EkSending, true)), // T2 after T1
        (
            (0, EkSending, true, 0, true),
            (0, EkSending, EkSending, true),
        ),
        (
            (1, EkReceived, true, 0, true),
            (1, EkReceived, EkReceived, true),
        ), // T6
        ((1, AwaitEk, false, 0, true), (1, AwaitEk, AwaitEk, false)),
        (
            (0, CtReceiving, false, 0, true),
            (0, CtReceiving, CtReceiving, false),
        ),
        // The second commit of a receipt in CtReceiving is the T4 ACK's.
        (
            (0, CtReceiving, false, 1, false),
            (0, CtReceiving, AwaitEk, false),
        ),
    ];
    for (target, want) in cases {
        let hits = Run::epoch(target);
        assert!(hits.contains(&want), "{target:?}: {hits:?}");
    }
}

/// I's (or R's) next message entries, as a forger who holds them would use
/// them.
fn next_entries(side: &Side, n: usize) -> Vec<cairn_core::Entry> {
    let mut stored = side.stored();
    (0..n)
        .map(|_| stored.hot.send.next_entry().unwrap().0)
        .collect()
}

/// The chunks of `object` under `id`, each sealed as an authentic CHUNK of
/// `from`, fed to `to`. Returns the last result.
fn feed_object(from: &Side, to: &mut Side, id: u16, object: &[u8]) -> Result<Released, CoreError> {
    let mut chunker = Chunker::new(id, object, 206).unwrap();
    let k = chunker.k();
    let entries = next_entries(from, usize::from(k));
    let mut last = Ok(Released::default());
    for (index, entry) in (0..k).zip(entries) {
        let plain = Plain::Chunk {
            chunk: chunker.chunk_at(index).unwrap(),
        };
        last = to.recv(&seal_frame(entry, &plain).unwrap());
        if last.is_err() {
            break;
        }
    }
    last
}

/// The halt is in both stored records: the hot flag, and a Halted C1a
/// record (the decoder accepts a Halted record only when every byte after
/// the halt id is zero: A, the queue, conf and the body).
fn assert_halt_stored(side: &Side, fail: Fail) {
    assert!(side.session.view().halted);
    let stored = side.stored();
    assert!(stored.hot.counters.halted, "the hot record says so");
    let record = stored.cold.braid.as_ref().expect("rekey");
    assert_eq!(record.phase(), Phase::Halted(fail));
    assert_eq!(record.queued(), None);
    let bytes = record.encode();
    assert!(bytes[12..].iter().all(|&b| b == 0), "nothing after halt_id");
    assert_eq!(side.encoded(), side.raw(), "RAM equals the store");
}

/// R2: B-02 through `on_frame` (an EK object whose MAC is wrong).
#[test]
fn w3_a_b02_halt_by_a_frame_stores_the_halted_rekey_record() {
    let i = Side::new(Role::I);
    let mut r = Side::new(Role::R);
    // 1184 bytes of an encapsulation key and a zero tag (lengths as
    // `m5_wire::w2_malformed_chunks_and_acks_deliver_nothing`: 1216).
    let object = vec![0x5a; 1216];
    let result = feed_object(&i, &mut r, object_id(1, Kind::Ek), &object);
    assert!(
        matches!(
            result,
            Err(CoreError::HaltedBy(HaltCause::Table(FailureId::B02)))
        ),
        "{result:?}"
    );
    assert_halt_stored(&r, Fail::B02);
}

/// R2: B-04 through `on_frame` (a CT object whose MAC is wrong).
#[test]
fn w3_a_b04_halt_by_a_frame_stores_the_halted_rekey_record() {
    let mut i = Side::new(Role::I);
    let r = Side::new(Role::R);
    i.session.request_healing();
    i.poll(10_000).unwrap();
    assert_eq!(i.rekey(), (Phase::EkSending, 1));
    // 1088 bytes of ciphertext and a zero tag: 1120.
    let object = vec![0x5a; 1120];
    let result = feed_object(&r, &mut i, object_id(1, Kind::Ct), &object);
    assert!(
        matches!(
            result,
            Err(CoreError::HaltedBy(HaltCause::Table(FailureId::B04)))
        ),
        "{result:?}"
    );
    assert_halt_stored(&i, Fail::B04);
}
