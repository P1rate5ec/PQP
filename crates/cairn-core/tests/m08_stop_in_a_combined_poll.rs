//! RED: a store that stops during a tick whose poll also released a RESYNC is
//! not shown (spec §13 M-08: "Do not transmit; show error"; the CTO's ruling
//! of 2026-11-30 to treat the swallowed stop as a defect until a test says
//! otherwise). `Session::poll` returns `Ok` with the RESYNC and drops the
//! statement's commit error.
//!
//! The scenario: I's hello RESYNC is refused at install with nothing written,
//! so the first tick's poll releases the hello and then I's statement; the
//! power is cut at a mutation inside the statement's commit.
#![forbid(unsafe_code)]

mod node_support;

use std::cell::Cell;
use std::rc::Rc;

use cairn_core::node::{InstallStatus, Node, Output, Status};
use cairn_core::Role;
use cairn_store::mem::MemMedium;
use cairn_store::{Medium, MediumError, RecordSlot, SlotAddr, KEY_SLOT_LEN};
use node_support::{config, fp, frames, medium, seed, statuses, SeqEntropy};

/// The RESYNC frame type (§7.1).
const RESYNC: u8 = 0x05;

/// `MemMedium` that refuses key-slot programs after `skip` of them: a commit
/// then fails with nothing written and the store still running (1.4a). As in
/// `m7_review.rs`.
struct Flaky {
    inner: MemMedium,
    skip: Rc<Cell<Option<u32>>>,
}

impl Flaky {
    fn refused(&self) -> bool {
        match self.skip.get() {
            None => false,
            Some(0) => true,
            Some(n) => {
                self.skip.set(Some(n - 1));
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

type FN = Node<Flaky, SeqEntropy>;

/// I with a Paired session whose hello was refused with nothing written: the
/// hello is still due, and so is I's first statement.
fn owing_both() -> FN {
    let skip = Rc::new(Cell::new(None));
    let flaky = Flaky {
        inner: medium(),
        skip: skip.clone(),
    };
    let mut node = FN::boot(flaky, SeqEntropy { next: 1 }, config()).unwrap().0;
    // Creation programs the hot slot and the table's; the hello's is next.
    skip.set(Some(2));
    let out = node
        .install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    assert!(frames(&out).is_empty(), "premise: the hello was refused");
    skip.set(None);
    node
}

fn store_errors(out: &[Output]) -> usize {
    statuses(out)
        .iter()
        .filter(|(peer, status)| *peer == Some(fp(2)) && *status == Status::StoreError)
        .count()
}

/// The mutations of the whole tick when nothing fails.
fn mutations_of_the_tick() -> u64 {
    let mut node = owing_both();
    let before = node.medium().inner.mutations();
    let out = node.tick(1_000);
    let sent = frames(&out);
    assert_eq!(sent.len(), 2, "premise: the RESYNC, then the statement");
    assert_eq!(sent[0][0], RESYNC, "premise");
    assert_eq!(store_errors(&out), 0, "premise: a clean tick shows nothing");
    node.medium().inner.mutations() - before
}

/// Every cut that leaves the tick with the RESYNC alone stopped the store in
/// the statement's commit. That tick releases the RESYNC and shows
/// `StoreError` once. On later ticks no new data frame leaves, and a send is
/// refused.
///
/// Fails today: the tick releases the RESYNC and shows nothing.
#[test]
fn a_stop_in_the_statements_commit_is_shown_by_that_tick() {
    let total = mutations_of_the_tick();
    let mut cases = 0;
    for n in 0..total {
        for torn in [false, true] {
            let what = format!("mutation {n}, torn {torn}");
            let mut node = owing_both();
            let at = node.medium().inner.mutations() + n;
            node.medium_mut().inner.fail_at(at, torn);
            let out = node.tick(1_000);
            let sent = frames(&out);
            if sent.len() != 1 {
                continue; // the cut was not in the statement's commit
            }
            cases += 1;
            assert_eq!(sent[0][0], RESYNC, "{what}: the committed RESYNC leaves");
            assert_eq!(
                store_errors(&out),
                1,
                "{what}: the stop is shown by the tick that stopped the store: {:?}",
                statuses(&out)
            );
            for now in [2_000, 100_000] {
                let later = node.tick(now);
                assert!(
                    frames(&later).iter().all(|frame| frame[0] == RESYNC),
                    "{what}: no data frame from a stopped store"
                );
            }
            assert!(
                node.send(&fp(2), b"after the stop").is_err(),
                "{what}: a send on a stopped store is refused"
            );
        }
    }
    assert!(
        cases > 0,
        "premise: some cut falls in the statement's commit"
    );
}

// ------------------------------------------- the promotion retried by a tick

/// R holds a Pending session whose promotion's table commit was refused with
/// nothing written when I's first frame was accepted (shown then). The next
/// call that retries it is `tick` (node/carrier.rs, `poll_row`).
fn promotion_owed() -> (FN, Rc<Cell<Option<u32>>>) {
    let skip = Rc::new(Cell::new(None));
    let flaky = Flaky {
        inner: medium(),
        skip: skip.clone(),
    };
    let mut r = FN::boot(flaky, SeqEntropy { next: 1_000 }, config())
        .unwrap()
        .0;
    let (mut i, _) = node_support::boot(medium(), 1);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    let first = frames(&i.tick(0));
    assert_eq!(first.len(), 1, "premise: I's statement");
    // The receipt's commit goes through; the table's is refused.
    skip.set(Some(1));
    let out = r.on_carrier(&first[0]);
    let shown = statuses(&out);
    assert!(
        shown.contains(&(Some(fp(1)), Status::StoreError)),
        "premise: {out:?}"
    );
    assert!(
        !shown.contains(&(Some(fp(1)), Status::Paired)),
        "premise: {out:?}"
    );
    (r, skip)
}

/// The power is cut at the first mutation of the tick's retry of the table
/// commit, so that tick stops the store. It shows `StoreError`.
///
/// Fails today: `poll_row` returns on `finish_promotion(..).is_err()` and
/// shows nothing.
#[test]
fn a_stop_in_the_promotion_a_tick_retries_is_shown_by_that_tick() {
    for torn in [false, true] {
        let (mut r, skip) = promotion_owed();
        skip.set(None);
        let at = r.medium().inner.mutations();
        r.medium_mut().inner.fail_at(at, torn);
        let out = r.tick(1_000);
        assert!(frames(&out).is_empty(), "torn {torn}: {out:?}");
        assert!(
            !statuses(&out).contains(&(Some(fp(1)), Status::Paired)),
            "torn {torn}: premise, the retry failed: {out:?}"
        );
        let shown = statuses(&out);
        // Premise of "stopped": nothing is refused any more, and still no
        // later tick promotes.
        let later = r.tick(2_000);
        assert!(
            !statuses(&later).contains(&(Some(fp(1)), Status::Paired)),
            "torn {torn}: premise, the store stopped: {later:?}"
        );
        assert!(
            shown.contains(&(Some(fp(1)), Status::StoreError)),
            "torn {torn}: the stop is shown by the tick that stopped the store: {shown:?}"
        );
    }
}

// Not pinned, an open question: a retry in a tick that is again REFUSED with
// nothing written is silent today. It was already shown by the call that
// accepted the frame, and "shown once" is what the refusal tests elsewhere pin,
// so no test here asks for a second `StoreError`.
//
// Plan, not a test: the same arm with a SUPERSEDING promotion (a Paired row and
// a new Pending row of one peer, `Store::supersede`, node/rows.rs) needs the
// re-pairing set-up of `inb_discard_owed_list.rs` (its refused superseding
// promotion), then the same `fail_at` before the tick.
