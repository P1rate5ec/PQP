//! S1-REST, the items left on 2026-12-19: the committed delete list (commit
//! point M8, draft `docs/spec-drafts/v0.4/internet-slice.md` 4.6 step 6, 7.4,
//! 7.5), withdrawal (M4, 6.3 "Withdrawal", S1D-13) and the forced rotation
//! with its bound (Q-05, Q-10, 6.3 "Forced rotation", S1D-11, S1D-18).
//! AI-written, no human review. Experimental.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::layer::{
    Mailbox, MbxError, Put, QueueState, Wait, FORCED_ROTATIONS_MAX, FORCED_ROTATION_INTERVAL_S,
    RELAY_LOSES_QUEUES_SHOWN,
};
use cairn_mailbox::wire;
use cairn_mailbox::{Transport, TransportError};
use cairn_relay::{Change, InProcessLink, SharedRelay, Store};
use common::*;
use std::sync::{Arc, Mutex};

const DAY: u32 = 86_400;
const T0: u32 = 1_800_000_000;
const OP_DELETE: u8 = 0x04;

struct Side {
    mbx: Mailbox,
    region: MemRegion,
}

fn side(session: u32) -> Side {
    let mut region = MemRegion::default();
    let mbx = Mailbox::create(session, [session as u8; 32], [0xEE; 32], &mut region).unwrap();
    Side { mbx, region }
}

fn shared() -> SharedRelay {
    Arc::new(Mutex::new(relay()))
}

fn rotate(b: &mut Side, link: &mut InProcessLink, d: &mut Draws, now: u32) {
    b.mbx
        .begin_rotation(&mut b.region, d, &queue_config(256, 14 * DAY, 30 * DAY))
        .unwrap();
    b.mbx.create_queue(&mut b.region, link, now).unwrap();
}

fn tell(from: &Side, to: &mut Side) {
    to.mbx
        .accept_control(&mut to.region, &from.mbx.control_message())
        .unwrap();
}

fn reboot(s: &mut Side, session: u32, now: u32) {
    let bytes = s.region.durable.clone().unwrap();
    s.mbx = Mailbox::boot(session, &bytes, now).unwrap();
}

fn held(relay: &SharedRelay) -> usize {
    relay
        .lock()
        .unwrap()
        .store()
        .queues()
        .iter()
        .map(|q| q.cells.len())
        .sum()
}

fn last_queue(relay: &SharedRelay) -> [u8; 16] {
    relay
        .lock()
        .unwrap()
        .store()
        .queues()
        .last()
        .unwrap()
        .recv_id
}

fn erase_at_relay(relay: &SharedRelay, recv_id: [u8; 16]) {
    relay
        .lock()
        .unwrap()
        .store_mut()
        .commit(vec![Change::DestroyQueue { recv_id }])
        .unwrap();
}

fn deletes_sent(link: &InProcessLink) -> usize {
    link.requests()
        .iter()
        .filter(|r| r.first() == Some(&OP_DELETE))
        .count()
}

/// A, B paired over the mailbox: B has a `Live` queue that A knows.
fn pair(relay: &SharedRelay) -> (Side, Side, InProcessLink, Draws) {
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, T0);
    tell(&b, &mut a);
    tell(&a, &mut b);
    (a, b, link, d)
}

/// The relay erases the queue just before the client's first DELETE reaches
/// it, so that DELETE is answered NOQUEUE.
struct EraseBeforeDelete<'a> {
    inner: &'a mut InProcessLink,
    relay: SharedRelay,
    recv_id: [u8; 16],
    armed: bool,
}

impl Transport for EraseBeforeDelete<'_> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        if self.armed && request.first() == Some(&OP_DELETE) {
            self.armed = false;
            erase_at_relay(&self.relay, self.recv_id);
        }
        self.inner.exchange(request)
    }
}

// ------------------------------------------------------------------ M8

/// Draft 4.6 step 6 and 7.5 M8: the page's delete list is committed before
/// DELETE is sent. A power loss right after that commit landed: the DELETE
/// was never sent, the cells are still held, and the next boot sends the
/// committed list as DELETE before anything else. Nothing is delivered twice.
#[test]
fn m8_a_power_loss_after_the_list_landed_deletes_at_the_next_boot() {
    let relay = shared();
    let (mut a, mut b, mut link, _d) = pair(&relay);
    for n in 0..2 {
        assert_eq!(
            a.mbx.put(&mut link, &msg_frame(n), T0).unwrap(),
            Put::Stored { dup: false }
        );
    }
    let mut core = ModelCore::new(8);
    let sent_before = deletes_sent(&link);
    // The first commit of this poll is M8 (no Q-07 rise, no state change).
    b.region.cut = Some((b.region.attempts, true));
    assert_eq!(
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, T0 + 10)
            .err(),
        Some(MbxError::PowerLost)
    );
    assert_eq!(core.delivered, vec![0, 1]);
    assert_eq!(deletes_sent(&link), sent_before, "no DELETE before M8");
    assert_eq!(held(&relay), 2);
    reboot(&mut b, 2, T0 + 20);
    assert_eq!(b.mbx.pending_delete_len(), 2, "the list is in the region");
    let fetches_before = link.requests().len();
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 30)
        .unwrap();
    assert_eq!(
        link.requests()[fetches_before].first(),
        Some(&OP_DELETE),
        "the committed list is sent before anything else"
    );
    assert_eq!(held(&relay), 0, "the committed list was deleted");
    assert_eq!(core.delivered, vec![0, 1], "nothing delivered twice");
}

/// A power loss before the M8 write landed: no DELETE, nothing in the list;
/// the cells stay (the residue of draft 4.6) and are never offered as new.
#[test]
fn m8_a_power_loss_before_the_list_landed_keeps_the_cells() {
    let relay = shared();
    let (mut a, mut b, mut link, _d) = pair(&relay);
    a.mbx.put(&mut link, &msg_frame(0), T0).unwrap();
    let mut core = ModelCore::new(8);
    let sent_before = deletes_sent(&link);
    b.region.cut = Some((b.region.attempts, false));
    assert_eq!(
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, T0 + 10)
            .err(),
        Some(MbxError::PowerLost)
    );
    assert_eq!(deletes_sent(&link), sent_before);
    reboot(&mut b, 2, T0 + 20);
    assert_eq!(b.mbx.pending_delete_len(), 0);
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 30)
        .unwrap();
    assert_eq!(core.delivered, vec![0]);
    assert_eq!(held(&relay), 1, "kept: its frame is NoTag from now on");
}

/// A refused M8 commit sends no DELETE, changes nothing in the region, and
/// the poll reports the store error.
#[test]
fn m8_a_refused_commit_sends_no_delete() {
    let relay = shared();
    let (mut a, mut b, mut link, _d) = pair(&relay);
    a.mbx.put(&mut link, &msg_frame(0), T0).unwrap();
    let mut core = ModelCore::new(8);
    let sent_before = deletes_sent(&link);
    let durable_before = b.region.durable.clone();
    b.region.fail_next = true;
    assert_eq!(
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, T0 + 10)
            .err(),
        Some(MbxError::Store)
    );
    assert_eq!(deletes_sent(&link), sent_before);
    assert_eq!(b.region.durable, durable_before);
    assert_eq!(held(&relay), 1);
}

/// The list survives a reboot whole, and a normal cycle replaces it (it is
/// cleared at the next M8, draft 4.6 step 6).
#[test]
fn m8_each_page_commits_its_list_replacing_the_previous_one() {
    let relay = shared();
    let (mut a, mut b, mut link, _d) = pair(&relay);
    let mut core = ModelCore::new(8);
    for n in 0..3 {
        a.mbx.put(&mut link, &msg_frame(n), T0).unwrap();
    }
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 10)
        .unwrap();
    assert_eq!(b.mbx.pending_delete_len(), 3);
    a.mbx.put(&mut link, &msg_frame(3), T0 + 20).unwrap();
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 30)
        .unwrap();
    assert_eq!(b.mbx.pending_delete_len(), 1, "replaced, not appended");
    reboot(&mut b, 2, T0 + 40);
    assert_eq!(b.mbx.pending_delete_len(), 1);
    assert_eq!(core.delivered, vec![0, 1, 2, 3]);
    assert_eq!(held(&relay), 0);
}

// ---------------------------------------------------------- withdrawal

/// Draft 6.3 "Withdrawal" and 7.5 M4: one commit holds the own state NONE at
/// generation + 1, owed, and the `Live` queue `Overlap`; then the queue is
/// closed and destroyed as in steps 4 to 6 once the peer acknowledges.
#[test]
fn withdrawal_states_none_and_closes_the_queue() {
    let relay = shared();
    let (mut a, mut b, mut link, _d) = pair(&relay);
    let gen = b.mbx.own_generation();
    let commits = b.region.attempts;
    b.mbx.withdraw(&mut b.region, T0 + 10).unwrap();
    assert_eq!(b.region.attempts, commits + 1, "one commit (M4)");
    assert_eq!(b.mbx.own_generation(), gen + 1);
    assert!(b.mbx.own_state_is_none());
    assert!(b.mbx.owed());
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Overlap]);
    // A reboot reads one state for the generation.
    reboot(&mut b, 2, T0 + 20);
    assert!(b.mbx.own_state_is_none());
    assert_eq!(b.mbx.own_generation(), gen + 1);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Overlap]);
    // The peer learns NONE and puts nothing.
    tell(&b, &mut a);
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0 + 30).unwrap(),
        Put::Wait(Wait::NoDescriptor)
    );
    // Its acknowledgement lets B close, drain and destroy the queue.
    tell(&a, &mut b);
    let mut core = ModelCore::new(8);
    for t in 0..3 {
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, T0 + 40 + t)
            .unwrap();
    }
    assert!(b.mbx.queue_states().is_empty());
    assert!(relay.lock().unwrap().store().queues().is_empty());
}

/// A power loss at M4: either the old state with its `Live` queue, or the
/// whole withdrawal; never one generation read as two states.
#[test]
fn withdrawal_is_one_commit_under_a_power_loss() {
    for lands in [false, true] {
        let relay = shared();
        let (_a, mut b, _link, _d) = pair(&relay);
        let gen = b.mbx.own_generation();
        b.region.cut = Some((b.region.attempts, lands));
        assert_eq!(
            b.mbx.withdraw(&mut b.region, T0 + 10).err(),
            Some(MbxError::PowerLost)
        );
        reboot(&mut b, 2, T0 + 20);
        if lands {
            assert!(b.mbx.own_state_is_none());
            assert_eq!(b.mbx.own_generation(), gen + 1);
            assert_eq!(b.mbx.queue_states(), vec![QueueState::Overlap]);
        } else {
            assert!(!b.mbx.own_state_is_none());
            assert_eq!(b.mbx.own_generation(), gen);
            assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
        }
    }
}

/// Proposed ruling (fail closed): a withdrawal waits while a queue is
/// `Creating`, whose CREATED would otherwise state a DESCRIPTOR again; and a
/// withdrawal with nothing to withdraw commits nothing.
#[test]
fn withdrawal_waits_while_a_queue_is_creating_and_is_idle_when_none() {
    let mut b = side(2);
    let mut d = draws(1);
    let commits = b.region.attempts;
    b.mbx.withdraw(&mut b.region, T0).unwrap();
    assert_eq!(b.region.attempts, commits, "nothing to withdraw");
    assert_eq!(b.mbx.own_generation(), 1);
    b.mbx
        .begin_rotation(
            &mut b.region,
            &mut d,
            &queue_config(256, 14 * DAY, 30 * DAY),
        )
        .unwrap();
    let commits = b.region.attempts;
    assert_eq!(
        b.mbx.withdraw(&mut b.region, T0).err(),
        Some(MbxError::WithdrawalWaits)
    );
    assert_eq!(b.region.attempts, commits);
}

// ------------------------------------------------------- forced rotation

/// Draft 6.3 "Forced rotation" and Q-05: NOQUEUE on the FETCH of the `Live`
/// queue; in one commit (M1) the gone queue is removed and the new one is
/// `Creating`; CREATED then states the new DESCRIPTOR and mail flows again.
#[test]
fn a_gone_live_queue_is_replaced_by_a_forced_rotation() {
    let relay = shared();
    let (mut a, mut b, mut link, mut d) = pair(&relay);
    let gen = b.mbx.own_generation();
    erase_at_relay(&relay, last_queue(&relay));
    let mut core = ModelCore::new(8);
    assert!(b
        .mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 10)
        .is_err());
    assert!(b.mbx.live_queue_gone());
    let commits = b.region.attempts;
    b.mbx
        .force_rotation(
            &mut b.region,
            &mut d,
            &queue_config(256, 14 * DAY, 30 * DAY),
            T0 + 20,
        )
        .unwrap();
    assert_eq!(b.region.attempts, commits + 1, "one commit (M1)");
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Creating]);
    assert_eq!(b.mbx.own_generation(), gen, "unchanged until M2");
    assert!(!b.mbx.live_queue_gone());
    // A reboot reads the same: the gone queue's secrets are not in the region.
    reboot(&mut b, 2, T0 + 30);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Creating]);
    b.mbx
        .create_queue(&mut b.region, &mut link, T0 + 40)
        .unwrap();
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    assert_eq!(b.mbx.own_generation(), gen + 1);
    tell(&b, &mut a);
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0 + 50).unwrap(),
        Put::Stored { dup: false }
    );
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 60)
        .unwrap();
    assert_eq!(core.delivered, vec![0]);
}

/// Q-05 also covers NOQUEUE on DELETE of the `Live` queue.
#[test]
fn a_noqueue_on_delete_of_the_live_queue_marks_it_gone() {
    let relay = shared();
    let (mut a, mut b, mut link, _d) = pair(&relay);
    a.mbx.put(&mut link, &msg_frame(0), T0).unwrap();
    let mut core = ModelCore::new(8);
    let recv_id = last_queue(&relay);
    let mut t = EraseBeforeDelete {
        inner: &mut link,
        relay: relay.clone(),
        recv_id,
        armed: true,
    };
    assert!(b
        .mbx
        .poll(&mut b.region, &mut t, &mut core, T0 + 10)
        .is_err());
    assert_eq!(core.delivered, vec![0]);
    assert!(b.mbx.live_queue_gone());
}

/// Without a `Live` queue that answered NOQUEUE in this boot, no forced
/// rotation: nothing drawn or committed.
#[test]
fn no_forced_rotation_without_a_gone_queue() {
    let relay = shared();
    let (_a, mut b, _link, mut d) = pair(&relay);
    let commits = b.region.attempts;
    assert_eq!(
        b.mbx
            .force_rotation(
                &mut b.region,
                &mut d,
                &queue_config(256, 14 * DAY, 30 * DAY),
                T0
            )
            .err(),
        Some(MbxError::NoGoneQueue)
    );
    assert_eq!(b.region.attempts, commits);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
}

/// One forced rotation per session per hour; three in a row on one relay with
/// no successful FETCH between them stop queue creation there (Q-10) until
/// the user acts.
#[test]
fn forced_rotations_are_bounded() {
    let relay = shared();
    let (_a, mut b, mut link, mut d) = pair(&relay);
    let cfg = queue_config(256, 14 * DAY, 30 * DAY);
    let mut core = ModelCore::new(8);
    let mut now = T0;
    for i in 0..u32::from(FORCED_ROTATIONS_MAX) {
        erase_at_relay(&relay, last_queue(&relay));
        now += 10;
        assert!(b
            .mbx
            .poll(&mut b.region, &mut link, &mut core, now)
            .is_err());
        assert!(b.mbx.live_queue_gone());
        if i > 0 {
            let commits = b.region.attempts;
            assert_eq!(
                b.mbx.force_rotation(&mut b.region, &mut d, &cfg, now).err(),
                Some(MbxError::ForcedRotationWaits),
                "within the hour"
            );
            assert_eq!(b.region.attempts, commits);
            now += FORCED_ROTATION_INTERVAL_S;
        }
        b.mbx
            .force_rotation(&mut b.region, &mut d, &cfg, now)
            .unwrap();
        b.mbx.create_queue(&mut b.region, &mut link, now).unwrap();
    }
    // The fourth: refused, shown, nothing changed.
    erase_at_relay(&relay, last_queue(&relay));
    now += FORCED_ROTATION_INTERVAL_S;
    assert!(b
        .mbx
        .poll(&mut b.region, &mut link, &mut core, now)
        .is_err());
    let commits = b.region.attempts;
    let e = b.mbx.force_rotation(&mut b.region, &mut d, &cfg, now).err();
    assert_eq!(e, Some(MbxError::RelayLosesQueues));
    assert_eq!(e.unwrap().shown(), Some(RELAY_LOSES_QUEUES_SHOWN));
    assert_eq!(b.region.attempts, commits);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    // The user acts: creation on that relay is allowed again.
    b.mbx.user_allows_relay(&cfg.relay_key_hash);
    b.mbx
        .force_rotation(&mut b.region, &mut d, &cfg, now)
        .unwrap();
    b.mbx.create_queue(&mut b.region, &mut link, now).unwrap();
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
}

/// A successful FETCH on the relay between forced rotations resets the run.
#[test]
fn a_successful_fetch_resets_the_forced_rotation_run() {
    let relay = shared();
    let (_a, mut b, mut link, mut d) = pair(&relay);
    let cfg = queue_config(256, 14 * DAY, 30 * DAY);
    let mut core = ModelCore::new(8);
    let mut now = T0;
    for _ in 0..u32::from(FORCED_ROTATIONS_MAX) + 2 {
        erase_at_relay(&relay, last_queue(&relay));
        now += FORCED_ROTATION_INTERVAL_S;
        assert!(b
            .mbx
            .poll(&mut b.region, &mut link, &mut core, now)
            .is_err());
        b.mbx
            .force_rotation(&mut b.region, &mut d, &cfg, now)
            .unwrap();
        b.mbx.create_queue(&mut b.region, &mut link, now).unwrap();
        // A successful FETCH of the new queue.
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, now + 1)
            .unwrap();
    }
}

/// While creation on a relay is stopped (Q-10), a planned rotation on it is
/// refused too.
#[test]
fn a_stopped_relay_refuses_a_planned_rotation_too() {
    let relay = shared();
    let (_a, mut b, mut link, mut d) = pair(&relay);
    let cfg = queue_config(256, 14 * DAY, 30 * DAY);
    let mut core = ModelCore::new(8);
    let mut now = T0;
    for _ in 0..FORCED_ROTATIONS_MAX {
        erase_at_relay(&relay, last_queue(&relay));
        now += FORCED_ROTATION_INTERVAL_S;
        assert!(b
            .mbx
            .poll(&mut b.region, &mut link, &mut core, now)
            .is_err());
        b.mbx
            .force_rotation(&mut b.region, &mut d, &cfg, now)
            .unwrap();
        b.mbx.create_queue(&mut b.region, &mut link, now).unwrap();
    }
    assert_eq!(
        b.mbx.begin_rotation(&mut b.region, &mut d, &cfg).err(),
        Some(MbxError::RelayLosesQueues)
    );
}

/// A power loss at the forced rotation's M1: either the gone queue still
/// stands (and is found gone again), or it is removed and the new one is
/// `Creating`; never both, never neither.
#[test]
fn a_forced_rotation_is_one_commit_under_a_power_loss() {
    for lands in [false, true] {
        let relay = shared();
        let (_a, mut b, mut link, mut d) = pair(&relay);
        erase_at_relay(&relay, last_queue(&relay));
        let mut core = ModelCore::new(8);
        assert!(b.mbx.poll(&mut b.region, &mut link, &mut core, T0).is_err());
        b.region.cut = Some((b.region.attempts, lands));
        assert_eq!(
            b.mbx
                .force_rotation(
                    &mut b.region,
                    &mut d,
                    &queue_config(256, 14 * DAY, 30 * DAY),
                    T0
                )
                .err(),
            Some(MbxError::PowerLost)
        );
        reboot(&mut b, 2, T0 + 10);
        let want = if lands {
            vec![QueueState::Creating]
        } else {
            vec![QueueState::Live]
        };
        assert_eq!(b.mbx.queue_states(), want);
    }
}

/// A committed delete list naming the gone queue is dropped with it in the
/// forced rotation's commit (it can never be sent).
#[test]
fn a_forced_rotation_drops_the_gone_queues_delete_list() {
    let relay = shared();
    let (mut a, mut b, mut link, mut d) = pair(&relay);
    a.mbx.put(&mut link, &msg_frame(0), T0).unwrap();
    let mut core = ModelCore::new(8);
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 1)
        .unwrap();
    assert_eq!(b.mbx.pending_delete_len(), 1);
    erase_at_relay(&relay, last_queue(&relay));
    assert!(b
        .mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 2)
        .is_err());
    b.mbx
        .force_rotation(
            &mut b.region,
            &mut d,
            &queue_config(256, 14 * DAY, 30 * DAY),
            T0 + 3,
        )
        .unwrap();
    assert_eq!(b.mbx.pending_delete_len(), 0);
    reboot(&mut b, 2, T0 + 4);
    assert_eq!(b.mbx.pending_delete_len(), 0);
}

#[test]
fn constants_are_the_drafts() {
    // Draft 6.3: "at most one forced rotation per session per hour", "after
    // three in a row"; Q-10's text.
    assert_eq!(FORCED_ROTATION_INTERVAL_S, 3_600);
    assert_eq!(FORCED_ROTATIONS_MAX, 3);
    assert_eq!(
        RELAY_LOSES_QUEUES_SHOWN,
        "the mailbox at this relay keeps losing queues"
    );
    assert_eq!(wire::MAX_PAGE, 16);
}
