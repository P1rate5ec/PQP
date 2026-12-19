//! S1-REST: the mailbox layer of one session: mailbox state and generations
//! (draft `docs/spec-drafts/v0.4/internet-slice.md` 2.3), queue creation (4.1),
//! rotation with a bounded overlap (6.3), the sender's rule, expiry (4.5, 6.2)
//! and the retention report (Q-07). AI-written, no human review. Experimental.
#![forbid(unsafe_code)]

mod common;

use cairn_mailbox::control::{self, ControlMessage, Descriptor, MailboxState};
use cairn_mailbox::layer::{
    Mailbox, MbxError, Put, QueueFailure, QueueState, Wait, OVERLAP_BOUND_S,
};
use cairn_primitives::SecretBytes;
use cairn_relay::{Change, InProcessLink, SharedRelay, Store};
use common::*;
use std::sync::{Arc, Mutex};

const DAY: u32 = 86_400;
const T0: u32 = 1_800_000_000;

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

/// B creates (or rotates to) a queue on the relay.
fn rotate(b: &mut Side, link: &mut InProcessLink, d: &mut Draws, lifetime_s: u32, now: u32) {
    b.mbx
        .begin_rotation(&mut b.region, d, &queue_config(256, 14 * DAY, lifetime_s))
        .unwrap();
    b.mbx.create_queue(&mut b.region, link, now).unwrap();
}

/// `to` accepts `from`'s current control message.
fn tell(from: &Side, to: &mut Side) -> Result<cairn_mailbox::layer::Accepted, MbxError> {
    to.mbx
        .accept_control(&mut to.region, &from.mbx.control_message())
}

fn reboot(s: &mut Side, session: u32, now: u32) {
    let bytes = s.region.durable.clone().unwrap();
    s.mbx = Mailbox::boot(session, &bytes, now).unwrap();
}

#[test]
fn a_new_session_states_none_at_generation_one() {
    let a = side(1);
    assert_eq!(a.mbx.own_generation(), 1);
    assert!(a.mbx.owed());
    let msg = control::parse(&a.mbx.control_message()).unwrap();
    assert_eq!(msg.generation, 1);
    assert!(msg.wants_ack);
    assert!(matches!(msg.state, MailboxState::None));
    assert_eq!((msg.ack_generation, msg.ack_digest), (0, [0; 8]));
    assert!(a.region.durable.is_some(), "creation is committed");
}

#[test]
fn the_first_queue_is_announced_used_and_acknowledged() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    assert_eq!(b.mbx.own_generation(), 2);
    // Before A knows a descriptor, it puts nothing.
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Wait(Wait::NoDescriptor)
    );
    tell(&b, &mut a).unwrap();
    assert_eq!(a.mbx.peer_generation(), 2);
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Stored { dup: false }
    );
    let mut core = ModelCore::new(4);
    b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    assert_eq!(core.delivered, vec![0]);
    // A's answer acknowledges generation 2 with its digest: B is no longer owed.
    assert!(b.mbx.owed());
    tell(&a, &mut b).unwrap();
    assert_eq!(b.mbx.acked(), 2);
    assert!(!b.mbx.owed());
}

#[test]
fn an_older_descriptor_after_a_newer_one_is_refused() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    let gen2 = b.mbx.control_message();
    // The acknowledgement of generation 2 lets B rotate again.
    tell(&b, &mut a).unwrap();
    tell(&a, &mut b).unwrap();
    let mut core = ModelCore::new(4);
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + OVERLAP_BOUND_S)
        .unwrap();
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    let gen3 = b.mbx.control_message();
    let mut a = side(1);
    a.mbx.accept_control(&mut a.region, &gen3).unwrap();
    assert_eq!(a.mbx.peer_generation(), 3);
    assert_eq!(
        a.mbx.accept_control(&mut a.region, &gen2).err(),
        Some(MbxError::D03)
    );
    assert_eq!(a.mbx.peer_generation(), 3, "the generation never goes back");
    // A reboot does not take it back either.
    reboot(&mut a, 1, T0);
    assert_eq!(a.mbx.peer_generation(), 3);
    assert_eq!(
        a.mbx.accept_control(&mut a.region, &gen2).err(),
        Some(MbxError::D03)
    );
    // A puts into the queue of generation 3 only.
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(1), T0).unwrap(),
        Put::Stored { dup: false }
    );
    let held: Vec<usize> = relay
        .lock()
        .unwrap()
        .store()
        .queues()
        .iter()
        .map(|q| q.cells.len())
        .collect();
    assert_eq!(
        held.last(),
        Some(&1),
        "the newest queue holds the cell: {held:?}"
    );
}

#[test]
fn an_equal_generation_with_other_fields_makes_the_descriptor_unusable() {
    let relay = shared();
    let mut link = InProcessLink::new(relay);
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    tell(&b, &mut a).unwrap();
    let mut forged = control::parse(&b.mbx.control_message()).unwrap();
    let MailboxState::Descriptor(desc) = &forged.state else {
        panic!()
    };
    forged.state = MailboxState::Descriptor(Descriptor {
        queue_secret: SecretBytes::new([1; 32]),
        ..desc.duplicate()
    });
    let forged = control::encode(&forged);
    assert_eq!(
        a.mbx.accept_control(&mut a.region, &forged).err(),
        Some(MbxError::D03)
    );
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Wait(Wait::Unusable)
    );
    // An identical resend changes nothing and does not clear the mark.
    tell(&b, &mut a).unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Wait(Wait::Unusable)
    );
}

#[test]
fn rotation_drains_the_old_queue_then_closes_and_destroys_it() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    let mut core = ModelCore::new(8);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    tell(&b, &mut a).unwrap();
    tell(&a, &mut b).unwrap();
    for n in 0..2 {
        assert_eq!(
            a.mbx.put(&mut link, &msg_frame(n), T0).unwrap(),
            Put::Stored { dup: false }
        );
    }
    // B rotates; A does not know generation 3 yet and still puts into the old.
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0 + 10);
    assert_eq!(
        b.mbx.queue_states(),
        vec![QueueState::Overlap, QueueState::Live]
    );
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(2), T0 + 10).unwrap(),
        Put::Stored { dup: false }
    );
    // Both queues are fetched during the overlap.
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 20)
        .unwrap();
    assert_eq!(core.delivered, vec![0, 1, 2]);
    assert_eq!(
        b.mbx.queue_states(),
        vec![QueueState::Overlap, QueueState::Live],
        "not closed before the acknowledgement or the bound"
    );
    tell(&b, &mut a).unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(3), T0 + 30).unwrap(),
        Put::Stored { dup: false }
    );
    tell(&a, &mut b).unwrap();
    assert_eq!(b.mbx.acked(), 3);
    // The acknowledgement closes the old queue; the drain then destroys it.
    let mut polls = 0;
    while b.mbx.queue_states() != vec![QueueState::Live] {
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, T0 + 40)
            .unwrap();
        polls += 1;
        assert!(polls < 5, "{:?}", b.mbx.queue_states());
    }
    assert_eq!(core.delivered, vec![0, 1, 2, 3]);
    assert_eq!(relay.lock().unwrap().store().queues().len(), 1);
}

#[test]
fn a_put_into_a_closed_queue_waits_for_the_new_descriptor() {
    let relay = shared();
    let mut link = InProcessLink::new(relay);
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    let mut core = ModelCore::new(8);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    tell(&b, &mut a).unwrap();
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    // The overlap bound passes with no acknowledgement: the old queue closes.
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + OVERLAP_BOUND_S)
        .unwrap();
    assert_ne!(b.mbx.queue_states()[0], QueueState::Overlap);
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Wait(Wait::NoQueue)
    );
    // Marked unusable (Q-02) until a higher generation is accepted.
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Wait(Wait::Unusable)
    );
    tell(&b, &mut a).unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Stored { dup: false }
    );
}

#[test]
fn a_rotation_waits_while_a_queue_is_not_live() {
    let relay = shared();
    let mut link = InProcessLink::new(relay);
    let mut b = side(2);
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    assert_eq!(
        b.mbx
            .begin_rotation(&mut b.region, &mut d, &queue_config(256, DAY, DAY))
            .err(),
        Some(MbxError::RotationWaits)
    );
    assert_eq!(b.mbx.queue_states().len(), 2);
}

#[test]
fn the_layer_comes_back_from_its_region_after_a_reboot() {
    let relay = shared();
    let mut link = InProcessLink::new(relay);
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    tell(&b, &mut a).unwrap();
    tell(&a, &mut b).unwrap();
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    let before = (b.mbx.own_generation(), b.mbx.acked(), b.mbx.queue_states());
    let message = b.mbx.control_message();
    reboot(&mut b, 2, T0);
    assert_eq!(
        (b.mbx.own_generation(), b.mbx.acked(), b.mbx.queue_states()),
        before
    );
    // Every boot states the own state once with wants_ack (draft 2.3).
    assert!(b.mbx.owed());
    // The same generation with the same fields: a resend, not a new state.
    let again = control::parse(&b.mbx.control_message()).unwrap();
    let first = control::parse(&message).unwrap();
    assert_eq!(again.generation, first.generation);
    assert!(again.state.same_fields(&first.state));
    reboot(&mut a, 1, T0);
    assert_eq!(a.mbx.peer_generation(), 2);
    // A record this build cannot read is refused, never reset.
    let mut bytes = b.region.durable.clone().unwrap();
    bytes[0] = 0x7F;
    assert_eq!(
        Mailbox::boot(2, &bytes, T0).err(),
        Some(MbxError::Unreadable)
    );
    let bytes = b.region.durable.clone().unwrap();
    assert_eq!(
        Mailbox::boot(2, &bytes[..bytes.len() - 1], T0).err(),
        Some(MbxError::Unreadable)
    );
}

#[test]
fn a_region_that_went_back_is_detected_from_the_peers_acknowledgement() {
    let relay = shared();
    let mut link = InProcessLink::new(relay);
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    let image_gen1 = b.region.durable.clone().unwrap();
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    tell(&b, &mut a).unwrap();
    // B's region goes back to generation 1.
    b.mbx = Mailbox::boot(2, &image_gen1, T0).unwrap();
    let accepted = tell(&a, &mut b).unwrap();
    assert!(accepted.own_rollback, "D-05");
    assert_eq!(b.mbx.own_generation(), 3);
    assert_eq!(b.mbx.acked(), 2);
    // A takes generation 3 (NONE now) over its generation 2.
    tell(&b, &mut a).unwrap();
    assert_eq!(a.mbx.peer_generation(), 3);
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0).unwrap(),
        Put::Wait(Wait::NoDescriptor)
    );
}

#[test]
fn an_expired_descriptor_is_not_used() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, 100, T0);
    tell(&b, &mut a).unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0 + 100).unwrap(),
        Put::Stored { dup: false }
    );
    // Past not_after on the sender's clock: not used.
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(1), T0 + 101).unwrap(),
        Put::Wait(Wait::Expired)
    );
    // A sender whose clock is behind learns it from the relay (NOQUEUE).
    relay.lock().unwrap().advance_to(100).unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(1), T0 + 50).unwrap(),
        Put::Wait(Wait::NoQueue)
    );
}

#[test]
fn rotation_is_due_when_the_lifetime_left_is_below_the_margin() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let mut b = side(2);
    let mut d = draws(1);
    let mut core = ModelCore::new(4);
    rotate(&mut b, &mut link, &mut d, 8 * DAY, T0);
    let report = b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    assert!(!report.rotation_due);
    relay
        .lock()
        .unwrap()
        .advance_to(u64::from(DAY) + 1)
        .unwrap();
    let report = b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    assert!(report.rotation_due);
}

#[test]
fn a_retention_loss_is_shown_once_and_survives_a_reboot() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    let mut core = ModelCore::new(4);
    b.mbx
        .begin_rotation(&mut b.region, &mut d, &queue_config(256, 10, 30 * DAY))
        .unwrap();
    b.mbx.create_queue(&mut b.region, &mut link, T0).unwrap();
    tell(&b, &mut a).unwrap();
    a.mbx.put(&mut link, &msg_frame(0), T0).unwrap();
    relay.lock().unwrap().advance_to(11).unwrap();
    let report = b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    assert_eq!(report.lost_shown, 1);
    let report = b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    assert_eq!(report.lost_shown, 0);
    reboot(&mut b, 2, T0);
    let report = b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    assert_eq!(report.lost_shown, 0, "expired_seen was committed");
}

#[test]
fn a_refused_or_conflicting_create_erases_the_queue() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let mut b = side(2);
    let mut d = draws(1);
    relay.lock().unwrap().set_policy(cairn_relay::Policy {
        max_quota_cells: 64,
        refuse_create: true,
    });
    b.mbx
        .begin_rotation(&mut b.region, &mut d, &queue_config(256, DAY, DAY))
        .unwrap();
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Creating]);
    assert_eq!(
        b.mbx.create_queue(&mut b.region, &mut link, T0).err(),
        Some(MbxError::CreateRefused)
    );
    assert!(b.mbx.queue_states().is_empty());
    assert_eq!(b.mbx.own_generation(), 1);
}

#[test]
fn a_create_that_never_answers_is_abandoned_after_sixteen_attempts() {
    let relay = shared();
    let mut link = InProcessLink::new(relay);
    let mut b = side(2);
    let mut d = draws(1);
    b.mbx
        .begin_rotation(&mut b.region, &mut d, &queue_config(256, DAY, DAY))
        .unwrap();
    let mut abandoned = false;
    for _ in 0..16 {
        link.lose_next_request();
        match b.mbx.create_queue(&mut b.region, &mut link, T0) {
            Err(MbxError::Link) => {}
            Err(MbxError::CreateAbandoned) => {
                abandoned = true;
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(abandoned);
    assert!(b.mbx.queue_states().is_empty());
}

#[test]
fn a_commit_refused_at_created_changes_nothing_and_the_retry_completes() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let mut b = side(2);
    let mut d = draws(1);
    b.mbx
        .begin_rotation(&mut b.region, &mut d, &queue_config(256, DAY, DAY))
        .unwrap();
    b.region.fail_next = true;
    assert_eq!(
        b.mbx.create_queue(&mut b.region, &mut link, T0).err(),
        Some(MbxError::Store)
    );
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Creating]);
    assert_eq!(b.mbx.own_generation(), 1, "no state released before M2");
    b.mbx.create_queue(&mut b.region, &mut link, T0).unwrap();
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    // The retry was the same request: one queue at the relay.
    assert_eq!(relay.lock().unwrap().store().queues().len(), 1);
}

#[test]
fn a_draw_refusal_creates_nothing() {
    let mut b = side(2);
    let mut d = draws(1);
    d.refuse = true;
    assert_eq!(
        b.mbx
            .begin_rotation(&mut b.region, &mut d, &queue_config(256, DAY, DAY))
            .err(),
        Some(MbxError::Draw)
    );
    assert!(b.mbx.queue_states().is_empty());
}

#[test]
fn malformed_control_messages_change_nothing() {
    let mut a = side(1);
    let before = a.region.durable.clone();
    assert_eq!(
        a.mbx.accept_control(&mut a.region, &[]).err(),
        Some(MbxError::Control(control::ControlError::D01))
    );
    assert_eq!(
        a.mbx.accept_control(&mut a.region, &[9, 1]).err(),
        Some(MbxError::Control(control::ControlError::D02))
    );
    assert_eq!(a.region.durable, before);
    let _unused: Option<ControlMessage> = None;
}

#[test]
fn a_frame_kept_in_the_old_queue_keeps_that_queue_until_it_is_accepted() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    // Window 1: message 1 is kept until message 0 is accepted.
    let mut core = ModelCore::new(1);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    tell(&b, &mut a).unwrap();
    tell(&a, &mut b).unwrap();
    // Message 1 reaches the old queue; message 0 is still with the sender.
    a.mbx.put(&mut link, &msg_frame(1), T0).unwrap();
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    tell(&b, &mut a).unwrap();
    tell(&a, &mut b).unwrap();
    for _ in 0..4 {
        b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    }
    assert_eq!(core.delivered, Vec::<u32>::new());
    assert_eq!(
        b.mbx.queue_states(),
        vec![QueueState::Closing, QueueState::Live],
        "the closed queue still holds a kept frame: not destroyed"
    );
    // Message 0 arrives by the new queue; then 1 is accepted from the old one,
    // and the old queue goes.
    a.mbx.put(&mut link, &msg_frame(0), T0).unwrap();
    for _ in 0..4 {
        b.mbx.poll(&mut b.region, &mut link, &mut core, T0).unwrap();
    }
    assert_eq!(core.delivered, vec![0, 1]);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    assert_eq!(relay.lock().unwrap().store().queues().len(), 1);
}

#[test]
fn a_descriptor_past_not_after_is_reported_expired_even_when_marked() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    rotate(&mut b, &mut link, &mut d, 100, T0);
    tell(&b, &mut a).unwrap();
    relay.lock().unwrap().advance_to(100).unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0 + 50).unwrap(),
        Put::Wait(Wait::NoQueue)
    );
    // Past not_after: the reason shown is the expiry, not the earlier mark.
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0 + 101).unwrap(),
        Put::Wait(Wait::Expired)
    );
}

/// Review S-M1 (S0-FIX): an `Overlap` queue may expire while the device is
/// offline. One queue's failed fetch cycle must not stop the poll: the
/// `Live` queue is still fetched, and the failing queue is reported. Before
/// the fix every poll ended at the erased queue and the `Live` queue was
/// never fetched. (The `Closing` case of this test moved to
/// `a_noqueue_on_a_closing_queue_counts_as_drained`, unit s1-rest of
/// 2026-12-19: a NOQUEUE there now ends the queue instead of failing.)
#[test]
fn a_queue_the_relay_erased_does_not_stop_the_poll_of_the_others() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    let mut core = ModelCore::new(8);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    let old = relay.lock().unwrap().store().queues()[0].recv_id;
    tell(&b, &mut a).unwrap();
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0 + 10);
    tell(&b, &mut a).unwrap();
    let state = QueueState::Overlap;
    assert_eq!(b.mbx.queue_states(), vec![state, QueueState::Live]);
    // The relay erases the old queue.
    relay
        .lock()
        .unwrap()
        .store_mut()
        .commit(vec![Change::DestroyQueue { recv_id: old }])
        .unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0 + 30).unwrap(),
        Put::Stored { dup: false }
    );
    let report = b
        .mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 40)
        .unwrap();
    assert_eq!(core.delivered, vec![0]);
    assert_eq!(
        report.failed,
        vec![QueueFailure {
            recv_id: old,
            state,
            error: MbxError::BadResponse,
        }],
    );
    // Every later poll goes on too.
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(1), T0 + 50).unwrap(),
        Put::Stored { dup: false }
    );
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 60)
        .unwrap();
    assert_eq!(core.delivered, vec![0, 1]);
}

/// Harden-later item of S-M1 (decisions.md, 2026-11-30 evening, item 2):
/// a NOQUEUE answering the FETCH of a `Closing` queue counts as drained
/// (draft 6.3 step 5). The relay erased it (draft 4.3: a closed, empty queue
/// may go, and an honest relay that answers NOQUEUE no longer has its cells,
/// as Q-05 says of a `Live` queue), so the queue goes to `Destroying`, its
/// DESTROY is answered NOQUEUE, which is done (draft 4.3), and it is erased
/// from the region. Nothing is reported failed, the `Live` queue is fetched,
/// and the next planned rotation no longer waits behind it.
#[test]
fn a_noqueue_on_a_closing_queue_counts_as_drained() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let (mut a, mut b) = (side(1), side(2));
    let mut d = draws(1);
    let mut core = ModelCore::new(8);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    let old = relay.lock().unwrap().store().queues()[0].recv_id;
    tell(&b, &mut a).unwrap();
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0 + 10);
    tell(&b, &mut a).unwrap();
    tell(&a, &mut b).unwrap();
    b.mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 20)
        .unwrap();
    assert_eq!(
        b.mbx.queue_states(),
        vec![QueueState::Closing, QueueState::Live]
    );
    relay
        .lock()
        .unwrap()
        .store_mut()
        .commit(vec![Change::DestroyQueue { recv_id: old }])
        .unwrap();
    assert_eq!(
        a.mbx.put(&mut link, &msg_frame(0), T0 + 30).unwrap(),
        Put::Stored { dup: false }
    );
    let report = b
        .mbx
        .poll(&mut b.region, &mut link, &mut core, T0 + 40)
        .unwrap();
    assert_eq!(core.delivered, vec![0]);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    // Committed: a reboot reads the same.
    reboot(&mut b, 2, T0 + 50);
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
    // The guard of draft 6.3 no longer holds a planned rotation back.
    b.mbx
        .begin_rotation(
            &mut b.region,
            &mut d,
            &queue_config(256, 14 * DAY, 30 * DAY),
        )
        .unwrap();
}

/// Only a `Closing` queue: a NOQUEUE on the FETCH of a `Live` queue is not
/// "drained" (forced rotation, Q-05, is not built): it is reported failed
/// and the queue is kept.
#[test]
fn a_noqueue_on_a_live_queue_is_still_a_failure() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let mut b = side(2);
    let mut d = draws(1);
    let mut core = ModelCore::new(8);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    let id = relay.lock().unwrap().store().queues()[0].recv_id;
    relay
        .lock()
        .unwrap()
        .store_mut()
        .commit(vec![Change::DestroyQueue { recv_id: id }])
        .unwrap();
    assert_eq!(
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, T0 + 10)
            .err(),
        Some(MbxError::BadResponse)
    );
    assert_eq!(b.mbx.queue_states(), vec![QueueState::Live]);
}

/// A poll whose every queue fails still returns the error (a lost link).
#[test]
fn a_poll_whose_every_queue_fails_returns_the_error() {
    let relay = shared();
    let mut link = InProcessLink::new(relay.clone());
    let mut b = side(2);
    let mut d = draws(1);
    let mut core = ModelCore::new(8);
    rotate(&mut b, &mut link, &mut d, 30 * DAY, T0);
    link.lose_next_request();
    assert_eq!(
        b.mbx
            .poll(&mut b.region, &mut link, &mut core, T0 + 10)
            .err(),
        Some(MbxError::Link)
    );
}
