//! Where a session's state is built (M7R-4; §7.7 "M1 erasures": full state
//! includes RAM).
//!
//! A `SessionState` is several kilobytes, and most of them belong to values
//! that are absent: the Braid objects, the proposed chain, the absorb queue.
//! Safe code cannot write the bytes of an absent value. A state built on the
//! stack and moved into its box therefore took with it whatever earlier calls
//! had left on that part of the stack, `S_0`, `B_init` and `x_0` after a
//! pairing, and kept it for as long as the session was loaded.
//!
//! Here the box is made first, blank, over stack that was just wiped
//! ([`fresh`]). Its keys are then derived into it or moved into it one field
//! at a time, an absent value as its tag only ([`put`]). What a compiler does
//! with absent bytes is its own choice, so this is held by measurement, not by
//! the language: the `m7_` units of `conformance/tests/m2_heap_scan.rs` hold
//! the wipe. They do not tell [`put`] from a plain assignment; that part is by
//! the argument above only.
//!
//! Padding shorter than 16 bytes is not considered, and the dead stack itself
//! is not cleared beyond the wipe (README, "Known gaps").

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_primitives::SecretBytes;
use core::mem::size_of;
use zeroize::Zeroizing;

use super::state::{ColdState, HotState, SessionState};
use super::{establish_counters, fresh_send_resync};
use crate::chain::{RecvChain, SendChain};
use crate::ratchet::{AbsorbQueue, RatchetCold, RatchetState};
use crate::resync::{RecvResync, SendResync};
use crate::skipped::Skipped;
use crate::Role;

/// Bytes of dead stack wiped before a blank state is built: the frame of
/// [`blank`], which holds at most two states by value (the literal, and the
/// argument of `Box::new`; 11,360 bytes on a 64-bit host), and what little it
/// calls. [`scrub_stack`] and [`blank`] are called from one frame, so they
/// cover the same bytes. `Node::install` wipes as much once more before its
/// own frame is made.
///
/// Cost for a device: 16 KiB of stack below an install or the load of a row.
/// Measured on the host (aarch64, `release`): an install reaches 17.7 KB
/// deep, 30.1 KB before this file existed, since the state is no longer
/// passed by value; a pairing reaches 66 KB. Not measured on the target.
const SCRUB_LEN: usize = 16 * 1024;
const _: () = assert!(SCRUB_LEN >= 2 * size_of::<SessionState>());

/// Overwrite the next [`SCRUB_LEN`] bytes of stack with zeros.
#[inline(never)]
pub(crate) fn scrub_stack() {
    let mut frame = Zeroizing::new([0u8; SCRUB_LEN]);
    core::hint::black_box(&mut *frame);
}

pub(super) fn zero() -> SecretBytes<32> {
    SecretBytes::new([0u8; 32])
}

fn blank_ratchet() -> RatchetCold {
    RatchetCold {
        state: RatchetState::Wait,
        cs: 0,
        rk: zero(),
        peer_x: None,
        peer_absorb: false,
        own: None,
    }
}

/// A state of zero keys in its box. It takes and holds no secret.
#[inline(never)]
fn blank() -> Box<SessionState> {
    Box::new(SessionState {
        hot: HotState {
            send: SendChain::new(0, zero()),
            send_resync: fresh_send_resync(),
            send_rsk: zero(),
            proposed: None,
            recv: RecvChain::blank(),
            recv_resync: RecvResync::default(),
            recv_rsk: zero(),
            others: Vec::new(),
            counters: establish_counters(),
            skipped: Skipped::new(),
        },
        cold: ColdState {
            role: Role::I,
            th: [0; 32],
            fp_i: [0; 32],
            fp_r: [0; 32],
            ratchet: Some(blank_ratchet()),
            queue: AbsorbQueue::new(),
            braid: None,
        },
    })
}

/// A blank state whose unused bytes come from wiped stack. The caller fills it
/// where it lies.
pub(super) fn fresh() -> Box<SessionState> {
    scrub_stack();
    blank()
}

/// `state` moved into a fresh box, field by field.
pub(super) fn boxed(state: SessionState) -> Box<SessionState> {
    let mut place = fresh();
    let SessionState { hot, cold } = state;
    put_hot(&mut place.hot, hot);
    put_cold(&mut place.cold, cold);
    place
}

/// `value` into its place: what was there is dropped, which wipes it, and an
/// absent value is written as absent only. A plain assignment may copy the
/// bytes behind an absent value with it.
pub(super) fn put<T>(place: &mut Option<T>, value: Option<T>) {
    *place = None;
    if let Some(value) = value {
        *place = Some(value);
    }
}

pub(super) fn put_send_resync(place: &mut SendResync, value: SendResync) {
    let SendResync {
        announced,
        last,
        sealed_since,
        acked,
    } = value;
    place.announced = announced;
    put(&mut place.last, last);
    place.sealed_since = sealed_since;
    place.acked = acked;
}

pub(super) fn put_hot(place: &mut HotState, value: HotState) {
    let HotState {
        send,
        send_resync,
        send_rsk,
        proposed,
        recv,
        recv_resync,
        recv_rsk,
        others,
        counters,
        skipped,
    } = value;
    place.send = send;
    put_send_resync(&mut place.send_resync, send_resync);
    place.send_rsk = send_rsk;
    put(&mut place.proposed, proposed);
    place.recv = recv;
    place.recv_resync = recv_resync;
    place.recv_rsk = recv_rsk;
    place.others = others;
    place.counters = counters;
    place.skipped = skipped;
}

pub(super) fn put_cold(place: &mut ColdState, value: ColdState) {
    let ColdState {
        role,
        th,
        fp_i,
        fp_r,
        ratchet,
        queue,
        braid,
    } = value;
    place.role = role;
    place.th = th;
    place.fp_i = fp_i;
    place.fp_r = fp_r;
    put_ratchet(&mut place.ratchet, ratchet);
    let AbsorbQueue { slots } = queue;
    for (place, slot) in place.queue.slots.iter_mut().zip(slots) {
        put(place, slot);
    }
    put(&mut place.braid, braid);
}

fn put_ratchet(place: &mut Option<RatchetCold>, value: Option<RatchetCold>) {
    let (Some(place), Some(_)) = (place.as_mut(), value.as_ref()) else {
        return put(place, value);
    };
    let Some(RatchetCold {
        state,
        cs,
        rk,
        peer_x,
        peer_absorb,
        own,
    }) = value
    else {
        return;
    };
    place.state = state;
    place.cs = cs;
    place.rk = rk;
    put(&mut place.peer_x, peer_x);
    place.peer_absorb = peer_absorb;
    put(&mut place.own, own);
}
