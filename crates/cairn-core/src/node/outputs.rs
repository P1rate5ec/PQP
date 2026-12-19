//! The node's outputs while a call runs (finding HSR-1, `IMPOSSIBLE.md`).
//!
//! An [`Output`] is an enum: the bytes of its slot that the variant does not
//! write are whatever lay in the frame it was built in, and moving it into a
//! vector copies them into the vector's buffer. Built over stack an earlier
//! call left a secret in, the buffer then holds that secret when it is freed.
//! Whether that happens depends on the compiler's frame layout, so the heap
//! scans saw it on one host and build mode and not on another.
//!
//! [`Outputs`] closes the class by construction, in safe code:
//! - every [`Output`] is built only here, each in an `#[inline(never)]` frame
//!   called just after [`scrub_stack`], from arguments that are plain bytes,
//!   vectors or `Status` (an `Option` is built in that frame), so its
//!   unwritten bytes come from stack just wiped (`tests/hsr1_push_guard.rs` fails if the node builds one
//!   anywhere else);
//! - the buffer is zeroed when it is allocated, so a slot the compiler fills
//!   field by field keeps zeros in its unwritten bytes;
//! - every buffer it lets go of while the call runs (a growth, a merged
//!   batch, a dropped batch) is zeroed whole before it is freed, as
//!   `wipe_effects` does for the pairing effects;
//! - growth never goes through `realloc`, which would free the old buffer
//!   unwiped.
//!
//! Only the vector a public call returns leaves without a wipe; the caller
//! frees it, and its slots were each built over wiped stack.

use alloc::vec::Vec;
use zeroize::Zeroize;

use super::{InboxId, Output, Status};
use crate::session::scrub_stack;
use crate::Fingerprint;

/// The outputs of one node call. See the module documentation.
pub(super) struct Outputs(Vec<Output>);

/// Drop every element of `buffer`, then zero all of its capacity.
fn wipe(buffer: &mut Vec<Output>) {
    buffer.clear();
    buffer.spare_capacity_mut().zeroize();
}

impl Drop for Outputs {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl Outputs {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    /// The vector a public call returns. Nothing is copied: the buffer is
    /// handed over as it is.
    pub(super) fn into_vec(mut self) -> Vec<Output> {
        core::mem::take(&mut self.0)
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    /// The output at `at`, to read.
    #[cfg(feature = "pairing")]
    pub(super) fn get(&self, at: usize) -> Option<&Output> {
        self.0.get(at)
    }

    /// Room for `extra` more outputs. A larger buffer is allocated and zeroed,
    /// the outputs are copied into it byte for byte, and the old buffer is
    /// zeroed before it is freed.
    fn make_room(&mut self, extra: usize) {
        let need = self.0.len().saturating_add(extra);
        if need <= self.0.capacity() {
            return;
        }
        let capacity = need.max(self.0.capacity().saturating_mul(2)).max(4);
        let mut grown = Vec::with_capacity(capacity);
        grown.spare_capacity_mut().zeroize();
        grown.append(&mut self.0);
        let mut old = core::mem::replace(&mut self.0, grown);
        wipe(&mut old);
    }

    /// Every output of `other`, after those already here, in order. Its
    /// buffer is zeroed before it is freed.
    pub(super) fn append(&mut self, mut other: Outputs) {
        self.make_room(other.len());
        self.0.append(&mut other.0);
    }

    /// `Output::Status`. The `Option` is taken apart here and built again in
    /// the wiped frame: a `None` built by the caller would bring the 32 bytes
    /// it does not write with it.
    pub(super) fn status(&mut self, peer: Option<Fingerprint>, status: Status) {
        match peer {
            Some(peer) => self.shown(peer, status),
            None => {
                self.make_room(1);
                scrub_stack();
                self.unnamed_built(status);
            }
        }
    }

    #[inline(never)]
    fn unnamed_built(&mut self, status: Status) {
        self.0.push(Output::Status { peer: None, status });
    }

    /// `Output::Status` for `peer`.
    pub(super) fn shown(&mut self, peer: Fingerprint, status: Status) {
        self.make_room(1);
        scrub_stack();
        self.shown_built(peer, status);
    }

    #[inline(never)]
    fn shown_built(&mut self, peer: Fingerprint, status: Status) {
        self.0.push(Output::Status {
            peer: Some(peer),
            status,
        });
    }

    /// `Output::Carrier`.
    pub(super) fn carrier(&mut self, peer: Fingerprint, frame: Vec<u8>) {
        self.make_room(1);
        scrub_stack();
        self.carrier_built(peer, frame);
    }

    #[inline(never)]
    fn carrier_built(&mut self, peer: Fingerprint, frame: Vec<u8>) {
        self.0.push(Output::Carrier { peer, frame });
    }

    /// `Output::Deliver`.
    pub(super) fn deliver(&mut self, peer: Fingerprint, body: Vec<u8>) {
        self.make_room(1);
        scrub_stack();
        self.deliver_built(peer, body);
    }

    #[inline(never)]
    fn deliver_built(&mut self, peer: Fingerprint, body: Vec<u8>) {
        self.0.push(Output::Deliver { peer, body });
    }

    /// `Output::Received`, at `at` (at the end when `at` is past it).
    pub(super) fn received_at(&mut self, at: usize, peer: Fingerprint, id: InboxId, body: Vec<u8>) {
        self.make_room(1);
        let at = at.min(self.0.len());
        scrub_stack();
        self.received_built(at, peer, id, body);
    }

    #[inline(never)]
    fn received_built(&mut self, at: usize, peer: Fingerprint, id: InboxId, body: Vec<u8>) {
        self.0.insert(at, Output::Received { peer, id, body });
    }

    /// `Output::PairingLink`, at the end.
    #[cfg(feature = "pairing")]
    pub(super) fn link(&mut self, record: Vec<u8>) {
        let at = self.0.len();
        self.link_at(at, record);
    }

    /// `Output::PairingLink`, at `at` (at the end when `at` is past it).
    #[cfg(feature = "pairing")]
    pub(super) fn link_at(&mut self, at: usize, record: Vec<u8>) {
        self.make_room(1);
        let at = at.min(self.0.len());
        scrub_stack();
        self.link_built(at, record);
    }

    #[cfg(feature = "pairing")]
    #[inline(never)]
    fn link_built(&mut self, at: usize, record: Vec<u8>) {
        self.0.insert(at, Output::PairingLink(record));
    }

    /// `Output::Controller`.
    #[cfg(feature = "pairing")]
    pub(super) fn controller(&mut self, msg: Vec<u8>) {
        self.make_room(1);
        scrub_stack();
        self.controller_built(msg);
    }

    #[cfg(feature = "pairing")]
    #[inline(never)]
    fn controller_built(&mut self, msg: Vec<u8>) {
        self.0.push(Output::Controller(msg));
    }

    /// Take out every `Output::Carrier`, in order; the others keep theirs.
    #[cfg(feature = "pairing")]
    pub(super) fn take_carriers(&mut self) -> Vec<(Fingerprint, Vec<u8>)> {
        let mut taken = Vec::new();
        let mut at = 0;
        while let Some(output) = self.0.get(at) {
            if !matches!(output, Output::Carrier { .. }) {
                at += 1;
                continue;
            }
            if let Output::Carrier { peer, frame } = self.0.remove(at) {
                taken.push((peer, frame));
            }
        }
        taken
    }
}
