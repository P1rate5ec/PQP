//! The pairing save gate: the cairn-core hook that lets a remote invitation's
//! single use be committed before the session a pairing saves (internet-slice
//! draft `docs/spec-drafts/v0.4/internet-slice.md` §11.1 "Single use": "before
//! the new session is committed (v0.3 §6.4, the commit whose failure is
//! P-15), the inviter commits the invitation `Used` ... A refused commit is
//! I-05 and the pairing must not complete").
//!
//! AI-written, no human review. The node asks an armed gate once, after key
//! confirmation (the save effects come only after it) and before its own
//! session commit. A refusal is treated as a refused commit: on R, P-15 and
//! no flight 4; on I, RESULT failed. Nothing of the session is written.
#![cfg(feature = "pairing")]
#![forbid(unsafe_code)]

mod wiring_support;

use std::cell::RefCell;
use std::rc::Rc;

use cairn_core::controller::{Mode, PairResult};
use cairn_core::node::{PairingSaveGate, Status};
use cairn_core::{FailureId, Fingerprint};
use wiring_support::*;

/// Answers `allow` and records every peer it was asked about.
struct Gate {
    allow: bool,
    asked: Rc<RefCell<Vec<Fingerprint>>>,
}

impl PairingSaveGate for Gate {
    fn before_save(&mut self, peer: &Fingerprint) -> bool {
        self.asked.borrow_mut().push(*peer);
        self.allow
    }
}

fn armed(side: &mut Side, allow: bool) -> Rc<RefCell<Vec<Fingerprint>>> {
    let asked = Rc::new(RefCell::new(Vec::new()));
    side.node.set_pairing_save_gate(Some(Box::new(Gate {
        allow,
        asked: asked.clone(),
    })));
    asked
}

fn two() -> (Side, Side) {
    (provisioned(21, 10_000), provisioned(22, 20_000))
}

/// An allowing gate on either side is asked once, about the peer, and the
/// pairing completes as without it.
#[test]
fn an_allowing_gate_is_asked_once_and_the_pairing_completes() {
    for on_r in [false, true] {
        let (mut i, mut r) = two();
        let (i_fp, r_fp) = (i.fp(), r.fp());
        let asked = if on_r {
            armed(&mut r, true)
        } else {
            armed(&mut i, true)
        };
        pair(&mut i, &mut r, Mode::Optical, &mut pass);
        let peer = if on_r { i_fp } else { r_fp };
        assert_eq!(*asked.borrow(), vec![peer], "on_r {on_r}");
        assert_eq!(i.results(), vec![PairResult::Paired]);
        assert_eq!(rows(&i.node).len(), 1);
        assert_eq!(rows(&r.node).len(), 1);
    }
}

/// A refusing gate on R (the inviter as responder): P-15, no flight 4, no
/// session on either side, and nothing written by R's save (a reboot finds
/// no row).
#[test]
fn a_refusing_gate_on_r_is_p15_and_leaves_no_session() {
    let (mut i, mut r) = two();
    let asked = armed(&mut r, false);
    let mut sent_f4 = false;
    let mut hook = |to: Who, bytes: &[u8], _: &mut N| {
        if to == Who::I && is_flight4(bytes) {
            sent_f4 = true;
        }
        true
    };
    pair(&mut i, &mut r, Mode::Optical, &mut hook);
    assert_eq!(asked.borrow().len(), 1);
    assert!(!sent_f4, "no flight 4 after a refused gate");
    assert_eq!(r.results(), vec![PairResult::Failed]);
    assert!(r
        .statuses()
        .contains(&Status::PairingFailed(FailureId::P15)));
    assert!(rows(&r.node).is_empty() && rows(&i.node).is_empty());
    let node = reboot(r.node, 40_000);
    assert!(rows(&node).is_empty(), "nothing left after reboot");
}

/// A refusing gate on I (the inviter as initiator): RESULT failed, no
/// session saved on I, and I's medium is not written by the refused save.
#[test]
fn a_refusing_gate_on_i_fails_the_pairing_and_writes_nothing() {
    let (mut i, mut r) = two();
    let asked = armed(&mut i, false);
    let mut before = None;
    let mut hook = |to: Who, bytes: &[u8], node: &mut N| {
        if to == Who::I && is_flight4(bytes) {
            before = Some(node.medium().mutations());
        }
        true
    };
    pair(&mut i, &mut r, Mode::Optical, &mut hook);
    assert_eq!(asked.borrow().len(), 1);
    assert_eq!(i.results(), vec![PairResult::Failed]);
    assert!(rows(&i.node).is_empty());
    let at_f4 = before.expect("flight 4 reached I");
    assert_eq!(i.node.medium().mutations(), at_f4, "the refused save wrote");
    let node = reboot(i.node, 40_000);
    assert!(rows(&node).is_empty());
}

/// The gate is for one save: once asked it is dropped, so a later pairing
/// on the same node is not asked; and a disarmed gate is never asked.
#[test]
fn the_gate_is_asked_for_one_save_only_and_can_be_disarmed() {
    let (mut i, mut r) = two();
    let asked = armed(&mut r, true);
    pair(&mut i, &mut r, Mode::Optical, &mut pass);
    assert_eq!(asked.borrow().len(), 1);
    let (mut i2, _) = (provisioned(23, 30_000), ());
    i2.replace = false;
    pair(&mut i2, &mut r, Mode::Optical, &mut pass);
    assert_eq!(asked.borrow().len(), 1, "a later pairing was asked");
    assert_eq!(rows(&r.node).len(), 2);

    let (mut i, mut r) = two();
    let asked = armed(&mut r, false);
    r.node.set_pairing_save_gate(None);
    pair(&mut i, &mut r, Mode::Optical, &mut pass);
    assert!(asked.borrow().is_empty());
    assert_eq!(rows(&r.node).len(), 1);
}
