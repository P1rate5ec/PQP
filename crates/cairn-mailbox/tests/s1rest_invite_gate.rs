//! S1-REST, invitation single use wired to the pairing commit (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` §11.1 "Single use"): the
//! invitation is the node's `PairingSaveGate`, asked before the session
//! commit. The node side is `crates/cairn-core/tests/s1rest_pairing_gate.rs`.
//! AI-written, no human review. Experimental.
#![cfg(feature = "pairing")]
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::rc::Rc;

use cairn_core::node::PairingSaveGate;
use cairn_mailbox::invite::{InviteGate, Invitation, InviteState, InviteToken};
use cairn_mailbox::layer::{Draw32, Region, RegionError};
use cairn_primitives::SecretBytes;

#[derive(Default)]
struct Mem {
    durable: Option<Vec<u8>>,
    fail_next: bool,
    cut_next: Option<bool>,
}

impl Region for Mem {
    fn commit(&mut self, record: &[u8]) -> Result<(), RegionError> {
        if std::mem::take(&mut self.fail_next) {
            return Err(RegionError::Refused);
        }
        if let Some(lands) = self.cut_next.take() {
            if lands {
                self.durable = Some(record.to_vec());
            }
            return Err(RegionError::PowerLost);
        }
        self.durable = Some(record.to_vec());
        Ok(())
    }
}

struct Draws(u8, bool);
impl Draw32 for Draws {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        if self.1 {
            return None;
        }
        self.0 = self.0.wrapping_add(1);
        Some(SecretBytes::new([self.0; 32]))
    }
}

const NOW: u32 = 1_800_000_000;

fn issue(region: &mut Mem, max: u8) -> (Invitation, InviteToken) {
    Invitation::issue(&mut Draws(0x40, false), region, NOW, 3_600, max).unwrap()
}

fn reboot(region: &Mem) -> Invitation {
    Invitation::boot(region.durable.as_ref().unwrap()).unwrap()
}

const NOW: u32 = 1_800_000_000;

type Shared = (Rc<RefCell<Invitation>>, Rc<RefCell<Mem>>, InviteToken);

fn issued() -> Shared {
    let mut region = Mem::default();
    let (inv, token) = Invitation::issue(&mut Draws(0x40, false), &mut region, NOW, 3_600, 3).unwrap();
    (Rc::new(RefCell::new(inv)), Rc::new(RefCell::new(region)), token)
}

fn gate(s: &Shared) -> InviteGate<Mem> {
    InviteGate::new(s.0.clone(), s.1.clone())
}

fn stored(s: &Shared) -> Invitation {
    Invitation::boot(s.1.borrow().durable.as_ref().unwrap()).unwrap()
}

/// After an attempt, the gate commits `Used` and lets the save go on; the
/// record says so after a reboot; a second gate on the same invitation
/// refuses (single use).
#[test]
fn the_gate_commits_used_before_the_save_and_is_single_use() {
    let s = issued();
    s.0.borrow_mut()
        .begin_attempt(&mut *s.1.borrow_mut(), &s.2.id, NOW)
        .unwrap();
    assert!(gate(&s).before_save(&[7; 32]));
    assert_eq!(s.0.borrow().state(), InviteState::Used);
    assert_eq!(stored(&s).state(), InviteState::Used, "committed");
    assert!(!gate(&s).before_save(&[7; 32]), "used twice");
}

/// Without an attempt (no `begin_attempt`), the gate refuses: the save
/// must not complete.
#[test]
fn the_gate_refuses_without_an_attempt() {
    let s = issued();
    assert!(!gate(&s).before_save(&[7; 32]));
    assert_eq!(stored(&s).state(), InviteState::Open);
}

/// A refused or cut commit of `Used` refuses the save (I-05, PowerLost:
/// "the pairing must not complete"). After a cut that landed the record is
/// `Used`; after a refused commit it is still open.
#[test]
fn a_failed_used_commit_refuses_the_save() {
    for (fail, cut) in [(true, None), (false, Some(true)), (false, Some(false))] {
        let s = issued();
        s.0.borrow_mut()
            .begin_attempt(&mut *s.1.borrow_mut(), &s.2.id, NOW)
            .unwrap();
        {
            let mut r = s.1.borrow_mut();
            r.fail_next = fail;
            r.cut_next = cut;
        }
        assert!(!gate(&s).before_save(&[7; 32]), "{fail} {cut:?}");
        let want = if cut == Some(true) {
            InviteState::Used
        } else {
            InviteState::Open
        };
        assert_eq!(stored(&s).state(), want, "{fail} {cut:?}");
    }
}

/// The gate never panics on a shared handle already borrowed: it refuses.
#[test]
fn a_busy_handle_refuses_instead_of_panicking() {
    let s = issued();
    s.0.borrow_mut()
        .begin_attempt(&mut *s.1.borrow_mut(), &s.2.id, NOW)
        .unwrap();
    let held = s.1.borrow_mut();
    assert!(!gate(&s).before_save(&[7; 32]));
    drop(held);
    assert_eq!(s.0.borrow().state(), InviteState::Open);
}
