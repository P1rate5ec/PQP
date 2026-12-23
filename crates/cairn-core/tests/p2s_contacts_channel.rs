//! P2-SESSION: the session channel of the contacts layer (contacts draft
//! `docs/spec-drafts/v0.4/contacts.md` §17.1 "Frame and application types",
//! and its change to §7.8.1: types 0x03 and 0x04 are acted on by §17 and never
//! delivered to the user).
//!
//! AI-written, no human review. The channel is proposed ruling P2S-1 (not
//! adopted); with `NodeConfig::contacts` false (the default) nothing here
//! changes what a node does: 0x03 and 0x04 stay K-07.
#![forbid(unsafe_code)]

mod node_support;

use cairn_core::caps::{CapsFailure, APP_GROUP_KEY, APP_INTRODUCTION};
use cairn_core::node::{Disposition, InstallStatus, NodeConfig, Status};
use cairn_core::{CoreError, Fingerprint, Role};
use cairn_store::mem::MemMedium;
use node_support::*;

fn boot_as(medium: MemMedium, start: u128, contacts: bool) -> N {
    let mut config = config();
    config.contacts = contacts;
    N::boot(medium, SeqEntropy { next: start }, config)
        .unwrap()
        .0
}

/// I (`fp(1)`) and R (`fp(2)`), statements exchanged.
fn pair_as(i_contacts: bool, r_contacts: bool) -> (N, N) {
    let mut i = boot_as(medium(), 1, i_contacts);
    let mut r = boot_as(medium(), 1_000, r_contacts);
    let hello = i
        .install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    let out = feed(&mut r, &frames(&hello));
    assert!(statuses(&out).contains(&(Some(fp(1)), Status::Paired)));
    complete_exchange(&mut i, &mut r, 0);
    (i, r)
}

fn taken(node: &mut N) -> Vec<(Fingerprint, Vec<u8>)> {
    node.take_contact_messages()
        .into_iter()
        .map(|m| (m.peer, m.content))
        .collect()
}

fn intro_body() -> Vec<u8> {
    let mut body = vec![APP_INTRODUCTION, 0x01];
    body.extend_from_slice(&[0x33; 64]);
    body
}

/// Off by default; a node without `contacts` refuses to send (K-10), and a
/// receiver without it keeps C8: the type is K-07, nothing is taken.
#[test]
fn off_by_default_and_k07_at_a_receiver_without_contacts() {
    assert!(!NodeConfig::new(cairn_core::MESHTASTIC).contacts);
    let (mut off, _) = pair_as(false, false);
    assert_eq!(
        off.send_contact(&fp(2), &intro_body()),
        Err(CoreError::Capability(CapsFailure::K10))
    );
    let (mut i, mut r2) = pair_as(true, false);
    let out = i.send_contact(&fp(2), &intro_body()).unwrap();
    let (got, disposition) = r2.on_carrier_with_disposition(&frames(&out)[0]);
    assert_eq!(
        disposition,
        Disposition::Accepted,
        "entry erased, as K-07 says"
    );
    assert!(statuses(&got).contains(&(Some(fp(1)), Status::Capability(CapsFailure::K07))));
    assert!(taken(&mut r2).is_empty() && delivered(&got).is_empty());
}

/// With `contacts` at both ends each type is taken once, with its type byte,
/// by the contacts layer, never delivered; a copy finds no tag; the session
/// goes on.
#[test]
fn contacts_messages_are_taken_once_and_never_delivered() {
    let (mut i, mut r) = pair_as(true, true);
    let mut group = vec![APP_GROUP_KEY, 0x01];
    group.extend_from_slice(&[0x44; 150]);
    for body in [intro_body(), group] {
        let out = i.send_contact(&fp(2), &body).unwrap();
        let sent = frames(&out);
        assert_eq!(sent.len(), 1);
        let (got, disposition) = r.on_carrier_with_disposition(&sent[0]);
        assert_eq!(disposition, Disposition::Accepted);
        assert!(delivered(&got).is_empty(), "never delivered to the user");
        assert_eq!(taken(&mut r), vec![(fp(1), body.clone())]);
        assert!(r.take_controls().is_empty(), "not a mailbox control");
        let (again, disposition) = r.on_carrier_with_disposition(&sent[0]);
        assert_eq!(disposition, Disposition::NoTag);
        assert!(taken(&mut r).is_empty() && delivered(&again).is_empty());
    }
    let out = i.send(&fp(2), b"hello").unwrap();
    let out = feed(&mut r, &frames(&out));
    assert_eq!(delivered(&out), vec![(fp(1), b"hello".to_vec())]);
}

/// The sender's refusals change nothing: another type (K-07), an empty body.
#[test]
fn send_contact_refusals() {
    let (mut i, mut r) = pair_as(true, true);
    assert_eq!(
        i.send_contact(&fp(2), b"\x00user"),
        Err(CoreError::Capability(CapsFailure::K07))
    );
    assert_eq!(
        i.send_contact(&fp(2), b"\x02mailbox"),
        Err(CoreError::Capability(CapsFailure::K07))
    );
    assert_eq!(i.send_contact(&fp(2), b""), Err(CoreError::BodyEmpty));
    assert_eq!(
        i.send_contact(&fp(9), &intro_body()),
        Err(CoreError::UnknownPeer)
    );
    let out = i.send(&fp(2), b"after").unwrap();
    let out = feed(&mut r, &frames(&out));
    assert_eq!(delivered(&out), vec![(fp(1), b"after".to_vec())]);
}
