//! S1-U2, the core control channel (draft `docs/spec-drafts/v0.4/internet-slice.md`
//! §1.1, §1.2 and the narrow draw of §1.3; plan unit S1-U2 of
//! `docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`).
//!
//! AI-written, no human review. The draft's proposals P4, P5, P8 and P9
//! (type 0x02, feature bit 0, K-10, K-11) are not recorded as a ruling when
//! this is written; with `NodeConfig::mailbox_control` false (the default)
//! nothing here changes what a node does.
//!
//! The values 0x02 (application type) and 0x0001 (feature bit 0) are the
//! draft's (§1.1 and §1.2 tables); the tests read them from `cairn_core::caps`.
#![forbid(unsafe_code)]

mod node_support;

use cairn_core::caps::{CapsFailure, APP_MAILBOX, FEATURE_MAILBOX_CONTROL};
use cairn_core::node::{Disposition, InstallStatus, NodeConfig, Output, Status};
use cairn_core::{CoreError, Fingerprint, Role};
use cairn_store::mem::MemMedium;
use cairn_store::StoreError;
use node_support::*;

fn cfg(mailbox: bool) -> NodeConfig {
    let mut config = config();
    config.mailbox_control = mailbox;
    config
}

fn boot_as(medium: MemMedium, start: u128, mailbox: bool) -> N {
    N::boot(medium, SeqEntropy { next: start }, cfg(mailbox))
        .unwrap()
        .0
}

fn reboot_as(node: N, start: u128, mailbox: bool) -> N {
    boot_as(node.into_medium().reboot(), start, mailbox)
}

/// I (`fp(1)`) Paired, R (`fp(2)`) promoted by the hello; no statement yet.
fn pair_no_exchange(i_mailbox: bool, r_mailbox: bool) -> (N, N) {
    let mut i = boot_as(medium(), 1, i_mailbox);
    let mut r = boot_as(medium(), 1_000, r_mailbox);
    let hello = i
        .install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    let out = feed(&mut r, &frames(&hello));
    assert!(statuses(&out).contains(&(Some(fp(1)), Status::Paired)));
    (i, r)
}

fn pair_as(i_mailbox: bool, r_mailbox: bool) -> (N, N) {
    let (mut i, mut r) = pair_no_exchange(i_mailbox, r_mailbox);
    complete_exchange(&mut i, &mut r, 0);
    assert!(i.max_user_body(&fp(2)).is_some() && r.max_user_body(&fp(1)).is_some());
    (i, r)
}

fn controls(outputs: &[Output]) -> Vec<(Fingerprint, Vec<u8>)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Control { peer, content } => Some((*peer, content.clone())),
            _ => None,
        })
        .collect()
}

/// A DATA frame with `body` under the next message entry of `sender`'s
/// session 0, read from its stored record. `sender` is consumed.
fn forge_from(sender: N, body: Vec<u8>) -> Vec<u8> {
    let mut rng = cairn_primitives::CheckedEntropy::new(SeqEntropy { next: 79_000 });
    let store = cairn_store::Store::boot(sender.into_medium().reboot(), &mut rng)
        .unwrap()
        .0;
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let (entry, _) = state.hot.send.next_entry().unwrap();
    cairn_core::seal_frame(entry, &cairn_core::Plain::Data { body }).unwrap()
}

/// Draft §1.2: bit 0 is stated exactly when the node is configured with a
/// mailbox layer; a fresh session states it at generation 1.
#[test]
fn feature_bit_0_is_stated_exactly_by_a_mailbox_node() {
    let (i, r) = pair_as(true, false);
    let own = i.capabilities(&fp(2)).unwrap();
    assert_eq!(own.own.features, FEATURE_MAILBOX_CONTROL);
    assert_eq!(own.own_generation, 1, "creation is generation 1");
    assert_eq!(own.peer.unwrap().1.features, 0);
    let other = r.capabilities(&fp(1)).unwrap();
    assert_eq!(other.own.features, 0);
    assert_eq!(other.peer.unwrap().1.features, FEATURE_MAILBOX_CONTROL);
    assert!(!NodeConfig::new(cairn_core::MESHTASTIC).mailbox_control);
}

/// Draft §1.1: with bit 0 set at both ends a control message is output once,
/// as `Control`, never as `Deliver`; its frame is `Accepted`, and a copy of
/// the frame finds no tag.
#[test]
fn a_control_message_is_output_once_and_never_delivered() {
    let (mut i, mut r) = pair_as(true, true);
    let out = i.send_control(&fp(2), b"\x01descriptor").unwrap();
    let sent = frames(&out);
    assert_eq!(sent.len(), 1, "one message frame, no RESYNC owed here");
    assert!(controls(&out).is_empty() && delivered(&out).is_empty());
    let (out, disposition) = r.on_carrier_with_disposition(&sent[0]);
    assert_eq!(disposition, Disposition::Accepted);
    assert_eq!(controls(&out), vec![(fp(1), b"\x01descriptor".to_vec())]);
    assert!(delivered(&out).is_empty(), "never delivered to the user");
    let (again, disposition) = r.on_carrier_with_disposition(&sent[0]);
    assert_eq!(disposition, Disposition::NoTag);
    assert!(controls(&again).is_empty() && delivered(&again).is_empty());
    // The session goes on: a user message after it is delivered.
    let out = i.send(&fp(2), b"hello").unwrap();
    let out = feed(&mut r, &frames(&out));
    assert_eq!(delivered(&out), vec![(fp(1), b"hello".to_vec())]);
}

/// Draft §1.1 table: with the own bit clear, type 0x02 is K-07 exactly as
/// C8 says: dropped, shown, entry erased (`Accepted`), nothing output.
#[test]
fn type_0x02_is_k07_while_the_own_bit_is_clear() {
    let (i, mut r) = pair_as(true, false);
    let mut body = vec![APP_MAILBOX];
    body.extend_from_slice(b"\x01x");
    let frame = forge_from(i, body);
    let (out, disposition) = r.on_carrier_with_disposition(&frame);
    assert_eq!(disposition, Disposition::Accepted);
    assert!(controls(&out).is_empty() && delivered(&out).is_empty());
    assert!(statuses(&out).contains(&(Some(fp(1)), Status::Capability(CapsFailure::K07))));
    assert_eq!(
        r.on_carrier_with_disposition(&frame).1,
        Disposition::NoTag,
        "the entry was erased"
    );
}

/// K-11: an authentic 0x02 with empty content, own bit set: dropped,
/// counted, shown, entry erased; nothing output.
#[test]
fn an_empty_control_message_is_k11() {
    let (i, mut r) = pair_as(true, true);
    let before = r.diagnostics(&fp(1)).unwrap().invalid_plaintexts;
    let frame = forge_from(i, vec![APP_MAILBOX]);
    let (out, disposition) = r.on_carrier_with_disposition(&frame);
    assert_eq!(disposition, Disposition::Accepted);
    assert!(controls(&out).is_empty() && delivered(&out).is_empty());
    assert!(statuses(&out).contains(&(Some(fp(1)), Status::Capability(CapsFailure::K11))));
    assert_eq!(
        r.diagnostics(&fp(1)).unwrap().invalid_plaintexts,
        before + 1
    );
    assert_eq!(r.on_carrier_with_disposition(&frame).1, Disposition::NoTag);
}

/// What a refused `send_control` must leave: the stored bytes, the mutation
/// count and the next send position.
fn refused_unchanged(node: &mut N, content: &[u8], want: CoreError) {
    let dump = node.medium().dump();
    let mutations = node.medium().mutations();
    let position = node.send_position(&fp(2));
    assert_eq!(node.send_control(&fp(2), content).unwrap_err(), want);
    assert_eq!(node.medium().dump(), dump, "a refused send_control wrote");
    assert_eq!(node.medium().mutations(), mutations);
    assert_eq!(node.send_position(&fp(2)), position);
}

/// K-10: refused, with nothing changed, while either side's bit is clear,
/// and before any statement of the peer was accepted.
#[test]
fn send_control_is_k10_while_either_bit_is_clear() {
    let k10 = CoreError::Capability(CapsFailure::K10);
    let (mut i, _r) = pair_as(false, true);
    refused_unchanged(&mut i, b"\x01x", k10);
    let (mut i, _r) = pair_as(true, false);
    refused_unchanged(&mut i, b"\x01x", k10);
    let (mut i, _r) = pair_no_exchange(true, true);
    refused_unchanged(&mut i, b"\x01x", k10);
    // Still usable after the refusals.
    let (mut i, mut r) = pair_as(true, false);
    refused_unchanged(&mut i, b"\x01x", k10);
    let out = feed(&mut r, &frames(&i.send(&fp(2), b"m").unwrap()));
    assert_eq!(delivered(&out), vec![(fp(1), b"m".to_vec())]);
}

/// `BodyTooLong` when `1 + len(content)` exceeds B (C8 §7.8.4: the largest
/// content is the largest user content); an empty content is refused too.
/// Nothing changes; the largest content is carried.
#[test]
fn send_control_refuses_a_body_above_b_and_an_empty_one() {
    let (mut i, mut r) = pair_as(true, true);
    let most = i.max_user_body(&fp(2)).unwrap();
    refused_unchanged(&mut i, &vec![7u8; most + 1], CoreError::BodyTooLong);
    refused_unchanged(&mut i, b"", CoreError::BodyEmpty);
    assert_eq!(
        i.send_control(&fp(9), b"\x01x").unwrap_err(),
        CoreError::UnknownPeer
    );
    let out = i.send_control(&fp(2), &vec![7u8; most]).unwrap();
    let out = feed(&mut r, &frames(&out));
    assert_eq!(controls(&out), vec![(fp(1), vec![7u8; most])]);
}

/// Draft §1.1, S1D-6: `send_control` is not held behind the exchange gate.
/// Here I has accepted R's statement (bit 0 set) and R has acknowledged
/// nothing of I's: a user send is K-09, a control send leaves.
#[test]
fn send_control_is_not_gated_by_k09() {
    let (mut i, mut r) = pair_no_exchange(true, true);
    // R's first statement acknowledges nothing; I accepts it.
    let statement = frames(&r.tick(0));
    assert!(!statement.is_empty());
    feed(&mut i, &statement);
    assert_eq!(
        i.send(&fp(2), b"user").unwrap_err(),
        CoreError::Capability(CapsFailure::K09)
    );
    let out = i.send_control(&fp(2), b"\x01early").unwrap();
    let out = feed(&mut r, &frames(&out));
    assert_eq!(controls(&out), vec![(fp(1), b"\x01early".to_vec())]);
    assert!(delivered(&out).is_empty());
}

/// The same after a boot (C8 §7.8.5 "After a boot" refuses user sends only):
/// a control send leaves while the boot's statement is unacknowledged.
#[test]
fn send_control_is_not_gated_after_a_boot() {
    let (i, mut r) = pair_as(true, true);
    let mut i = reboot_as(i, 5_000, true);
    assert_eq!(
        i.send(&fp(2), b"user").unwrap_err(),
        CoreError::Capability(CapsFailure::K09)
    );
    let out = i.send_control(&fp(2), b"\x01boot").unwrap();
    let out = feed(&mut r, &frames(&out));
    assert_eq!(controls(&out), vec![(fp(1), b"\x01boot".to_vec())]);
}

/// A control frame is a message frame for the send cap (v0.3 §7.6): with
/// the peer silent, control sends are capped after exactly as many frames
/// as user sends are.
#[test]
fn control_frames_count_toward_the_send_cap() {
    let until_capped = |control: bool| {
        let (mut i, _r) = pair_as(true, true);
        let mut sent = 0u32;
        loop {
            let result = if control {
                i.send_control(&fp(2), b"\x01c")
            } else {
                i.send(&fp(2), b"u")
            };
            match result {
                Ok(_) => sent += 1,
                Err(error) => {
                    assert_eq!(error, CoreError::Capped);
                    assert!(row(&i, fp(2)).capped());
                    return sent;
                }
            }
            assert!(sent < 10_000, "never capped");
        }
    };
    assert_eq!(until_capped(true), until_capped(false));
}

/// Turning the bit off at a load is one change of a capability field: the
/// own generation rises by exactly one at that boot (the boot's own
/// generation, C8 "Change" and "After a boot"), with the bit clear; and a
/// 0x02 frame the peer sent meanwhile is K-07.
#[test]
fn turning_the_bit_off_changes_the_generation_once() {
    let (mut i, r) = pair_as(true, true);
    let before = r.capabilities(&fp(1)).unwrap();
    assert_eq!(before.own.features, FEATURE_MAILBOX_CONTROL);
    let mut r = reboot_as(r, 6_000, false);
    let after = r.capabilities(&fp(1)).unwrap();
    assert_eq!(after.own.features, 0);
    assert_eq!(after.own_generation, before.own_generation + 1);
    let frame = frames(&i.send_control(&fp(2), b"\x01late").unwrap());
    let out = feed(&mut r, &frame);
    assert!(controls(&out).is_empty());
    assert!(statuses(&out).contains(&(Some(fp(1)), Status::Capability(CapsFailure::K07))));
    // And on again, at the next boot: one more generation, the bit set.
    let r = reboot_as(r, 7_000, true);
    let again = r.capabilities(&fp(1)).unwrap();
    assert_eq!(again.own.features, FEATURE_MAILBOX_CONTROL);
    assert_eq!(again.own_generation, after.own_generation + 1);
}

/// A power loss at every mutation of a control receipt, plain and torn:
/// over the interrupted call and the same frame offered again after the
/// reboot there is at most one `Control` output, never a `Deliver`, and a
/// `Control` is output only by a call whose frame was `Accepted`.
#[test]
fn a_power_loss_around_a_control_receipt_outputs_it_at_most_once() {
    let scene = || {
        let (mut i, r) = pair_as(true, true);
        let frame = frames(&i.send_control(&fp(2), b"\x01power").unwrap());
        (r, frame)
    };
    let span = {
        let (mut r, frame) = scene();
        let before = r.medium().mutations();
        assert_eq!(controls(&feed(&mut r, &frame)).len(), 1);
        r.medium().mutations() - before
    };
    assert!(span > 0);
    let mut both = 0;
    for nth in 0..span {
        for torn in [false, true] {
            let (mut r, frame) = scene();
            let at = r.medium().mutations() + nth;
            r.medium_mut().fail_at(at, torn);
            let (first, disposition) = r.on_carrier_with_disposition(&frame[0]);
            assert!(delivered(&first).is_empty());
            let first = controls(&first).len();
            if first == 1 {
                assert_eq!(disposition, Disposition::Accepted, "mutation {nth}");
            }
            let mut r = reboot_as(r, 9_000, true);
            let second = feed(&mut r, &frame);
            assert!(delivered(&second).is_empty());
            let second = controls(&second).len();
            assert!(first + second <= 1, "mutation {nth} torn {torn}: twice");
            both += first + second;
        }
    }
    assert!(both > 0, "the control message was never output at all");
}

fn fails(_: &[u8]) -> bool {
    false
}

/// Draft §1.3, the narrow draw: 32 bytes from the node's checked source;
/// refused, with the buffer untouched, while the RNG test has failed.
#[test]
fn the_narrow_draw_refuses_while_the_rng_test_failed() {
    let mut good = boot_as(medium(), 1, true);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    good.holder_draw32(&mut a).unwrap();
    good.holder_draw32(&mut b).unwrap();
    assert_ne!(a, [0u8; 32]);
    assert_ne!(a, b, "two draws differ");
    let formatted = good.into_medium().reboot();
    let config = NodeConfig {
        rng_startup_test: fails,
        ..cfg(true)
    };
    let (mut bad, _) = N::boot(formatted, SeqEntropy { next: 50 }, config).unwrap();
    assert!(!bad.rng_ok());
    let mut out = [0x5au8; 32];
    assert_eq!(bad.holder_draw32(&mut out), Err(StoreError::Entropy));
    assert_eq!(out, [0x5au8; 32], "the buffer is untouched");
}
