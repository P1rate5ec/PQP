//! The configuration and record-format units of the inbox (design note
//! section 11.1): inbox off by default and byte-identical to today, the
//! configuration changing under a held body, H-04, the wrapper, a build
//! without the feature, and the extra checks of the oracle brief.

use cairn_core::node::{Disposition, NodeConfig, Output, Status};

use crate::inbox;
use crate::support::{any_record_holds, digest, Dev, XorShift, PROFILE};
use crate::{need, premise};

const KEPT: Option<Disposition> = Some(Disposition::Kept);

/// The inbox-off transcript's digest on the code at the oracle's baseline
/// (recorded by the harness check; progress.md). Outputs (`Debug`), the
/// disposition and the whole medium after every step of a fixed script on
/// I and on R. Recorded again for D-BOOT (owner's ruling 2026-11-30): the
/// boot in the script states the next capability generation, which changes
/// the stored record; the digest before it was
/// 16dec0ce3cf48cc32921651e40a482435c1438b517b3afd0e09e51fb6fba6aaf.
/// Recorded again for M5-WIRE (C1a adopted, decisions.md 2026-11-30 item 10;
/// coordinator's ruling of 2026-12-02 under the standing grant of
/// 2026-11-22): the digest before it was
/// 9456d9dd00564d91324f87b55926e9da2e17ee3c0811ae62324aa76e241d1729 (on
/// 94a6fe3). The transcripts of 94a6fe3 and 0c7d3e9 were decoded and diffed
/// step by step, every record slot opened, stale ones included: the outputs,
/// dispositions and key-slot sectors are identical at every step. Exactly two
/// things differ, both from C1a: every cold record is version 3, its 79-byte
/// v0.3 Braid section replaced by the length-prefixed 154-byte C1a record
/// (+77 bytes per cold slot), and the hot counter `braid.user_frames` is 1
/// instead of 0 after the script's one user send (the rekey's DUE count).
const OFF_GOLDEN: &str = "056e42da748280a7995bfd407e19b40a78d138bef0bd1e93e4e33994747ca0d0";

fn off_transcript() -> String {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let mut note = |what: &str, out: &[Output], disposition: Option<Disposition>, dump: Vec<u8>| {
        parts.push(what.as_bytes().to_vec());
        parts.push(format!("{out:?} {disposition:?}").into_bytes());
        parts.push(dump);
    };
    let mut i = Dev::open_i(NodeConfig::new(PROFILE), 1);
    for (what, frame) in [
        ("user 1", i.user(1, b"a")),
        ("user 3", i.user(3, b"c")),
        ("user 2", i.user(2, b"b")),
        ("statement", i.statement(4, 2, 1)),
        ("resync", i.resync(1, 0, false)),
    ] {
        let got = i.offer(&frame);
        note(what, &got.out, got.disposition, i.dump());
    }
    let sent = i.send(0, b"out").expect("premise: the send");
    note("send", &sent.out, None, i.dump());
    for t in [1u64, 60_001] {
        let got = i.tick(t);
        note("tick", &got.out, None, i.dump());
    }
    let boot = i.reboot();
    note("boot", &boot.out, None, i.dump());
    let got = i.offer(&i.user_at(1, 0, b"after the boot"));
    note("user (1, 0)", &got.out, got.disposition, i.dump());

    let mut r = Dev::open_r(NodeConfig::new(PROFILE));
    let f = r.data_rk(1, crate::support::some_x(0x51), 0, &r.k.user(b"rk body"));
    let got = r.offer(&f);
    note("R data_rk", &got.out, got.disposition, r.dump());
    let boot = r.reboot();
    note("R boot", &boot.out, None, r.dump());
    digest(&parts)
}

/// `i-off-by-default-is-unchanged`: `NodeConfig::new` leaves the inbox off
/// for every profile; with it off, outputs and every stored byte equal the
/// code at the baseline (a digest of a fixed transcript).
pub fn inb_off_by_default_is_unchanged() {
    for profile in [
        cairn_core::MESHTASTIC,
        cairn_core::MESHCORE,
        cairn_core::RETICULUM,
        cairn_core::FAST_LINK,
    ] {
        need!(
            inbox::inbox_of(&NodeConfig::new(profile)).is_none(),
            "{}: the inbox is off by default",
            profile.name
        );
    }
    let got = off_transcript();
    assert!(!OFF_GOLDEN.is_empty(), "record the golden digest: {got}");
    assert_eq!(got, OFF_GOLDEN, "inbox off: byte-identical to the baseline");
}

/// Extra: the API's shape: the id type's length is the draft's Total, the
/// default slot figure is the v0.3 line 687 bound, and `Output` has exactly
/// six variants (`inbox::name` matches them exhaustively).
pub fn inb_api_shape() {
    let dev = Dev::i(NodeConfig::new(PROFILE));
    need!(
        inbox::id_type_len() == dev.d.id_len,
        "INBOX_ID_LEN is the draft's Total"
    );
    need!(
        inbox::default_bytes()
            == Some(cairn_conformance::record_bounds::record_bounds().hot_total as u32),
        "the default slot figure"
    );
    need!(
        inbox::unkept().is_some() && inbox::not_held().is_some(),
        "H-05's and H-01's statuses"
    );
    let named = inbox::name(&Output::Controller(Vec::new()));
    premise!(named == "Controller", "the exhaustive match runs");
}

/// Extra (H-04): a declared figure under `hot_bound() + 12` is refused by
/// `Node::boot` before any store access; exactly the minimum boots.
pub fn inb_h04_config_refused_before_store_access() {
    let min = (cairn_core::codec::hot_bound() + 12) as u32;
    let mut dev = Dev::open_i(NodeConfig::new(PROFILE), 1);
    dev.config = inbox::on_with(PROFILE, min - 1);
    dev.power_off();
    let touched = dev.flash.touched();
    let refused = dev.try_boot();
    need!(
        refused.as_ref().err().is_some_and(inbox::is_config_refusal),
        "H-04: refused: {:?}",
        refused.as_ref().err()
    );
    need!(
        dev.flash.touched() == touched,
        "H-04: before any store access"
    );
    dev.config = inbox::on_with(PROFILE, min);
    dev.power_off();
    premise!(dev.try_boot().is_ok(), "the minimum figure boots");
}

/// `i-config-change-keeps-the-body`: X held and unmarked across a reboot
/// with (a) the inbox off, (b) the slot figure lowered to the minimum, (c)
/// the profile changed: released each time under its id; with the inbox off
/// the session still refuses frames until marked (D-13).
pub fn inb_config_change_keeps_the_body() {
    let min = (cairn_core::codec::hot_bound() + 12) as u32;
    for (what, config) in [
        ("(a) the inbox off", NodeConfig::new(PROFILE)),
        ("(b) the minimum slot figure", inbox::on_with(PROFILE, min)),
        ("(c) another profile", inbox::on(cairn_core::MESHCORE)),
    ] {
        let mut dev = Dev::holding(inbox::on(PROFILE), b"waiting x");
        let id = dev.id_at(0, 0, 1);
        let boot = dev.reboot_with(config);
        dev.expect_release(&boot.received, 0, b"waiting x", &id, what);
        let y = dev.user(2, b"y");
        let got = dev.offer(&y);
        need!(
            got.disposition == KEPT,
            "{what}: still refusing until marked (D-13)"
        );
        dev.mark(&id, what);
        dev.tick(1);
        need!(dev.held(0).is_none(), "{what}: removed as in §8.6.3");
    }
}

/// Extra: with the inbox off, a held record found at boot is released as
/// `Received` (not `Deliver`) and removed after the mark; a later body is
/// not held (the off configuration delivers as today).
pub fn inb_inbox_off_releases_held_record() {
    let mut dev = Dev::holding(inbox::on(PROFILE), b"held while on");
    let id = dev.id_at(0, 0, 1);
    let boot = dev.reboot_with(NodeConfig::new(PROFILE));
    dev.expect_release(&boot.received, 0, b"held while on", &id, "inbox off");
    need!(boot.delivered.is_empty(), "inbox off: not as Deliver");
    dev.mark(&id, "inbox off");
    dev.tick(1);
    need!(dev.held(0).is_none(), "inbox off: removed");
    let got = dev.offer(&dev.user(2, b"new while off"));
    need!(got.received.is_empty(), "inbox off: a new body is not held");
    need!(
        got.delivered == vec![b"new while off".to_vec()],
        "inbox off: delivered as today"
    );
}

/// Extra: a second body never overwrites an unmarked one: while X waits, Y
/// is refused and the medium still holds X.
pub fn inb_second_body_never_overwrites() {
    let mut dev = Dev::holding(inbox::on(PROFILE), b"first");
    let got = dev.offer(&dev.user(2, b"second"));
    need!(got.disposition == KEPT, "Y refused");
    need!(
        dev.held(0).is_some_and(|w| w.content == b"first"),
        "X still held"
    );
}

/// Extra (draft §8.6.6, effects only): deleting a session holding an
/// unmarked body erases it with the session; nothing is released after.
/// `Status::InboxDiscarded` is not pinned: `Node::delete_session` returns no
/// outputs (progress.md finding F2).
pub fn inb_session_deleted() {
    let secret = b"deleted with its session";
    let mut dev = Dev::holding(inbox::on(PROFILE), secret);
    let peer = dev.peer(0);
    let deleted = dev.node().delete_session(&peer);
    premise!(deleted.is_ok(), "delete_session: {deleted:?}");
    need!(
        !any_record_holds(&dev.flash, secret),
        "the body is erased with the session"
    );
    let boot = dev.reboot();
    need!(
        boot.received.is_empty(),
        "nothing released after the deletion"
    );
}

// ------------------------------------------------------------ the wrapper

/// The session's stored hot and cold records and a valid v3 inner record.
fn plain_records(dev: &mut Dev) -> (Vec<u8>, Vec<u8>) {
    let (hot, cold) = dev.records(0);
    premise!(
        hot.first() == Some(&cairn_core::codec::HOT_VERSION),
        "the record holds no body: version 3"
    );
    (hot, cold)
}

/// Extra-wide: `i-wrapper-strict`. A record holding no body is version 3
/// and byte-for-byte the inbox-off twin's; `hot_bound()` is the record
/// bound's core figure as before; a 0x83 record with `len` 0, `len` above
/// the draft's maximum, a truncated wrapper, or inner bytes the codec does
/// not decode is S-02 (`SessionLost`), with the inbox on and off; a valid
/// one is released under the id its wrapper names.
pub fn inb_wrapper_strict() {
    let mut on = Dev::open_i(inbox::on(PROFILE), 1);
    let mut off = Dev::open_i(NodeConfig::new(PROFILE), 1);
    for dev in [&mut on, &mut off] {
        let f = dev.statement(1, 2, 1);
        dev.offer(&f);
    }
    need!(
        on.stored(0) == off.stored(0),
        "no body: the record is today's, byte for byte"
    );
    premise!(
        cairn_core::codec::hot_bound()
            < cairn_conformance::record_bounds::record_bounds().hot_total,
        "hot_bound() is within the record bound"
    );

    let d = on.d.clone();
    let (inner, cold) = plain_records(&mut on);
    let content = b"wrapped";
    let mut truncated = d.wrap(0, 9, content.len(), content, &inner);
    truncated.truncate(d.fixed + 2);
    let mut bad_inner = inner.clone();
    bad_inner[0] ^= 0x7f;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("len 0", d.wrap(0, 9, 0, &[], &inner)),
        (
            "len above the maximum",
            d.wrap(0, 9, d.len_max + 1, content, &inner),
        ),
        ("a truncated wrapper", truncated),
        (
            "inner bytes the codec refuses",
            d.wrap(0, 9, content.len(), content, &bad_inner),
        ),
        (
            "inner bytes cut short",
            d.wrap(0, 9, content.len(), content, &inner[..inner.len() / 2]),
        ),
    ];
    for config in [inbox::on(PROFILE), NodeConfig::new(PROFILE)] {
        let label = if inbox::inbox_of(&config).is_some() {
            "on"
        } else {
            "off"
        };
        for (what, hot) in &cases {
            let mut dev = Dev::open_i(config, 1);
            let booted = dev.replace_hot(0, hot, Some(&cold));
            let Ok(got) = booted else {
                need!(
                    false,
                    "inbox {label}, {what}: the boot runs and loses the session: {booted:?}"
                );
                continue;
            };
            premise!(
                got.has(Status::SessionLost),
                "inbox {label}, {what}: S-02, SessionLost: {:?}",
                got.out
            );
            need!(
                got.received.is_empty(),
                "inbox {label}, {what}: nothing released"
            );
        }
        // A valid wrapper is released under the id its fields name.
        let mut dev = Dev::open_i(config, 1);
        let hot = d.wrap(0, 9, content.len(), content, &inner);
        let booted = dev.replace_hot(0, &hot, Some(&cold));
        let got = booted.unwrap_or_else(|e| panic!("premise: boot: {e:?}"));
        let id = dev.id(0, 0, 9);
        dev.expect_release(
            &got.received,
            0,
            content,
            &id,
            &format!("inbox {label}, a valid wrapper"),
        );
        need!(
            !got.has(Status::SessionLost),
            "inbox {label}: a valid wrapper loads"
        );
    }
}

/// `i-old-build-reads-0x83`: the codec of a build without the feature reads
/// 0x83 as an unknown version (`decode_hot` and `decode_state` refuse it).
/// Today's node (the harness check's stand-in) loses the session (S-02,
/// `SessionLost`) and destroys nothing: the record is still on the medium.
/// With the build, the same medium loads and releases the body.
pub fn inb_old_build_reads_0x83() {
    let mut dev = Dev::open_i(NodeConfig::new(PROFILE), 1);
    let d = dev.d.clone();
    let (inner, cold) = plain_records(&mut dev);
    let hot = d.wrap(0, 5, 3, b"old", &inner);
    premise!(
        cairn_core::codec::decode_hot(&hot).is_err(),
        "the v3 codec refuses a 0x83 record"
    );
    premise!(
        cairn_core::codec::decode_state(&hot, &cold).is_err(),
        "decode_state refuses a 0x83 record"
    );
    let booted = dev.replace_hot(0, &hot, Some(&cold));
    let got = booted.unwrap_or_else(|e| panic!("premise: boot: {e:?}"));
    if inbox::BUILT {
        let id = dev.id(0, 0, 5);
        dev.expect_release(&got.received, 0, b"old", &id, "after the upgrade");
    } else {
        premise!(
            got.has(Status::SessionLost),
            "the old build: SessionLost: {:?}",
            got.out
        );
        premise!(
            crate::support::stored_hot(&dev.flash, 0).as_deref() == Some(hot.as_slice()),
            "the old build destroys nothing: the record is still on the medium"
        );
    }
}

/// Extra: no panic on any input. Random records behind the 0x83 tag boot
/// (S-02 or a load, never a panic), and random frames offered to a node
/// holding a body return a disposition.
pub fn inb_fuzz_no_panic() {
    let mut rng = XorShift(0x1b0c_5eed);
    let mut dev = Dev::open_i(NodeConfig::new(PROFILE), 1);
    let (inner, cold) = plain_records(&mut dev);
    let tag = dev.d.tag;
    for round in 0..24 {
        let mut hot = vec![tag];
        let n = rng.below(40);
        hot.extend((0..n).map(|_| rng.next() as u8));
        if round % 2 == 0 {
            hot.extend_from_slice(&inner);
        }
        let mut target = Dev::open_i(inbox::on(PROFILE), 1);
        let _ = target.replace_hot(0, &hot, Some(&cold));
    }
    let mut dev = Dev::holding(inbox::on(PROFILE), b"x");
    for _ in 0..64 {
        let len = rng.below(PROFILE.max_frame + 2);
        let frame: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let got = dev.offer(&frame);
        premise!(got.disposition.is_some(), "a disposition for every frame");
        need!(got.received.is_empty(), "a random frame releases nothing");
    }
}
