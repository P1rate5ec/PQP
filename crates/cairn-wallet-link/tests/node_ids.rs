//! Ferry ids over a node (review finding on `Ferry::new`'s `first_id`): the
//! adapter derives the first id from the session's send position, so a
//! restarted sender never reuses an id the receiver has already delivered
//! (which the receiver would drop as a duplicate), and `send_due` refuses a
//! ferry that was not built for its peer.

mod support;

use cairn_core::node::{NodeConfig, Output};
use cairn_core::MESHTASTIC;
use cairn_wallet_link::adapters::node::{
    delivered, ferry_for, first_id, max_body, send_due, SendStop,
};
use cairn_wallet_link::ferry::{Ferry, FerryConfig};
use support::{carriers, fp, pair, SeqEntropy, N};

fn config() -> FerryConfig {
    FerryConfig::new(max_body(&MESHTASTIC))
}

/// Lossless rounds between wallet (`fp(1)`) and signer (`fp(2)`) until the
/// signer side delivered a message; returns it.
fn carry(
    wn: &mut N,
    wallet: &mut Ferry,
    sn: &mut N,
    signer: &mut Ferry,
    pending: &mut Vec<Vec<u8>>,
    now: &mut u64,
) -> Option<Vec<u8>> {
    let mut got = None;
    for _ in 0..20 {
        *now += 1_000;
        let (out, stop) = send_due(wallet, wn, &fp(2), *now);
        assert_eq!(stop, SendStop::Done);
        pending.extend(carriers(&out));
        for frame in core::mem::take(pending) {
            let out = sn.on_carrier(&frame);
            for b in delivered(&out, &fp(1)) {
                if let Ok(Some(m)) = signer.on_body(b, sn.session_th(&fp(1)), *now) {
                    got = Some(m);
                }
            }
        }
        let (out, _) = send_due(signer, sn, &fp(1), *now);
        for frame in carriers(&out) {
            let out: Vec<Output> = wn.on_carrier(&frame);
            for b in delivered(&out, &fp(2)) {
                let _ = wallet.on_body(b, wn.session_th(&fp(2)), *now);
            }
        }
        if got.is_some() && wallet.queued() == 0 {
            break;
        }
    }
    got
}

/// D-BOOT (owner's ruling 2026-11-30, item 1): after the wallet's node
/// booted, its sends are refused (K-09) until the signer acknowledges its
/// statement of the boot. Both nodes tick, a second apart, every frame
/// carried both ways (the boot outputs in `pending` first), until the
/// wallet's gate is open again.
fn open_gate_after_boot(wn: &mut N, sn: &mut N, pending: &mut Vec<Vec<u8>>, now: &mut u64) {
    for _ in 0..8 {
        if wn.max_user_body(&fp(2)).is_some() {
            return;
        }
        *now += 60_000;
        pending.extend(carriers(&wn.tick(*now)));
        for _ in 0..16 {
            let mut back = Vec::new();
            for frame in core::mem::take(pending) {
                back.extend(carriers(&sn.on_carrier(&frame)));
            }
            back.extend(carriers(&sn.tick(*now)));
            for frame in back {
                pending.extend(carriers(&wn.on_carrier(&frame)));
            }
            if pending.is_empty() {
                break;
            }
        }
    }
    assert!(wn.max_user_body(&fp(2)).is_some(), "the gate did not open");
}

#[test]
fn an_unbound_ferry_is_refused() {
    let (mut wn, sn, _, _) = pair();
    let mut bare = Ferry::new(config(), 1).unwrap();
    bare.submit(b"x").unwrap();
    let (out, stop) = send_due(&mut bare, &mut wn, &fp(2), 0);
    assert_eq!(stop, SendStop::Unbound);
    assert!(out.is_empty());
    // Bound, but to another peer.
    let mut other = ferry_for(&sn, &fp(1), config()).unwrap();
    other.submit(b"x").unwrap();
    let (out, stop) = send_due(&mut other, &mut wn, &fp(2), 0);
    assert_eq!(stop, SendStop::Unbound);
    assert!(out.is_empty());
    assert_eq!(bare.queued(), 1);
    assert!(ferry_for(&wn, &fp(9), config()).is_err());
}

#[test]
fn a_restarted_sender_never_reuses_an_id() {
    let (mut wn, mut sn, _, _) = pair();
    let mut signer = ferry_for(&sn, &fp(1), config()).unwrap();
    let mut wallet = ferry_for(&wn, &fp(2), config()).unwrap();
    let (mut pending, mut now) = (Vec::new(), 0u64);
    let first = wallet.submit(b"one").unwrap();
    let got = carry(
        &mut wn,
        &mut wallet,
        &mut sn,
        &mut signer,
        &mut pending,
        &mut now,
    );
    assert_eq!(got.as_deref(), Some(&b"one"[..]));

    // The wallet restarts: its node reboots from the medium and it builds a
    // new ferry. The signer's ferry lives on and remembers id `first`.
    let before = first_id(&wn, &fp(2)).unwrap();
    let (mut wn, boot_out) = N::boot(
        wn.into_medium().reboot(),
        SeqEntropy { next: 50 },
        NodeConfig::new(MESHTASTIC),
    )
    .unwrap();
    pending.extend(carriers(&boot_out));
    let after = first_id(&wn, &fp(2)).unwrap();
    assert!(after >= before, "the send position went back after a boot");
    let mut wallet = ferry_for(&wn, &fp(2), config()).unwrap();
    let second = wallet.submit(b"two").unwrap();
    assert!(second > first);
    open_gate_after_boot(&mut wn, &mut sn, &mut pending, &mut now);
    let got = carry(
        &mut wn,
        &mut wallet,
        &mut sn,
        &mut signer,
        &mut pending,
        &mut now,
    );
    assert_eq!(
        got.as_deref(),
        Some(&b"two"[..]),
        "the restarted sender's message was dropped"
    );
}
