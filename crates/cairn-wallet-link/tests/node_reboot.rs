//! A signer reboot before its Done reaches the wallet (slice review of PR #26,
//! gap 2; ruling 15 of 2026-11-23 in `stages/00_design/output/decisions.md`).
//!
//! A new ferry has no memory of delivered ids, so the wallet's retransmission
//! is delivered again and the request is shown a second time. The ruling
//! keeps that behaviour and records why it is safe: the rebooted signer signs
//! nothing until the user confirms that display, by request id and digest.
//! The test also pins the liveness half: the retransmission completes even
//! though the wallet already held acks for pieces the rebooted signer never
//! saw (before the fix the wallet counted every piece acked, sent nothing and
//! waited for a Done forever).

mod support;

use cairn_core::node::{NodeConfig, Output};
use cairn_core::MESHTASTIC;
use cairn_wallet_link::adapters::node::{delivered, ferry_for, max_body, send_due, SendStop};
use cairn_wallet_link::address::Network;
use cairn_wallet_link::ferry::{FerryConfig, FerryEvent};
use cairn_wallet_link::protocol::{Decision, Message};
use cairn_wallet_link::signer::{Signer, SignerOutput, State, Summary, UserEvent};
use support::{build_psbt, carriers, fp, pair, test_key, test_pubkey, SeqEntropy, Spend, N};

fn config() -> FerryConfig {
    FerryConfig::new(max_body(&MESHTASTIC))
}

fn signer_for(sn: &N) -> Signer {
    Signer::new(
        &test_key(),
        Network::Testnet,
        ferry_for(sn, &fp(1), config()).unwrap(),
    )
    .unwrap()
}

/// Feed `frames` to the signer node; returns the summaries the signer asked
/// to display and the node's carrier frames back to the wallet.
fn to_signer(
    sn: &mut N,
    signer: &mut Signer,
    frames: Vec<Vec<u8>>,
    now: u64,
) -> (Vec<Summary>, Vec<SignerOutput>) {
    let mut shown = Vec::new();
    let mut other = Vec::new();
    for frame in frames {
        let out = sn.on_carrier(&frame);
        for b in delivered(&out, &fp(1)) {
            for so in signer.on_body(b, sn.session_th(&fp(1)), now) {
                match so {
                    SignerOutput::Display(s) => shown.push(s),
                    so => other.push(so),
                }
            }
        }
    }
    (shown, other)
}

fn to_wallet(
    wn: &mut N,
    wallet: &mut cairn_wallet_link::ferry::Ferry,
    frames: Vec<Vec<u8>>,
    now: u64,
) -> Vec<Message> {
    let mut got = Vec::new();
    for frame in frames {
        let out: Vec<Output> = wn.on_carrier(&frame);
        for b in delivered(&out, &fp(2)) {
            if let Ok(Some(m)) = wallet.on_body(b, wn.session_th(&fp(2)), now) {
                got.push(Message::decode(&m).unwrap());
            }
        }
    }
    got
}

/// D-BOOT (owner's ruling 2026-11-30, item 1): after a node booted, its
/// sends are refused (K-09) until its peer acknowledges its statement of the
/// boot. Both nodes tick, 60 s apart, every frame carried both ways, until
/// `booted`'s gate towards `peer` is open again. Statements deliver no body.
fn open_gate_after_boot(booted: &mut N, peer: &[u8; 32], other: &mut N, now: &mut u64) {
    for _ in 0..8 {
        if booted.max_user_body(peer).is_some() {
            return;
        }
        *now += 60_000;
        let mut to_other = carriers(&booted.tick(*now));
        for _ in 0..16 {
            let mut back = Vec::new();
            for frame in core::mem::take(&mut to_other) {
                back.extend(carriers(&other.on_carrier(&frame)));
            }
            back.extend(carriers(&other.tick(*now)));
            for frame in back {
                to_other.extend(carriers(&booted.on_carrier(&frame)));
            }
            if to_other.is_empty() {
                break;
            }
        }
    }
    assert!(
        booted.max_user_body(peer).is_some(),
        "the gate did not open"
    );
}

#[test]
fn a_signer_reboot_shows_the_request_again_and_signs_only_on_a_fresh_confirm() {
    let (mut wn, mut sn, _, _) = pair();
    let mut wallet = ferry_for(&wn, &fp(2), config()).unwrap();
    let mut signer = signer_for(&sn);
    let pk = test_pubkey();
    let psbt = build_psbt(
        &pk,
        &Spend {
            amounts: vec![40_000, 30_000, 20_000],
            pay: 50_000,
            fee: 700,
        },
        9,
    );
    let request = Message::SpendRequest {
        request_id: 7,
        psbt: psbt.clone(),
    };
    let id = wallet.submit(&request.encode().unwrap()).unwrap();
    let mut now = 1_000u64;

    // Round 1: the wallet's last piece is lost; the signer acks the rest and
    // the ack reaches the wallet.
    let (out, stop) = send_due(&mut wallet, &mut wn, &fp(2), now);
    assert_eq!(stop, SendStop::Done);
    let mut frames = carriers(&out);
    assert!(frames.len() >= 3, "the request needs several pieces");
    frames.pop();
    let (shown, _) = to_signer(&mut sn, &mut signer, frames, now);
    assert!(shown.is_empty());
    let (out, _) = send_due(&mut signer, &mut sn, &fp(1), now);
    assert!(to_wallet(&mut wn, &mut wallet, carriers(&out), now).is_empty());

    // Round 2: the last piece arrives and the request is shown; the signer's
    // Done is lost. The user sees the summary; the signer then reboots
    // before anyone confirms.
    now += config().rto_ms;
    let (out, _) = send_due(&mut wallet, &mut wn, &fp(2), now);
    let (shown, _) = to_signer(&mut sn, &mut signer, carriers(&out), now);
    assert_eq!(shown.len(), 1);
    let first = shown[0].clone();
    assert_eq!(first.request_id, 7);
    signer.on_user(UserEvent::Shown {
        request_id: 7,
        digest: first.digest,
    });
    let (out, _) = send_due(&mut signer, &mut sn, &fp(1), now);
    assert!(!carriers(&out).is_empty(), "the signer sent its Done");
    // ... and it is lost.
    let (mut sn, boot) = N::boot(
        sn.into_medium().reboot(),
        SeqEntropy { next: 7_000 },
        NodeConfig::new(MESHTASTIC),
    )
    .unwrap();
    to_wallet(&mut wn, &mut wallet, carriers(&boot), now);
    open_gate_after_boot(&mut sn, &fp(1), &mut wn, &mut now);
    let mut signer = signer_for(&sn);
    assert_eq!(signer.state(), State::Idle);

    // The wallet retransmits; the rebooted signer shows the request again.
    let mut again = None;
    for _ in 0..20 {
        now += config().rto_ms;
        let (out, stop) = send_due(&mut wallet, &mut wn, &fp(2), now);
        assert!(!matches!(stop, SendStop::Refused(_)), "{stop:?}");
        let (shown, _) = to_signer(&mut sn, &mut signer, carriers(&out), now);
        if let Some(s) = shown.into_iter().next() {
            again = Some(s);
        }
        let (out, _) = send_due(&mut signer, &mut sn, &fp(1), now);
        let got = to_wallet(&mut wn, &mut wallet, carriers(&out), now);
        assert!(got.is_empty(), "no response before a confirm: {got:?}");
        if again.is_some() && wallet.queued() == 0 {
            break;
        }
    }
    let again = again.expect("the rebooted signer never showed the retransmitted request");
    assert_eq!(again, first, "the same request and digest are shown again");
    assert_eq!(wallet.take_events(), vec![FerryEvent::Delivered(id)]);

    // Nothing is signed by the earlier display: a Confirm before this
    // display is reported Shown changes nothing.
    let confirm = UserEvent::Confirm {
        request_id: 7,
        digest: again.digest,
    };
    assert!(signer.on_user(confirm).is_empty());
    assert_eq!(signer.signatures(), 0);
    assert_eq!(signer.state(), State::Displaying);

    // The fresh confirm of this display signs once.
    signer.on_user(UserEvent::Shown {
        request_id: 7,
        digest: again.digest,
    });
    let out = signer.on_user(confirm);
    assert_eq!(
        out,
        vec![SignerOutput::Responded {
            request_id: 7,
            approved: true
        }]
    );
    assert_eq!(signer.signatures(), 3);
    let mut responses = Vec::new();
    for _ in 0..20 {
        now += config().rto_ms;
        let (out, _) = send_due(&mut signer, &mut sn, &fp(1), now);
        responses.extend(to_wallet(&mut wn, &mut wallet, carriers(&out), now));
        let (out, _) = send_due(&mut wallet, &mut wn, &fp(2), now);
        let (shown, _) = to_signer(&mut sn, &mut signer, carriers(&out), now);
        assert!(shown.is_empty());
        if signer.ferry().is_idle() && wallet.is_idle() {
            break;
        }
    }
    assert_eq!(responses.len(), 1, "the wallet got one response");
    assert!(matches!(
        &responses[0],
        Message::SpendResponse {
            request_id: 7,
            decision: Decision::Approve(_)
        }
    ));
    assert_eq!(signer.signatures(), 3);
}
