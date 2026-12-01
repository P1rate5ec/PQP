//! B0-U1: the btc application codec. Strict round trips, every truncation and
//! trailing byte refused, unknown version, kind and network refused, caps
//! enforced, no panic on any input. AI-written; no human review.

mod support;

use cairn_btc::codec::{
    AckOutcome, Body, CodecError, Message, Network, PayRequest, ProofOutcome, ProofReply,
    ProofTarget, RelayOutcome, BTC_TX_CAP, LIQUID_TX_CAP, MAX_BRANCH, MAX_HEADERS, MAX_LABEL,
    MAX_MONEY, MAX_SPENT, VERSION,
};
use cairn_btc::tx::TxOut;
use proptest::prelude::*;
use support::p2wpkh;

fn request(label: &str) -> PayRequest {
    PayRequest {
        script: p2wpkh(0x11),
        amount: 50_000,
        min_feerate: 1_000,
        expiry: 1_700_000_000,
        label: label.into(),
    }
}

/// The outputs a PayOffer's transaction spends: one P2WPKH (22-byte
/// script), one P2WSH or P2TR (34-byte script).
fn spent() -> Vec<TxOut> {
    vec![
        TxOut {
            value: 30_000,
            script_pubkey: p2wpkh(0x21).to_vec(),
        },
        TxOut {
            value: 25_000,
            script_pubkey: [vec![0x51, 0x20], vec![0x22; 32]].concat(),
        },
    ]
}

fn offer(tx: Vec<u8>) -> Body {
    Body::PayOffer { tx, spent: spent() }
}

fn reply(outcome: ProofOutcome) -> ProofReply {
    match outcome {
        ProofOutcome::Included => ProofReply {
            outcome,
            start_height: 5,
            headers: vec![[7u8; 80], [8u8; 80]],
            block_height: 6,
            branch: vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            position: 5,
            tx: vec![0xAA; 120],
        },
        ProofOutcome::Pending | ProofOutcome::Unknown => ProofReply {
            outcome,
            start_height: 0,
            headers: vec![],
            block_height: 0,
            branch: vec![],
            position: 0,
            tx: vec![],
        },
        ProofOutcome::Conflict => ProofReply {
            outcome,
            start_height: 0,
            headers: vec![],
            block_height: 0,
            branch: vec![],
            position: 0,
            tx: vec![0xBB; 90],
        },
    }
}

/// One valid message of every kind (and every reply outcome).
fn samples() -> Vec<Message> {
    let m = |network, id, body| Message { network, id, body };
    vec![
        m(Network::Regtest, 1, Body::PayRequest(request(""))),
        m(
            Network::Regtest,
            2,
            Body::PayRequest(request("coffee \u{2615}")),
        ),
        m(
            Network::Regtest,
            3,
            offer(vec![0x55; 251]),
        ),
        m(
            Network::LiquidRegtest,
            4,
            Body::PayAck {
                outcome: AckOutcome::Underpaid,
            },
        ),
        m(
            Network::Regtest,
            5,
            Body::RelayRequest {
                tx: vec![0x66; 343],
            },
        ),
        m(
            Network::Regtest,
            6,
            Body::RelayReport {
                txid: [9u8; 32],
                outcome: RelayOutcome::AlreadyKnown,
                mempool_min_feerate: 1_000,
                tip_height: 101,
                tip_hash: [0xEE; 32],
            },
        ),
        m(
            Network::Regtest,
            7,
            Body::ProofRequest {
                target: ProofTarget::Txid([4u8; 32]),
                best_height: 0,
                best_hash: [5u8; 32],
            },
        ),
        m(
            Network::Regtest,
            8,
            Body::ProofRequest {
                target: ProofTarget::Outpoint {
                    txid: [4u8; 32],
                    vout: 3,
                },
                best_height: 12,
                best_hash: [5u8; 32],
            },
        ),
        m(
            Network::Regtest,
            9,
            Body::ProofReply(reply(ProofOutcome::Included)),
        ),
        m(
            Network::Regtest,
            10,
            Body::ProofReply(reply(ProofOutcome::Pending)),
        ),
        m(
            Network::Regtest,
            11,
            Body::ProofReply(reply(ProofOutcome::Unknown)),
        ),
        m(
            Network::Regtest,
            12,
            Body::ProofReply(reply(ProofOutcome::Conflict)),
        ),
        m(
            Network::Regtest,
            u64::MAX,
            Body::Headers {
                start_height: 1,
                headers: vec![[3u8; 80]; 3],
            },
        ),
    ]
}

#[test]
fn every_kind_round_trips() {
    for msg in samples() {
        let bytes = msg.encode().expect("valid sample encodes");
        assert_eq!(bytes[0], VERSION);
        assert_eq!(Message::decode(&bytes), Ok(msg.clone()), "{msg:?}");
    }
}

#[test]
fn totals_match_the_draft() {
    // Draft section 2.2: header 11 bytes; PayRequest 51 + label; PayOffer
    // 14 + tx + the spent outputs (9 + script each); RelayRequest 13 + tx;
    // PayAck 12; RelayReport 84; ProofRequest 84;
    // ProofReply 28 + 80 h + 32 b + tx; Headers 16 + 80 c.
    let len = |b: Body| {
        Message {
            network: Network::Regtest,
            id: 0,
            body: b,
        }
        .encode()
        .unwrap()
        .len()
    };
    assert_eq!(len(Body::PayRequest(request(""))), 51);
    assert_eq!(len(Body::PayRequest(request(&"x".repeat(MAX_LABEL)))), 83);
    assert_eq!(len(offer(vec![1; 251])), 14 + 251 + (9 + 22) + (9 + 34));
    assert_eq!(len(Body::RelayRequest { tx: vec![1; 343] }), 13 + 343);
    assert_eq!(
        len(Body::PayAck {
            outcome: AckOutcome::Accepted
        }),
        12
    );
    let s = samples();
    assert_eq!(s[5].encode().unwrap().len(), 84);
    assert_eq!(s[6].encode().unwrap().len(), 84);
    assert_eq!(s[8].encode().unwrap().len(), 28 + 80 * 2 + 32 * 3 + 120);
    assert_eq!(s[9].encode().unwrap().len(), 28);
    assert_eq!(s[12].encode().unwrap().len(), 16 + 80 * 3);
}

#[test]
fn every_truncation_is_refused() {
    for msg in samples() {
        let bytes = msg.encode().unwrap();
        for cut in 0..bytes.len() {
            assert!(
                Message::decode(&bytes[..cut]).is_err(),
                "{msg:?} cut at {cut}"
            );
        }
    }
}

#[test]
fn a_trailing_byte_is_refused() {
    for msg in samples() {
        let mut bytes = msg.encode().unwrap();
        for extra in [0u8, 1, 0xFF] {
            bytes.push(extra);
            assert_eq!(
                Message::decode(&bytes),
                Err(CodecError::Trailing),
                "{msg:?}"
            );
            bytes.pop();
        }
    }
}

#[test]
fn unknown_version_kind_and_network_are_refused() {
    let good = samples()[0].encode().unwrap();
    for v in 0..=255u8 {
        if v != VERSION {
            let mut b = good.clone();
            b[0] = v;
            assert_eq!(Message::decode(&b), Err(CodecError::Version));
        }
    }
    for k in (0..=255u8).filter(|k| !(1..=8).contains(k)) {
        let mut b = good.clone();
        b[1] = k;
        assert_eq!(Message::decode(&b), Err(CodecError::Kind), "kind {k}");
    }
    for n in (0..=255u8).filter(|n| !(1..=2).contains(n)) {
        for msg in samples() {
            let mut b = msg.encode().unwrap();
            b[2] = n;
            assert_eq!(Message::decode(&b), Err(CodecError::Network), "network {n}");
        }
    }
}

#[test]
fn the_mainnet_byte_is_refused() {
    // Draft section 2.1: 0x00 names Bitcoin mainnet so that it can be refused.
    assert_eq!(Network::from_byte(0x00), None);
    for msg in samples() {
        let mut b = msg.encode().unwrap();
        b[2] = 0x00;
        assert_eq!(Message::decode(&b), Err(CodecError::Network));
    }
}

fn refused_both_ways(msg: Message, want: CodecError) {
    assert_eq!(msg.encode(), Err(want), "encode {msg:?}");
}

#[test]
fn pay_request_ranges() {
    let m = |r: PayRequest| Message {
        network: Network::Regtest,
        id: 1,
        body: Body::PayRequest(r),
    };
    let mut r = request("");
    r.amount = 0;
    refused_both_ways(m(r.clone()), CodecError::Range);
    r.amount = MAX_MONEY + 1;
    refused_both_ways(m(r.clone()), CodecError::Range);
    r.amount = MAX_MONEY;
    assert!(m(r.clone()).encode().is_ok());
    let r = request(&"y".repeat(MAX_LABEL + 1));
    refused_both_ways(m(r), CodecError::Range);
    let mut r = request("");
    r.script[1] = 0x20; // not P2WPKH
    refused_both_ways(m(r), CodecError::Range);

    // On the wire: amount 0, script_len 34, a non-UTF-8 label.
    let good = m(request("ab")).encode().unwrap();
    let mut b = good.clone();
    b[34..42].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = good.clone();
    b[34..42].copy_from_slice(&(MAX_MONEY + 1).to_be_bytes());
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = good.clone();
    b[11] = 34;
    assert!(Message::decode(&b).is_err());
    let mut b = good.clone();
    b[12] = 0x51; // witness version 1 is not P2WPKH
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = good.clone();
    let n = b.len();
    b[n - 2] = 0xC3; // a lone UTF-8 lead byte
    assert_eq!(Message::decode(&b), Err(CodecError::Utf8));
    let mut b = good;
    b[50] = (MAX_LABEL + 1) as u8;
    b.extend(std::iter::repeat_n(b'z', MAX_LABEL - 1));
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
}

#[test]
fn transaction_caps_per_network() {
    for (network, cap) in [
        (Network::Regtest, BTC_TX_CAP),
        (Network::LiquidRegtest, LIQUID_TX_CAP),
    ] {
        for body in [
            offer(vec![1; cap]),
            Body::RelayRequest { tx: vec![1; cap] },
        ] {
            let ok = Message {
                network,
                id: 1,
                body,
            };
            let bytes = ok.encode().unwrap();
            assert_eq!(Message::decode(&bytes), Ok(ok));
        }
        for body in [
            offer(vec![1; cap + 1]),
            Body::RelayRequest {
                tx: vec![1; cap + 1],
            },
            offer(vec![]),
        ] {
            refused_both_ways(
                Message {
                    network,
                    id: 1,
                    body,
                },
                CodecError::Range,
            );
        }
    }
    // A Liquid-sized transaction under a Bitcoin regtest network byte.
    let mut b = Message {
        network: Network::LiquidRegtest,
        id: 1,
        body: offer(vec![1; BTC_TX_CAP + 1]),
    }
    .encode()
    .unwrap();
    b[2] = Network::Regtest.byte();
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
}

/// The spent outputs a PayOffer carries (signature checks need them): one
/// to MAX_SPENT, each amount within MAX_MONEY, each script 22 or 34 bytes.
#[test]
fn pay_offer_spent_outputs_are_bounded() {
    let m = |spent: Vec<TxOut>| Message {
        network: Network::Regtest,
        id: 1,
        body: Body::PayOffer {
            tx: vec![1; 100],
            spent,
        },
    };
    let one = |value: u64, len: usize| TxOut {
        value,
        script_pubkey: vec![0; len],
    };
    for ok in [
        vec![one(MAX_MONEY, 22)],
        vec![one(0, 34); MAX_SPENT],
    ] {
        let msg = m(ok);
        assert_eq!(Message::decode(&msg.encode().unwrap()), Ok(msg));
    }
    for bad in [
        vec![],
        vec![one(1, 22); MAX_SPENT + 1],
        vec![one(MAX_MONEY + 1, 22)],
        vec![one(1, 21)],
        vec![one(1, 33)],
        vec![one(1, 0)],
    ] {
        refused_both_ways(m(bad), CodecError::Range);
    }
    // On the wire: count 0, and a script length of 23, are refused.
    let good = m(vec![one(5, 22)]).encode().unwrap();
    let at = 11 + 2 + 100;
    assert_eq!(good[at], 1);
    let mut b = good.clone();
    b[at] = 0;
    b.truncate(at + 1);
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = good.clone();
    b[at + 9] = 23;
    b.push(0);
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = good.clone();
    b[at + 1..at + 9].copy_from_slice(&(MAX_MONEY + 1).to_be_bytes());
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
}

#[test]
fn proof_reply_caps_and_consistency() {
    let m = |r: ProofReply| Message {
        network: Network::Regtest,
        id: 1,
        body: Body::ProofReply(r),
    };
    let mut r = reply(ProofOutcome::Included);
    r.headers = vec![[0u8; 80]; MAX_HEADERS + 1];
    refused_both_ways(m(r), CodecError::Range);
    let mut r = reply(ProofOutcome::Included);
    r.branch = vec![[0u8; 32]; MAX_BRANCH + 1];
    refused_both_ways(m(r), CodecError::Range);
    let mut r = reply(ProofOutcome::Included);
    r.position = 8; // 3 levels: positions 0 to 7
    refused_both_ways(m(r), CodecError::Range);
    let mut r = reply(ProofOutcome::Included);
    r.tx.clear();
    refused_both_ways(m(r), CodecError::Inconsistent);
    let mut r = reply(ProofOutcome::Included);
    r.block_height = 0;
    refused_both_ways(m(r), CodecError::Inconsistent);
    let mut r = reply(ProofOutcome::Pending);
    r.tx = vec![1];
    refused_both_ways(m(r), CodecError::Inconsistent);
    let mut r = reply(ProofOutcome::Unknown);
    r.headers = vec![[0u8; 80]];
    r.start_height = 1;
    refused_both_ways(m(r), CodecError::Inconsistent);
    let mut r = reply(ProofOutcome::Conflict);
    r.tx.clear();
    refused_both_ways(m(r), CodecError::Inconsistent);
    let mut r = reply(ProofOutcome::Conflict);
    r.branch = vec![[0u8; 32]]; // a branch without a block
    refused_both_ways(m(r), CodecError::Inconsistent);
    let mut r = reply(ProofOutcome::Included);
    r.headers.clear(); // start_height 5 with no header
    refused_both_ways(m(r), CodecError::Inconsistent);

    // A mined conflict is valid.
    let mut r = reply(ProofOutcome::Included);
    r.outcome = ProofOutcome::Conflict;
    let ok = m(r);
    assert_eq!(Message::decode(&ok.encode().unwrap()), Ok(ok));
}

#[test]
fn headers_caps() {
    let m = |n: usize| Message {
        network: Network::Regtest,
        id: 1,
        body: Body::Headers {
            start_height: 0,
            headers: vec![[0u8; 80]; n],
        },
    };
    refused_both_ways(m(0), CodecError::Range);
    refused_both_ways(m(MAX_HEADERS + 1), CodecError::Range);
    assert!(m(MAX_HEADERS).encode().is_ok());
}

#[test]
fn unknown_outcomes_and_targets_are_refused() {
    let s = samples();
    let mut b = s[3].encode().unwrap();
    b[11] = 7; // PayAck outcome
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = s[5].encode().unwrap();
    b[43] = 7; // RelayReport outcome
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = s[6].encode().unwrap();
    b[11] = 3; // ProofRequest target
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = s[6].encode().unwrap();
    b[44..48].copy_from_slice(&1u32.to_be_bytes()); // vout set on a txid target
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
    let mut b = s[9].encode().unwrap();
    b[11] = 5; // ProofReply outcome
    assert_eq!(Message::decode(&b), Err(CodecError::Range));
}

fn any_message() -> impl Strategy<Value = Message> {
    let network = prop_oneof![Just(Network::Regtest), Just(Network::LiquidRegtest)];
    let tx = proptest::collection::vec(any::<u8>(), 1..400);
    let body = prop_oneof![
        (
            any::<[u8; 20]>(),
            1..=MAX_MONEY,
            any::<u32>(),
            any::<u32>(),
            "[a-z ]{0,32}"
        )
            .prop_map(|(h, amount, min_feerate, expiry, label)| {
                let mut script = [0u8; 22];
                script[1] = 0x14;
                script[2..].copy_from_slice(&h);
                Body::PayRequest(PayRequest {
                    script,
                    amount,
                    min_feerate,
                    expiry,
                    label,
                })
            }),
        (
            tx.clone(),
            proptest::collection::vec(
                (0..=MAX_MONEY, any::<bool>(), any::<u8>()).prop_map(|(value, long, b)| TxOut {
                    value,
                    script_pubkey: vec![b; if long { 34 } else { 22 }],
                }),
                1..4
            )
        )
            .prop_map(|(tx, spent)| Body::PayOffer { tx, spent }),
        tx.clone().prop_map(|tx| Body::RelayRequest { tx }),
        (0..7u8).prop_map(|o| Body::PayAck {
            outcome: [
                AckOutcome::Accepted,
                AckOutcome::Underpaid,
                AckOutcome::WrongScript,
                AckOutcome::FeerateTooLow,
                AckOutcome::Expired,
                AckOutcome::Malformed,
                AckOutcome::Busy,
            ][o as usize]
        }),
        (
            any::<[u8; 32]>(),
            0..7u8,
            any::<u32>(),
            any::<u32>(),
            any::<[u8; 32]>()
        )
            .prop_map(|(txid, o, f, h, tip)| Body::RelayReport {
                txid,
                outcome: [
                    RelayOutcome::Accepted,
                    RelayOutcome::AlreadyKnown,
                    RelayOutcome::Conflict,
                    RelayOutcome::RefusedInvalid,
                    RelayOutcome::RefusedFeerate,
                    RelayOutcome::RefusedRateLimited,
                    RelayOutcome::RefusedNetwork,
                ][o as usize],
                mempool_min_feerate: f,
                tip_height: h,
                tip_hash: tip,
            }),
        (
            any::<[u8; 32]>(),
            proptest::option::of(any::<u32>()),
            any::<u32>(),
            any::<[u8; 32]>()
        )
            .prop_map(|(txid, vout, best_height, best_hash)| Body::ProofRequest {
                target: match vout {
                    None => ProofTarget::Txid(txid),
                    Some(vout) => ProofTarget::Outpoint { txid, vout },
                },
                best_height,
                best_hash,
            }),
        (
            1..=MAX_HEADERS,
            1..=MAX_BRANCH,
            any::<u32>(),
            1..u32::MAX,
            tx.clone()
        )
            .prop_map(
                |(h, b, pos, block_height, tx)| Body::ProofReply(ProofReply {
                    outcome: ProofOutcome::Included,
                    start_height: block_height,
                    headers: vec![[0x42; 80]; h],
                    block_height,
                    branch: vec![[0x24; 32]; b],
                    position: pos % (1u32 << b),
                    tx,
                })
            ),
        (any::<u32>(), 1..=MAX_HEADERS).prop_map(|(s, n)| Body::Headers {
            start_height: s,
            headers: vec![[1u8; 80]; n]
        }),
    ];
    (network, any::<u64>(), body).prop_map(|(network, id, body)| Message { network, id, body })
}

proptest! {
    #[test]
    fn valid_messages_round_trip(msg in any_message()) {
        let bytes = msg.encode().unwrap();
        prop_assert_eq!(Message::decode(&bytes), Ok(msg));
    }

    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = Message::decode(&bytes);
    }

    #[test]
    fn mutated_messages_decode_canonically_or_not_at_all(
        msg in any_message(),
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..4),
    ) {
        let mut bytes = msg.encode().unwrap();
        for (at, x) in flips {
            let i = at % bytes.len();
            bytes[i] ^= x | 1;
        }
        if let Ok(m) = Message::decode(&bytes) {
            // Whatever decodes is canonical: it encodes back to the same bytes.
            prop_assert_eq!(m.encode().unwrap(), bytes);
        }
    }
}
