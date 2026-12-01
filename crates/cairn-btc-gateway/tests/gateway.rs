//! B0-U5: the gateway over a mock regtest chain. A relayed transaction is
//! submitted once whatever the number of copies; a replacement is reported
//! as a conflict at the first requester's next proof request; a proof reply
//! verifies under B0-U3; a non-regtest request is refused with nothing
//! submitted. AI-written; no human review.

use cairn_btc::chain::{HeaderChain, REGTEST_GENESIS_HASH, U256};
use cairn_btc::codec::{
    Body, CodecError, Message, Network, PayRequest, ProofOutcome, ProofReply, ProofTarget,
    RelayOutcome,
};
use cairn_btc::ladder::{Payment, Policy, Step};
use cairn_btc::tx::Transaction;
use cairn_btc_gateway::mock::MockChain;
use cairn_btc_gateway::{ChainBackend, Gateway, GatewayConfig, GatewayError};
use proptest::prelude::*;

#[path = "../../cairn-btc/tests/support/mod.rs"]
mod support;
use support::{sign, spk, Key, Spend};

/// A payment from the test key `Wpkh(3)`'s output `(fid, 0)` of `amount`,
/// signed (SIGHASH_ALL), and the outputs it spends.
fn signed(
    fid: [u8; 32],
    amount: u64,
    outputs: &[(u64, Vec<u8>)],
) -> (Vec<u8>, Vec<cairn_btc::tx::TxOut>) {
    sign(
        &[Spend {
            txid: fid,
            vout: 0,
            key: Key::Wpkh(3),
            amount,
        }],
        outputs,
        0,
    )
}

const CONFIG: GatewayConfig = GatewayConfig {
    per_peer_limit: 100,
    window: 60,
    max_peers: 16,
    max_seen: 64,
};
const POLICY: Policy = Policy {
    funding_depth: 1,
    final_depth: 2,
};

fn p2wpkh(tag: u8) -> Vec<u8> {
    let mut s = vec![tag; 22];
    s[0] = 0;
    s[1] = 0x14;
    s
}

/// A segwit spend of `inputs` (txid, vout), paying `outputs`, with a dummy
/// witness (B0 checks no signature; neither does the mock).
fn spend(inputs: &[([u8; 32], u32)], outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut t = 2u32.to_le_bytes().to_vec();
    t.extend_from_slice(&[0, 1, inputs.len() as u8]);
    for (txid, vout) in inputs {
        t.extend_from_slice(txid);
        t.extend_from_slice(&vout.to_le_bytes());
        t.extend_from_slice(&[0, 0xFD, 0xFF, 0xFF, 0xFF]);
    }
    t.push(outputs.len() as u8);
    for (v, s) in outputs {
        t.extend_from_slice(&v.to_le_bytes());
        t.push(s.len() as u8);
        t.extend_from_slice(s);
    }
    for _ in inputs {
        t.extend_from_slice(&[2, 71]);
        t.extend_from_slice(&[0x30; 71]);
        t.push(33);
        t.extend_from_slice(&[0x02; 33]);
    }
    t.extend_from_slice(&[0; 4]);
    t
}

fn txid(raw: &[u8]) -> [u8; 32] {
    Transaction::parse(raw).unwrap().txid()
}

fn relay(network: Network, id: u64, tx: &[u8]) -> Vec<u8> {
    Message {
        network,
        id,
        body: Body::RelayRequest { tx: tx.to_vec() },
    }
    .encode()
    .unwrap()
}

fn report(bytes: &[u8]) -> ([u8; 32], RelayOutcome) {
    match Message::decode(bytes).unwrap().body {
        Body::RelayReport { txid, outcome, .. } => (txid, outcome),
        b => panic!("not a report: {b:?}"),
    }
}

fn proof_request(id: u64, target: ProofTarget, chain: &HeaderChain) -> Vec<u8> {
    Message {
        network: Network::Regtest,
        id,
        body: Body::ProofRequest {
            target,
            best_height: chain.tip_height(),
            best_hash: chain.tip_hash(),
        },
    }
    .encode()
    .unwrap()
}

fn proof_reply(bytes: &[u8]) -> ProofReply {
    match Message::decode(bytes).unwrap().body {
        Body::ProofReply(r) => r,
        b => panic!("not a proof reply: {b:?}"),
    }
}

fn gateway() -> Gateway<MockChain> {
    Gateway::new(MockChain::regtest(), CONFIG).unwrap()
}

#[test]
fn the_gateway_starts_only_on_a_regtest_node() {
    assert_eq!(MockChain::regtest().chain_name(), "regtest");
    assert_eq!(MockChain::regtest().genesis_hash(), REGTEST_GENESIS_HASH);
    assert_eq!(
        cairn_btc::chain::ChainParams::regtest().genesis_hash(),
        REGTEST_GENESIS_HASH
    );
    assert!(Gateway::new(MockChain::regtest(), CONFIG).is_ok());
    let r = Gateway::new(
        MockChain::with_identity("main", REGTEST_GENESIS_HASH),
        CONFIG,
    );
    assert_eq!(r.err(), Some(GatewayError::NotRegtest));
    let r = Gateway::new(MockChain::with_identity("regtest", [1; 32]), CONFIG);
    assert_eq!(r.err(), Some(GatewayError::NotRegtest));
    let bad = GatewayConfig {
        per_peer_limit: 0,
        ..CONFIG
    };
    assert_eq!(
        Gateway::new(MockChain::regtest(), bad).err(),
        Some(GatewayError::Config)
    );
}

#[test]
fn a_relayed_transaction_is_submitted_once_whatever_the_copies() {
    let mut g = gateway();
    let f = g.backend_mut().fund(&p2wpkh(0x33), &[100_000]);
    let pay = spend(&[(txid(&f), 0)], &[(90_000, p2wpkh(0x11))]);
    let mut outcomes = vec![];
    for (k, peer) in [1u64, 1, 2, 3, 2].into_iter().enumerate() {
        let r = g
            .on_message(peer, 0, &relay(Network::Regtest, k as u64, &pay))
            .unwrap();
        let (id, o) = report(&r);
        assert_eq!(id, txid(&pay));
        assert_eq!(Message::decode(&r).unwrap().id, k as u64);
        outcomes.push(o);
    }
    assert_eq!(g.backend().submissions(), 1);
    assert_eq!(outcomes[0], RelayOutcome::Accepted);
    assert!(outcomes[1..]
        .iter()
        .all(|o| *o == RelayOutcome::AlreadyKnown));
}

#[test]
fn a_non_regtest_request_is_refused_with_nothing_submitted() {
    let mut g = gateway();
    let f = g.backend_mut().fund(&p2wpkh(0x33), &[100_000]);
    let pay = spend(&[(txid(&f), 0)], &[(90_000, p2wpkh(0x11))]);
    let r = g
        .on_message(1, 0, &relay(Network::LiquidRegtest, 1, &pay))
        .unwrap();
    assert_eq!(report(&r).1, RelayOutcome::RefusedNetwork);
    // The mainnet byte does not even decode.
    let mut b = relay(Network::Regtest, 2, &pay);
    b[2] = 0x00;
    assert_eq!(
        g.on_message(1, 0, &b),
        Err(GatewayError::Decode(CodecError::Network))
    );
    let mut b = relay(Network::Regtest, 3, &pay);
    b[2] = 0x03;
    assert_eq!(
        g.on_message(1, 0, &b),
        Err(GatewayError::Decode(CodecError::Network))
    );
    assert_eq!(g.backend().submissions(), 0);
    let chain = HeaderChain::regtest(U256::ZERO, 100).unwrap();
    let mut q = proof_request(4, ProofTarget::Txid(txid(&pay)), &chain);
    q[2] = Network::LiquidRegtest.byte();
    assert_eq!(g.on_message(1, 0, &q), Err(GatewayError::Network));
}

#[test]
fn invalid_and_underpaying_transactions_are_refused() {
    let mut g = gateway();
    let f = g.backend_mut().fund(&p2wpkh(0x33), &[100_000]);
    let r = g
        .on_message(1, 0, &relay(Network::Regtest, 1, &[1, 2, 3]))
        .unwrap();
    assert_eq!(report(&r).1, RelayOutcome::RefusedInvalid);
    assert_eq!(
        g.backend().submissions(),
        0,
        "unparseable bytes never reach the node"
    );
    // Spends an outpoint that does not exist.
    let ghost = spend(&[([9; 32], 0)], &[(1_000, p2wpkh(0x11))]);
    assert_eq!(
        report(
            &g.on_message(1, 0, &relay(Network::Regtest, 2, &ghost))
                .unwrap()
        )
        .1,
        RelayOutcome::RefusedInvalid
    );
    // Outputs above inputs.
    let over = spend(&[(txid(&f), 0)], &[(100_001, p2wpkh(0x11))]);
    assert_eq!(
        report(
            &g.on_message(1, 0, &relay(Network::Regtest, 3, &over))
                .unwrap()
        )
        .1,
        RelayOutcome::RefusedInvalid
    );
    // A fee below the mempool minimum (1000 sat/kvB): 10 sat.
    let cheap = spend(&[(txid(&f), 0)], &[(99_990, p2wpkh(0x11))]);
    assert_eq!(
        report(
            &g.on_message(1, 0, &relay(Network::Regtest, 4, &cheap))
                .unwrap()
        )
        .1,
        RelayOutcome::RefusedFeerate
    );
    // A refused transaction is not remembered as known: a later valid copy goes through.
    let ok = spend(&[(txid(&f), 0)], &[(90_000, p2wpkh(0x11))]);
    assert_eq!(
        report(
            &g.on_message(1, 0, &relay(Network::Regtest, 5, &ok))
                .unwrap()
        )
        .1,
        RelayOutcome::Accepted
    );
}

#[test]
fn requests_are_rate_limited_per_peer() {
    let cfg = GatewayConfig {
        per_peer_limit: 3,
        window: 60,
        max_peers: 2,
        max_seen: 64,
    };
    let mut g = Gateway::new(MockChain::regtest(), cfg).unwrap();
    let f = g
        .backend_mut()
        .fund(&p2wpkh(0x33), &[100_000, 100_000, 100_000, 100_000]);
    let fid = txid(&f);
    let txs: Vec<Vec<u8>> = (0..4)
        .map(|v| spend(&[(fid, v)], &[(90_000, p2wpkh(0x11))]))
        .collect();
    for (k, tx) in txs.iter().take(3).enumerate() {
        assert_eq!(
            report(
                &g.on_message(7, 10, &relay(Network::Regtest, k as u64, tx))
                    .unwrap()
            )
            .1,
            RelayOutcome::Accepted
        );
    }
    let r = g
        .on_message(7, 59, &relay(Network::Regtest, 3, &txs[3]))
        .unwrap();
    assert_eq!(report(&r).1, RelayOutcome::RefusedRateLimited);
    assert_eq!(g.backend().submissions(), 3);
    // Another peer, and the next window, are served.
    assert_eq!(
        report(
            &g.on_message(8, 59, &relay(Network::Regtest, 4, &txs[3]))
                .unwrap()
        )
        .1,
        RelayOutcome::Accepted
    );
    assert_eq!(
        report(
            &g.on_message(7, 60, &relay(Network::Regtest, 5, &txs[3]))
                .unwrap()
        )
        .1,
        RelayOutcome::AlreadyKnown
    );
    // A third peer takes the slot of peer 8, idle in this window; a fourth
    // finds every slot active in this window and does not fit.
    assert_eq!(
        report(
            &g.on_message(9, 60, &relay(Network::Regtest, 6, &txs[3]))
                .unwrap()
        )
        .1,
        RelayOutcome::AlreadyKnown
    );
    assert_eq!(
        g.on_message(10, 61, &relay(Network::Regtest, 7, &txs[3])),
        Err(GatewayError::PeerTableFull)
    );
}

/// Harden-later item of B0-U5: a full peer table evicts a peer with no
/// request in the current window (its count would reset anyway, so no rate
/// limit is lost); peers active in this window are never evicted.
#[test]
fn idle_peers_are_evicted_when_the_table_is_full() {
    let cfg = GatewayConfig {
        per_peer_limit: 2,
        window: 60,
        max_peers: 2,
        max_seen: 64,
    };
    let mut g = Gateway::new(MockChain::regtest(), cfg).unwrap();
    let f = g.backend_mut().fund(&p2wpkh(0x33), &[100_000]);
    let tx = spend(&[(txid(&f), 0)], &[(90_000, p2wpkh(0x11))]);
    let ask = |g: &mut Gateway<MockChain>, peer: u64, now: u64| {
        g.on_message(peer, now, &relay(Network::Regtest, 1, &tx))
            .map(|r| report(&r).1)
    };
    assert!(ask(&mut g, 1, 0).is_ok());
    assert!(ask(&mut g, 2, 0).is_ok());
    assert_eq!(ask(&mut g, 3, 59), Err(GatewayError::PeerTableFull));
    // Peer 1 uses its whole limit in window 1; peer 2 stays idle.
    assert!(ask(&mut g, 1, 60).is_ok());
    assert!(ask(&mut g, 1, 61).is_ok());
    assert_eq!(ask(&mut g, 1, 62), Ok(RelayOutcome::RefusedRateLimited));
    // Peer 3 takes idle peer 2's slot; peer 1 keeps its exhausted count.
    assert_eq!(ask(&mut g, 3, 63), Ok(RelayOutcome::AlreadyKnown));
    assert_eq!(ask(&mut g, 1, 64), Ok(RelayOutcome::RefusedRateLimited));
    // Now both slots are active in window 1: peer 2 does not fit.
    assert_eq!(ask(&mut g, 2, 65), Err(GatewayError::PeerTableFull));
}

#[test]
fn a_proof_reply_verifies_under_the_header_chain_and_drives_the_ladder() {
    let mut g = gateway();
    let f = g.backend_mut().fund(&spk(Key::Wpkh(3)), &[100_000]);
    let fid = txid(&f);
    let (pay, spent) = signed(fid, 100_000, &[(90_000, p2wpkh(0x11))]);
    let request = PayRequest {
        script: p2wpkh(0x11).try_into().unwrap(),
        amount: 90_000,
        min_feerate: 1_000,
        expiry: 10,
        label: "".into(),
    };
    let mut payment = Payment::offer(1, request, &pay, &spent, 0, 0).unwrap();
    let mut chain = HeaderChain::regtest(U256::ZERO, 1000).unwrap();

    let r = g
        .on_message(1, 0, &relay(Network::Regtest, 1, &pay))
        .unwrap();
    let (id, o) = report(&r);
    payment.on_relay_report(id, o).unwrap();
    // B-M2: the gateway's word alone is a note, not a step.
    assert!(payment.relay_reported());
    assert_eq!(payment.step(&chain, &POLICY), Step::Offered);

    // Pending until mined.
    let r = proof_reply(
        &g.on_message(1, 0, &proof_request(2, ProofTarget::Txid(id), &chain))
            .unwrap(),
    );
    assert_eq!(r.outcome, ProofOutcome::Pending);
    let h = g.backend_mut().mine();

    let r = proof_reply(
        &g.on_message(1, 0, &proof_request(3, ProofTarget::Txid(id), &chain))
            .unwrap(),
    );
    assert_eq!(r.outcome, ProofOutcome::Included);
    assert_eq!(r.block_height, h);
    assert_eq!(r.start_height, 1);
    chain.accept(&r.headers).unwrap();
    assert_eq!(chain.tip_hash(), g.backend().tip().1);
    let t = Transaction::parse(&r.tx).unwrap();
    assert_eq!(
        chain
            .prove(&t, r.block_height, &r.branch, r.position)
            .unwrap()
            .1,
        1
    );
    payment
        .on_inclusion_proof(&chain, &r.tx, r.block_height, &r.branch, r.position)
        .unwrap();
    assert_eq!(payment.step(&chain, &POLICY), Step::Confirmed(1));

    // The funding proof by outpoint.
    let r = proof_reply(
        &g.on_message(
            1,
            0,
            &proof_request(4, ProofTarget::Outpoint { txid: fid, vout: 0 }, &chain),
        )
        .unwrap(),
    );
    assert_eq!(r.outcome, ProofOutcome::Included);
    assert!(
        r.headers.is_empty(),
        "the requester already holds every header"
    );
    payment
        .on_funding_proof(&chain, &r.tx, r.block_height, &r.branch, r.position)
        .unwrap();

    // One more block, headers only from the requester's tip: Final.
    g.backend_mut().mine();
    let r = proof_reply(
        &g.on_message(1, 0, &proof_request(5, ProofTarget::Txid(id), &chain))
            .unwrap(),
    );
    assert_eq!(r.headers.len(), 1);
    assert_eq!(r.start_height, chain.tip_height() + 1);
    chain.accept(&r.headers).unwrap();
    assert_eq!(payment.step(&chain, &POLICY), Step::Final);

    // Unknown transaction.
    let r = proof_reply(
        &g.on_message(1, 0, &proof_request(6, ProofTarget::Txid([5; 32]), &chain))
            .unwrap(),
    );
    assert_eq!(r.outcome, ProofOutcome::Unknown);
}

#[test]
fn a_replacement_is_reported_as_conflict_to_the_first_requester() {
    let mut g = gateway();
    let f = g.backend_mut().fund(&spk(Key::Wpkh(3)), &[100_000]);
    let fid = txid(&f);
    let (first, spent) = signed(fid, 100_000, &[(99_000, p2wpkh(0x11))]); // fee 1,000
    let low = spend(&[(fid, 0)], &[(99_500, p2wpkh(0x44))]); // fee 500: does not beat it
    let replacement = spend(&[(fid, 0)], &[(95_000, p2wpkh(0x55))]); // fee 5,000
    let request = PayRequest {
        script: p2wpkh(0x11).try_into().unwrap(),
        amount: 99_000,
        min_feerate: 0,
        expiry: 10,
        label: "".into(),
    };
    let mut payment = Payment::offer(1, request, &first, &spent, 0, 0).unwrap();
    let mut chain = HeaderChain::regtest(U256::ZERO, 1000).unwrap();

    assert_eq!(
        report(
            &g.on_message(1, 0, &relay(Network::Regtest, 1, &first))
                .unwrap()
        )
        .1,
        RelayOutcome::Accepted
    );
    assert_eq!(
        report(
            &g.on_message(2, 0, &relay(Network::Regtest, 2, &low))
                .unwrap()
        )
        .1,
        RelayOutcome::Conflict
    );
    // Full replace-by-fee: a higher fee replaces it.
    assert_eq!(
        report(
            &g.on_message(2, 0, &relay(Network::Regtest, 3, &replacement))
                .unwrap()
        )
        .1,
        RelayOutcome::Accepted
    );

    // The first requester's next proof request: conflict, not yet mined.
    let r = proof_reply(
        &g.on_message(
            1,
            0,
            &proof_request(4, ProofTarget::Txid(txid(&first)), &chain),
        )
        .unwrap(),
    );
    assert_eq!(r.outcome, ProofOutcome::Conflict);
    assert_eq!(r.tx, replacement);
    assert_eq!(r.block_height, 0);
    assert_eq!(
        payment.step(&chain, &POLICY),
        Step::Offered,
        "an unmined conflict is not evidence"
    );

    // Mined: a checked conflict proof.
    g.backend_mut().mine();
    let r = proof_reply(
        &g.on_message(
            1,
            0,
            &proof_request(5, ProofTarget::Txid(txid(&first)), &chain),
        )
        .unwrap(),
    );
    assert_eq!(r.outcome, ProofOutcome::Conflict);
    chain.accept(&r.headers).unwrap();
    payment
        .on_conflict_proof(&chain, &r.tx, r.block_height, &r.branch, r.position)
        .unwrap();
    assert_eq!(payment.step(&chain, &POLICY), Step::Conflicted);

    // A copy of the first transaction after the block: conflict, nothing new.
    assert_eq!(
        report(
            &g.on_message(1, 0, &relay(Network::Regtest, 6, &first))
                .unwrap()
        )
        .1,
        RelayOutcome::Conflict
    );
}

#[test]
fn a_double_spend_mined_by_another_path_is_a_conflict() {
    let mut g = gateway();
    let f = g.backend_mut().fund(&p2wpkh(0x33), &[100_000]);
    let fid = txid(&f);
    let first = spend(&[(fid, 0)], &[(99_000, p2wpkh(0x11))]);
    let other = spend(&[(fid, 0)], &[(99_500, p2wpkh(0x66))]);
    let chain = HeaderChain::regtest(U256::ZERO, 1000).unwrap();
    g.on_message(1, 0, &relay(Network::Regtest, 1, &first))
        .unwrap();
    g.backend_mut().mine_external(&other);
    let r = proof_reply(
        &g.on_message(
            1,
            0,
            &proof_request(2, ProofTarget::Txid(txid(&first)), &chain),
        )
        .unwrap(),
    );
    assert_eq!(r.outcome, ProofOutcome::Conflict);
    assert_eq!(r.tx, other);
    assert!(r.block_height >= 1);
}

#[test]
fn other_kinds_are_not_answered() {
    let mut g = gateway();
    let m = Message {
        network: Network::Regtest,
        id: 1,
        body: Body::PayAck {
            outcome: cairn_btc::codec::AckOutcome::Accepted,
        },
    };
    assert_eq!(
        g.on_message(1, 0, &m.encode().unwrap()),
        Err(GatewayError::UnexpectedKind)
    );
}

proptest! {
    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut g = gateway();
        let _ = g.on_message(1, 0, &bytes);
        let mut b = bytes.clone();
        if b.len() > 11 {
            b[0] = 1;
            b[1] = 4;
            b[2] = 1;
            let _ = g.on_message(1, 0, &b);
        }
    }
}
