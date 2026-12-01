//! B0-U7, gateway and mock-chain parts: payee, payer and gateway in one
//! process, exchanging encoded btc application messages over a lossy link
//! (20% loss, 10% duplicates, random reordering, seeded). No session and no
//! ferry yet: the plan's session part waits for the Stage 0 exit gate and
//! the core's type 0x03, so each side retries at the application level
//! instead. The payer signs with a test key, standing in for the wallet
//! link's signer. Regtest only; AI-written; no human review.
//!
//! Oracle: exactly one outcome per request whatever the copies (one PayAck
//! value, one ladder record, one submission to the node); Final only when
//! the payee's own chain holds the mock's block at the policy depth; a
//! replacement sent by another path reaches Conflicted and never Final; no
//! key's bytes in any message.

#[path = "../../cairn-btc/tests/support/mod.rs"]
mod support;

use cairn_btc::chain::{HeaderChain, U256};
use cairn_btc::codec::{
    AckOutcome, Body, Message, Network, PayRequest, ProofOutcome, ProofTarget, RelayOutcome,
};
use cairn_btc::hash::Hash32;
use cairn_btc::ladder::{refusal, Ladder, Payment, Policy, Step};
use cairn_btc::tx::{Transaction, TxOut};
use cairn_btc_gateway::mock::MockChain;
use cairn_btc_gateway::{ChainBackend, Gateway, GatewayConfig, Lookup};
use support::{p2wpkh, sign, spk, Key, Spend};

const POLICY: Policy = Policy {
    funding_depth: 1,
    final_depth: 3,
};
const CONFIG: GatewayConfig = GatewayConfig {
    per_peer_limit: 1_000,
    window: 1_000,
    max_peers: 4,
    max_seen: 64,
};
const PAYER_KEY: u8 = 3;
const CHANGE_KEY: u8 = 4;
const REQ: u64 = 0x0102_0304_0506_0708;
const PAYEE_PEER: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Party {
    Payer,
    Payee,
    Gateway,
}

/// A seeded lossy link: every message may be dropped (20%) or duplicated
/// (10%); a delivery round takes every queued message in random order.
struct Net {
    rng: u64,
    queue: Vec<(Party, Party, Vec<u8>)>,
    /// Every body ever sent, for the key-bytes check.
    log: Vec<Vec<u8>>,
}

impl Net {
    fn new(seed: u64) -> Net {
        Net {
            rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            queue: vec![],
            log: vec![],
        }
    }

    fn next(&mut self) -> u64 {
        // xorshift64*
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn percent(&mut self) -> u64 {
        self.next() % 100
    }

    fn send(&mut self, from: Party, to: Party, bytes: Vec<u8>) {
        self.log.push(bytes.clone());
        if self.percent() < 20 {
            return;
        }
        if self.percent() < 10 {
            self.queue.push((from, to, bytes.clone()));
        }
        self.queue.push((from, to, bytes));
    }

    fn round(&mut self) -> Vec<(Party, Party, Vec<u8>)> {
        let mut q = std::mem::take(&mut self.queue);
        for k in (1..q.len()).rev() {
            let j = (self.next() % (k as u64 + 1)) as usize;
            q.swap(k, j);
        }
        q
    }
}

fn msg(id: u64, body: Body) -> Vec<u8> {
    Message {
        network: Network::Regtest,
        id,
        body,
    }
    .encode()
    .unwrap()
}

fn txid(raw: &[u8]) -> Hash32 {
    Transaction::parse(raw).unwrap().txid()
}

struct Payer {
    fid: Hash32,
    funded: u64,
    offer: Option<Vec<u8>>,
    acks: Vec<AckOutcome>,
}

impl Payer {
    fn on(&mut self, m: Message) {
        match m.body {
            Body::PayRequest(r) if self.offer.is_none() => {
                let change = self.funded - r.amount - 1_000;
                let (tx, spent) = sign(
                    &[Spend {
                        txid: self.fid,
                        vout: 0,
                        key: Key::Wpkh(PAYER_KEY),
                        amount: self.funded,
                    }],
                    &[
                        (r.amount, r.script.to_vec()),
                        (change, spk(Key::Wpkh(CHANGE_KEY))),
                    ],
                    0,
                );
                self.offer = Some(msg(m.id, Body::PayOffer { tx, spent }));
            }
            Body::PayAck { outcome } => self.acks.push(outcome),
            _ => {}
        }
    }

    fn tick(&self, net: &mut Net) {
        if let (Some(o), true) = (&self.offer, self.acks.is_empty()) {
            net.send(Party::Payer, Party::Payee, o.clone());
        }
    }

    /// The double spend the payer sends by another path.
    fn conflict(&self) -> Vec<u8> {
        sign(
            &[Spend {
                txid: self.fid,
                vout: 0,
                key: Key::Wpkh(PAYER_KEY),
                amount: self.funded,
            }],
            &[(self.funded - 2_000, spk(Key::Wpkh(CHANGE_KEY)))],
            0,
        )
        .0
    }
}

struct Payee {
    chain: HeaderChain,
    ladder: Ladder,
    request: PayRequest,
    tx: Option<Vec<u8>>,
    ack: Option<Vec<u8>>,
    reports: Vec<(Hash32, RelayOutcome)>,
    funding: Option<(Hash32, u32)>,
    offers_seen: usize,
}

const PROOF_TX: u64 = 1_000;
const PROOF_FUNDING: u64 = 2_000;

impl Payee {
    fn step(&self) -> Option<Step> {
        self.ladder.step(REQ, &self.chain).ok()
    }

    fn on(&mut self, m: Message, net: &mut Net) {
        match m.body {
            Body::PayOffer { tx, spent } if m.id == REQ => {
                self.offers_seen += 1;
                // A copy is answered with the same PayAck; nothing else.
                if let Some(a) = &self.ack {
                    net.send(Party::Payee, Party::Payer, a.clone());
                    return;
                }
                let tip = self.chain.tip_height();
                let reply = match Payment::offer(REQ, self.request.clone(), &tx, &spent, tip, 10) {
                    Ok(p) => {
                        self.ladder.add(p).unwrap();
                        self.funding = Some((spent_outpoint(&tx), 0));
                        self.tx = Some(tx);
                        msg(
                            REQ,
                            Body::PayAck {
                                outcome: AckOutcome::Accepted,
                            },
                        )
                    }
                    Err(e) => refusal(Network::Regtest, REQ, &e).unwrap(),
                };
                self.ack = Some(reply.clone());
                net.send(Party::Payee, Party::Payer, reply);
            }
            Body::RelayReport { txid, outcome, .. } if m.id == REQ => {
                self.reports.push((txid, outcome));
                if let Some(p) = self.ladder.get_mut(REQ) {
                    let _ = p.on_relay_report(txid, outcome);
                }
            }
            Body::ProofReply(r) => {
                if !r.headers.is_empty() {
                    let _ = self.chain.accept(&r.headers);
                }
                let Some(p) = self.ladder.get_mut(REQ) else {
                    return;
                };
                let chain = &self.chain;
                match (m.id, r.outcome) {
                    (PROOF_TX, ProofOutcome::Included) => {
                        let _ = p.on_inclusion_proof(
                            chain,
                            &r.tx,
                            r.block_height,
                            &r.branch,
                            r.position,
                        );
                    }
                    (PROOF_FUNDING, ProofOutcome::Included) => {
                        let _ =
                            p.on_funding_proof(chain, &r.tx, r.block_height, &r.branch, r.position);
                    }
                    (PROOF_TX, ProofOutcome::Conflict) if r.block_height >= 1 => {
                        let _ = p.on_conflict_proof(
                            chain,
                            &r.tx,
                            r.block_height,
                            &r.branch,
                            r.position,
                        );
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn tick(&self, net: &mut Net) {
        let Some(tx) = &self.tx else {
            net.send(
                Party::Payee,
                Party::Payer,
                msg(REQ, Body::PayRequest(self.request.clone())),
            );
            return;
        };
        if self.reports.is_empty() {
            net.send(
                Party::Payee,
                Party::Gateway,
                msg(REQ, Body::RelayRequest { tx: tx.clone() }),
            );
            return;
        }
        let ask = |id, target| {
            msg(
                id,
                Body::ProofRequest {
                    target,
                    best_height: self.chain.tip_height(),
                    best_hash: self.chain.tip_hash(),
                },
            )
        };
        net.send(
            Party::Payee,
            Party::Gateway,
            ask(PROOF_TX, ProofTarget::Txid(txid(tx))),
        );
        if let Some((op, _)) = self.funding {
            net.send(
                Party::Payee,
                Party::Gateway,
                ask(PROOF_FUNDING, ProofTarget::Outpoint { txid: op, vout: 0 }),
            );
        }
    }
}

fn spent_outpoint(tx: &[u8]) -> Hash32 {
    Transaction::parse(tx).unwrap().inputs[0].prevout.txid
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Run {
    /// Pay, relay, mine to Final.
    Honest,
    /// Once the gateway's node holds the payment, the payer's double spend
    /// is mined by another path.
    ReplacedAfterRelay,
    /// The payer's double spend is mined before the payee relays at all.
    ReplacedBeforeRelay,
}

struct Outcome {
    step: Option<Step>,
    acks: Vec<AckOutcome>,
    submissions: usize,
    records: usize,
    final_seen: bool,
    log: Vec<Vec<u8>>,
}

fn run(seed: u64, kind: Run) -> Outcome {
    let mut net = Net::new(seed);
    let mut g = Gateway::new(MockChain::regtest(), CONFIG).unwrap();
    let f = g.backend_mut().fund(&spk(Key::Wpkh(PAYER_KEY)), &[100_000]);
    let mut payer = Payer {
        fid: txid(&f),
        funded: 100_000,
        offer: None,
        acks: vec![],
    };
    let mut payee = Payee {
        chain: HeaderChain::regtest(U256::ZERO, 1_000).unwrap(),
        ladder: Ladder::new(POLICY, 4).unwrap(),
        request: PayRequest {
            script: p2wpkh(0x11),
            amount: 60_000,
            min_feerate: 1_000,
            expiry: 1_000,
            label: "e2e".into(),
        },
        tx: None,
        ack: None,
        reports: vec![],
        funding: None,
        offers_seen: 0,
    };
    let mut conflict_mined = false;
    let mut final_seen = false;
    for tick in 0..400u32 {
        payer.tick(&mut net);
        payee.tick(&mut net);
        for (from, to, bytes) in net.round() {
            let m = Message::decode(&bytes).unwrap();
            match to {
                Party::Payer => payer.on(m),
                Party::Payee => payee.on(m, &mut net),
                Party::Gateway => {
                    assert_eq!(from, Party::Payee);
                    if let Ok(reply) = g.on_message(PAYEE_PEER, u64::from(tick), &bytes) {
                        net.send(Party::Gateway, Party::Payee, reply);
                    }
                }
            }
        }
        let pay_id = payee.tx.as_deref().map(txid);
        // The double spend, by another path.
        // Timed on the payee's side (it relays as soon as it accepts the
        // offer, whether or not the payer has its PayAck yet).
        if !conflict_mined && kind != Run::Honest && pay_id.is_some() {
            let held = pay_id.is_some_and(|id| g.backend().lookup(&id) == Lookup::Pending);
            if kind == Run::ReplacedBeforeRelay || held {
                g.backend_mut().mine_external(&payer.conflict()).unwrap();
                conflict_mined = true;
            }
        }
        if tick % 4 == 3 && (kind != Run::ReplacedBeforeRelay || conflict_mined) {
            g.backend_mut().mine();
        }
        // Oracle on every round: Final only when the payee's own chain holds
        // the node's block of this transaction at the policy depth.
        if payee.step() == Some(Step::Final) {
            final_seen = true;
            let id = pay_id.unwrap();
            let Lookup::Included(inc) = g.backend().lookup(&id) else {
                panic!("Final without the transaction in a block (seed {seed})");
            };
            let node_hash =
                cairn_btc::chain::Header::parse(&g.backend().header_at(inc.height).unwrap()).hash();
            let held = payee.chain.header_at(inc.height).map(|h| h.hash());
            assert_eq!(held, Some(node_hash), "seed {seed}");
            assert!(payee.chain.depth_of(&node_hash).unwrap() >= POLICY.final_depth);
        }
        if matches!(payee.step(), Some(Step::Final | Step::Conflicted)) && tick > 40 {
            break;
        }
    }
    let records = usize::from(payee.ladder.get(REQ).is_some());
    let mut reported: Vec<Hash32> = payee.reports.iter().map(|r| r.0).collect();
    reported.dedup();
    assert!(reported.len() <= 1, "reports name one txid");
    assert!(payee.offers_seen >= 1);
    Outcome {
        step: payee.step(),
        acks: payer.acks,
        submissions: g.backend().submissions(),
        records,
        final_seen,
        log: net.log,
    }
}

fn exactly_once(o: &Outcome, seed: u64) {
    assert!(!o.acks.is_empty(), "seed {seed}: no PayAck");
    assert!(
        o.acks.iter().all(|a| *a == AckOutcome::Accepted),
        "seed {seed}: {:?}",
        o.acks
    );
    assert_eq!(o.records, 1, "seed {seed}");
    // Every relay copy reached the node at most once.
    assert_eq!(o.submissions, 1, "seed {seed}");
}

fn no_key_bytes(o: &Outcome) {
    for k in [PAYER_KEY, CHANGE_KEY] {
        let secret = [k; 32];
        for body in &o.log {
            assert!(!body.windows(32).any(|w| w == secret), "key {k} in a body");
        }
    }
}

#[test]
fn an_honest_payment_reaches_final_exactly_once_under_loss() {
    for seed in 1..=24 {
        let o = run(seed, Run::Honest);
        assert_eq!(o.step, Some(Step::Final), "seed {seed}");
        exactly_once(&o, seed);
        no_key_bytes(&o);
    }
}

#[test]
fn a_replacement_after_relay_reaches_conflicted_and_never_final() {
    for seed in 1..=24 {
        let o = run(seed, Run::ReplacedAfterRelay);
        assert_eq!(o.step, Some(Step::Conflicted), "seed {seed}");
        assert!(!o.final_seen, "seed {seed}");
        exactly_once(&o, seed);
        no_key_bytes(&o);
    }
}

/// The mock-chain part: a payment whose input a mined block already spent
/// is reported "conflict" at relay and, at the next proof request, answered
/// with the mined double spend and its proof.
#[test]
fn a_replacement_mined_before_relay_reaches_conflicted_and_never_final() {
    for seed in 1..=24 {
        let o = run(seed, Run::ReplacedBeforeRelay);
        assert_eq!(o.step, Some(Step::Conflicted), "seed {seed}");
        assert!(!o.final_seen, "seed {seed}");
        assert!(!o.acks.is_empty() && o.acks.iter().all(|a| *a == AckOutcome::Accepted));
        assert_eq!(o.records, 1);
        no_key_bytes(&o);
    }
}

/// A refused offer is answered with its PayAck, the same one for every copy.
#[test]
fn an_underpaying_offer_gets_one_refusal_under_loss() {
    for seed in 1..=8 {
        let mut net = Net::new(seed);
        let mut g = Gateway::new(MockChain::regtest(), CONFIG).unwrap();
        let f = g.backend_mut().fund(&spk(Key::Wpkh(PAYER_KEY)), &[100_000]);
        let (tx, spent): (Vec<u8>, Vec<TxOut>) = sign(
            &[Spend {
                txid: txid(&f),
                vout: 0,
                key: Key::Wpkh(PAYER_KEY),
                amount: 100_000,
            }],
            &[(59_999, p2wpkh(0x11).to_vec())],
            0,
        );
        let mut payer = Payer {
            fid: txid(&f),
            funded: 100_000,
            offer: Some(msg(REQ, Body::PayOffer { tx, spent })),
            acks: vec![],
        };
        let mut payee = Payee {
            chain: HeaderChain::regtest(U256::ZERO, 1_000).unwrap(),
            ladder: Ladder::new(POLICY, 4).unwrap(),
            request: PayRequest {
                script: p2wpkh(0x11),
                amount: 60_000,
                min_feerate: 1_000,
                expiry: 1_000,
                label: "".into(),
            },
            tx: None,
            ack: None,
            reports: vec![],
            funding: None,
            offers_seen: 0,
        };
        for _ in 0..50 {
            payer.tick(&mut net);
            for (_, to, bytes) in net.round() {
                let m = Message::decode(&bytes).unwrap();
                match to {
                    Party::Payer => payer.on(m),
                    Party::Payee => payee.on(m, &mut net),
                    Party::Gateway => unreachable!(),
                }
            }
        }
        assert!(!payer.acks.is_empty(), "seed {seed}");
        assert!(payer.acks.iter().all(|a| *a == AckOutcome::Underpaid));
        assert!(payee.ladder.get(REQ).is_none());
    }
}
