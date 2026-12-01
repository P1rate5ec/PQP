//! B0-U4: the payee's status ladder. Every step needs its evidence; a
//! gateway's word never yields Confirmed; Conflicted is terminal; Final only
//! from a checked proof at the policy depth. AI-written; no human review.

mod support;

use cairn_btc::chain::{ChainError, ProofError};
use cairn_btc::codec::{AckOutcome, Body, Message, Network, PayRequest, RelayOutcome};
use cairn_btc::ladder::{refusal, Ladder, LadderError, Payment, Policy, Step};
use cairn_btc::sig::{InputError, SigError};
use cairn_btc::tx::{Feerate, OfferError, Transaction, TxOut};
use proptest::prelude::*;
use support::{build_tx, p2wpkh, sign, spk, In, Key, Spend, TestChain};

const POLICY: Policy = Policy {
    funding_depth: 2,
    final_depth: 3,
};

/// The scenario: a funding transaction F with two outputs (30,000 to a
/// P2WPKH test key and 25,000 to a P2TR test key), the payment P spending
/// both, signed, and paying 50,000 to the payee's script (`spent`: the
/// outputs P states it spends), a conflicting spend C of F:1, and an
/// unrelated transaction U. F, C and U are never offered, so they carry
/// placeholder witnesses.
struct World {
    f: Vec<u8>,
    p: Vec<u8>,
    spent: Vec<TxOut>,
    c: Vec<u8>,
    u: Vec<u8>,
}

fn txid(raw: &[u8]) -> [u8; 32] {
    Transaction::parse(raw).unwrap().txid()
}

fn world() -> World {
    let f = build_tx(
        &[In::segwit([0xF0; 32], 0)],
        &[(30_000, spk(Key::Wpkh(3))), (25_000, spk(Key::Tr(5)))],
        0,
    );
    let fid = txid(&f);
    let (p, spent) = sign(
        &[
            Spend {
                txid: fid,
                vout: 0,
                key: Key::Wpkh(3),
                amount: 30_000,
            },
            Spend {
                txid: fid,
                vout: 1,
                key: Key::Tr(5),
                amount: 25_000,
            },
        ],
        &[(50_000, p2wpkh(0x11).to_vec())],
        0,
    );
    let c = build_tx(&[In::segwit(fid, 1)], &[(24_000, p2wpkh(0x66).to_vec())], 0);
    let u = build_tx(
        &[In::segwit([0xAB; 32], 3)],
        &[(1_000, p2wpkh(0x77).to_vec())],
        0,
    );
    World { f, p, spent, c, u }
}

fn request(min_feerate: u32) -> PayRequest {
    PayRequest {
        script: p2wpkh(0x11),
        amount: 50_000,
        min_feerate,
        expiry: 1_000,
        label: "".into(),
    }
}

fn offered(w: &World) -> Payment {
    Payment::offer(7, request(1_000), &w.p, &w.spent, 0, 10).unwrap()
}

#[test]
fn an_offer_is_offered_and_a_bad_one_is_refused() {
    let w = world();
    let t = TestChain::new();
    let p = offered(&w);
    assert_eq!(p.id(), 7);
    assert_eq!(p.txid(), txid(&w.p));
    assert_eq!(p.step(&t.chain, &POLICY), Step::Offered);
    assert_eq!(p.feerate(), Feerate::Unknown);
    let mut r = request(1_000);
    r.amount = 50_001;
    assert_eq!(
        Payment::offer(7, r, &w.p, &w.spent, 0, 10).err(),
        Some(LadderError::Offer(OfferError::Underpaid))
    );
}

#[test]
fn funded_needs_every_input_proved_k_deep() {
    let w = world();
    let mut t = TestChain::new();
    let fid = txid(&w.f);
    let h = t.mine_block(&[fid]);
    let mut p = offered(&w);
    let (branch, pos) = t.branch(h, fid);
    p.on_funding_proof(&t.chain, &w.f, h, &branch, pos).unwrap();
    // Depth 1 < k = 2.
    assert_eq!(p.step(&t.chain, &POLICY), Step::Offered);
    t.mine_empty(1);
    assert_eq!(p.step(&t.chain, &POLICY), Step::FundedAt(h));
    assert_eq!(p.step(&t.chain, &POLICY).label(), format!("Funded at {h}"));
    // Both inputs spend F, so the one proof funds both; the feerate is now known.
    assert!(matches!(p.feerate(), Feerate::Known(_)));
}

#[test]
fn funding_evidence_is_checked() {
    let w = world();
    let mut t = TestChain::new();
    let fid = txid(&w.f);
    let uid = txid(&w.u);
    let h = t.mine_block(&[fid, uid]);
    t.mine_empty(2);
    let mut p = offered(&w);
    let (branch, pos) = t.branch(h, uid);
    assert_eq!(
        p.on_funding_proof(&t.chain, &w.u, h, &branch, pos),
        Err(LadderError::NotFunding)
    );
    let (branch, pos) = t.branch(h, fid);
    assert_eq!(
        p.on_funding_proof(&t.chain, &w.f, h + 1, &branch, pos),
        Err(LadderError::Proof(ProofError::Merkle(
            cairn_btc::chain::MerkleError::Mismatch
        )))
    );
    assert_eq!(
        p.on_funding_proof(&t.chain, &w.f, h + 9, &branch, pos),
        Err(LadderError::Proof(ProofError::Chain(
            ChainError::NotInChain
        )))
    );
    assert_eq!(p.step(&t.chain, &POLICY), Step::Offered);
    // A funding transaction with too few outputs for the spent vout.
    let short = build_tx(
        &[In::segwit([0xF0; 32], 0)],
        &[(30_000, p2wpkh(0x33).to_vec())],
        0,
    );
    let sid = txid(&short);
    let fid2 = sid;
    let (p2, spent2) = sign(
        &[Spend {
            txid: fid2,
            vout: 1,
            key: Key::Wpkh(3),
            amount: 60_000,
        }],
        &[(50_000, p2wpkh(0x11).to_vec())],
        0,
    );
    let mut q = Payment::offer(8, request(0), &p2, &spent2, 0, 10).unwrap();
    let h2 = t.mine_block(&[sid]);
    let (branch, pos) = t.branch(h2, sid);
    assert_eq!(
        q.on_funding_proof(&t.chain, &short, h2, &branch, pos),
        Err(LadderError::NotFunding)
    );
}

/// The feerate is known from the outputs the payer states (its signatures
/// commit to their amounts); a low one is refused at the offer and the payer
/// is told with a PayAck "feerate too low".
#[test]
fn a_low_feerate_offer_is_refused_and_the_payer_is_told() {
    let w = world();
    // Fee is 5,000 sat on a ~150 vB transaction: about 33,000 sat/kvB.
    let e = Payment::offer(7, request(1_000_000), &w.p, &w.spent, 0, 10).unwrap_err();
    assert_eq!(e, LadderError::FeerateTooLow);
    assert_eq!(e.ack(), Some(AckOutcome::FeerateTooLow));
    let ack = refusal(Network::Regtest, 7, &e).unwrap();
    let back = Message::decode(&ack).unwrap();
    assert_eq!(back.id, 7);
    assert_eq!(back.network, Network::Regtest);
    assert_eq!(
        back.body,
        Body::PayAck {
            outcome: AckOutcome::FeerateTooLow
        }
    );
    // An underpaying offer is told too; a refusal with no PayAck meaning
    // (a bad proof) is not answered.
    let mut r = request(1_000);
    r.amount = 50_001;
    let e = Payment::offer(7, r, &w.p, &w.spent, 0, 10).unwrap_err();
    assert_eq!(e.ack(), Some(AckOutcome::Underpaid));
    assert_eq!(LadderError::WrongTx.ack(), None);
    assert!(refusal(Network::Regtest, 7, &LadderError::WrongTx).is_none());
    // The feerate shown stays Unknown until the funding is proved.
    assert_eq!(offered(&w).feerate(), Feerate::Unknown);
}

/// Unit 1: "Offered" needs every input's signature to verify against the
/// output it spends. Unsigned, wrongly signed, or signed for other amounts
/// or scripts: refused, nothing recorded, and the payer is told "malformed".
#[test]
fn an_unsigned_or_wrongly_signed_offer_is_never_offered() {
    let w = world();
    let fid = txid(&w.f);
    let outs = [(50_000, p2wpkh(0x11).to_vec())];
    // Placeholder witnesses (signature-shaped, not signatures).
    let unsigned = build_tx(&[In::segwit(fid, 0), In::segwit(fid, 1)], &outs, 0);
    let e = Payment::offer(7, request(1_000), &unsigned, &w.spent, 0, 10).unwrap_err();
    assert!(
        matches!(e, LadderError::Signature(InputError { index: 0, .. })),
        "{e:?}"
    );
    assert_eq!(e.ack(), Some(AckOutcome::Malformed));
    // The real signatures, but the payer states another amount for input 0.
    let mut lie = w.spent.clone();
    lie[0].value += 1;
    assert_eq!(
        Payment::offer(7, request(1_000), &w.p, &lie, 0, 10).err(),
        Some(LadderError::Signature(InputError {
            index: 0,
            error: SigError::BadSignature
        }))
    );
    // Another key's output for input 1 (Taproot commits to the script).
    let mut lie = w.spent.clone();
    lie[1].script_pubkey = spk(Key::Tr(9));
    assert!(matches!(
        Payment::offer(7, request(1_000), &w.p, &lie, 0, 10),
        Err(LadderError::Signature(InputError { index: 1, .. }))
    ));
    // Spent outputs not one per input.
    assert!(matches!(
        Payment::offer(7, request(1_000), &w.p, &w.spent[..1], 0, 10),
        Err(LadderError::Signature(_))
    ));
    // Input 1's signature swapped for one made over another transaction.
    let (other, _) = sign(
        &[
            Spend {
                txid: fid,
                vout: 0,
                key: Key::Wpkh(3),
                amount: 30_000,
            },
            Spend {
                txid: fid,
                vout: 1,
                key: Key::Tr(5),
                amount: 25_000,
            },
        ],
        &[(49_000, p2wpkh(0x11).to_vec())],
        0,
    );
    let mut t = Transaction::parse(&w.p).unwrap();
    t.inputs[1].witness = Transaction::parse(&other).unwrap().inputs[1]
        .witness
        .clone();
    let swapped = build_tx(
        &[
            In {
                txid: fid,
                vout: 0,
                script_sig: vec![],
                witness: t.inputs[0].witness.clone(),
            },
            In {
                txid: fid,
                vout: 1,
                script_sig: vec![],
                witness: t.inputs[1].witness.clone(),
            },
        ],
        &outs,
        0,
    );
    assert_eq!(
        Payment::offer(7, request(1_000), &swapped, &w.spent, 0, 10).err(),
        Some(LadderError::Signature(InputError {
            index: 1,
            error: SigError::BadSignature
        }))
    );
    // The signed one passes.
    assert!(Payment::offer(7, request(1_000), &w.p, &w.spent, 0, 10).is_ok());
}

/// Unit 1: a funding proof must show exactly the outputs the payer stated
/// (and signed over); otherwise the transaction can never be valid and the
/// record never reaches Funded.
#[test]
fn a_funding_proof_that_differs_from_the_stated_outputs_is_refused() {
    let mut t = TestChain::new();
    // F2 pays input 0's key 30,001 instead of 30,000; F3 pays another key.
    for out0 in [(30_001, spk(Key::Wpkh(3))), (30_000, spk(Key::Wpkh(4)))] {
        let f2 = build_tx(
            &[In::segwit([0xF0; 32], 0)],
            &[out0, (25_000, spk(Key::Tr(5)))],
            0,
        );
        let fid2 = txid(&f2);
        let (p2, spent2) = sign(
            &[
                Spend {
                    txid: fid2,
                    vout: 0,
                    key: Key::Wpkh(3),
                    amount: 30_000,
                },
                Spend {
                    txid: fid2,
                    vout: 1,
                    key: Key::Tr(5),
                    amount: 25_000,
                },
            ],
            &[(50_000, p2wpkh(0x11).to_vec())],
            0,
        );
        let mut q = Payment::offer(9, request(1_000), &p2, &spent2, 0, 10).unwrap();
        let h = t.mine_block(&[fid2]);
        t.mine_empty(2);
        let (branch, pos) = t.branch(h, fid2);
        assert_eq!(
            q.on_funding_proof(&t.chain, &f2, h, &branch, pos),
            Err(LadderError::SpentMismatch)
        );
        assert_eq!(q.step(&t.chain, &POLICY), Step::Offered);
        assert_eq!(q.feerate(), Feerate::Unknown);
    }
}

/// B-M1 at the ladder: the lock time is checked against the payee's tip.
#[test]
fn a_time_locked_offer_is_not_offered_before_its_height() {
    let w = world();
    let fid = txid(&w.f);
    let (p, spent) = sign(
        &[
            Spend {
                txid: fid,
                vout: 0,
                key: Key::Wpkh(3),
                amount: 30_000,
            },
            Spend {
                txid: fid,
                vout: 1,
                key: Key::Tr(5),
                amount: 25_000,
            },
        ],
        &[(50_000, p2wpkh(0x11).to_vec())],
        150,
    );
    assert_eq!(
        Payment::offer(7, request(1_000), &p, &spent, 149, 10).err(),
        Some(LadderError::Offer(OfferError::NotFinal))
    );
    assert!(Payment::offer(7, request(1_000), &p, &spent, 150, 10).is_ok());
}

/// B-M2 (Stage 0 review): a gateway's word never ranks above the evidence
/// Funded needs. "Accepted" on an unfunded payment is a note only; Relayed
/// needs Funded first; a later "conflict" report clears Relayed for good;
/// a report never yields Confirmed.
#[test]
fn a_gateway_report_never_ranks_above_funded_and_never_confirms() {
    let w = world();
    let mut t = TestChain::new();
    let fid = txid(&w.f);
    let h = t.mine_block(&[fid]);
    let mut p = offered(&w);
    assert_eq!(
        p.on_relay_report([1; 32], RelayOutcome::Accepted),
        Err(LadderError::WrongTx)
    );
    p.on_relay_report(p.txid(), RelayOutcome::RefusedFeerate)
        .unwrap();
    assert!(!p.relay_reported());
    p.on_relay_report(p.txid(), RelayOutcome::Accepted).unwrap();
    // The gateway's word alone: still Offered, shown as a note.
    assert!(p.relay_reported());
    assert_eq!(p.step(&t.chain, &POLICY), Step::Offered);
    let (branch, pos) = t.branch(h, fid);
    p.on_funding_proof(&t.chain, &w.f, h, &branch, pos).unwrap();
    // Funding proved but not k deep: still not Relayed.
    assert_eq!(p.step(&t.chain, &POLICY), Step::Offered);
    t.mine_empty(1);
    assert_eq!(p.step(&t.chain, &POLICY), Step::Relayed);
    t.mine_empty(10);
    assert_eq!(p.step(&t.chain, &POLICY), Step::Relayed);
    // A reported conflict clears Relayed (it is not Conflicted: no proof).
    p.on_relay_report(p.txid(), RelayOutcome::Conflict).unwrap();
    assert!(p.conflict_reported());
    assert!(!p.relay_reported());
    assert_eq!(p.step(&t.chain, &POLICY), Step::FundedAt(h));
    // And a later "accepted" does not bring it back.
    p.on_relay_report(p.txid(), RelayOutcome::Accepted).unwrap();
    assert_eq!(p.step(&t.chain, &POLICY), Step::FundedAt(h));
    let mut q = offered(&w);
    q.on_funding_proof(&t.chain, &w.f, h, &branch, pos).unwrap();
    q.on_relay_report(q.txid(), RelayOutcome::AlreadyKnown)
        .unwrap();
    assert_eq!(q.step(&t.chain, &POLICY), Step::Relayed);
}

#[test]
fn confirmed_then_final_from_a_checked_proof_and_back_on_a_reorganisation() {
    let w = world();
    let mut t = TestChain::new();
    let pid = txid(&w.p);
    let fork_parent = t.chain.tip_hash();
    let h = t.mine_block(&[pid]);
    let mut p = offered(&w);
    let (branch, pos) = t.branch(h, pid);
    // Another transaction's bytes on this branch: refused.
    assert_eq!(
        p.on_inclusion_proof(&t.chain, &w.u, h, &branch, pos),
        Err(LadderError::WrongTx)
    );
    p.on_inclusion_proof(&t.chain, &w.p, h, &branch, pos)
        .unwrap();
    assert_eq!(p.step(&t.chain, &POLICY), Step::Confirmed(1));
    assert_eq!(p.step(&t.chain, &POLICY).label(), "Confirmed 1");
    t.mine_empty(1);
    assert_eq!(p.step(&t.chain, &POLICY), Step::Confirmed(2));
    t.mine_empty(1);
    assert_eq!(p.step(&t.chain, &POLICY), Step::Final);
    // A longer fork from before the block removes it: the one downward move.
    let mut prev = fork_parent;
    let mut fork = vec![];
    for k in 0..4 {
        let hdr = t.header_on(prev, &[], 0xC0 + k);
        prev = cairn_btc::chain::Header::parse(&hdr).hash();
        fork.push(hdr);
    }
    assert!(t.chain.accept(&fork).unwrap().reorg);
    assert_eq!(p.step(&t.chain, &POLICY), Step::Offered);
}

#[test]
fn a_conflict_proof_at_every_step_is_terminal() {
    let w = world();
    let pid = txid(&w.p);
    let cid = txid(&w.c);
    let fid = txid(&w.f);
    for at in 0..5 {
        let mut t = TestChain::new();
        let hf = t.mine_block(&[fid]);
        t.mine_empty(2);
        let mut p = offered(&w);
        if at >= 1 {
            let (b, pos) = t.branch(hf, fid);
            p.on_funding_proof(&t.chain, &w.f, hf, &b, pos).unwrap();
        }
        if at >= 2 {
            p.on_relay_report(pid, RelayOutcome::Accepted).unwrap();
        }
        if at >= 3 {
            let hp = t.mine_block(&[pid]);
            let (b, pos) = t.branch(hp, pid);
            p.on_inclusion_proof(&t.chain, &w.p, hp, &b, pos).unwrap();
        }
        if at >= 4 {
            t.mine_empty(5);
            assert_eq!(p.step(&t.chain, &POLICY), Step::Final);
        }
        let hc = t.mine_block(&[cid, txid(&w.u)]);
        // The payment itself and an unrelated transaction are not conflicts.
        let (b, pos) = t.branch(hc, txid(&w.u));
        assert_eq!(
            p.on_conflict_proof(&t.chain, &w.u, hc, &b, pos),
            Err(LadderError::NotAConflict)
        );
        let (b, pos) = t.branch(hc, cid);
        assert_eq!(
            p.on_conflict_proof(&t.chain, &w.p, hc, &b, pos),
            Err(LadderError::NotAConflict)
        );
        // A bad branch is not evidence.
        assert!(p
            .on_conflict_proof(&t.chain, &w.c, hc, &b, pos ^ 1)
            .is_err());
        assert_ne!(p.step(&t.chain, &POLICY), Step::Conflicted);
        p.on_conflict_proof(&t.chain, &w.c, hc, &b, pos).unwrap();
        assert_eq!(p.step(&t.chain, &POLICY), Step::Conflicted, "at step {at}");
        // Nothing after.
        assert_eq!(
            p.on_relay_report(pid, RelayOutcome::Accepted),
            Err(LadderError::Terminal)
        );
        let (bf, pf) = t.branch(hf, fid);
        assert_eq!(
            p.on_funding_proof(&t.chain, &w.f, hf, &bf, pf),
            Err(LadderError::Terminal)
        );
        let hp = t.mine_block(&[pid]);
        let (bp, pp) = t.branch(hp, pid);
        assert_eq!(
            p.on_inclusion_proof(&t.chain, &w.p, hp, &bp, pp),
            Err(LadderError::Terminal)
        );
        t.mine_empty(5);
        assert_eq!(p.step(&t.chain, &POLICY), Step::Conflicted);
    }
}

#[test]
fn no_label_says_paid_or_settled_below_final() {
    for s in [
        Step::Offered,
        Step::FundedAt(5),
        Step::Relayed,
        Step::Confirmed(2),
        Step::Final,
        Step::Conflicted,
    ] {
        let text = format!("{} {}", s.label(), s.evidence()).to_lowercase();
        assert!(!s.label().is_empty() && !s.evidence().is_empty());
        if s != Step::Final {
            assert!(
                !text.contains("paid") && !text.contains("settled"),
                "{text}"
            );
        }
    }
    assert_eq!(Step::Offered.label(), "Offered");
    assert_eq!(Step::Relayed.label(), "Relayed");
    assert_eq!(Step::Final.label(), "Final");
    assert_eq!(Step::Conflicted.label(), "Conflicted");
    assert!(
        Step::FundedAt(5).evidence().to_lowercase().contains("not"),
        "Funded must say what it does not mean"
    );
}

/// B-M3 (Stage 0 review): the text shown never overstates the evidence:
/// every step says regtest; the steps below Confirmed say what their
/// signature check covers; Final says regtest work has no security value.
#[test]
fn every_step_says_regtest_and_what_is_unchecked() {
    for s in [
        Step::Offered,
        Step::FundedAt(5),
        Step::Relayed,
        Step::Confirmed(2),
        Step::Final,
        Step::Conflicted,
    ] {
        let text = s.evidence().to_lowercase();
        assert!(text.contains("regtest"), "{text}");
    }
    // Signature checks landed (unit 1): the text says what they cover.
    for s in [Step::Offered, Step::FundedAt(5), Step::Relayed] {
        let text = s.evidence().to_lowercase();
        assert!(text.contains("signatures checked"), "{text}");
        assert!(!text.contains("unchecked"), "{text}");
    }
    assert!(Step::Offered
        .evidence()
        .to_lowercase()
        .contains("not yet proved"));
    assert!(Step::Final
        .evidence()
        .to_lowercase()
        .contains("no security value"));
}

#[test]
fn the_ladder_is_bounded_and_takes_one_record_per_request() {
    assert_eq!(
        Ladder::new(
            Policy {
                funding_depth: 0,
                final_depth: 3
            },
            4
        )
        .err(),
        Some(LadderError::Policy)
    );
    assert_eq!(
        Ladder::new(
            Policy {
                funding_depth: 1,
                final_depth: 0
            },
            4
        )
        .err(),
        Some(LadderError::Policy)
    );
    assert_eq!(Ladder::new(POLICY, 0).err(), Some(LadderError::Policy));
    let w = world();
    let t = TestChain::new();
    let mut l = Ladder::new(POLICY, 2).unwrap();
    assert_eq!(l.policy(), POLICY);
    l.add(Payment::offer(1, request(0), &w.p, &w.spent, 0, 0).unwrap())
        .unwrap();
    assert_eq!(
        l.add(Payment::offer(1, request(0), &w.p, &w.spent, 0, 0).unwrap()),
        Err(LadderError::Duplicate)
    );
    l.add(Payment::offer(2, request(0), &w.p, &w.spent, 0, 0).unwrap())
        .unwrap();
    assert_eq!(
        l.add(Payment::offer(3, request(0), &w.p, &w.spent, 0, 0).unwrap()),
        Err(LadderError::Full)
    );
    assert_eq!(l.step(1, &t.chain), Ok(Step::Offered));
    assert_eq!(l.step(9, &t.chain), Err(LadderError::UnknownId));
    assert!(l.get(2).is_some() && l.get(3).is_none());
    l.get_mut(2)
        .unwrap()
        .on_relay_report(txid(&w.p), RelayOutcome::Accepted)
        .unwrap();
    // B-M2: a report alone is a note, not a step.
    assert_eq!(l.step(2, &t.chain), Ok(Step::Offered));
}

/// Random event sequences: Final appears only after a checked inclusion
/// proof of this transaction with the chain at least the policy depth past
/// it; Conflicted never leaves.
#[derive(Clone, Copy, Debug)]
enum Ev {
    Extend,
    Funding(bool),
    Relay(u8),
    Inclusion(bool),
    Conflict(bool),
    Step,
}

fn ev() -> impl Strategy<Value = Ev> {
    prop_oneof![
        Just(Ev::Extend),
        any::<bool>().prop_map(Ev::Funding),
        (0..7u8).prop_map(Ev::Relay),
        any::<bool>().prop_map(Ev::Inclusion),
        any::<bool>().prop_map(Ev::Conflict),
        Just(Ev::Step),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn final_only_from_a_proof_at_policy_depth(events in proptest::collection::vec(ev(), 1..40)) {
        let w = world();
        let (fid, pid, cid) = (txid(&w.f), txid(&w.p), txid(&w.c));
        // Pre-mine: block 1 funds, block 2 confirms P, block 3 holds C, then empties.
        let mut full = TestChain::new();
        let hf = full.mine_block(&[fid]);
        let hp = full.mine_block(&[pid]);
        let hc = full.mine_block(&[cid]);
        full.mine_empty(6);
        let headers: Vec<[u8; 80]> = full.blocks.iter().map(|b| b.2).collect();
        let mut t = TestChain::new();
        let mut shown = 0usize;
        let mut p = offered(&w);
        let mut proved = false;
        let mut funding_proved = false;
        let mut conflicted = false;
        let outcomes = [
            RelayOutcome::Accepted, RelayOutcome::AlreadyKnown, RelayOutcome::Conflict,
            RelayOutcome::RefusedInvalid, RelayOutcome::RefusedFeerate,
            RelayOutcome::RefusedRateLimited, RelayOutcome::RefusedNetwork,
        ];
        for e in events {
            match e {
                Ev::Extend => {
                    if shown < headers.len() {
                        t.chain.accept(&headers[shown..shown + 1]).unwrap();
                        shown += 1;
                    }
                }
                Ev::Funding(good) => {
                    let (b, pos) = full.branch(hf, fid);
                    let pos = if good { pos } else { pos ^ 1 };
                    if p.on_funding_proof(&t.chain, &w.f, hf, &b, pos).is_ok() {
                        prop_assert!(good);
                        funding_proved = true;
                    }
                }
                Ev::Relay(o) => {
                    let _ = p.on_relay_report(pid, outcomes[o as usize]);
                }
                Ev::Inclusion(good) => {
                    let (b, pos) = full.branch(hp, pid);
                    let raw = if good { &w.p } else { &w.u };
                    if p.on_inclusion_proof(&t.chain, raw, hp, &b, pos).is_ok() {
                        prop_assert!(good);
                        proved = true;
                    }
                }
                Ev::Conflict(good) => {
                    let (b, pos) = full.branch(hc, cid);
                    let pos = if good { pos } else { pos ^ 1 };
                    if p.on_conflict_proof(&t.chain, &w.c, hc, &b, pos).is_ok() {
                        prop_assert!(good);
                        conflicted = true;
                    }
                }
                Ev::Step => {}
            }
            let s = p.step(&t.chain, &POLICY);
            let funded_ok = funding_proved && t.chain.tip_height() >= hf + POLICY.funding_depth - 1;
            if conflicted {
                prop_assert_eq!(s, Step::Conflicted);
            }
            if s == Step::Final {
                prop_assert!(proved);
                prop_assert!(t.chain.tip_height() >= hp + POLICY.final_depth - 1);
            }
            if let Step::Confirmed(_) = s {
                prop_assert!(proved);
            }
            if s == Step::Relayed {
                prop_assert!(funded_ok);
            }
        }
    }
}
