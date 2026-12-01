//! B0-U2: finalized transaction check against the BIP-143 signed examples,
//! the regtest genesis coinbase and constructed cases. AI-written; no human
//! review.

mod support;

use cairn_btc::codec::{AckOutcome, PayRequest, MAX_MONEY};
use cairn_btc::tx::{check_offer, Feerate, OfferError, Transaction, TxError};
use support::{build_tx, build_tx_with, field, hex, hex32, p2wpkh, In, BIP143, GENESIS};

const EXAMPLES: [&str; 2] = ["native_p2wpkh", "p2sh_p2wpkh"];

fn num(example: &str, f: &str) -> usize {
    field(BIP143, example, f).parse().unwrap()
}

#[test]
fn bip143_signed_transactions_parse_to_their_hashes_and_sizes() {
    for ex in EXAMPLES {
        let raw = hex(&field(BIP143, ex, "tx"));
        let tx = Transaction::parse(&raw).expect(ex);
        assert!(tx.is_segwit());
        assert_eq!(tx.total_size(), num(ex, "size"), "{ex}");
        assert_eq!(raw.len(), num(ex, "size"));
        assert_eq!(tx.base_size(), num(ex, "base_size"), "{ex}");
        assert_eq!(tx.weight(), num(ex, "weight"), "{ex}");
        assert_eq!(tx.vsize(), num(ex, "vsize"), "{ex}");
        assert_eq!(tx.txid(), hex32(&field(BIP143, ex, "txid")), "{ex}");
        assert_eq!(tx.wtxid(), hex32(&field(BIP143, ex, "wtxid")), "{ex}");
    }
    // The plan's sizes (section 3.6): 343 and 251 bytes.
    assert_eq!(num("native_p2wpkh", "size"), 343);
    assert_eq!(num("p2sh_p2wpkh", "size"), 251);
}

#[test]
fn the_genesis_coinbase_is_legacy_and_hashes_to_the_merkle_root() {
    let raw = hex(&field(GENESIS, "regtest", "coinbase"));
    let tx = Transaction::parse(&raw).unwrap();
    assert!(!tx.is_segwit());
    assert!(tx.is_coinbase());
    let mut root = hex32(&field(GENESIS, "regtest", "merkle_display"));
    root.reverse();
    assert_eq!(tx.txid(), root);
    assert_eq!(tx.wtxid(), root);
    assert_eq!(tx.weight(), raw.len() * 4);
    assert_eq!(tx.output_sum(), 50 * 100_000_000);
}

#[test]
fn every_truncation_is_refused() {
    for ex in EXAMPLES {
        let raw = hex(&field(BIP143, ex, "tx"));
        for cut in 0..raw.len() {
            assert!(Transaction::parse(&raw[..cut]).is_err(), "{ex} cut {cut}");
        }
        let mut long = raw.clone();
        long.push(0);
        assert_eq!(Transaction::parse(&long), Err(TxError::Trailing));
    }
}

#[test]
fn every_bit_flip_is_refused_or_changes_the_hashes() {
    for ex in EXAMPLES {
        let raw = hex(&field(BIP143, ex, "tx"));
        let orig = Transaction::parse(&raw).unwrap();
        for byte in 0..raw.len() {
            for bit in 0..8 {
                let mut b = raw.clone();
                b[byte] ^= 1 << bit;
                if let Ok(t) = Transaction::parse(&b) {
                    assert_ne!(t.wtxid(), orig.wtxid(), "{ex} byte {byte} bit {bit}");
                    if t.base_size() == orig.base_size() && t.txid() == orig.txid() {
                        // Only a witness byte may keep the txid.
                        assert!(t
                            .inputs
                            .iter()
                            .zip(&orig.inputs)
                            .any(|(a, b)| a.witness != b.witness));
                    }
                }
            }
        }
    }
}

#[test]
fn malformed_serializations_are_refused() {
    let p2sh = hex(&field(BIP143, "p2sh_p2wpkh", "tx"));
    // Input count 1 written as fd 01 00: not canonical.
    let mut b = p2sh[..6].to_vec();
    b.extend_from_slice(&[0xFD, 0x01, 0x00]);
    b.extend_from_slice(&p2sh[7..]);
    assert_eq!(Transaction::parse(&b), Err(TxError::NonCanonical));
    // Flag 0x02.
    let mut b = p2sh.clone();
    b[5] = 0x02;
    assert_eq!(Transaction::parse(&b), Err(TxError::BadFlag));

    let coinbase = hex(&field(GENESIS, "regtest", "coinbase"));
    // Witness serialization with an empty witness.
    let mut b = coinbase[..4].to_vec();
    b.extend_from_slice(&[0x00, 0x01]);
    b.extend_from_slice(&coinbase[4..coinbase.len() - 4]);
    b.push(0x00);
    b.extend_from_slice(&coinbase[coinbase.len() - 4..]);
    assert_eq!(Transaction::parse(&b), Err(TxError::SuperfluousWitness));

    let spk = p2wpkh(1).to_vec();
    let no_out = build_tx(&[In::segwit([1; 32], 0)], &[], 0);
    assert_eq!(Transaction::parse(&no_out), Err(TxError::NoOutputs));
    let no_in = build_tx(&[], &[(1, spk.clone())], 0);
    assert!(Transaction::parse(&no_in).is_err());
    let big = build_tx(
        &[In::segwit([1; 32], 0)],
        &[(MAX_MONEY + 1, spk.clone())],
        0,
    );
    assert_eq!(Transaction::parse(&big), Err(TxError::Value));
    let sum = build_tx(
        &[In::segwit([1; 32], 0)],
        &[(MAX_MONEY, spk.clone()), (1, spk.clone())],
        0,
    );
    assert_eq!(Transaction::parse(&sum), Err(TxError::Value));
    let max = build_tx(
        &[In::segwit([1; 32], 0)],
        &[(MAX_MONEY - 1, spk.clone()), (1, spk.clone())],
        0,
    );
    assert_eq!(Transaction::parse(&max).unwrap().output_sum(), MAX_MONEY);
    let dup = build_tx(
        &[In::segwit([1; 32], 0), In::segwit([1; 32], 0)],
        &[(1, spk)],
        0,
    );
    assert_eq!(Transaction::parse(&dup), Err(TxError::DuplicateInput));
}

fn request() -> PayRequest {
    PayRequest {
        script: p2wpkh(0x11),
        amount: 50_000,
        min_feerate: 1_000,
        expiry: 1_000,
        label: "".into(),
    }
}

fn offer(outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    build_tx(
        &[In::segwit([7; 32], 1), In::segwit([8; 32], 0)],
        outputs,
        0,
    )
}

#[test]
fn an_offer_that_pays_the_request_passes_with_feerate_unknown() {
    let raw = offer(&[
        (10_000, p2wpkh(0x22).to_vec()),
        (50_000, p2wpkh(0x11).to_vec()),
    ]);
    let tx = Transaction::parse(&raw).unwrap();
    let ok = check_offer(&request(), &raw, 1_000, 0, None).unwrap();
    assert_eq!(ok.txid, tx.txid());
    assert_eq!(ok.output, 1);
    assert_eq!(ok.feerate, Feerate::Unknown);
}

#[test]
fn an_offer_underpaying_by_one_satoshi_is_refused() {
    let raw = offer(&[(49_999, p2wpkh(0x11).to_vec())]);
    assert_eq!(
        check_offer(&request(), &raw, 0, 0, None),
        Err(OfferError::Underpaid)
    );
    assert_eq!(OfferError::Underpaid.ack(), AckOutcome::Underpaid);
}

#[test]
fn an_offer_to_another_script_is_refused() {
    let raw = offer(&[(60_000, p2wpkh(0x12).to_vec())]);
    assert_eq!(
        check_offer(&request(), &raw, 0, 0, None),
        Err(OfferError::WrongScript)
    );
    assert_eq!(OfferError::WrongScript.ack(), AckOutcome::WrongScript);
}

#[test]
fn an_offer_above_max_money_is_refused() {
    let raw = offer(&[
        (MAX_MONEY, p2wpkh(0x11).to_vec()),
        (1, p2wpkh(0x11).to_vec()),
    ]);
    assert_eq!(
        check_offer(&request(), &raw, 0, 0, None),
        Err(OfferError::Malformed(TxError::Value))
    );
    assert_eq!(
        OfferError::Malformed(TxError::Value).ack(),
        AckOutcome::Malformed
    );
}

#[test]
fn an_expired_request_refuses_the_offer() {
    let raw = offer(&[(50_000, p2wpkh(0x11).to_vec())]);
    assert!(check_offer(&request(), &raw, 1_000, 0, None).is_ok());
    assert_eq!(
        check_offer(&request(), &raw, 1_001, 0, None),
        Err(OfferError::Expired)
    );
    assert_eq!(OfferError::Expired.ack(), AckOutcome::Expired);
}

#[test]
fn legacy_serialization_legacy_inputs_and_coinbases_are_refused() {
    let out = vec![(50_000, p2wpkh(0x11).to_vec())];
    let legacy = build_tx(
        &[In {
            txid: [7; 32],
            vout: 0,
            script_sig: vec![0x51],
            witness: vec![],
        }],
        &out,
        0,
    );
    assert_eq!(
        check_offer(&request(), &legacy, 0, 0, None),
        Err(OfferError::NotSegwit)
    );
    let mixed = build_tx(
        &[
            In::segwit([7; 32], 0),
            In {
                txid: [8; 32],
                vout: 0,
                script_sig: vec![0x51],
                witness: vec![],
            },
        ],
        &out,
        0,
    );
    assert_eq!(
        check_offer(&request(), &mixed, 0, 0, None),
        Err(OfferError::LegacyInput)
    );
    // BIP-143's native example has a P2PK input with no witness.
    let native = hex(&field(BIP143, "native_p2wpkh", "tx"));
    assert_eq!(
        check_offer(&request(), &native, 0, 0, None),
        Err(OfferError::LegacyInput)
    );
    let coinbase = build_tx(&[In::segwit([0; 32], u32::MAX)], &out, 0);
    assert_eq!(
        check_offer(&request(), &coinbase, 0, 0, None),
        Err(OfferError::Coinbase)
    );
    assert_eq!(
        check_offer(&request(), &[1, 2, 3], 0, 0, None),
        Err(OfferError::Malformed(TxError::Truncated))
    );
}

#[test]
fn feerate_is_checked_when_the_input_amounts_are_known() {
    let raw = offer(&[(50_000, p2wpkh(0x11).to_vec())]);
    let vsize = Transaction::parse(&raw).unwrap().vsize() as u64;
    // Fee such that fee * 1000 == min_feerate * vsize exactly: passes.
    let fee = vsize; // 1000 sat/kvB
    let ok = check_offer(&request(), &raw, 0, 0, Some(&[30_000, 20_000 + fee])).unwrap();
    assert_eq!(ok.feerate, Feerate::Known(1_000));
    // One satoshi less: refused.
    assert_eq!(
        check_offer(&request(), &raw, 0, 0, Some(&[30_000, 20_000 + fee - 1])),
        Err(OfferError::FeerateTooLow)
    );
    assert_eq!(OfferError::FeerateTooLow.ack(), AckOutcome::FeerateTooLow);
    // Inputs below outputs, wrong count, sum above MAX_MONEY.
    assert_eq!(
        check_offer(&request(), &raw, 0, 0, Some(&[1, 2])),
        Err(OfferError::InputAmounts)
    );
    assert_eq!(
        check_offer(&request(), &raw, 0, 0, Some(&[60_000])),
        Err(OfferError::InputAmounts)
    );
    assert_eq!(
        check_offer(&request(), &raw, 0, 0, Some(&[MAX_MONEY, 1])),
        Err(OfferError::InputAmounts)
    );
}

/// B-M1 (Stage 0 review): an offer that nodes would refuse as non-final, by
/// its absolute lock time against the payee's tip or by an enabled BIP-68
/// relative lock, never passes.
#[test]
fn a_time_locked_or_non_final_offer_is_refused() {
    let tip = 200;
    let outs = [(50_000, p2wpkh(0x11).to_vec())];
    let ins = || [In::segwit([7; 32], 1)];
    let at = |lock: u32, seq: u32| build_tx_with(2, &ins(), &outs, lock, seq);
    // Height lock in the future (review's case): refused; at the tip: final.
    assert_eq!(
        check_offer(&request(), &at(tip + 1000, 0xFFFF_FFFD), 0, tip, None),
        Err(OfferError::NotFinal)
    );
    assert_eq!(
        check_offer(&request(), &at(tip + 1, 0xFFFF_FFFD), 0, tip, None),
        Err(OfferError::NotFinal)
    );
    assert!(check_offer(&request(), &at(tip, 0xFFFF_FFFD), 0, tip, None).is_ok());
    // A time lock (at or above LOCKTIME_THRESHOLD): the payee has no median
    // time past offline, so refused.
    assert_eq!(
        check_offer(&request(), &at(500_000_000, 0xFFFF_FFFD), 0, tip, None),
        Err(OfferError::NotFinal)
    );
    // Every sequence SEQUENCE_FINAL: the lock time is ignored (IsFinalTx).
    assert!(check_offer(&request(), &at(tip + 1000, 0xFFFF_FFFF), 0, tip, None).is_ok());
    // An enabled relative lock (disable flag, bit 31, clear) on version 2:
    // refused, even a zero-block one.
    assert_eq!(
        check_offer(&request(), &at(0, 10), 0, tip, None),
        Err(OfferError::RelativeLock)
    );
    assert_eq!(
        check_offer(&request(), &at(0, 0), 0, tip, None),
        Err(OfferError::RelativeLock)
    );
    // BIP-68 does not apply below version 2.
    let v1 = build_tx_with(1, &ins(), &outs, 0, 10);
    assert!(check_offer(&request(), &v1, 0, tip, None).is_ok());
    assert_eq!(OfferError::NotFinal.ack(), AckOutcome::Malformed);
}

proptest::proptest! {
    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..400)) {
        let _ = Transaction::parse(&bytes);
        let _ = check_offer(&request(), &bytes, 0, 0, Some(&[1, 2, 3]));
    }
}
