//! Signature checks: BIP-143 sighash (segwit v0), BIP-341 key path sighash,
//! strict DER and low-S ECDSA, BIP-340 Schnorr, and the per-input check
//! against the spent output. Known answers are copied from the BIPs
//! (tests/vectors/bip143_sighash.txt, bip341_keypath.txt); other cases sign
//! with test-only keys. AI-written; no human review.

mod support;

use cairn_btc::sig::{
    bip143_sighash, bip341_sighash, check_ecdsa, verify_input, verify_inputs, SigError,
};
use cairn_btc::tx::{Transaction, TxOut};
use support::{
    der, field, hex, hex32, p2wpkh, sign, sign_with, spk, Key, Spend, KEYPATH341, SIGHASH143,
};

const CASES: [&str; 8] = [
    "native_p2wpkh",
    "p2sh_p2wpkh",
    "p2sh_p2wsh_all",
    "p2sh_p2wsh_none",
    "p2sh_p2wsh_single",
    "p2sh_p2wsh_all_acp",
    "p2sh_p2wsh_none_acp",
    "p2sh_p2wsh_single_acp",
];

fn case(name: &str, f: &str) -> String {
    field(SIGHASH143, &format!("case {name}"), f)
}

/// The BIP prints scriptCode with its length byte; every example's is one
/// byte (below 0xfd).
fn script_code(name: &str) -> Vec<u8> {
    let raw = hex(&case(name, "script_code"));
    assert_eq!(usize::from(raw[0]), raw.len() - 1);
    raw[1..].to_vec()
}

#[test]
fn bip143_sighash_matches_every_example() {
    for name in CASES {
        let tx = Transaction::parse(&hex(&case(name, "unsigned_tx"))).unwrap();
        let index: usize = case(name, "index").parse().unwrap();
        let amount: u64 = case(name, "amount").parse().unwrap();
        let ht: u32 = case(name, "hash_type").parse().unwrap();
        let got = bip143_sighash(&tx, index, &script_code(name), amount, ht).unwrap();
        assert_eq!(got, hex32(&case(name, "sighash")), "{name}");
        // Another amount or hash type gives another digest.
        assert_ne!(
            bip143_sighash(&tx, index, &script_code(name), amount + 1, ht).unwrap(),
            got
        );
        assert_ne!(
            bip143_sighash(&tx, index, &script_code(name), amount, ht ^ 0x80).unwrap(),
            got
        );
    }
    let tx = Transaction::parse(&hex(&case("native_p2wpkh", "unsigned_tx"))).unwrap();
    assert!(bip143_sighash(&tx, 2, &[], 1, 1).is_none());
}

#[test]
fn every_bip143_signature_verifies_and_a_changed_digest_does_not() {
    for name in CASES {
        let pk = hex(&case(name, "pubkey"));
        let sig = hex(&case(name, "signature"));
        let h = hex32(&case(name, "sighash"));
        let ht: u8 = case(name, "hash_type").parse().unwrap();
        assert_eq!(case(name, "high_s"), "0");
        assert_eq!(check_ecdsa(&pk, &h, &sig), Ok(ht), "{name}");
        let mut h2 = h;
        h2[31] ^= 1;
        assert_eq!(check_ecdsa(&pk, &h2, &sig), Err(SigError::BadSignature));
        let other = hex(&case("p2sh_p2wpkh", "pubkey"));
        if name != "p2sh_p2wpkh" {
            assert_eq!(check_ecdsa(&other, &h, &sig), Err(SigError::BadSignature));
        }
    }
}

/// secp256k1 order n, copied from bip-0341.mediawiki (commit and SHA-256 in
/// tests/vectors/bip143_sighash.txt's header): "FFFFFFFF FFFFFFFF FFFFFFFF
/// FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141".
fn order() -> [u8; 32] {
    hex32("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
}

/// n - s, big-endian, written here without the crate.
fn negate(s: &[u8]) -> Vec<u8> {
    let s: Vec<u8> = s.iter().copied().skip_while(|b| *b == 0).collect();
    let mut s32 = [0u8; 32];
    s32[32 - s.len()..].copy_from_slice(&s);
    let n = order();
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for k in (0..32).rev() {
        let mut d = i16::from(n[k]) - i16::from(s32[k]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[k] = d as u8;
    }
    out.to_vec()
}

/// (r, s) of a strict DER signature followed by its hash type byte.
fn split(sig: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let lr = usize::from(sig[3]);
    let r = sig[4..4 + lr].to_vec();
    let ls = usize::from(sig[5 + lr]);
    let s = sig[6 + lr..6 + lr + ls].to_vec();
    (r, s)
}

#[test]
fn high_s_and_loose_der_are_refused() {
    let name = "native_p2wpkh";
    let pk = hex(&case(name, "pubkey"));
    let sig = hex(&case(name, "signature"));
    let h = hex32(&case(name, "sighash"));
    let (r, s) = split(&sig);
    // The same signature with S replaced by n - S: valid ECDSA, high S.
    let mut high = der(&r, &negate(&s));
    high.push(0x01);
    assert_eq!(check_ecdsa(&pk, &h, &high), Err(SigError::HighS));
    // Re-encoding the original gives the original (the helper is strict).
    let mut same = der(&r, &s);
    same.push(0x01);
    assert_eq!(same, sig);
    // A superfluous leading zero in R.
    let mut padded = vec![0x30, sig[1] + 1, 0x02, sig[3] + 1, 0x00];
    padded.extend_from_slice(&sig[4..]);
    assert_eq!(check_ecdsa(&pk, &h, &padded), Err(SigError::Der));
    // Wrong total length, wrong tag, truncated, trailing byte, empty.
    let mut bad = sig.clone();
    bad[1] += 1;
    assert_eq!(check_ecdsa(&pk, &h, &bad), Err(SigError::Der));
    let mut bad = sig.clone();
    bad[0] = 0x31;
    assert_eq!(check_ecdsa(&pk, &h, &bad), Err(SigError::Der));
    assert_eq!(
        check_ecdsa(&pk, &h, &sig[..sig.len() - 2]),
        Err(SigError::Der)
    );
    let mut long = sig.clone();
    long.push(0x01);
    assert_eq!(check_ecdsa(&pk, &h, &long), Err(SigError::Der));
    assert_eq!(check_ecdsa(&pk, &h, &[]), Err(SigError::Der));
    // R = 0 and S = n (DER-valid, not scalars).
    let mut zero_r = der(&[0], &s);
    zero_r.push(1);
    assert_eq!(check_ecdsa(&pk, &h, &zero_r), Err(SigError::Der));
    let mut big_s = der(&r, &order());
    big_s.push(1);
    assert_eq!(check_ecdsa(&pk, &h, &big_s), Err(SigError::Der));
    // An uncompressed or invalid key.
    let mut bad_pk = pk.clone();
    bad_pk[0] = 0x04;
    assert_eq!(check_ecdsa(&bad_pk, &h, &sig), Err(SigError::PubKey));
    assert_eq!(check_ecdsa(&pk[..32], &h, &sig), Err(SigError::PubKey));
}

#[test]
fn the_bip143_native_p2wpkh_input_verifies_against_its_spent_output() {
    let raw = hex(&field(SIGHASH143, "signed native_p2wpkh", "tx"));
    let tx = Transaction::parse(&raw).unwrap();
    let k: usize = field(SIGHASH143, "signed native_p2wpkh", "p2wpkh_index")
        .parse()
        .unwrap();
    let script = hex(&field(SIGHASH143, "signed native_p2wpkh", "spent_script"));
    let amount: u64 = field(SIGHASH143, "signed native_p2wpkh", "spent_amount")
        .parse()
        .unwrap();
    // Input 0 is the example's legacy P2PK input: its spent output is not
    // given here and its script type is refused anyway.
    let p2pk = TxOut {
        value: 625_000_000,
        script_pubkey: vec![0x51],
    };
    let good = TxOut {
        value: amount,
        script_pubkey: script.clone(),
    };
    let spent = vec![p2pk.clone(), good.clone()];
    assert_eq!(verify_input(&tx, k, &spent), Ok(()));
    assert_eq!(verify_input(&tx, 0, &spent), Err(SigError::Unsupported));
    let e = verify_inputs(&tx, &spent).unwrap_err();
    assert_eq!((e.index, e.error), (0, SigError::Unsupported));
    // The amount is committed to: one satoshi more and it fails.
    let wrong = vec![
        p2pk.clone(),
        TxOut {
            value: amount + 1,
            ..good.clone()
        },
    ];
    assert_eq!(verify_input(&tx, k, &wrong), Err(SigError::BadSignature));
    // Another key hash in the spent script.
    let mut other = script.clone();
    other[5] ^= 1;
    let wrong = vec![
        p2pk.clone(),
        TxOut {
            value: amount,
            script_pubkey: other,
        },
    ];
    assert_eq!(verify_input(&tx, k, &wrong), Err(SigError::Program));
    // Spent outputs not one per input.
    assert_eq!(verify_input(&tx, k, &spent[..1]), Err(SigError::SpentCount));
    assert_eq!(verify_input(&tx, 5, &spent), Err(SigError::NoInput));
}

fn keypath_tx(name: &str) -> Transaction {
    let want = format!("{name} ");
    let line = KEYPATH341
        .lines()
        .find_map(|l| l.strip_prefix(want.as_str()))
        .unwrap();
    Transaction::parse(&hex(line)).unwrap()
}

fn keypath_utxos() -> Vec<TxOut> {
    KEYPATH341
        .lines()
        .filter_map(|l| l.strip_prefix("utxo "))
        .map(|l| {
            let mut p = l.split(' ');
            let _k = p.next();
            let script = hex(p.next().unwrap());
            let value = p.next().unwrap().parse().unwrap();
            TxOut {
                value,
                script_pubkey: script,
            }
        })
        .collect()
}

fn keypath_inputs() -> Vec<(usize, u8, [u8; 32], Vec<u8>)> {
    let mut out = vec![];
    for l in KEYPATH341.lines() {
        if let Some(rest) = l.strip_prefix("input ") {
            let mut p = rest.split(' ');
            let i: usize = p.next().unwrap().parse().unwrap();
            if p.next() == Some("hash_type") {
                let ht = p.next().unwrap().parse().unwrap();
                let pre = format!("input {i}");
                out.push((
                    i,
                    ht,
                    hex32(&field(KEYPATH341, &pre, "sighash")),
                    hex(&field(KEYPATH341, &pre, "witness")),
                ));
            }
        }
    }
    assert_eq!(out.len(), 7);
    out
}

#[test]
fn bip341_key_path_sighash_matches_every_vector() {
    let tx = keypath_tx("unsigned_tx");
    let utxos = keypath_utxos();
    assert_eq!(utxos.len(), 9);
    for (i, ht, sighash, _) in keypath_inputs() {
        assert_eq!(bip341_sighash(&tx, i, &utxos, ht), Ok(sighash), "input {i}");
    }
    // Undefined hash types are refused (BIP-341: only 0x00-0x03, 0x81-0x83).
    for ht in [0x04, 0x80, 0x84, 0xff] {
        assert_eq!(
            bip341_sighash(&tx, 0, &utxos, ht),
            Err(SigError::SighashType)
        );
    }
    assert_eq!(
        bip341_sighash(&tx, 0, &utxos[..8], 0),
        Err(SigError::SpentCount)
    );
}

#[test]
fn bip341_signed_inputs_verify_only_with_default_or_all() {
    let tx = keypath_tx("signed_tx");
    let utxos = keypath_utxos();
    for (i, ht, _, witness) in keypath_inputs() {
        assert_eq!(tx.inputs[i].witness, vec![witness.clone()]);
        let got = verify_input(&tx, i, &utxos);
        if ht == 0x00 || ht == 0x01 {
            assert_eq!(got, Ok(()), "input {i}");
        } else {
            // A valid signature, but it does not commit to every output and
            // input: refused for an offer.
            assert_eq!(got, Err(SigError::SighashType), "input {i}");
        }
    }
    // Input 2 spends a P2PKH output: refused.
    assert_eq!(verify_input(&tx, 2, &utxos), Err(SigError::Unsupported));
    // A flipped bit in input 4's signature, or another amount for input 0.
    let mut t2 = tx.clone();
    t2.inputs[4].witness[0][10] ^= 1;
    assert_eq!(verify_input(&t2, 4, &utxos), Err(SigError::BadSignature));
    let mut u2 = utxos.clone();
    u2[0].value += 1;
    assert_eq!(verify_input(&tx, 4, &u2), Err(SigError::BadSignature));
    // 65 bytes with hash type 0x00 is refused (BIP-341), as is an annex.
    let mut t3 = tx.clone();
    t3.inputs[4].witness[0].push(0x00);
    assert_eq!(verify_input(&t3, 4, &utxos), Err(SigError::SighashType));
    let mut t4 = tx.clone();
    t4.inputs[4].witness.push(vec![0x50, 1, 2]);
    assert_eq!(verify_input(&t4, 4, &utxos), Err(SigError::Witness));
}

fn spends(keys: &[Key]) -> Vec<Spend> {
    keys.iter()
        .enumerate()
        .map(|(k, key)| Spend {
            txid: [0x40 + k as u8; 32],
            vout: k as u32,
            key: *key,
            amount: 30_000 + k as u64,
        })
        .collect()
}

#[test]
fn test_key_spends_of_every_supported_type_verify() {
    let keys = [Key::Wpkh(3), Key::Wsh(4), Key::Tr(5), Key::Wpkh(6)];
    let outs = [(50_000, p2wpkh(0x11).to_vec())];
    let (raw, spent) = sign(&spends(&keys), &outs, 0);
    let tx = Transaction::parse(&raw).unwrap();
    assert_eq!(verify_inputs(&tx, &spent), Ok(()));
    // Taproot with an explicit SIGHASH_ALL byte (65 bytes) also passes.
    let (raw, spent) = sign_with(&spends(&keys), &outs, 0, 0x01, 0x01);
    let tx = Transaction::parse(&raw).unwrap();
    assert_eq!(verify_inputs(&tx, &spent), Ok(()));
    // A P2WSH spent output whose script hash is another script's.
    let mut wrong = spent.clone();
    wrong[1].script_pubkey = spk(Key::Wsh(9));
    let e = verify_inputs(&tx, &wrong).unwrap_err();
    assert_eq!((e.index, e.error), (1, SigError::Program));
    // A Taproot spent output with another key.
    let mut wrong = spent.clone();
    wrong[2].script_pubkey = spk(Key::Tr(9));
    let e = verify_inputs(&tx, &wrong).unwrap_err();
    assert_eq!(e.index, 2);
}

#[test]
fn other_ecdsa_sighash_types_are_refused() {
    let outs = [(50_000, p2wpkh(0x11).to_vec())];
    for ht in [0x02u8, 0x03, 0x81, 0x82, 0x83] {
        let (raw, spent) = sign_with(&spends(&[Key::Wpkh(3), Key::Wsh(4)]), &outs, 0, ht, 0);
        let tx = Transaction::parse(&raw).unwrap();
        assert_eq!(
            verify_input(&tx, 0, &spent),
            Err(SigError::SighashType),
            "{ht}"
        );
        assert_eq!(
            verify_input(&tx, 1, &spent),
            Err(SigError::SighashType),
            "{ht}"
        );
    }
    for ht in [0x02u8, 0x03, 0x81, 0x82, 0x83] {
        let (raw, spent) = sign_with(&spends(&[Key::Tr(5)]), &outs, 0, 1, ht);
        let tx = Transaction::parse(&raw).unwrap();
        assert_eq!(
            verify_input(&tx, 0, &spent),
            Err(SigError::SighashType),
            "{ht}"
        );
    }
}

#[test]
fn malformed_witnesses_and_script_sigs_are_refused() {
    let outs = [(50_000, p2wpkh(0x11).to_vec())];
    let (raw, spent) = sign(&spends(&[Key::Wpkh(3), Key::Wsh(4), Key::Tr(5)]), &outs, 0);
    let tx = Transaction::parse(&raw).unwrap();
    for k in 0..3 {
        // Unsigned: no witness.
        let mut t = tx.clone();
        t.inputs[k].witness.clear();
        assert_eq!(verify_input(&t, k, &spent), Err(SigError::Witness));
        // An extra item.
        let mut t = tx.clone();
        t.inputs[k].witness.push(vec![1]);
        assert!(verify_input(&t, k, &spent).is_err());
        // A scriptSig on a native segwit input.
        let mut t = tx.clone();
        t.inputs[k].script_sig = vec![0x00];
        assert_eq!(verify_input(&t, k, &spent), Err(SigError::ScriptSig));
    }
    // Another signer's signature on input 0 (P2WPKH): its key does not hash
    // to the program.
    let (raw2, _) = sign(&spends(&[Key::Wpkh(7)]), &outs, 0);
    let t2 = Transaction::parse(&raw2).unwrap();
    let mut t = tx.clone();
    t.inputs[0].witness = t2.inputs[0].witness.clone();
    assert_eq!(verify_input(&t, 0, &spent), Err(SigError::Program));
    // A signature from another transaction under the right key.
    let other_outs = [(49_000, p2wpkh(0x11).to_vec())];
    let (raw3, _) = sign(
        &spends(&[Key::Wpkh(3), Key::Wsh(4), Key::Tr(5)]),
        &other_outs,
        0,
    );
    let t3 = Transaction::parse(&raw3).unwrap();
    for k in 0..3 {
        let mut t = tx.clone();
        t.inputs[k].witness = t3.inputs[k].witness.clone();
        assert_eq!(
            verify_input(&t, k, &spent),
            Err(SigError::BadSignature),
            "{k}"
        );
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
    #[test]
    fn random_witnesses_never_panic_and_never_verify(
        items in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 0..80), 0..4),
        pick in 0usize..3,
    ) {
        let outs = [(50_000, p2wpkh(0x11).to_vec())];
        let (raw, spent) = sign(&spends(&[Key::Wpkh(3), Key::Wsh(4), Key::Tr(5)]), &outs, 0);
        let mut tx = Transaction::parse(&raw).unwrap();
        tx.inputs[pick].witness = items;
        proptest::prop_assert!(verify_input(&tx, pick, &spent).is_err());
        let _ = check_ecdsa(&tx.inputs[pick].witness.concat(), &[7; 32], &raw);
    }
}
