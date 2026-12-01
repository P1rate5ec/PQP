//! Shared test helpers. AI-written; no human review.
#![allow(dead_code)]

pub const BIP143: &str = include_str!("../vectors/bip143_signed.txt");
pub const GENESIS: &str = include_str!("../vectors/regtest_genesis.txt");
pub const BLOCKS: &str = include_str!("../vectors/core_blocks.txt");

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
}

/// The value of `<prefix> <field> <value>` in a vector file.
pub fn field(file: &str, prefix: &str, field: &str) -> String {
    let want = format!("{prefix} {field} ");
    file.lines()
        .find_map(|l| l.strip_prefix(want.as_str()).map(str::to_owned))
        .unwrap_or_else(|| panic!("no field {prefix} {field}"))
}

/// A P2WPKH script for a 20-byte tag.
pub fn p2wpkh(tag: u8) -> [u8; 22] {
    let mut s = [tag; 22];
    s[0] = 0x00;
    s[1] = 0x14;
    s
}

/// An input for [`build_tx`]: previous txid (internal order), vout, witness items.
pub struct In {
    pub txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub witness: Vec<Vec<u8>>,
}

impl In {
    /// A segwit input with a dummy 2-item witness (signature-shaped, not a
    /// real signature: B0 does not check signatures).
    pub fn segwit(txid: [u8; 32], vout: u32) -> In {
        In {
            txid,
            vout,
            script_sig: vec![],
            witness: vec![vec![0x30; 71], vec![0x02; 33]],
        }
    }
}

fn compact(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xFC => out.push(n as u8),
        0xFD..=0xFFFF => {
            out.push(0xFD);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xFE);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
}

/// Serialize a transaction (BIP-144 when any input has a witness, legacy
/// otherwise), written here independently of the crate's parser.
pub fn build_tx(inputs: &[In], outputs: &[(u64, Vec<u8>)], lock_time: u32) -> Vec<u8> {
    build_tx_with(2, inputs, outputs, lock_time, 0xFFFF_FFFD)
}

/// [`build_tx`] with a chosen version and one sequence for every input.
pub fn build_tx_with(
    version: u32,
    inputs: &[In],
    outputs: &[(u64, Vec<u8>)],
    lock_time: u32,
    sequence: u32,
) -> Vec<u8> {
    let segwit = inputs.iter().any(|i| !i.witness.is_empty());
    let mut out = version.to_le_bytes().to_vec();
    if segwit {
        out.extend_from_slice(&[0x00, 0x01]);
    }
    compact(&mut out, inputs.len());
    for i in inputs {
        out.extend_from_slice(&i.txid);
        out.extend_from_slice(&i.vout.to_le_bytes());
        compact(&mut out, i.script_sig.len());
        out.extend_from_slice(&i.script_sig);
        out.extend_from_slice(&sequence.to_le_bytes());
    }
    compact(&mut out, outputs.len());
    for (v, s) in outputs {
        out.extend_from_slice(&v.to_le_bytes());
        compact(&mut out, s.len());
        out.extend_from_slice(s);
    }
    if segwit {
        for i in inputs {
            compact(&mut out, i.witness.len());
            for w in &i.witness {
                compact(&mut out, w.len());
                out.extend_from_slice(w);
            }
        }
    }
    out.extend_from_slice(&lock_time.to_le_bytes());
    out
}

/// Double SHA-256 written with the `sha2` crate directly, for test-side
/// construction only (KATs check the crate's own hashing).
pub fn dsha(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let a: [u8; 32] = Sha256::digest(data).into();
    Sha256::digest(a).into()
}

use cairn_btc::chain::{merkle_branch, merkle_root, mine, ChainParams, Header, HeaderChain, U256};

/// A regtest header chain and the txids of each block mined in the test.
pub struct TestChain {
    pub chain: HeaderChain,
    pub blocks: Vec<(u32, Vec<[u8; 32]>, [u8; 80])>,
    time: u32,
}

impl TestChain {
    pub fn new() -> TestChain {
        TestChain {
            chain: HeaderChain::regtest(U256::ZERO, 10_000).unwrap(),
            blocks: vec![],
            time: 1_296_688_602,
        }
    }

    /// Mine a header committing to `txids` (a dummy coinbase id first) on
    /// `parent_height`, without accepting it.
    pub fn header_on(&mut self, prev: [u8; 32], txids: &[[u8; 32]], salt: u8) -> [u8; 80] {
        let params = ChainParams::regtest();
        let mut all = vec![[salt; 32]];
        all.extend_from_slice(txids);
        self.time += 600;
        let mut h = Header {
            version: 0x2000_0000,
            prev,
            merkle_root: merkle_root(&all).unwrap(),
            time: self.time,
            bits: params.required_bits,
            nonce: 0,
        };
        assert!(mine(&mut h, &params));
        h.encode()
    }

    /// Mine and accept a block with these txids at the tip; returns its height.
    pub fn mine_block(&mut self, txids: &[[u8; 32]]) -> u32 {
        let salt = self.blocks.len() as u8;
        let h = self.header_on(self.chain.tip_hash(), txids, salt);
        self.chain.accept(&[h]).unwrap();
        let height = self.chain.tip_height();
        let mut all = vec![[salt; 32]];
        all.extend_from_slice(txids);
        self.blocks.push((height, all, h));
        height
    }

    pub fn mine_empty(&mut self, n: usize) {
        for _ in 0..n {
            self.mine_block(&[]);
        }
    }

    /// Branch and position of `txid` in the block mined at `height`.
    pub fn branch(&self, height: u32, txid: [u8; 32]) -> (Vec<[u8; 32]>, u32) {
        let (_, txids, _) = self
            .blocks
            .iter()
            .rev()
            .find(|b| b.0 == height)
            .expect("block");
        let k = txids
            .iter()
            .position(|t| *t == txid)
            .expect("txid in block");
        (merkle_branch(txids, k).unwrap(), k as u32)
    }
}

pub const SIGHASH143: &str = include_str!("../vectors/bip143_sighash.txt");
pub const KEYPATH341: &str = include_str!("../vectors/bip341_keypath.txt");

/// RIPEMD-160 of SHA-256, written with the hash crates directly.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    use sha2::{Digest, Sha256};
    let a: [u8; 32] = Sha256::digest(data).into();
    Ripemd160::digest(a).into()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// A test-only key (secret `[n; 32]`, never a real key) and how it is spent.
#[derive(Clone, Copy, Debug)]
pub enum Key {
    /// P2WPKH.
    Wpkh(u8),
    /// P2WSH of `<33-byte key> OP_CHECKSIG`.
    Wsh(u8),
    /// P2TR key path, output key = the key itself (no tweak: verification
    /// only sees the output key).
    Tr(u8),
}

pub fn ecdsa_key(n: u8) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap()
}

pub fn compressed(n: u8) -> Vec<u8> {
    ecdsa_key(n)
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec()
}

pub fn schnorr_key(n: u8) -> k256::schnorr::SigningKey {
    k256::schnorr::SigningKey::from_slice(&[n; 32]).unwrap()
}

/// `<push 33> <key> OP_CHECKSIG` (0x21 and 0xac, as in BIP-143's scriptCode
/// examples).
pub fn wsh_script(n: u8) -> Vec<u8> {
    let mut s = vec![0x21];
    s.extend_from_slice(&compressed(n));
    s.push(0xac);
    s
}

/// The output script a key is spent from.
pub fn spk(k: Key) -> Vec<u8> {
    match k {
        Key::Wpkh(n) => {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(&hash160(&compressed(n)));
            s
        }
        Key::Wsh(n) => {
            let mut s = vec![0x00, 0x20];
            s.extend_from_slice(&sha256(&wsh_script(n)));
            s
        }
        Key::Tr(n) => {
            let mut s = vec![0x51, 0x20];
            s.extend_from_slice(&schnorr_key(n).verifying_key().to_bytes());
            s
        }
    }
}

/// Strict DER of (r, s), written here independently of the crate.
pub fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn int(v: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
        if v.is_empty() || v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend_from_slice(&v);
        out
    }
    let body = [int(r), int(s)].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// An input to sign: outpoint, key, amount of the spent output.
pub struct Spend {
    pub txid: [u8; 32],
    pub vout: u32,
    pub key: Key,
    pub amount: u64,
}

/// Build and sign a transaction with test keys: ECDSA inputs with
/// `hash_type`, Taproot inputs with `tr_hash_type` (0 = SIGHASH_DEFAULT, a
/// 64-byte signature). Sighashes come from the crate (checked against the
/// BIP vectors in tests/sig.rs). Returns the raw transaction and the spent
/// outputs, in input order.
pub fn sign_with(
    spends: &[Spend],
    outputs: &[(u64, Vec<u8>)],
    lock_time: u32,
    hash_type: u8,
    tr_hash_type: u8,
) -> (Vec<u8>, Vec<cairn_btc::tx::TxOut>) {
    use cairn_btc::sig::{bip143_sighash, bip341_sighash};
    use cairn_btc::tx::{Transaction, TxOut};
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let spent: Vec<TxOut> = spends
        .iter()
        .map(|s| TxOut {
            value: s.amount,
            script_pubkey: spk(s.key),
        })
        .collect();
    let placeholder: Vec<In> = spends.iter().map(|s| In::segwit(s.txid, s.vout)).collect();
    let tx = Transaction::parse(&build_tx(&placeholder, outputs, lock_time)).unwrap();
    let mut ins = Vec::new();
    for (k, s) in spends.iter().enumerate() {
        let witness = match s.key {
            Key::Wpkh(n) | Key::Wsh(n) => {
                let code = match s.key {
                    Key::Wpkh(_) => {
                        let mut c = vec![0x76, 0xa9, 0x14];
                        c.extend_from_slice(&hash160(&compressed(n)));
                        c.extend_from_slice(&[0x88, 0xac]);
                        c
                    }
                    _ => wsh_script(n),
                };
                let h = bip143_sighash(&tx, k, &code, s.amount, u32::from(hash_type)).unwrap();
                let sig: k256::ecdsa::Signature = ecdsa_key(n).sign_prehash(&h).unwrap();
                let sig = sig.normalize_s();
                let (r, sv) = sig.split_bytes();
                let mut item = der(&r, &sv);
                item.push(hash_type);
                match s.key {
                    Key::Wpkh(_) => vec![item, compressed(n)],
                    _ => vec![item, wsh_script(n)],
                }
            }
            Key::Tr(n) => {
                let h = bip341_sighash(&tx, k, &spent, tr_hash_type).unwrap();
                let sig = schnorr_key(n).sign_raw(&h, &[0u8; 32]).unwrap();
                let mut item = sig.to_bytes().to_vec();
                if tr_hash_type != 0 {
                    item.push(tr_hash_type);
                }
                vec![item]
            }
        };
        ins.push(In {
            txid: s.txid,
            vout: s.vout,
            script_sig: vec![],
            witness,
        });
    }
    (build_tx(&ins, outputs, lock_time), spent)
}

/// [`sign_with`] with SIGHASH_ALL (ECDSA) and SIGHASH_DEFAULT (Taproot).
pub fn sign(
    spends: &[Spend],
    outputs: &[(u64, Vec<u8>)],
    lock_time: u32,
) -> (Vec<u8>, Vec<cairn_btc::tx::TxOut>) {
    sign_with(spends, outputs, lock_time, 0x01, 0x00)
}
