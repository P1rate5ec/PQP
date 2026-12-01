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
