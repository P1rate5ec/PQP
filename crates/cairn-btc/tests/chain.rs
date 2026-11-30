//! B0-U3: headers by proof of work, the regtest header chain, merkle
//! branches. Vectors: the regtest genesis (Bitcoin Core chainparams) and five
//! blocks of Bitcoin Core's test data (`tests/vectors/`). AI-written; no
//! human review.

mod support;

use cairn_btc::chain::{
    check_pow, header_work, merkle_branch, merkle_root, mine, root_from_branch,
    target_from_compact, verify_tx_in_block, ChainError, ChainParams, Header, HeaderChain,
    MerkleError, ProofError, U256,
};
use cairn_btc::codec::MAX_BRANCH;
use cairn_btc::tx::Transaction;
use support::{build_tx, field, hex, hex32, p2wpkh, In, BLOCKS, GENESIS};

const HEIGHTS: [u32; 5] = [2, 3, 180480, 926485, 1263442];

fn display(s: &str) -> [u8; 32] {
    let mut h = hex32(s);
    h.reverse();
    h
}

fn header_bytes(file: &str, prefix: &str) -> [u8; 80] {
    hex(&field(file, prefix, "header")).try_into().unwrap()
}

/// A block's header, transactions, txids and the branch of each.
type Block = (Header, Vec<Transaction>, Vec<[u8; 32]>, Vec<Vec<[u8; 32]>>);

fn block(height: u32) -> Block {
    let p = format!("block {height}");
    let header = Header::parse(&header_bytes(BLOCKS, &p));
    let count: usize = field(BLOCKS, &p, "count").parse().unwrap();
    let mut txs = vec![];
    let mut txids = vec![];
    let mut branches = vec![];
    for k in 0..count {
        txs.push(Transaction::parse(&hex(&field(BLOCKS, &p, &format!("tx {k}")))).unwrap());
        txids.push(hex32(&field(BLOCKS, &p, &format!("txid {k}"))));
        let b = field(BLOCKS, &p, &format!("branch {k}"));
        branches.push(if b == "-" {
            vec![]
        } else {
            b.split(',').map(hex32).collect()
        });
    }
    (header, txs, txids, branches)
}

#[test]
fn regtest_parameters_are_the_copied_ones() {
    let p = ChainParams::regtest();
    assert_eq!(p.genesis, header_bytes(GENESIS, "regtest"));
    assert_eq!(
        p.genesis_hash(),
        display(&field(GENESIS, "regtest", "hash_display"))
    );
    assert_eq!(
        p.pow_limit,
        U256::from_be_bytes(&hex32(&field(GENESIS, "regtest", "pow_limit")))
    );
    assert_eq!(
        p.required_bits,
        u32::from_str_radix(&field(GENESIS, "regtest", "bits"), 16).unwrap()
    );
    let g = Header::parse(&p.genesis);
    assert_eq!(g.encode(), p.genesis);
    assert_eq!(
        g.time,
        field(GENESIS, "regtest", "time").parse::<u32>().unwrap()
    );
    assert_eq!(
        g.nonce,
        field(GENESIS, "regtest", "nonce").parse::<u32>().unwrap()
    );
    assert_eq!(
        g.merkle_root,
        display(&field(GENESIS, "regtest", "merkle_display"))
    );
    assert!(check_pow(&g, &p.pow_limit));
}

#[test]
fn regtest_work_is_flagged_as_not_security() {
    assert!(!ChainParams::regtest().work_is_security());
    // Regtest's target is half the hash space: each header is worth 2.
    assert_eq!(
        header_work(ChainParams::regtest().required_bits),
        U256::from_u64(2)
    );
}

#[test]
fn core_test_headers_hash_link_and_meet_their_targets() {
    for h in HEIGHTS {
        let p = format!("block {h}");
        let bytes = header_bytes(BLOCKS, &p);
        let header = Header::parse(&bytes);
        assert_eq!(header.encode(), bytes);
        assert_eq!(
            header.hash(),
            display(&field(BLOCKS, &p, "hash_display")),
            "{h}"
        );
        assert!(check_pow(&header, &U256::MAX), "{h}");
    }
    let b2 = Header::parse(&header_bytes(BLOCKS, "block 2"));
    let b3 = Header::parse(&header_bytes(BLOCKS, "block 3"));
    assert_eq!(b3.prev, b2.hash());
    // Difficulty 1 (bits 0x1d00ffff) is worth 0x100010001 (Core's GetBlockProof).
    assert_eq!(b2.bits, 0x1d00ffff);
    assert_eq!(header_work(b2.bits), U256::from_u64(0x1_0001_0001));
}

#[test]
fn a_header_with_one_bit_flipped_fails_its_proof_of_work() {
    for h in [926485u32, 1263442] {
        let bytes = header_bytes(BLOCKS, &format!("block {h}"));
        for byte in (0..80).filter(|b| !(72..76).contains(b)) {
            for bit in 0..8 {
                let mut b = bytes;
                b[byte] ^= 1 << bit;
                assert!(
                    !check_pow(&Header::parse(&b), &U256::MAX),
                    "{h} byte {byte} bit {bit}"
                );
            }
        }
    }
}

#[test]
fn compact_targets_follow_core() {
    let lim = U256::MAX;
    assert_eq!(target_from_compact(0x01003456, &lim), None); // zero
    assert_eq!(target_from_compact(0x04923456, &lim), None); // negative
    assert_eq!(target_from_compact(0xff123456, &lim), None); // overflow
    assert_eq!(
        target_from_compact(0x01123456, &lim),
        Some(U256::from_u64(0x12))
    );
    assert_eq!(
        target_from_compact(0x05009234, &lim),
        Some(U256::from_u64(0x92340000))
    );
    let regtest = ChainParams::regtest();
    // 0x207fffff decodes to 0x7fffff followed by 29 zero bytes, below the limit.
    let mut t = [0u8; 32];
    t[..3].copy_from_slice(&[0x7f, 0xff, 0xff]);
    assert_eq!(
        target_from_compact(regtest.required_bits, &regtest.pow_limit),
        Some(U256::from_be_bytes(&t))
    );
    // A target above the limit is refused.
    assert_eq!(target_from_compact(0x2100ffff, &regtest.pow_limit), None);
}

#[test]
fn merkle_roots_and_branches_match_core_test_blocks() {
    for h in HEIGHTS {
        let (header, txs, txids, branches) = block(h);
        assert_eq!(merkle_root(&txids), Some(header.merkle_root), "{h}");
        for (k, tx) in txs.iter().enumerate() {
            assert_eq!(tx.txid(), txids[k], "{h} tx {k}");
            assert_eq!(merkle_branch(&txids, k).unwrap(), branches[k], "{h} {k}");
            verify_tx_in_block(tx, &branches[k], k as u32, &header.merkle_root).unwrap();
        }
    }
    assert_eq!(merkle_root(&[]), None);
    assert_eq!(merkle_branch(&[[1; 32]], 1), None);
}

#[test]
fn a_bad_branch_is_refused() {
    let (header, txs, _, branches) = block(926485);
    let root = header.merkle_root;
    // Swapped siblings.
    let mut b = branches[1].clone();
    b.swap(0, 1);
    assert_eq!(
        verify_tx_in_block(&txs[1], &b, 1, &root),
        Err(MerkleError::Mismatch)
    );
    // One sibling's bit flipped.
    let mut b = branches[2].clone();
    b[1][0] ^= 1;
    assert_eq!(
        verify_tx_in_block(&txs[2], &b, 2, &root),
        Err(MerkleError::Mismatch)
    );
    // Wrong position.
    assert!(verify_tx_in_block(&txs[2], &branches[2], 3, &root).is_err());
    // Another transaction on this branch.
    assert_eq!(
        verify_tx_in_block(&txs[0], &branches[2], 2, &root),
        Err(MerkleError::Mismatch)
    );
    // Position out of the branch's range, and a branch that is too deep.
    assert_eq!(
        verify_tx_in_block(&txs[2], &branches[2], 8, &root),
        Err(MerkleError::Position)
    );
    assert_eq!(
        root_from_branch([0; 32], &vec![[0; 32]; MAX_BRANCH + 1], 0),
        Err(MerkleError::TooDeep)
    );
}

#[test]
fn the_duplicated_last_node_cannot_prove_a_phantom_transaction() {
    // Block 180480 has five transactions: the fifth is paired with itself.
    let (header, txs, txids, branches) = block(180480);
    assert_eq!(branches[4][0], txids[4]);
    verify_tx_in_block(&txs[4], &branches[4], 4, &header.merkle_root).unwrap();
    // "Transaction 5", the duplicate, is the right child of an equal pair.
    assert_eq!(
        verify_tx_in_block(&txs[4], &branches[4], 5, &header.merkle_root),
        Err(MerkleError::DuplicateNode)
    );
}

#[test]
fn a_sixty_four_byte_transaction_is_refused() {
    let tx = build_tx(
        &[In {
            txid: [3; 32],
            vout: 0,
            script_sig: vec![],
            witness: vec![],
        }],
        &[(1, vec![0x51; 4])],
        0,
    );
    assert_eq!(tx.len(), 64);
    let t = Transaction::parse(&tx).unwrap();
    let txids = [[9u8; 32], t.txid()];
    let root = merkle_root(&txids).unwrap();
    let branch = merkle_branch(&txids, 1).unwrap();
    assert_eq!(
        verify_tx_in_block(&t, &branch, 1, &root),
        Err(MerkleError::SixtyFourByteTx)
    );
}

/// Mine `n` regtest headers on `prev`, each committing to `salt` (so that two
/// forks differ).
fn mine_on(prev: [u8; 32], time: u32, n: usize, salt: u8) -> Vec<[u8; 80]> {
    let params = ChainParams::regtest();
    let mut out = vec![];
    let mut prev = prev;
    for k in 0..n {
        let mut h = Header {
            version: 0x2000_0000,
            prev,
            merkle_root: [salt; 32],
            time: time + 600 * (k as u32 + 1),
            bits: params.required_bits,
            nonce: 0,
        };
        assert!(mine(&mut h, &params));
        prev = h.hash();
        out.push(h.encode());
    }
    out
}

fn genesis_chain(cap: usize) -> HeaderChain {
    HeaderChain::regtest(U256::ZERO, cap).unwrap()
}

#[test]
fn a_chain_grows_and_reports_depth() {
    let mut c = genesis_chain(1000);
    assert_eq!(c.tip_height(), 0);
    assert_eq!(c.tip_hash(), ChainParams::regtest().genesis_hash());
    let hs = mine_on(c.tip_hash(), 1_296_688_602, 10, 1);
    let a = c.accept(&hs).unwrap();
    assert_eq!((a.tip_height, a.reorg), (10, false));
    let h3 = Header::parse(&hs[2]).hash();
    assert_eq!(c.height_of(&h3), Some(3));
    assert_eq!(c.depth_of(&h3), Ok(8));
    assert_eq!(c.depth_of(&c.tip_hash()), Ok(1));
    assert_eq!(c.total_work(), U256::from_u64(22));
    // The same headers again change nothing.
    assert_eq!(c.accept(&hs).unwrap().tip_height, 10);
    assert_eq!(c.accept(&hs[4..]).unwrap().tip_height, 10);
    assert_eq!(c.accept(&[]), Err(ChainError::Empty));
}

#[test]
fn a_reorganisation_to_more_work_is_accepted_and_to_less_refused() {
    let mut c = genesis_chain(1000);
    let main = mine_on(c.tip_hash(), 1_296_688_602, 10, 1);
    c.accept(&main).unwrap();
    let fork_point = Header::parse(&main[4]).hash(); // height 5
    let old6 = Header::parse(&main[5]).hash();
    // Equal work (5 headers to height 10) and less: refused, nothing changes.
    let equal = mine_on(fork_point, 1_296_700_000, 5, 2);
    assert_eq!(c.accept(&equal), Err(ChainError::LessWork));
    assert_eq!(c.accept(&equal[..4]), Err(ChainError::LessWork));
    assert_eq!(c.tip_height(), 10);
    assert_eq!(c.height_of(&old6), Some(6));
    // More work: accepted.
    let more = mine_on(fork_point, 1_296_700_000, 6, 3);
    let a = c.accept(&more).unwrap();
    assert_eq!((a.tip_height, a.reorg), (11, true));
    assert_eq!(c.height_of(&old6), None);
    assert_eq!(c.depth_of(&old6), Err(ChainError::NotInChain));
    assert_eq!(c.tip_hash(), Header::parse(&more[5]).hash());
}

#[test]
fn bad_headers_are_refused_and_change_nothing() {
    let mut c = genesis_chain(1000);
    let hs = mine_on(c.tip_hash(), 1_296_688_602, 3, 1);
    // Not linked to anything held.
    assert_eq!(c.accept(&hs[1..]), Err(ChainError::Unlinked));
    // A broken link inside the batch.
    let mut broken = hs.clone();
    broken[2][4] ^= 1;
    assert!(matches!(
        c.accept(&broken),
        Err(ChainError::BadLink) | Err(ChainError::Pow)
    ));
    // Bits other than regtest's.
    let params = ChainParams::regtest();
    let mut h = Header::parse(&hs[0]);
    h.bits = 0x1f00ffff;
    assert!(mine(&mut h, &params));
    assert_eq!(c.accept(&[h.encode()]), Err(ChainError::Bits));
    // A header that misses its target.
    let mut h = Header::parse(&hs[0]);
    while check_pow(&h, &params.pow_limit) {
        h.nonce += 1;
    }
    assert_eq!(c.accept(&[h.encode()]), Err(ChainError::Pow));
    assert_eq!(c.tip_height(), 0);
}

#[test]
fn a_chain_below_the_minimum_work_is_refused() {
    let mut c = HeaderChain::regtest(U256::from_u64(2 * 21), 1000).unwrap();
    let hs = mine_on(c.tip_hash(), 1_296_688_602, 20, 1);
    c.accept(&hs[..10]).unwrap();
    let h1 = Header::parse(&hs[0]).hash();
    assert_eq!(c.depth_of(&h1), Err(ChainError::BelowMinimumWork));
    c.accept(&hs[10..]).unwrap();
    assert_eq!(c.depth_of(&h1), Ok(20));
}

#[test]
fn the_chain_is_bounded() {
    let mut c = genesis_chain(8);
    let hs = mine_on(c.tip_hash(), 1_296_688_602, 20, 1);
    c.accept(&hs).unwrap();
    assert_eq!(c.tip_height(), 20);
    assert_eq!(c.base_height(), 13);
    assert_eq!(c.header_at(12), None);
    assert!(c.header_at(13).is_some());
    let h5 = Header::parse(&hs[4]).hash();
    assert_eq!(c.depth_of(&h5), Err(ChainError::NotInChain));
    // A fork below the base cannot be linked.
    let fork = mine_on(Header::parse(&hs[4]).hash(), 1_296_700_000, 30, 2);
    assert_eq!(c.accept(&fork), Err(ChainError::Unlinked));
    assert_eq!(
        HeaderChain::regtest(U256::ZERO, 0).err(),
        Some(ChainError::Capacity)
    );
}

#[test]
fn a_transaction_is_proved_against_the_chain() {
    let params = ChainParams::regtest();
    let mut c = genesis_chain(1000);
    let pay = build_tx(
        &[In::segwit([7; 32], 0)],
        &[(50_000, p2wpkh(0x11).to_vec())],
        0,
    );
    let tx = Transaction::parse(&pay).unwrap();
    let txids = [[1u8; 32], tx.txid(), [3u8; 32]];
    let mut h = Header {
        version: 0x2000_0000,
        prev: c.tip_hash(),
        merkle_root: merkle_root(&txids).unwrap(),
        time: 1_296_689_202,
        bits: params.required_bits,
        nonce: 0,
    };
    assert!(mine(&mut h, &params));
    let mut hs = vec![h.encode()];
    hs.extend(mine_on(h.hash(), 1_296_690_000, 5, 9));
    c.accept(&hs).unwrap();
    let branch = merkle_branch(&txids, 1).unwrap();
    assert_eq!(c.prove(&tx, 1, &branch, 1), Ok((h.hash(), 6)));
    assert_eq!(
        c.prove(&tx, 2, &branch, 1),
        Err(ProofError::Merkle(MerkleError::Mismatch))
    );
    assert_eq!(
        c.prove(&tx, 7, &branch, 1),
        Err(ProofError::Chain(ChainError::NotInChain))
    );
    let mut bad = branch.clone();
    bad[0][31] ^= 0x80;
    assert_eq!(
        c.prove(&tx, 1, &bad, 1),
        Err(ProofError::Merkle(MerkleError::Mismatch))
    );
}
