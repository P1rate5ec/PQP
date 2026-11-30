"""Write the known-answer vector files of crates/cairn-btc from primary sources.

AI-written; no human has reviewed it. Run by hand, never by `make verify`.

Usage:
  python3.11 -I scripts/btc_vectors.py <bip-0143.mediawiki> <chainparams.cpp> \
      <blockfilters.json> <output directory>

The three inputs are fetched beforehand (this script does no network access):
  https://raw.githubusercontent.com/bitcoin/bips/fdcd8024595bc1e97db73883e716dbb91627c371/bip-0143.mediawiki
  https://raw.githubusercontent.com/bitcoin/bitcoin/1ea904d983f8841c28cb8240c576e46ac2efe529/src/kernel/chainparams.cpp
  https://raw.githubusercontent.com/bitcoin/bitcoin/1ea904d983f8841c28cb8240c576e46ac2efe529/src/test/data/blockfilters.json

Each input's SHA-256 must equal the pinned value below, or nothing is written.
Every hash written here is computed with hashlib, independently of the Rust code
it checks. Byte strings copied from a source are copied mechanically (regex),
never typed.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

BIPS_COMMIT = "fdcd8024595bc1e97db73883e716dbb91627c371"
CORE_COMMIT = "1ea904d983f8841c28cb8240c576e46ac2efe529"
PINS = {
    "bip143": "62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec",
    "chainparams": "cfadf1478377c32625280520655b598674e6d487f08d7f7a80ac69252104b5e1",
    "blockfilters": "d9049756f744e561b882a8eff507582fb7cd74ed9cf5542bdac58257449ee2a2",
}
URLS = {
    "bip143": f"https://raw.githubusercontent.com/bitcoin/bips/{BIPS_COMMIT}/bip-0143.mediawiki",
    "chainparams": f"https://raw.githubusercontent.com/bitcoin/bitcoin/{CORE_COMMIT}/src/kernel/chainparams.cpp",
    "blockfilters": f"https://raw.githubusercontent.com/bitcoin/bitcoin/{CORE_COMMIT}/src/test/data/blockfilters.json",
}
# Blocks of blockfilters.json used (testnet3 blocks; test data only, never a
# network the code accepts): 2 and 3 are consecutive; 180480 has five legacy
# transactions (odd count, so the duplicate-last rule is used); 926485 has five
# transactions, two with witnesses; 1263442 has two with witnesses.
BLOCKS = (2, 3, 180480, 926485, 1263442)


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def compact(b: bytes, i: int) -> tuple[int, int]:
    v = b[i]
    if v < 0xFD:
        return v, i + 1
    n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[v]
    return int.from_bytes(b[i + 1:i + 1 + n], "little"), i + 1 + n


def split_tx(b: bytes, i: int) -> tuple[int, bytes, bytes, int]:
    """Return (end, txid, wtxid, base size) of the transaction starting at i (internal byte order)."""
    start = i
    i += 4
    segwit = b[i] == 0 and b[i + 1] == 1
    if segwit:
        i += 2
    body_start = i
    n_in, i = compact(b, i)
    for _ in range(n_in):
        i += 36
        n, i = compact(b, i)
        i += n + 4
    n_out, i = compact(b, i)
    for _ in range(n_out):
        i += 8
        n, i = compact(b, i)
        i += n
    body_end = i
    if segwit:
        for _ in range(n_in):
            items, i = compact(b, i)
            for _ in range(items):
                n, i = compact(b, i)
                i += n
    i += 4
    base = b[start:start + 4] + b[body_start:body_end] + b[i - 4:i]
    return i, sha256d(base), sha256d(b[start:i]), len(base)


def merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = list(levels[-1])
        if len(cur) % 2:
            cur.append(cur[-1])
        levels.append([sha256d(cur[k] + cur[k + 1]) for k in range(0, len(cur), 2)])
    return levels


def branch(levels: list[list[bytes]], index: int) -> list[bytes]:
    out = []
    for level in levels[:-1]:
        sib = index ^ 1
        out.append(level[sib] if sib < len(level) else level[index])
        index >>= 1
    return out


def check_pin(name: str, data: bytes) -> None:
    got = hashlib.sha256(data).hexdigest()
    if got != PINS[name]:
        sys.exit(f"{name}: SHA-256 {got} is not the pinned {PINS[name]}; nothing written")


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__)
        return 2
    bip143 = pathlib.Path(argv[1]).read_bytes()
    params = pathlib.Path(argv[2]).read_bytes()
    filters = pathlib.Path(argv[3]).read_bytes()
    out = pathlib.Path(argv[4])
    check_pin("bip143", bip143)
    check_pin("chainparams", params)
    check_pin("blockfilters", filters)

    # --- BIP-143 signed transactions -------------------------------------
    text = bip143.decode()
    lines = text.splitlines()
    rows = []
    for lineno, name in ((190, "native_p2wpkh"), (250, "p2sh_p2wpkh")):
        m = re.fullmatch(r"\s*The serialized signed transaction is: ([0-9a-f]+)", lines[lineno - 1])
        if not m:
            sys.exit(f"bip-0143 line {lineno} is not a signed transaction; nothing written")
        raw = bytes.fromhex(m.group(1))
        end, txid, wtxid, base_len = split_tx(raw, 0)
        if end != len(raw):
            sys.exit(f"{name}: trailing bytes; nothing written")
        weight = base_len * 3 + len(raw)
        rows.append((name, lineno, raw, txid, wtxid, base_len, weight))
    lines_out = [
        "# BIP-143 signed example transactions, copied verbatim (line numbers below).",
        f"# Source: {URLS['bip143']}",
        f"# SHA-256 of that file: {PINS['bip143']}",
        "# txid, wtxid (internal byte order, as hashed), base size, total size and weight",
        "# were computed by scripts/btc_vectors.py with python3.11 hashlib (BIP-141 definitions).",
        "# Format: <example> <field> <value>. AI-written; no human review.",
    ]
    for name, lineno, raw, txid, wtxid, base_len, weight in rows:
        lines_out += [
            f"{name} line {lineno}",
            f"{name} tx {raw.hex()}",
            f"{name} size {len(raw)}",
            f"{name} base_size {base_len}",
            f"{name} weight {weight}",
            f"{name} vsize {(weight + 3) // 4}",
            f"{name} txid {txid.hex()}",
            f"{name} wtxid {wtxid.hex()}",
        ]
    (out / "bip143_signed.txt").write_text("\n".join(lines_out) + "\n")

    # --- Regtest genesis from chainparams --------------------------------
    ptext = params.decode()
    reg = ptext[ptext.index("class CRegTestParams"):]
    reg = reg[:reg.index("std::unique_ptr<const CChainParams> CChainParams::SigNet")]
    m = re.search(r"genesis = CreateGenesisBlock\((\d+), (\d+), (0x[0-9a-f]+), (\d+), 50 \* COIN\);", reg)
    g_time, g_nonce, g_bits, g_version = int(m.group(1)), int(m.group(2)), int(m.group(3), 16), int(m.group(4))
    g_hash = re.search(r'hashGenesisBlock == uint256\{"([0-9a-f]{64})"\}', reg).group(1)
    g_merkle = re.search(r'genesis.hashMerkleRoot == uint256\{"([0-9a-f]{64})"\}', reg).group(1)
    pow_limit = re.search(r'consensus.powLimit = uint256\{"([0-9a-f]{64})"\}', reg).group(1)
    no_retarget = "consensus.fPowNoRetargeting = true;" in reg
    min_diff = "consensus.fPowAllowMinDifficultyBlocks = true;" in reg
    if not (no_retarget and min_diff):
        sys.exit("regtest PoW flags not as expected; nothing written")
    data = json.loads(filters)
    by_height = {r[0]: r for r in data[1:] if isinstance(r, list) and len(r) > 3}
    # The genesis coinbase is the same transaction on every chain; its txid is
    # the regtest genesis merkle root asserted in chainparams.
    g_raw = bytes.fromhex(by_height[0][2])
    n, i = compact(g_raw, 80)
    end, coinbase_txid, _, _ = split_tx(g_raw, i)
    coinbase = g_raw[i:end]
    if coinbase_txid[::-1].hex() != g_merkle:
        sys.exit("genesis coinbase txid does not match chainparams; nothing written")
    header = (g_version.to_bytes(4, "little") + bytes(32) + bytes.fromhex(g_merkle)[::-1]
              + g_time.to_bytes(4, "little") + g_bits.to_bytes(4, "little") + g_nonce.to_bytes(4, "little"))
    if sha256d(header)[::-1].hex() != g_hash:
        sys.exit("regtest genesis header does not hash to chainparams' value; nothing written")
    lines_out = [
        "# Bitcoin regtest genesis and proof-of-work parameters, copied from Bitcoin Core",
        "# class CRegTestParams (CreateGenesisBlock arguments, the two asserts, powLimit,",
        "# fPowNoRetargeting = true, fPowAllowMinDifficultyBlocks = true).",
        f"# Source: {URLS['chainparams']}",
        f"# SHA-256 of that file: {PINS['chainparams']}",
        "# The genesis coinbase transaction is taken from the genesis block of",
        f"# {URLS['blockfilters']} (SHA-256 {PINS['blockfilters']});",
        "# its txid equals the asserted merkle root. header is built by scripts/btc_vectors.py",
        "# from the copied fields and checked to hash (python3.11 hashlib) to the asserted hash.",
        "# hash_display and merkle_display are in Bitcoin's display (reversed) byte order.",
        "# AI-written; no human review.",
        f"regtest time {g_time}",
        f"regtest nonce {g_nonce}",
        f"regtest bits {g_bits:08x}",
        f"regtest version {g_version}",
        f"regtest hash_display {g_hash}",
        f"regtest merkle_display {g_merkle}",
        f"regtest pow_limit {pow_limit}",
        f"regtest header {header.hex()}",
        f"regtest coinbase {coinbase.hex()}",
    ]
    (out / "regtest_genesis.txt").write_text("\n".join(lines_out) + "\n")

    # --- Blocks from Bitcoin Core's test data ------------------------------
    lines_out = [
        "# Blocks copied from Bitcoin Core's BIP-158 test data (testnet3 blocks: test data",
        "# only; no code in Cairn accepts a testnet message).",
        f"# Source: {URLS['blockfilters']}",
        f"# SHA-256 of that file: {PINS['blockfilters']}",
        "# hash_display is the file's own block hash (display order). header and tx are",
        "# slices of the file's raw block. txid (internal order), and each branch (sibling",
        "# hashes, internal order, leaf level first, comma-separated; '-' when empty) were",
        "# computed by scripts/btc_vectors.py with python3.11 hashlib.",
        "# Format: block <height> <field> ... AI-written; no human review.",
    ]
    for h in BLOCKS:
        r = by_height[h]
        raw = bytes.fromhex(r[2])
        if sha256d(raw[:80])[::-1].hex() != r[1]:
            sys.exit(f"block {h}: header does not hash to the file's hash; nothing written")
        count, i = compact(raw, 80)
        txs = []
        for _ in range(count):
            end, txid, _, _ = split_tx(raw, i)
            txs.append((raw[i:end], txid))
            i = end
        if i != len(raw):
            sys.exit(f"block {h}: trailing bytes; nothing written")
        levels = merkle_levels([t for _, t in txs])
        if levels[-1][0] != raw[36:68]:
            sys.exit(f"block {h}: merkle root mismatch; nothing written")
        lines_out += [f"block {h} hash_display {r[1]}", f"block {h} header {raw[:80].hex()}",
                      f"block {h} count {count}"]
        for k, (tx, txid) in enumerate(txs):
            br = branch(levels, k)
            lines_out.append(f"block {h} tx {k} {tx.hex()}")
            lines_out.append(f"block {h} txid {k} {txid.hex()}")
            lines_out.append(f"block {h} branch {k} {','.join(x.hex() for x in br) or '-'}")
    (out / "core_blocks.txt").write_text("\n".join(lines_out) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
