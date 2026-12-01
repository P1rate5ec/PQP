"""Write the signature known-answer vector files of crates/cairn-btc from the BIPs.

AI-written; no human has reviewed it. Run by hand, never by `make verify`.
Same pattern as scripts/btc_vectors.py: verify each input's SHA-256, check this
script's own reading of the vectors, and write nothing if any check fails. It
writes only the two new files below and never touches an existing vector file.

Usage:
  python3.11 -I scripts/btc_sig_vectors.py <bip-0143.mediawiki> <bip-0341.mediawiki> \
      <bip-0341/wallet-test-vectors.json> <output directory>

The three inputs are fetched beforehand (this script does no network access):
  https://raw.githubusercontent.com/bitcoin/bips/fdcd8024595bc1e97db73883e716dbb91627c371/bip-0143.mediawiki
  https://raw.githubusercontent.com/bitcoin/bips/fdcd8024595bc1e97db73883e716dbb91627c371/bip-0341.mediawiki
  https://raw.githubusercontent.com/bitcoin/bips/fdcd8024595bc1e97db73883e716dbb91627c371/bip-0341/wallet-test-vectors.json

Checks before writing:
  - BIP-143: every sigHash equals double SHA-256 of its "hash preimage" line, and
    the preimage carries the copied scriptCode, amount and nHashType;
  - BIP-341: every sigHash equals hash_TapSighash(sigMsg) (BIP-340 tagged hash), and
    the fully signed transaction's witness for each input equals the expected one.
high_s is computed against the secp256k1 order copied from bip-0341.mediawiki.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

BIPS_COMMIT = "fdcd8024595bc1e97db73883e716dbb91627c371"
BASE = f"https://raw.githubusercontent.com/bitcoin/bips/{BIPS_COMMIT}"
PINS = {
    "bip143": "62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec",
    "bip341": "463690d4c409587759c0ff6e8b8fc3a2bf6cb2cdda0c06ff193d317e0ed898ec",
    "bip341_vectors": "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f",
}
URLS = {
    "bip143": f"{BASE}/bip-0143.mediawiki",
    "bip341": f"{BASE}/bip-0341.mediawiki",
    "bip341_vectors": f"{BASE}/bip-0341/wallet-test-vectors.json",
}
# BIP-143 example sections: (name prefix, first line, last line), 1-based, inclusive.
SECTIONS = (("native_p2wpkh", 141, 190), ("p2sh_p2wpkh", 206, 250), ("p2sh_p2wsh", 411, 536))
TYPE_NAMES = {1: "all", 2: "none", 3: "single", 0x81: "all_acp", 0x82: "none_acp", 0x83: "single_acp"}


def fail(msg: str) -> None:
    sys.exit(f"{msg}; nothing written")


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def tagged(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def check_pin(name: str, data: bytes) -> None:
    got = hashlib.sha256(data).hexdigest()
    if got != PINS[name]:
        fail(f"{name}: SHA-256 {got} is not the pinned {PINS[name]}")


def compact(b: bytes, i: int) -> tuple[int, int]:
    v = b[i]
    if v < 0xFD:
        return v, i + 1
    n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[v]
    return int.from_bytes(b[i + 1:i + 1 + n], "little"), i + 1 + n


def outpoints_and_witnesses(raw: bytes) -> tuple[list[bytes], list[list[bytes]]]:
    i = 4
    segwit = raw[i] == 0 and raw[i + 1] == 1
    if segwit:
        i += 2
    n_in, i = compact(raw, i)
    outs = []
    for _ in range(n_in):
        outs.append(raw[i:i + 36])
        i += 36
        n, i = compact(raw, i)
        i += n + 4
    n_out, i = compact(raw, i)
    for _ in range(n_out):
        i += 8
        n, i = compact(raw, i)
        i += n
    wits: list[list[bytes]] = [[] for _ in range(n_in)]
    if segwit:
        for k in range(n_in):
            items, i = compact(raw, i)
            for _ in range(items):
                n, i = compact(raw, i)
                wits[k].append(raw[i:i + n])
                i += n
    if i + 4 != len(raw):
        fail("transaction does not end where expected")
    return outs, wits


def high_s(sig_with_type: bytes, order: int) -> bool:
    der = sig_with_type[:-1]
    len_r = der[3]
    len_s = der[5 + len_r]
    s = int.from_bytes(der[6 + len_r:6 + len_r + len_s], "big")
    return s > order // 2


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__)
        return 2
    b143 = pathlib.Path(argv[1]).read_bytes()
    b341 = pathlib.Path(argv[2]).read_bytes()
    v341 = pathlib.Path(argv[3]).read_bytes()
    out = pathlib.Path(argv[4])
    check_pin("bip143", b143)
    check_pin("bip341", b341)
    check_pin("bip341_vectors", v341)

    m = re.search(r"''t &ge; 0x([0-9A-F ]+)'' \(order of secp256k1\)", b341.decode())
    if not m:
        fail("secp256k1 order not found in bip-0341")
    order = int(m.group(1).replace(" ", ""), 16)

    # --- BIP-143 -----------------------------------------------------------
    lines = b143.decode().splitlines()
    rows = [
        "# BIP-143 signature hash examples, copied verbatim (fields named as in the BIP).",
        f"# Source: {URLS['bip143']}",
        f"# SHA-256 of that file: {PINS['bip143']}",
        "# Each sighash was checked by scripts/btc_sig_vectors.py (python3.11 hashlib) to be the",
        "# double SHA-256 of the BIP's hash preimage. index is the input whose outpoint the",
        "# preimage names, found in the unsigned transaction. script_code keeps its length byte",
        "# as in the BIP. amount is in satoshis (the preimage's little-endian field). high_s is",
        "# whether the signature's S exceeds half the secp256k1 order copied from",
        f"# {URLS['bip341']} (SHA-256 {PINS['bip341']}).",
        "# Format: case <name> <field> <value> | signed <name> <field> <value>. AI-written; no human review.",
    ]
    for prefix, first, last in SECTIONS:
        sect = lines[first - 1:last]
        unsigned = None
        for k, line in enumerate(sect):
            mu = re.match(r"\s*The following is an unsigned transaction:\s*([0-9a-f]*)$", line)
            if mu:
                unsigned = mu.group(1) or sect[k + 1].strip()
                break
        if not unsigned or not re.fullmatch(r"[0-9a-f]+", unsigned):
            fail(f"{prefix}: unsigned transaction not found")
        tx_outpoints, _ = outpoints_and_witnesses(bytes.fromhex(unsigned))
        case: dict[str, str] = {}
        pubkey = None
        cases = []
        for line in sect:
            s = line.strip()
            if s.startswith("hash preimage"):
                case = {"preimage": s.split(":", 1)[1].strip()}
            for key in ("outpoint", "scriptCode", "amount", "nHashType", "sigHash"):
                if s.startswith(key + ":") and "preimage" in case:
                    case[key] = s.split(":", 1)[1].strip()
            mk = re.match(r"public key\s*:\s*([0-9a-f]{66})$", s)
            if mk:
                pubkey = mk.group(1)
            if s.startswith("signature:") and "preimage" in case:
                case["signature"] = s.split(":", 1)[1].split()[0]
                case["pubkey"] = pubkey
                cases.append(case)
                case = {}
        if not cases:
            fail(f"{prefix}: no cases")
        for c in cases:
            pre = bytes.fromhex(c["preimage"])
            if sha256d(pre).hex() != c["sigHash"]:
                fail(f"{prefix}: sigHash is not dSHA256(preimage)")
            for key in ("outpoint", "scriptCode", "amount", "nHashType"):
                if c[key] not in c["preimage"]:
                    fail(f"{prefix}: {key} not in the preimage")
            ht = int.from_bytes(bytes.fromhex(c["nHashType"]), "little")
            sig = bytes.fromhex(c["signature"])
            if sig[-1] != ht:
                fail(f"{prefix}: signature hash type byte differs from nHashType")
            index = tx_outpoints.index(bytes.fromhex(c["outpoint"]))
            name = prefix if len(cases) == 1 else f"{prefix}_{TYPE_NAMES[ht]}"
            amount = int.from_bytes(bytes.fromhex(c["amount"]), "little")
            rows += [
                f"case {name} unsigned_tx {unsigned}",
                f"case {name} index {index}",
                f"case {name} script_code {c['scriptCode']}",
                f"case {name} amount {amount}",
                f"case {name} hash_type {ht}",
                f"case {name} sighash {c['sigHash']}",
                f"case {name} pubkey {c['pubkey']}",
                f"case {name} signature {c['signature']}",
                f"case {name} high_s {int(high_s(sig, order))}",
            ]
    # The native P2WPKH signed transaction (line 190) and its P2WPKH input's spent output.
    ms = re.fullmatch(r"\s*The serialized signed transaction is: ([0-9a-f]+)", lines[189])
    mp = re.fullmatch(r"\s*scriptPubKey : (0014[0-9a-f]{40}), value: (\d+)", lines[155])
    if not ms or not mp:
        fail("native P2WPKH signed transaction or its spent output not found")
    signed = bytes.fromhex(ms.group(1))
    _, wits = outpoints_and_witnesses(signed)
    native = [r for r in rows if r.startswith("case native_p2wpkh ")]
    nat_sig = next(r.split()[-1] for r in native if " signature " in r)
    nat_pub = next(r.split()[-1] for r in native if " pubkey " in r)
    nat_amount = int(next(r.split()[-1] for r in native if " amount " in r))
    if [w.hex() for w in wits[1]] != [nat_sig, nat_pub] or nat_amount != int(mp.group(2)) * 100_000_000:
        fail("native P2WPKH signed witness or amount differs from the example's fields")
    rows += [
        "signed native_p2wpkh line 190",
        f"signed native_p2wpkh tx {signed.hex()}",
        "signed native_p2wpkh p2wpkh_index 1",
        f"signed native_p2wpkh spent_script {mp.group(1)}",
        f"signed native_p2wpkh spent_amount {nat_amount}",
    ]
    (out / "bip143_sighash.txt").write_text("\n".join(rows) + "\n")

    # --- BIP-341 key path ----------------------------------------------------
    data = json.loads(v341)
    kp = data["keyPathSpending"]
    if len(kp) != 1:
        fail("expected one keyPathSpending case")
    t = kp[0]
    rows = [
        "# BIP-341 key path spending vectors, copied from the BIP's wallet test vectors.",
        f"# Source: {URLS['bip341_vectors']}",
        f"# SHA-256 of that file: {PINS['bip341_vectors']}",
        "# Each sighash was checked by scripts/btc_sig_vectors.py (python3.11 hashlib) to equal",
        "# hash_TapSighash(sigMsg) of the file, and each witness to equal the fully signed",
        "# transaction's witness for that input. Format: <field> ... AI-written; no human review.",
        f"unsigned_tx {t['given']['rawUnsignedTx']}",
        f"signed_tx {t['auxiliary']['fullySignedTx']}",
    ]
    for k, u in enumerate(t["given"]["utxosSpent"]):
        rows.append(f"utxo {k} {u['scriptPubKey']} {u['amountSats']}")
    _, wits = outpoints_and_witnesses(bytes.fromhex(t["auxiliary"]["fullySignedTx"]))
    for s in t["inputSpending"]:
        i = s["given"]["txinIndex"]
        msg = bytes.fromhex(s["intermediary"]["sigMsg"])
        if tagged("TapSighash", msg).hex() != s["intermediary"]["sigHash"]:
            fail(f"input {i}: sigHash is not hash_TapSighash(sigMsg)")
        if [w.hex() for w in wits[i]] != s["expected"]["witness"]:
            fail(f"input {i}: signed transaction witness differs")
        if len(s["expected"]["witness"]) != 1:
            fail(f"input {i}: not a key path witness")
        rows += [
            f"input {i} hash_type {s['given']['hashType']}",
            f"input {i} sighash {s['intermediary']['sigHash']}",
            f"input {i} witness {s['expected']['witness'][0]}",
        ]
    (out / "bip341_keypath.txt").write_text("\n".join(rows) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
