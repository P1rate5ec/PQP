#!/usr/bin/env python3.11
"""Known-answer values for the cairn-contacts key schedule (draft v0.4 contacts, §17).

AI-written, no human review. An independent computation: it does not call any Rust code.
Usage, from the repository root:

    python3.11 -I crates/cairn-contacts/tests/kat/gen_kat.py \
        crates/cairn-contacts/tests/kat/kat_values.txt

Method:
- SHA-256, HMAC-SHA-256: the Python standard library (hashlib, hmac).
- HKDF-Extract and HKDF-Expand: written out from RFC 5869 section 2.2 and 2.3 over hmac.
  Before writing, the script reproduces the three SHA-256 cases (PRK and OKM) of
  crates/cairn-primitives/tests/vectors/hkdf_sha256_rfc5869.json (RFC 5869 appendix A.1
  to A.3), after checking that file's SHA-256 against its row in that directory's
  SOURCE.md. It refuses to write if any check fails.
- Combine: v0.3 section 4.2 (docs/spec/cairn-wire-v0.3.md lines 103 to 128), written out:
  IKM = LP(label) || u8(suite) || LP(fp_I) || LP(fp_R) || LP(th) || LP(ctx) || u8(n) ||
  per component LP(name) || LP(ss) || LP(ct) || LP(pk); PRK = Extract(32 zero bytes, IKM);
  out = Expand(PRK, label, 32). LP(x) = u32 big-endian length || x (v0.3 section 1).
- Every formula is the draft's section 17.7.2, 17.7.4, 17.8.2 to 17.8.4 and 17.9.1.
- Labels are read from the draft's section 17.2 table (and `cairn/v1/revoke` from v0.3
  section 3); the X-Wing key and ciphertext sizes from the draft's section 17.1 table.
  The script stops if that text is not as it expects. The only typed values are test
  inputs (the byte patterns, the serial and the lengths of the opaque transcript inputs),
  which are not protocol constants.
"""
import hashlib
import hmac
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
DRAFT = ROOT / "docs/spec-drafts/v0.4/contacts.md"
V03 = ROOT / "docs/spec/cairn-wire-v0.3.md"
HKDF_VECTORS = ROOT / "crates/cairn-primitives/tests/vectors/hkdf_sha256_rfc5869.json"
HKDF_SOURCE = ROOT / "crates/cairn-primitives/tests/vectors/SOURCE.md"


def die(msg):
    print(f"gen_kat: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def lp(x):
    return struct.pack(">I", len(x)) + x


def combine(label, suite, fp_i, fp_r, th, ctx, comps):
    lab = label.encode()
    ikm = lp(lab) + bytes([suite]) + lp(fp_i) + lp(fp_r) + lp(th) + lp(ctx) + bytes([len(comps)])
    for name, ss, ct, pk in comps:
        ikm += lp(name.encode()) + lp(ss) + lp(ct) + lp(pk)
    return expand(extract(bytes(32), ikm), lab, 32)


def pat(tag, n):
    return bytes(((tag * 31) + i * 7) & 0xFF for i in range(n))


def self_check():
    digest = hashlib.sha256(HKDF_VECTORS.read_bytes()).hexdigest()
    row = [l for l in HKDF_SOURCE.read_text().splitlines() if "`hkdf_sha256_rfc5869.json`" in l]
    if len(row) != 1 or digest not in row[0]:
        die("hkdf_sha256_rfc5869.json does not match its SOURCE.md row")
    cases = json.loads(HKDF_VECTORS.read_text())["cases"]
    if len(cases) != 3:
        die("expected 3 RFC 5869 SHA-256 cases")
    for c in cases:
        prk = extract(bytes.fromhex(c["salt"]), bytes.fromhex(c["ikm"]))
        if prk.hex() != c["prk"]:
            die("HKDF-Extract self-check failed")
        if expand(prk, bytes.fromhex(c["info"]), c["length"]).hex() != c["okm"]:
            die("HKDF-Expand self-check failed")
    return digest


def read_labels():
    text = DRAFT.read_text()
    sec = text.split("## §17.2 Labels", 1)
    if len(sec) != 2:
        die("draft has no §17.2")
    body = sec[1].split("\n## ", 1)[0]
    labels = re.findall(r"^\| `(cairn/v1/[a-z0-9/-]+)` \|", body, re.M)
    want = {
        "mtk", "intro/early", "intro/h1", "intro/root", "intro/transcript", "intro/confirm-i",
        "intro/confirm-r", "cold/first", "cold/reply", "cold/root", "cold/transcript",
        "cold/replay", "cold/confirm", "group/msg", "group/next",
    }
    got = {l[len("cairn/v1/"):] for l in labels}
    if got != want or len(labels) != len(want):
        die(f"§17.2 labels not as expected: {sorted(got)}")
    if "| `cairn/v1/revoke` | §5 |" not in V03.read_text():
        die("v0.3 §3 has no cairn/v1/revoke row")
    return {k: "cairn/v1/" + k for k in want} | {"revoke": "cairn/v1/revoke"}


def read_sizes():
    m = re.search(
        r"^\| X-Wing encapsulation key, ciphertext, seed \| (\d+), (\d+), (\d+) bytes \|",
        DRAFT.read_text(), re.M)
    if not m:
        die("draft §17.1 X-Wing row not found")
    ek, ct, seed = map(int, m.groups())
    return ek, ct, seed


def main():
    if len(sys.argv) != 2:
        die("usage: gen_kat.py <out>")
    hkdf_digest = self_check()
    L = read_labels()
    EK, CT, SEED = read_sizes()
    out = []

    def put(name, value):
        out.append(f"{name} = {value.hex()}")

    put("revocation_hash", sha256(L["revoke"].encode(), pat(1, 32)))

    intro, fp_i, fp_r, seed = pat(2, 32), pat(3, 32), pat(4, 32), pat(5, SEED)
    ss_r, ct_r, ek_r = pat(6, 32), pat(7, CT), pat(8, EK)
    put("intro_early_root",
        combine(L["intro/early"], 1, fp_i, fp_r, bytes(32), intro, [("seed", seed, b"", b"")]))
    put("intro_h1_key",
        combine(L["intro/h1"], 1, fp_i, fp_r, bytes(32), intro,
                [("seed", seed, b"", b""), ("xwing-r", ss_r, ct_r, ek_r)]))
    put("intro_transcript",
        sha256(L["intro/transcript"].encode(), lp(pat(9, 1 + CT + 16)), lp(pat(10, 1 + CT))))
    th = pat(11, 32)
    ss_i, ct_i, ek_i = pat(12, 32), pat(13, CT), pat(14, EK)
    put("intro_root",
        combine(L["intro/root"], 1, fp_i, fp_r, th, intro,
                [("seed", seed, b"", b""), ("xwing-r", ss_r, ct_r, ek_r),
                 ("xwing-i", ss_i, ct_i, ek_i)]))
    root = pat(15, 32)
    put("intro_confirm_i", expand(root, L["intro/confirm-i"].encode(), 32))
    put("intro_confirm_r", expand(root, L["intro/confirm-r"].encode(), 32))

    serial = 0x01020304
    ctx = struct.pack(">I", serial)
    fp_b = pat(16, 32)
    ss1, ct1, mtk_ek = pat(17, 32), pat(18, CT), pat(19, EK)
    put("cold_first_key",
        combine(L["cold/first"], 1, bytes(32), fp_b, bytes(32), ctx,
                [("xwing-mtk", ss1, ct1, mtk_ek)]))
    put("cold_replay_id", sha256(L["cold/replay"].encode(), ct1))
    put("cold_transcript",
        sha256(L["cold/transcript"].encode(), lp(pat(20, 2500)), lp(pat(21, 1 + CT))))
    fp_a, th_c = pat(22, 32), pat(23, 32)
    ss2, ct2, ek_a = pat(24, 32), pat(25, CT), pat(26, EK)
    comps = [("xwing-mtk", ss1, ct1, mtk_ek), ("xwing-static", ss2, ct2, ek_a)]
    put("cold_reply_key", combine(L["cold/reply"], 1, fp_a, fp_b, th_c, ctx, comps))
    put("cold_root", combine(L["cold/root"], 1, fp_a, fp_b, th_c, ctx, comps))
    put("cold_confirm_key", expand(pat(27, 32), L["cold/confirm"].encode(), 32))

    ck = pat(28, 32)
    for n in range(3):
        e = expand(ck, L["group/msg"].encode(), 48)
        put(f"group_mk_{n}", e[0:32])
        put(f"group_nonce_{n}", e[32:44])
        put(f"group_tag_{n}", e[44:48])
        ck = expand(ck, L["group/next"].encode(), 32)
        put(f"group_ck_{n + 1}", ck)

    header = [
        "# Written by crates/cairn-contacts/tests/kat/gen_kat.py (python3.11, standard library).",
        f"# draft sha256 {hashlib.sha256(DRAFT.read_bytes()).hexdigest()}",
        f"# hkdf self-check file sha256 {hkdf_digest} (3 of 3 RFC 5869 cases reproduced)",
    ]
    Path(sys.argv[1]).write_text("\n".join(header + out) + "\n")


if __name__ == "__main__":
    main()
