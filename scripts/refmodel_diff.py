"""Differential test: the independent reference model against the Rust.

AI-written (Claude, 2026-12-11), no human review.

Usage:
  python3.11 scripts/refmodel_diff.py [--kinds hdr,chunker,...] [--n N]
                                      [--seed S] [--parity-every M]
                                      [--report target/refmodel/report.json]

For each kind the script writes N seeded inputs as JSON lines, runs the Rust
emitter `crates/cairn-core/tests/refmodel_emit.rs` (an ignored test, release
build) on them, and compares every output line with the model in
`model/reference/refmodel.py`. Exit status 1 on any disagreement.

Kinds: hdr (§11 header rows, generic reassembler), chunker (§11 sender and
R6 any-k-of-n rebuild), stream (§11 reassembler binding: C-05, C-07, C-08,
completed memory, discard), frame (§7.4 steps 1-2), plain (§7.1 plaintexts,
M-06), chain (§7.2 tags and entry key/nonce), resync (§7.6 resync_entry),
profiles (§12 and §10.5 constants), budget_py (§10.5 model against the two
Python budget scripts; no Rust).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import random
import subprocess
import sys
import time
from fractions import Fraction

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "model" / "reference"))
import refmodel as rm  # noqa: E402

KINDS = ["profiles", "budget_py", "hdr", "frame", "plain", "resync", "chain", "stream", "chunker"]


def stream_bytes(seed: int, n: int) -> bytes:
    out = bytearray()
    ctr = 0
    sb = seed.to_bytes(8, "big")
    while len(out) < n:
        out += hashlib.sha256(sb + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return bytes(out[:n])


def key32(seed: int, label: bytes) -> bytes:
    return hashlib.sha256(label + seed.to_bytes(8, "big")).digest()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------- generators

def pick(rnd, edges, lo, hi):
    return rnd.choice(edges) if rnd.random() < 0.5 else rnd.randint(lo, hi)


def gen_hdr(rnd, s):
    k = pick(rnd, [0, 1, 2, 63, 64, 65, 255], 0, 255)
    pl = pick(rnd, [0, 5, 31, 32, 33, 248, 249, 250, 260], 0, 260)
    idx = pick(rnd, [0, max(k - 1, 0), k & 255, 254, 255], 0, 255)
    ln = pick(rnd, [0, 1, (k * pl) & 0xFFFF, (k * pl + 1) & 0xFFFF, 16384, 16385, 65535],
              0, 65535)
    h = rm.encode_chunk_header(rnd.getrandbits(16), k, idx, ln)
    return {"kind": "hdr", "s": s, "h": h.hex(), "pl": pl}


def gen_frame(rnd, s):
    n = pick(rnd, [0, 1, 4, 5, 20, 21, 22], 0, 64)
    b = bytearray(rnd.getrandbits(8) for _ in range(n))
    if n and rnd.random() < 0.7:
        b[0] = rnd.choice([0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0xFF])
    return {"kind": "frame", "f": b.hex()}


def gen_plain(rnd, s):
    t = rnd.randint(1, 5)
    edges = {1: [0, 1, 2], 2: [0, 32, 33, 34, 40], 3: [0, 37, 38, 39, 255, 256],
             4: [0, 1, 2, 3], 5: [0, 16, 17, 18]}[t]
    n = pick(rnd, edges, 0, 300 if t == 3 else 60)
    b = bytearray(rnd.getrandbits(8) for _ in range(n))
    if t == 2 and n > 32 and rnd.random() < 0.8:
        b[32] = rnd.choice([0, 1, 2, 255])
    if t == 5 and n == 17:
        if rnd.random() < 0.8:
            b[16] = rnd.choice([0, 1, 2, 255])
        if rnd.random() < 0.5:
            b[4:8] = rnd.choice([(1 << 19) - 1, 1 << 19, 0, 2**32 - 1]).to_bytes(4, "big")
    return {"kind": "plain", "t": t, "p": b.hex()}


def gen_resync(rnd, s):
    j = pick(rnd, [0, 1, 2, (1 << 19) - 1, 1 << 19, 2**32 - 1], 0, 2**32 - 1)
    e = rm.resync_entry(key32(s, b"refmodel-rsk"), j)
    return {"kind": "resync", "s": s, "j": j, "model_entry": e.hex()}


def gen_chain(rnd, s):
    n = pick(rnd, [1, 31, 32, 33, 64, 65, 97], 1, 100)
    ck = key32(s, b"refmodel-ck")
    tags, bk, last = [], ck, None
    for t in range(n):
        j, i = divmod(t, 32)
        if i == 0 and j > 0:
            bk = rm.next_block_key(bk)
        last = rm.message_entry(bk, i)
        tags.append(rm.split_entry(last)["tag"].hex())
    return {"kind": "chain", "s": s, "n": n, "model_entry": last.hex(), "_tags": tags}


def gen_chunker(rnd, s, parity_every):
    oid = rnd.getrandbits(16)
    r = rnd.random()
    if r < 0.03:
        ln = rnd.choice([0, 16385, 20000])
        pl = rnd.randint(32, 249)
    elif r < 0.06:
        ln = rnd.randint(1, 300)
        pl = rnd.choice([0, 31, 250, 1000])
    elif r < 0.08:
        pl = rnd.randint(32, 249)
        ln = rnd.randint(64 * pl + 1, min(16384, 64 * pl + 500)) if 64 * pl < 16384 else 16384
    else:
        if rnd.random() < 0.5:                  # the spec's sender: P, then min(P, max(32, len))
            P = rnd.choice([155, 194, 206, 249]) if rnd.random() < 0.5 else rnd.randint(32, 249)
            ln = rnd.randint(1, 64 * P if rnd.random() < 0.2 else min(64 * P, 3000))
            ln = min(ln, 16384)
            if rnd.random() < 0.05:
                ln = rnd.choice([96, 1152, 960, 160, 1216, 1120])
            pl = rm.chunk_payload_len(ln, P)
        else:                                    # any payload the formula can give
            ln = rnd.randint(1, 2000)
            pl = rnd.randint(32, min(249, max(32, ln)))
            ln = min(ln, 64 * pl)
    inp = {"kind": "chunker", "s": s, "id": oid, "len": ln, "pl": pl}
    ok = rm.CHUNK_PAYLOAD_MIN <= pl <= rm.CHUNK_PAYLOAD_MAX and 1 <= ln <= rm.OBJECT_LEN_MAX \
        and -(-ln // pl) <= rm.CHUNK_K_MAX
    if ok:
        k = -(-ln // pl)
        inp["full"] = rnd.sample(range(255), k)
        short = rnd.sample(range(255), k - 1)
        inp["short"] = short + [rnd.choice(short) for _ in range(rnd.randint(1, 3))] if short else []
        inp["parity"] = parity_every > 0 and s % parity_every == 0
    else:
        inp["full"], inp["short"] = [], []
    return inp


def gen_stream(rnd, s):
    nobj = rnd.randint(1, 4) if rnd.random() < 0.8 else rnd.randint(17, 24)
    ids = rnd.sample(range(8), nobj) if nobj <= 8 else rnd.sample(range(64), nobj)
    objs = []
    for oid in ids:
        pl = rnd.randint(32, 40)
        k = rnd.randint(1, 4)
        ln = rnd.randint((k - 1) * pl + 1, k * pl)
        obj = stream_bytes(rnd.getrandbits(48), ln)
        idx = rnd.sample(range(255), min(255, k + 3))
        objs.append(rm.model_chunk(oid, obj, pl, idx))
    ops = []
    if nobj > 4:
        # Many objects, each completed in turn, then late chunks of early ones:
        # exercises the memory of the last 16 completed ids (spec:978).
        for chunks in objs:
            for c in chunks[:-3]:
                ops.append({"push": c.hex()})
    for _ in range(rnd.randint(1, 30 if nobj <= 4 else 40)):
        x = rnd.random()
        if x < 0.06:
            ops.append({"discard": rnd.choice(ids + [999 % 65536])})
            continue
        c = bytearray(rnd.choice(rnd.choice(objs)))
        if x < 0.2:
            m = rnd.randint(0, 5)
            if m == 0:
                c[2] = rnd.choice([0, c[2] + 1, 65])
            elif m == 1:
                c[3] = 255
            elif m == 2:
                c[4:6] = (int.from_bytes(c[4:6], "big") + rnd.choice([-1, 1])).to_bytes(2, "big")
            elif m == 3:
                c += bytes([rnd.getrandbits(8)])
            elif m == 4:
                del c[-1]
            else:
                c[6] ^= 0xFF                      # payload corruption, header intact
        ops.append({"push": bytes(c).hex()})
    return {"kind": "stream", "max": rnd.choice([1, 2, 2, 3]), "ops": ops}


# ---------------------------------------------------------------- expectations

ROW_TO_CHUNK_ERR = {"C-01": "BadHeader", "C-02": "BadHeader", "C-03": "BadHeader",
                    "C-04": "BadHeader", "C-05": "InconsistentHeader", "C-07": "BufferFull"}


def model_push(ra, pt):
    kind, val = ra.push(pt)
    if kind == "reject":
        return {ROW_TO_CHUNK_ERR[r] for r in val}, None
    if kind == "complete":
        return {"done"}, val
    return {"none"}, None


def check_push(rust, exp, obj, oid=None):
    if rust["r"] not in exp:
        return f"rust {rust['r']} model {sorted(exp)}"
    if rust["r"] == "done":
        if rust["sha"] != sha(obj) or rust["len"] != len(obj) or (oid is not None and rust["id"] != oid):
            return "rebuilt object differs"
    return None


def cmp_hdr(inp, out):
    pt = bytes.fromhex(inp["h"]) + stream_bytes(inp["s"], inp["pl"])
    ra = rm.ModelReassembler()
    exp, obj = model_push(ra, pt)
    return check_push(out, exp, obj, int(inp["h"][:4], 16))


def cmp_frame(inp, out):
    errs, _ = rm.parse_frame(bytes.fromhex(inp["f"]))
    exp = errs[0].replace("-", "") if errs else "M03"
    return None if out["r"] == exp else f"rust {out['r']} model {exp}"


def cmp_plain(inp, out):
    t, pt = inp["t"], bytes.fromhex(inp["p"])
    errs, f = rm.validate_plaintext(t, pt)
    if t == rm.TYPE_CHUNK:
        # §7.4 step 6 M-06 row for CHUNK is length only (spec:1031); the
        # header rows C-01..C-04 are compared by kind "hdr".
        exp_err = len(pt) < rm.CHUNK_PLAINTEXT_MIN
        f = {"chunk": pt.hex()}
    else:
        # M-07 (block >= 2^19) is a §7.6 receipt row, not a parse row.
        exp_err = errs == ["M-06"]
        if errs == ["M-07"]:
            f = {"epoch": int.from_bytes(pt[0:4], "big"), "block": int.from_bytes(pt[4:8], "big"),
                 "ack_epoch": int.from_bytes(pt[8:12], "big"),
                 "ack_block": int.from_bytes(pt[12:16], "big"), "flags": pt[16]}
    if exp_err:
        return None if out["r"] == "M06" else f"rust {out['r']} model M06"
    if out["r"] != "ok":
        return f"rust {out['r']} model ok"
    if out["enc"] != pt.hex():
        return "re-encoding differs from input"
    mf = {k: (v.hex() if isinstance(v, bytes) else v) for k, v in f.items()}
    return None if mf == out["fields"] else f"fields rust {out['fields']} model {mf}"


def cmp_resync(inp, out):
    tag = bytes.fromhex(inp["model_entry"])[44:48].hex()
    if out["tag"] != tag:
        return f"tag rust {out['tag']} model {tag}"
    return None if out["same_seal"] else "key or nonce differs (seal differs)"


def cmp_chain(inp, out):
    if out["tags"] != inp["_tags"]:
        first = next(i for i, (a, b) in enumerate(zip(out["tags"], inp["_tags"])) if a != b) \
            if len(out["tags"]) == len(inp["_tags"]) else -1
        return f"tags differ, first at position {first}"
    return None if out["same_seal"] else "key or nonce differs (seal differs)"


def cmp_chunker(inp, out):
    ln, pl = inp["len"], inp["pl"]
    if "err" in out:
        ok = False
    else:
        ok = True
    model_ok = rm.CHUNK_PAYLOAD_MIN <= pl <= rm.CHUNK_PAYLOAD_MAX and 1 <= ln <= rm.OBJECT_LEN_MAX \
        and -(-ln // pl) <= rm.CHUNK_K_MAX
    if ok != model_ok:
        return f"rust {'ok' if ok else out['err']} model {'ok' if model_ok else 'reject'}"
    if not ok:
        return None
    obj = stream_bytes(inp["s"], ln)
    data = rm.data_chunks(obj, pl)  # pl <= max(32, ln) or pl == spec payload, so payload == pl
    k = len(data)
    if out["k"] != k:
        return f"k rust {out['k']} model {k}"
    if len(data[0]) != pl:
        return "model payload differs from the given payload (generator bug)"
    dat = b"".join(rm.encode_chunk_header(inp["id"], k, i, ln) + d for i, d in enumerate(data))
    if out["data"] != sha(dat):
        return "data chunks differ"
    if inp.get("parity"):
        par = b"".join(rm.model_chunk(inp["id"], obj, pl, range(k, 255)))
        if out["parity"] != sha(par):
            return "PARITY differs (A1)"
    full = out["full"]
    for r in full[:-1]:
        if r["r"] != "none":
            return f"full: completed early or failed: {r}"
    last = full[-1]
    if last["r"] != "done" or last["sha"] != sha(obj) or last["len"] != ln or last["id"] != inp["id"]:
        return f"full: k distinct chunks did not rebuild the object: {last}"
    for r in out["short"]:
        if r["r"] != "none":
            return f"short: fewer than k distinct chunks gave {r}"
    return None


def cmp_stream(inp, out):
    ra = rm.ModelReassembler(inp["max"])
    for n, (op, r) in enumerate(zip(inp["ops"], out["ops"])):
        if "discard" in op:
            exp = op["discard"] in ra.objects
            ra.discard(op["discard"])
            if r["r"] != exp:
                return f"op {n}: discard rust {r['r']} model {exp}"
            continue
        pt = bytes.fromhex(op["push"])
        exp, obj = model_push(ra, pt)
        e = check_push(r, exp, obj, int(op["push"][:4], 16))
        if e:
            return f"op {n}: {e}"
    return None


# ---------------------------------------------------------------- driver

def run_rust(inp_path, out_path):
    env = dict(os.environ, REFMODEL_IN=str(inp_path), REFMODEL_OUT=str(out_path),
               CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_DEBUG="line-tables-only")
    cmd = ["cargo", "test", "-j", "2", "--release", "-q", "-p", "cairn-core", "--test",
           "refmodel_emit", "--", "--ignored", "--exact", "refmodel_emit", "--test-threads=1"]
    subprocess.run(cmd, cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)


GEN = {"hdr": gen_hdr, "frame": gen_frame, "plain": gen_plain, "resync": gen_resync,
       "chain": gen_chain, "stream": gen_stream}
CMP = {"hdr": cmp_hdr, "frame": cmp_frame, "plain": cmp_plain, "resync": cmp_resync,
       "chain": cmp_chain, "stream": cmp_stream, "chunker": cmp_chunker}


def run_kind(kind, n, seed, parity_every, work):
    rnd = random.Random(f"{seed}:{kind}")
    inp_path, out_path = work / f"{kind}.in.jsonl", work / f"{kind}.out.jsonl"
    t0 = time.time()
    with open(inp_path, "w") as f:
        for s in range(n):
            x = gen_chunker(rnd, s, parity_every) if kind == "chunker" else GEN[kind](rnd, s)
            f.write(json.dumps({k: v for k, v in x.items() if not k.startswith("_")}) + "\n")
    t1 = time.time()
    run_rust(inp_path, out_path)
    t2 = time.time()
    rnd = random.Random(f"{seed}:{kind}")
    bad = []
    count = 0
    with open(out_path) as fo:
        for s in range(n):
            x = gen_chunker(rnd, s, parity_every) if kind == "chunker" else GEN[kind](rnd, s)
            line = fo.readline()
            if not line:
                bad.append({"input": s, "why": "missing Rust output"})
                break
            why = CMP[kind](x, json.loads(line))
            count += 1
            if why:
                bad.append({"input": {k: v for k, v in x.items() if not k.startswith("_")},
                            "why": why})
    t3 = time.time()
    return {"kind": kind, "inputs": count, "disagreements": len(bad), "examples": bad[:20],
            "parity_checked": (sum(1 for s in range(n) if s % parity_every == 0)
                               if kind == "chunker" and parity_every else None),
            "seconds": {"generate": round(t1 - t0, 1), "rust": round(t2 - t1, 1),
                        "compare": round(t3 - t2, 1)}}


def run_profiles(work):
    p = work / "profiles.in.jsonl"
    p.write_text('{"kind": "profiles"}\n')
    run_rust(p, work / "profiles.out.jsonl")
    rows = json.loads((work / "profiles.out.jsonl").read_text())["profiles"]
    want = {"Meshtastic": "meshtastic", "MeshCore": "meshcore", "Reticulum": "reticulum",
            "Fast link": "fast_link"}
    bad = []
    for r in rows:
        prof = rm.PROFILES[want[r["name"]]]
        if (r["max_frame"], r["P"]) != (prof["max_frame"], prof["P"]):
            bad.append({"input": r["name"], "why": "max_frame or P differs"})
        c = rm.epoch_chunk_counts(r["P"])
        for key, q in (("a20", Fraction(4, 5)), ("a40", Fraction(3, 5))):
            if tuple(r[key]) not in rm.allowances(c["K_A"], c["K_B"], q):
                bad.append({"input": r["name"], "why": f"{key} {r[key]} not in model "
                            f"{rm.allowances(c['K_A'], c['K_B'], q)}"})
        # C1a draft (docs/spec-drafts/v0.4/pq-rekey-c1a.md:29-30): EK object 1216, CT object 1120.
        ka, kb = rm.chunk_k(1216, r["P"]), rm.chunk_k(1120, r["P"])
        m = rm.allowances(ka, kb, Fraction(4, 5))
        if tuple(r["c1a20"]) not in m:
            bad.append({"input": r["name"], "why": f"c1a20 {r['c1a20']} not in model {m}"})
    return {"kind": "profiles", "inputs": len(rows), "disagreements": len(bad), "examples": bad}


def run_budget_py(n_max):
    sys.path.insert(0, str(ROOT / "scripts"))
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        import m5c1a_budget as mb  # noqa: E402  (prints its table on import)
    import r7_budget as rb  # noqa: E402
    bad, count = [], 0
    for q in (Fraction(4, 5), Fraction(3, 5), Fraction(1, 2), Fraction(9, 10)):
        for ka in range(1, n_max + 1):
            for kb in range(1, n_max + 1):
                count += 1
                m = rm.allowances(ka, kb, q)
                r1 = tuple(rb.allowances(ka, kb, q))
                r2 = tuple(mb.allowances(ka, kb, q)[:2])
                if r1 not in m or r2 not in m:
                    bad.append({"input": [ka, kb, str(q)], "why": f"model {m} r7 {r1} m5c1a {r2}"})
                if rm.budget(ka + kb, q) != rb.budget(ka + kb, q) or \
                        rm.budget(ka + kb, q) != mb.budget(ka + kb, q):
                    bad.append({"input": [ka + kb, str(q)], "why": "budget differs"})
    return {"kind": "budget_py", "inputs": count, "disagreements": len(bad), "examples": bad[:20]}


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--kinds", default=",".join(KINDS))
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--n-chunker", type=int, default=None)
    ap.add_argument("--n-stream", type=int, default=None)
    ap.add_argument("--n-chain", type=int, default=None)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--parity-every", type=int, default=50)
    ap.add_argument("--budget-max-k", type=int, default=12)
    ap.add_argument("--report", default="target/refmodel/report.json")
    a = ap.parse_args(argv)
    work = ROOT / "target" / "refmodel"
    work.mkdir(parents=True, exist_ok=True)
    results = []
    for kind in a.kinds.split(","):
        t0 = time.time()
        if kind == "profiles":
            res = run_profiles(work)
        elif kind == "budget_py":
            res = run_budget_py(a.budget_max_k)
        else:
            n = {"chunker": a.n_chunker, "stream": a.n_stream, "chain": a.n_chain}.get(kind) or a.n
            res = run_kind(kind, n, a.seed, a.parity_every, work)
        res["wall_seconds"] = round(time.time() - t0, 1)
        results.append(res)
        print(f"{kind}: {res['inputs']} inputs, {res['disagreements']} disagreements, "
              f"{res['wall_seconds']} s", flush=True)
        for b in res["examples"][:3]:
            print(f"  {json.dumps(b)[:400]}")
    report = ROOT / a.report
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps({"seed": a.seed, "results": results}, indent=1) + "\n")
    return 1 if any(r["disagreements"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
