"""Generate the spec §16 protocol test vectors from an independent computation.

AI-written, no human review. See README.md in this directory.

Run (from the repository root, with a Python that has cryptography 44.0.0 and
jsonschema 4.23.0; the README says how to make one):
  <venv>/bin/python conformance/protocol-vectors/gen_vectors.py

Nothing here imports or calls the Cairn crates. Hashing, HMAC and HKDF are the
Python standard library (hashlib, hmac); AES-256-GCM-SIV and X25519 are the
`cryptography` package (OpenSSL). Before writing anything, both are checked
against the RFC 8452 and RFC 7748 vector files the repository already holds
(crates/cairn-primitives/tests/vectors/, sources in its SOURCE.md). Every file is
validated against the JSON Schema of spec §16, read from the frozen spec itself.
Inputs are pseudorandom bytes from SHAKE-256 of a fixed string per vector and
field, so a second run writes the same files.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import re
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import cryptography
import jsonschema

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = pathlib.Path(__file__).resolve().parent
SPEC = ROOT / "docs" / "spec" / "cairn-wire-v0.3.md"
PRIM_VECTORS = ROOT / "crates" / "cairn-primitives" / "tests" / "vectors"
GENERATOR = (
    f"conformance/protocol-vectors/gen_vectors.py; python {sys.version.split()[0]} hashlib and hmac; "
    f"cryptography {cryptography.__version__} (AES-256-GCM-SIV, X25519)"
)


# ---- primitives (§1) --------------------------------------------------------

def shake(tag: str, n: int) -> bytes:
    return hashlib.shake_256(("cairn-protocol-vectors/" + tag).encode()).digest(n)


def lp(x: bytes) -> bytes:
    return struct.pack(">I", len(x)) + x


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    return AESGCMSIV(key).encrypt(nonce, plaintext, aad)


def x25519(sk: bytes, pk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))


def x25519_pub(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def self_check() -> None:
    """The two library primitives against the repository's RFC vector files."""
    gcm = json.loads((PRIM_VECTORS / "aes_256_gcm_siv_rfc8452.json").read_text())
    n = 0
    for case in gcm["cases"]:
        # cryptography 44 refuses an empty plaintext; every Cairn frame here has one.
        if not case["plaintext"]:
            continue
        got = seal(bytes.fromhex(case["key"]), bytes.fromhex(case["nonce"]), bytes.fromhex(case["aad"]), bytes.fromhex(case["plaintext"]))
        assert got.hex() == case["result"], case
        n += 1
    assert n > 0
    xv = json.loads((PRIM_VECTORS / "x25519_rfc7748.json").read_text())
    dh = xv["diffie_hellman"]
    assert x25519_pub(bytes.fromhex(dh["alice_private"])).hex() == dh["alice_public"]
    assert x25519(bytes.fromhex(dh["alice_private"]), bytes.fromhex(dh["bob_public"])).hex() == dh["shared"]
    # HKDF against RFC 5869 test case 1, from the repository's file.
    # HKDF against every RFC 5869 case of the repository's file.
    for case in json.loads((PRIM_VECTORS / "hkdf_sha256_rfc5869.json").read_text())["cases"]:
        salt = bytes.fromhex(case["salt"]) or bytes(32)
        prk = hkdf_extract(salt, bytes.fromhex(case["ikm"]))
        assert prk.hex() == case["prk"], "HKDF-Extract"
        assert hkdf_expand(prk, bytes.fromhex(case["info"]), case["length"]).hex() == case["okm"], "HKDF-Expand"


# ---- Cairn derivations ------------------------------------------------------

def combine(label: str, suite: int, fp_i: bytes, fp_r: bytes, th: bytes, ctx: bytes, comps):
    """§4.2. Returns (ikm, prk, out)."""
    ikm = lp(label.encode()) + bytes([suite]) + lp(fp_i) + lp(fp_r) + lp(th) + lp(ctx) + bytes([len(comps)])
    for name, ss, ct, pk in comps:
        ikm += lp(name.encode()) + lp(ss) + lp(ct) + lp(pk)
    prk = hkdf_extract(bytes(32), ikm)
    return ikm, prk, hkdf_expand(prk, label.encode(), 32)


def block_key(ck: bytes, j: int) -> bytes:
    bk = ck
    for _ in range(j):
        bk = hkdf_expand(bk, b"cairn/v1/chain/next", 32)
    return bk


def entry_obj(raw: bytes) -> dict:
    return {"key": raw[:32].hex(), "nonce": raw[32:44].hex(), "tag": raw[44:48].hex()}


def message_entry(ck: bytes, j: int, i: int) -> bytes:
    return hkdf_expand(block_key(ck, j), b"cairn/v1/msg" + bytes([i]), 48)


def resync_entry(rsk: bytes, j: int) -> bytes:
    return hkdf_expand(rsk, b"cairn/v1/resync/msg" + struct.pack(">I", j), 48)


def frame(raw_entry: bytes, ty: int, plaintext: bytes) -> bytes:
    aad = bytes([ty]) + raw_entry[44:48]
    return aad + seal(raw_entry[:32], raw_entry[32:44], aad, plaintext)


# ---- vector files -----------------------------------------------------------

def doc(section: str, kind: str, vectors: list) -> dict:
    return {
        "spec": "cairn-wire-v0.3",
        "section": section,
        "kind": kind,
        "source": {"generator": GENERATOR, "spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest()},
        "vectors": vectors,
    }


def combine_vectors() -> list:
    out = []
    for vid, label, n in (("combine-one-component", "cairn/v1/pair/root", 1), ("combine-three-components", "cairn/v1/ratchet/step", 3)):
        fp_i, fp_r, th = shake(vid + "/fp_i", 32), shake(vid + "/fp_r", 32), shake(vid + "/th", 32)
        ctx = shake(vid + "/ctx", 12)
        names = ["root", "x25519", "braid"][:n]
        comps = [(nm, shake(f"{vid}/{nm}/ss", 32), shake(f"{vid}/{nm}/ct", 32) if nm == "x25519" else b"", shake(f"{vid}/{nm}/pk", 32) if nm == "x25519" else b"") for nm in names]
        ikm, prk, res = combine(label, 1, fp_i, fp_r, th, ctx, comps)
        out.append({
            "id": vid,
            "comment": "component names are hex of their ASCII bytes: the §16 value type admits no other string",
            "inputs": {"label": label, "suite": 1, "fp_i": fp_i.hex(), "fp_r": fp_r.hex(), "th": th.hex(), "ctx": ctx.hex(),
                       "components": [{"name": nm.encode().hex(), "ss": ss.hex(), "ct": ct.hex(), "pk": pk.hex()} for nm, ss, ct, pk in comps]},
            "expected": {"result": "ok", "outputs": {"ikm": ikm.hex(), "prk": prk.hex(), "out": res.hex()}},
        })
    return out


def fingerprint_vectors() -> list:
    vid = "fingerprint-card"
    identity = bytes([1, 1]) + shake(vid + "/ed25519_pk", 32) + shake(vid + "/mldsa65_pk", 1952)
    assert len(identity) == 1986
    identity_fp = hashlib.sha256(b"cairn/v1/fp/identity" + identity).digest()
    revocation = hashlib.sha256(b"cairn/v1/revoke" + shake(vid + "/revocation_preimage", 32)).digest()
    card = bytes([1, 1]) + shake(vid + "/xwing_ek", 1216) + identity_fp + revocation + struct.pack(">Q", 4_000_000_000)
    assert len(card) == 1290
    return [
        {"id": "fingerprint-identity", "comment": "identity public key: version, suite, ed25519_pk, mldsa65_pk (pseudorandom key bytes)",
         "inputs": {"identity": identity.hex()}, "expected": {"result": "ok", "outputs": {"fp": identity_fp.hex()}}},
        {"id": vid, "comment": "radio card whose identity_fp is the vector above; xwing_ek bytes are pseudorandom",
         "inputs": {"card": card.hex()}, "expected": {"result": "ok", "outputs": {"fp": hashlib.sha256(b"cairn/v1/fp/card" + card).digest().hex()}}},
    ]


def message_entry_vectors() -> list:
    out = []
    for j, i in ((0, 0), (0, 31), (1, 0), (5, 17)):
        vid = f"message-entry-j{j}-i{i}"
        ck = shake("message-entry/chain_key", 32)
        out.append({"id": vid, "inputs": {"chain_key": ck.hex(), "j": j, "i": i},
                    "expected": {"result": "ok", "outputs": {"bk_j": block_key(ck, j).hex(), "bk_next": block_key(ck, j + 1).hex(), "entry": entry_obj(message_entry(ck, j, i))}}})
    return out


SEAL_CASES = (
    ("frame-seal-data", 1, b"hello, mesh"),
    ("frame-seal-data-rk", 2, shake("frame-seal-data-rk/ratchet_pk", 32) + b"\x01" + b"body"),
    ("frame-seal-ack", 4, b"\x01\x02"),
)


def frame_seal_vectors() -> list:
    out = []
    for vid, ty, pt in SEAL_CASES:
        raw = shake(vid + "/entry", 48)
        out.append({"id": vid, "inputs": {"entry": entry_obj(raw), "type": ty, "plaintext": pt.hex()},
                    "expected": {"result": "ok", "outputs": {"frame": frame(raw, ty, pt).hex()}}})
    return out


def frame_open_vectors() -> list:
    a, b = shake("frame-open/entry-a", 48), shake("frame-open/entry-b", 48)
    held = [dict(entry_obj(a), resync=0), dict(entry_obj(b), resync=0)]
    good = frame(b, 1, b"open me")
    tampered = bytearray(good)
    tampered[-1] ^= 0x01
    other_tag = bytearray(good)
    other_tag[1] ^= 0xFF
    bad_type = bytearray(good)
    bad_type[0] = 0x06
    return [
        {"id": "frame-open-ok", "comment": "the second held entry opens it", "inputs": {"held": held, "frame": good.hex()},
         "expected": {"result": "ok", "outputs": {"type": 1, "plaintext": b"open me".hex(), "consumed": 1}}},
        {"id": "frame-open-m01-short", "inputs": {"held": held, "frame": good[:20].hex()}, "expected": {"result": "reject", "failure_id": "M-01"}},
        {"id": "frame-open-m02-type", "inputs": {"held": held, "frame": bytes(bad_type).hex()}, "expected": {"result": "reject", "failure_id": "M-02"}},
        {"id": "frame-open-m03-no-tag", "inputs": {"held": held, "frame": bytes(other_tag).hex()}, "expected": {"result": "reject", "failure_id": "M-03"}},
        {"id": "frame-open-m04-aead", "comment": "tag found, last byte of the AEAD tag flipped", "inputs": {"held": held, "frame": bytes(tampered).hex()},
         "expected": {"result": "reject", "failure_id": "M-04"}},
        {"id": "frame-open-m05-source", "comment": "a RESYNC type sealed under a message entry",
         "inputs": {"held": held, "frame": frame(a, 5, bytes(17)).hex()}, "expected": {"result": "reject", "failure_id": "M-05"}},
        {"id": "frame-open-m06-ack-length", "comment": "an ACK of 3 bytes",
         "inputs": {"held": held, "frame": frame(a, 4, b"\x00\x01\x02").hex()}, "expected": {"result": "reject", "failure_id": "M-06"}},
    ]


def resync_vectors() -> list:
    out = []
    for vid, j, epoch, ack_epoch, ack_block, flags in (("resync-block-1", 1, 0, 0, 0, 0), ("resync-capped", 300, 2, 1, 41, 1)):
        rsk = shake(vid + "/rsk", 32)
        raw = resync_entry(rsk, j)
        pt = struct.pack(">IIII", epoch, j, ack_epoch, ack_block) + bytes([flags])
        out.append({"id": vid, "inputs": {"rsk": rsk.hex(), "j": j, "epoch": epoch, "ack_epoch": ack_epoch, "ack_block": ack_block, "flags": flags},
                    "expected": {"result": "ok", "outputs": {"entry": entry_obj(raw), "frame": frame(raw, 5, pt).hex()}}})
    return out


def ratchet_step_vectors() -> list:
    out = []
    for vid, c, absorb, e_abs in (("ratchet-step-c0", 0, 0, 0), ("ratchet-step-c3-absorb", 3, 1, 2)):
        rk_c, x_c, x_next = shake(vid + "/rk_c", 32), shake(vid + "/x_c", 32), shake(vid + "/x_next", 32)
        fp_i, fp_r, th, k_pq = shake(vid + "/fp_i", 32), shake(vid + "/fp_r", 32), shake(vid + "/th", 32), shake(vid + "/k_pq", 32)
        pub_c, pub_next = x25519_pub(x_c), x25519_pub(x_next)
        dh = x25519(x_next, pub_c)
        assert dh == x25519(x_c, pub_next)
        comps = [("root", rk_c, b"", b""), ("x25519", dh, pub_next, pub_c)] + ([("braid", k_pq, b"", b"")] if absorb else [])
        _, _, s_next = combine("cairn/v1/ratchet/step", 1, fp_i, fp_r, th, struct.pack(">IQ", c + 1, e_abs), comps)
        derived = {name: hkdf_expand(s_next, label.encode(), 32).hex() for name, label in (
            ("rk", "cairn/v1/ratchet/root"), ("ck_i2r", "cairn/v1/chain/i2r"), ("ck_r2i", "cairn/v1/chain/r2i"),
            ("rsk_i2r", "cairn/v1/resync/i2r"), ("rsk_r2i", "cairn/v1/resync/r2i"))}
        inputs = {"rk_c": rk_c.hex(), "x_c": x_c.hex(), "x_next": x_next.hex(), "X_c": pub_c.hex(), "X_next": pub_next.hex(),
                  "absorb": absorb, "e_abs": e_abs, "fp_i": fp_i.hex(), "fp_r": fp_r.hex(), "th": th.hex(), "c": c}
        if absorb:
            inputs["k_pq"] = k_pq.hex()
        out.append({"id": vid, "inputs": inputs, "expected": {"result": "ok", "outputs": dict(dh=dh.hex(), s_next=s_next.hex(), **derived)}})
    # R-03: a low-order X_c (the all-zero point) gives an all-zero dh.
    vid = "ratchet-step-r03-zero-dh"
    x_next = shake(vid + "/x_next", 32)
    try:
        x25519(x_next, bytes(32))
        raise AssertionError("OpenSSL accepted an all-zero X25519 output")
    except ValueError:
        pass
    out.append({"id": vid, "comment": "X_c is the all-zero point: dh is 32 zero bytes",
                "inputs": {"x_next": x_next.hex(), "X_c": bytes(32).hex()}, "expected": {"result": "reject", "failure_id": "R-03"}})
    return out


def schema() -> dict:
    text = SPEC.read_text()
    section = text[text.index("## §16 Test-vector schema"):]
    block = re.search(r"```json\n(.*?)\n```", section, re.S)
    assert block, "no schema block in §16"
    return json.loads(block.group(1))


def main() -> int:
    self_check()
    validator = jsonschema.Draft202012Validator(schema())
    files = {
        "s4_combine.json": doc("§4", "combine", combine_vectors()),
        "s5_fingerprint.json": doc("§5", "fingerprint", fingerprint_vectors()),
        "s7_message_entry.json": doc("§7", "message_entry", message_entry_vectors()),
        "s7_frame_seal.json": doc("§7", "frame_seal", frame_seal_vectors()),
        "s7_frame_open.json": doc("§7", "frame_open", frame_open_vectors()),
        "s7_resync.json": doc("§7", "resync", resync_vectors()),
        "s9_ratchet_step.json": doc("§9", "ratchet_step", ratchet_step_vectors()),
    }
    for name, content in files.items():
        validator.validate(content)
        (OUT / name).write_text(json.dumps(content, indent=1, ensure_ascii=False) + "\n")
        print(f"{name}: {len(content['vectors'])} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
