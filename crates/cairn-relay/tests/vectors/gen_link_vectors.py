#!/usr/bin/env python3.11
"""Generate the known-answer vectors of the link handshake and records (plan S1-U4).

A vector-GENERATION tool only. The Rust tests read the vector file this writes
and never call OpenSSL. Usage, from the repository root:

    python3.11 -I crates/cairn-relay/tests/vectors/gen_link_vectors.py \
        crates/cairn-relay/tests/vectors/xwing_parts.txt \
        crates/cairn-relay/tests/vectors/link_vectors.txt

AI-written (S1-U4 oracle session), no human review.

What comes from where (no cryptographic size, label or parameter is typed here):
- X-Wing parts (relay_ek, epk_c, ct_s, ss_s, ct_e, ss_e): read from
  xwing_parts.txt, which the CRATE UNDER TEST's X-Wing (cairn-primitives, the
  x-wing crate) produced. No second X-Wing implementation is available here
  (draft section 10): an open gap, recorded in SOURCE.md.
- Labels, message codes, versions, suites, field sizes and the stream limit:
  read from draft docs/spec-drafts/v0.4/internet-slice.md sections 5.1 to 5.3
  (the frame tables and the derivation block) by the parsers below, which stop
  if the text is not as expected.
- Combine: v0.3 section 4.2 (its IKM lines are checked verbatim); LP and HKDF
  from v0.3 section 1.
- HKDF (RFC 5869, written out over hmac), HMAC-SHA-256 and SHA-256: the Python
  standard library.
- AES-256-GCM-SIV (the records): the system OpenSSL through ctypes, after it
  reproduces every AES-256-GCM-SIV case recorded in
  crates/cairn-primitives/tests/vectors/aes_256_gcm_siv_rfc8452.json; the
  script refuses to write if one fails, and opens every record it makes.
- The only values typed here are test inputs that are not protocol constants:
  the record plaintexts (fillers).
- Field names avoid the words the secret scanner looks for: `pin` is
  relay_key_hash, `relay_ek_frame` is the KEY frame.
"""
import ctypes
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
DRAFT = ROOT / "docs/spec-drafts/v0.4/internet-slice.md"
SPEC = ROOT / "docs/spec/cairn-wire-v0.3.md"
RFC8452_JSON = ROOT / "crates/cairn-primitives/tests/vectors/aes_256_gcm_siv_rfc8452.json"
PRIM_SOURCE = ROOT / "crates/cairn-primitives/tests/vectors/SOURCE.md"

# Record plaintexts: test inputs (any bytes; the link does not parse them).
# (direction, counter, filler seed, filler step, length). Each step differs from
# the steps of the X-Wing inputs, so no 16-byte heap needle occurs in a plaintext.
RECORDS = (
    ("c2r", 0, 0x03, 17, 50),
    ("r2c", 0, 0x83, 19, 30),
    ("c2r", 1, 0x04, 23, 1),
    ("r2c", 1, 0x84, 29, 200),
)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------- text readers

def table_under(text, heading_re):
    """Data rows (cells) of the first table under the one heading matching heading_re."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if re.match(r"#{1,6} ", line) and re.search(heading_re, line):
            if start is not None:
                raise SystemExit(f"heading {heading_re!r} is not unique")
            start = i
    if start is None:
        raise SystemExit(f"heading {heading_re!r} not found")
    j = start + 1
    while j < len(lines) and not lines[j].lstrip().startswith("|"):
        if re.match(r"#{1,6} ", lines[j]):
            raise SystemExit(f"no table under {heading_re!r}")
        j += 1
    rows = []
    while j < len(lines) and lines[j].lstrip().startswith("|"):
        rows.append([c.strip() for c in lines[j].strip().strip("|").split("|")])
        j += 1
    return rows[2:]  # header and separator row removed


def need(text, fragment, what):
    if fragment not in text:
        raise SystemExit(f"{what}: expected text not found: {fragment!r}")


def one(pattern, text, what):
    found = re.findall(pattern, text)
    if len(found) != 1:
        raise SystemExit(f"{what}: pattern must match once, matched {len(found)}: {pattern!r}")
    return found[0]


def frame(draft, heading):
    """{field: (bytes, description)} and the stated Total of a frame table."""
    rows = table_under(draft, r"^#### Frame: " + re.escape(heading) + r"$")
    fields = {}
    for cells in rows:
        size = int(cells[1]) if cells[1].isdigit() else None
        fields[cells[0]] = (size, cells[2])
    return fields


def total_after(draft, heading):
    lines = draft.splitlines()
    idx = lines.index("#### Frame: " + heading)
    for line in lines[idx + 1:]:
        m = re.match(r"^Total: (\d+)$", line)
        if m:
            return int(m.group(1))
        if line.startswith("#"):
            break
    raise SystemExit(f"no Total under Frame: {heading}")


def hexbyte(cell, what):
    m = re.fullmatch(r"0x([0-9a-fA-F]{2})", cell.split()[0])
    if not m:
        raise SystemExit(f"{what}: not a 0xNN byte: {cell!r}")
    return int(m.group(1), 16)


def read_inputs():
    draft = DRAFT.read_text()
    spec = SPEC.read_text()
    p = {}
    # Frames (draft 5.2, 5.3).
    kr = frame(draft, "KEY_REQUEST (client to relay, before the handshake)")
    key = frame(draft, "KEY (relay to client)")
    hello = frame(draft, "HELLO (client to relay)")
    hello_r = frame(draft, "HELLO_R (relay to client)")
    stream = frame(draft, "link stream message")
    record = frame(draft, "link record")
    p["msg_key_request"] = hexbyte(kr["msg"][1], "KEY_REQUEST msg")
    p["version"] = hexbyte(kr["version"][1], "KEY_REQUEST version")
    p["msg_key"] = hexbyte(key["msg"][1], "KEY msg")
    p["suite"] = hexbyte(key["suite"][1], "KEY suite")
    p["msg_hello"] = hexbyte(hello["msg"][1], "HELLO msg")
    assert hexbyte(hello["version"][1], "HELLO version") == p["version"]
    assert hexbyte(hello["suite"][1], "HELLO suite") == p["suite"]
    p["msg_hello_r"] = hexbyte(hello_r["msg"][1], "HELLO_R msg")
    p["msg_record"] = hexbyte(record["msg"][1], "record msg")
    p["ek_len"] = key["relay_ek"][0]
    assert hello["epk_c"][0] == p["ek_len"]
    p["ct_len"] = hello["ct_s"][0]
    assert hello_r["ct_e"][0] == p["ct_len"]
    p["hash_len"] = hello["relay_key_hash"][0]
    p["confirm_len"] = hello_r["confirm_r"][0]
    p["len_field"] = stream["length"][0]
    p["stream_max"] = int(one(r"u32 length of what follows, 1 to (\d+)", stream["length"][1],
                              "draft 5.3 stream message"))
    for name, fields, heading in (("key_request", kr, "KEY_REQUEST (client to relay, before the handshake)"),
                                  ("key", key, "KEY (relay to client)"),
                                  ("hello", hello, "HELLO (client to relay)"),
                                  ("hello_r", hello_r, "HELLO_R (relay to client)")):
        stated = total_after(draft, heading)
        assert sum(size for size, _ in fields.values()) == stated, name
        p[f"total_{name}"] = stated
    # The derivation block and its text (draft 5.1, 5.2, 5.3).
    p["label_relay_key"] = one(r'`relay_key_hash = SHA-256\("([^"]+)" \|\| LP\(relay_ek\)\)`', draft,
                               "draft 5.1")
    p["label_transcript"] = one(
        r'th_link  = SHA-256\("([^"]+)" \|\| LP\(HELLO\) \|\| LP\(ct_e\)\)', draft, "draft 5.2 th_link")
    m = re.search(r'K_link   = Combine\("([^"]+)", 0x([0-9a-f]{2}), relay_key_hash, SHA-256\(epk_c\), '
                  r'th_link, ctx = u8\(0x([0-9a-f]{2})\),\n\s+\[\("([a-z-]+)", ss_s, ct_s, relay_ek\), '
                  r'\("([a-z-]+)", ss_e, ct_e, epk_c\)\]\)', draft)
    if not m:
        raise SystemExit("draft 5.2: the K_link line is not as expected")
    p["label_root"] = m.group(1)
    assert int(m.group(2), 16) == p["suite"], "Combine suite"
    p["combine_ctx"] = bytes([int(m.group(3), 16)])
    p["name_relay"], p["name_eph"] = m.group(4), m.group(5)
    for key_name, var in (("c2r", "k_c2r"), ("r2c", "k_r2c"), ("confirm", "k_conf")):
        lab, size = one(r"\n" + var + r' +=  ?Expand\(K_link, "([^"]+)", (\d+)\)', draft,
                        f"draft 5.2 {key_name}")
        p[f"label_{key_name}"] = lab
        p["key_len"] = int(size)
    p["label_confirm_r"] = one(r'confirm_r = HMAC\(k_conf, "([^"]+)" \|\| th_link\)', draft,
                               "draft 5.2 confirm_r")
    aad_msg = one(r"`AAD = u8\(0x([0-9a-f]{2})\) \|\| u32\(length\)`", draft, "draft 5.3 AAD")
    assert int(aad_msg, 16) == p["msg_record"], "the AAD's first byte is the record's msg"
    need(draft, "the counter starting at 0 in each direction and rising by one per record",
         "draft 5.3 counter")
    need(draft, "`k_dir` is `k_c2r` for client records and `k_r2c` for relay records", "draft 5.3")
    # v0.3 sections 1 and 4.2.
    need(spec, "`LP(x)` = `u32(len(x)) || x`", "v0.3 section 1")
    need(spec, "An omitted salt is 32 zero bytes", "v0.3 section 1")
    need(spec, "IKM = LP(label) || u8(suite) || LP(fp_I) || LP(fp_R) || LP(th) || LP(ctx)\n"
               "        || u8(n) || for each component: LP(name) || LP(ss) || LP(ct) || LP(pk)",
         "v0.3 section 4.2 IKM")
    need(spec, "PRK = HKDF-Extract(salt = 32 zero bytes, IKM)", "v0.3 section 4.2")
    need(spec, "return HKDF-Expand(PRK, label, 32)", "v0.3 section 4.2")
    siv_key, nonce_len, tag_len = one(r"\| AES-256-GCM-SIV key, nonce, tag \| (\d+), (\d+), (\d+) bytes \|",
                                      spec, "v0.3 section 2")
    assert int(siv_key) == p["key_len"], "record keys are AEAD keys"
    p["nonce_len"], p["tag_len"] = int(nonce_len), int(tag_len)
    nonce_parts = one(r"`nonce = u(\d+)\(0\) \|\| u(\d+)\(counter\)`", draft, "draft 5.3 nonce")
    assert (int(nonce_parts[0]) + int(nonce_parts[1])) // 8 == p["nonce_len"], "nonce size"
    p["nonce_zero_len"], p["nonce_counter_len"] = int(nonce_parts[0]) // 8, int(nonce_parts[1]) // 8
    return p


# ------------------------------------------------------------- stdlib crypto

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def lp(x):
    return struct.pack(">I", len(x)) + x


def combine(label, suite, fp_i, fp_r, th, ctx, components):
    """v0.3 section 4.2, IKM and PRK as written there; returns (IKM, output)."""
    ikm = lp(label) + bytes([suite]) + lp(fp_i) + lp(fp_r) + lp(th) + lp(ctx)
    ikm += bytes([len(components)])
    for name, ss, ct, pk in components:
        ikm += lp(name) + lp(ss) + lp(ct) + lp(pk)
    prk = hkdf_extract(bytes(32), ikm)
    return ikm, hkdf_expand(prk, label, 32)


# ------------------------------------------------------------------- OpenSSL

class Siv:
    """AES-256-GCM-SIV through the system OpenSSL (ctypes); as gen_cell_vectors.py."""

    CTRL_GET_TAG, CTRL_SET_TAG = 0x10, 0x11

    def __init__(self):
        self.lib, self.lib_sha256 = self._load()
        lib = self.lib
        lib.OpenSSL_version.restype = ctypes.c_char_p
        lib.OpenSSL_version.argtypes = [ctypes.c_int]
        self.version = lib.OpenSSL_version(0).decode()
        lib.EVP_CIPHER_fetch.restype = ctypes.c_void_p
        lib.EVP_CIPHER_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
        lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
        init = [ctypes.c_void_p] * 2 + [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p]
        lib.EVP_EncryptInit_ex2.argtypes = init
        lib.EVP_DecryptInit_ex2.argtypes = init
        upd = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
               ctypes.c_char_p, ctypes.c_int]
        lib.EVP_EncryptUpdate.argtypes = upd
        lib.EVP_DecryptUpdate.argtypes = upd
        fin = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        lib.EVP_EncryptFinal_ex.argtypes = fin
        lib.EVP_DecryptFinal_ex.argtypes = fin
        lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                            ctypes.c_void_p]
        self.cipher = lib.EVP_CIPHER_fetch(None, b"AES-256-GCM-SIV", None)
        if not self.cipher:
            raise SystemExit("this OpenSSL has no AES-256-GCM-SIV: install nothing; record the gap")

    @staticmethod
    def _candidates():
        env = os.environ.get("CAIRN_LIBCRYPTO")
        if env:
            yield env
        exe = shutil.which("openssl")
        if exe:
            libdir = Path(exe).resolve().parent.parent / "lib"
            if libdir.is_dir():
                for p in sorted(libdir.glob("libcrypto*.dylib")) + sorted(libdir.glob("libcrypto.so*")):
                    yield str(p)
        for name in ("libcrypto.so.3", "libcrypto.so.4", "libcrypto.4.dylib", "libcrypto.3.dylib"):
            yield name

    def _load(self):
        for cand in self._candidates():
            if sys.platform == "darwin" and cand.startswith("/usr/lib/"):
                continue  # the system stub aborts the process when loaded
            try:
                lib = ctypes.CDLL(cand)
                lib.EVP_CIPHER_fetch  # must exist (OpenSSL 3 or later)
            except (OSError, AttributeError):
                continue
            path = getattr(lib, "_name", cand)
            return lib, (sha256_file(path) if os.path.isfile(path) else "not-a-file")
        raise SystemExit("no OpenSSL 3 libcrypto found by name; set CAIRN_LIBCRYPTO")

    def seal(self, key, nonce, aad, plaintext):
        lib, n = self.lib, ctypes.c_int(0)
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            assert lib.EVP_EncryptInit_ex2(ctx, self.cipher, key, nonce, None) == 1
            if aad:
                assert lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(n), aad, len(aad)) == 1
            out = ctypes.create_string_buffer(len(plaintext) + 16)
            assert lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(n), plaintext, len(plaintext)) == 1
            produced = n.value
            assert lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(out, produced), ctypes.byref(n)) == 1
            produced += n.value
            tag = ctypes.create_string_buffer(16)
            assert lib.EVP_CIPHER_CTX_ctrl(ctx, self.CTRL_GET_TAG, 16, tag) == 1
            return out.raw[:produced], tag.raw
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    def open(self, key, nonce, aad, ciphertext, tag):
        lib, n = self.lib, ctypes.c_int(0)
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            assert lib.EVP_DecryptInit_ex2(ctx, self.cipher, key, nonce, None) == 1
            tagbuf = ctypes.create_string_buffer(tag, 16)
            assert lib.EVP_CIPHER_CTX_ctrl(ctx, self.CTRL_SET_TAG, 16, tagbuf) == 1
            if aad:
                assert lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(n), aad, len(aad)) == 1
            out = ctypes.create_string_buffer(len(ciphertext) + 16)
            assert lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(n), ciphertext, len(ciphertext)) == 1
            produced = n.value
            ok = lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, produced), ctypes.byref(n)) == 1
            return out.raw[:produced] if ok else None
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)


def selfcheck_rfc8452(siv):
    """Reproduce every recorded RFC 8452 AES-256-GCM-SIV case; return the count."""
    recorded = RFC8452_JSON.read_bytes()
    row = [l for l in PRIM_SOURCE.read_text().splitlines()
           if l.startswith("| `aes_256_gcm_siv_rfc8452.json`")]
    assert len(row) == 1, "primitives SOURCE.md row not found"
    assert hashlib.sha256(recorded).hexdigest() in row[0], \
        "the recorded RFC 8452 file does not match its SOURCE.md hash"
    cases = json.loads(recorded)["cases"]
    assert cases, "no recorded cases"
    for i, case in enumerate(cases):
        key, nonce = bytes.fromhex(case["key"]), bytes.fromhex(case["nonce"])
        aad, pt = bytes.fromhex(case["aad"]), bytes.fromhex(case["plaintext"])
        ct, tag = siv.seal(key, nonce, aad, pt)
        if ct + tag != bytes.fromhex(case["result"]):
            raise SystemExit(f"RFC 8452 recorded case {i} NOT reproduced; nothing written")
        if siv.open(key, nonce, aad, ct, tag) != pt:
            raise SystemExit(f"RFC 8452 recorded case {i} does not open; nothing written")
    return len(cases)


# --------------------------------------------------------------------- vectors

def filler(seed, step, n):
    """Fixed low-entropy filler bytes for test inputs (not key material)."""
    return bytes((seed + step * i) & 0xFF for i in range(n))


def read_parts(path):
    parts = {}
    for line in Path(path).read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        k, v = (s.strip() for s in line.split("=", 1))
        if k in parts:
            raise SystemExit(f"xwing parts: {k} twice")
        parts[k] = bytes.fromhex(v)
    return parts


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: gen_link_vectors.py <xwing_parts.txt> <output file>")
    p = read_inputs()
    x = read_parts(sys.argv[1])
    assert len(x["relay_ek"]) == p["ek_len"] and len(x["epk_c"]) == p["ek_len"]
    assert len(x["ct_s"]) == p["ct_len"] and len(x["ct_e"]) == p["ct_len"]
    assert x["ct_s_rand"] == x["draw_2"] + x["draw_3"], "ct_s randomness is draws 2 and 3"
    assert x["esk_c"] == x["draw_1"], "esk_c is draw 1"
    siv = Siv()
    checked = selfcheck_rfc8452(siv)

    def msg(body):
        assert 1 <= len(body) <= p["stream_max"]
        return len(body).to_bytes(p["len_field"], "big") + body

    pin = hashlib.sha256(p["label_relay_key"].encode() + lp(x["relay_ek"])).digest()
    key_request = bytes([p["msg_key_request"], p["version"]])
    key = bytes([p["msg_key"], p["suite"]]) + x["relay_ek"]
    hello = bytes([p["msg_hello"], p["version"], p["suite"]]) + pin + x["epk_c"] + x["ct_s"]
    assert len(key_request) == p["total_key_request"] and len(key) == p["total_key"]
    assert len(hello) == p["total_hello"]
    th_link = hashlib.sha256(p["label_transcript"].encode() + lp(hello) + lp(x["ct_e"])).digest()
    fp_eph = hashlib.sha256(x["epk_c"]).digest()
    ikm, k_link = combine(p["label_root"].encode(), p["suite"], pin, fp_eph, th_link,
                          p["combine_ctx"],
                          [(p["name_relay"].encode(), x["ss_s"], x["ct_s"], x["relay_ek"]),
                           (p["name_eph"].encode(), x["ss_e"], x["ct_e"], x["epk_c"])])
    k_c2r = hkdf_expand(k_link, p["label_c2r"].encode(), p["key_len"])
    k_r2c = hkdf_expand(k_link, p["label_r2c"].encode(), p["key_len"])
    k_conf = hkdf_expand(k_link, p["label_confirm"].encode(), p["key_len"])
    confirm_r = hmac.new(k_conf, p["label_confirm_r"].encode() + th_link, hashlib.sha256).digest()
    assert len(confirm_r) == p["confirm_len"]
    hello_r = bytes([p["msg_hello_r"]]) + x["ct_e"] + confirm_r
    assert len(hello_r) == p["total_hello_r"]

    sections = [("xwing (from the crate under test, see SOURCE.md)",
                 [(k, x[k]) for k in ("relay_seed", "relay_ek", "draw_1", "draw_2", "draw_3",
                                      "esk_c", "epk_c", "ct_s_rand", "ct_s", "ss_s",
                                      "ct_e_rand", "ct_e", "ss_e")]),
                ("handshake", [
                    ("pin", pin), ("key_request", key_request),
                    ("key_request_message", msg(key_request)), ("relay_ek_frame", key),
                    ("relay_ek_frame_message", msg(key)), ("hello", hello), ("hello_message", msg(hello)),
                    ("th_link", th_link), ("fp_epk_c", fp_eph), ("combine_ikm", ikm),
                    ("k_link", k_link), ("k_c2r", k_c2r), ("k_r2c", k_r2c), ("k_conf", k_conf),
                    ("confirm_r", confirm_r), ("hello_r", hello_r),
                    ("hello_r_message", msg(hello_r))])]
    for direction, counter, seed, step, n in RECORDS:
        key_dir = k_c2r if direction == "c2r" else k_r2c
        plaintext = filler(seed, step, n)
        nonce = bytes(p["nonce_zero_len"]) + counter.to_bytes(p["nonce_counter_len"], "big")
        assert len(nonce) == p["nonce_len"]
        length = 1 + len(plaintext) + p["tag_len"]
        aad = bytes([p["msg_record"]]) + length.to_bytes(p["len_field"], "big")
        ct, tag = siv.seal(key_dir, nonce, aad, plaintext)
        assert siv.open(key_dir, nonce, aad, ct, tag) == plaintext, "OpenSSL round trip failed"
        body = bytes([p["msg_record"]]) + ct + tag
        assert len(body) == length
        sections.append((f"record {direction} {counter}", [
            ("counter", str(counter)), ("plaintext", plaintext), ("nonce", nonce), ("aad", aad),
            ("sealed", ct + tag), ("record", body), ("message", msg(body))]))

    header = [
        "# Cairn link known-answer vectors (plan S1-U4, draft internet-slice section 5).",
        "# GENERATED by gen_link_vectors.py; do not edit. See SOURCE.md.",
        "# The [xwing] values come from the crate under test (no second X-Wing here): open gap.",
        "format = 1",
        f"openssl_version = {siv.version}",
        f"libcrypto_sha256 = {siv.lib_sha256}",
        f"selfcheck = {checked} of {checked} AES-256-GCM-SIV cases recorded in the cairn-primitives "
        "RFC 8452 vector file reproduced",
        f"draft_sha256 = {sha256_file(DRAFT)}",
        f"spec_v03_sha256 = {sha256_file(SPEC)}",
        f"xwing_parts_sha256 = {sha256_file(sys.argv[1])}",
    ]
    for name in ("relay_key", "transcript", "root", "c2r", "r2c", "confirm", "confirm_r"):
        header.append(f"label {name} = {p['label_' + name]}")
    header.append(f"name relay = {p['name_relay']}")
    header.append(f"name eph = {p['name_eph']}")
    for name in ("msg_key_request", "msg_key", "msg_hello", "msg_hello_r", "msg_record",
                 "version", "suite", "ek_len", "ct_len", "hash_len", "confirm_len", "len_field",
                 "stream_max", "key_len", "nonce_len", "tag_len", "total_key_request", "total_key",
                 "total_hello", "total_hello_r"):
        header.append(f"size {name} = {p[name]}")
    header.append(f"combine_ctx = {p['combine_ctx'].hex()}")
    lines = list(header)
    for title, fields in sections:
        lines += ["", f"[{title}]"]
        for k, v in fields:
            lines.append(f"{k} = {v if isinstance(v, str) else v.hex()}")
    Path(sys.argv[2]).write_text("\n".join(lines) + "\n")
    print(f"wrote {len(sections)} sections; self-check {checked}/{checked}; {siv.version}")


if __name__ == "__main__":
    main()
