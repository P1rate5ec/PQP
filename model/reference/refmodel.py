"""Independent reference model of parts of the Cairn wire format.

AI-written (Claude), no human review. Written from the frozen specification
`docs/spec/cairn-wire-v0.3.md` (cited "spec:LINE") and the v0.4 drafts under
`docs/spec-drafts/v0.4/` only; no file under `crates/` was read before this
module was committed (see README.md in this directory).

Python 3.11, standard library only. Every function is pure. Errors are
returned as lists of failure-table row identifiers (spec §13, spec:1020-1072),
never raised, except for programming errors in encoder preconditions, which
raise ValueError.

Where the specification leaves a point open, the model records every reading
it allows (for example, the set of rows a malformed input violates rather than
one row picked by check order), and the differential test accepts any of them.
Each such point is listed in README.md, "Spec ambiguities".
"""
from __future__ import annotations

import hashlib
import hmac
from fractions import Fraction
from math import comb

# ---------------------------------------------------------------------------
# Constants, each copied from the frozen specification with its line.
# ---------------------------------------------------------------------------

FRAME_OVERHEAD = 21          # spec:52 "Frame overhead | 21 bytes = 1 type + 4 tag + 16 AEAD tag"
TYPE_LEN = 1                 # spec:479 type 1
TAG_LEN = 4                  # spec:480 tag 4; spec:55 per-message tag 4 bytes
AEAD_TAG_LEN = 16            # spec:482 aead_tag 16; spec:48 tag 16 bytes
AEAD_KEY_LEN = 32            # spec:48 AES-256-GCM-SIV key 32
AEAD_NONCE_LEN = 12          # spec:48 nonce 12
ENTRY_LEN = 48               # spec:558 "Total: 48"

TYPE_DATA = 0x01             # spec:494
TYPE_DATA_RK = 0x02          # spec:495
TYPE_CHUNK = 0x03            # spec:496
TYPE_ACK = 0x04              # spec:497
TYPE_RESYNC = 0x05           # spec:498
FRAME_TYPES = (TYPE_DATA, TYPE_DATA_RK, TYPE_CHUNK, TYPE_ACK, TYPE_RESYNC)

DATA_RK_FIXED = 33           # spec:516 "Total: 33" (ratchet_pk 32 + absorb 1)
RATCHET_PK_LEN = 32          # spec:512
ACK_LEN = 2                  # spec:524 "Total: 2"
RESYNC_LEN = 17              # spec:536 "Total: 17"
RESYNC_FLAGS_OK = (0x00, 0x01)  # spec:534
MAX_BLOCK_EXCL = 1 << 19     # spec:560 "block index j < 2^19"; M-07 spec:1032
ENTRIES_PER_BLOCK = 32       # spec:53 "Message keys per block | 32"; spec:547 i = 0..31

CHUNK_HEADER_LEN = 6         # spec:963 "Total: 6"; spec:56
CHUNK_PAYLOAD_MIN = 32       # spec:59 "Chunk payload length | 32 to 249 bytes"
CHUNK_PAYLOAD_MAX = 249      # spec:59
CHUNK_K_MAX = 64             # spec:57 "Maximum k ... 64"; spec:959 "1 to 64"
CHUNK_INDEX_INVALID = 255    # spec:960 "255 is invalid"
CHUNK_INDEX_MAX = 254        # spec:57 "parity k to 254"
OBJECT_LEN_MAX = 16384       # spec:58, spec:961 "1 to 16384"
CHUNK_PLAINTEXT_MIN = CHUNK_HEADER_LEN + CHUNK_PAYLOAD_MIN  # 38: spec:1031 "CHUNK shorter than 38"; spec:1045 "6 + 32"

# Braid object lengths by kind, spec:800, 808, 816, 825 and spec:976.
BRAID_OBJECT_LEN = {0: 96, 1: 1152, 2: 960, 3: 160}

# Reassembler binding, spec:978 and spec:979 item 1, spec:984 caps.
REASSEMBLER_COMPLETED_MEMORY = 16   # spec:978 "the last 16 completed object_ids"
REASSEMBLER_MAX_OBJECTS_SESSION = 2  # spec:979 item 1 "max_objects = 2"

# §12 carrier profiles, spec:988-996: largest Cairn frame and chunk payload P.
PROFILES = {
    "meshtastic": {"max_frame": 233, "P": 206},      # spec:992
    "meshtastic_pkc": {"max_frame": None, "P": 194},  # spec:1014 (P only)
    "meshcore": {"max_frame": 182, "P": 155},         # spec:993
    "reticulum": {"max_frame": 465, "P": 249},        # spec:994
    "fast_link": {"max_frame": 65535, "P": 249},      # spec:995
    "qr_text": {"max_frame": None, "P": 249},         # spec:996
}

# Labels, spec:92, 93, 96 (§3 registry).
LABEL_CHAIN_NEXT = b"cairn/v1/chain/next"
LABEL_MSG = b"cairn/v1/msg"
LABEL_RESYNC_MSG = b"cairn/v1/resync/msg"

# Failure-table rows used here (spec §13).
M01, M02, M06, M07 = "M-01", "M-02", "M-06", "M-07"
C01, C02, C03, C04, C05, C06, C07, C08 = ("C-01", "C-02", "C-03", "C-04",
                                          "C-05", "C-06", "C-07", "C-08")


def _u16(x: int) -> bytes:
    return x.to_bytes(2, "big")


def _u32(x: int) -> bytes:
    return x.to_bytes(4, "big")


def _ceil_div(a: int, b: int) -> int:
    return -(-a // b)


# ---------------------------------------------------------------------------
# §7.1 message frame (spec:473-536) and §7.4 steps 1, 2 and 6 (spec:573-579).
# ---------------------------------------------------------------------------

def parse_frame(frame: bytes):
    """§7.4 steps 1 and 2. Returns (errors, fields).

    fields = {"type", "tag", "ciphertext", "aead_tag", "aad"} when errors is
    empty. M-01 (shorter than 21) is checked before M-02 (spec:573-574 are
    numbered steps, so this order is specified).
    """
    if len(frame) < FRAME_OVERHEAD:
        return [M01], None
    t = frame[0]
    if t not in FRAME_TYPES:
        return [M02], None
    tag = frame[1:5]
    body = frame[5:]
    return [], {
        "type": t,
        "tag": tag,
        "ciphertext": body[:-AEAD_TAG_LEN],
        "aead_tag": body[-AEAD_TAG_LEN:],
        "aad": frame[:5],          # spec:486 AAD = type || tag
    }


def assemble_frame(t: int, tag: bytes, sealed: bytes) -> bytes:
    """spec:568: frame = type || tag || AEAD-Seal(...). `sealed` is ciphertext
    with the 16-byte tag appended (spec:20)."""
    if len(tag) != TAG_LEN or len(sealed) < AEAD_TAG_LEN or not 0 <= t <= 255:
        raise ValueError("bad frame parts")
    return bytes([t]) + tag + sealed


def validate_plaintext(t: int, pt: bytes):
    """§7.4 step 6 for the checks that need no session state.

    Returns (errors, fields). Errors are M-06 rows (spec:1031) and, for CHUNK,
    the C-01 to C-04 rows (spec:1045-1048) that need no reassembler state.
    For RESYNC, a block at or beyond 2^19 is M-07 (spec:1031); epoch liveness
    needs state and is not modelled.
    """
    if t == TYPE_DATA:
        if len(pt) < 1:                       # spec:1031 "DATA body empty"
            return [M06], None
        return [], {"body": pt}
    if t == TYPE_DATA_RK:
        if len(pt) < DATA_RK_FIXED:            # spec:1031 "DATA_RK shorter than 33"
            return [M06], None
        absorb = pt[32]
        if absorb not in (0, 1):               # spec:1031 "absorb not 0 or 1"
            return [M06], None
        return [], {"ratchet_pk": pt[:32], "absorb": absorb, "body": pt[33:]}
    if t == TYPE_ACK:
        if len(pt) != ACK_LEN:                 # spec:1031 "ACK not 2 bytes"
            return [M06], None
        return [], {"object_id": int.from_bytes(pt, "big")}
    if t == TYPE_RESYNC:
        if len(pt) != RESYNC_LEN:              # spec:1031 "RESYNC not 17 bytes"
            return [M06], None
        f = {
            "epoch": int.from_bytes(pt[0:4], "big"),
            "block": int.from_bytes(pt[4:8], "big"),
            "ack_epoch": int.from_bytes(pt[8:12], "big"),
            "ack_block": int.from_bytes(pt[12:16], "big"),
            "flags": pt[16],
        }
        if f["flags"] not in RESYNC_FLAGS_OK:  # spec:1031 "flags not 0x00 or 0x01"
            return [M06], None
        if f["block"] >= MAX_BLOCK_EXCL:       # spec:1032 M-07
            return [M07], None
        return [], f
    if t == TYPE_CHUNK:
        return parse_chunk_plaintext(pt)
    return [M02], None


def encode_resync(epoch, block, ack_epoch, ack_block, flags) -> bytes:
    return _u32(epoch) + _u32(block) + _u32(ack_epoch) + _u32(ack_block) + bytes([flags])


# ---------------------------------------------------------------------------
# §7.2 key schedule (spec:540-562) and §7.6 resync entry (spec:595).
# HKDF-Expand per RFC 5869 with SHA-256 (spec:19).
# ---------------------------------------------------------------------------

def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length > 255 * 32:                      # spec:51 HKDF-Expand maximum L 8160
        raise ValueError("L too large")
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def next_block_key(bk: bytes) -> bytes:
    """spec:546 BK_(j+1) = Expand(BK_j, "cairn/v1/chain/next", 32)."""
    return hkdf_expand(bk, LABEL_CHAIN_NEXT, 32)


def block_key(ck: bytes, j: int) -> bytes:
    """BK_j from BK_0 = CK (spec:545)."""
    bk = ck
    for _ in range(j):
        bk = next_block_key(bk)
    return bk


def split_entry(e: bytes) -> dict:
    """spec:552-558: key 0..31, nonce 32..43, tag 44..47."""
    assert len(e) == ENTRY_LEN
    return {"key": e[0:32], "nonce": e[32:44], "tag": e[44:48]}


def message_entry(bk: bytes, i: int) -> bytes:
    """spec:547 entry(j,i) = Expand(BK_j, "cairn/v1/msg" || u8(i), 48), i = 0..31."""
    if not 0 <= i < ENTRIES_PER_BLOCK:
        raise ValueError("i out of range")
    return hkdf_expand(bk, LABEL_MSG + bytes([i]), ENTRY_LEN)


def resync_entry(rsk: bytes, j: int) -> bytes:
    """spec:595 resync_entry(j) = Expand(RSK, "cairn/v1/resync/msg" || u32(j), 48)."""
    return hkdf_expand(rsk, LABEL_RESYNC_MSG + _u32(j), ENTRY_LEN)


def counter(j: int, i: int) -> int:
    """spec:560 n = 32 j + i."""
    return ENTRIES_PER_BLOCK * j + i


# ---------------------------------------------------------------------------
# §11 chunk header and CHUNK plaintext (spec:950-984).
# ---------------------------------------------------------------------------

def encode_chunk_header(object_id: int, k: int, index: int, object_len: int) -> bytes:
    """spec:954-963: object_id u16 BE, k u8, index u8, object_len u16 BE."""
    return _u16(object_id) + bytes([k, index]) + _u16(object_len)


def decode_chunk_header(h: bytes) -> dict:
    return {
        "object_id": int.from_bytes(h[0:2], "big"),
        "k": h[2],
        "index": h[3],
        "object_len": int.from_bytes(h[4:6], "big"),
    }


def parse_chunk_plaintext(pt: bytes):
    """Header and length rows C-01 to C-04 (spec:1045-1048; M-06 CHUNK row
    spec:1031). Returns (errors, fields); errors lists EVERY row the input
    violates, because the spec gives no order among C-01..C-04.

    C-01 is decided first because without 6 header bytes the other fields
    do not exist; with 6..37 bytes the header exists, and the model still
    lists any of C-02..C-04 the header shows (C-04's 'k x payload' term uses
    the actual payload length)."""
    if len(pt) < CHUNK_HEADER_LEN:
        return [C01], None
    h = decode_chunk_header(pt[:CHUNK_HEADER_LEN])
    payload = pt[CHUNK_HEADER_LEN:]
    errs = []
    if len(pt) < CHUNK_PLAINTEXT_MIN or len(payload) > CHUNK_PAYLOAD_MAX:
        errs.append(C01)
    if h["k"] == 0 or h["k"] > CHUNK_K_MAX:
        errs.append(C02)
    if h["index"] == CHUNK_INDEX_INVALID:
        errs.append(C03)
    if (h["object_len"] == 0 or h["object_len"] > OBJECT_LEN_MAX
            or h["object_len"] > h["k"] * len(payload)):
        errs.append(C04)
    if errs:
        return errs, None
    h["payload"] = payload
    return [], h


def braid_object_check(object_id: int, k: int, object_len: int, payload_len: int):
    """C-06 (spec:976, spec:1050): object_len per kind = object_id mod 4
    (spec:829 object_id = (epoch mod 2^14) * 4 + kind) and k = ceil(len / payload)."""
    kind = object_id & 3
    if object_len != BRAID_OBJECT_LEN[kind] or k != _ceil_div(object_len, payload_len):
        return [C06]
    return []


def braid_object_id(epoch: int, kind: int) -> int:
    """spec:829."""
    return (epoch % (1 << 14)) * 4 + kind


def chunk_payload_len(object_len: int, P: int) -> int:
    """spec:975 payload = min(P, max(32, object_len))."""
    return min(P, max(CHUNK_PAYLOAD_MIN, object_len))


def chunk_k(object_len: int, P: int) -> int:
    """spec:975 k = ceil(object_len / payload); same as §10.5 k_obj (spec:913)."""
    return _ceil_div(object_len, chunk_payload_len(object_len, P))


def chunk_params_ok(object_len: int, P: int) -> bool:
    """Whether an object can be chunked at all under §2 and §11 limits."""
    if not CHUNK_PAYLOAD_MIN <= P <= CHUNK_PAYLOAD_MAX:
        return False
    if not 1 <= object_len <= OBJECT_LEN_MAX:
        return False
    return chunk_k(object_len, P) <= CHUNK_K_MAX


def data_chunks(obj: bytes, P: int) -> list[bytes]:
    """Systematic part: data chunk i is bytes [i*p, (i+1)*p) of the object,
    the last one zero-padded (spec:975)."""
    p = chunk_payload_len(len(obj), P)
    k = _ceil_div(len(obj), p)
    padded = obj + bytes(k * p - len(obj))
    return [padded[i * p:(i + 1) * p] for i in range(k)]


# --- Model erasure code -----------------------------------------------------
# The specification says only "systematic Reed-Solomon, chosen in Task 6
# Step 1" (spec:975) and that any k distinct chunks rebuild the object and
# fewer never do. It names no field, polynomial or evaluation points, so
# parity bytes are NOT specified. The model uses one concrete MDS code so it
# can check the k-of-n property of its own; parity bytes from another
# implementation are not expected to match it. GF(2^8) with x^8+x^4+x^3+x^2+1
# (0x11d) is the model's own choice, not a spec value.

_GF_POLY = 0x11D
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= _GF_POLY
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gmul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gdiv(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _lagrange_row(xs: list[int], x: int) -> list[int]:
    """Coefficients c_m with f(x) = sum c_m f(xs[m]) for deg f < len(xs)."""
    row = []
    for m, xm in enumerate(xs):
        num, den = 1, 1
        for n_, xn in enumerate(xs):
            if n_ != m:
                num = _gmul(num, x ^ xn)
                den = _gmul(den, xm ^ xn)
        row.append(_gdiv(num, den))
    return row


def _combine(row: list[int], vecs: list[bytes]) -> bytes:
    out = bytearray(len(vecs[0]))
    for c, v in zip(row, vecs):
        if c == 0:
            continue
        lc = _LOG[c]
        for b, byte in enumerate(v):
            if byte:
                out[b] ^= _EXP[lc + _LOG[byte]]
    return bytes(out)


def model_chunk(object_id: int, obj: bytes, P: int, indices=None) -> list[bytes]:
    """CHUNK plaintexts (header || payload) for the given indices (default
    0..254), data chunks first. Parity uses the model code above."""
    if not chunk_params_ok(len(obj), P):
        raise ValueError("object cannot be chunked")
    data = data_chunks(obj, P)
    k = len(data)
    xs = list(range(k))
    out = []
    for t in (range(CHUNK_INDEX_MAX + 1) if indices is None else indices):
        payload = data[t] if t < k else _combine(_lagrange_row(xs, t), data)
        out.append(encode_chunk_header(object_id, k, t, len(obj)) + payload)
    return out


def model_rebuild(k: int, object_len: int, chunks: dict[int, bytes]):
    """Rebuild from {index: payload}. Returns the object, or None with fewer
    than k distinct indices (R6, spec:975)."""
    if len(chunks) < k:
        return None
    idx = sorted(chunks)[:k]
    vecs = [chunks[i] for i in idx]
    data = [chunks[i] if i in chunks else _combine(_lagrange_row(idx, i), vecs)
            for i in range(k)]
    return b"".join(data)[:object_len]


# --- Reassembler binding (spec:978-984), abstract outcomes ------------------

class ModelReassembler:
    """Per-session reassembly as §11 binds it (spec:978-984).

    push() returns one of:
      ("reject", [rows])   C-01..C-05, C-07
      ("duplicate", None)  C-08: index already held, or object_id among the
                           last 16 completed
      ("pending", n)       accepted, n distinct chunks now held
      ("complete", obj)    k distinct chunks held; the object, truncated
    Header rows C-01..C-04 are checked first by parse_chunk_plaintext.
    """

    def __init__(self, max_objects: int = REASSEMBLER_MAX_OBJECTS_SESSION):
        self.max_objects = max_objects
        self.objects: dict[int, dict] = {}
        self.completed: list[int] = []

    def push(self, pt: bytes):
        errs, h = parse_chunk_plaintext(pt)
        if errs:
            return "reject", errs
        oid = h["object_id"]
        if oid in self.completed:
            return "duplicate", None
        st = self.objects.get(oid)
        if st is None:
            if len(self.objects) >= self.max_objects:
                return "reject", [C07]
            st = {"k": h["k"], "len": h["object_len"],
                  "plen": len(h["payload"]), "chunks": {}}
            self.objects[oid] = st
        elif (st["k"], st["len"], st["plen"]) != (h["k"], h["object_len"], len(h["payload"])):
            return "reject", [C05]
        if h["index"] in st["chunks"]:
            return "duplicate", None
        st["chunks"][h["index"]] = h["payload"]
        if len(st["chunks"]) < st["k"]:
            return "pending", len(st["chunks"])
        obj = model_rebuild(st["k"], st["len"], st["chunks"])
        del self.objects[oid]
        self.completed.append(oid)
        if len(self.completed) > REASSEMBLER_COMPLETED_MEMORY:
            self.completed.pop(0)
        return "complete", obj

    def discard(self, oid: int) -> None:
        self.objects.pop(oid, None)


# ---------------------------------------------------------------------------
# §10.5 chunk budget (spec:908-933).
# ---------------------------------------------------------------------------

R7_TARGET = Fraction(95, 100)   # spec:910 "at least 0.95"


def p_complete(n: int, K: int, q: Fraction) -> Fraction:
    """spec:918 P(n, K, q) = sum_{i=K..n} C(n,i) q^i (1-q)^(n-i), exact."""
    q = Fraction(q)
    return sum((comb(n, i) * q ** i * (1 - q) ** (n - i) for i in range(K, n + 1)),
               Fraction(0))


def budget(K: int, q: Fraction, target: Fraction = R7_TARGET) -> int:
    """spec:919 smallest n with P(n, K, q) >= 0.95. Requires 0 < q <= 1, K >= 1."""
    n = K
    while p_complete(n, K, q) < target:
        n += 1
    return n


def allowances(KA: int, KB: int, q: Fraction, target: Fraction = R7_TARGET):
    """spec:924: pairs (n_A, n_B) with the smallest sum such that
    P(n_A,K_A,q) * P(n_B,K_B,q) >= 0.95, keeping only the most balanced
    (smallest |n_A - n_B|). The spec does not break a remaining tie between
    two equally balanced pairs, so all of them are returned, sorted."""
    s = KA + KB
    while True:
        cands = []
        for na in range(KA, s - KB + 1):
            nb = s - na
            if p_complete(na, KA, q) * p_complete(nb, KB, q) >= target:
                cands.append((na, nb))
        if cands:
            best = min(abs(a - b) for a, b in cands)
            return sorted(c for c in cands if abs(c[0] - c[1]) == best)
        s += 1


def epoch_chunk_counts(P: int) -> dict:
    """spec:913-916 for the four Braid objects (lengths spec:800-825)."""
    k = {kind: chunk_k(BRAID_OBJECT_LEN[kind], P) for kind in range(4)}
    KA = k[0] + k[1]
    KB = k[2] + k[3]
    return {"k": [k[0], k[1], k[2], k[3]], "K_A": KA, "K_B": KB, "K": KA + KB}
