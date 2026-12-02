"""Independent known-answer values for the C1a rekey key schedule (M5 oracle).

AI-written (2026-11-30), no human review. Written from the rule list in
docs/spec-drafts/v0.4/pq-rekey-c1a.md, section 4, with the Python standard
library only (hmac, hashlib); it shares no code with the Rust crate. HKDF is
RFC 5869 written out here. The values it prints are pinned in
crates/cairn-core/tests/m5c1a_kdf.rs.

Usage: python3.11 -I scripts/m5c1a_kat.py
"""
from __future__ import annotations

import hashlib
import hmac

PI = b"cairn/v1/rekey_mlkem768_hmac-sha256"


def u64(e: int) -> bytes:
    return e.to_bytes(8, "big")


def extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def update(root: bytes, epoch: int, key: bytes) -> tuple[bytes, bytes]:
    okm = expand(extract(root, key), PI + b":auth-update" + u64(epoch), 64)
    return okm[:32], okm[32:]


def mac(mac_key: bytes, suffix: bytes, epoch: int, body: bytes) -> bytes:
    return hmac.new(mac_key, PI + suffix + u64(epoch) + body, hashlib.sha256).digest()


def derive(ss: bytes, epoch: int, ek: bytes, ct: bytes) -> tuple[bytes, bytes]:
    prk = extract(bytes(32), ss)
    tail = u64(epoch) + hashlib.sha256(ek).digest() + hashlib.sha256(ct).digest()
    return expand(prk, PI + b":key" + tail, 32), expand(prk, PI + b":auth-input" + tail, 32)


def main() -> None:
    # Fixed inputs; the Rust test builds the same bytes (see m5c1a_kdf.rs).
    b_init = bytes(range(32))
    ek = bytes((i * 7 + 1) % 256 for i in range(1184))
    ct = bytes((i * 11 + 3) % 256 for i in range(1088))
    ss = bytes(0x40 + i for i in range(32))
    e = 1

    root1, mac1 = update(bytes(32), e, b_init)
    mac_ek1 = mac(mac1, b":ek", e, ek)
    k_pq, k_auth = derive(ss, e, ek, ct)
    root2, mac2 = update(root1, e, k_auth)
    mac_ct1 = mac(mac2, b":ct", e, ct)
    conf1 = mac(mac2, b":confirm", e, hashlib.sha256(ct).digest())
    mac_ek2 = mac(mac2, b":ek", e + 1, ek)
    # Wrong-keying control: MAC_ct under the OLD authenticator A(1).
    mac_ct1_old = mac(mac1, b":ct", e, ct)

    for name, value in [
        ("A1_ROOT", root1),
        ("A1_MAC", mac1),
        ("MAC_EK_1", mac_ek1),
        ("K_PQ_1", k_pq),
        ("K_AUTH_1", k_auth),
        ("A2_ROOT", root2),
        ("A2_MAC", mac2),
        ("MAC_CT_1", mac_ct1),
        ("CONF_1", conf1),
        ("MAC_EK_2", mac_ek2),
        ("MAC_CT_1_OLD_KEYING", mac_ct1_old),
    ]:
        print(f"{name} = {value.hex()}")


if __name__ == "__main__":
    main()
