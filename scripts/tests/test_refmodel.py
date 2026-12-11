"""Self-tests of the independent reference model, model/reference/refmodel.py.

AI-written (Claude), no human review. Expected values are copied from the
frozen specification docs/spec/cairn-wire-v0.3.md with their line numbers.
"""
from __future__ import annotations

import pathlib
import random
import sys
import unittest
from fractions import Fraction

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "model" / "reference"))
import refmodel as rm  # noqa: E402

Q20 = Fraction(4, 5)
Q40 = Fraction(3, 5)

# spec:928-931, the §10.5 table, copied row by row:
# P, k list, (K_A, K_B, K), 20%: (n, P(n), P(n-1)), (n_A, n_B, product),
# 40%: (n, P(n), P(n-1)), (n_A, n_B, product)
SPEC_TABLE = [
    (206, [1, 6, 5, 1], (7, 6, 13), (20, "0.9679", "0.9324"), (12, 11, "0.9692"),
     (28, "0.9501", "0.9257"), (17, 17, "0.9550")),
    (194, [1, 6, 5, 1], (7, 6, 13), (20, "0.9679", "0.9324"), (12, 11, "0.9692"),
     (28, "0.9501", "0.9257"), (17, 17, "0.9550")),
    (155, [1, 8, 7, 2], (9, 9, 18), (27, "0.9696", "0.9408"), (15, 15, "0.9642"),
     (38, "0.9591", "0.9414"), (22, 22, "0.9575")),
    (249, [1, 5, 4, 1], (6, 5, 11), (17, "0.9623", "0.9183"), (10, 10, "0.9610"),
     (25, "0.9656", "0.9465"), (15, 15, "0.9571")),
]


def r4(x: Fraction) -> str:
    return f"{float(x):.4f}"


class BudgetTable(unittest.TestCase):
    def test_spec_table_reproduced(self):
        for P, ks, Ks, b20, a20, b40, a40 in SPEC_TABLE:
            with self.subTest(P=P):
                c = rm.epoch_chunk_counts(P)
                self.assertEqual(c["k"], ks)
                self.assertEqual((c["K_A"], c["K_B"], c["K"]), Ks)
                for q, (n, pn, pn1), (na, nb, prod) in ((Q20, b20, a20), (Q40, b40, a40)):
                    self.assertEqual(rm.budget(c["K"], q), n)
                    self.assertEqual(r4(rm.p_complete(n, c["K"], q)), pn)
                    self.assertEqual(r4(rm.p_complete(n - 1, c["K"], q)), pn1)
                    pairs = rm.allowances(c["K_A"], c["K_B"], q)
                    self.assertIn((na, nb), pairs)
                    self.assertEqual(
                        r4(rm.p_complete(na, c["K_A"], q) * rm.p_complete(nb, c["K_B"], q)), prod)

    def test_worked_example(self):
        # spec:933: k = ceil(2368 / 206) = 12; P(20,13,0.8)=0.9679; P(19,...)=0.9324
        self.assertEqual(rm.chunk_k(2368, 206), 12)
        self.assertEqual(r4(rm.p_complete(20, 13, Q20)), "0.9679")
        self.assertEqual(r4(rm.p_complete(19, 13, Q20)), "0.9324")

    def test_overshoot_statement(self):
        # spec:924: allowances exceed n by 3 or 6 (Meshtastic, MeshCore), 3 or 5 (249).
        for P, extra in ((206, (3, 6)), (155, (3, 6)), (249, (3, 5))):
            c = rm.epoch_chunk_counts(P)
            for q, e in zip((Q20, Q40), extra):
                na, nb = rm.allowances(c["K_A"], c["K_B"], q)[0]
                self.assertEqual(na + nb - rm.budget(c["K"], q), e)


class Chunker(unittest.TestCase):
    def test_payload_and_k(self):
        # spec:975 and the worked example spec:933
        self.assertEqual(rm.chunk_payload_len(96, 206), 96)
        self.assertEqual(rm.chunk_payload_len(10, 206), 32)
        self.assertEqual(rm.chunk_k(1152, 206), 6)
        self.assertEqual(rm.chunk_k(160, 155), 2)

    def test_reachable_maximum(self):
        # spec:58: reachable maximum 15,936 bytes (64 x 249)
        self.assertTrue(rm.chunk_params_ok(15936, 249))
        self.assertFalse(rm.chunk_params_ok(15937, 249))

    def test_any_k_rebuild_never_fewer(self):
        rnd = random.Random(7)
        for _ in range(60):
            P = rnd.randint(32, 249)
            n = rnd.randint(1, 6 * P)
            obj = bytes(rnd.getrandbits(8) for _ in range(n))
            chunks = rm.model_chunk(rnd.randint(0, 65535), obj, P)
            k = rm.chunk_k(n, P)
            idx = rnd.sample(range(255), k)
            got = {i: chunks[i][6:] for i in idx}
            self.assertEqual(rm.model_rebuild(k, n, got), obj)
            got.pop(idx[0])
            self.assertIsNone(rm.model_rebuild(k, n, got))

    def test_reassembler_outcomes(self):
        obj = bytes(range(200)) * 2
        ch = rm.model_chunk(9, obj, 100)
        ra = rm.ModelReassembler()
        self.assertEqual(ra.push(ch[200]), ("pending", 1))
        self.assertEqual(ra.push(ch[200]), ("duplicate", None))
        self.assertEqual(ra.push(ch[3])[0], "pending")
        self.assertEqual(ra.push(ch[2])[0], "pending")
        self.assertEqual(ra.push(ch[0]), ("complete", obj))
        self.assertEqual(ra.push(ch[1]), ("duplicate", None))
        # C-05: same id, different object_len
        ra.push(rm.encode_chunk_header(1, 2, 0, 64) + bytes(40))
        self.assertEqual(ra.push(rm.encode_chunk_header(1, 2, 1, 63) + bytes(40)), ("reject", ["C-05"]))
        # C-07: third concurrent object
        ra.push(rm.encode_chunk_header(2, 2, 0, 64) + bytes(40))
        self.assertEqual(ra.push(rm.encode_chunk_header(3, 2, 0, 64) + bytes(40)), ("reject", ["C-07"]))


class HeaderRows(unittest.TestCase):
    def h(self, oid=1, k=1, idx=0, ln=32, plen=32):
        return rm.encode_chunk_header(oid, k, idx, ln) + bytes(plen)

    def test_rows(self):
        self.assertEqual(rm.parse_chunk_plaintext(self.h())[0], [])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(ln=31, plen=31))[0], ["C-01"])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(plen=250))[0], ["C-01"])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(k=0))[0], ["C-02", "C-04"])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(k=65, ln=100))[0], ["C-02"])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(idx=255))[0], ["C-03"])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(ln=0))[0], ["C-04"])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(ln=33))[0], ["C-04"])
        self.assertEqual(rm.parse_chunk_plaintext(self.h(k=64, ln=16385, plen=249))[0], ["C-04"])

    def test_braid_checks(self):
        # spec:976; spec:829 kind = object_id mod 4
        self.assertEqual(rm.braid_object_check(rm.braid_object_id(5, 0), 1, 96, 96), [])
        self.assertEqual(rm.braid_object_check(rm.braid_object_id(5, 1), 6, 1152, 206), [])
        self.assertEqual(rm.braid_object_check(rm.braid_object_id(5, 1), 7, 1152, 206), ["C-06"])
        self.assertEqual(rm.braid_object_check(rm.braid_object_id(5, 3), 1, 96, 160), ["C-06"])


class FrameRows(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(rm.parse_frame(bytes(20))[0], ["M-01"])
        self.assertEqual(rm.parse_frame(bytes(21))[0], ["M-02"])
        self.assertEqual(rm.parse_frame(b"\x06" + bytes(20))[0], ["M-02"])
        errs, f = rm.parse_frame(b"\x01abcd" + bytes(16))
        self.assertEqual(errs, [])
        self.assertEqual((f["tag"], f["ciphertext"], f["aad"]), (b"abcd", b"", b"\x01abcd"))

    def test_plaintext_rows(self):
        v = rm.validate_plaintext
        self.assertEqual(v(1, b"")[0], ["M-06"])
        self.assertEqual(v(1, b"x")[0], [])
        self.assertEqual(v(2, bytes(32))[0], ["M-06"])
        self.assertEqual(v(2, bytes(32) + b"\x02")[0], ["M-06"])
        self.assertEqual(v(2, bytes(32) + b"\x01")[1]["body"], b"")
        self.assertEqual(v(4, bytes(3))[0], ["M-06"])
        self.assertEqual(v(4, b"\x01\x02")[1]["object_id"], 0x0102)
        self.assertEqual(v(5, bytes(16))[0], ["M-06"])
        self.assertEqual(v(5, bytes(16) + b"\x02")[0], ["M-06"])
        self.assertEqual(v(5, rm.encode_resync(1, 1 << 19, 0, 0, 0))[0], ["M-07"])
        self.assertEqual(v(5, rm.encode_resync(1, (1 << 19) - 1, 0, 0, 1))[1]["flags"], 1)
        self.assertEqual(v(3, bytes(37))[0][0], "C-01")

    def test_entry_layout(self):
        e = rm.message_entry(bytes(32), 0)
        self.assertEqual(len(e), 48)
        s = rm.split_entry(e)
        self.assertEqual((len(s["key"]), len(s["nonce"]), len(s["tag"])), (32, 12, 4))
        self.assertEqual(rm.block_key(bytes(32), 2), rm.next_block_key(rm.next_block_key(bytes(32))))
        self.assertEqual(rm.counter((1 << 19) - 1, 31), (1 << 24) - 1)  # spec:560


if __name__ == "__main__":
    unittest.main()
