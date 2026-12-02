"""R7 budget and per-party allowances for the C1a rekey, by the frozen v0.3 §10.5 formula.

AI-written (2026-11-30), no human review. Prints the table of
docs/spec-drafts/v0.4/pq-rekey-c1a.md section 12, then the same computation for
the frozen Braid's (K_A, K_B) on each profile, to compare by eye with the frozen
v0.3 §10.5 table (Meshtastic 7, 6; MeshCore 9, 9; Reticulum 6, 5).

Usage: python3.11 -I scripts/m5c1a_budget.py
"""
from math import comb, ceil

EK_OBJ, CT_OBJ = 1216, 1120
PROFILES = [("Meshtastic", 206), ("Meshtastic PKC", 194), ("MeshCore", 155), ("Reticulum/fast/QR", 249)]

def P(n, K, q):
    return sum(comb(n, i) * q**i * (1 - q)**(n - i) for i in range(K, n + 1))

def budget(K, q):
    n = K
    while P(n, K, q) < 0.95:
        n += 1
    return n

def allowances(KA, KB, q):
    best = None
    for total in range(KA + KB, 200):
        cands = []
        for nA in range(KA, total - KB + 1):
            nB = total - nA
            prod = P(nA, KA, q) * P(nB, KB, q)
            if prod >= 0.95:
                cands.append((abs(nA - nB), nA, nB, prod))
        if cands:
            cands.sort()
            _, nA, nB, prod = cands[0]
            return nA, nB, prod
    return None

for name, p in PROFILES:
    kA = ceil(EK_OBJ / min(p, max(32, EK_OBJ)))
    kB = ceil(CT_OBJ / min(p, max(32, CT_OBJ)))
    K = kA + kB
    row = [name, p, kA, kB, K]
    for loss in (0.2, 0.4):
        q = 1 - loss
        n = budget(K, q)
        nA, nB, prod = allowances(kA, kB, q)
        row += [f"{n} ({P(n,K,q):.4f}, {P(n-1,K,q):.4f})", f"{nA}+{nB}={nA+nB} ({prod:.4f})"]
    print(" | ".join(str(x) for x in row))

print("frozen Braid check:")
for name, KA, KB in (("Meshtastic", 7, 6), ("MeshCore", 9, 9), ("Reticulum", 6, 5)):
    for loss in (0.2, 0.4):
        q = 1 - loss
        nA, nB, prod = allowances(KA, KB, q)
        print(name, loss, budget(KA + KB, q), f"{nA}+{nB}", f"{prod:.4f}")
