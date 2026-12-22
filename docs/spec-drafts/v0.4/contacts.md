# Cairn wire specification v0.4, draft: contacts (Phase 2)

**Status: DRAFT, not frozen, not reviewed. AI-written (plan unit P2-ORACLE, 2026-11-30, speedrun); no human cryptographer has read it.** It is not part of the frozen specification `docs/spec/cairn-wire-v0.3.md`, which is not edited. It specifies what v0.3 §15.1 defers to Phase 2: device certificates and radio cards in use on air, revocation, the medium-term key, introductions, cold contact and small groups. The oracle `crates/cairn-contacts/tests/` reads the frame tables, labels, constants and failure rows of this file; a change here re-freezes that oracle. The symbolic model of §17.12 is `model/contacts_intro.pv` and `model/contacts_cold.pv`.

Section numbers are those the text would take in v0.4 (a new §17). "v0.3 line N" cites the frozen file, whose SHA-256 at the time of writing is `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`. "design:N" cites `reports/Quantum safe LoRa messaging.md` (SHA-256 `b399856d8923137b9b5dea00f43d34a8971a55f9de3207c3823cb5e569560685`). Every size below is copied from v0.3 §2 or §5, cited beside it, or is the sum of cited sizes. Nothing here changes a frozen key derivation, label, frame, failure row or vector. Every property is a statement for the model; none is reviewed. Choices this draft makes where the design is silent are marked **Decision (v0.4 contacts):** with one line of reasoning.

The notation is v0.3 §1 (line 11 onwards): `u32`, `u64` big-endian, `LP(x) = u32(len(x)) || x`, `Expand`, `AEAD-Seal`/`AEAD-Open` (AES-256-GCM-SIV), `Combine` (v0.3 §4.2), X-Wing unchanged (v0.3 §4.1). `N0` is the 12-byte all-zero nonce. `fp(card)` is v0.3 line 159. `0^32` is 32 zero bytes.

## Changes to v0.3 text and to other v0.4 drafts (each a ruling proposal for the owner)

- **§3 label registry.** The labels of §17.2 are added. None is a prefix of another label in the same use, and none equals or extends a v0.3 label or a label of `docs/spec-drafts/v0.4/internet-slice.md`.
- **§7.1 frame types (v0.3 line 490).** "All other type values are rejected (M-02)" becomes: "Types 0x21 to 0x28 are contact frames and are handed to §17 before any tag lookup; all other values are rejected (M-02)." A contact frame never reaches §7.4.
- **§7.8.1 application types (`capabilities.md`).** 0x03 is an introduction (§17.7.1) and 0x04 a group sender key (§17.9.2). Both are acted on as §17 says and never delivered to the user. `internet-slice.md` already takes 0x02.
- **§5 "Revocation" and §15.1 (v0.3 lines 177, 1100).** Replaced by §17.5.
- **§5, last bullet (v0.3 line 181).** The medium-term key is the separately signed object of §17.6.
- **§5 "Expiry and clocks" (v0.3 line 176).** Unchanged for pairing. For §17 the node takes a time from its platform (§17.3).

## §17.1 Constants

| Constant | Value | Source |
|---|---|---|
| Radio card | 1290 bytes | v0.3 line 157 |
| Device certificate | 6655 bytes | v0.3 line 172 |
| X-Wing encapsulation key, ciphertext, seed | 1216, 1120, 32 bytes | v0.3 lines 34, 36, 35 |
| Ed25519 public key, signature | 32, 64 bytes | v0.3 line 46 |
| ML-DSA-65 public key, signature | 1952, 3309 bytes | v0.3 line 47 |
| AEAD tag, nonce | 16, 12 bytes | v0.3 line 48 |
| Fingerprint, SHA-256 output | 32 bytes | v0.3 lines 49, 159 |
| Contact limit | 64 contacts | v0.3 line 62; here: entries of the contact table with a mark (§17.4), pending cold contacts not included |
| Pending cold contacts, each direction | 8 | Decision (v0.4 contacts): small, bounds memory and trial decryption per frame |
| Replay cache | 128 entries | Decision (v0.4 contacts): 16 times the pending cap; a flood evicts the oldest (§17.8.5) |
| Medium-term keys held | 2 (current and previous) | Decision (v0.4 contacts): the bounded overlap of a rotation |
| Medium-term key lifetime, at most | 604800 s (7 days) | Decision (v0.4 contacts): rotation bounds exposure of first messages (design:92) |
| Cold content | 1 to 1024 bytes | Decision (v0.4 contacts): bounds the first message (about 13 Meshtastic chunks at most) |
| Revocation records | 128 | Decision (v0.4 contacts): FIFO; §17.5 states what eviction loses |
| Group members | 2 to 16, the sender included | Decision (v0.4 contacts): removal costs about n^2 packets (design:108) |
| Group look-ahead window | 16 positions per sender | Decision (v0.4 contacts): as v0.3's look-ahead, bounded per sender |
| Group tag candidates per frame | 4 | v0.3 line 576 (`MAX_CANDIDATES`) |

### Frame and application types

| Value | Name | Where | Total |
|---|---|---|---|
| 0x21 | COLD_FIRST | on air | 2427 + content (§17.8.2) |
| 0x22 | COLD_REPLY | on air | 1137 + content (§17.8.3) |
| 0x23 | COLD_CONFIRM | on air | 17 (§17.8.4) |
| 0x24 | INTRO_H1 | on air | 1137 (§17.7.4) |
| 0x25 | INTRO_H2 | on air | 1137 (§17.7.4) |
| 0x26 | INTRO_H3 | on air | 17 (§17.7.4) |
| 0x27 | REVOKE | on air | 33 (§17.5) |
| 0x28 | GROUP | on air | 21 + content (§17.9.3) |
| app 0x03 | introduction | inside a paired session (§7.8.1) | 66 (§17.7.1) |
| app 0x04 | group sender key | inside a pairwise session (§7.8.1) | 91 + 32 n (§17.9.2; 59 + 32 n before proposed ruling P2S-2) |

Decision (v0.4 contacts): one type byte per frame, as v0.3 §7.1 tells control content apart; 0x21 to 0x28 are free in v0.3 (types 0x01 to 0x05, lines 494 to 498; pairing flights 0x11 to 0x14, lines 264 to 304) and in the internet slice (0x10 to 0x14 on its link).

## §17.2 Labels

| Label | Use | Purpose |
|---|---|---|
| `cairn/v1/mtk` | Signature domain | Medium-term key object (§17.6), Ed25519 and ML-DSA-65 |
| `cairn/v1/intro/early` | Combine label | Root of an introduced contact before its handshake ("introducer can read") |
| `cairn/v1/intro/h1` | Combine label | Key of the INTRO_H1 tag |
| `cairn/v1/intro/root` | Combine label | Root of an introduced contact after its handshake |
| `cairn/v1/intro/transcript` | SHA-256 domain | Handshake transcript hash |
| `cairn/v1/intro/confirm-i` | HKDF info | Key of the INTRO_H3 tag |
| `cairn/v1/intro/confirm-r` | HKDF info | Key of the INTRO_H2 tag |
| `cairn/v1/cold/first` | Combine label | Key of the COLD_FIRST ciphertext |
| `cairn/v1/cold/reply` | Combine label | Key of the COLD_REPLY ciphertext |
| `cairn/v1/cold/root` | Combine label | Root of a cold contact |
| `cairn/v1/cold/transcript` | SHA-256 domain | Cold handshake transcript hash |
| `cairn/v1/cold/replay` | SHA-256 domain | Replay cache entry |
| `cairn/v1/cold/confirm` | HKDF info | Key of the COLD_CONFIRM tag |
| `cairn/v1/group/msg` | HKDF info | Message key, nonce and tag of a group position |
| `cairn/v1/group/next` | HKDF info | Next group chain key |

`cairn/v1/revoke` (v0.3 §3) is reused unchanged for revocation (§17.5). A SHA-256 domain here is hashed as v0.3 §5 does: `SHA-256(label || data)`, the label without a length prefix.

## §17.3 Time

A node has no trustworthy clock (v0.3 line 176). §17 takes `now`, a u64 Unix time in seconds, from the platform: the time the phone last reported over the controller link, or a later one. Decision (v0.4 contacts): the node keeps the highest `now` it was given and uses it for every check; a lower value is ignored, so a rolled-back time cannot make an expired card valid again. Advancing the time erases every medium-term key whose `not_after <= now` (§17.6). A card or key is **current** when `now < not_after` (and, for a medium-term key, `not_before <= now`).

## §17.4 Contact table, marks and state

Each node keeps one contact table keyed by fingerprint. An entry has a **mark**:

| Mark | Meaning | Becomes |
|---|---|---|
| Paired | Paired in person (§6); registered from the pairing's peer card | stays |
| IntroducerCanRead(A) | Introduced by paired contact A; keys come from A's seed only | IntroducedBy(A) when the handshake completes |
| IntroducedBy(A) | Introduced by A; handshake against both static keys with A's seed mixed in completed | stays |
| ColdUnverified | Cold contact before its handshake completed on this side | ColdAuthenticated |
| ColdAuthenticated | Cold contact whose handshake completed; the user still compares the fingerprint out of band (design:92) | stays |

State per node: its own certificate and X-Wing static seed; the contact table (entries with a mark count toward the contact limit; pending cold contacts are held separately, at most 8 per direction); the held medium-term keys (at most 2) and one pending medium-term seed; the replay cache; the revocation records; the highest `now`; a flag "own device revoked". An entry is never replaced by a frame: a contact is removed only by revocation (§17.5) or by the user.

Every operation of §17 first checks the flag: once the own device is revoked every operation fails with CT-11. Every refused input changes no state (R9): no entry, mark, key, cache entry or position changes, and nothing is output. Every key below seals exactly one plaintext, so the fixed nonce `N0` is never used twice under one key.

An **Established** output hands the session layer `(peer, role, mark, th, root)`. Deriving a §7 session from `root` (as §6.3 derives one from RK0, with `th` as its transcript hash) is a later unit (P2-SESSION) and not part of this draft's oracle.

Proposed ruling P2S-3 (P2-SESSION run, 2026-12-22; AI-written, not adopted by the owner): `S_0 = Expand(root, "cairn/v1/session/classical-root", 32)` and `B_init = Expand(root, "cairn/v1/session/braid-init", 32)` as v0.3 §6.3; no handshake frame carries R's `X_0`, so `x_0 = Expand(root, "cairn/v1/contact/x0", 32)` on both sides, `X_0` its X25519 public key, held secret by R (the first ratchet step then adds nothing beyond `root`; later steps are fresh). Role I saves its session Paired and releases its confirmation frame (COLD_CONFIRM, INTRO_H3) only after that save, then its hello; R saves Pending on the confirmation and is promoted by I's first frame, as after a pairing. No session is made from an introduction's early root (fail closed: the introducer can compute it). Proposed ruling P2S-1: types 0x03 and 0x04 travel through a session as application messages only on a node configured with a contacts layer (`NodeConfig::contacts`, off by default; K-07 otherwise), never delivered to the user. Reversal: drop the label and the configuration flag.

## §17.4.1 Device certificates and radio cards

The frames are v0.3 §5, unchanged. A certificate presented to §17 is checked in this order, the first failure decides: length 6655, version and suite 0x01 (CT-01); identity fingerprint (CT-02); Ed25519 then ML-DSA-65 signature (CT-03); `issued_at < not_after` (CT-04); `now < not_after` (CT-05); `revocation_hash` not in the revocation records (CT-06). These are v0.3's P-01 to P-04 (line 174) followed by the two checks a node can now make. A radio card presented alone is checked: length 1290, version and suite 0x01 (CT-01); then the checks of the operation (§17.5 to §17.8), with expiry CT-05 and revocation CT-06.

At start the node checks its own certificate (CT-01 to CT-05) and that the X-Wing key generated from its seed equals the card's `xwing_ek` (CT-08).

**Registering a paired peer.** After a pairing, the peer's card is registered with mark Paired. Checks: CT-01; CT-05; CT-06; `fp` is the node's own (CT-07); already in the table or pending (CT-09); contact limit (CT-10).

## §17.5 Revocation

#### Frame: REVOKE

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x27 |
| preimage | 32 | The 32-byte preimage of a device's `revocation_hash` (v0.3 line 154) |

Total: 33

Anyone holding the preimage may send it; it needs no signature (design:55). Carriers re-broadcast it by store and forward. On receipt, in this order:

1. Length not 33 or type not 0x27: reject (RV-01).
2. `h = SHA-256("cairn/v1/revoke" || preimage)`.
3. `h` equals the own card's `revocation_hash`: erase every contact, pending contact, medium-term key and the replay cache, set "own device revoked"; outcome **OwnDevice**. From then on every operation fails with CT-11.
4. `h` is already in the revocation records: outcome **AlreadyRecorded**, no change.
5. `h` equals the `revocation_hash` of one or more cards the node holds (a contact, a pending cold contact or an introduced contact whose card is held): remove every such entry and its keys; remove every entry with mark IntroducerCanRead whose introducer is one of those fingerprints (its seed came from a revoked card); record `(h, fp)` for each; outcome **Removed(fp)** for one card, **RemovedSeveral(fp, ...)** for more, in table order. Decision (v0.4 contacts, S0-FIX C-B1, 2026-11-30): a card's `revocation_hash` is chosen by its holder (a cold card is unsigned, a certificate is signed only by its own identity), so a party can copy another device's public hash; removing every holder fails closed (the copier is removed with the revoked device), where removing only the first match left the revoked device trusted. Refusing a duplicate hash when a card is added was not chosen: it would let an unauthenticated cold sender block pairing with a device of its choice.
6. Otherwise record `(h)`; outcome **Recorded**.

A record makes later checks fail: a card whose `revocation_hash` is recorded (CT-06), and an introduction naming a recorded fingerprint (IN-04). The records are a FIFO of 128; a flood of random preimages evicts real ones, after which only expiry cuts the device off. Decision (v0.4 contacts): expiry does most of the work (design:55); eviction is stated, not prevented.

## §17.6 Medium-term key

The medium-term key is an X-Wing key pair used only as the target of cold contacts. It rotates and is signed by the identity separately from the card, so rotation does not change the fingerprint (v0.3 line 181).

#### Frame: medium-term key object

| Field | Bytes | Description |
|---|---|---|
| version | 1 | 0x01 |
| suite | 1 | 0x01 |
| device_fp | 32 | Fingerprint of the card of the device holding the key |
| serial | 4 | u32, 1 or more, higher at every rotation |
| not_before | 8 | u64 Unix time |
| not_after | 8 | u64 Unix time |
| xwing_ek | 1216 | X-Wing encapsulation key (v0.3 line 34) |
| ed25519_pk | 32 | Identity Ed25519 public key |
| mldsa65_pk | 1952 | Identity ML-DSA-65 public key |
| sig_ed25519 | 64 | Ed25519 signature over M |
| sig_mldsa65 | 3309 | ML-DSA-65 signature over M, empty context string |

Total: 6627

`M = "cairn/v1/mtk" || object[0 .. 3254]`, every field before `sig_ed25519`. Ed25519 is verified strictly, as `cairn-primitives` verifies certificates.

**Checks against a card** (the holder's own card when installing, the recipient's card when sending), in this order: length 6627, version and suite 0x01 (MK-01); `device_fp = fp(card)` (MK-02); `SHA-256("cairn/v1/fp/identity" || 0x01 || 0x01 || ed25519_pk || mldsa65_pk)` equals the card's `identity_fp` (MK-03); Ed25519 then ML-DSA-65 over M (MK-04); `not_before < not_after` and `not_after - not_before <= 604800` (MK-05); `not_before <= now < not_after` (MK-06); `xwing_ek` differs from the card's static `xwing_ek` (MK-09).

**Rotation on the holder.**

1. The node draws 32 bytes from its entropy source as an X-Wing seed and keeps it as the one pending seed (a second draw replaces it). It sends `XWing.GenerateKeyPair` of that seed's encapsulation key to its phone, which builds and signs the object.
2. Install: the checks above against the own card (MK-01 to MK-06, MK-09), then: no pending seed, or `xwing_ek` differs from the pending seed's key (MK-07); `serial` not above the newest held serial (MK-08). On success the key becomes current, the previous current key is kept as the previous key, any older key is erased with its replay cache entries, and the pending seed is cleared.
3. A held key is erased with its replay cache entries as soon as `now >= not_after` (§17.3).

So at most two keys are held, the overlap of a rotation lasts at most until the previous key's `not_after`, and a first message sealed to a key is refused after that key is erased.

## §17.7 Introduction

Alice is paired with Bob and with Carol (both Paired in her table). Decision (v0.4 contacts): only Paired contacts introduce and are introduced, so an introduction is one hop from an in-person pairing.

### §17.7.1 Introduction message

Alice draws a fresh 32-byte seed and sends each of Bob and Carol, inside her paired session with them, one application message:

#### Frame: introduction (application message)

| Field | Bytes | Description |
|---|---|---|
| app_type | 1 | 0x03 |
| version | 1 | 0x01 |
| peer_fp | 32 | The fingerprint of the other introduced device |
| seed | 32 | The fresh seed, the same in both messages |

Total: 66

Introducer checks (Alice): both peers are Paired contacts (IN-10); they differ (IN-03); the entropy draw succeeds (CT-12). Alice keeps nothing.

**Receiver checks**, in this order, `from` being the paired session the message arrived on:

1. Length not 66, app_type not 0x03, or version not 0x01: IN-01.
2. `from` is not a contact with mark Paired: IN-02 (an introduction from an introduced or cold contact, or from no contact, is forged for this purpose).
3. `peer_fp` is the node's own fingerprint or `from`: IN-03.
4. `peer_fp` is in the revocation records: IN-04.
5. `peer_fp` is in the table or pending: CT-09.
6. Contact limit: CT-10.

On success the entry `peer_fp` gets mark IntroducerCanRead(from) and an **Established** output with the early root and `th = 0^32`.

### §17.7.2 Roles and early root

The device whose fingerprint is lower, compared as unsigned bytes from the first, is **I**; the other is **R**. Decision (v0.4 contacts): a fixed rule avoids two simultaneous handshakes; only I starts.

```
early_root = Combine("cairn/v1/intro/early", 0x01, fp_I, fp_R, 0^32, ctx = from,
                     [("seed", seed, "", "")])
```

Both sides compute the same value. Alice can compute it too: the mark says so.

### §17.7.3 Cards

Each side obtains the other's radio card by any route. Checks, in this order: the entry `peer` exists with mark IntroducerCanRead and holds no card (IN-05); CT-01; `fp(card) = peer` (IN-06); CT-05; CT-06; the card's `xwing_ek` is not the node's own (IN-07). I then draws X-Wing encapsulation randomness (CT-12 on failure, nothing stored), stores the card and sends INTRO_H1. R stores the card and waits for INTRO_H1.

### §17.7.4 Handshake

```
(ct_R, ss_R) = XWing.Encapsulate(ek_R)                 (by I; ek_R from R's card)
k_h1  = Combine("cairn/v1/intro/h1", 0x01, fp_I, fp_R, 0^32, ctx = introducer_fp,
                [("seed", seed, "", ""), ("xwing-r", ss_R, ct_R, ek_R)])
H1    = 0x24 || ct_R || AEAD-Seal(k_h1, N0, 0x24 || ct_R, "")
(ct_I, ss_I) = XWing.Encapsulate(ek_I)                 (by R; ek_I from I's card)
th    = SHA-256("cairn/v1/intro/transcript" || LP(H1) || LP(0x25 || ct_I))
root  = Combine("cairn/v1/intro/root", 0x01, fp_I, fp_R, th, ctx = introducer_fp,
                [("seed", seed, "", ""), ("xwing-r", ss_R, ct_R, ek_R),
                 ("xwing-i", ss_I, ct_I, ek_I)])
k_ci  = Expand(root, "cairn/v1/intro/confirm-i", 32)
k_cr  = Expand(root, "cairn/v1/intro/confirm-r", 32)
H2    = 0x25 || ct_I || AEAD-Seal(k_cr, N0, th, "")
H3    = 0x26 || AEAD-Seal(k_ci, N0, th, "")
```

#### Frame: INTRO_H1

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x24 |
| ct_R | 1120 | X-Wing ciphertext to R's static key (v0.3 line 36) |
| tag | 16 | AEAD tag over the empty plaintext |

Total: 1137

#### Frame: INTRO_H2

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x25 |
| ct_I | 1120 | X-Wing ciphertext to I's static key |
| tag | 16 | AEAD tag over the empty plaintext, AAD th |

Total: 1137

#### Frame: INTRO_H3

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x26 |
| tag | 16 | AEAD tag over the empty plaintext, AAD th |

Total: 17

**Receipt**, in this order. A frame of type 0x24 or 0x25 whose length is not 1137, of type 0x26 whose length is not 17, or of another type: IN-08.

- **H1, at R.** `ss_R = XWing.Decapsulate(own static, ct_R)`. Try each entry waiting for H1 (it holds I's card, this side is R) in table order; the first whose `k_h1` opens the tag is the match. None: IN-09. R draws encapsulation randomness (CT-12, nothing changed), computes `th`, `root`, sends H2 and waits for H3 holding `root` and `th`. The mark stays IntroducerCanRead.
- **H2, at I.** `ss_I = XWing.Decapsulate(own static, ct_I)`. Try each entry waiting for H2: compute `th` from its stored H1, `root`, and open the tag under `k_cr`. None: IN-09. On success the mark becomes IntroducedBy(introducer), an **Established** output with `root`, `th`, role I, and I sends H3.
- **H3, at R.** Try each entry waiting for H3 with its `k_ci` and `th`. None: IN-09. On success the mark becomes IntroducedBy(introducer) and an **Established** output with `root`, `th`, role R.

I may resend the same H1 until H2 arrives; an H1 or H2 that matches no waiting entry (a replay after the step) is IN-09. R accepts one H1 per entry: once a valid H1 moved it to waiting for H3, a later H1 is IN-09, so whoever holds the seed and sends H1 first can block the handshake (stated; the introducer could equally withhold the introduction), never complete it. Alice holds the seed and can make a valid H1, but R's H2 encapsulates to I's static key, so she cannot produce H3, and R's mark never changes on her H1 alone.

## §17.8 Cold contact

Ann holds Ben's card and his current medium-term key object, obtained by any route, and no other relation with him.

### §17.8.1 Sender checks (Ann)

Content length 1 to 1024 (CC-01); Ben's card: CT-01, CT-05, CT-06, CT-07 (own), CT-09 (already a contact or pending in either direction); the medium-term key object against Ben's card: MK-01 to MK-06 and MK-09; the entropy draw (CT-12). If 8 outgoing cold contacts are pending, the oldest is discarded. Ann keeps `(card, serial, ss1, ct1, mtk_ek, COLD_FIRST)` as a pending outgoing contact with mark ColdUnverified.

### §17.8.2 First message

```
(ct1, ss1) = XWing.Encapsulate(mtk_ek)
k1   = Combine("cairn/v1/cold/first", 0x01, 0^32, fp_B, 0^32, ctx = u32(serial),
               [("xwing-mtk", ss1, ct1, mtk_ek)])
COLD_FIRST = 0x21 || ct1 || AEAD-Seal(k1, N0, 0x21 || ct1, card_A || content)
```

#### Frame: COLD_FIRST

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x21 |
| ct1 | 1120 | X-Wing ciphertext to the recipient's medium-term key (ML-KEM-768 then an ephemeral X25519 key; v0.3 line 36) |
| sealed | 1290 + len + 16 | AEAD of the sender's radio card (1290) followed by the content (1 to 1024 bytes) |

Total: 2427 + len (2428 to 3451)

The sender is unknown to the recipient before decryption, so `fp_I` is `0^32` in `k1`. The frame carries no key identifier: the recipient tries its held keys.

**Receipt (Ben)**, in this order:

1. Length below 2428 or above 3451, or type not 0x21: CC-01.
2. `SHA-256("cairn/v1/cold/replay" || ct1)` is in the replay cache: CC-02.
3. For each held medium-term key, current first: `ss1 = XWing.Decapsulate(mtk, ct1)`, `k1` with that key's serial, AEAD-Open. None opens (or no key is held): CC-03.
4. The first 1290 plaintext bytes are a card: version or suite not 0x01: CC-04.
5. Card expired: CT-05. Revoked: CT-06. Its fingerprint is Ben's own: CT-07.
6. The fingerprint is in the table, or is a pending outgoing contact, or a pending incoming contact that Ben already replied to: CT-09.
7. Accept: add the replay entry (the oldest of 128 is evicted, §17.8.5); a pending incoming contact from the same fingerprint that has no reply yet is replaced (both are unverified); otherwise, if 8 are pending, the oldest is discarded. Output the content with the sender's fingerprint, mark ColdUnverified.

### §17.8.3 Reply

Ben's user replies. Check: a pending incoming contact from that fingerprint without a reply yet (CC-06); content 1 to 1024 (CC-01); entropy (CT-12).

```
(ct2, ss2) = XWing.Encapsulate(ek_A)                    (ek_A: xwing_ek of Ann's card)
th   = SHA-256("cairn/v1/cold/transcript" || LP(COLD_FIRST) || LP(0x22 || ct2))
comp = [("xwing-mtk", ss1, ct1, mtk_ek), ("xwing-static", ss2, ct2, ek_A)]
k2   = Combine("cairn/v1/cold/reply", 0x01, fp_A, fp_B, th, ctx = u32(serial), comp)
root = Combine("cairn/v1/cold/root",  0x01, fp_A, fp_B, th, ctx = u32(serial), comp)
COLD_REPLY = 0x22 || ct2 || AEAD-Seal(k2, N0, 0x22 || ct2, content)
```

#### Frame: COLD_REPLY

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x22 |
| ct2 | 1120 | X-Wing ciphertext to the sender's static key |
| sealed | len + 16 | AEAD of the reply content (1 to 1024 bytes) |

Total: 1137 + len (1138 to 2161)

Ben keeps `root` and `th` and waits for COLD_CONFIRM; the mark stays ColdUnverified.

**Receipt (Ann)**: length below 1138 or above 2161, or type not 0x22: CC-01. `ss2 = XWing.Decapsulate(own static, ct2)`; try each pending outgoing contact, oldest first, with its stored COLD_FIRST: compute `th`, `k2`, open. None: CC-07. Contact limit: CT-10 (the pending entry is kept). On success the pending entry becomes a contact with mark ColdAuthenticated, the reply content is output, an **Established** output with `root`, `th`, role I, and Ann sends COLD_CONFIRM.

### §17.8.4 Confirmation

```
k3 = Expand(root, "cairn/v1/cold/confirm", 32)
COLD_CONFIRM = 0x23 || AEAD-Seal(k3, N0, th, "")
```

#### Frame: COLD_CONFIRM

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x23 |
| tag | 16 | AEAD tag over the empty plaintext, AAD th |

Total: 17

**Receipt (Ben)**: length not 17 or type not 0x23: CC-01. Try each pending incoming contact that was replied to; none opens: CC-07. Contact limit: CT-10. On success the mark becomes ColdAuthenticated and an **Established** output with `root`, `th`, role R.

### §17.8.5 Replay cache and its stated outcome

An entry is added only when a COLD_FIRST was accepted (step 7), never for a refused frame. An entry is removed when the 128-entry FIFO evicts it or when the medium-term key that opened it is erased. A COLD_FIRST replayed:

- while its entry is held: CC-02;
- after its entry was evicted, while the key that opens it is held: it is accepted again as a new unverified first message and its content is output again, **unless** the sender is by then a contact or a pending incoming contact that Ben replied to (CT-09). This is the design's limit "replayable until the reply" (design:92), bounded by the cache;
- after that key is erased (rotation past the overlap, or `now >= not_after`): CC-03.

### §17.8.6 Stated limits of cold contact

These hold by design and are the expected-false queries of §17.12:

1. The first message does not authenticate its sender. Anyone can put any card in it; it stays ColdUnverified until COLD_CONFIRM, which needs the sender's static secret.
2. The first message is replayable until the reply, within the bounds of §17.8.5.
3. Whoever captures the recipient's medium-term secret before it is erased reads every first message sent to that key, and can answer as the recipient (key-compromise impersonation of the recipient toward the sender).
4. The handshake has no forward secrecy against later capture of both the medium-term secret (while held) and the sender's static secret; the session's ratchets provide it after the handshake.

Unlike design:92, sender authentication after the handshake is not classical-only: COLD_CONFIRM proves the X-Wing static secret, hybrid. Decision (v0.4 contacts): the KEM-only handshake follows D4 (no signatures on air) and needs no X25519 static secret outside X-Wing.

## §17.9 Groups

Sender keys, minimal (design:108). One member, the **admin** (the creator), alone changes membership; membership only shrinks (a new member means a new group). Every member has one sending chain per epoch. Any member can forge a message as another member; there is no healing inside a group. Decision (v0.4 contacts): one admin keeps one view of membership without a consensus protocol.

### §17.9.1 Chain

```
E          = Expand(ck_n, "cairn/v1/group/msg", 48)
mk_n       = E[0..32], nonce_n = E[32..44], tag_n = E[44..48]
ck_(n + 1) = Expand(ck_n, "cairn/v1/group/next", 32)
```

`ck_0` is 32 bytes from the entropy source, drawn at group creation, at join and at every epoch change. A position is used once: the sender erases `ck_n` when it seals position n, the receiver when it opens it.

### §17.9.2 Sender key distribution

Sent inside the pairwise session with each other member, as an application message:

#### Frame: group sender key (application message)

| Field | Bytes | Description |
|---|---|---|
| app_type | 1 | 0x04 |
| version | 1 | 0x01 |
| group_id | 16 | Drawn by the admin at creation |
| epoch | 4 | u32, 1 at creation, plus 1 at every removal |
| n | 1 | Number of members, 2 to 16 |
| members | 32 n | Fingerprints, strictly ascending, the sender and the recipient included |
| chain_key | 32 | The sender's chain key at position `start` |
| start | 4 | u32, the sender's next position |
| admin | 32 | Fingerprint of the group's admin, one of `members` (proposed ruling P2S-2, review C-M1) |

Total: 91 + 32 n

Proposed ruling P2S-2 (P2-SESSION run, 2026-12-22; AI-written, not adopted by the owner): the distribution names the admin. Before it, a joining member took the sender of the first distribution it received as the admin, so a member's own redistribution that reached a third member before the admin's made that member the admin there; removing that member then did not re-key the third member, which refused the admin's next epoch (GR-05). Reversal: drop the field and the checks it adds below.

**Receipt**, `from` being the pairwise session's peer, in this order:

1. Length below 155, `(length - 91)` not a multiple of 32, app_type not 0x04, version not 0x01, `n` not `(length - 91) / 32`, or epoch 0: GR-01.
2. `group_id` differs from the group's: GR-11 (not checked at join).
3. `n` outside 2 to 16, or members not strictly ascending: GR-03.
4. `from` or the receiver not in the members, or `from` is the receiver: GR-02.
5. Epoch below the current: GR-04.
6. A member not in the receiver's current members: GR-03 (not checked at join).
6a. (P2S-2) `admin` differs from the group's admin: GR-06 (not checked at join).
7. Epoch above the current and `from` is not the admin: GR-05. From the admin: the receiver erases every chain, adopts the epoch and members, draws a new own chain (CT-12 on failure, nothing changed), stores the admin's chain, and must send its own distribution to every other member (**Rekeyed**).
8. Same epoch: members differ from the current: GR-06. A distribution from `from` for this epoch was already accepted: byte-identical is **Duplicate** (no change), otherwise GR-06. Else store the chain (**SenderKey**).

**Join.** A member that holds no state for the group joins from the first distribution it receives, from any member: checks 1, 3 and 4 (epoch 0 is GR-01); then (P2S-2) `admin` not among the members: GR-03; `admin` is the receiver: GR-02. The group's admin is the one the distribution names, not its sender. It draws its own chain and must distribute it.

**Removal.** Only the admin (GR-07); the removed device is a member other than the admin (GR-02); at least 2 members remain (GR-03). The admin erases every chain, increments the epoch, draws a new own chain and distributes it to every remaining member. Each remaining member re-keys on receipt (step 7). The removed device receives nothing of the new epoch. Cost: about n x (n - 1) pairwise messages. Until a member has received the admin's new distribution it still sends under the old epoch, which the removed device can read: stated, not prevented.

`distribution_for(m)` is refused for a fingerprint that is not another current member (GR-02).

### §17.9.3 Group message

#### Frame: GROUP

| Field | Bytes | Description |
|---|---|---|
| type | 1 | 0x28 |
| tag | 4 | `tag_n` of the sender's position |
| ciphertext | len | AEAD-Seal(mk_n, nonce_n, AAD, content); content at least 1 byte |
| aead_tag | 16 | |

Total: 21 + len

`AAD = 0x28 || tag || group_id || u32(epoch) || sender_fp`.

Sending: content empty (GR-01); position at 2^32 - 1 (GR-09). Receipt: length below 22 or type not 0x28: GR-01. For every other member's chain of the current epoch, the positions `next` to `next + 15` whose tag equals the frame's are candidates, at most 4 in member order then position order; AEAD-Open each. None opens: GR-08, every chain unchanged. On success the sender's chain moves to the position after the one opened (skipped positions are lost; a late frame below `next` is GR-08), and the content and sender are output. A replayed frame finds no position (GR-08): nothing is delivered twice.

## §17.10 Failure table

Every row rejects, delivers nothing and changes nothing except where it says so (R9). "Show" is left to the user interface.

| ID | Where | Condition |
|---|---|---|
| CT-01 | §17.4.1 | Card or certificate of the wrong length, version or suite |
| CT-02 | §17.4.1 | Certificate identity fingerprint mismatch |
| CT-03 | §17.4.1 | Certificate signature fails (either) |
| CT-04 | §17.4.1 | `issued_at >= not_after` |
| CT-05 | §17.3 | Card or certificate expired at `now` |
| CT-06 | §17.5 | Card's revocation hash is recorded |
| CT-07 | §17.4.1, §17.8 | The card is the node's own |
| CT-08 | §17.4.1 | Own seed does not give the certificate's `xwing_ek` |
| CT-09 | §17.4.1, §17.7, §17.8 | Fingerprint already in the table or pending |
| CT-10 | §17.4 | Contact limit reached |
| CT-11 | §17.4 | Own device revoked |
| CT-12 | all | Entropy source failed; nothing changed |
| RV-01 | §17.5 | REVOKE of the wrong length or type |
| MK-01 | §17.6 | Object of the wrong length, version or suite |
| MK-02 | §17.6 | `device_fp` is not the card's fingerprint |
| MK-03 | §17.6 | Identity keys do not match the card's `identity_fp` |
| MK-04 | §17.6 | Either signature fails |
| MK-05 | §17.6 | `not_before >= not_after` or lifetime above 604800 s |
| MK-06 | §17.6 | Not current at `now` |
| MK-07 | §17.6 | No pending seed, or the key is not the pending seed's |
| MK-08 | §17.6 | Serial not above the newest held |
| MK-09 | §17.6 | Medium-term key equals the card's static key |
| IN-01 | §17.7.1 | Introduction message malformed |
| IN-02 | §17.7.1 | Introduction not from a Paired contact |
| IN-03 | §17.7.1 | Peer is the receiver or the introducer, or introducer asked to introduce a device to itself |
| IN-04 | §17.7.1 | Peer fingerprint revoked |
| IN-05 | §17.7.3 | Card for no introduced entry, or the entry already holds a card |
| IN-06 | §17.7.3 | Card fingerprint differs from the introduced fingerprint |
| IN-07 | §17.7.3 | Card carries the receiver's own static key |
| IN-08 | §17.7.4 | Handshake frame of the wrong length or type |
| IN-09 | §17.7.4 | Handshake frame opens under no waiting entry |
| IN-10 | §17.7.1 | Introducer: a peer is not a Paired contact |
| CC-01 | §17.8 | Cold frame of the wrong length or type, or content length out of range |
| CC-02 | §17.8.5 | COLD_FIRST in the replay cache |
| CC-03 | §17.8.2 | No held medium-term key opens the COLD_FIRST |
| CC-04 | §17.8.2 | Card inside the COLD_FIRST has the wrong version or suite |
| CC-06 | §17.8.3 | Reply to no pending, unreplied incoming contact |
| CC-07 | §17.8.3, §17.8.4 | COLD_REPLY or COLD_CONFIRM opens under no pending entry |
| GR-01 | §17.9 | Distribution or GROUP frame malformed, or empty content |
| GR-02 | §17.9 | Sender or receiver not a member, or member argument invalid |
| GR-03 | §17.9 | Member count or order invalid, or a member not in the current group |
| GR-04 | §17.9.2 | Epoch below the current |
| GR-05 | §17.9.2 | Epoch above the current from a non-admin |
| GR-06 | §17.9.2 | Conflicting distribution in the current epoch |
| GR-07 | §17.9.2 | Removal by a non-admin |
| GR-08 | §17.9.3 | GROUP frame opens under no chain position |
| GR-09 | §17.9.3 | Sender chain exhausted |
| GR-11 | §17.9.2 | Distribution for another group |

(CC-05 and GR-10 are not used.)

## §17.11 Sizes on air

| Item | Bytes | Meshtastic chunks (206-byte payload, design:112) |
|---|---|---|
| Introduction (inside a session) | 66 + 21 | 1 |
| REVOKE | 33 | 1 |
| INTRO_H1, INTRO_H2 | 1137 each | 6 each |
| INTRO_H3, COLD_CONFIRM | 17 | 1 |
| COLD_FIRST | 2427 + content | 12 or more |
| COLD_REPLY | 1137 + content | 6 or more |
| GROUP | 21 + content | 1 |
| Group sender key (16 members, inside a session) | 603 + 21 (P2S-2; 571 + 21 before) | 4 (3 before) |

COLD_FIRST is larger than design:124 assumed (about 9 chunks), because it carries the whole sender card (1290 bytes) rather than a fingerprint and key. Chunking of these frames (v0.3 §11) is the carrier layer's and outside this draft.

## §17.12 Properties for the model

`model/contacts_intro.pv` and `model/contacts_cold.pv` model X-Wing as one sound KEM, Combine and Expand as hash functions, AEAD as symbolic encryption, and the attacker as Dolev-Yao with unboundedly many sessions. The replay cache, time, rotation and groups are outside the model.

| ID | Expected | Statement |
|---|---|---|
| IN1 | true | The root an honest I and R derive in an introduction by an honest introducer is secret, even though the attacker learns the seed (the introducer is later compromised) |
| IN2 | true | Injective agreement on (fp_I, fp_R, root) both ways: an I that completes with honest R had R run with it, and an R that completes with honest I had I complete with it |
| IN3 | false | Stated limit: the early root is not secret from whoever knows the seed ("introducer can read") |
| CC1 | true | The root of a cold contact between honest Ann and honest Ben (Ben's medium-term key not captured) is secret |
| CC2 | true | Injective agreement on (fp_A, fp_B, root): Ann's completion had Ben's reply; Ben's completion (after COLD_CONFIRM) had Ann's |
| CC3 | true | The content of Ann's first message to Ben is secret while Ben's medium-term key is not captured |
| CC4 | false | Stated limit: Ben's receipt of a first message claiming Ann's card does not imply Ann sent it |
| CC5 | false | Stated limit: the first message is not injectively agreed (replayable; the cache is outside the model) |
| CC6 | false | Stated limit: with the medium-term secret captured, first-message content is not secret |
| CC7 | false | Stated limit: with the medium-term secret captured, Ann can complete with "Ben" without Ben |
| X_reach_intro, X_reach_cold | false | Sanity: the honest completions are reachable |

## §17.13 Not specified here

The session derived from `root` (P2-SESSION); chunking of contact frames; certified device lists (v0.3 §15.1); signed broadcast; state-loss recovery on air; persistence of §17 state through the §8 store (the state is held in RAM by the oracle's API; a later unit stores it); priority between simultaneous cold contacts in both directions (the second is CT-09); retirement date of any classical-only component (none remains after COLD_CONFIRM).
