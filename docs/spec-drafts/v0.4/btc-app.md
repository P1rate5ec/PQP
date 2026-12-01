# Cairn wire specification v0.4, draft: application type 0x03, the btc application

**Status: DRAFT, AI-written, unreviewed.** No human and no reviewing session has read this text. Written on 2026-11-30 for unit B0-U0 of `docs/superpowers/plans/2026-11-30-offline-bitcoin.md` (sections 3.2 to 3.5 and 3.7 of that plan are the source of every rule here). It is not part of the frozen specification `docs/spec/cairn-wire-v0.3.md` (SHA-256 `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`), which is not edited, nor of `docs/spec-drafts/v0.4/capabilities.md` (SHA-256 `a3df2a69cecc04a9c2d4373086245efdb844106c2773733e425308d7985cde73`), which is not edited because the C8 oracle reads it. It follows the pattern of `docs/spec-drafts/v0.4/internet-slice.md` §1.1 and §1.2 (type 0x02, feature bit 0) and should share that draft's core change.

**Regtest only. Nothing here spends, moves or claims anything.** Bitcoin's signatures are not post-quantum; this draft does not change that (plan section 2, "What post-quantum does and does not buy here"). No sentence here is a security claim. Policy values (caps, network bytes, outcome codes) are "Decision (v0.4 draft)" and reversible; none is a cryptographic parameter. Bitcoin sizes (80-byte headers, 32-byte hashes, `MAX_MONEY`) are copied from the sources listed in `crates/cairn-btc/README.md`, not from memory.

"C8 §7.8.x" cites `capabilities.md`; "S1 §n" cites `internet-slice.md`.

## 1. Changes to the core (proposed; no core code exists for them)

### 1.1 Application type 0x03, btc application (amends C8 §7.8.1)

| Value | Name | Content | Receiver |
|---|---|---|---|
| 0x03 | btc application | A ferry body (`cairn-wallet-link::ferry`) carrying one message of section 2 | If this side's own capability statement has feature bit 1 set (§1.2): output it to the application as `App { peer, app_type: 0x03, content }` after the §7.4 step 7 commit; never delivered to the user as a message. Otherwise K-07, exactly as C8 says today |

The core checks only that the content is at least 1 byte (row K-13); it does not parse it. The radio node does not parse type 0x03 content and holds no bitcoin key, descriptor or extended public key (plan, engineering decision 5).

**Sending.** `send_app(peer, 0x03, content)` seals `0x03 || content` through the §9.2 SEND row, as S1 §1.1's `send_control` does for 0x02; one generic `send_app` serves both. Before any state changes it refuses:

- K-12 (new) when the peer's accepted statement has feature bit 1 clear, or this side's own statement has it clear;
- `BodyTooLong` when `1 + len(content)` exceeds B (C8 §7.8.4).

Like 0x02, it is not held behind the exchange gate K-09 (C8 gates user messages only), and a valid 0x03 body in DATA_RK reaches the §9 rows as a valid statement does.

**New rows, for C8 §7.8.6** (siblings of S1's K-10 and K-11):

| ID | Where | Condition | Action | State change |
|---|---|---|---|---|
| K-12 | §1.1 | Sender: `send_app(peer, 0x03, _)` while either side's feature bit 1 is clear | Refuse the send | None |
| K-13 | §1.1 | Authentic application message of type 0x03 with empty content, own feature bit 1 set | Drop, count, show; the body reaches no §9 row | Entry erased |

### 1.2 Feature bit 1 of the capability statement (amends C8 §7.8.2)

| Bit | Name | Meaning |
|---|---|---|
| 1 (value 0x0002) | btc_app | This side accepts application type 0x03 (§1.1) |

Set exactly when the node is configured with the btc application. Turning it on or off is a change of a capability field (C8 "Change": generation + 1, owed). An older build ignores the bit, never sends 0x03 and refuses a received 0x03 as K-07, loudly.

### 1.3 Why a new type rather than user messages (type 0x00)

A build without the btc application would otherwise show ferry pieces to its user as text, and C8 K5 already names a wallet-link ferry piece as a body that can be misread as a statement. Until the core change lands (plan unit B1-U1, after the Stage 0 exit gate), host tests carry the ferry on user messages, marked as the parked path.

## 2. Messages (the ferry's payload)

Integers are big-endian (v0.3 §1). Every message starts with the same 11 bytes:

| Field | Bytes | Value |
|---|---|---|
| version | 1 | 0x01. Any other value: refused |
| kind | 1 | 0x01 to 0x08 (below). Any other value: refused |
| network | 1 | §2.1. Any value not accepted by this build: refused |
| id | 8 | u64 request id, chosen by the side that starts the exchange; echoed in replies |

A message is refused, whole, when it is shorter than its kind's fields, when any byte follows its last field, when a length or count is above its cap, or when a field is out of its range. A refusal delivers nothing and never panics (R9).

### 2.1 Network byte

| Value | Network | B0 to B2 builds |
|---|---|---|
| 0x00 | Bitcoin mainnet (reserved so it can be named and refused) | Refused. No build accepts it without the owner's decision O-B2 |
| 0x01 | Bitcoin regtest | Accepted |
| 0x02 | Liquid (Elements) regtest | Accepted by the codec; refused by the B0 gateway, which serves Bitcoin regtest only |
| 0x03 to 0xFF | Unassigned (a public test network needs the owner's decision O-B3) | Refused |

Decision (v0.4 draft). Mainnet chain parameters are absent from the code; a gateway refuses to start unless its node reports chain `regtest` and the regtest genesis hash (plan section 3.7).

### 2.2 Kinds

`tx` is a serialized transaction (BIP-144 serialization). Its cap is 4,000 bytes for network 0x01 and 16,000 bytes for 0x02 (Decision (v0.4 draft): above the largest object of plan section 3.6, below the ferry's 32 KiB message bound).

| Kind | Name | Direction | Fields after the 11-byte header | Total |
|---|---|---|---|---|
| 0x01 | PayRequest | payee to payer | `script_len` u8 = 22; `script` 22 bytes, P2WPKH only (`0x00 0x14` then 20 bytes); `amount` u64, 1 to `MAX_MONEY` satoshis; `min_feerate` u32, sat/kvB; `expiry` u32, the payee's clock; `label_len` u8, 0 to 32; `label`, UTF-8 | 51 + label_len (51 to 83) |
| 0x02 | PayOffer | payer to payee | `tx_len` u16, 1 to cap; `tx`; `spent_count` u8, 1 to 64; per spent output, in input order: `amount` u64, 0 to `MAX_MONEY`, `script_len` u8 = 22 or 34, `script` (the output the input spends, as the payer states it; the payee checks every signature against it, and a funding proof must match it exactly) | 14 + tx_len + Σ(9 + script_len) |
| 0x03 | PayAck | either | `outcome` u8: 0x00 accepted, 0x01 underpaid, 0x02 wrong script, 0x03 feerate too low, 0x04 expired, 0x05 malformed, 0x06 busy | 12 |
| 0x04 | RelayRequest | anyone to gateway | `tx_len` u16, 1 to cap; `tx` | 13 + tx_len |
| 0x05 | RelayReport | gateway | `txid` 32; `outcome` u8: 0x00 accepted, 0x01 already known, 0x02 conflict, 0x03 refused invalid, 0x04 refused feerate, 0x05 refused rate limited, 0x06 refused network; `mempool_min_feerate` u32 sat/kvB; `tip_height` u32; `tip_hash` 32 | 84 |
| 0x06 | ProofRequest | to gateway or satellite node | `target` u8: 0x01 txid, 0x02 outpoint; `txid` 32; `vout` u32 (0 when target is 0x01); `best_height` u32; `best_hash` 32 | 84 |
| 0x07 | ProofReply | gateway or satellite node | `outcome` u8: 0x01 included, 0x02 pending, 0x03 unknown, 0x04 conflict; `header_count` u8, 0 to 16; `start_height` u32 (height of the first header; 0 when none); headers, 80 bytes each; `block_height` u32; `branch_len` u8, 0 to 20; branch, 32 bytes each (leaf level first); `position` u32, below 2^branch_len; `tx_len` u16, 0 to cap; `tx` | 28 + 80 × header_count + 32 × branch_len + tx_len |
| 0x08 | Headers | gateway or satellite node | `start_height` u32; `count` u8, 1 to 16; headers, 80 bytes each | 16 + 80 × count |

**ProofReply consistency (refused otherwise).** Included: `tx_len` ≥ 1 and `block_height` ≥ 1. Pending and unknown: every later field zero or empty. Conflict: `tx_len` ≥ 1 (the conflicting transaction); `block_height` 0 means it is not in a block, and then `branch_len` and `header_count` are 0. When `header_count` is 0, `start_height` is 0. When `branch_len` is 0, `position` is 0.

Caps (16 headers, 20 branch levels) are Decision (v0.4 draft): 20 levels cover more than 2^20 transactions in a block.

**Offer finality (Stage 0 review B-M1; Decision (v0.4 draft)).** A payee refuses an offered transaction that nodes would refuse as non-final in its next block, before it is shown at all: (a) a BIP-68 relative lock time is enabled (transaction version 2 or more, as unsigned, and any input's sequence has bit 31, `SEQUENCE_LOCKTIME_DISABLE_FLAG`, clear), whatever its value; (b) the lock time is not 0, not every input's sequence is `SEQUENCE_FINAL` (0xffffffff), and either the lock time is a time (at or above `LOCKTIME_THRESHOLD`, 500,000,000) or a height above the payee's best checked header. A time lock is refused outright because an offline payee has no median time past. Constants and the rule are copied from Bitcoin Core `IsFinalTx` (`src/consensus/tx_verify.cpp`), `src/script/script.h` and `src/primitives/transaction.h` at `1ea904d983f8841c28cb8240c576e46ac2efe529`, and BIP-68; source hashes are in `crates/cairn-btc/src/tx.rs`. The PayAck outcome is 0x05 malformed.

## 3. What the payee is told (the status ladder)

Copied from plan section 3.5; the code (`crates/cairn-btc`, module `ladder`) follows it.

| Step | Evidence | What it means |
|---|---|---|
| Offered | A PayOffer that parses, pays the request's script at least the amount, for this network, before expiry, final at the payee's tip (§2.2, offer finality); every input's signature verifies against the spent output the offer states (P2WPKH, P2WSH single-key or P2TR key path; strict DER, low S, SIGHASH_ALL, or Taproot SIGHASH_DEFAULT/ALL); a feerate, from the stated amounts, at least the minimum | The payer signed a transaction that would pay, if the coins it names exist. Not money |
| Funded at h | For every input, a merkle branch of its funding transaction to a header the payee checked by proof of work, at least k deep, and the funding output equals the stated spent output (amount and script) | The coins existed at height h. Says nothing about whether they are still unspent |
| Relayed | Everything Funded needs, plus a RelayReport "accepted" or "already known" for this txid, with no "conflict" report since (Stage 0 review B-M2: a report alone is shown as a note, never as a step; a "conflict" report clears it for good) | One gateway's word that its node took it. Replaceable |
| Confirmed n | A merkle branch of this transaction to a checked header, n deep | In the best chain the payee has seen |
| Final | Confirmed at the policy depth (owner's decision O-B9; no default) | The app's word for settled |
| Conflicted | A checked proof that another transaction spending one of its inputs is in a checked header | Failed. Terminal |

A record moves only upward, except: Conflicted is terminal, and a reorganisation that removes the confirming block moves Confirmed n or Final back to what the new chain gives (the one allowed downward move, shown). The phone shows the step's name and its evidence; nothing below Final is shown as paid or settled. With neither party online and no satellite node, the best reachable step is "Funded at h".

Regtest proof of work has no security value: on regtest every header's target is the proof-of-work limit, so any header chain can be made in moments. A build that reads regtest headers says so.

## 4. Open points for the review (B0-U0)

1. Whether 0x02 (Liquid regtest) should be accepted by the codec before any Liquid code exists.
2. Whether a PayOffer with an input that has no witness (a legacy input, whose txid a third party can change) should be refused outright. `crates/cairn-btc` refuses it in the offer check, because a changed txid would look like a conflict to the ladder.
3. Settled in B0 (signature checks): the PayOffer carries the outputs its inputs spend (as PSBT's witness UTXO does); Offered requires every signature to verify against them (the signatures commit to the amounts, and in Taproot to every spent script), and a funding proof must show exactly those outputs. A refused offer is answered with a PayAck (feerate too low, underpaid, wrong script, expired, or malformed for a bad signature).
4. ProofReply's headers start where the requester's best header is on the replier's chain, else at height 1; a reply may need several rounds to reach a deep block (16 headers per reply).
