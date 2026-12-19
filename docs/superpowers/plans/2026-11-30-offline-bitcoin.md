# Offline bitcoin over the Cairn mesh: design and build plan (2026-11-30)

**AI-written; no human has reviewed it. Design and plan only: nothing here is built, nothing is a security claim, and nothing in it spends, deploys or touches mainnet.** Written by a design session on branch `pqp/btc-design` (base `pqp/s0-close`) for the owner's order of 2026-11-24: finish the core, then "offline bitcoin/crypto exchange using Blockstream technology". The core is not finished (Stage 0 of `docs/superpowers/plans/2026-11-25-p-eq-qp.md` has not passed its exit gate; resync, the ratchet and the post-quantum re-key are being rebuilt). Every unit below that touches a Cairn session waits for that gate, as the wallet link does (parked on 2026-11-24, root `README.md`, "Parked"). Stage B0's host-only units do not touch the session and can start now.

Everything this project moves is **regtest only**. A public test network needs the owner's yes (section 5). Mainnet is refused in code (section 3.7).

## 0. In one page

- **What is honest to build first:** a payer's phone hands a signed bitcoin transaction to its Cairn node; the transaction crosses the mesh inside a Cairn session to a **gateway** node that has an uplink (internet, or later Blockstream Satellite for the downlink); the gateway broadcasts it to its own `bitcoind`, and proofs of inclusion come back over the mesh. Prior art does exactly this in clear text (txTenna on goTenna, 2018; BTC Mesh on Meshtastic). What Cairn adds: the transaction and the request are end to end inside a session the gateway was paired to in person, acknowledged, deduplicated, and the payee's status is driven by **proofs it checks itself** (block headers by proof of work, merkle branches), not by the gateway's word.
- **What "settled" can mean with no internet on either side:** nothing stronger than "the payer signed a transaction that pays you from coins that existed at height h". The payer can still spend those coins elsewhere until a block says otherwise; since Bitcoin Core 28.0 every unconfirmed transaction is replaceable by default. The only offline-safe payment is one prepared online beforehand: a pre-funded one-way channel (unit group B3).
- **Sizes decide the rest.** A signed one-input bitcoin transaction is about 250 bytes: 2 Cairn frames on Meshtastic, about 4 s of airtime on Long Fast. A typical Liquid confidential payment measured on 2026-11-30 is about 9,000 bytes: 55 frames, about 116 s of Long Fast airtime per hop before loss, a third of a 10% duty-cycle hour. Bitcoin on-chain goes first; Liquid is for fast links and Medium Fast.
- **Post-quantum, plainly:** bitcoin's and Liquid's signatures (ECDSA and Schnorr on secp256k1) are not post-quantum, and Liquid's confidential amounts are blinded with secp256k1 as well. Cairn cannot change that. What the Cairn layer is designed to keep from a record-now, decrypt-later attacker is the mesh leg: who asked whom for how much, which address belongs to which mesh identity, and the transaction before it is broadcast. Once broadcast, the transaction is public forever. Even the mesh-leg property is a design property of an unreviewed specification, not of the code (`docs/pq-claims.md`, P1).
- **Recommended first slice:** B0-U1 to B0-U5 (section 4): the application codec, the transaction and proof checks, the payee's status ladder, and an in-process gateway with a mock chain, all host-tested with no daemon, no network and no session change. Then B0-U6 (regtest vectors) once `bitcoind` is installed and owner question O1 (loopback sockets) is answered.

## 1. Use cases, ranked

Ranked by what can be delivered honestly, smallest first. Each later one builds on the earlier ones.

| Rank | Use case | Who has an uplink | What the payee can honestly be told | Verdict |
|---|---|---|---|---|
| 1 | **Relay a signed transaction to a gateway.** A user with no internet sends a signed transaction over the mesh to a paired gateway that broadcasts it and reports back | The gateway (internet) | "Relayed" means the gateway says its node accepted it; "Confirmed n" only from a checked proof | First. Small, proven by prior art, fits the airtime (2 to 3 frames) |
| 2 | **Chain data by Blockstream Satellite.** A receive-only node with a dish runs Bitcoin Satellite (`bitcoind` fed by UDP multicast blocks, `connect=0` possible) and serves block headers and merkle proofs over Cairn sessions | Downlink only; no internet anywhere | Proofs of inclusion and of funding, checked by the payee against proof-of-work headers | Second. Lets a mesh with no internet learn confirmations. It cannot broadcast: Satellite is one way, and its paid upload API (`doc/api.md`) needs the internet and a Lightning payment |
| 3 | **Offline payment between two mesh users, neither online.** Payee sends a payment request; payer's phone builds a PSBT, the signer signs, the signed transaction goes to the payee over the session; the payee holds it, forwards it to a gateway when one is reachable | Nobody at payment time | The status ladder of section 3.5: at best "Funded at h" (the coins existed) until a gateway or satellite node is reached | Third. Useful only with the ladder shown honestly; it is an IOU until confirmed |
| 4 | **Offline-safe payment over a pre-funded one-way channel.** While online, payer funds a 2-of-2 output with the payee with a time-locked refund to the payer. Offline, the payer signs ever-larger payouts to the payee; the payee alone can close with the latest one before the time lock | Online once, to fund; then nobody | "Claimable": the payer cannot double-spend without the payee's signature until the refund time lock; the payee must broadcast before it | Fourth. The only trustless offline settlement found. Needs 2-of-2 signing and a time-locked refund in the signer (P2WSH or Taproot), a model, and a deep review |
| 5 | **Liquid (L-BTC and assets) payments.** As 1 and 3 with Liquid transactions and PSETs | As 1 | Liquid blocks come every minute and are final at 2 confirmations (Liquid documentation) | Fifth. Fast finality is attractive, but confidential transactions are about 4.4 kB per blinded output (measured, section 3.6); over LoRa only on Medium Fast, short paths, or the fast link and internet carrier |
| 6 | **Lightning through one's own online node.** A paired gateway forwards a command to the user's own Lightning node, which pays an invoice | The user's Lightning node must be online with hot keys | Payment preimage returned over the mesh | Last, owner decision (section 5). Lightning cannot receive while offline and needs interactive round trips; the mesh only carries a remote-control command |

**"Exchange" between assets** (BTC to L-BTC swaps, LWK's `lwk_boltz`) needs a swap service on the internet. Out of scope offline; a custody and counterparty decision for the owner.

### Liquid against on-chain against Lightning, offline

| | Bitcoin on-chain | Liquid | Lightning |
|---|---|---|---|
| Bytes over the radio for one payment | About 250 (one input, two outputs; BIP-143 signed examples are 251 and 343 bytes) | About 9,000 with two blinded outputs (measured); about 330 unblinded, which loses confidentiality | An invoice of a few hundred characters to a gateway; the payment itself needs an online node |
| Can the payee receive while offline | Yes, a signed transaction; not settled | Yes, as on-chain | No: settling an HTLC needs the receiver online |
| Time to final once someone is online | About 10 minutes a block; the app's policy sets the depth (owner, section 5) | 1-minute blocks, final at 2 confirmations; trust in the federation's two-thirds of block signers | Seconds, if every hop is online |
| Chain data without internet | Blockstream Satellite broadcasts Bitcoin blocks | No satellite feed found in Blockstream's satellite documentation | None |
| Trust | Proof of work | The Liquid federation (block signing, peg-out); peg-in needs 102 bitcoin confirmations | Channel peers and liveness |
| Privacy on chain | Public amounts and addresses | Amounts and assets blinded, but blinding is secp256k1 ECDH: not post-quantum | Off chain; the gateway and route learn a lot |
| Blockstream pieces that fit | Jade (QR mode is bitcoin only), Bitcoin Satellite, Esplora, electrs | LWK, Jade over USB or BLE (not QR), Elements | Core Lightning (MIT; `ccan/` modules have their own licences) |

## 2. Threat model delta

Read with `stages/00_design/output/threat_model.md` and `docs/pq-claims.md`. New assets: coins (keys on the signer), the payment record, the link between a mesh identity and on-chain addresses, and the honesty of the payee's status. Nothing here is claimed; each row says what the design does and what it does not.

| ID | Threat | What the design does | What it does not do |
|---|---|---|---|
| TB-1 | **Double spend while offline.** The payer gives the payee a signed transaction, then spends the same inputs elsewhere (another gateway, later, or with a higher fee) | The status ladder never says more than the proofs show (section 3.5). A proof of any conflicting spend moves the payment to Conflicted, terminal | Prevent it. Only use case 4 (one-way channel) prevents it, and only until its time lock |
| TB-2 | **Replace-by-fee.** Bitcoin Core 28.0 changed `-mempoolfullrbf` to default 1: any unconfirmed transaction may be replaced, signal or not | "Relayed" is never shown as paid. The payee may insist on a minimum feerate in its request (section 3.4) | Stop a replacement. A payee with its own coins and an uplink can fee-bump its output (CPFP; Core 28.0 also made version-3 TRUC transactions standard and added 1-parent-1-child package relay); not designed here |
| TB-3 | **Fee games.** An offline payer cannot see the mempool and may sign a fee too low to confirm, or a payer pins the transaction | The request states a minimum feerate; the gateway's report returns its node's mempool minimum and tip; the payee refuses an offer below its minimum before showing it | Estimate fees offline. A satellite-only node receives blocks, not the mempool; whether its fee estimate is usable is to be checked (B2) |
| TB-4 | **Replay.** A recorded request, offer or report is resent | Inside a session, the Cairn frame layer accepts a frame once (P2, by design, code unreviewed). In the application: every request carries a 64-bit id; a payee marks a request paid once; broadcasting the same transaction twice is harmless (same txid); every message names its network and a node refuses any network but regtest in B0 | Anything outside a session: there is none, every message is in a session |
| TB-5 | **A lying gateway.** It claims to have broadcast, withholds, delays (so the payer can race), or shows a fake confirmation | "Relayed" is labelled as the gateway's word. "Confirmed" needs a merkle branch to a header chain the payee checks by proof of work, from a checkpoint, with a minimum chain work; two independent sources (two gateways, or a gateway and a satellite node) are compared, as the key registry's gossip does | Stop a gateway from censoring. Several gateways help; the payee can also forward the transaction itself |
| TB-6 | **Fake chain.** A sole data source feeds the payee headers of its own making | Headers are checked by proof of work from a checkpoint compiled in, with a minimum total work and a maximum age; regtest's work is worthless and B0 tests say so | Defeat an attacker who out-mines the checkpointed work: each forged mainnet block costs about one block's work |
| TB-7 | **Privacy over the mesh.** Cairn hides content, not who talks to whom (P6c, not provided) or length and timing (P6). A 2-frame burst to a known gateway just before a transaction appears in mempools links a mesh node to that transaction; a 55-frame Liquid burst is unmistakable | The gateway is paired in person and trusted for privacy; the user can choose its own gateway; the gateway may delay broadcasts by a random interval (policy, B1). Satellite reception is receive-only and reveals nothing about the listener | Hide the payer from the gateway: the gateway sees the transaction and the session it came on. Hide traffic shape from radio listeners |
| TB-8 | **Key custody.** | Spending keys live on the signer (Jade, or in tests the wallet link's test signer) and nowhere else. The phone holds a watch-only descriptor. The radio node holds **no** bitcoin key and no extended public key, the same principle as Cairn's identity key (phone only, roadmap item 4) | Protect a signed transaction queued in a seized node's outbox: it is readable from flash while queued (P10). It is not a key, but it reveals the payment |
| TB-9 | **Signer shown the wrong thing.** A compromised phone asks the signer to pay an attacker | The signer computes its own summary from the PSBT and signs only on a confirmation of that display (existing `cairn-wallet-link` signer; Jade does the same on its screen). Both UTXO fields per input are required for segwit v0 (BIP-174's defence against the BIP-143 fee attack) | Protect a user who confirms without reading |
| TB-10 | **Wrong network.** A testnet or regtest message or address reaches a mainnet wallet, or the reverse | Every application message carries a network byte; B0 accepts regtest only; the gateway refuses to start unless its node reports chain `regtest` and the regtest genesis hash (copied from Bitcoin Core's chain parameters with source and SHA-256) | — |
| TB-11 | **Resource exhaustion.** Large or many offers fill a node's queue or eat the duty cycle | Message size caps per kind (section 3.4), the ferry's bounds (8 queued messages, 32 KiB, 256 pieces), Liquid refused on profiles below a configured airtime budget | — |

### What post-quantum does and does not buy here

- **Bitcoin's signatures are not post-quantum.** ECDSA and Schnorr on secp256k1 fall to a large enough quantum computer. Anyone who sees a public key could then forge a spend from it. Cairn does not change this, and nothing in this project makes coins quantum-safe.
- **Where public keys show.** A P2WPKH output shows only a hash of its key until it is spent; the spend shows the key. A Taproot output shows its key in the output itself. BIP-360 (status Draft) calls attacks on keys exposed on chain "long exposure" and attacks during the unconfirmed window "short exposure", and proposes an output type that resists only the first. This project uses P2WPKH first (the existing signer supports only it) and treats Taproot as a later unit.
- **Offline payments hold signed transactions for longer.** Until broadcast, the signed transaction (and its public key) is seen by the payee and the gateway, and on the radio only inside Cairn ciphertext. After broadcast, exposure is as for any transaction.
- **Liquid's confidential amounts are blinded with secp256k1 key agreement.** A future quantum attacker could unblind them from the public chain alone. Liquid confidentiality is not post-quantum either.
- **What the Cairn layer is designed to protect from a recorder:** the content of the mesh leg (requests, amounts, addresses, which mesh identity pays which address, the transaction before broadcast). By design only (`docs/pq-claims.md` P1, "True in the model" for `RK0` and classical epoch 0 only, bounded, a statement about the symbolic model and not about the code; the code is unreviewed, G3 and G5 not passed). Not provided: hiding that a node talked to a gateway (P6c), or frame length and timing (P6).

No page of this project may say "quantum-safe bitcoin", "quantum-proof" or "secure payments".

## 3. Architecture

### 3.1 Roles

```
  payer                                   payee                     gateway (uplink)
  ┌──────────┐ USB serial CBOR, BLE,     ┌──────────┐             ┌────────────────────────┐
  │ signer   │ or QR (BC-UR, bitcoin     │ signer   │             │ host: bitcoind/elementsd│
  │ Jade     │ only); keys live here     │          │             │ (own node), Esplora      │
  └────┬─────┘                           └────┬─────┘             │ optional; regtest in B0 │
  ┌────┴─────┐  controller link          ┌────┴─────┐             └───────────┬────────────┘
  │ phone    │  (USB, or BLE bond)       │ phone    │             ┌───────────┴────────────┐
  │ wallet:  │                           │ wallet   │             │ Cairn node + btc app   │
  │ watch-only, PSBT build, ladder,      │          │             └───────────┬────────────┘
  │ btc app codec and ferry              │          │                         │
  └────┬─────┘                           └────┬─────┘             satellite node (downlink
  ┌────┴─────┐  Cairn sessions over LoRa ┌────┴─────┐             only): dish, receiver,
  │ radio    │◄─────────────────────────►│ radio    │◄──────────► Bitcoin Satellite bitcoind,
  │ node     │  (app type 0x03 bodies)   │ node     │             Cairn node: serves headers
  └──────────┘                           └──────────┘             and proofs, cannot broadcast
```

- **Signer.** Holds the seed. Blockstream Jade (MIT `LICENSE` file; the repository's README says "The collection is subject to GPL3"): spoken to only through its documented CBOR RPC over USB serial or BLE, or through QR in QR mode (Blockstream's help pages say QR mode is bitcoin only; Liquid needs USB or BLE). Jade's RPC accepts the networks `localtest` and `localtest-liquid`, and a wallet can be locked to test networks (`JADE_NETWORKS` = `TEST`), which B1 requires. Jade runs under QEMU in Docker (README, "Emulator/Virtualizer"), so B1 needs no hardware purchase. In host tests the signer is the existing `cairn-wallet-link` signer (P2WPKH, SIGHASH_ALL, test keys). No Jade code is copied into Cairn.
- **Phone.** Holds the Cairn identity (as today), a watch-only wallet (descriptor and UTXO view), the header chain it has checked, the payment records, and the btc application: codec, ferry, status ladder. Builds PSBTs; the PSBT goes to the signer over USB, BLE or QR and **never over LoRa** (a v0 PSBT carries every input's full previous transaction, kilobytes).
- **Radio node.** A Cairn node. It seals and opens application messages of type 0x03 for the phone and keeps no bitcoin key, descriptor or extended public key. It does not parse type 0x03 content.
- **Gateway.** A Cairn node plus a host with an uplink and its own `bitcoind` (and `elementsd` for Liquid). It is paired in person, like any peer. It validates, broadcasts, reports, and answers proof requests. Running one for other people is a deployment (owner).
- **Satellite node.** A Cairn node plus a Blockstream Satellite receiver running Bitcoin Satellite. Serves headers and proofs; cannot broadcast. Bitcoin Satellite's latest release is `v25.0-satellite0.2.4` (2023-06-13), based on Bitcoin Core 25; a stale base is a risk to track (B2).

### 3.2 A new application type, 0x03

The capabilities draft (`docs/spec-drafts/v0.4/capabilities.md` §7.8.1) reserves types 0x02 to 0xFF; the internet-slice draft takes 0x02 (mailbox control). This project proposes **0x03, "btc application"**, the same way: the receiver outputs `App { peer, app_type: 0x03, content }` to the phone after the §7.4 step 7 commit, never as a user message, only if its own capability statement sets a feature bit for it (a new bit, proposed: bit 1, `btc_app`); otherwise K-07, loud, as today. Sending is a `send_app(peer, 0x03, content)` through the §9.2 SEND row, refused before any state change when the peer's accepted statement lacks the bit (a K-10 sibling) or `1 + len(content) > B`.

Why not keep riding user messages (type 0x00), as the parked wallet link does: a build without the btc application would show ferry pieces to the user as text, and capabilities.md K5 already names a wallet-link ferry piece as the one body that can be misread as a statement. A dedicated type removes both.

This is a proposal for a new draft file (`docs/spec-drafts/v0.4/btc-app.md`, unit B0-U0), not an edit of `capabilities.md` (the C8 oracle reads it) or of the frozen v0.3 text. Core code for it waits for the Stage 0 exit gate and for the same core change S1-U2 makes for 0x02, which it should share (one generic `send_app`, one `App` output).

### 3.3 Transport inside the session: the existing ferry

The application content is `0x03 || ferry body`. The ferry of `cairn-wallet-link` (built, tested under loss, bound to the session and its send position) pieces, acknowledges, deduplicates and retransmits; it needs one change: it rides type 0x03 instead of a user message, and it sizes pieces from the peer's accepted limit (`Node::max_user_body`), closing limitation R7-C8 of its README. Section 11 CHUNK objects (Reed-Solomon) are not used: they carry the Braid, and the ferry's selective acknowledgement suits objects of 2 to 80 pieces.

Bytes per frame, from the frozen §12 profiles and the C8 limits: Meshtastic largest frame 233, so `B = 233 - 21 - 33 = 179`, content 178, ferry data `178 - 14 = 164` bytes per frame. MeshCore (the C8 floor): 182, B 128, content 127, ferry data 113.

### 3.4 Messages (inside the ferry)

Codec style as `cairn-wallet-link::protocol`: `version | kind | fields`, big-endian, strict, unknown version or kind or trailing bytes refused, never a panic. Every message has `network` (1 byte; B0 accepts only regtest and Liquid regtest) and a 64-bit request id. Sizes are planned; exact Totals are fixed in B0-U1.

| Kind | Direction | Fields | Planned size |
|---|---|---|---|
| PayRequest | payee to payer | id, network, output script (P2WPKH 22 bytes in B0; up to 34 later), amount (u64 sat), minimum feerate (u32 sat/kvB), expiry (u32, the payee's clock), label (0 to 32 bytes) | about 80 bytes: 1 frame |
| PayOffer | payer to payee | id, network, signed transaction | transaction + 12 |
| PayAck | either | id, outcome (accepted, refused with reason) | 12 |
| RelayRequest | anyone to gateway | id, network, signed transaction | transaction + 12 |
| RelayReport | gateway | id, txid (32), outcome (accepted, already known, refused with the node's reason class, conflict), mempool minimum feerate, tip height, tip hash | about 90 |
| ProofRequest | to gateway or satellite node | id, network, txid or outpoint, the requester's best checked height and hash | about 80 |
| ProofReply | gateway or satellite node | id, headers from the requester's height to the block (80 bytes each, at most a cap), the block's merkle branch (32 bytes per level), position, and, for a funding proof, the funding transaction | 80 per header + 32 per level + transaction |
| Headers | gateway or satellite node | start height, up to N headers | 80 per header |

### 3.5 What the payee is told: the status ladder

A payment record moves only upward, except to Conflicted, which is terminal. Each step names its evidence; the phone shows the step's name and evidence, never "paid" below Final.

| Step | Evidence | What it means |
|---|---|---|
| Offered | A PayOffer that parses, pays the request's script at least the amount, at a feerate at least the minimum, for this network | The payer signed something. Not money |
| Funded at h | For every input, a merkle branch of its funding transaction to a header the payee checked by proof of work, k headers deep, and the funding output matches the spent outpoint | The coins existed at height h. Says nothing about whether they are still unspent |
| Relayed | A RelayReport "accepted" or "already known" from a gateway | One gateway's word that its node took it. Replaceable (TB-2) |
| Confirmed n | A merkle branch of this transaction to a checked header, n deep | In the best chain the payee has seen |
| Final | Confirmed at the policy depth (bitcoin: owner's decision, section 5; Liquid: 2, from the Liquid documentation) | The app's word for settled |
| Conflicted | A checked proof of another transaction spending any of its inputs, or a gateway report "conflict" confirmed by such a proof | Failed. Terminal |

With neither party online and no satellite node, the best reachable step is "Funded at h", and only if the payee already holds recent headers. The plan says so on screen.

### 3.6 Sizes and airtime

Airtime is from the Semtech SX126x formula as ported in `crates/cairn-airtime` (reproduces the design table: 77 B is 0.24 s Medium Fast and 0.80 s Long Fast; 157 B is 0.43 s and 1.42 s), Meshtastic 16-byte header, 16-symbol preamble, CR 4/5, CRC and explicit header on: a full 233-byte Cairn frame (249-byte PHY payload) is **0.631 s on Medium Fast (SF9/250) and 2.116 s on Long Fast (SF11/250)**. Counts below are full frames, no loss, one hop, one direction, acknowledgements not counted; every relay of a flooding mesh spends it again. Planning figures: B0-U6 replaces them with measured regtest objects.

| Object | Bytes (source) | Frames, Meshtastic (164 data) | Long Fast | Medium Fast | Frames, MeshCore (113) |
|---|---|---|---|---|---|
| PayRequest | about 80 (planned) | 1 | 2.1 s | 0.6 s | 1 |
| Signed bitcoin transaction, 1 input P2SH-P2WPKH, 2 outputs | 251 (BIP-143 example) + 12 | 2 | 4.2 s | 1.3 s | 3 |
| Signed bitcoin transaction, 2 inputs, 2 outputs | 343 (BIP-143 example) + 12 | 3 | 6.3 s | 1.9 s | 4 |
| Liquid, 1 input, 2 blinded outputs + fee | 8,942 to 8,978 (3 measured) + 12 | 55 | 116 s | 35 s | 80 |
| Liquid, 2 inputs, 3 blinded outputs + fee | about 13,556 (median of 23 measured) + 12 | 83 | 176 s | 52 s | 121 |
| 6 block headers | 480 (80 each) | 3 | 6.3 s | 1.9 s | 5 |
| One day of headers (144) | 11,520 | 71 | 150 s | 45 s | 102 |

Duty cycle: a 10% sub-band gives 360 s of airtime an hour (design report), so about 170 full Long Fast frames an hour; a 1% sub-band, 17. One bitcoin payment is 1 to 2% of a 10% hour per hop; one Liquid payment is about a third. **Decision (engineering): Liquid offers are refused on Long Fast and on MeshCore profiles in B0 to B2; allowed on Medium Fast, the fast link and the internet carrier.** Unblinded Liquid (about 330 bytes measured) would fit but drops confidentiality; not offered without the owner's decision.

Headers do not flood: a payee asks for headers from its own checked tip, and a satellite node may push the latest few. Block headers authenticate themselves by proof of work, so a later unit may broadcast them outside sessions, but broadcasts are an open design problem (design report, "Signed broadcasts") and a radio decision; not planned here.

Liquid sizes were measured on 2026-11-30 from 12 consecutive Liquid blocks ending at the tip, through Blockstream's Esplora API (`https://blockstream.info/liquid/api/block/<hash>/txs/0`), grouped by input count and blinded output count. Examples: `b38aea64a3712a5dc124e6e76c2148c73aaedba9d88f6cb526e3c2e4df06bb77` (1 input, 2 blinded outputs, 8,942 to 8,978 bytes across 3 transactions); `b8a5d0c3c990c622abdf12965bf6dc09cc75bbcf1bfaf93278c42c482ef7a665` (2 inputs, 3 blinded, 13,557 bytes); an unblinded `4432b3391e18...` was 334 bytes. Each further blinded output adds about 4,400 bytes. Blockstream's Bulletproofs++ article says Liquid's deployed confidential transactions use Borromean ring signature range proofs, which is consistent; this is an observation, not a cryptographic parameter.

### 3.7 Network refusal, in code

- Every btc message names its network; B0 to B2 accept regtest only (bitcoin regtest and Elements' regtest chain; the exact chain names are copied from each daemon's chain parameters in B0-U6). A public test network is added only on the owner's yes, as a separate value.
- The gateway refuses to start unless its node reports chain `regtest` and the regtest genesis hash (copied from Bitcoin Core `src/kernel/chainparams.cpp` at a pinned commit, SHA-256 recorded; not typed).
- Mainnet values are not in the code. There is no configuration switch for mainnet.

### 3.8 Licences

Allowed: MIT, Apache-2.0, BSD-3-Clause (R12). Checked on 2026-11-30 from each repository's licence file or crates.io record.

| Piece | Licence | Use in Cairn |
|---|---|---|
| LWK, Liquid Wallet Kit (`Blockstream/lwk`, crates `lwk_*` 0.20.0) | MIT OR BSD-2-Clause per crate (MIT is allowed); but it depends on `elements` and `elements-miniscript`, which are CC0-1.0 | Not in the workspace. Phone side only, after the owner rules on CC0 (O-B6) |
| Jade firmware (`Blockstream/Jade`) | `LICENSE` MIT; `COPYING` GPL-3.0; README: "The collection is subject to GPL3" | Never inside Cairn firmware. Spoken to over its documented protocol only; its QEMU image is a test tool |
| Green / Blockstream app (`green_android`, `green_ios`) | GPL-3.0 | Not usable in Cairn; not needed |
| GDK (`Blockstream/gdk`) | MIT (BSD-MIT text; subprojects have their own) | Not needed |
| libwally-core | MIT text; `src/ccan/` modules have their own | Not needed (C, would need `unsafe` FFI) |
| Blockstream Satellite tools (`Blockstream/satellite`, `blocksat-cli`) | GPL-3.0 | Host tool on the satellite node only, never linked |
| Bitcoin Satellite (`Blockstream/bitcoinsatellite`) | Mostly MIT; "Others have a different license (see src/fec/, src/udpnet.*, src/blockencodings.*)" | Separate program on the satellite node, never linked |
| Satellite API (`Blockstream/satellite-api`) | MIT | Not needed (needs internet) |
| Esplora, electrs (Blockstream) | MIT | Optional gateway backend, separate programs |
| Bitcoin Core, Elements | MIT | Separate programs on the gateway and in regtest tests |
| Core Lightning | MIT text; `ccan/` modules have their own | Use case 6 only, separate program |
| rust-bitcoin, `bitcoin_hashes`, `secp256k1`, `miniscript`, rust-elements | CC0-1.0 | Not allowed by the gate today (the wallet link uses `k256` for this reason). Owner decision O-B6 |
| BDK (`bdk_wallet` 3.2.1) | MIT OR Apache-2.0, but depends on rust-bitcoin (CC0) | As rust-bitcoin |
| BC-UR specification (BlockchainCommons Research, BCR-2020-005, BCR-2020-006) and `bc-ur` crate | BSD-2-Clause-Patent | Not on the list. B1 implements UR from the specification text without copying code, or the owner allows it |
| `ur` 0.5.2, `foundation-ur` 0.5.1 | MIT, but both depend on `bitcoin_hashes` (CC0) | As rust-bitcoin |
| Hummingbird (Java UR, Sparrow) | Apache-2.0 | Reference for cross-checking only |
| Keystone SDK (Rust) | MIT | Reference only |
| Meshtastic firmware | GPL-3.0 | Carrier, never linked (as today) |
| txTenna (`remyers/txTenna`), bitchat | Unlicense | Not on the list; prior art, no code copied |
| BTC Mesh (`eddieoz/btcmesh`) | MIT | Prior art: Meshtastic direct messages carrying hex chunks to a relay with a Bitcoin Core node; no end-to-end encryption, the default channel key is public |
| Locha Mesh (`btcven/locha`) | Apache-2.0 | Prior art; the project closed in 2021 before shipping (CriptoNoticias, February 2021) |

Rust code inside the workspace continues the wallet link's approach: hand-written parsing and hashing on `k256`, `sha2`, `ripemd` (all MIT OR Apache-2.0), each constant copied from its BIP with the SHA-256 of the file.

## 4. Units

Format as `docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`: "Oracle" means tests written first by a session that does not implement the unit, frozen with a hash; "test-first" means the implementer writes the failing test first. Tiers: **deep** for anything that handles money, keys, proofs or a state machine, and for every review; **standard** for mechanical work. Every unit ends with `make verify` green and an independent deep review. Every crate is `no_std` with `forbid(unsafe_code)` and builds for `riscv32imac-unknown-none-elf`, except the host-only gateway harness. No test touches the network; regtest data enters tests only as committed vector files.

### Stage B0: host only, buildable now

B0-U0 to B0-U6 change nothing in `cairn-core` and carry no session. B0-U7 carries one, in process only, and its session part waits for the Stage 0 exit gate; its gateway and mock-chain part can run earlier.

#### B0-U0 Review of this plan and the type 0x03 draft (documents only)

- **Job.** Write `docs/spec-drafts/v0.4/btc-app.md` (type 0x03, feature bit 1, `send_app`, rows K-12 and K-13 as siblings of K-10 and K-11), then a separate session reviews it and this plan against v0.3, `capabilities.md`, the internet-slice draft and the threat model: every Total, every citation, the ladder's wording, the licence table.
- **Output.** `stages/03_verify/output/btc_plan_review.md`: PASS, PASS WITH FIXES or FAIL; findings BTC-n.
- **Tier.** Draft: deep. Review: deep. **Loop check:** single pass.

#### B0-U1 Application codec (`crates/cairn-btc`, new)

- **Job.** The eight messages of section 3.4, strict codec, size caps per kind, network byte (regtest values only), version byte. No parsing of transactions yet (opaque bytes with a length cap).
- **Tests first.** Oracle (standard tier; a codec, no keys): round trip for every kind; every truncation and every trailing byte refused; every unknown kind, version and network refused; a mainnet network value refused; random bytes never panic (proptest, as `cairn-wallet-link/tests/codec.rs`).
- **Tier.** Oracle: standard. Implementation: deep (money path). Review: deep with a mutation pass (accept a trailing byte; accept an unknown network; drop the size cap): each must be killed.
- **Loop check:** single pass; one codec, under four rounds.

#### B0-U2 Finalized transaction check

- **Job.** Parse a signed segwit v0 transaction (BIP-144 serialization; legacy inputs refused), compute txid and wtxid, and check a PayOffer against its PayRequest: an output paying the requested script at least the amount; total output within MAX_MONEY (the constant already copied in `cairn-wallet-link`); feerate at least the minimum when the prevout amounts are known (from a funding proof), otherwise "feerate unknown", shown. Weight and virtual size by BIP-141's definitions.
- **Tests first.** Oracle (deep): the BIP-143 signed transactions (251 and 343 bytes) and their txids, copied into `crates/cairn-btc/tests/vectors/` with the BIP-143 file's URL and SHA-256 (below); every truncation and bit flip refused or parsed to a different txid, never a panic; an offer underpaying by one satoshi refused; an offer to another script refused; an output sum above MAX_MONEY refused.
- **Tier.** Oracle: deep. Implementation: deep. Review: deep.
- **Loop check:** build-down loop over the frozen vectors if more than four rounds.

#### B0-U3 Header chain and merkle proofs

- **Job.** A bounded header store: check each header's link to its parent, its proof of work against its own target, and the regtest difficulty rule as Bitcoin Core's regtest chain parameters state it (copied in the unit with source and SHA-256; mainnet retarget rules not implemented); a checkpoint and a minimum total work as configuration; a cap on headers held. A merkle branch verifier (double SHA-256, BIP-141's txid tree, the duplicate-last-node rule; refuse the 64-byte-transaction ambiguity by checking the proved transaction's length).
- **Tests first.** Oracle (deep): until B0-U6 exists, vectors copied from a cited source (the genesis header from Bitcoin Core chain parameters; a block and its transaction ids from Bitcoin Core's test data), each with URL, commit and SHA-256; a header with one bit flipped refused; a branch with a swapped sibling refused; a chain below the minimum work refused; a reorganisation to more work accepted, to less refused; regtest work flagged as not security.
- **Tier.** Oracle: deep. Implementation: deep. Review: deep.
- **Loop check:** build-down loop (header rules and branch rules are separate checkable units).

#### B0-U4 The payee's status ladder

- **Job.** The state machine of section 3.5, per payment record, bounded number of records, driven only by checked evidence from B0-U2 and B0-U3 and by RelayReports; Conflicted terminal; never downward except to Conflicted; a reorganisation that drops a confirmation moves Confirmed n back to the depth the new chain gives (stated as the one allowed downward move, shown).
- **Tests first.** Oracle (deep, written by a session that does not implement): every step and its evidence; every attempt to skip a step without evidence refused; a gateway's "accepted" never yields Confirmed; a conflict proof at every step yields Conflicted and nothing after; random event sequences never show Final without a proof at policy depth (proptest).
- **Tier.** Oracle: deep. Implementation: deep. Review: deep with mutations (Final on a gateway report; Funded without depth k; leave Conflicted).
- **Loop check:** build-down loop.

#### B0-U5 Gateway with a mock chain (host-only crate `cairn-btc-gateway`)

- **Job.** The gateway's application logic behind a `ChainBackend` trait (submit, tip, proof of a txid, proof of an outpoint's funding, mempool minimum). An in-memory mock backend that mines blocks, applies first-seen and full-RBF replacement, and reports conflicts. RelayRequest to RelayReport; ProofRequest to ProofReply; deduplication by txid; per-peer rate limit; refuses any network but regtest.
- **Tests first.** Test-first (standard): a relayed transaction is submitted once whatever the number of copies; a conflicting replacement is reported as conflict to the first requester at its next proof request; a proof reply verifies under B0-U3; a non-regtest request is refused with nothing submitted.
- **Tier.** Implementation: deep (it decides what a payee sees). Review: deep.
- **Loop check:** single pass.

#### B0-U6 Regtest vectors (needs `bitcoind`, `elementsd` and owner question O1)

- **State today.** `which bitcoind elementsd bitcoin-cli elements-cli` on this machine, 2026-11-30: none found. Nothing was installed. The owner's standing permission of 2026-11-21 allows development tools the gate needs, recorded in the session log, but this design session was told not to install; and driving `bitcoind` needs its RPC over loopback, which is owner question O1 (open, Stage 1 plan). Until both are settled, B0-U2 and B0-U3 run on BIP and Bitcoin Core vectors.
- **Job.** A committed `python3.11` script, run by hand, never by `make verify`: starts `bitcoind -regtest` and `elementsd` (Liquid regtest) in a temporary directory with RPC bound to 127.0.0.1; refuses to run unless both report a regtest chain; creates wallets, mines, builds P2WPKH payments (1 and 2 inputs), a double spend by replacement, a reorganisation, and Liquid payments with 1 to 3 blinded outputs; writes transactions, headers, merkle branches and PSBTs as vector files under `crates/cairn-btc/tests/vectors/regtest/`, with the daemon versions, the SHA-256 of each binary and of the script beside them. The tests read the files; they never start a daemon. Measured sizes replace the planning figures of section 3.6.
- **Tests first.** The script first checks its own reading of the BIP-143 vectors and refuses to write if one fails, as the S1-U1 OpenSSL script does.
- **Tier.** Script: standard. Review: deep (that nothing reaches beyond regtest).
- **Loop check:** single pass.

#### B0-U7 In-process end to end (after B0-U5; session parts after the Stage 0 exit gate)

- **Job.** Three in-process parties over `cairn-sim` with 20% loss: payee, payer, gateway. PayRequest, PSBT signed by the wallet link's test signer (in process, standing in for Jade), PayOffer, RelayRequest, RelayReport, mock-chain block, ProofReply, ladder reaches Final at the policy depth; second run: the payer replaces the transaction through another path, the ladder reaches Conflicted and never Final. Until type 0x03 exists in the core, the ferry rides user messages as the wallet link does today, marked as the parked path.
- **Tests first.** Oracle (deep): exactly-once outcomes per request under loss, duplicates and reordering; no Final without a proof; every key's bytes absent from every body (as `cairn-wallet-link/tests/signer.rs`).
- **Tier.** Oracle: deep. Implementation: deep. Review: deep.
- **Loop check:** build-down loop over seeds if more than four rounds.

#### B0-U8 Documents and claims

- **Job.** `crates/cairn-btc/README.md` (one line per dependency), a "Parked" or "Experimental" row in the root README, a block in `docs/pq-claims.md` with the four bullets of section 2's post-quantum subsection, the status page. No claim.
- **Tier.** Standard. Review: deep (claims wording).

### Stage B1: phone and signer (after the Stage 0 exit gate)

- **B1-U1 Type 0x03 in the core**, shared with S1-U2's `send_app` and `App` output; oracle by a deep session; C8 rows K-12 and K-13. Then the ferry moves to type 0x03 and sizes pieces from `Node::max_user_body` (closes R7-C8 for the ferry).
- **B1-U2 Jade under QEMU**, test networks only (`localtest`, `localtest-liquid`, wallet locked `TEST`): a host harness speaks Jade's CBOR RPC over the emulator's socket (O1 applies), signs B0-U6's PSBTs, and its signatures verify under the B0 checks. Docker is present on this machine; building the image is an install (recorded).
- **B1-U3 BC-UR from the specification** (BCR-2020-005, BCR-2020-006 `psbt`), single and multi-part with the fountain encoder, in a `no_std` crate without CC0 dependencies; cross-checked against Hummingbird (Apache-2.0) outputs recorded as vectors. For phone to Jade QR in bitcoin mode.
- **B1-U4 Phone-side wallet**: watch-only descriptor, UTXO view from proofs, PSBT construction. Whether to use BDK or LWK here waits for O-B6; otherwise a minimal builder on the wallet link's PSBT code.
- **B1-U5 Gateway privacy policy**: random broadcast delay, per-peer limits, a log that keeps no transaction after its report.

### Stage B2: the satellite node

- **B2-U1** Replay recorded regtest blocks into a blocks-only `bitcoind` (no dish needed) and serve headers and proofs from it over the in-process mesh; check whether fee estimation works with no mempool (TB-3).
- **B2-U2** Bitcoin Satellite on real reception: hardware purchase and a dish (owner, O-B1); its stale Bitcoin Core 25 base reviewed first.

### Stage B3: the offline-safe one-way channel

- **B3-U0** Design and a model: 2-of-2 funding output with a time-locked refund (CLTV) to the payer; offline the payer signs increasing payouts; the payee broadcasts the last before the time lock. Taproot or P2WSH; the signer learns 2-of-2 and time locks. Deep design and review before any code.
- **B3-U1 to U3** Signer extension, ladder step "Claimable", end-to-end with expiry races. Deep oracle and review throughout.

### Stage B4: Liquid and radio

- **B4-U1** Liquid offers end to end on regtest (PSET per Elements `doc/pset.mediawiki`, built on BIP 370), allowed only on the profiles of section 3.6.
- **B4-U2** Any LoRa transmission belongs to Cairn's Stage 3 (owner).

### Order and parallelism

B0-U0 first. B0-U1, B0-U2 and B0-U3 in parallel. B0-U4 after U2 and U3. B0-U5 after U1 and U3. B0-U6 when the install and O1 are settled; it then refreshes U2 and U3 vectors. B0-U7 after U4 and U5. B0-U8 last. At most six agents at once. Nothing of B1 or later starts before the Stage 0 exit gate.

### Exit gate of Stage B0

On regtest data only: a payment request, an offer, a relay and a proof reach Final under 20% loss with no duplicate outcome; a replacement reaches Conflicted and never Final; no non-regtest value is accepted anywhere; every vector file carries its source and SHA-256; mutation passes of U1 to U4 are killed. Then B0 is "built, experimental": no claim, no deployment, no public test network.

## 5. Owner decisions (his alone)

Kept apart from engineering decisions. Nothing below is assumed.

| ID | Decision | Default until he decides |
|---|---|---|
| O-B1 | **Spending**: buying a Jade or Jade Plus, a satellite kit or dish, radios; any on-chain fee on any network with value; any paid API (the Satellite API is paid in Lightning) | Nothing bought. Jade runs under QEMU; satellite data is replayed regtest |
| O-B2 | **Mainnet** in any form, including a read-only mainnet header checkpoint used for anything but a test vector. *Changed 2026-12-02: possible only after gate G3-AI (AI review of the core, docs/RESUME.md) passes on the commit used, and still the owner's yes* | Not in the code. Regtest only |
| O-B3 | **A public test network** (testnet or signet): it needs internet from the gateway and test coins from a faucet | Regtest only |
| O-B4 | **Any custody**: a gateway, mint or service holding anyone's funds or keys; custodial Lightning; ecash; BTC to L-BTC swaps (LWK `lwk_boltz`); running use case 6 with hot keys | None. Keys only on the user's signer |
| O-B5 | **Publishing**: release, crates, app stores, any public gateway or satellite relay (a deployment), any claim about payments or post-quantum protection of payments | Nothing published; every page says AI-written, unreviewed |
| O-B6 | **Licences**: admitting CC0-1.0 (rust-bitcoin, rust-elements, `bitcoin_hashes`, so LWK, BDK and the UR crates) and BSD-2-Clause-Patent (`bc-ur`), at least for phone-side and host-only code | Not admitted; hand-written code as in the wallet link |
| O-B7 | **Installs and loopback**: installing Bitcoin Core and Elements (standing permission of 2026-11-21 covers development tools, this session was told not to install) and question O1, whether regtest daemons and the Jade emulator over 127.0.0.1 count as network access | Not installed; B0-U6 and B1-U2 wait |
| O-B8 | **Radio**: any transmission (Cairn Stage 3) | None |
| O-B9 | **The policy depth for Final** on bitcoin (for example 6) and whether Final may ever be shown for a payment that was only Funded offline | No default is shipped; tests use a configurable depth |
| O-B10 | **Unblinded Liquid** offers on small profiles (drops confidentiality to save airtime) | Refused |

### Engineering decisions taken here (delegated; to be recorded in `stages/00_design/output/decisions.md` by the lead)

1. Application type 0x03 and capability feature bit 1 proposed in a new draft file, not by editing `capabilities.md`.
2. The wallet link's ferry is reused under type 0x03; §11 CHUNK objects are not used for application data.
3. PSBTs never cross LoRa; signing is phone to signer over USB, BLE or QR.
4. Bitcoin on-chain P2WPKH first; Taproot, Liquid and the one-way channel later.
5. The radio node holds no bitcoin key, descriptor or extended public key.
6. Mainnet values are absent from the code; regtest is checked at gateway start.
7. Liquid offers refused on Long Fast and MeshCore profiles.
8. Daemons never run inside `make verify`; regtest enters tests as committed vectors.

## 6. Sources

Fetched 2026-11-30 unless stated. SHA-256 of the file as fetched.

| Source | URL | SHA-256 |
|---|---|---|
| BIP-141 | `https://raw.githubusercontent.com/bitcoin/bips/fdcd8024595bc1e97db73883e716dbb91627c371/bip-0141.mediawiki` | `d72409335872a32494f75e7547589abf4b3b23b6beebe6bc6999c7a84b135e2c` |
| BIP-143 (signed examples of 251 and 343 bytes, lines 190 and 250) | same commit, `bip-0143.mediawiki` | `62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec` (matches the wallet link's record) |
| BIP-144 | same commit, `bip-0144.mediawiki` | `7a8e28a18939bf4523b11170eb7988559db3937bd5f49d0afd210e5cb7d6963b` |
| BIP-174 | same commit, `bip-0174.mediawiki` | `1c73b0d4afe3bf1805656968010261964a3657bf116aa371201dec6d0999047f` (matches) |
| BIP-370, PSBT version 2 (Status: Deployed) | same commit, `bip-0370.mediawiki` | `b2b6e9099592fa04179383f9a1fd8b201fbeef4470f4c3f1c050d25589979c57` |
| BIP-125 | same commit, `bip-0125.mediawiki` | `da53c6f77100581b715befcfcb2e84adc672d205628a4219c77106f66978aad2` |
| BIP-341 | same commit, `bip-0341.mediawiki` | `463690d4c409587759c0ff6e8b8fc3a2bf6cb2cdda0c06ff193d317e0ed898ec` |
| BIP-360, P2MR (Status: Draft) | `https://raw.githubusercontent.com/bitcoin/bips/cada162a0a5dbc0361e5924be26952ee1b2d16b9/bip-0360.mediawiki` | `988957d7373b3779c05877aaf7aa671ce74f0db66d014c98d69132d12f3b6770` |
| Bitcoin Core 28.0 release notes (`-mempoolfullrbf` default 1; TRUC; 1p1c) | `https://raw.githubusercontent.com/bitcoin/bitcoin/1ea904d983f8841c28cb8240c576e46ac2efe529/doc/release-notes/release-notes-28.0.md` | `41b1b718cf2ff8b7e4e79fcc7f0f26e04b4a2335a0d85e9d19e97ae43314618b` |
| Elements PSET specification | `https://raw.githubusercontent.com/ElementsProject/elements/3c40bb994720616841715448cb9957ada984c556/doc/pset.mediawiki` | `1607928858927cd5095c8a583036d25f151f51f3ee494a9239ffb078d741facc` |
| BC-UR, BCR-2020-005 | `https://raw.githubusercontent.com/BlockchainCommons/Research/e4a4fbb186e2e7625ccdf7149aec4f0a5adaf850/papers/bcr-2020-005-ur.md` | `2087e74f503690cd9c25826dbc24deb2932932d8cbbe6038266e8e86856bd40d` |
| UR types, BCR-2020-006 (`psbt`, tag 40310) | same commit, `papers/bcr-2020-006-urtypes.md` | `98f2f6674f7d4704862e8141bb83f80315491afdb18d9b4adf89b2a817d6bada` |
| Jade RPC documentation (CBOR; `localtest` networks; `JADE_NETWORKS` TEST) | `https://raw.githubusercontent.com/Blockstream/Jade/2e03d3075232e8c344ba56a6e52f56e25c3ec932/docs/index.rst` | `bf44e683d36d5b5a54ebb200004e44eb31e53c85ec613ed7d44143a2b54175b8` |
| Jade README (QEMU emulator; GPL3 collection) | same commit, `README.md` | `4237d9a841164d308df16e48f4c84d9da86cbc5a6802447776957287d11b696a` |
| LWK licence | `https://raw.githubusercontent.com/Blockstream/lwk/0415d1e7b2d977d99c68049fa64270cda6ec8e0d/LICENSE` | `1288a022b043678de2a911ca641e60caada6bd93a75f8af06cd1b460d99025e8` |
| Blockstream Satellite, Bitcoin Satellite page (blocks over UDP multicast, `connect=0`, about 1.09 Mbps) | `https://raw.githubusercontent.com/Blockstream/satellite/a7f69be4740620d44d674953e486a736eb958da5/doc/bitcoin.md` | `f5c72825c51fe45054e18c4b13bb24f312745d00e53b70e07933614aad85cec6` |
| Blockstream Satellite API page (paid in Lightning, at least 1 msat per byte) | same commit, `doc/api.md` | `6e70317ca57cfaf2bbaed597e81c7f0cb2f394f68f02401b0a22040bd26b3018` |
| Blockstream Satellite frequency page (five satellites) | same commit, `doc/frequency.md` | `2a8a606d9289ba2fa15fe58f081a30dac5c446ad7f8752ab5a6248be856ee934` |
| Bitcoin Satellite licence note | `https://raw.githubusercontent.com/Blockstream/bitcoinsatellite/f0f0aeb02d04e8cded748e93a43394f888936bbd/COPYING` | `58907f72cb8c47b971ae4a9d16c44c6906463f1c7f53ed2c10ef44007fb18fa1` |
| BTC Mesh README | `https://raw.githubusercontent.com/eddieoz/btcmesh/dca4a3600b9924aaa96deb3e0f97732cbe89afb4/README.md` | `b846fd23b7ccd0427987409c20ecc5908b4bc766a1e853be7317fb52684e0c13` |
| txTenna README (SMS relay, Pony Direct) | `https://raw.githubusercontent.com/remyers/txTenna/d233a60c02b0fa72283770c1c254525164e0205a/README.md` | `b3520dd59752e374d0450888bc015adc9189e0bea8cf562ec31e39dcbabba6d0` |
| Liquid technical overview (1-minute blocks, final at 2 confirmations, two-thirds of block signers, peg-in 102 confirmations) | `https://docs.liquid.net/docs/technical-overview` | Not hashed (rendered page) |
| Jade QR mode is bitcoin only | `https://help.blockstream.com/blockstream-jade/use-jade-air-gapped/supported-air-gapped-functionality-via-qr` | Not hashed (rendered page) |
| Liquid range proofs are Borromean | `https://blog.blockstream.com/bulletproofs-a-step-towards-fully-anonymous-transactions-with-multiple-asset-types/` | Not hashed (rendered page) |
| txTenna launch (goTenna and Samourai, 2018) | `https://bitcoinmagazine.com/culture/samourai-and-gotenna-enable-bitcoin-transactions-without-internet-access` | Secondary; not hashed |
| Locha Mesh closure | `https://www.criptonoticias.com/` (February 2021 report, found by search) | Secondary; not hashed |
| Repository licences | GitHub API `repos/<owner>/<repo>` and each licence file; crates.io API `crates/<name>` | Not hashed |
| Liquid transaction sizes | Esplora API, 12 blocks ending at the tip of 2026-11-30 (section 3.6) | Measurement; txids recorded |
