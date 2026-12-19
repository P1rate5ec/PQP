# Stage 1: the experimental internet slice (design note)

Written 2026-11-28 by the Stage 1 design session, on branch `pqp/s1-design` cut from `P=QP` at `a8f190a`. Draft text: `docs/spec-drafts/v0.4/internet-slice.md` ("the draft"). Build plan: `docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`. Not reviewed by a second session or by a human cryptographer. No code was written and no existing specification, test or source file was edited.

**Experimental; do not rely on this for safety.** Alpha limits, as the P=QP plan (section 4) and the outside assessment (Stage 1) give them: text only; one device per person; no hosted backup; no push notifications; pairing in person only (v0.3 §6, decision of 2026-11-20 item 3); a self-hosted relay only, nothing deployed; every page that shows it carries the label above.

**The goal, in the owner's words of 2026-11-27:** that Cairn "works really well over the internet and mesh". Read as the plan's differentiator: one live ratcheted session that survives a move between the internet and LoRa without re-pairing.

**Inputs read.** `CLAUDE.md`; the P=QP plan sections 2, 4, 5, 6; the outside assessment; the proposal of 2026-11-25 with its correction; `internet_carrier.md` with its correction; `decisions.md` entries of 2026-11-20 ("Internet plan, delegated defaults") and 2026-11-25; the 2026-11-27 owner instruction (read in round 1 from branch `pqp/session-2026-11-27`, commit `4af7ca0`; now on `P=QP` in `decisions.md`, line 875, S1D-31); `v0.4-simplification.md`; `capabilities.md` and ruling R7-C8 (read in round 1 as "Proposed ruling R7-C8" in `u5_capabilities_design.md`; now recorded in `revision7_rulings.md`, line 1074, S1D-31); R7-C7 and R7-C9 in `revision7_rulings.md`; `docs/pq-claims.md`; the threat model; the READMEs of `cairn-core`, `cairn-delivery`, `cairn-sim`, `cairn-accept`, `cairn-primitives`; v0.3 §2, §3, §7, §8 (start), §11, §12, §13 (start), §15.3.

## 1. The slice in one paragraph

Two devices that already share a paired, ratcheting session send that session's unchanged §7 frames through a self-hosted store-and-forward relay. Each side that wants to receive by the internet creates a one-direction queue on a relay of its choosing and gives the peer, inside the session, a **mailbox descriptor** (application type 0x02, generation-numbered and acknowledged exactly like an R7-C8 capability statement): the relay's address and pinned key hash, the queue's send identifier, and a 32-byte secret from which the peer derives its write capability and the keys of a fixed-size **cell envelope**. The sender pads each frame into one deterministic cell and puts it; the recipient fetches, opens, gives the frame to its core, and deletes the cell only after the core's commit. The client reaches the relay over a link built from two X-Wing encapsulations (one to the relay's pinned static key, one to a fresh client key), so that every cryptographic layer the design adds between the two devices is post-quantum hybrid or symmetric (by design, not reviewed: question C1; the network, DNS and any outer TLS are not, section 2.3). The core changes in three small places (type 0x02, one feature bit in the statement, a receive disposition, the last built first as unit S1-U1a); the frame format, key schedule, windows, resync and ratchet do not. Because both carriers carry the same frames and a node sizes its cells to its own profile (draft §6.2), one session is intended to move between LoRa and the mailbox at any frame; that is what plan unit S1-U8's cross-carrier cell must show.

## 2. Threat model for this slice

Read with `stages/00_design/output/threat_model.md`; nothing below changes it (it is a protected file; proposed additions are in section 2.5 for the controller and owner). Content protection is the session's (P1, P2 in `docs/pq-claims.md`, with their present status: unreviewed, epoch 0 shown in the model, later epochs argued). This section is about what the internet path adds.

### 2.1 A malicious or seized relay

What it learns, per queue it hosts:

- **Content:** nothing, by design (not reviewed: C1, C2). A cell is the session's own AEAD frame inside the envelope's AEAD under `k_env`, which only the two parties hold (derived from `queue_secret`, carried inside the session).
- **Sizes:** nothing beyond the cell count. Every cell of a queue is `cell_len` bytes; the frame's type byte, tag and length are inside the envelope.
- **Timing:** every PUT, FETCH, DELETE, CLOSE and DESTROY, to the precision of its clock; how long each cell waited; the creation and lifetime of each queue.
- **Retransmissions:** a PUT answered `dup` = 1 tells the relay that the sender put the same frame again (an outbox re-release after a reboot, or a capped sender's byte-identical RESYNC). So the relay can see a capped episode as a run of duplicates at the capped pacing.
- **Who talks to whom:** the relay hosting B's queue sees the IP address of B when B fetches and the IP address of everyone who puts into B's queue. With no proxy in front, it learns at the IP level that A writes to B, when, and how often. Automatic replies (statement and descriptor acknowledgements, RESYNC replies under rule (f), the ratchet's turn-taking) make the two directions of one conversation correlate in time even when they are on different relays run by one operator; this is the timing attack the sealed-sender analysis describes (`internet_carrier.md` [S5]).
- **Queue identifiers and verifiers:** its own, by construction. It cannot derive `send_cap`, `recv_cap`, `queue_secret` or `k_env` from them (SHA-256 verifiers of 256-bit values).
- **Linking queues:** queues fetched from one IP address, or one link, are linkable; the draft uses one link per queue operation batch (draft §5.4), which removes only the link as a linking signal, not the address.
- **What it can do:** drop, delay, reorder, duplicate or replay cells; refuse service; keep copies for ever; lie about `remaining_s` or `expired`; answer NOQUEUE to force a rotation; return garbage (E-02). By design, and not reviewed (C1, C2): it is not meant to be able to make a recipient deliver anything (it holds no envelope or session key), to move a cell into another queue (keys and AAD), or to read a link it did not terminate. It can force rotations by answering NOQUEUE; round 2 bounds them (draft §6.3, Q-10). Dropping and refusing are availability failures the threat model already gives to every carrier (v0.3 §12: "The carrier is trusted for nothing").
- **Seized, later:** the stored cells, verifiers and identifiers, and whatever logs it kept. The draft forbids nothing at the protocol level about logs; the relay design (build plan unit S1-U5) keeps no IP addresses and no connection log by default, and stores arrival times only as needed for retention. Whether a deployed relay keeps that promise is not checkable by a client.

### 2.2 A network observer, now

- Sees the client's and the relay's IP addresses, connection times and durations, and the lengths of stream messages. PUT records have a fixed length per queue; CELLS responses vary with the count, so the observer learns roughly how many cells a fetch returned. The handshake shows that this is a Cairn mailbox link (fixed message sizes 2, 1218, 2371, 1153).
- Does not see queue identifiers, capabilities, cells or which request is which (all inside AES-256-GCM-SIV records under keys from X-Wing).
- Can block, delay or reset connections: availability only. The pin and `confirm_r` are intended to stop it impersonating the relay without the relay's seed (by design, not reviewed: C1). That rests on the pin: the sender's comes inside the session, the recipient's from its own configuration out of band, and trust on first use is not allowed (draft §5.1, S1D-17); a pin learnt by KEY_REQUEST at first contact would hand the queue to whoever was on the network then.
- DNS lookups of the relay's name, if used, and any outer TLS server name are plain or classical and show which relay the client uses.

### 2.3 A recorder with a future quantum computer

- **Session content:** as P1 (the session's root is hybrid; the message layer is AES-256-GCM-SIV). Unchanged by this slice.
- **The link:** both secrets come from X-Wing (ML-KEM-768 with X25519). The intent, by design and not reviewed (C1, MB5a), is that a quantum computer that breaks X25519 alone does not open a recorded link, and that the recorder must also break ML-KEM-768. If it does, it reads the recorded requests: queue identifiers, capabilities and cells (cells are still sealed under `k_env` and inside the session's frames), and so learns which recorded connections used which queues. It still does not learn `queue_secret` or content: those travel only inside the session.
- **The envelope and capabilities:** symmetric (AES-256-GCM-SIV, HMAC-SHA-256, SHA-256 over 256-bit secrets). The usual expectation is that a quantum computer gives no shortcut against them beyond a generic search that reduces the work to about its square root; this is general knowledge, not a sourced figure, and is for the cryptographer to state (S1D-25).
- **What is never protected:** IP addresses, connection times and sizes. A recorder of the network keeps who-connected-to-which-relay-when for ever; a quantum computer adds nothing to it and post-quantum cryptography removes nothing from it.

So: in this slice every cryptographic layer the design adds between the two devices that a harvest-now-decrypt-later claim would count is meant to be post-quantum hybrid or symmetric (section 2.4); none is reviewed, and no claim is made (section 2.5). Network-level metadata is not protected by any layer, and the relay operator sees who-writes-to-whom at the IP level.

### 2.4 Each cryptographic choice and whether it counts (plan section 6)

| Layer | Choice | Kind | Primitive in `cairn-primitives` | Counts toward a harvest-now-decrypt-later claim |
|---|---|---|---|---|
| Message frames | The session, unchanged | Hybrid root, symmetric frames | (core) | As P1 today: yes, with P1's status |
| Descriptor delivery | Application type 0x02 inside DATA or DATA_RK | As the session | (core) | As the session |
| Client-to-relay key exchange | X-Wing to the pinned relay key, and X-Wing to a fresh client key | Post-quantum hybrid | `xwing` (`keygen`, `encaps`, `decaps`) | Yes |
| Link key derivation | v0.3 §4.2 `Combine`, then Expand | Symmetric | `hkdf_extract_sha256`, `hkdf_expand_sha256` | Yes |
| Link records | AES-256-GCM-SIV, counter nonces | Symmetric | `aead` | Yes |
| Relay authentication | Implicit by decapsulation of `ct_s`, explicit by `confirm_r` (HMAC-SHA-256) | Post-quantum hybrid (rests on X-Wing) and symmetric | `xwing`, `hmac_sha256_verify` | Yes. No signature is used |
| Relay key pin | SHA-256 over the encapsulation key | Hash | `hash::sha256` | Yes |
| Queue authorisation | 256-bit bearer capabilities, SHA-256 verifiers at the relay | Symmetric | `hash::sha256`, constant-time compare (`subtle`, already a dependency) | Yes |
| Cell envelope | AES-256-GCM-SIV under `k_env`; nonce from HMAC-SHA-256 under `k_nonce` | Symmetric | `aead`, `hmac_sha256` | Yes |
| Envelope and capability keys | Expand from `queue_secret` | Symmetric | `hkdf_expand_sha256` | Yes |
| Any outer TLS, proxy or Tor | Not specified | Whatever it is | None | No: it counts for nothing in any claim |

Sizes used by the draft come from v0.3 §2 (X-Wing 1216, 1120, 32: line 34 to 37, citing draft 11; AES-256-GCM-SIV 32, 12, 16: line 48, citing RFC 8452; SHA-256 and HMAC 32: line 49). No size was typed from memory. The X-Wing draft version is the one v0.3 pins (line 107); plan unit U8 of Stage 0 compares the pinned crate with it.

### 2.5 Proposed threat-model and claims changes (not made here)

For the controller to apply to the protected threat model and for the owner to approve in `docs/pq-claims.md`:

- New adversary row **relay operator**, with the content of section 2.1.
- New boundary **the mailbox service** (S: a fake relay, stopped by the pin and `confirm_r`; T: altered cells, stopped by the envelope AEAD; I: IP addresses, timing, queue graph; D: quota filling by a holder of a leaked descriptor, creation floods, storage exhaustion; E: parser bugs in a public relay).
- Changed row **captures a device** (round 2, S1D-18): a state copy now also yields the mailbox region's `recv_cap` and `queue_secret` values (draft §7.4). Before the slice, using a state copy needed radio range; now it has a **remote** path, from anywhere on the internet, until the queues rotate after the session heals: (i) fetch the victim's queued cells and read the frames inside them, since the same copy holds the session's keys until healing; (ii) delete those cells, **silently**: the victim gets no `expired` count and no status; (iii) CLOSE and DESTROY the victim's queues; and put cells into the peers' queues. Round 1's draft text ("it cannot open the §7 frames inside without the session's keys, which the same device holds") read as a limit and was none; it is corrected in draft §7.4.
- New row under **relay operator**: a malicious relay can force rotations by answering NOQUEUE; each costs commits M1 to M7, a generation, a CREATE and a control frame. Round 2 bounds this to one forced rotation per session per hour, and stops after three in a row with no successful FETCH, shown (draft §6.3, Q-10).
- Changed row **traffic analyst**: timing correlation of automatic replies links the two directions of a conversation, at the relay and at an observer of both ends.
- New residual risk: the operator of a public mailbox has legal duties that differ by country (`internet_carrier.md` section 7). Not a design matter; it is why deployment is the owner's.
- **Claims block "balanced internet (alpha)"** for `docs/pq-claims.md`, owner's to approve, each row with status "Unbuilt": content as P1; link requests secret from a recorder unless ML-KEM-768 and X25519 both fall; relay authenticated by its pinned key; frame type and length hidden from the relay and the network by fixed cells; **not provided:** IP addresses, timing, who-writes-to-whom at the relay, unlinkability of one person's queues, anonymity of any kind. The words "anonymous", "secure", "quantum-proof" and "metadata-private" do not appear in it.

## 3. Alternatives considered and rejected

| Alternative | Why rejected |
|---|---|
| A new core frame type for descriptors | Ruling 4 of 2026-11-25 and assessment F5: descriptors are encrypted application control messages. R7-C8 already reserves application types for this |
| Descriptors in the pairing flights or the QR code | Changes frozen flights and the transcript; gives no rotation (`internet_carrier.md` 5.1 (B)) |
| Queues derived from the pairing root | Adds labels to the frozen key schedule, forces both onto one pre-agreed relay, and gives the sender the recipient's fetch secret (`internet_carrier.md` 5.1) |
| One shared inbox per device | Loses per-contact revocation and rotation; one leaked address denies service for every contact (`internet_carrier.md` 5.1) |
| Descriptor sent through the outbox as a persistent entry | Unneeded: the owed-and-resent rule (copied from R7-C8) recovers any loss, and the generation, not a stored frame, is what must persist. It would also spend outbox capacity (32 entries by default) on control traffic |
| A separate ACK kind for descriptors | A NONE state at generation 1 answers `wants_ack` for a side with no mailbox, so one message shape covers both (draft §2.1); one kind fewer to parse |
| TLS (`rustls`) as the link's security | Post-quantum key exchange in `rustls` needs `aws-lc-rs`, C code under ISC: outside the licence list and the `unsafe` rule (proposal 2026-11-25 section 5). It would also make relay authentication depend on the web PKI. TLS may still wrap the stream, counting for nothing |
| A published post-quantum Noise pattern through `clatter` | Unaudited, and no post-quantum Noise specification is final (proposal section 5). It is a candidate for the cryptographer's comparison (open question C1), not a dependency now |
| Signatures for client requests or for the relay | Non-deniable, large (ML-DSA-65 signature 3309 bytes, v0.3 §2), and unnecessary: bearer capabilities inside an authenticated, encrypted link do the job, and KEM-based relay authentication avoids a signature on the relay side. The assessment also warns against signing messages with ML-DSA |
| Random envelope nonces | Needs a draw per cell on the node, and breaks the relay-side deduplication that keeps a capped sender's byte-identical retransmissions and the outbox's re-releases from filling a queue |
| Cells with a visible length, or per-frame size classes | Leak protocol phase (DATA versus RESYNC versus DATA_RK) to the relay, the gap v0.3 §15.3 leaves open |
| Relay-guaranteed ordering or exactly-once delivery | The core never needs it (a duplicate finds no tag), and a malicious relay would not honour it anyway. The client's in-batch passes (draft §4.6) repair reordering within one fetch instead |
| Delete on fetch | A power loss between fetch and the core's commit would lose the message. Delete only after the commit |
| Deleting the old queue at once on rotation | Loses cells put after the recipient's last fetch. CLOSE, drain, then DESTROY loses none (draft §6.3) |
| Relay-side tombstones of deleted cells | Would stop a re-put after deletion; the re-put is harmless (a duplicate frame finds no tag) and tombstones are more data kept at the relay |
| Per-carrier capability statements now | Would re-open R7-C8 (a new statement version or new fields) and re-freeze its oracle. The smaller-of-carriers rule (draft §6.2; in round 2 the cell adapts to the profile and the statement does not change) needs nothing new; the cost is recorded as open question O7 |
| Nostr relays as the first transport | A secp256k1 dependency, JSON and WebSocket, recipient tags visible to the relay's other users, retention at each relay's whim (`internet_carrier.md` 9.2). Stays a possible later adapter behind the same queue interface |
| SimpleX SMP | AGPL reference code (cannot be copied), a large protocol, and using another project's servers for a different application was not verified as permitted (`internet_carrier.md` 9.2). Its ideas (one-direction queues, separate send and receive identifiers, a pinned server key, fixed blocks, quota refusals) are reused by name |
| iroh or libp2p | No storage for an offline peer (`internet_carrier.md` 3.2). Candidates later for a live link with NAT traversal |
| A Tor or proxy hop in this slice | It is the remedy for the IP-level exposure of section 2.1, and Stage 2's subject (split trust, independent operators). Not in the alpha |
| Application-level fragmentation of long user messages | Not in v0.3, not needed for text in the alpha, and a fragment format is new protocol surface. A user message is one frame |

## 4. What the slice deliberately does not do

- No remote pairing or invitation of any kind (section 7 is an outline for later); pairing stays in person.
- No deployment of any relay, public or test; no testnet; nothing the project runs for others.
- No push notifications (APNs, FCM or self-hosted); polling only.
- No split trust, entry relay, proxy, Tor, mixing, cover traffic or batching (Stage 2).
- No multi-device, linked devices, backup or restore; "never restore an old live ratchet" stands (v0.3 §8 line 689).
- No media, attachments or files; text only.
- No post-quantum re-key (M5) and no Braid; sessions heal classically only, and every page says so.
- No real radio; LoRa is the simulated carrier of `cairn-sim`.
- No network access from any test: transports are in-process (and loopback sockets only after the owner's word, open question O1).
- No security claim of any kind. The label "experimental; do not rely on this for safety" is on every page that shows the slice.

## 5. Open questions

### 5.1 For the human cryptographer

- **C1.** Is the link handshake (draft §5.2) sound: two X-Wing encapsulations, one to the pinned relay key and one to a fresh client key, both with full ciphertext and key fed to the v0.3 §4.2 combiner (with `relay_key_hash` and the hash of the ephemeral key in the fingerprint inputs), explicit confirmation by HMAC, no client authentication? Would a published pattern (a post-quantum Noise NK-like pattern, or a KEMTLS-like flow) be preferable, and does reusing `Combine` this way strain its stated argument?
- **C2.** The deterministic envelope (draft §3.2): AES-256-GCM-SIV with a nonce taken from HMAC-SHA-256 of the frame under a separate key. Beyond equality of identical frames, which the design wants the relay to see, does it leak anything, and is it within what RFC 8452 and the GCM-SIV analysis support?
- **C3.** Are three values from one `queue_secret` by Expand with distinct labels (send capability, envelope key, nonce key) acceptable, given that the capability is shown to the relay (as a preimage of its verifier) and the other two are not?
- **C4.** Bearer capabilities over the link (restated in round 2, S1D-33). Within one link, record counters stop replay; across links, the relay's fresh `ct_e` makes `k_c2r` new per link, so recorded records cannot be replayed into a new link. What remains is who can capture a capability in the clear at all: the relay itself (it terminates the link) and a holder of a copy of a device's state. Should each request also carry a MAC under a key the relay does not hold, so that a capability the relay saw cannot be used by it or by whoever later seizes it?
- **C5.** Descriptor secrecy after capture (MB3): a `queue_secret` sent before a healing step is known to a holder of a state copy. Recommend a rotation after every completed healing step (classical now; Braid later)? Its cost is one descriptor and one queue per step.
- **C6.** R7-C8's single statement per session (open question O7's other half): is stating the smallest limits of all carriers a sound way to keep frames carrier-independent, or should the statement be per carrier, with the sender pinning a sealed frame to the carriers it fits?
- **C7.** R7-C7 under the mailbox: the in-batch passes (draft §4.6) make reordering within one fetch harmless, but a RESYNC that arrives by LoRa after the mailbox has delivered data beyond its block is still lost (R7-C7 item 5). Is any further change to the window warranted for two carriers with very different delays, or is rule (b) and (g) recovery enough?
- **C8.** Answered by the review (S1D-23): yes. Tags are 4 bytes and not guaranteed distinct (v0.3 line 581), so an honest frame ahead of the look-ahead can meet a held tag of another entry and fail every trial (M-04) inside a valid envelope. Round 2 keeps such a cell like `NoTag` (draft §1.3); no question remains for the cryptographer here.

### 5.2 For the owner

Anything that deploys, spends or makes a claim is the owner's.

- **O1.** Do loopback sockets (127.0.0.1) in tests count as "network access" under `CLAUDE.md`? Until the answer, every test uses in-process transports; the loopback unit (plan S1-U9) waits.
- **O2.** Any relay deployment: a public test relay, a project-run relay, a testnet, a domain. None is planned in Stage 1.
- **O3.** Defaults for a deployed relay: open or token-gated queue creation, quota, retention and lifetime (the draft uses 1024 cells, 14 days, 30 days only as a client's request and in tests), and the logging policy. These carry legal and cost consequences (`internet_carrier.md` section 7).
- **O4.** Licence of `cairn-relay`: Apache-2.0 OR MIT like the rest, or a copyleft licence for the server as some comparable projects chose.
- **O5.** Metadata posture of the alpha: accept that the relay hosting a person's queue sees the IP addresses of that person and of everyone who writes to them, and links the two directions of a conversation by timing, with a proxy hop only in Stage 2? Or require a proxy before anything leaves the loopback?
- **O6.** The claims block "balanced internet (alpha)" (section 2.5) and the threat-model additions: wording and approval. No claim is made until then.
- **O7.** The cost of the smaller-of-carriers rule: a session that can also use LoRa carries LoRa-sized user bodies (178 bytes on Meshtastic after R7-C8) over the internet as well. Accept for the alpha?
- **O8.** `cell_len` for a deployment, after the measurements of draft §6.1. It sets relay storage and mobile data per message.
- **O9.** Whether an internet-only device (a phone with no radio) may hold a session as a node in the alpha, which needs a platform that runs `cairn-core` on the phone (not built). Without it, the alpha's devices are a node with both carriers and a host-side test harness.
- **O10.** Remote single-use invitations (section 7): when, and whether the owner's option from U5 (binding the pairing mode or revision into the root, which changes the frozen derivation) is taken for them.
- **O12 (S1D-36).** The P=QP plan's Stage 1 (section 4) lists remote single-use invitations and internet fragmentation; this slice defers both. Confirm each deferral: invitations until O10 is decided (section 7); application-level fragmentation of long user messages until a later stage (section 3, last row), so that in this slice a user message is one frame of at most `B - 1` bytes.
- **O13 (S1D-26).** The system OpenSSL is used, through `ctypes` from a committed `python3.11` script, as a vector-generation tool only (the controller ruled it within the standing tool permission). Confirm that a library outside the repository, which changes with upgrades, is acceptable as the second implementation for AES-256-GCM-SIV vectors, given that the script records its version string and SHA-256 and that tests never call it.
- **O11.** The merge of Stage 1 work: it lands on `P=QP`, and reaches `main` only at the Stage 0 exit gate (2026-11-27 ruling 3). Confirm that Stage 1's own exit gate is a separate later event for `main`.

### 5.3 Decided here under delegation, reversible

Each can be reversed by changing the draft before it is frozen; none touches frozen text.

1. Descriptors are application type 0x02 with a kind byte, generation-numbered and acknowledged by the R7-C8 rules; reversal: a type per message kind.
2. Feature bit 0 of the statement announces support; reversal: a statement version 0x02.
3. A NONE state at generation 1 exists from session creation and is owed; reversal: send only on demand, at the cost of an acknowledgement kind.
4. One size for all of a session's carriers (smaller-of-carriers rule; in round 2 the cells are sized to the node's profile and the statement never changes at run time, draft §6.2); reversal: per-carrier statements (C6, O7).
5. Deterministic cells and deduplication at the relay by cell digest; reversal: random nonces and client-chosen put identifiers.
6. Recipient-chosen relay, per contact and per direction; relay-assigned 16-byte identifiers; separate send and receive identifiers.
7. At most two receive queues per session; CLOSE, drain, DESTROY rotation; rotation margin 7 days; overlap bound 72 hours.
8. The relay's lifetime governs writes, retention governs cells, and an expired queue's cells stay fetchable for their retention.
9. One NOQUEUE answer for unknown, wrong capability, closed and expired queues.
10. A mailbox region of its own over `cairn_store::Store` (R7-C9 item 2 precedent), strict format version 0x01.
11. In-batch passes on fetch (draft §4.6) and delete only after the core's commit.
12. One link per queue operation batch; the client erases link secrets after the handshake.
13. Times as u32 seconds; a device without a clock states no bounds and relies on the relay's NOQUEUE and `remaining_s`.
14. Descriptor address as IPv4, IPv6 or a DNS name of at most 253 bytes; a name too long for a session's B is shown (D-09), not split.
15. A record limit of 2^20 bytes on the link and at most 16 cells per FETCH.
16. Client defaults in tests: 1024 cells, 14 days retention, 30 days lifetime (policy, not protocol).

### 5.4 Where R7-C7, R7-C8 or R7-C9 may be wrong for the internet

None is weakened or re-opened here; these are questions.

- **R7-C8.** One statement per session forces the smallest carrier's limits on every carrier (C6, O7). Its K-04 "not authenticated" weakness does not arise inside cells (the envelope authenticates them), but remains on LoRa.
- **R7-C9.** Re-release "once per open" (item 5) leaves a frame that the mailbox refused with nothing but RAM to retry from until the next boot (draft §7.2, assumption to verify). Its default capacity (32 entries, 8 per peer) may be small for an offline internet contact; a full outbox refuses loudly, so this is a usability question, not a safety one. Item 9 (the order after a boot) interacts with a mailbox that may hold the boot RESYNC's block's data already; both orders deliver at most once, but liveness under a mailbox has not been simulated.
- **R7-C7.** Item 5 (a RESYNC later than its own block is lost) matters more when one carrier is slow and the other fast (C7).

## 6. ProVerif queries that should exist (described, not written)

The existing models already give the attacker every carrier, so a relay that stores, reorders and replays needs no new secrecy query for content. New:

1. **MB1, descriptor agreement.** If B adopts (g, fields) as A's mailbox state in session s, A issued (g, fields) in s. Shape: a correspondence event on the application message, over the existing `messages.pv` channel.
2. **MB2, no rollback.** B never adopts a generation below one it adopted, including when a frame with an older state is accepted late from a skipped key. Needs two queued messages and the skipped-key path; a reachability query with the late frame, expected unreachable.
3. **MB3, descriptor secrecy.** `queue_secret` is secret from an attacker without session state. With a pre-capture state copy: a `queue_secret` first sent in a classical epoch whose step was taken after the capture (both X25519 secrets fresh) is secret (the HC1a and HC1b pattern of `healing_classical.pv`; claim P4, whose code status is "Failed review", S1D-32); control: one sent before the step is known (expected false).
4. **MB4, envelope independence.** Revealing `k_env`, `k_nonce`, `send_cap` and `recv_cap` of every queue leaves M1 and M2 true. Control: with `k_env` revealed, the frame's type byte is learnt (expected false for type secrecy against the relay).
5. **MB5a, link secrecy against a recorder.** With X25519 broken (as the `*_pq_*` models do) and ML-KEM-768 sound, the requests on a link (a secret capability as the payload) are secret. Control: with ML-KEM-768 broken too, false.
6. **MB5b, relay authentication.** A client that accepts `confirm_r` for pin h ran the handshake with the holder of the seed whose key hashes to h (injective agreement on `th_link`). Control: with the seed revealed, false.
7. **MB5c, link forward secrecy.** Revealing the relay's seed after a link closed leaves that link's requests secret, given the client's ephemeral secret erased. Control: both seeds revealed, false.
8. **MB6, capability.** The relay stores a cell for queue q only if some party that held `send_cap(q)` sent it; it deletes only for a holder of `recv_cap(q)`. Control: `send_cap` revealed, false.
9. **MB7, cross-carrier duplicate.** A frame delivered on two channels is accepted once: M2 restated with two channels.

Liveness and loss (MB8: rotation, expiry, power loss, duplicates and reordering within a batch) are not for ProVerif; they are `cairn-sim` and `cairn-accept` cells (plan S1-U8), as v0.3 §7.6 rules for LoRa.

The remote invitation queries (R1 to R3 of `internet_carrier.md` 9.5) belong to section 7's later work.

## 7. Later, separate: remote single-use invitations (outline only)

**Not part of this slice.** v1 pairing stays in person by the decision of 2026-11-20 (item 3, "v0.3 pairing stays in person") and the plan's alpha limits. This is an outline for a later design session, so that nothing in this slice blocks it.

- **Shape.** A single-use invitation names a rendezvous: two short-lived queues on a relay (one each way) and a 32-byte invitation secret. It is carried over a channel the two people already use. The four v0.3 pairing flights (64,435 bytes in suite 1, `v0.4-simplification.md` C3) run through the rendezvous queues as cells of a larger `cell_len`, or as a fast-link-record stream over the link; the invitation secret takes the place of the optical secret in the root, which is a new pairing mode value bound through `ctx = u8(mode)` (v0.3 line 325), so a remote pairing can never be shown as an in-person one (TM-4).
- **Limits.** Single use (the relay destroys the rendezvous queues at the first completed run, and the inviter's node refuses a second); an expiry; an attempt limit with a visible count of failed attempts; a remote SAS comparison as an optional second check, with a length chosen for remote use.
- **The five trust states** (assessment section 5): `invited` (an invitation exists, nothing paired), `authenticated` (paired through an invitation; the root holds the invitation secret), `safety-number verified` (later confirmed in person or by SAS), `changed` (the peer's fingerprint changed: a new pairing replaced the session), `revoked` (deleted, or revoked when revocation exists). Shown per session, never raised silently, never shown as equal to an in-person pairing.
- **What it needs first.** Owner decision O10; a new mode value (a frozen-text amendment, the owner's); the queries R1 to R3 of `internet_carrier.md` 9.5 (mode agreement, no label confusion, the rendezvous as attacker, and the invitation-secret leak before and after pairing); a stated warning when an invitation travels over a channel that may already be compromised.

## 8. What this note does not settle

- No byte format here has been checked by a test or a second reader; the arithmetic in the draft is the author's and each Total must be re-derived by the oracle writer from the field lists.
- Round 1's four "to verify" assumptions were answered by the review's checks (a) to (d): the disposition is a new return value (unit S1-U1a); no public call re-releases a sealed entry's frames within one open, but `into_medium` and a fresh open do (draft §7.2); no C8 unit conflicts with P8 and P9 while bit 0 stays clear by default and `capabilities.md` is not edited; OpenSSL gives a second AES-256-GCM-SIV and nothing gives a second X-Wing (draft §10, an open gap).
- Round 2's own changes (the ack digest, the boot restatement, the delete rule, M8 to M10, the queue-entry and record layouts) have not been reviewed; the round-2 review should re-derive every Total again.
- Liveness of a capped sender through the mailbox, the reply limiter on a node that reboots often, and a backlog drain of thousands of frames are reasoned, not simulated.

## Round 2: the draft review and what changed

Review: `stages/03_verify/output/s1_draft_review.md` (PASS WITH FIXES; 3 High, 17 Medium, 17 Low; merged from `pqp/review-s1-draft`). The review file is not edited. Controller's rulings applied as instructed: S1D-1 (the cell AAD binds the queue, not the generation), S1D-4 (a new unit S1-U1a; S1-U1's delete rule; S1D-2's keep rule), S1D-7 (`Carriers::MESH` as the stand-in in S1-U1; P11 and the C9 re-freeze in S1-U6), S1D-16 (ruling R7-C10 below), S1D-26 (OpenSSL as a vector-generation tool only; X-Wing gap kept open). Every other finding is fixed as the review suggests unless the table below says otherwise.

### The three High findings, walked

Each walk takes the review's exact event sequence, then the same events under the round-2 rules.

**S1D-1: the cell AAD and a re-announced queue.**

- *The review's sequence.* B's `Live` queue Q was announced at generation 4. B's mailbox region goes back from 6 to the image at 4. A acknowledges 6. B sets its own generation to 7 with Q and restates. A accepts 7 and seals every new cell with `u32(7)` in the AAD; B opens with `u32(4)`: every cell is E-02 and deleted, while A was told STORED. Every later message is lost.
- *Round 2.* The AAD is `cell-aad || send_id || u16(cell_len)` (draft §3.2). (1) B boots on the image at 4; `confirmed` is clear, so B sends (4, Q) with `wants_ack` at its first poll (§2.3). (2) A: 4 is below its accepted 6: D-03; A answers at its next poll with ack (6, digest of the state it accepted at 6). (3) B: 6 is above its own 4: D-05; own generation 7 with Q, owed, shown once with the loss text. (4) A accepts 7. Q's `send_id` and `cell_len` are those of the descriptor A accepted at 4 or 7 alike, so every cell A puts into Q, before or after step 4, has the AAD B uses. (5) B opens every cell of Q: no E-02, nothing deleted that was not accepted.
- *If Q was closed or destroyed during the lost span:* CELLS reports `remaining_s` 0 for a closed queue (draft §4.3), so B rotates; a destroyed one answers NOQUEUE, so B starts a forced rotation (Q-05); A's PUT into it gets NOQUEUE (Q-02) and its frames stay with A until the next descriptor. Nothing is lost.
- *What is still lost, and shown.* Cells A put, before step 4, into the queue of B's forgotten generation 6: that queue's `recv_cap` is not in the image. D-05 tells B's user that messages sent by the mailbox before now may have been lost (draft §2.3, "What a rollback of the mailbox region still costs"). No message is lost by the AAD; none is lost silently.

**S1D-2: cells of a session the core does not serve.**

- *The review's sequence.* B boots; session S fails to load (S-01, transient). The mailbox layer fetches S's queue; every frame is M-03, `NoTag`; §4.6 step 5 deletes them. At the next boot S loads and the messages are gone; A saw STORED.
- *Round 2.* (1) B boots; S is unavailable. (2) §4.6 step 1: S is not served, so its queue is not fetched and nothing of it is deleted. Independently, no cell is ever deleted on `NoTag` (the delete rule), so even a fetch would have kept them. (3) A keeps putting until the queue's quota; then QUOTA (Q-03, shown) and A's frames stay in its outbox, bounded by its capacity and its 72-hour not-sent retention (shown when it ends). (4) At the first boot that serves S, B fetches; the frames are `Accepted` and only then deleted.
- *If S stays unavailable beyond `retention_s`:* the relay erases the cells, `expired_total` rises in the same store commit, and B shows the difference (Q-07) at its next fetch of the queue. Shown, never silent.

**S1D-3: an equal-generation acknowledgement after a rollback.**

- *The review's sequence.* B is at own generation 5 with queue Q5; A has accepted 5. B's region goes back to an image at 4 with Q4. B rotates (or Q-05 forces it) and states 5 with a new queue Q5'. A refuses it (D-03, equal with other fields) and keeps putting into Q5. A's next state carries ack 5, equal to B's own generation, so D-05 does not fire; B raises `acked` to 5 and stops resending. B has no `recv_cap` for Q5 and never fetches it. Every message A sends is lost after retention, with no `expired` report.
- *Round 2.* (1) B states 5 with Q5'. (2) A: equal generation with other fields: D-03; because an honest party never reuses a generation with other fields, A marks Q5 unusable at once (no more PUT into it) and answers at its next poll with ack (5, `state_digest` of (5, Q5)) (draft §2.3 step 2). (3) B: the ack equals its own generation, but the digest is not that of (5, Q5'): D-05 (step 1); own generation 6 with Q5', owed, shown once with the loss text; `acked` is not raised to a mismatched 5 as matching. (4) A accepts 6 and puts into Q5'. The frames A sealed after step 2 waited (Q5 unusable) and now go into Q5'; B fetches and accepts them. (5) If B's first message after the boot was its image's (4, Q4) instead, A answers the D-03 the same way, B sees 5 above 4 (D-05), and the same steps follow.
- *What is still lost, and shown.* Cells A put into Q5 between B's rollback and step 2. B states at its first poll after the boot (`confirmed` is cleared at boot), so this is at most one round trip after the boot, plus whatever was in Q5 unfetched before the rollback. They cannot be recovered (Q5's `recv_cap` is gone); D-05 tells B's user. Silent loss for "up to Q5's life" becomes a bounded loss that is shown.

### Round 2 table

"D" is the draft (`docs/spec-drafts/v0.4/internet-slice.md`), "N" this note, "P" the build plan (`docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`). "Done" means the review's change, or the controller's ruling, is applied; "Done, other fix" means the finding is fixed another way, with the reason; no finding is refused.

| ID | Sev. | Result | What changed, where |
|---|---|---|---|
| S1D-1 | H | Done (controller's ruling) | D §3.2: AAD `cell-aad \|\| send_id \|\| u16(cell_len)`, with why it gives what the old AAD gave; D §7.4: queue entry loses `generation`; N walk above; R7-C10 item 5 |
| S1D-2 | H | Done | D §4.6: fetch only served sessions; never delete on `NoTag`; storage bound; P S1-U1 rule; N walk above; P S1-U8 `internet-reboot` plants a read failure |
| S1D-3 | H | Done, other fix in part | D §2.1: `ack_digest` and the state digest; D §2.3: digest mismatch is D-05, D-03 answered, equal-generation conflict marks the descriptor unusable, restatement at every boot, residue stated and shown; D §8.1 D-03, D-05; N walk above. The digest is 8 bytes, not the review's example of 16, so that an IPv6 descriptor still fits the 128-byte floor; it detects this side's own rollback, not an attacker's forgery (the session authenticates the message) |
| S1D-4 | M | Done (controller's ruling) | D §1.3: the disposition is a new return value; P new unit S1-U1a (oracle-first, deep-tier non-implementer, nothing else of S1-U2); P S1-U1 delete and pass rule; S1-U2 no longer holds the disposition |
| S1D-5 | M | Done (the review's second option) | D §6.2: a node creates queues with `cell_len >= own max_frame + 30`, its statement never changes at run time, no fourth core change and no C8 "Change" amendment; the sender checks the fit (D-10, D §8.1); D §1.4 |
| S1D-6 | M | Done | D §1.1: `send_control` not gated by K-09 (K-10 suffices); D §2.3: the first descriptors need LoRa or the pairing link; P S1-U2 tests |
| S1D-7 | M | Done (controller's ruling) | P S1-U1: `Carriers::MESH` as the stand-in, no record or C9 unit change; P S1-U6: P11 needs a C9 re-freeze by a non-implementer and a record-format decision, else "Blocked: needs a human"; D §7.1, P11 |
| S1D-8 | M | Done (forbid MAILBOX-only) | D §7.1: eligibility `MESH` or `MESH \|MAILBOX`, never `MAILBOX` alone, so a sealed entry can always leave by the carrier R7-C9 has; with S1D-5 frames always fit a usable cell; P S1-U6 tests |
| S1D-9 | M | Done | D §4.3 Retention, §4.4 CELLS: cumulative `expired_total` committed with the erasure; D §7.4 `expired_seen`; D Q-07 and commit point "Q-07" in §7.5 |
| S1D-10 | M | Done | D §4.3 CREATE step 3: compared as requested with the token, CREATED whatever the policy now; D §4.1: `create_attempts`, abandon at 16 (Q-09), loss-free because no descriptor was sent; D §7.4 token stored |
| S1D-11 | M | Done | D §6.3: planned rotation only when the only queue is `Live`; forced rotation replaces the gone `Live` in one commit; never three, checked at every commit |
| S1D-12 | M | Done, other fix | D §7.4: the own state is stored as sent (`own_state`), so a resend after reboot carries the same fields; `not_after` fixed at M2; `not_before` removed from the DESCRIPTOR (D §2.1) |
| S1D-13 | M | Done | D §6.3 Withdrawal, §7.5 M4: NONE and `Live` to `Overlap` in one commit; the own state is stored, so one generation is one state |
| S1D-14 | M | Done | D §7.6 (new): cleanup of a deleted or replaced session, M9 and M10 in §7.5, fail closed on an unreadable session list |
| S1D-15 | M | Done | D §4.3: an ordered check list per request (NOQUEUE before SIZE on PUT, with the reason); DONE's `n` for CLOSE and DESTROY; SIZE covers fields out of range (D §4.4) |
| S1D-16 | M | Done (controller's ruling) | N "Proposed ruling R7-C10" (six labels, cell envelope, corrected prefix argument); D P1 corrected: separate verifier domains, `cell-aad`, combiner label renamed `link-root` because a combiner label is also an HKDF info |
| S1D-17 | M | Done | D §5.1: the recipient's pin from its own configuration, out of band; trust on first use not allowed (Q-11); N §2.2 |
| S1D-18 | M | Done | N §2.5 "captures a device": (i) remote fetch and read, (ii) silent delete, (iii) CLOSE and DESTROY; D §7.4 Exposure rewritten; forced rotations bounded (D §6.3, Q-10) and added to the relay-operator row |
| S1D-19 | M | Done | N §1, §2.1 to §2.3: "by design, not reviewed (C1/C2)" or "intended"; the network, DNS and TLS excluded explicitly; D §1.4 "safe" replaced by "not delivered twice"; D §5.2 `confirm_r` sentence |
| S1D-20 | M | Done | P S1-U8 `cross-carrier`: deliver or violate; LoRa's own seeded loss treated as the existing cells treat it (no classification; the drain's probes are the check); planted mailbox drops must fail it; `internet-*` cells lossless |
| S1D-21 | L | Done | D §7.4: round 1's fixed part was 79; round 2's record is 81 (adds `own_state` and `pending_delete` count bytes), arithmetic shown |
| S1D-22 | L | Done | P S1-U1: `internet-basic` uses `cell_len >= profile max_frame + 30`; D §6.2; R7-C10 item 8 |
| S1D-23 | L | Done | D §1.3: M-04 kept like `NoTag`, reason corrected (4-byte tags collide); N C8 marked answered |
| S1D-24 | L | Done | N C6 and the section 3 table: O9 corrected to O7 |
| S1D-25 | L | Done | D §2.1 Fit: address lengths and DNS limits marked Decision, to be checked against their RFCs with SHA-256 before freeze; D §5.3: 2^32 marked Decision with its reason; N §2.3: "128-bit work" removed. No RFC was cited from memory |
| S1D-26 | L | Done (controller's ruling) | D §10: OpenSSL through `ctypes` from a committed `python3.11` script as a vector-generation tool only, version string and library SHA-256 recorded, tests never call it; X-Wing has no second implementation, an open gap; P S1-U1, S1-U4; N O13 asks the owner to confirm |
| S1D-27 | L | Done | D §1.1 "§9 rows": a valid 0x02 reaches them like a statement; K-11 keeps the body from them like K-07; P4 amended |
| S1D-28 | L | Done | D §2.2: "content empty" first, version second; `n >= 1` in the name check |
| S1D-29 | L | Done | D §1.3: the narrow draw also covers `epk_c`'s seed and `ct_s`'s randomness; P S1-U4 heap scan widened |
| S1D-30 | L | Done | D §4.2 DELETE by (seq, SHA-256 digest), 40 bytes per entry; D §4.3 DELETE step 3 |
| S1D-31 | L | Done | N "Inputs read" and P "When it may start": R7-C8 and the 2026-11-27 instruction are now on `P=QP` |
| S1D-32 | L | Done | D §9 MB3 and N §6 MB3: HC1a, HC1b of `healing_classical.pv`, claim P4 (model "True in the model", bounded; code "Failed review"); not H1a, H1b (P5 "Does not work today") |
| S1D-33 | L | Done | N C4 restated: across links the fresh `ct_e`, within a link the counters; what remains is who can capture a capability |
| S1D-34 | L | Done | D P8, P9: amended C8 text lives in a new v0.4 file beside `capabilities.md`, or the C8 oracle is re-frozen by a human |
| S1D-35 | L | Done | D §7.2: RAM queue bounded (8 outbox frames per peer, the latest of each other kind per session); a dropped outbox frame is re-released, not lost |
| S1D-36 | L | Done | N O12: owner lines for the deferral of remote invitations and of internet fragmentation |
| S1D-37 | L | Done | D §5.3: "4 plus the body", "1 plus the ciphertext" |

**New in round 2, not asked by the review (for the round-2 reviewer):** FETCH gains `after_seq` (8 bytes; Total 58) so that kept cells cannot block newer ones; the deleted-digest set and commit point M8 (`pending_delete`); a closed queue reports `remaining_s` 0, so that a recipient whose region went back to a closed queue rotates; a byte-identical RESYNC that reopens the kept entry is `Accepted`; rows D-10, Q-09, Q-10, Q-11; the over-reporting residue of §4.6 (a finished frame may be reported "may have been lost" after retention).

## Proposed ruling R7-C10

### R7-C10 The mailbox layer's labels and cell envelope (Stage 1, findings S1D-1 and S1D-16; proposed 2026-11-28 by the Stage 1 design session, round 2 after the draft review; for the controller to record)

**Ruling.** For P=QP, ahead of specification v0.4, the mailbox layer (`cairn-mailbox`) may use the six labels and the cell envelope below, as `docs/spec-drafts/v0.4/internet-slice.md` §3 gives them. The frozen v0.3 text is not edited; v0.4 registers the labels (ruling proposal P1). This ruling covers only what plan units S1-U1a and S1-U1 need: S1-U1a needs no label and no envelope; S1-U1 needs the six labels and the cell. Every other label and rule of the draft (control messages, the state digest, the link, rotation, the mailbox region) stays a proposal.

1. **Labels.** Used only inside the mailbox layer, never by the core:

   | Label | Use | Purpose |
   |---|---|---|
   | `cairn/v1/mbx/send-cap` | HKDF info (Expand) | `send_cap` from `queue_secret` |
   | `cairn/v1/mbx/envelope` | HKDF info (Expand) | `k_env` from `queue_secret` |
   | `cairn/v1/mbx/cell-nonce` | HKDF info (Expand) | `k_nonce` from `queue_secret` |
   | `cairn/v1/mbx/send-verifier` | SHA-256 domain | `send_verifier` from `send_cap` |
   | `cairn/v1/mbx/recv-verifier` | SHA-256 domain | `recv_verifier` from `recv_cap` |
   | `cairn/v1/mbx/cell-aad` | AEAD associated-data domain | the cell's AAD |

2. **The prefix argument, corrected.** v0.3 line 69 requires that within each use no label is a prefix of another. Within HKDF info, `send-cap`, `envelope` and `cell-nonce` are not prefixes of one another; within SHA-256 domains, `send-verifier` and `recv-verifier` are not. Across uses, none of the six is a prefix of another either (round 1's AAD domain `cairn/v1/mbx/cell` was a prefix of `cairn/v1/mbx/cell-nonce`, and is renamed `cell-aad`). None is a prefix of a v0.3 label, and no v0.3 label is a prefix of one (`cairn/v1/msg`, the nearest, differs at its tenth character). Round 1's draft argued that a combiner label and Expand labels could share a prefix because they were "different functions"; that was wrong, since v0.3 §4.2 ends `Combine` with `HKDF-Expand(PRK, label, 32)`, so a combiner label is also an HKDF info. That correction concerns the link's labels (P1), not these six; none of these six is a combiner label. Round 1's single verifier domain `cap-verifier` is split in two, so a value can never verify as both a send and a receive capability.
3. **Derivations.** `send_cap`, `k_env` and `k_nonce` are each `Expand(queue_secret, info, 32)` with the info of item 1 (Expand of v0.3 §1, HKDF-SHA-256); `queue_secret` is 32 bytes drawn by the recipient and used for no other purpose. `send_verifier = SHA-256("cairn/v1/mbx/send-verifier" || send_cap)`; `recv_verifier = SHA-256("cairn/v1/mbx/recv-verifier" || recv_cap)`, where `recv_cap` is 32 bytes drawn by the recipient independently and never sent to the peer. Both inputs after the label are of fixed length.
4. **Cell.** Exactly `cell_len` bytes: `nonce` (12 bytes) `= HMAC(k_nonce, LP(frame))`, first 12 bytes; the AES-256-GCM-SIV ciphertext of the plaintext under `k_env` and that nonce, without its tag (`cell_len - 28` bytes); the 16-byte tag. Sizes: v0.3 line 48 (RFC 8452 §6 and §5), line 49 (HMAC-SHA-256 output 32 bytes, of which 12 are used). Plaintext: `frame_len` u16, then one §7 frame of 21 to `cell_len - 30` bytes, then zero bytes to `cell_len - 28` in all.
5. **AAD.** `"cairn/v1/mbx/cell-aad" || send_id || u16(cell_len)`, with the queue's 16-byte `send_id` (assigned by the relay at CREATE) and its `cell_len`. Nothing in it changes when the same queue is announced again at another generation (S1D-1: round 1 bound the announcing generation, so after an own rollback every cell failed and was deleted). Binding `send_id` keeps what the round-1 AAD gave, a cell cannot be moved into another queue that shares its `queue_secret`, since two queues never share one (fresh at M1, never reused) and their `send_id` values are drawn independently.
6. **Deterministic.** The same frame sealed into the same queue gives the same cell, byte for byte; the relay stores it once (deduplication by SHA-256 digest of the cell). What the relay learns from this: that a put repeats an earlier one.
7. **Open, in this order.** Length not `cell_len`: E-01. AEAD-Open fails: E-02. `frame_len` below 21 or above `cell_len - 30`, or a padding byte not zero: E-03. Every E-row deletes the cell at the relay and delivers nothing. Otherwise the frame goes to the core's carrier entry point.
8. **Cell length.** `cell_len` is at least 212 (30 bytes of overhead plus the C8 floor `max_frame` 182, capabilities.md §7.8.3) and, for a queue a node creates, at least its own profile `max_frame` + 30, so every frame its peer may seal for it fits a cell (draft §6.2). A sender seals a frame into a queue only if it fits.

**Why.** S1D-16: v0.3 line 69 forbids a label outside its registry, and S1-U1's codec uses six new ones; as R7-C8 preceded the C8 build, a recorded ruling should precede this one. S1D-1: the round-1 AAD lost every message after a re-announcement; the AAD of item 5 binds the queue, not the generation. The separate verifier domains and the renamed AAD domain remove the two prefix and sharing points the review found.

**Cost.** Thirty bytes of every cell (nonce 12, length 2, tag 16) and padding to `cell_len`. Six labels outside v0.3's registry until v0.4 registers them. One HMAC per sealed frame. The relay sees that a put repeats an earlier one.

**Units (oracle written before the code by a session that does not implement, plan S1-U1):** cell known answers at `cell_len` 212 and one larger value, with AES-256-GCM-SIV values from the system OpenSSL through a committed `python3.11` script (vector-generation tool only) and HKDF, HMAC and SHA-256 from `python3.11`; round trip; E-01, E-02 for every flipped byte and for a cell sealed under another `send_id` or `cell_len`, E-03; determinism; cells of one queue open whatever generation announced it; verifier separation (a `send_cap` presented as a `recv_cap` is NOQUEUE).

**Reversal.** Drop the six labels and the envelope from `cairn-mailbox`; nothing in the core or in a stored record depends on them. Cells already at a relay become unreadable, which loses only experimental test traffic (nothing is deployed).

**Status.** Proposed. Not reviewed by a human cryptographer: the deterministic nonce under AES-256-GCM-SIV is open question C2, and three values from one `queue_secret` is C3. v0.3 is not edited.
