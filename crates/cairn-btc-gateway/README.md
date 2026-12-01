# cairn-btc-gateway

> **AI-written. No human review. Regtest only. No daemon, no network, no
> security claim.** Running a gateway for other people is a deployment, the
> owner's decision.

Unit B0-U5 of `docs/superpowers/plans/2026-11-30-offline-bitcoin.md`: the
gateway's application logic behind a `ChainBackend` trait (chain name,
genesis, submit, tip, headers, proof of a txid, proof of an outpoint's
funding, mempool minimum), with `mock::MockChain`, an in-memory regtest chain
(mines blocks, first-seen mempool, full replace-by-fee by total fee only,
conflicts from the mempool and from blocks). `no_std` with `alloc`.

- Starts only when the backend reports chain `regtest` and the regtest
  genesis hash (`cairn_btc::chain::REGTEST_GENESIS_HASH`, copied from Bitcoin
  Core chainparams).
- RelayRequest: a network other than Bitcoin regtest is answered
  `refused network` and nothing is submitted (the mainnet byte does not
  decode); a per-peer rate limit; an unparseable transaction is refused
  before the node sees it; a txid the node took is never submitted again: a
  copy is answered from the node's current view (already known, or conflict
  once replaced).
- ProofRequest: included (with headers from the requester's best header, at
  most 16, and the merkle branch), pending, unknown, or conflict (the
  replacing transaction, with its branch once mined).

B0-U7, gateway and mock-chain parts (`tests/e2e.rs`): payee, payer and
gateway in one process, exchanging encoded messages over a seeded lossy link
(20% loss, 10% duplicates, reordering), each side retrying at the
application level. Checked: one PayAck value, one ladder record and one
submission per request; Final only when the payee's own chain holds the
node's block at the policy depth; a double spend mined by another path,
before or after the relay, reaches Conflicted and never Final; no key bytes
in any message. The payer signs with test keys, standing in for the wallet
link's signer. The session part (`cairn-sim`, the ferry, type 0x03) waits for
the Stage 0 exit gate and the core's session API, as the plan says. The mock
remembers a submitted transaction whose input a mined block already spends,
so the next proof request is answered with the mined double spend.

A full peer table evicts a peer idle in the current window (no rate limit is
lost: its count would reset anyway); new peers are refused only while every
tracked peer is active in the window.

Not done (harden later): deep blocks need several requests (16 headers per reply); BIP-125
rules other than "pays more fee"; a real `bitcoind` backend (B0-U6, owner
question O1); privacy policy (B1-U5).

## Dependencies

- `cairn-btc` (workspace): codec, transaction parser, headers and merkle
  branches.
- Dev only: `proptest` =1.12.0 (MIT OR Apache-2.0, already in the
  workspace): property tests.
