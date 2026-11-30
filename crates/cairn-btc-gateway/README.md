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

Not done (harden later): eviction of idle peers (a full peer table refuses new
peers); deep blocks need several requests (16 headers per reply); BIP-125
rules other than "pays more fee"; a real `bitcoind` backend (B0-U6, owner
question O1); privacy policy (B1-U5).

## Dependencies

- `cairn-btc` (workspace): codec, transaction parser, headers and merkle
  branches.
- Dev only: `proptest` =1.12.0 (MIT OR Apache-2.0, already in the
  workspace): property tests.
