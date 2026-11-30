# cairn-btc

> **AI-written. No human review. Regtest only. Not for real funds. No security claim.**
> Bitcoin's signatures (ECDSA and Schnorr on secp256k1) are not post-quantum;
> nothing in this crate changes that. It holds no key and spends nothing.
> Mainnet chain parameters are not in it.

Stage B0 units U1 to U4 of `docs/superpowers/plans/2026-11-30-offline-bitcoin.md`
(draft wire text: `docs/spec-drafts/v0.4/btc-app.md`). `no_std` with `alloc`,
`forbid(unsafe_code)`, builds for `riscv32imac-unknown-none-elf`. No change to
`cairn-core`; no session, no daemon, no network.

## Modules

- `codec` (B0-U1): the eight btc application messages, `version | kind |
  network | id | fields`, big-endian, strict: unknown version, kind or network
  (mainnet byte 0x00 included), out-of-range fields, truncation and trailing
  bytes are refused; caps per kind.
- `tx` (B0-U2): strict parser of the BIP-144 and legacy serializations
  (canonical compact sizes, no superfluous witness, values and their sum
  within `MAX_MONEY`, no duplicate input), txid, wtxid, BIP-141 weight and
  virtual size; the payee's offer check (segwit serialization, every input
  with a witness, no coinbase, before expiry, an output paying the requested
  script at least the amount, feerate checked when input amounts are known).
  **Signatures are not checked.**
- `chain` (B0-U3): 80-byte headers, compact targets and proof of work as
  Bitcoin Core's `DeriveTarget`, header work, a bounded regtest header chain
  from a checkpoint (link, bits, proof of work, most work wins, minimum work
  before any query, oldest headers dropped at the cap), merkle roots and
  branches (duplicate-last-node rule, CVE-2012-2459 phantom refused, 64-byte
  transactions refused). Regtest work is flagged as having no security value.
- `ladder` (B0-U4): the payee's status ladder (Offered, Funded at h, Relayed,
  Confirmed n, Final, Conflicted), derived from checked evidence and the
  current chain; Conflicted is terminal; a gateway's word gives Relayed only.

## Sources

Copied, never typed: each file's URL and SHA-256 is in the module header and
in each vector file under `tests/vectors/`, written by `scripts/btc_vectors.py`
(run by hand; it refuses to write unless each input's SHA-256 matches).

| Source | SHA-256 of the file |
|---|---|
| BIP-141, bitcoin/bips `fdcd8024595bc1e97db73883e716dbb91627c371` | `d72409335872a32494f75e7547589abf4b3b23b6beebe6bc6999c7a84b135e2c` |
| BIP-143, same commit (signed examples, lines 190 and 250) | `62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec` |
| BIP-144, same commit | `7a8e28a18939bf4523b11170eb7988559db3937bd5f49d0afd210e5cb7d6963b` |
| Bitcoin Core `src/kernel/chainparams.cpp`, bitcoin/bitcoin `1ea904d983f8841c28cb8240c576e46ac2efe529` (regtest genesis, powLimit) | `cfadf1478377c32625280520655b598674e6d487f08d7f7a80ac69252104b5e1` |
| Bitcoin Core `src/pow.cpp`, same commit | `cad89cf4d7b99f3f6d3e93393febe523133320a5f4e92a61c8179bb5ac526a8a` |
| Bitcoin Core `src/arith_uint256.cpp`, same commit (`SetCompact`) | `0bf5e52d78e6454c566b46675903d0980e7905b4c03f91cabb1be110ad9818f5` |
| Bitcoin Core `src/consensus/merkle.cpp`, same commit | `abf9241785afd4b08735fde46ce9cabde9140331e061ed7e4ea74eb7f14b0af4` |
| Bitcoin Core `src/consensus/amount.h`, same commit (`MAX_MONEY`) | `fbaf7f3186b066f911e74720117299e9b88132cf612a1b27dfe34ab55752a393` |
| Bitcoin Core `src/test/data/blockfilters.json`, same commit (five testnet3 blocks as test data, and the genesis coinbase) | `d9049756f744e561b882a8eff507582fb7cd74ed9cf5542bdac58257449ee2a2` |

Hashes, sizes, merkle branches and header work in the vectors were computed
with python3.11 `hashlib`, independently of this crate.

## Not done (harden later)

Signature checks (Offered and Funded do not prove the payer can spend);
header timestamp rules (median time past, future limit); a feerate below the
minimum learnt from a funding proof is refused but not reported to the payer;
Liquid (the codec accepts its network byte; nothing parses Liquid
transactions); the ferry on type 0x03 (B1-U1); regtest vectors from a real
`bitcoind` (B0-U6); an independent oracle and review of each unit, and the
mutation passes the plan asks for.

## Dependencies

- `sha2` =0.11.1 (MIT OR Apache-2.0, already in the workspace): SHA-256 for
  double SHA-256 (txid, block hash, merkle nodes); `bitcoin_hashes` is CC0,
  which the licence gate refuses.
- Dev only: `proptest` =1.12.0 (MIT OR Apache-2.0, already in the
  workspace): property tests.
