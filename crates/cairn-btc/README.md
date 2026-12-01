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
  script at least the amount, final at the payee's tip: no lock time above
  it, no time lock, no enabled BIP-68 relative lock; feerate checked when
  input amounts are known).
- `sig`: signature checks. BIP-143 digest (segwit v0), BIP-341 key path
  digest, strict DER (Bitcoin Core `IsValidSignatureEncoding`), low S,
  compressed keys, BIP-340 Schnorr. Supported spent outputs: P2WPKH, P2WSH of
  a single key, P2TR key path; anything else fails closed. Offers accept
  only SIGHASH_ALL (ECDSA) and SIGHASH_DEFAULT or SIGHASH_ALL (Taproot).
- `chain` (B0-U3): 80-byte headers, compact targets and proof of work as
  Bitcoin Core's `DeriveTarget`, header work, a bounded regtest header chain
  from a checkpoint (link, bits, proof of work, most work wins, minimum work
  before any query, oldest headers dropped at the cap), merkle roots and
  branches (duplicate-last-node rule, CVE-2012-2459 phantom refused, 64-byte
  transactions refused). Regtest work is flagged as having no security value.
- `ladder` (B0-U4): the payee's status ladder (Offered, Funded at h, Relayed,
  Confirmed n, Final, Conflicted), derived from checked evidence and the
  current chain; Conflicted is terminal; a gateway's word gives Relayed only
  on top of Funded, and a "conflict" report clears it. An offer is recorded
  only when every input's signature verifies against the spent outputs the
  PayOffer states, and its feerate from those amounts is at least the
  minimum; a funding proof must show exactly those outputs. A refused offer
  gets a PayAck (`ladder::refusal`). Every step's text says regtest.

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
| BIP-341, bitcoin/bips `fdcd8024595bc1e97db73883e716dbb91627c371` (SigMsg, hash types, secp256k1 order) | `463690d4c409587759c0ff6e8b8fc3a2bf6cb2cdda0c06ff193d317e0ed898ec` |
| BIP-341 wallet test vectors, same commit (`bip-0341/wallet-test-vectors.json`, key path spending) | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` |
| BIP-340, same commit (tagged hashes) | `17d64d6dc6bc97f4ecf178697bf810b92aa2a9e41ef13db809c25bc44a9b8109` |
| BIP-68, same commit (relative lock time, version 2 and the disable flag) | `ec5a50cc66fff7b4e4bc1f2e24587d7876649d1b5329ef73ffa2e5a3f647281b` |
| Bitcoin Core `src/script/interpreter.cpp`, bitcoin/bitcoin `1ea904d983f8841c28cb8240c576e46ac2efe529` (`IsValidSignatureEncoding`) | `2ab0e483f929e5250dae98c8f219978b5a12ef825c51200d45ec8452d340db6f` |
| Bitcoin Core `src/script/script.h`, same commit (`LOCKTIME_THRESHOLD`) | `ac53d94d54419a642a70640d88fee69ff86b45d492427a0738a29da4e241dea3` |
| Bitcoin Core `src/primitives/transaction.h`, same commit (`SEQUENCE_FINAL`, `SEQUENCE_LOCKTIME_DISABLE_FLAG`) | `d7702643079dece1da925871be4e0786d861caea0235a138eef73c6bdc804e4a` |
| Bitcoin Core `src/consensus/tx_verify.cpp`, same commit (`IsFinalTx`) | `45de31c846d87b202b46f1e314cbd07869c0b3e598cdc7b18342e2fe24de3fc0` |

The signature vectors (`tests/vectors/bip143_sighash.txt`,
`bip341_keypath.txt`) are written by `scripts/btc_sig_vectors.py`, which
checks each BIP-143 sighash against the double SHA-256 of the BIP's preimage
and each BIP-341 sighash against the tagged hash of the file's sigMsg before
writing anything.

Hashes, sizes, merkle branches and header work in the vectors were computed
with python3.11 `hashlib`, independently of this crate.

## Not done (harden later)

Script types beyond P2WPKH, P2WSH single-key and P2TR key path (P2SH
wrapped, multisig, Taproot script path, all refused); a terminal step for an
offer whose funding proof contradicts its stated outputs (today the proof is
refused and the record stays Offered); header timestamp rules (median time
past, future limit); coinbase maturity; Liquid (the codec accepts its network byte; nothing parses Liquid
transactions); the ferry on type 0x03 (B1-U1); regtest vectors from a real
`bitcoind` (B0-U6); an independent oracle and review of each unit, and the
mutation passes the plan asks for.

## Dependencies

- `sha2` =0.11.1 (MIT OR Apache-2.0, already in the workspace): SHA-256 for
  double SHA-256 (txid, block hash, merkle nodes); `bitcoin_hashes` is CC0,
  which the licence gate refuses.
- `k256` =0.14.0 (Apache-2.0 OR MIT, already in the workspace through the
  wallet link), features `ecdsa` and `schnorr`: secp256k1 ECDSA and BIP-340
  verification for the signature checks; the CC0 `secp256k1` bindings are
  refused by the licence gate. The `schnorr` feature adds no crate to the tree.
- `ripemd` =0.2.0 (MIT OR Apache-2.0, already in the workspace): RIPEMD-160
  for HASH160 of a P2WPKH key.
- Dev only: `proptest` =1.12.0 (MIT OR Apache-2.0, already in the
  workspace): property tests.
