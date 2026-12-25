# cairn-registry

Sans-I/O checkpoint-gossip client for the Cairn key registry contract
(`registry/` at the repository root). **Unaudited. The contract is never deployed;
local anvil only. No security claim.** `no_std` with `alloc`, no `unsafe`, builds for
`riscv32imac-unknown-none-elf`. It verifies; it never signs.

Design and rulings: decision of 2026-11-23 in `stages/00_design/output/decisions.md`
and `registry/README.md`.

## Interface

| Item | What it does |
|---|---|
| `IdentityKey::parse` | Parses the spec §5 identity public key frame (version 0x01, suite 0x01, Ed25519 key, ML-DSA-65 key; 1,986 bytes) and computes `identity_fp = SHA-256("cairn/v1/fp/identity" \|\| frame)`. The registry identity is that fingerprint. |
| `entry_message` | The signed message: `"cairn/registry/v1/entry" \|\| chain_id(32) \|\| address(20) \|\| identity(32) \|\| version(u64 BE) \|\| bundle_hash(32)`. Binding chain id and address stops an entry being replayed into another deployment. |
| `verify_entry` | True only if the entry names the key's identity, the signature field is exactly `sig_ed25519 \|\| sig_mldsa65`, and both verify (cairn-primitives `ed25519_verify` strict, `mldsa65_verify` empty context). |
| `resolve` | The status of an identity, by version and independent of log order: invalid entries and version 0 ignored; two valid entries with one version and different hashes are `IdentityConflict`; else a valid tombstone (hash 0) at any version is `Revoked` (terminal, even while lower versions are missing); else the top of the contiguous valid prefix `1..=k` is `Current`, and versions above `k` are pending. No valid version 1 is `NotRegistered`. |
| `next_head`, `Checkpoint` | `head' = SHA-256("cairn/registry/v1/head" \|\| head \|\| identity \|\| version \|\| bundle_hash \|\| signature)`, the contract's rule; the genesis head is 32 zero bytes. |
| `bundle_hash` | `SHA3-256("cairn/registry/v1/bundle" \|\| bundle)`. |
| `Client` | `new` takes the watched identity keys (at most `max_watched`). `ingest` the log in order: heads for all entries, and only valid, distinct entries of watched identities are kept, at most `max_kept` per identity; an identity that would exceed it is refused alone (`lookup` gives `CapacityExceeded` for it) while the heads and the other identities go on. `observe(source, checkpoint)`: per source (at most `max_sources`), a latest report, replaced by its next one, and a high-water report that a lower report never lowers. `confirmed` and `lookup` answer only when no conflict is active, no source's high-water report is ahead of the local log (`Stale`; cleared by syncing or by `forget_source`), and at least `min_sources` (at least 2) distinct sources report exactly the local checkpoint (`NotConfirmed` otherwise). One count with two heads, between the local log and a report or between two reports, is `Conflict`: active until `forget_source` drops a source it involves; every record stays in `conflict_history`. |

The log itself has no bound:
`max_entries` is the number of recent heads held, 32 bytes each. Junk past it costs the
client no memory and blocks neither a lookup nor a later revocation. What this gives up: a
report whose count is below the oldest head held cannot be checked for a split view. It is
refused as `TooOld` and that source confirms nothing until it reports again. A split below
that count still shows at every later count, because each head hashes the one before.

Every error is a refusal with no partial result (R9). Bounds: `max_entries`,
`max_sources`, `max_watched`, `max_kept`, and the contract's 4,096-byte signature bound; entries the
contract would refuse are `MalformedEntry` (the source serving them lies).

## Labels

`cairn/registry/v1/entry`, `cairn/registry/v1/head` and `cairn/registry/v1/bundle`
are registry-local. They are not in the v0.3 label registry (spec §3, frozen), which
covers the wire protocol; they start `cairn/registry/`, so none is a prefix of a v0.3
label or the reverse. Registering them is a finding for spec v0.4.
`cairn/v1/fp/identity` is the v0.3 label, used for its v0.3 purpose.

## Sources of constants

Spec `docs/spec/cairn-wire-v0.3.md`, SHA-256
`24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`: label line 73,
frame lines 137 to 142, `identity_fp` line 144, Ed25519 sizes line 46, ML-DSA-65
sizes line 47. Key and signature lengths in code come from the libraries' types
(cairn-primitives); `tests/resolve.rs` `sizes_match_spec` asserts them against the
spec lines.

## What the tests show

- `tests/split_view.rs`: the plan's C2 end state. A malicious operator shows Bob a
  view in which the victim's key rotation is replaced by junk (same count). Without
  gossip Bob's own resolution would return the stale key; with gossip, Alice and Bob
  (and Bob through an independent relay) both detect one count with two heads and
  refuse. A withheld suffix makes Bob `Stale`; filling it with junk later is a
  conflict; the operator alone never confirms.
- `tests/resolve.rs`: forged entries in every form (junk, another key, truncated,
  overlong, other deployment, tampered field, only one of the two signatures valid)
  never block or replace the holder; equivocation fails closed; gaps and very high
  versions are pending; version 0 is ignored; replays are ignored; revocation is
  terminal and works after key theft.
- `tests/client.rs`: ordering, bounds, confirmation rules, conflict.
- `tests/review_fixes.rs`: the S6 review findings: reorder by a third party (any log
  order gives the same result; a pending tombstone revokes), a client living through
  many rounds, older ahead-of-log reports still checked, replaceable and forgettable
  sources with auditable evidence, kept entries limited to valid distinct ones, bounds
  on kept entries, sources and watched identities.
- `tests/junk_flood.rs`: junk past `max_entries` blocks no lookup and no later revocation;
  a report too old to check is said to be so and confirms nothing.
- `tests/props.rs`: random junk interleaved with the holder's entries never changes
  the result and never panics the client; random checkpoints never confirm a head
  other than the real one.
- `tests/fixture.rs`: `registry/test/fixtures/entries.json` is what this crate
  generates; the Foundry test appends it and gets the same heads.

## What this does not claim

Not audited; not a security claim. Sources must be authenticated channels, and their
independence is the caller's duty: the client counts distinct `SourceId`s and trusts
the caller's labels. An unauthenticated source can make the client refuse (a false
head is a conflict, a huge count makes it stale) until that source reports again or
`forget_source` drops it; forgetting a source is a trust decision for policy or a
human, never an automatic retry. A client must still
ingest and hash every junk entry, and lookups wait (`Stale`, `NotConfirmed`) while the log
grows faster than the client and its sources agree on a count. A client that only
ever hears one source never confirms. The identity public key reaches the client
off chain (plan C3); the registry does not distribute it.

## Dependencies

- `cairn-primitives` (workspace): SHA-256, SHA3-256, Ed25519 and ML-DSA-65
  verification.
- Dev only, all already in the lock file at these versions: `ed25519-dalek` =3.0.0
  (BSD-3-Clause) and `ml-dsa` =0.1.2 (Apache-2.0 OR MIT), test signers with
  deterministic keys, as in cairn-sim; `proptest` =1.12.0 (MIT OR Apache-2.0),
  property tests.
