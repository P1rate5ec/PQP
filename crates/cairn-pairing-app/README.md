# cairn-pairing-app

> **AI-written, no human review. Unaudited, not claimed secure.** Roadmap Phase 4,
> unit P4-CORE: the part of the pairing app that needs no phone and no human.

The phone side of Cairn, as a host library and a demo CLI (`cairn-pair`). Uses `std`;
`forbid(unsafe_code)`. Excluded from the bare-metal build (Makefile) and from the
entropy-site scan (`scripts/check_entropy_sites.py`, `HOST_ONLY_CRATES`), like the other
host-only crates: it never builds for a node.

- **Identity** (`Vault`): the spec §5 certification key pair (Ed25519 plus ML-DSA-65),
  stored as two 32-byte seeds and sealed under a passphrase (`vault.rs` documents the
  format). Export is `Vault::seal`, import is `Vault::open`; every secret field is
  `Zeroizing`.
- **Provisioning** (`Vault::on_key_report`): KEY_REPORT in, CERT_INSTALL out (spec §5,
  §6.1), with a fresh revocation preimage that stays in the vault. Every certificate
  passes cairn-core's own `check_cert_install` before it leaves. `Vault::revocation_frame`
  gives the contacts draft §17.5 REVOKE frame.
- **Optical secret** (`OpticalSecret`): the 34-byte QR frame of spec §6.1 byte for byte,
  and a 60-symbol typed code with a 3-byte check (this crate's own format). No QR
  rendering dependency.
- **Phone messages** (`phone`): PAIR_START (consumes the optical secret) and PEER_VERDICT
  (full §5 check plus the phone's clock).

The controller link framing is spec §6.1, through cairn-core's `ControllerMsg`.
cairn-wallet-link's protocol was not reused: it is an application protocol over a
Cairn session, not the phone-to-own-node link.

## The passphrase KDF is a placeholder

Argon2id is the intended KDF. No Argon2 crate is in the dependency tree, and adding one
is the owner's dependency decision. Until then `vault::placeholder_kdf` (an iterated
HMAC-SHA-256 chain, then HKDF-SHA-256, from cairn-primitives) derives the key. It is
**not memory-hard**; the sealed format's kdf byte (0xF0) names it so a later format can
migrate. Missing: an Argon2id crate (for example RustCrypto `argon2`, MIT OR Apache-2.0,
which would also bring `blake2` and `password-hash`).

## Tests

- `identity.rs`: seal/open, wrong passphrase, every flipped byte and truncation refused,
  stuck RNG refused, no seed window in the sealed blob.
- `provision.rs`: cairn-core installs the certificate; cairn-contacts accepts it and
  honours the app's REVOKE frame (own device and peer); refusals change nothing.
- `optical.rs`: QR frame, code round trip, every single-symbol typo and adjacent swap
  caught, malformed input refused without panicking, PAIR_START and PEER_VERDICT.
- `dump.rs`: the Phase 4 gate's dump test. Two nodes provisioned by two apps, paired in
  optical mode with the app as phone, ten messages over the cairn-sim channel; then no
  8-byte window of either identity's secret key material or any revocation preimage is
  in the raw medium, the decrypted store, or any byte that entered or left the node.
  RAM is covered by that input argument, not by a heap scan.
- `cli.rs`: `cairn-pair` end to end.

## Dependencies

- `cairn-core` (path): certificate constants, parser and install check; controller messages.
- `cairn-contacts` (path): revocation hash and REVOKE frame, so they match the node's reader.
- `cairn-primitives` (path): SHA-256, HMAC/HKDF-SHA-256, AES-256-GCM-SIV, X-Wing (demo node key).
- `ed25519-dalek` =3.0.0 (BSD-3-Clause): Ed25519 signing; already in the lock file.
- `ml-dsa` =0.1.2 (Apache-2.0 OR MIT): deterministic ML-DSA-65 signing; already in the lock file.
- `zeroize` =1.9.2 (Apache-2.0 OR MIT): wiping secrets; already in the lock file.
- `getrandom` =0.4.3 (MIT OR Apache-2.0): the operating system's random source; already in
  the lock file (through libcrux-ml-kem's `rand`). No new crate enters the tree.
- Dev: `cairn-core` with `pairing`, `cairn-store` with `test-util`, `cairn-sim` (path), for the dump test.

## Demo

```
export CAIRN_PAIR_PASSPHRASE='a long demo passphrase'
cairn-pair init vault.bin
cairn-pair demo-key-report kr.bin
cairn-pair provision vault.bin kr.bin ci.bin 1800000000 1900000000
cairn-pair show vault.bin
cairn-pair optical
cairn-pair scan <code>
```

The demo passes the passphrase in the environment; a product would not.
