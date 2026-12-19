# Artifact integrity

Hashes are SHA-256, recomputed on 2026-12-19 over the tree at commit
`231e3d825e9f650a63bc5fd1a7159cf833650553` (head of pull request 1,
branch `claude/project-thread-d8gyhl`; CI green there) by this command:

```sh
for f in <file> ...; do git show 231e3d8:"$f" | sha256sum; done
```

A later commit that changes a listed file (this refresh itself changes
`README.md`) has another hash; the table describes `231e3d8`. If a file's
hash at `231e3d8` differs from the table, it is not the text this package
describes. AI-written, no human review. The table of 2026-11-26 (over
`daa0fea`) is replaced; eight of its hashes are unchanged (the
specification, the threat model, the three expected-result files and the
three results files).

The repository's own manifest, `protected.sha256` (the specification, the
threat model, the model expected-results files and the known-answer
vector data), is enforced on every push by
`python3.11 scripts/check_protected.py --require-core protected.sha256`
inside `make verify`. Changing a listed file requires changing the
manifest in the same commit, which is what a reviewer looks for.

| File (at `231e3d8`) | SHA-256 |
|---|---|
| `docs/spec/cairn-wire-v0.3.md` (frozen, revision 6) | `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894` |
| `stages/00_design/output/threat_model.md` | `9465e5fed55f21de00dbb995e0d8871a41a9b3875df6b400484c099075ddfeef` |
| `stages/00_design/output/revision7_rulings.md` | `fff757ce0f0f16b4647f464df896fe730b39363f5cc9d4f9df26b712d07ff6f5` |
| `stages/00_design/output/decisions.md` | `b7bed1392a8330e5533278d0a4275b5532cb3b6754ba4582119f2303209fa736` |
| `stages/00_design/output/council_2026-11-30.md` (AI council, not a review) | `0a56677145b3d5d56ec7a6d625ef7bea341e474f758f9a97c8e5f110da1bf667` |
| `docs/spec-drafts/v0.4/pq-rekey-c1a.md` (C1a rule list, draft) | `726d273bd09fdc3a87ff93026d6f3b9256d3c6c4475ba2bd4b9cb03ac7850062` |
| `docs/pq-claims.md` | `db64fb8f2dbf1b97da666edf33af5ad7f51cdddd56179159f11e45d06e7fd6e6` |
| `model/expected.json` (pairing + messages + healing) | `4db8f49e90818794690c9f25dbcd9ce88d269a3774411e5de7f44a708491a630` |
| `model/expected_phase1.json` (absorb queue, two epochs) | `f3e5ef63dfef7ff3b3f9a52d65ef7a63d8338018cb325c75c6425ed3c05178da` |
| `model/expected_roles.json` (role-mixed runs) | `6f18ae51b27c9cfdec86fae93ea8b68d31978f2bd0f5893415e402dbc92ece65` |
| `model/expected_pq.json` | `a34d7583358699a9e9fc538770ca1824ac7c5dd8e55d14d7628e3a5faf3c4fca` |
| `model/expected_contacts.json` | `38c295cdd945a034b42aefe0fd273e0ba9cf4aedbfd6d584cf976240e6ec9ff6` |
| `model/results.txt` | `aa1a2e87771e1c540ff895b8146fd5407374076b42660f75534cf45ae14d1bca` |
| `model/results_phase1.txt` | `f2dbf483ae91e5a25a62d3b4f961996895bb860d9490fef4f4eab20ab3ba1063` |
| `model/results_roles.txt` | `5127cdae50af970a11263bb44fff9342a7bd344aa31cbc9362a158ebe6f575e3` |
| `README.md` (status table) | `2cc76c8bd39db3cb57fcc77dc2e457bfebae9bb2a556beab407f51272c8f86a9` |
| `docs/status.md` (live status page) | `02dd8ecb113052d064fd2e2a68f4a9c8b3199d75120ec92a0dd98d5b29340650` |

To verify on a checkout of the repository:

```sh
git checkout 231e3d8
shasum -a 256 docs/spec/cairn-wire-v0.3.md stages/00_design/output/threat_model.md \
  model/expected.json model/results.txt
python3.11 scripts/check_protected.py --require-core protected.sha256
```

The ProVerif sources themselves (`model/*.pv`, `model/pairing_lib.pvl`)
are inputs to `make model`, whose expected-result files above are
hash-protected; a results file is copied into the tree only on a full
match against its expected file (`scripts/check_model.py`).
