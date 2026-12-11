# Independent reference model (wire format, partial)

AI-written (Claude Opus 5.5, session of 2026-12-11), no human review. Nothing
here is audited; agreement with the Rust shows the two implementations read
the specification the same way, not that either is right.

## What it is

`refmodel.py` is a second implementation of parts of the Cairn wire format,
written in Python 3.11 with the standard library only, from these sources and
no others:

- `docs/spec/cairn-wire-v0.3.md` (frozen; cited in the code as `spec:LINE`);
- the v0.4 drafts under `docs/spec-drafts/v0.4/` (read for changes to §7.1,
  §11 and §12; they change none of the parts modelled here).

**Independence record.** No file under `crates/` (code, READMEs, tests or
vectors) was opened before the model and its self-tests were committed. The
commit that holds the model as first written is named in the section
"Provenance" below. The differential harness (`scripts/refmodel_diff.py` and
the Rust emitters) was written after that commit, with the Rust in view.

## Functions covered

| Spec | Model function | Notes |
|---|---|---|
| §7.1, §7.4 steps 1-2 | `parse_frame`, `assemble_frame` | M-01 before M-02 (numbered steps) |
| §7.1 plaintexts, §7.4 step 6, §13 M-06, M-07 | `validate_plaintext`, `encode_resync` | M-07 only for the block bound; epoch liveness needs state |
| §7.2, §7.6 | `next_block_key`, `block_key`, `message_entry`, `split_entry`, `resync_entry`, `counter` | HKDF-Expand per RFC 5869 via `hmac` |
| §11 header, C-01..C-04, C-06 | `encode_chunk_header`, `decode_chunk_header`, `parse_chunk_plaintext`, `braid_object_check`, `braid_object_id` | returns every violated row |
| §11 sender | `chunk_payload_len`, `chunk_k`, `chunk_params_ok`, `data_chunks`, `model_chunk` | parity uses the model's own code, see A1 |
| §11 R6 | `model_rebuild` | any k distinct chunks, never fewer |
| §11 reassembler binding, C-05, C-07, C-08 | `ModelReassembler` | abstract outcomes |
| §10.5 | `p_complete`, `budget`, `allowances`, `epoch_chunk_counts` | exact rational arithmetic |

Not covered: AEAD (AES-256-GCM-SIV is not in the standard library and no
cited vectors were in reach without opening `crates/`); §12 airtime (the
specification gives no time-on-air formula: §12 defers it to "Task 4's airtime
crate", spec:1015, so no airtime number is a pure function of the spec).

Self-tests: `scripts/tests/test_refmodel.py` (run by `scripts/run_py_tests.py`).
They reproduce every number of the §10.5 table (spec:928-931), the worked
example (spec:933) and the allowance overshoot statement (spec:924).

## Spec ambiguities found while writing the model

- **A1 (spec:975).** "systematic Reed-Solomon, chosen in Task 6 Step 1": the
  field, polynomial and evaluation points are not in the specification, so
  parity chunk bytes are not specified. The model's code (GF(2^8), 0x11d,
  Lagrange evaluation at x = index) is its own choice. Only data chunks and
  the any-k-of-n property can be compared.
- **A2 (spec:1045-1048).** No order among C-01 to C-04 when one chunk breaks
  several rows. The model returns every violated row; a differential test
  accepts any one of them.
- **A3 (spec:924).** "preferring the more balanced pair on a tie" does not
  break a tie between two equally balanced pairs (for example 12 + 11 and
  11 + 12). The model returns all of them.
- **A4 (spec:975 vs spec:1048).** The sender's k is `ceil(len / payload)`, but
  C-04 only rejects `object_len > k x payload`; a non-Braid chunk whose k is
  larger than needed passes every row. The model accepts it.
- **A5 (spec:974, 1049, 1052).** When a chunk both repeats a held index and
  differs in k, length or payload length, the spec does not say whether it is
  C-05 or a C-08 duplicate; nor whether a chunk of a recently completed id with
  a different header is C-05 or C-08. The model answers C-05 for a held
  object and duplicate for a completed id.
- **A6 (spec:1031, 1045).** M-06 "CHUNK shorter than 38" and C-01 "shorter
  than 6 + 32" are the same condition under two rows.

## Provenance

- Model and self-tests as first written: commit
  `74a5042423c22c7fc09a428fed2e11c700ee488e` on branch `work/refmodel`
  (parent `f5d501e`). Up to and including that commit, no file under
  `crates/` had been opened by the author in this session; the only
  information about the Rust used was the list of directory names that
  contain a `tests/vectors/` directory (from `find`), not their contents.
- Later changes to `refmodel.py`, if any, are listed below with the reason,
  so that what was fixed after seeing the Rust stays visible. None so far:
  `refmodel.py` is unchanged since that commit.

## Differential test against the Rust

`python3.11 scripts/refmodel_diff.py --n N` writes N seeded inputs per kind,
runs the ignored Rust emitter `crates/cairn-core/tests/refmodel_emit.rs`
(release build) on them, and compares every output with this model. Object
bytes are not passed: both sides derive them from the input seed with
SHA-256 in counter mode. Key and nonce of an entry are compared without
exposing them: the Rust seals one plaintext under its own entry and under an
entry built from the model's 48 bytes (`Entry::from_bytes`); AES-256-GCM-SIV
is deterministic, so equal frames mean equal key and nonce.

| Kind | Rust under test | Model | Compared |
|---|---|---|---|
| hdr | `cairn_chunk::Reassembler::push`, fresh | `parse_chunk_plaintext`, `ModelReassembler` | reject (any C-01..C-04 = `BadHeader`) or accept; object when k = 1 |
| chunker | `cairn_chunk::Chunker::new`, `chunk_at`, `Reassembler` | `data_chunks`, `model_chunk` | errors, k, all data chunks; all 255 - k parity chunks on every 50th input; any k distinct chunks rebuild the object; k - 1 distinct chunks plus repeats never complete |
| stream | `Reassembler` with `max_objects` 1 to 3, `discard` | `ModelReassembler` | every push and discard result: C-05, C-07, duplicates, completed-id memory of 16, rebuilt objects |
| frame | `open_frame` with no candidates | `parse_frame` | M-01, M-02, else M-03 |
| plain | `Plain::parse`, `Plain::encode` | `validate_plaintext` | M-06 or the decoded fields and the re-encoding |
| chain | `SendChain::new`, `next_entry` (1 to 100 entries) | `next_block_key`, `message_entry` | every tag; key and nonce of the last entry |
| resync | `resync_entry` | `resync_entry` | tag; key and nonce |
| profiles | `MESHTASTIC`, `MESHCORE`, `RETICULUM`, `FAST_LINK`, `rekey::params_for` | `PROFILES`, `epoch_chunk_counts`, `allowances` | max frame, P, 20% and 40% allowances; C1a 20% allowances with the draft's object lengths (`pq-rekey-c1a.md:29-30`) |
| budget_py | (no Rust) `scripts/r7_budget.py`, `scripts/m5c1a_budget.py` | `budget`, `allowances` | K_A, K_B from 1 to 12 at q = 0.8, 0.6, 0.5, 0.9 |

The harness was checked against planted faults in the model (wrong label,
payload maximum, flags set, completed memory of 15, cap row, k maximum,
frame overhead, field polynomial 0x12b): each one produced disagreements.

## What the comparison settled

- **A1.** On every parity comparison (18,364 valid inputs of the 1,000,000
  run, covering every k from 1 to 64) the Rust parity chunks (`reed-solomon-erasure` 6.0.0,
  `galois_8`) equal the model's (GF(2^8) with 0x11d, Lagrange evaluation at
  x = index). The specification still does not name the code, so a third
  implementation could not know it from the text; recommended for v0.4.
- **A2.** The generic reassembler folds C-01 to C-04 into one `BadHeader`;
  the order is fixed for the rekey path by ruling R7-18 (cited in
  `crates/cairn-core/src/braid/transport.rs`), outside this model.
- **A3.** `scripts/r7_budget.py` breaks a remaining tie by the larger
  product; the C1a draft (`pq-rekey-c1a.md:243`) gives the larger allowance to
  the ek receiver. Every Rust and script value lies in the model's tie set.
- **A4, A5.** The Rust makes the same choices as the model: k larger than
  needed is accepted; a completed id answers duplicate before any
  consistency check; a held object answers C-05 before a repeated index.

## Run of 2026-12-11 (seed 1, commit 785dc60 plus this README)

`python3.11 scripts/refmodel_diff.py --n 1000000 --parity-every 50 --budget-max-k 12`

| Kind | Inputs | Disagreements | Wall time |
|---|---|---|---|
| profiles | 4 | 0 | 0.5 s |
| budget_py | 576 | 0 | 51 s |
| hdr | 1,000,000 | 0 | 19 s |
| frame | 1,000,000 | 0 | 11 s |
| plain | 1,000,000 | 0 | 21 s |
| resync | 1,000,000 | 0 | 23 s |
| chain | 1,000,000 (each 1 to 100 entries) | 0 | 553 s |
| stream | 1,000,000 | 0 | 1,303 s |
| chunker | 1,000,000 (80,109 invalid parameter sets; parity on 18,364) | 0 | 1,328 s |

No disagreement, so no Rust bug, model bug or spec ambiguity was found by
comparison; the ambiguities above were found by reading the specification.
Agreement means the two readings coincide on these inputs, nothing more.
