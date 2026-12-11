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
  so that what was fixed after seeing the Rust stays visible.
