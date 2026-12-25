# cairn-chunk

Splits an object (for example a 1,088-byte key-exchange ciphertext) into
erasure-coded chunks that each fit one LoRa packet, and rebuilds it from any `k`
of them (requirement R6). `no_std` with `alloc`, no `unsafe`.

## Chunk format

`object_id u16 BE | k u8 | index u8 | object_len u16 BE | payload`
(`CHUNK_HEADER_LEN` = 6). Indices `0..k` are data, `k..255` are parity, so one
object emits at most 255 chunks. The payload length is not in the header: the
receiver takes it from the first chunk and rejects a later chunk of another
length as `InconsistentHeader`. The last data chunk is zero-padded and
`object_len` truncates the rebuilt object. Chunks are not authenticated here.
The specification (§11) carries each one inside an encrypted frame; that path through
the `cairn-core` session is not built yet.

Limits: payload 32 to 249 bytes per chunk, `k <= 64`, object at most 16,384
bytes. The reassembler enforces the same payload range on receive (`BadHeader`).

## Erasure code decision

`reed-solomon-erasure` 6.0.0 with `default-features = false` was tried first, as
the plan requires:

```
cargo build -p cairn-chunk --target riscv32imac-unknown-none-elf
   Compiling reed-solomon-erasure v6.0.0
   Compiling cairn-chunk v0.0.0
    Finished `dev` profile [unoptimized + debuginfo] target(s)
```

It builds for the bare-metal target, and `cargo deny check licenses advisories`
passes with it, so it is used; no in-crate Reed-Solomon was written. It is a
systematic code over GF(2^8): chunks `0..k` are the data itself, and any `k` of
the 255 chunks rebuild the object.

## Dependencies

- `reed-solomon-erasure` =6.0.0 (MIT): the GF(2^8) Reed-Solomon encoder and decoder.
- Dev only: `cairn-sim` (seeded lossy channel for the completion tests) and
  `proptest` =1.12.0 (property tests).

## Memory bound

An object in progress holds at most `k` distinct chunk payloads; once `k` are held
it is rebuilt and the payloads are freed. A reassembler therefore holds at most
`max_objects * 64 * 249` payload bytes. It never evicts an object in progress to
make room: a chunk for a new object when `max_objects` are in progress is
`BufferFull` (so `max_objects` of 0 refuses everything). It remembers the last 16
completed object ids, and a chunk for one of them returns `Ok(None)`. Rebuilding
allocates a table of 255 shard slots, transient.

`Chunker::chunk_at(index)` returns the chunk for any index the header allows (0 to
254, data then parity) and is deterministic: the same index gives the same bytes
however often `next_chunk` was called, so a sender can restart emission at index 0
(specification section 10.5). It does not move the `next_chunk` position; index
255 is `BadHeader`. The chunker computes a parity shard when it is asked for, that shard
only, with an encoder it builds for that call and then drops; it keeps no parity. The reassembler keeps no
`ReedSolomon` instance between `push` calls: it builds one for each rebuild and
drops it when the rebuild returns. The library caches one decode matrix per
distinct erasure pattern, up to 254 of them (about 1 MB at k = 64), for the life of
an instance; a long-lived instance would break the memory bound below under hostile
chunk patterns. Rebuilding moves the held payloads instead of cloning them.

The rebuild-failure case (`ChunkError::Internal` from a rebuild) is covered by the
unit test `rebuild_failure_is_internal_not_inconsistent_header` in `src/lib.rs`,
because it is not reachable through the public API.

`ChunkError::Internal` means the erasure code failed on input that passed every
check (a bug or a broken dependency); it is never a verdict on the sender's
chunks. A failed rebuild reports it and the object is dropped.

The chunker keeps a padded copy of the object. A parity request adds, for that
call, the encoder's matrix (at most 255 * 64 bytes, and working copies of it) and one
row of coefficients per parity index up to the one asked for. Until 2026-12-24 it
computed all `255 - k` parity shards at once (up to 63 KB), and the rekey of
`cairn-core`, which makes a `Chunker` per chunk, did so for every parity chunk.

## Completion rates (2,368 bytes, payload 206, k = 12; 2,000 seeds)

Measured in `tests/completion.rs`: 1,984 complete at 20% independent loss with a
budget of 20 chunks, 1,985 at 40% with 30, 1,984 under `BURSTY_16` with 30. Under
`BURSTY_16` a budget of 20 falls below 1,900. These are this crate's own test
figures for one object. The per-carrier budgets are the rule and table in
specification section 10.5 (Meshtastic 20 at 20% loss and 28 at 40%, for example);
burst-loss budgets are measured in Phase 1.

## Security contract for callers

- This layer does not authenticate anything.
- A caller MUST push only chunks that passed authenticated decryption, and MUST
  keep one `Reassembler` per authenticated session (specification section 11),
  dropped when the session is replaced, never one shared across sessions or peers.
- The first chunk seen for an id fixes `k`, the object length and the payload
  length. Without the rule above, one forged chunk can block an object (squatting
  its id and slot) or replace it (a forged same-id object completes first).
- The completed set of 16 ids only suppresses late duplicates. It is not replay
  protection; that belongs to the frame layer above.
- Objects in progress never expire on their own and are never evicted to make
  room. The caller must call `discard(object_id)` when it abandons a transfer or
  an epoch ends. `discard` frees the payloads, returns whether an object was
  dropped, and does not add the id to the completed set.
- The memory bound (`max_objects * 64 * 249` payload bytes) covers held payloads
  only. Rebuilding needs extra transient memory, bounded from the code (not
  measured) at about 74 KB for the largest object. The components that sum to it:
  a copy of the held payloads (up to 15,936 bytes), the rebuilt data shards (up to
  15,936 bytes), the output object (up to 15,936 bytes), the 255-slot shard table
  (6,120 bytes at 24 bytes a slot on a 64-bit host), and the code matrix (255 x 64
  = 16,320 bytes) plus its inverse (64 x 64 = 4,096 bytes): 47,808 + 6,120 +
  20,416 = 74,344 bytes. The matrix sizes come from the library's design, not from
  a measurement. It is freed when `push` returns.
