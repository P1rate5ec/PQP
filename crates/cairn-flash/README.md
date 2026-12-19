# cairn-flash

AI-written, no human review. Plan unit P3-FLASH (Phase 3, `docs/roadmap.md`).

The state store's `Medium` (`crates/cairn-store`, specification §8) over NOR
flash. `Nor` is the part: programs clear bits (1 to 0) only, erases set a
whole block to `0xff`, and no operation is atomic. `FlashMedium<F: Nor>` lays
the store out on it. A device driver for the ESP32-S3 SPI flash implements
`Nor` later; until then every test runs on a simulated part
(`tests/common/mod.rs`, test code only, not in any firmware image).

**Why a new crate.** `cairn-store`'s `medium.rs` says a device medium is a
later crate; keeping it apart leaves the reviewed store code unchanged and
lets the firmware pull in the medium without the store's `test-util`
instruments.

`no_std` with `alloc`, `forbid(unsafe_code)`, builds for
`riscv32imac-unknown-none-elf` (the gate's bare-metal line) and for
`xtensa-esp32s3-none-elf` (`make build-esp32s3`, outside the gate).

## Layout

In erase blocks from offset 0: `ring_sectors` key-ring sectors, then two
fixed slots (A, B) of `blocks_per_record_slot` blocks for each record id
`0..record_ids`.

- **Key ring.** Each sector holds `erase_size / 50` key locations. A key is
  destroyed by programming its location to zero in place (§8 case a) and
  reading it back. A sector is reclaimed by copying its live slots to another
  sector and then erasing it (case b); the reclaim starts while one sector's
  worth of erased locations is left (the algorithm of `cairn_store::mem`).
- **Record slots.** A 4-byte big-endian length, then the record frame. No
  log and no copy elsewhere: a write erases the slot's blocks (last first)
  and programs it; a destroy erases them. A slot reads as erased only when
  every byte is `0xff`.
- **Read-back.** Every program is read back. A key location that does not
  read back (a worn bit) is zeroed and another is used; a destroy that cannot
  clear a bit erases the sector after moving its live slots out. A record
  that does not read back is `Io`, so the store keeps the previous
  generation.
- A record id outside the layout reads as erased (the store's `format` reads
  every hot and cold id of 64 sessions); writing one is `Io`.

## Tests

- `tests/flash_dump.rs` (R10 on flash): a script of format, creates,
  commits, deletes (one at a freed index) and a reboot, on 256-byte erase
  blocks so the ring reclaims sectors. After every step that returns, and
  with a power cut (clean, then torn) at every device step followed by boot
  and the deletion of every listed session, a dump of the whole part holds no
  8-byte window of any wrapping key that is not the one live key of a listed
  record, and no window of any plaintext. Each listed record has exactly one
  key on the part. `cargo test -p cairn-flash --test flash_dump`.
- `tests/medium.rs`: the `Medium` contract, sector reclaim over 60 commits,
  a bit stuck at one in a key location and in a record slot.

- `tests/wear.rs` (the workload of `make wear`): two paired nodes
  (`cairn_core::node::Node` over `FlashMedium<SimNor>`, 4,096-byte erase
  blocks, 4 ring sectors, 3 blocks per record slot) exchange 300 user
  messages each way with no loss. It prints, per node, the frames sent and
  received, the bytes programmed, the blocks erased and the erase count of
  the most erased block. `scripts/flash_wear.py` turns that into years of
  life and fails under 5 years (`make wear`, outside `make verify`; it fails
  today). The test itself asserts only that the workload ran and delivered.
  Figure of record: `stages/03_verify/output/flash_wear.md`.

## Not shown here

- The store's conformance oracles (`conformance/tests/m1*.rs`) are written
  against `cairn_store::mem::MemMedium` and its operation log, not against
  the `Medium` trait, so they do not run on this medium. Running them here
  needs a test-medium trait (power cut at mutation n, reboot, dump, an
  operation log of key and record writes) implemented by both media, and the
  suites made generic over it: an edit of the oracles, so not done here.
- A worn record slot is not remapped: every commit into it fails, and at the
  next boot the session is out of service (S-04), not lost.
- A location with a bit stuck at zero and one at one cannot be cleared or
  erased; `destroy_key_slot` then returns `Io`.
- The simulation is not hardware. Whether the ESP32-S3's flash really gives
  up no old key after these operations is a Phase 3 hardware measurement.

## Dependencies

- `cairn-store`: the `Medium` trait this crate implements.
- `zeroize` (=1.9.2, MIT OR Apache-2.0, already in the tree): wipes the copies of the key ring the medium reads.
- dev: `cairn-primitives`: the `Entropy` trait the tests' seeded source implements.
- dev: `cairn-core` (workspace crate): the node that runs the message workload of `tests/wear.rs`.
