//! Milestone M2, finding M2-F5: no message key lies in a heap block at the
//! moment the block is given back (specification §7.2 "Each entry is erased
//! when used", §7.7 "M1 erasures": full state includes RAM).
//!
//! The allocator below looks into every block it is asked to free, and into
//! the old block of every reallocation, for the first 16 bytes of a chosen
//! key. It looks before it hands the block back to the system, records what
//! it found, and frees only then; the test asserts from that record.
//!
//! `unsafe` (controller's ruling on M2R-6). This file holds the only `unsafe`
//! in the repository's own code, because a `GlobalAlloc` cannot be written
//! without it. It is a host test in the conformance package, which is not a
//! member of the `forbid(unsafe_code)` workspace, and nothing here is built
//! for the node. The allocator never reads a block after freeing it. It also
//! never reads memory nobody wrote: every block is handed out zero-filled, and
//! a reallocation zero-fills the new block before copying the old bytes in, so
//! each byte the scan reads was written by this allocator or by the program.
//! (One caveat for a checker of the abstract machine: where the program
//! stores a value that has padding, the language calls the padding bytes
//! undefined again although the memory still holds the zeros or older bytes.)
//!
//! One test function only: the allocator's needle is process-wide state.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use cairn_conformance::spec;
use cairn_core::{NoAudit, Role, Session, SessionSeed, MESHTASTIC};
use cairn_primitives::{hkdf_expand_sha256, CheckedEntropy, Entropy, PrimError, SecretBytes};
use cairn_store::mem::MemMedium;
use cairn_store::Store;

const NEEDLE_LEN: usize = 16;
const SIZES: usize = 8;

static NEEDLE: [AtomicU8; NEEDLE_LEN] = [const { AtomicU8::new(0) }; NEEDLE_LEN];
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
static HIT_SIZES: [AtomicUsize; SIZES] = [const { AtomicUsize::new(0) }; SIZES];

struct Scan;

fn holds_needle(block: &[u8]) -> bool {
    block.windows(NEEDLE_LEN).any(|window| {
        window
            .iter()
            .zip(NEEDLE.iter())
            .all(|(byte, want)| *byte == want.load(Ordering::Relaxed))
    })
}

/// Record a block that is about to be given back, if it holds the needle.
/// Allocates nothing, so it cannot re-enter the allocator.
fn inspect(block: &[u8]) {
    if ARMED.load(Ordering::Relaxed) && block.len() >= NEEDLE_LEN && holds_needle(block) {
        let n = HITS.fetch_add(1, Ordering::Relaxed);
        if n < SIZES {
            HIT_SIZES[n].store(block.len(), Ordering::Relaxed);
        }
    }
}

// SAFETY: every request is served by the system allocator with the caller's
// own layout, so the `GlobalAlloc` contract holds because `System` upholds it.
// The only additions are that blocks are zero-filled when handed out and read
// (never written) just before they are handed back.
unsafe impl GlobalAlloc for Scan {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller guarantees `layout` has a non-zero size, which is
        // all `alloc_zeroed` requires. Zero-filling makes every byte of the
        // block initialised from the start.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as for `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller guarantees `ptr` is a live block of this
        // allocator with this `layout`, so it is valid for reads of
        // `layout.size()` bytes until it is freed below, and nothing else can
        // write to it meanwhile because the caller is giving it up. Every byte
        // was written by `alloc` (zeros) or later by the program.
        inspect(unsafe { core::slice::from_raw_parts(ptr, layout.size()) });
        // SAFETY: same guarantee; the block is not touched after this call.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `new_size` is non-zero and does not
        // overflow when rounded up to `layout.align()`, so this is a valid layout.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: `new_layout` has a non-zero size.
        let new = unsafe { System.alloc_zeroed(new_layout) };
        if new.is_null() {
            // The contract: on failure the old block is left as it was.
            return new;
        }
        let kept = layout.size().min(new_size);
        // SAFETY: `ptr` is a live block of `layout.size()` bytes and `new` a
        // fresh one of `new_size` bytes, so both are valid for `kept` bytes,
        // and two live blocks do not overlap.
        unsafe { core::ptr::copy_nonoverlapping(ptr, new, kept) };
        // SAFETY: as in `dealloc`: the old block is still live and is read
        // before it is freed.
        inspect(unsafe { core::slice::from_raw_parts(ptr, layout.size()) });
        // SAFETY: `ptr` came from this allocator with `layout`; it is not
        // touched after this call.
        unsafe { System.dealloc(ptr, layout) };
        new
    }
}

#[global_allocator]
static GLOBAL: Scan = Scan;

/// Run `work` while every block given back is searched for `needle`. Returns
/// the sizes of the blocks that held it (at most eight are remembered).
fn freed_blocks_holding<T>(needle: &[u8; NEEDLE_LEN], work: impl FnOnce() -> T) -> (T, Vec<usize>) {
    for (slot, byte) in NEEDLE.iter().zip(needle.iter()) {
        slot.store(*byte, Ordering::Relaxed);
    }
    HITS.store(0, Ordering::Relaxed);
    ARMED.store(true, Ordering::Relaxed);
    let out = work();
    ARMED.store(false, Ordering::Relaxed);
    let hits = HITS.load(Ordering::Relaxed);
    let sizes = HIT_SIZES
        .iter()
        .take(hits.min(SIZES))
        .map(|size| size.load(Ordering::Relaxed))
        .collect();
    for slot in &NEEDLE {
        slot.store(0, Ordering::Relaxed);
    }
    (out, sizes)
}

struct SeqEntropy {
    next: u128,
}

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.next += 1;
        let mut state = self.next;
        for chunk in out.chunks_mut(16) {
            chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
            state = state.wrapping_mul(0x9E37).wrapping_add(1);
        }
        Ok(())
    }
}

const SECRET: [u8; 32] = [0x5a; 32];

fn label(suffix: &str) -> String {
    spec::labels()
        .into_iter()
        .find(|label| label.ends_with(suffix))
        .unwrap_or_else(|| panic!("no label ending in {suffix}"))
}

/// The first 16 key bytes of `entry(j, i)` of the i2r chain of epoch 0, from
/// the specification's labels (§7.2, §9.1). Everything stays on the stack.
fn key_prefix(chain_label: &str, next_label: &str, msg_label: &str, j: u32, i: u8) -> [u8; 16] {
    let mut bk = [0u8; 32];
    hkdf_expand_sha256(&SecretBytes::new(SECRET), chain_label.as_bytes(), &mut bk).unwrap();
    for _ in 0..j {
        let mut next = [0u8; 32];
        hkdf_expand_sha256(&SecretBytes::new(bk), next_label.as_bytes(), &mut next).unwrap();
        bk = next;
    }
    let mut info = msg_label.as_bytes().to_vec();
    info.push(i);
    let mut entry = [0u8; 48];
    hkdf_expand_sha256(&SecretBytes::new(bk), &info, &mut entry).unwrap();
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&entry[..16]);
    prefix
}

fn seed(role: Role) -> SessionSeed {
    SessionSeed {
        role,
        s0: SecretBytes::new(SECRET),
        th: [0x11; 32],
        fp_i: [1; 32],
        fp_r: [2; 32],
    }
}

const NONE: Vec<usize> = Vec::new();

#[test]
fn m2_no_message_key_in_a_freed_heap_block() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(spec::frame_total("message entry"), 48);
    assert_eq!(
        spec::frame_fields("message entry")[0],
        ("key".to_string(), 32)
    );
    let chain = label("/chain/i2r");
    let next = label("/chain/next");
    let msg = label("/msg");
    assert_eq!(msg, "cairn/v1/msg", "the message label, not the resync one");
    let key = |j: u32, i: u8| key_prefix(&chain, &next, &msg, j, i);

    let mut rng = CheckedEntropy::new(SeqEntropy { next: 1 });
    let mut si = Store::format_keeping(MemMedium::new(4, 8), &mut rng).unwrap();
    let mut sr = Store::format_keeping(MemMedium::new(4, 8), &mut rng).unwrap();

    // Establishing: the receiver derives and stores block 0 of the i2r chain.
    let (r, sizes) = freed_blocks_holding(&key(0, 1), || {
        Session::establish(&mut sr, 0, [1; 32], seed(Role::R), MESHTASTIC, &mut rng).unwrap()
    });
    assert_eq!(sizes, NONE, "receiver establish freed key (0,1)");
    let mut r = r;
    let mut i =
        Session::establish(&mut si, 0, [2; 32], seed(Role::I), MESHTASTIC, &mut rng).unwrap();

    // The reviewer's measurement: one send of frame 0, searching for the key
    // of entry (0,1), which the next send will use.
    let (frame0, sizes) = freed_blocks_holding(&key(0, 1), || {
        i.send::<_, SeqEntropy>(&mut si, b"zero", &mut NoAudit, None)
            .unwrap()
    });
    assert_eq!(sizes, NONE, "send 0 freed key (0,1)");

    // The key a send has just used.
    let (frame1, sizes) = freed_blocks_holding(&key(0, 1), || {
        i.send::<_, SeqEntropy>(&mut si, b"one", &mut NoAudit, None)
            .unwrap()
    });
    assert_eq!(sizes, NONE, "send 1 freed its own key (0,1)");

    // The last entry of a block, through the end of the block and the entry
    // into the next one (a vector that shifts its tail keeps a copy of it).
    let (later, sizes) = freed_blocks_holding(&key(0, 31), || {
        (2..34u8)
            .map(|n| {
                i.send::<_, SeqEntropy>(&mut si, &[n], &mut NoAudit, None)
                    .unwrap()
            })
            .collect::<Vec<Vec<u8>>>()
    });
    assert_eq!(sizes, NONE, "sends 2..34 freed key (0,31)");
    // `later[k]` is frame k + 2: entry (0, k + 2) up to k = 29, then (1,0), (1,1).

    // Receiving: the key that opens the frame, and a key still held.
    let (_, sizes) = freed_blocks_holding(&key(0, 1), || {
        r.recv::<_, SeqEntropy>(&mut sr, &frame1, &mut NoAudit, None)
            .unwrap()
            .expect("frame 1 is delivered")
    });
    assert_eq!(sizes, NONE, "receive of frame 1 freed key (0,1)");
    let (_, sizes) = freed_blocks_holding(&key(0, 5), || {
        r.recv::<_, SeqEntropy>(&mut sr, &frame0, &mut NoAudit, None)
            .unwrap()
            .expect("frame 0 is delivered")
    });
    assert_eq!(sizes, NONE, "receive of frame 0 freed key (0,5)");

    // M2R-4. A block advance: accepting entry (1,0) moves the 30 unused
    // entries of block 0 into the skipped window, which grows from nothing
    // through several sizes on the way. Entry (0,31) enters the window first
    // and stays held, so it is in every block the window gives up while it
    // grows, and none of those blocks may still hold its key.
    let (_, sizes) = freed_blocks_holding(&key(0, 31), || {
        r.recv::<_, SeqEntropy>(&mut sr, &later[30], &mut NoAudit, None)
            .unwrap()
            .expect("entry (1,0) is delivered")
    });
    assert_eq!(sizes, NONE, "the block advance freed skipped key (0,31)");
    // Using one skipped key and then another: the first is erased where it
    // lies, the second stays held while the window closes the gap.
    let (_, sizes) = freed_blocks_holding(&key(0, 9), || {
        r.recv::<_, SeqEntropy>(&mut sr, &later[7], &mut NoAudit, None)
            .unwrap()
            .expect("the late frame under skipped key (0,9) is delivered")
    });
    assert_eq!(sizes, NONE, "using skipped key (0,9) freed it");
    let (_, sizes) = freed_blocks_holding(&key(0, 5), || {
        r.recv::<_, SeqEntropy>(&mut sr, &later[8], &mut NoAudit, None)
            .unwrap()
            .expect("the late frame under skipped key (0,10) is delivered")
    });
    assert_eq!(sizes, NONE, "using skipped key (0,10) freed key (0,5)");

    // Reloading from the store rebuilds the skipped window entry by entry,
    // growing it again; then the session is dropped.
    drop(r);
    let (r, sizes) =
        freed_blocks_holding(&key(0, 31), || Session::reload(&sr, 0, MESHTASTIC).unwrap());
    assert_eq!(sizes, NONE, "reload freed skipped key (0,31)");
    let (_, sizes) = freed_blocks_holding(&key(0, 5), || drop(r));
    assert_eq!(sizes, NONE, "dropping the session freed key (0,5)");
}

// ---- Appended by F0 (plan 2026-11-21, 4.1, N5; Q-18, owner-approved 2026-11-22).

/// The needle, the armed flag and the hit count are process-wide, and the test
/// harness runs test functions on parallel threads, so every test of this file
/// holds this lock for its whole run.
static SCAN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// N5 (plan 2026-11-21, 4.1): no heap block freed during a successful commit,
/// a failed commit (`fail_at`) or a block advance on receive holds the first
/// 16 bytes of a chain key, block key, entry key or RSK of the session.
#[test]
fn f0_staged_path_leaves_no_secret() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let chain = label("/chain/i2r");
    let next = label("/chain/next");
    let msg = label("/msg");
    let resync = label("/resync/i2r");
    let expand32 = |key: &[u8; 32], info: &[u8]| {
        let mut out = [0u8; 32];
        hkdf_expand_sha256(&SecretBytes::new(*key), info, &mut out).unwrap();
        out
    };
    let ck = expand32(&SECRET, chain.as_bytes());
    let rsk = expand32(&SECRET, resync.as_bytes());
    let bk1 = expand32(&ck, next.as_bytes());
    let prefix = |bytes: &[u8; 32]| -> [u8; 16] { bytes[..16].try_into().unwrap() };
    let mut needles = vec![
        ("CK_i2r", prefix(&ck)),
        ("RSK_i2r", prefix(&rsk)),
        ("BK_1", prefix(&bk1)),
    ];
    for (j, i) in [(0u32, 1u8), (0, 31), (1, 0), (1, 1)] {
        needles.push(("entry", key_prefix(&chain, &next, &msg, j, i)));
    }
    for (what, needle) in needles {
        let mut rng = CheckedEntropy::new(SeqEntropy { next: 1 });
        let mut si = Store::format_keeping(MemMedium::new(4, 8), &mut rng).unwrap();
        let mut sr = Store::format_keeping(MemMedium::new(4, 8), &mut rng).unwrap();
        let mut i =
            Session::establish(&mut si, 0, [2; 32], seed(Role::I), MESHTASTIC, &mut rng).unwrap();
        let mut r =
            Session::establish(&mut sr, 0, [1; 32], seed(Role::R), MESHTASTIC, &mut rng).unwrap();
        // Successful commits: 34 sends (block 0 into block 1) and their receipts
        // (the receiver's block advance).
        let (frames, sizes) = freed_blocks_holding(&needle, || {
            (0..34u8)
                .map(|n| {
                    let released = i
                        .send_message::<_, SeqEntropy>(&mut si, &[n + 1], 0, &mut NoAudit, None)
                        .unwrap();
                    released.frames[0].clone()
                })
                .collect::<Vec<Vec<u8>>>()
        });
        assert_eq!(sizes, NONE, "{what}: successful send commits");
        let (_, sizes) = freed_blocks_holding(&needle, || {
            for f in &frames {
                r.on_frame::<_, SeqEntropy>(&mut sr, f, 0, &mut NoAudit, None)
                    .unwrap();
            }
        });
        assert_eq!(sizes, NONE, "{what}: receipts and the block advance");
        // A failed commit, at each mutation of one send.
        for k in 0..3u64 {
            let at = si.medium().mutations() + k;
            si.medium_mut().fail_at(at, false);
            let (_, sizes) = freed_blocks_holding(&needle, || {
                let _ = i.send_message::<_, SeqEntropy>(&mut si, b"x", 0, &mut NoAudit, None);
            });
            assert_eq!(sizes, NONE, "{what}: failed commit at mutation {k}");
            si = Store::boot(si.into_medium().reboot(), &mut rng).unwrap().0;
            i = Session::load::<_, SeqEntropy>(&mut si, 0, MESHTASTIC, false, &mut NoAudit, None)
                .unwrap()
                .0;
        }
    }
}

// ---- Appended by M3 (plan 2026-11-21, 4.2 `m3-core-holds-no-message-queue`;
// R7-37 as reviewed; Q-18, owner-approved 2026-11-22).

/// The frozen specification, read for the send cap (never typed from memory).
const SPEC: &str = include_str!("../../docs/spec/cairn-wire-v0.3.md");

/// The number right after the one occurrence of `anchor` in the specification.
fn spec_number_after(anchor: &str) -> u32 {
    let hits: Vec<usize> = SPEC.match_indices(anchor).map(|(i, _)| i).collect();
    assert_eq!(hits.len(), 1, "one \"{anchor}\" in the specification");
    let digits: String = SPEC[hits[0] + anchor.len()..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().unwrap()
}

/// R7-37 (plan 4.2, hygiene clause of `m3-core-holds-no-message-queue`): the
/// core holds no message queue, so a body refused with `Err(Capped)` leaves no
/// copy behind. X (R, sending r2i) stands at block A + 240 with A = 0 (§7.6
/// "MUST NOT enter a block j >= A + 240"); five refused sends, three polls and
/// dropping the session free no heap block holding the body's 16-byte marker.
/// The body itself is on the stack, so only a copy the core made can be found.
#[test]
fn m3_refused_body_leaves_no_marker() {
    use cairn_core::codec::{decode_state, encode_state};
    use cairn_core::{CoreError, SendChain};

    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    const MARKER: [u8; NEEDLE_LEN] = *b"m3-refused-body!";
    let cap = spec_number_after("MUST NOT enter a block j >= A + ");
    let chain = label("/chain/r2i");
    let next = label("/chain/next");
    // BK_cap of the r2i chain of epoch 0 (§7.2: BK_0 = CK, BK_(j+1) =
    // Expand(BK_j, chain/next, 32)).
    let mut bk = [0u8; 32];
    hkdf_expand_sha256(&SecretBytes::new(SECRET), chain.as_bytes(), &mut bk).unwrap();
    for _ in 0..cap {
        let mut out = [0u8; 32];
        hkdf_expand_sha256(&SecretBytes::new(bk), next.as_bytes(), &mut out).unwrap();
        bk = out;
    }
    let mut rng = CheckedEntropy::new(SeqEntropy { next: 1 });
    let mut sx = Store::format_keeping(MemMedium::new(4, 8), &mut rng).unwrap();
    drop(Session::establish(&mut sx, 0, [1; 32], seed(Role::R), MESHTASTIC, &mut rng).unwrap());
    // The stored sending chain at the start of block A + 240, lease A + 240,
    // A = 0, through the codec; then a power cycle and `load`.
    let (hot, cold) = sx.load_session(0).unwrap();
    let mut state = decode_state(&hot, &cold).unwrap();
    state.hot.send = SendChain::restored(0, cap, 0, vec![], SecretBytes::new(bk), false, cap);
    state.hot.send_resync.acked = 0;
    let (hot, cold) = encode_state(&state).unwrap();
    drop(state);
    sx.commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
        .unwrap();
    let mut sx = Store::boot(sx.into_medium().reboot(), &mut rng).unwrap().0;
    let mut x = Session::load::<_, SeqEntropy>(&mut sx, 0, MESHTASTIC, false, &mut NoAudit, None)
        .unwrap()
        .0;
    assert!(x.view().capped, "X is capped at block A + 240");
    let mut body = [0x2eu8; 48];
    body[16..32].copy_from_slice(&MARKER);
    let (results, sizes) = freed_blocks_holding(&MARKER, || {
        (0..5u64)
            .map(|n| {
                x.send_message::<_, SeqEntropy>(&mut sx, &body, n, &mut NoAudit, None)
                    .map(drop)
            })
            .collect::<Vec<Result<(), CoreError>>>()
    });
    assert_eq!(results, vec![Err(CoreError::Capped); 5], "five refusals");
    assert_eq!(sizes, NONE, "the refused sends freed the marker");
    let (_, sizes) = freed_blocks_holding(&MARKER, || {
        for n in 5..8u64 {
            let _ = x.poll::<_, SeqEntropy>(&mut sx, n, &mut NoAudit, None);
        }
    });
    assert_eq!(sizes, NONE, "the polls freed the marker");
    let (_, sizes) = freed_blocks_holding(&MARKER, || drop(x));
    assert_eq!(sizes, NONE, "dropping the session freed the marker");
}

// ---- Appended for M4b (finding M4bR-1 of `rebuild_m4b_review.md`, 2026-11-25;
// the tests are the Stage E reviewer's, written into this file by the controller).

type FullStore = Store<MemMedium>;

/// A session with the whole §9 ratchet, with no block of its own traffic yet.
fn ratchet_session(role: Role) -> (FullStore, Session, CheckedEntropy<SeqEntropy>) {
    use cairn_core::FullSeed;
    let mut x0_rng = CheckedEntropy::new(SeqEntropy { next: 50 });
    let (x0, x0_public) = cairn_primitives::x25519::keygen(&mut x0_rng).unwrap();
    let mut rng = CheckedEntropy::new(SeqEntropy {
        next: if role == Role::I { 1 << 20 } else { 1 << 24 },
    });
    let mut store = Store::format_keeping(MemMedium::new(8, 16), &mut rng).unwrap();
    let peer = if role == Role::I { [2; 32] } else { [1; 32] };
    let seed = FullSeed {
        role,
        s0: SecretBytes::new([0x31; 32]),
        th: [3; 32],
        fp_i: [1; 32],
        fp_r: [2; 32],
        x0_public,
        x0_secret: (role == Role::R).then_some(x0),
        b_init: SecretBytes::new([0x32; 32]),
    };
    Session::establish_full(&mut store, 0, peer, seed, MESHTASTIC, false, &mut rng).unwrap();
    let session = exchanged(&mut store);
    (store, session, rng)
}

/// R7-C8 (design note section 13, category 1): the state a completed
/// capability exchange leaves (the peer's generation-1 statement accepted,
/// `acked` = 1), written into the fresh session's store and loaded, as the
/// M4b fixture `m4b/limit.rs::exchange` does; no message entry is used. Both
/// sides state the same profile.
fn exchanged(store: &mut FullStore) -> Session {
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let caps = &mut state.hot.counters.caps;
    assert_eq!(
        (caps.own_generation, caps.peer_generation, caps.acked),
        (1, 0, 0)
    );
    caps.peer_generation = 1;
    caps.peer = caps.own;
    caps.acked = 1;
    let (hot, cold) = cairn_core::codec::encode_state(&state).unwrap();
    store
        .commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
        .unwrap();
    let (session, released) =
        Session::load::<_, SeqEntropy>(store, 0, MESHTASTIC, false, &mut NoAudit, None).unwrap();
    assert!(
        released.frames.is_empty(),
        "a fresh session's load releases nothing"
    );
    session
}

/// Put `keys`, all confirmed, into the stored absorb queue, then power cycle.
fn load_with_queued_keys(
    mut store: FullStore,
    keys: &[[u8; 32]],
    rng: &mut CheckedEntropy<SeqEntropy>,
) -> (FullStore, Box<Session>) {
    use cairn_core::codec::{decode_state, encode_state};
    let (hot, cold) = store.load_session(0).unwrap();
    let mut state = decode_state(&hot, &cold).unwrap();
    for (epoch, key) in (1u64..).zip(keys) {
        state
            .cold
            .queue
            .push(epoch, SecretBytes::new(*key), true)
            .unwrap();
    }
    let (hot, cold) = encode_state(&state).unwrap();
    drop(state);
    store
        .commit_session::<SeqEntropy>(0, &hot, Some(&cold), None)
        .unwrap();
    let mut store = Store::boot(store.into_medium().reboot(), rng).unwrap().0;
    let session = Session::load(&mut store, 0, MESHTASTIC, false, &mut NoAudit, Some(rng))
        .unwrap()
        .0;
    (store, Box::new(session))
}

fn send_one(
    store: &mut FullStore,
    session: &mut Session,
    rng: &mut CheckedEntropy<SeqEntropy>,
) -> Vec<Vec<u8>> {
    session
        .send_message(store, b"m", 0, &mut NoAudit, Some(rng))
        .unwrap()
        .frames
}

/// The frame type of DATA_RK, a DATA frame that carries a proposal (§4.2).
fn is_proposal(frames: &[Vec<u8>]) -> bool {
    use cairn_core::frame::FrameType;
    frames
        .last()
        .is_some_and(|f| FrameType::from_code(f[0]) == Some(FrameType::DataRk))
}

/// Two 32-byte test keys with no repeated 16-byte half.
fn test_key(base: u8) -> [u8; 32] {
    core::array::from_fn(|n| base.wrapping_add((n as u8).wrapping_mul(7)))
}

/// Lines 723, 737, 742 (the popped key is erased), R10. Two keys are queued and
/// a proposal pops the first, so the second moves one slot down. No freed block
/// holds either key, during the proposal or when the session is dropped. (With
/// one key queued a slot that was never cleared is overwritten by `None`; the
/// second key's old slot is the one that can keep a copy.)
#[test]
fn m4b_popped_absorb_key_leaves_no_copy() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for needle_key in [test_key(0x11), test_key(0x83)] {
        let (store, session, mut rng) = ratchet_session(Role::I);
        drop(session);
        let keys = [test_key(0x11), test_key(0x83)];
        let (mut store, mut session) = load_with_queued_keys(store, &keys, &mut rng);
        let needle: [u8; NEEDLE_LEN] = needle_key[..NEEDLE_LEN].try_into().unwrap();
        let (frames, sizes) =
            freed_blocks_holding(&needle, || send_one(&mut store, &mut session, &mut rng));
        assert!(is_proposal(&frames), "a confirmed key makes I propose");
        assert_eq!(sizes, NONE, "the proposal freed a block holding the key");
        let (hot, cold) = store.load_session(0).unwrap();
        let state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
        assert_eq!(state.cold.queue.len(), 1, "one key was popped");
        drop(state);
        let (_, sizes) = freed_blocks_holding(&needle, || drop(session));
        assert_eq!(
            sizes, NONE,
            "dropping the session freed a block holding the key"
        );
    }
}

/// R10, §7.5. R holds the chain of epoch 1 ahead; its own proposal for epoch 2
/// adds a second ahead chain, so the list of chains grows. The first chain's RSK
/// is in no freed block: the old list is wiped before it is given back.
#[test]
fn m4b_growing_the_chain_list_leaves_no_rsk() {
    use cairn_core::session::ChainRole;
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut si, mut i, mut ri) = ratchet_session(Role::I);
    let (mut sr, mut r, mut rr) = ratchet_session(Role::R);
    let mut proposal = None;
    for _ in 0..60 {
        let frames = send_one(&mut si, &mut i, &mut ri);
        if is_proposal(&frames) {
            proposal = Some(frames);
            break;
        }
        for frame in &frames {
            let out = r
                .on_frame(&mut sr, frame, 0, &mut NoAudit, Some(&mut rr))
                .unwrap();
            for reply in &out.frames {
                i.on_frame(&mut si, reply, 0, &mut NoAudit, Some(&mut ri))
                    .unwrap();
            }
        }
    }
    for frame in &proposal.expect("I proposes by the cadence rule") {
        r.on_frame(&mut sr, frame, 0, &mut NoAudit, Some(&mut rr))
            .unwrap();
    }
    drop(r);
    let (mut sr, mut r) = load_with_queued_keys(sr, &[test_key(0x11)], &mut rr);
    let (hot, cold) = sr.load_session(0).unwrap();
    let state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    let ahead: Vec<_> = state
        .hot
        .others
        .iter()
        .filter(|o| o.role == ChainRole::Ahead)
        .collect();
    assert_eq!(ahead.len(), 1, "one ahead chain before the proposal");
    let rsk: [u8; NEEDLE_LEN] = ahead[0].resync.as_ref().unwrap().1.expose()[..NEEDLE_LEN]
        .try_into()
        .unwrap();
    drop(state);
    let (frames, sizes) = freed_blocks_holding(&rsk, || send_one(&mut sr, &mut r, &mut rr));
    assert!(is_proposal(&frames), "R proposes epoch 2");
    assert_eq!(
        sizes, NONE,
        "growing the list freed a block holding the RSK"
    );
    let (hot, cold) = sr.load_session(0).unwrap();
    let state = cairn_core::codec::decode_state(&hot, &cold).unwrap();
    assert_eq!(state.hot.others.len(), 2, "two chains are held");
}

// ---- Appended for the M7 review (finding M7R-4 of `m7_node_review.md`,
// 2026-11-25; decisions.md "the M7 review, and M7-F1" item 1).
//
// The scan is the one above: a block is read just before it is freed, never
// while it is live and never after. Every key field of a session state is
// wiped when the state is dropped, so what the scan finds in the freed block of
// a dropped session is a stale copy: in the place of an absent value or in
// padding. `pairing` is not reachable from this package (its manifest is
// frozen), so the sessions are made by `Node::install_session`, the call a
// completed pairing ends in.

use cairn_core::node::{InstallStatus, Node, NodeConfig, Output};
use cairn_core::FullSeed;

type ScanNode = Node<MemMedium, SeqEntropy>;

const FP_I: [u8; 32] = [0x41; 32];
const FP_R: [u8; 32] = [0x42; 32];

/// `S_0`, `B_init` and `x_0` of pairing run `run` (fixed test bytes).
fn run_secrets(run: u8) -> [(&'static str, [u8; 32]); 3] {
    [
        ("S_0", test_key(0x21u8.wrapping_add(run))),
        ("B_init", test_key(0x57u8.wrapping_add(run))),
        ("x_0", test_key(0x93u8.wrapping_add(run))),
    ]
}

fn run_seed(role: Role, run: u8) -> FullSeed {
    let [(_, s0), (_, b_init), (_, x0)] = run_secrets(run);
    let x0 = SecretBytes::new(x0);
    FullSeed {
        role,
        s0: SecretBytes::new(s0),
        th: [0x11; 32],
        fp_i: FP_I,
        fp_r: FP_R,
        x0_public: cairn_primitives::x25519::public_key(&x0),
        x0_secret: (role == Role::R).then_some(x0),
        b_init: SecretBytes::new(b_init),
    }
}

fn scan_node(medium: MemMedium, start: u128) -> ScanNode {
    let config = NodeConfig::new(MESHTASTIC);
    ScanNode::boot(medium, SeqEntropy { next: start }, config)
        .unwrap()
        .0
}

fn carried(outputs: &[Output]) -> Vec<Vec<u8>> {
    let frames = outputs.iter().filter_map(|output| match output {
        Output::Carrier { frame, .. } => Some(frame.clone()),
        _ => None,
    });
    frames.collect()
}

/// Deliver `frames` and what they call for, until nothing is left.
fn settle(frames: Vec<Vec<u8>>, to: &mut ScanNode, from: &mut ScanNode) {
    let mut replies = Vec::new();
    for frame in &frames {
        replies.extend(carried(&to.on_carrier(frame)));
    }
    for frame in &replies {
        let _ = from.on_carrier(frame);
    }
}

/// Install run `run` on both nodes; I's hello is delivered.
fn install_both(i: &mut ScanNode, r: &mut ScanNode, run: u8, secret: &[u8; 32]) {
    leave_on_stack(secret);
    let hello = i
        .install_session(run_seed(Role::I, run), InstallStatus::Paired)
        .unwrap();
    leave_on_stack(secret);
    r.install_session(run_seed(Role::R, run), InstallStatus::Pending)
        .unwrap();
    settle(carried(&hello), r, i);
    exchange_statements(i, r);
}

/// R7-C8 (design note section 13, category 1): the capability exchange
/// before the first user message: I's statement, R's answer, I's answer.
fn exchange_statements(i: &mut ScanNode, r: &mut ScanNode) {
    settle(carried(&i.tick(0)), r, i);
    settle(carried(&r.tick(0)), i, r);
    settle(carried(&i.tick(0)), r, i);
    assert!(
        i.max_user_body(&FP_R).is_some() && r.max_user_body(&FP_I).is_some(),
        "the capability exchange opened the gate at both ends"
    );
}

/// D-BOOT (owner's ruling 2026-11-30, item 1): after a boot each node's
/// sends are refused (K-09) until its peer acknowledges its statement of the
/// boot. The boot outputs were not carried, so both nodes tick 60 s apart
/// (the boot RESYNC is repeated at that pacing, the statement resent) until
/// both gates are open again.
fn reopen_after_boot(i: &mut ScanNode, r: &mut ScanNode) {
    for k in 1..=10u64 {
        if i.max_user_body(&FP_R).is_some() && r.max_user_body(&FP_I).is_some() {
            return;
        }
        let now = k * 60_000;
        settle(carried(&i.tick(now)), r, i);
        settle(carried(&r.tick(now)), i, r);
    }
    assert!(
        i.max_user_body(&FP_R).is_some() && r.max_user_body(&FP_I).is_some(),
        "both gates open again after the boot"
    );
}

fn epoch_of(node: &ScanNode) -> u32 {
    node.sessions()[0].view.unwrap().cs
}

/// Messages both ways until both nodes are past epoch 1: R has spent `x_0`
/// (line 737) and I has spent the secret of its first proposal.
fn past_two_steps(i: &mut ScanNode, r: &mut ScanNode) {
    for n in 0..120u8 {
        let out = i.send(&FP_R, &[n, 1]).unwrap();
        settle(carried(&out), r, i);
        let out = r.send(&FP_I, &[n, 2]).unwrap();
        settle(carried(&out), i, r);
    }
    assert!(epoch_of(i) >= 2 && epoch_of(r) >= 2, "two ratchet steps");
}

/// How much dead stack below a node call holds copies of the secret. A pairing
/// derives its secrets in the calls that run just before the install, and they
/// return through frames of this order.
const DEAD_STACK: usize = 32 * 1024;

/// Leave copies of `secret` in the dead stack, as the pairing derivations that
/// run before an install leave them there.
#[inline(never)]
fn leave_on_stack(secret: &[u8; 32]) {
    let mut frame = [0u8; DEAD_STACK];
    for place in frame.chunks_exact_mut(32) {
        place.copy_from_slice(secret);
    }
    std::hint::black_box(&frame);
}

/// One scenario under the scan, once per secret of `run`. `work` makes the two
/// nodes and everything up to the drop, calling `leave_on_stack` before each
/// node call that takes the secret; then I and R are dropped, each armed.
fn scan_nodes(what: &str, run: u8, work: impl Fn(&[u8; 32]) -> (ScanNode, ScanNode)) {
    let mut found = Vec::new();
    for (name, secret) in run_secrets(run) {
        let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
        let ((i, r), sizes) = freed_blocks_holding(&needle, || work(&secret));
        found.push((name, "before the drop", sizes));
        let (_, sizes) = freed_blocks_holding(&needle, || drop(i));
        found.push((name, "dropping I", sizes));
        let (_, sizes) = freed_blocks_holding(&needle, || drop(r));
        found.push((name, "dropping R", sizes));
    }
    found.retain(|(_, _, sizes)| !sizes.is_empty());
    assert!(
        found.is_empty(),
        "{what}: freed blocks holding a copy: {found:?}"
    );
}

/// Positive control: a block whose live secret wiped itself and which still
/// holds a stale copy beside it is found when it is freed; without the stale
/// copy it is not.
#[test]
fn m7_scan_finds_a_stale_copy_beside_a_wiped_secret() {
    struct Held {
        live: SecretBytes<32>,
        beside: [u8; 32],
    }
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (name, secret) in run_secrets(0) {
        let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
        for (stale, want) in [(secret, vec![64]), ([0u8; 32], NONE)] {
            let held = std::hint::black_box(Box::new(Held {
                live: SecretBytes::new(secret),
                beside: stale,
            }));
            assert_eq!(held.live.expose(), &secret);
            assert_eq!(held.beside, stale);
            let (_, sizes) = freed_blocks_holding(&needle, || drop(held));
            assert_eq!(sizes, want, "{name}");
        }
    }
}

/// M7R-4, line 612: no stale `S_0`, `B_init` or `x_0` in the state of either
/// role right after it was installed (`x_0` is R's and not spent yet; its one
/// legitimate place wipes itself when the state is dropped).
#[test]
fn m7_installed_session_keeps_no_stale_secret() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scan_nodes("installed", 0, |secret| {
        let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
        let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
        install_both(&mut i, &mut r, 0, secret);
        (i, r)
    });
}

/// M7R-4: the same after messages both ways and two ratchet steps, so `x_0`
/// is spent.
#[test]
fn m7_stepped_session_keeps_no_stale_secret() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scan_nodes("stepped", 0, |secret| {
        let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
        let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
        install_both(&mut i, &mut r, 0, secret);
        past_two_steps(&mut i, &mut r);
        (i, r)
    });
}

/// M7R-4: a session that was stepped and then replaced, by deletion and a new
/// install with the same peer (the replacing store calls need `pairing`). The
/// secrets of the first run are looked for while its sessions are dropped, and
/// both runs' when the second's are.
#[test]
fn m7_replaced_session_keeps_no_stale_secret() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for run in [0, 1] {
        scan_nodes("replaced", run, |secret| {
            let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
            let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
            install_both(&mut i, &mut r, 0, secret);
            past_two_steps(&mut i, &mut r);
            i.delete_session(&FP_R).unwrap();
            r.delete_session(&FP_I).unwrap();
            install_both(&mut i, &mut r, 1, secret);
            past_two_steps(&mut i, &mut r);
            (i, r)
        });
    }
}

/// M7R-4: a session loaded from the store while `x_0` is still held (R
/// rebooted before the step) keeps no copy of it once it is spent.
#[test]
fn m7_loaded_session_keeps_no_stale_secret() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scan_nodes("loaded", 0, |secret| {
        let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
        let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
        install_both(&mut i, &mut r, 0, secret);
        let (i, r) = (i.into_medium(), r.into_medium());
        leave_on_stack(secret);
        let mut i = scan_node(i.reboot(), 1 << 28);
        leave_on_stack(secret);
        let mut r = scan_node(r.reboot(), 1 << 30);
        reopen_after_boot(&mut i, &mut r);
        past_two_steps(&mut i, &mut r);
        (i, r)
    });
}

/// M7R-4: refused installs (R without `x_0`; a peer that has a session, P-12;
/// a store that refuses the creation) leave nothing in what they give back.
#[test]
fn m7_refused_install_keeps_no_secret() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scan_nodes("refused", 0, |secret| {
        let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
        let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
        let mut no_x0 = run_seed(Role::R, 0);
        no_x0.x0_secret = None;
        leave_on_stack(secret);
        assert!(r.install_session(no_x0, InstallStatus::Pending).is_err());
        install_both(&mut i, &mut r, 1, secret);
        for (node, role, status) in [
            (&mut i, Role::I, InstallStatus::Paired),
            (&mut r, Role::R, InstallStatus::Pending),
        ] {
            leave_on_stack(secret);
            assert!(node.install_session(run_seed(role, 0), status).is_err());
        }
        i.delete_session(&FP_R).unwrap();
        r.delete_session(&FP_I).unwrap();
        for (node, role, status) in [
            (&mut i, Role::I, InstallStatus::Paired),
            (&mut r, Role::R, InstallStatus::Pending),
        ] {
            let at = node.medium().mutations();
            leave_on_stack(secret);
            node.medium_mut().fail_at(at, false);
            assert!(node.install_session(run_seed(role, 0), status).is_err());
        }
        (i, r)
    });
}

/// M7R-4: rows are loaded one after another, so the decoding of one leaves its
/// keys in the stack the next is decoded over. Three sessions of R, rebooted
/// with every `x_0` held: no row keeps a copy of the first or second one's.
#[test]
fn m7_loaded_rows_keep_no_secret_of_each_other() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for run in [0, 1, 2] {
        scan_nodes("rows", run, |secret| {
            let i = scan_node(MemMedium::new(8, 32), 1 << 20);
            let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
            for other in [0, 1, 2] {
                let mut seed = run_seed(Role::R, other);
                seed.fp_i = [0x61 + other; 32];
                r.install_session(seed, InstallStatus::Pending).unwrap();
            }
            let r = r.into_medium();
            leave_on_stack(secret);
            (i, scan_node(r.reboot(), 1 << 30))
        });
    }
}

// ---- Appended for the M7 fix review (finding M7FR-2 of `m7_fix_review.md`,
// 2026-11-25). Line 612 ("M1 erasures": `RK_c` after `S_(c+1)` is computed,
// `S_c` after its five values are derived) and R10: no freed block holds a
// key the step consumed, or a stale copy of one it made. The scan is the one
// above. The values are read from the stored state; the runs are
// deterministic (fixed seeds and `SeqEntropy`), so a run that learns a value
// and a second run under the scan see the same bytes. The pairing machines
// and the pairing's own call of `combine` are not reachable from this package
// (its manifest is frozen); `combine` is public and is scanned directly.

/// The first 16 bytes of a stored key.
fn needle_of(key: &SecretBytes<32>) -> [u8; NEEDLE_LEN] {
    key.expose()[..NEEDLE_LEN].try_into().unwrap()
}

/// The decoded state of session 0 in `store`.
fn stored(store: &mut FullStore) -> cairn_core::session::SessionState {
    let (hot, cold) = store.load_session(0).unwrap();
    cairn_core::codec::decode_state(&hot, &cold).unwrap()
}

fn epoch_of_stored(store: &mut FullStore) -> u32 {
    stored(store).cold.ratchet.as_ref().unwrap().cs
}

/// What a scanned run of the first ratchet step found: the sizes of the blocks
/// holding the needle freed by I's sends before its proposal, by the send that
/// proposed (I's step, line 741), and by R's receipt of the proposal (R's
/// step, line 737).
#[derive(Debug, Default)]
struct StepScan {
    before: Vec<usize>,
    propose: Vec<usize>,
    accept: Vec<usize>,
}

/// `work` under the scan when a needle is given, plainly otherwise.
fn maybe_scan<T>(needle: Option<&[u8; NEEDLE_LEN]>, work: impl FnOnce() -> T) -> (T, Vec<usize>) {
    match needle {
        Some(needle) => freed_blocks_holding(needle, work),
        None => (work(), NONE),
    }
}

/// Both sessions with the whole ratchet; messages from I until its send is
/// the proposal for epoch 1, which R then receives. Each of I's sends and R's
/// receipt of the proposal run under the scan for `needle`. Returns what the
/// scan found and both stores after the step.
fn first_step(needle: Option<&[u8; NEEDLE_LEN]>) -> (StepScan, FullStore, FullStore) {
    let (mut si, mut i, mut ri) = ratchet_session(Role::I);
    let (mut sr, mut r, mut rr) = ratchet_session(Role::R);
    let mut scan = StepScan::default();
    let mut proposal = None;
    for _ in 0..60 {
        let (frames, sizes) = maybe_scan(needle, || send_one(&mut si, &mut i, &mut ri));
        if is_proposal(&frames) {
            scan.propose = sizes;
            proposal = Some(frames);
            break;
        }
        scan.before.extend(sizes);
        for frame in &frames {
            let out = r
                .on_frame(&mut sr, frame, 0, &mut NoAudit, Some(&mut rr))
                .unwrap();
            for reply in &out.frames {
                i.on_frame(&mut si, reply, 0, &mut NoAudit, Some(&mut ri))
                    .unwrap();
            }
        }
    }
    let proposal = proposal.expect("I proposes by the cadence rule");
    let ((), sizes) = maybe_scan(needle, || {
        for frame in &proposal {
            r.on_frame(&mut sr, frame, 0, &mut NoAudit, Some(&mut rr))
                .unwrap();
        }
    });
    scan.accept = sizes;
    assert_eq!(epoch_of_stored(&mut sr), 1, "R stepped to epoch 1");
    drop((i, r));
    (scan, si, sr)
}

/// The new epoch's keys as I holds them right after its proposal: its
/// proposed sending chain's `CK_i2r` and `RSK_i2r`, and the `RSK_r2i` of the
/// chain it holds ahead (§9.2 line 741, §7.5).
fn epoch_1_keys() -> [(&'static str, [u8; NEEDLE_LEN]); 3] {
    use cairn_core::session::ChainRole;
    let (_, mut si, _) = first_step(None);
    let state = stored(&mut si);
    let proposed = state.hot.proposed.as_ref().expect("I's proposed chain");
    assert_eq!(proposed.epoch, 1);
    let ahead = state
        .hot
        .others
        .iter()
        .find(|o| o.role == ChainRole::Ahead && o.chain.epoch() == 1)
        .expect("the chain of epoch 1 ahead");
    [
        ("CK_i2r of epoch 1", needle_of(&proposed.chain_key)),
        ("RSK_i2r of epoch 1", needle_of(&proposed.rsk)),
        (
            "RSK_r2i of epoch 1",
            needle_of(&ahead.resync.as_ref().unwrap().1),
        ),
    ]
}

fn assert_clean(what: &str, scan: &StepScan) {
    assert!(
        scan.before.is_empty() && scan.propose.is_empty() && scan.accept.is_empty(),
        "{what}: freed blocks holding it: {scan:?}"
    );
}

/// M7FR-2 (a), line 612 "`RK_c` after `S_(c+1)` is computed": `combine` builds
/// its input in a buffer of its own; no block given back at I's step or at
/// R's holds `RK_0`.
#[test]
fn m7fr2_combine_frees_no_rk_c_at_a_ratchet_step() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut si, i, _) = ratchet_session(Role::I);
    drop(i);
    let rk_0 = needle_of(&stored(&mut si).cold.ratchet.as_ref().unwrap().rk);
    let (scan, mut si, _) = first_step(Some(&rk_0));
    let rk_1 = needle_of(&stored(&mut si).cold.ratchet.as_ref().unwrap().rk);
    assert_ne!(rk_1, rk_0, "RK_0 was replaced");
    assert_clean("RK_0", &scan);
}

/// M7FR-2 (a), line 612 and the §6.3 erasure list: `combine` itself, called as
/// the pairing calls it, with six components and ciphertexts and keys of
/// several lengths (test bytes, not the pairing's sizes). No block it gives
/// back holds any component's secret.
#[test]
fn m7fr2_combine_frees_no_component_secret() {
    use cairn_core::{combine, Component};
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secrets: Vec<[u8; 32]> = (0..6u8).map(|n| test_key(0xa1 + 16 * n)).collect();
    let public: Vec<Vec<u8>> = [0usize, 32, 100, 1000, 3000, 20000]
        .iter()
        .map(|len| vec![0xc3; *len])
        .collect();
    let names = ["os", "ss_s_r", "ss_s_i", "ss_ee", "ss_1024", "ss_frodo"];
    let mut found = Vec::new();
    for (name, secret) in names.iter().zip(&secrets) {
        let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
        let (out, sizes) = freed_blocks_holding(&needle, || {
            let components: Vec<Component<'_>> = (0..6)
                .map(|n| Component {
                    name: names[n],
                    ss: &secrets[n],
                    ct: &public[n],
                    pk: &public[5 - n],
                })
                .collect();
            let th = [0x11; 32];
            let out = combine("test combine", 0x01, &FP_I, &FP_R, &th, b"", &components);
            drop(components);
            out.map(|key| needle_of(&key))
        });
        assert!(out.is_ok());
        if !sizes.is_empty() {
            found.push((name, sizes));
        }
    }
    assert!(
        found.is_empty(),
        "freed blocks holding a component: {found:?}"
    );
}

/// M7FR-2 (b), line 612 and R10: the new epoch's chain key. Every secret of a
/// step's outcome is moved into the session in place (N5); no block given
/// back at I's step or at R's holds a copy of `CK_i2r` of epoch 1.
#[test]
fn m7fr2_applied_step_frees_no_new_chain_key() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let [(name, ck), _, _] = epoch_1_keys();
    let (scan, _, _) = first_step(Some(&ck));
    assert_clean(name, &scan);
}

/// M7FR-2 (b): the same for the new epoch's two resync keys.
#[test]
fn m7fr2_applied_step_frees_no_new_resync_key() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let [_, i2r, r2i] = epoch_1_keys();
    for (name, rsk) in [i2r, r2i] {
        let (scan, _, _) = first_step(Some(&rsk));
        assert_clean(name, &scan);
    }
}

// ---- Appended for C9 (plan unit U6, the persistent outbox; ruling R7-C9
// item 8 and design note section 7 "Heap", C9O-8). No `unsafe` is added and
// the ruling of 2026-11-21 is not widened: these tests use the allocator
// above, as M4bR-1 and M7R-4 did.
//
// One scenario on I's node and its outbox region takes a message through
// every path that ends an entry: sealed and carried (A), sealed and then not
// sent and expired (D), not sent with its body and expired (B), cancelled
// (C), with a reopen of the region after each kind of change. Every step of
// the outbox runs under the scan, once per needle. The needles are each
// body's 16-byte marker, 16 bytes of every wrapping key an entry's hot record
// had on the region (from the medium's operation log), and 16 bytes of every
// frame sealed for an entry. Only I runs; no receiver is needed.

use cairn_delivery::{Carriers, Event as OutboxEvent, MessageId, Outbox, OutboxConfig};
use cairn_store::keyring::decode_slot;
use cairn_store::{Medium, MediumError, RecordSlot, SlotAddr, KEY_SLOT_LEN};

/// The outbox region of these tests: the `Medium` contract with no operation
/// log. `MemMedium` logs every programmed byte, wrapping keys included, in a
/// `Vec` that grows, and each grown log gives back an old block holding the
/// keys it logged: a finding of the instrument, not of the outbox. This one
/// allocates its key ring once, programs a destroyed slot to zero, never
/// reclaims (it is large enough for the scenario) and keeps no other copy.
struct ScanFlash {
    /// `None`: erased.
    slots: Vec<Option<[u8; KEY_SLOT_LEN]>>,
    per_sector: usize,
    records: std::collections::BTreeMap<u16, [Option<Vec<u8>>; 2]>,
}

impl ScanFlash {
    fn new(sectors: usize, per_sector: usize) -> Self {
        Self {
            slots: vec![None; sectors * per_sector],
            per_sector,
            records: std::collections::BTreeMap::new(),
        }
    }

    fn addr(&self, at: usize) -> SlotAddr {
        SlotAddr {
            sector: u16::try_from(at / self.per_sector).unwrap(),
            index: u16::try_from(at % self.per_sector).unwrap(),
        }
    }

    fn at(&self, addr: SlotAddr) -> Result<usize, MediumError> {
        let at = usize::from(addr.sector) * self.per_sector + usize::from(addr.index);
        (usize::from(addr.index) < self.per_sector && at < self.slots.len())
            .then_some(at)
            .ok_or(MediumError::Io)
    }

    /// 16 bytes of every valid wrapping key of an entry (record id not 0) on
    /// the ring now.
    fn entry_keys(&self) -> Vec<[u8; NEEDLE_LEN]> {
        self.slots
            .iter()
            .flatten()
            .filter_map(|bytes| decode_slot(bytes))
            .filter(|slot| slot.record_id != 0)
            .map(|slot| slot.key.expose()[..NEEDLE_LEN].try_into().unwrap())
            .collect()
    }
}

fn slot_index(slot: RecordSlot) -> usize {
    match slot {
        RecordSlot::A => 0,
        RecordSlot::B => 1,
    }
}

impl Medium for ScanFlash {
    fn key_slots(&self) -> Result<Vec<(SlotAddr, [u8; KEY_SLOT_LEN])>, MediumError> {
        let count = self.slots.iter().flatten().count();
        let mut out = Vec::with_capacity(count);
        for (at, slot) in self.slots.iter().enumerate() {
            if let Some(bytes) = slot {
                out.push((self.addr(at), *bytes));
            }
        }
        Ok(out)
    }

    fn write_key_slot(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in_sector_of: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        let forbidden = not_in_sector_of.map(|addr| usize::from(addr.sector));
        let at = (0..self.slots.len())
            .find(|at| self.slots[*at].is_none() && Some(at / self.per_sector) != forbidden)
            .ok_or(MediumError::NoErasedLocation)?;
        self.slots[at] = Some(*bytes);
        Ok(self.addr(at))
    }

    fn destroy_key_slot(&mut self, at: SlotAddr) -> Result<(), MediumError> {
        let at = self.at(at)?;
        if let Some(bytes) = self.slots[at].as_mut() {
            *bytes = [0; KEY_SLOT_LEN];
        }
        Ok(())
    }

    fn record_ids(&self) -> Result<Vec<u16>, MediumError> {
        let ids = self
            .records
            .iter()
            .filter(|(_, slots)| slots.iter().any(Option::is_some));
        Ok(ids.map(|(id, _)| *id).collect())
    }

    fn read_record(
        &self,
        record_id: u16,
        slot: RecordSlot,
    ) -> Result<Option<Vec<u8>>, MediumError> {
        Ok(self
            .records
            .get(&record_id)
            .and_then(|slots| slots[slot_index(slot)].clone()))
    }

    fn write_record(
        &mut self,
        record_id: u16,
        slot: RecordSlot,
        bytes: &[u8],
    ) -> Result<(), MediumError> {
        self.records.entry(record_id).or_default()[slot_index(slot)] = Some(bytes.to_vec());
        Ok(())
    }

    fn destroy_record(&mut self, record_id: u16, slot: RecordSlot) -> Result<(), MediumError> {
        if let Some(slots) = self.records.get_mut(&record_id) {
            slots[slot_index(slot)] = None;
        }
        Ok(())
    }
}

type Region = Outbox<ScanFlash>;

/// A body of 32 bytes holding `marker` in its middle.
fn outbox_body(marker: &[u8; NEEDLE_LEN]) -> Vec<u8> {
    let mut body = vec![0x3cu8; 32];
    body[8..24].copy_from_slice(marker);
    body
}

const OUTBOX_MARKERS: [(&str, [u8; NEEDLE_LEN]); 4] = [
    ("body A (sealed, carried)", *b"c9-heap-body-A!!"),
    ("body B (not sent, expired)", *b"c9-heap-body-B!!"),
    ("body C (cancelled)", *b"c9-heap-body-C!!"),
    ("body D (sealed, not sent)", *b"c9-heap-body-D!!"),
];

/// What one run of the scenario saw.
struct OutboxRun {
    /// (step, sizes of the freed blocks that held the needle), in order.
    hits: Vec<(&'static str, Vec<usize>)>,
    /// 16 bytes of every wrapping key an entry's hot record had.
    keys: Vec<[u8; NEEDLE_LEN]>,
    /// (the step that sealed it, 16 bytes) of every frame sealed for A and D.
    frames: Vec<(&'static str, [u8; NEEDLE_LEN])>,
    /// (the step that sealed it, the first 16 bytes after the count of its
    /// cold record: the frame's `len u16`, then its first 14 bytes) of every
    /// entry sealed. Only the outbox's encoding of the frame list holds them.
    records: Vec<(&'static str, [u8; NEEDLE_LEN])>,
}

/// 16 bytes from the AEAD output of every frame among `events`.
fn record_needle(events: &[OutboxEvent]) -> [u8; NEEDLE_LEN] {
    let frame = events
        .iter()
        .find_map(|event| match event {
            OutboxEvent::Carrier { frame, .. } => Some(frame),
            _ => None,
        })
        .unwrap();
    let mut needle = [0u8; NEEDLE_LEN];
    needle[..2].copy_from_slice(&u16::try_from(frame.len()).unwrap().to_be_bytes());
    needle[2..].copy_from_slice(&frame[..NEEDLE_LEN - 2]);
    needle
}

fn frame_needles(events: &[OutboxEvent]) -> Vec<[u8; NEEDLE_LEN]> {
    events
        .iter()
        .filter_map(|event| match event {
            OutboxEvent::Carrier { frame, .. } if frame.len() >= 5 + NEEDLE_LEN => {
                Some(frame[5..5 + NEEDLE_LEN].try_into().unwrap())
            }
            _ => None,
        })
        .collect()
}

/// Power loss of the region: RAM is gone, the flash is kept.
fn reopen(ob: Region, i: &mut ScanNode, config: OutboxConfig) -> (Region, Vec<OutboxEvent>) {
    Outbox::open(ob.into_medium(), i, config).unwrap()
}

/// The scenario, every step of I's outbox under the scan for `needle`.
fn outbox_scenario(needle: &[u8; NEEDLE_LEN]) -> OutboxRun {
    let mut hits = Vec::new();
    let mut step = |name: &'static str, work: &mut dyn FnMut()| {
        let (_, sizes) = freed_blocks_holding(needle, work);
        hits.push((name, sizes));
    };
    let mut keys: Vec<[u8; NEEDLE_LEN]> = Vec::new();
    let mut harvest = |ob: &Region| {
        for key in ob.medium().entry_keys() {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    };
    let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
    let hello = i
        .install_session(run_seed(Role::I, 0), InstallStatus::Paired)
        .unwrap();
    // R7-C8 (design note section 13, category 1): a peer node takes the
    // hello and the capability exchange, so that I may send user messages;
    // it takes no part in the scan.
    let mut r = scan_node(MemMedium::new(8, 32), 1 << 21);
    r.install_session(run_seed(Role::R, 0), InstallStatus::Pending)
        .unwrap();
    settle(carried(&hello), &mut r, &mut i);
    exchange_statements(&mut i, &mut r);
    drop(r);
    let mut config = OutboxConfig::new(MESHTASTIC);
    config.not_sent_retention_ms = 10_000;
    let [a, b, c, d] = OUTBOX_MARKERS.map(|(_, marker)| outbox_body(&marker));
    let mut frames = Vec::new();
    let mut records = Vec::new();
    let accept = |ob: &mut Region, i: &mut ScanNode, body: &[u8]| -> MessageId {
        ob.accept(i, &FP_R, body, Carriers::MESH).unwrap()
    };
    let read_body = |ob: &Region, id: &MessageId| {
        let body = ob.body(id).unwrap();
        assert_eq!(body.expose().len(), 32);
        drop(body);
    };

    let mut held = None;
    step("first open", &mut || {
        held = Some(
            Outbox::open(ScanFlash::new(8, 32), &mut i, config)
                .unwrap()
                .0,
        );
    });
    let mut ob = held.take().unwrap();
    harvest(&ob);
    let mut id = None;
    step("accept A", &mut || id = Some(accept(&mut ob, &mut i, &a)));
    harvest(&ob);
    let id_a = id.take().unwrap();
    step("body A", &mut || read_body(&ob, &id_a));
    harvest(&ob);
    let mut held = Some(ob);
    step("reopen with A queued", &mut || {
        let (next, recovered) = reopen(held.take().unwrap(), &mut i, config);
        assert!(recovered.is_empty());
        held = Some(next);
    });
    let mut ob = held.take().unwrap();
    harvest(&ob);
    let mut pumped = None;
    step("seal A", &mut || pumped = Some(ob.pump(&mut i, 1_000)));
    harvest(&ob);
    let sealed_a = pumped.take().unwrap();
    assert_eq!(sealed_a.error, None);
    let needles_a = frame_needles(&sealed_a.events);
    assert!(!needles_a.is_empty(), "premise: A was sealed");
    frames.extend(needles_a.iter().map(|frame| ("seal A", *frame)));
    records.push(("seal A", record_needle(&sealed_a.events)));
    let mut held = Some(ob);
    let mut recovered = Vec::new();
    step("reopen with A sealed", &mut || {
        let (next, events) = reopen(held.take().unwrap(), &mut i, config);
        recovered = events;
        held = Some(next);
    });
    assert_eq!(frame_needles(&recovered), needles_a, "T6 re-released A");
    drop((sealed_a, recovered));
    let mut ob = held.take().unwrap();
    harvest(&ob);
    step("carried A", &mut || ob.carried(&mut i, &id_a).unwrap());
    harvest(&ob);

    step("accept D", &mut || id = Some(accept(&mut ob, &mut i, &d)));
    harvest(&ob);
    let id_d = id.take().unwrap();
    step("seal D", &mut || pumped = Some(ob.pump(&mut i, 2_000)));
    harvest(&ob);
    let sealed_d = pumped.take().unwrap();
    assert_eq!(sealed_d.error, None);
    let needles_d = frame_needles(&sealed_d.events);
    assert!(!needles_d.is_empty(), "premise: D was sealed");
    frames.extend(needles_d.iter().map(|frame| ("seal D", *frame)));
    records.push(("seal D", record_needle(&sealed_d.events)));
    drop(sealed_d);

    step("accept B", &mut || id = Some(accept(&mut ob, &mut i, &b)));
    harvest(&ob);
    let id_b = id.take().unwrap();
    step("accept C", &mut || id = Some(accept(&mut ob, &mut i, &c)));
    harvest(&ob);
    let id_c = id.take().unwrap();
    step("cancel C", &mut || ob.cancel(&mut i, &id_c).unwrap());
    harvest(&ob);

    i.delete_session(&FP_R).unwrap();
    step("not sent D and B", &mut || {
        pumped = Some(ob.pump(&mut i, 3_000))
    });
    harvest(&ob);
    let not_sent = pumped.take().unwrap();
    assert_eq!(not_sent.error, None);
    assert_eq!(not_sent.events.len(), 2, "{:?}", not_sent.events);
    drop(not_sent);
    step("body B", &mut || read_body(&ob, &id_b));
    harvest(&ob);
    let mut held = Some(ob);
    step("reopen with D and B not sent", &mut || {
        let (next, recovered) = reopen(held.take().unwrap(), &mut i, config);
        assert!(recovered.is_empty());
        held = Some(next);
    });
    let mut ob = held.take().unwrap();
    harvest(&ob);
    step("expire D and B", &mut || {
        pumped = Some(ob.pump(&mut i, 13_000))
    });
    harvest(&ob);
    let expired = pumped.take().unwrap();
    assert_eq!(expired.error, None);
    assert_eq!(
        expired.events,
        vec![
            OutboxEvent::Expired { id: id_d },
            OutboxEvent::Expired { id: id_b }
        ]
    );
    assert!(ob.entries().is_empty());

    let mut held = Some(ob);
    step("drop the outbox", &mut || drop(held.take()));
    OutboxRun {
        hits,
        keys,
        frames,
        records,
    }
}

/// Every step's hits for `needle` from step `from` on, as (what, step,
/// sizes).
fn outbox_hits(
    what: &str,
    needle: &[u8; NEEDLE_LEN],
    from: &str,
) -> Vec<(String, &'static str, Vec<usize>)> {
    let run = outbox_scenario(needle);
    let start = run.hits.iter().position(|(step, _)| *step == from).unwrap();
    run.hits[start..]
        .iter()
        .filter(|(_, sizes)| !sizes.is_empty())
        .map(|(step, sizes)| (what.to_string(), *step, sizes.clone()))
        .collect()
}

/// R10 for bodies (design note section 7, "Heap"; C9O-8): no heap block the
/// outbox gives back holds a body's marker, at any step: accept, `body()`,
/// the seal, the not-sent commit, expiry, `cancel`, `carried`, a reopen of
/// the region (which reads every entry), and the drop.
#[test]
fn outbox_body_not_left_in_freed_heap() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut found = Vec::new();
    for (what, marker) in OUTBOX_MARKERS {
        found.extend(outbox_hits(what, &marker, "first open"));
    }
    assert!(found.is_empty(), "freed blocks holding a body: {found:?}");
}

/// No heap block the outbox gives back at any step holds 16 bytes of a
/// wrapping key an entry's hot record had on the region: the keys of entries
/// sealed, carried, cancelled or expired, every generation (§8 lines 672 and
/// 688; R10).
#[test]
fn outbox_erased_entry_keys_not_left_in_freed_heap() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keys = outbox_scenario(&[0xa5; NEEDLE_LEN]).keys;
    assert!(
        keys.len() >= 8,
        "premise: the entries' keys: {}",
        keys.len()
    );
    let mut found = Vec::new();
    for (n, key) in keys.iter().enumerate() {
        found.extend(outbox_hits(&format!("key {n}"), key, "first open"));
    }
    assert!(found.is_empty(), "freed blocks holding a key: {found:?}");
}

/// From the step after its seal on, no heap block the outbox gives back
/// holds 16 bytes of a frame it sealed for an entry: not at the reopen that
/// re-releases it (T6), `carried`, the not-sent commit, a reopen, expiry or
/// the drop. The frames are ciphertext already on air; the outbox wipes its
/// own copies anyway, so RAM keeps nothing of an entry that is gone.
#[test]
fn outbox_frames_of_ended_entries_not_left_in_freed_heap() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let frames = outbox_scenario(&[0xa5; NEEDLE_LEN]).frames;
    assert!(frames.len() >= 2, "premise: A's and D's frames");
    let mut found = Vec::new();
    for (n, (sealed_at, frame)) in frames.iter().enumerate() {
        // From the step after the seal: inside the seal the core frees its
        // own AEAD output (a 48-byte block, body and tag) once it is copied
        // into the frame; that is ciphertext on air and not the outbox's.
        // The outbox's own copy at the seal is the next test's.
        let after = match *sealed_at {
            "seal A" => "reopen with A sealed",
            _ => "accept B",
        };
        found.extend(outbox_hits(&format!("frame {n}"), frame, after));
    }
    assert!(found.is_empty(), "freed blocks holding a frame: {found:?}");
}

/// From the seal on, no heap block the outbox gives back holds its encoding
/// of an entry's frame list (the cold record of a sealed entry): not the one
/// it builds at the seal, nor one it reads at a reopen, `carried`, the
/// not-sent commit or expiry.
#[test]
fn outbox_frame_records_not_left_in_freed_heap() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let records = outbox_scenario(&[0xa5; NEEDLE_LEN]).records;
    assert_eq!(records.len(), 2, "premise: A's and D's records");
    let mut found = Vec::new();
    for (n, (sealed_at, record)) in records.iter().enumerate() {
        found.extend(outbox_hits(&format!("record {n}"), record, sealed_at));
    }
    assert!(found.is_empty(), "freed blocks holding a record: {found:?}");
}

/// The scan sees what the outbox tests ask of it: a copy of a body in a plain
/// `Vec`, dropped, is found.
#[test]
fn outbox_scan_finds_a_dropped_body_copy() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = OUTBOX_MARKERS[0].1;
    let (_, sizes) = freed_blocks_holding(&marker, || {
        drop(std::hint::black_box(outbox_body(&marker)));
    });
    assert_eq!(sizes, vec![32]);
}

// ---- Appended for the heap-scan rows finding (`heap_scan_rows_finding.md`,
// 2026-11-28). `m7_loaded_rows_keep_no_secret_of_each_other` finds the boot's
// output vector only where a copy left in the dead stack lines up with the
// unused tail of an `Output::Status`, which depends on the build's stack
// layout: it failed with `CARGO_INCREMENTAL=0` and passed in the other modes
// with 20 bytes of the secret in the same block. This unit plants the copies at
// every byte offset, so the block is found in every build mode.

/// As `leave_on_stack`, with the copies starting `shift` bytes into the frame.
#[inline(never)]
fn leave_on_stack_at(secret: &[u8; 32], shift: usize) {
    let mut frame = [0u8; DEAD_STACK];
    for (n, byte) in frame.iter_mut().enumerate() {
        *byte = secret[(n + 32 - shift % 32) % 32];
    }
    std::hint::black_box(&frame);
}

/// The status outputs of a boot that loads three rows keep no byte of the
/// stack they were built over: no freed block holds a planted copy of `x_0`,
/// whatever its offset in the dead stack.
#[test]
fn boot_status_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let [_, _, (_, secret)] = run_secrets(0);
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
        for other in [0, 1, 2] {
            let mut seed = run_seed(Role::R, other);
            seed.fp_i = [0x61 + other; 32];
            r.install_session(seed, InstallStatus::Pending).unwrap();
        }
        let medium = r.into_medium();
        let ((node, outputs), sizes) = freed_blocks_holding(&needle, || {
            leave_on_stack_at(&secret, shift);
            let (node, outputs) = ScanNode::boot(
                medium.reboot(),
                SeqEntropy { next: 1 << 30 },
                NodeConfig::new(MESHTASTIC),
            )
            .unwrap();
            (node, std::hint::black_box(outputs))
        });
        assert_eq!(outputs.len(), 3, "premise: one Pending status per row");
        let (_, dropped) = freed_blocks_holding(&needle, || drop(outputs));
        drop(node);
        if !sizes.is_empty() || !dropped.is_empty() {
            found.push((shift, sizes, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "boot outputs over planted stack (shift, during boot, dropping the outputs): {found:?}"
    );
}

// ---- Appended for L3 (INB-R-1): the same planted-stack scan on the output
// pushes that are not built over wiped stack. Existing units are unchanged.

fn x0_of_run_0() -> [u8; 32] {
    let [_, _, (_, secret)] = run_secrets(0);
    secret
}

fn is_deliver(outputs: &[Output]) -> bool {
    outputs
        .iter()
        .any(|output| matches!(output, Output::Deliver { .. }))
}

fn is_status(outputs: &[Output]) -> bool {
    outputs
        .iter()
        .any(|output| matches!(output, Output::Status { .. }))
}

fn is_carrier(outputs: &[Output]) -> bool {
    outputs
        .iter()
        .any(|output| matches!(output, Output::Carrier { .. }))
}

/// I Paired and R Pending, I's hello not yet delivered.
fn installed_hello() -> (ScanNode, ScanNode, Vec<u8>) {
    let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
    let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
    let hello = i
        .install_session(run_seed(Role::I, 0), InstallStatus::Paired)
        .unwrap();
    r.install_session(run_seed(Role::R, 0), InstallStatus::Pending)
        .unwrap();
    let frames = carried(&hello);
    assert_eq!(frames.len(), 1, "premise: I's hello is one carrier frame");
    (i, r, frames.into_iter().next().unwrap())
}

/// Plant, run `call`, then drop what it returned, and record a shift whose
/// freed blocks held the needle.
fn measure_shift(
    needle: &[u8; NEEDLE_LEN],
    secret: &[u8; 32],
    shift: usize,
    call: impl FnOnce() -> Vec<Output>,
) -> Option<(Vec<usize>, Vec<usize>)> {
    let (outputs, during) = freed_blocks_holding(needle, || {
        leave_on_stack_at(secret, shift);
        std::hint::black_box(call())
    });
    let (_, dropped) = freed_blocks_holding(needle, || drop(outputs));
    if during.is_empty() && dropped.is_empty() {
        None
    } else {
        Some((during, dropped))
    }
}

/// `on_carrier` of I's hello (a status: R is promoted) and of one delivered
/// user frame.
#[test]
fn receive_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = x0_of_run_0();
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let (mut i, mut r, hello) = installed_hello();
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let outputs = r.on_carrier(&hello);
            assert!(
                is_status(&outputs),
                "premise: the hello yields a status, shift {shift}: {outputs:?}"
            );
            outputs
        }) {
            found.push((shift, "hello status", during, dropped));
        }
        exchange_statements(&mut i, &mut r);
        let sent = i.send(&FP_R, &[0x31, 0x32, 0x33]).unwrap();
        let data = carried(&sent);
        assert_eq!(data.len(), 1, "premise: one delivered data frame");
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let outputs = r.on_carrier(&data[0]);
            assert!(
                is_deliver(&outputs),
                "premise: the data frame is delivered, shift {shift}: {outputs:?}"
            );
            outputs
        }) {
            found.push((shift, "deliver", during, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "receive outputs over planted stack (shift, call, during, dropping): {found:?}"
    );
}

/// `send` of one user message, which returns `Output::Carrier`.
#[test]
fn send_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = x0_of_run_0();
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
        let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
        install_both(&mut i, &mut r, 0, &secret);
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let outputs = i.send(&FP_R, &[0x41, 0x42]).unwrap();
            assert!(
                is_carrier(&outputs),
                "premise: send returns a carrier frame, shift {shift}"
            );
            outputs
        }) {
            found.push((shift, during, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "send outputs over planted stack (shift, during send, dropping): {found:?}"
    );
}

/// `tick` after the hello, which releases I's capability statement.
#[test]
fn tick_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = x0_of_run_0();
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let (mut i, mut r, hello) = installed_hello();
        settle(vec![hello], &mut r, &mut i);
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let outputs = i.tick(0);
            assert!(
                is_carrier(&outputs) || is_status(&outputs),
                "premise: tick releases a frame or a status, shift {shift}: {outputs:?}"
            );
            outputs
        }) {
            found.push((shift, during, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "tick outputs over planted stack (shift, during tick, dropping): {found:?}"
    );
}

/// `install_session` of a Paired I, whose outputs are the status and the hello.
#[test]
fn install_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = x0_of_run_0();
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let outputs = i
                .install_session(run_seed(Role::I, 0), InstallStatus::Paired)
                .unwrap();
            assert!(
                is_status(&outputs),
                "premise: install returns a status, shift {shift}: {outputs:?}"
            );
            outputs
        }) {
            found.push((shift, during, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "install outputs over planted stack (shift, during install, dropping): {found:?}"
    );
}

// ---- Appended for T1 (review of PR 68): the boot unit's 16-byte needle cannot
// see an 8-byte tail, and it only boots Pending rows. Existing units, helpers
// and constants are unchanged.

/// The allocator hook matches `NEEDLE_LEN` bytes. An 8-byte window of the
/// planted secret is the first eight of that needle; the other eight stay zero,
/// which is the short tail `heap_scan_rows_finding.md` section 4 measured
/// (eight secret bytes, then zeros). `freed_blocks_holding` is not modified.
fn needle_for_short_window(window: &[u8; 8]) -> [u8; NEEDLE_LEN] {
    let mut needle = [0u8; NEEDLE_LEN];
    needle[..8].copy_from_slice(window);
    needle
}

fn freed_for_short_window<T>(window: &[u8; 8], work: impl FnOnce() -> T) -> (T, Vec<usize>) {
    freed_blocks_holding(&needle_for_short_window(window), work)
}

/// Bytes 2..10 of `x_0`: the eight-byte piece section 4 found in the next row's
/// status tail, which a 16-byte needle of `x_0` does not contain.
fn short_window(secret: &[u8; 32]) -> [u8; 8] {
    secret[2..10].try_into().unwrap()
}

fn refuse_rng_sample(_: &[u8]) -> bool {
    false
}

/// Boot that shows `Status::RngError` (the startup test refuses both draws)
/// and still loads the stored rows.
fn boot_showing_rng_error(medium: MemMedium) -> (ScanNode, Vec<Output>) {
    let mut config = NodeConfig::new(MESHTASTIC);
    config.rng_startup_test = refuse_rng_sample;
    ScanNode::boot(medium, SeqEntropy { next: 1 << 30 }, config).unwrap()
}

/// Same planted-offset loop as `boot_status_outputs_keep_no_stale_stack_at_any_offset`,
/// scanning with the 8-byte window, on a boot that shows `RngError`.
#[test]
fn boot_status_outputs_keep_no_stale_tail_short_window() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = x0_of_run_0();
    let window = short_window(&secret);
    let mut found = Vec::new();
    for shift in 0..32 {
        let mut r = scan_node(MemMedium::new(8, 32), 1 << 24);
        for other in [0, 1, 2] {
            let mut seed = run_seed(Role::R, other);
            seed.fp_i = [0x61 + other; 32];
            r.install_session(seed, InstallStatus::Pending).unwrap();
        }
        let medium = r.into_medium();
        let ((node, outputs), sizes) = freed_for_short_window(&window, || {
            leave_on_stack_at(&secret, shift);
            let (node, outputs) = boot_showing_rng_error(medium.reboot());
            (node, std::hint::black_box(outputs))
        });
        assert!(
            outputs.iter().any(|output| matches!(
                output,
                Output::Status {
                    status: cairn_core::node::Status::RngError,
                    ..
                }
            )),
            "premise: boot shows RngError, shift {shift}: {outputs:?}"
        );
        let (_, dropped) = freed_for_short_window(&window, || drop(outputs));
        drop(node);
        if !sizes.is_empty() || !dropped.is_empty() {
            found.push((shift, sizes, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "boot outputs over planted stack, 8-byte window (shift, during boot, dropping): {found:?}"
    );
}

// ---- Appended by the S1-U4 oracle (plan 2026-11-28 S1-U4, "heap scan for
// esk_c, ss_s, ss_e, K_link, k_conf after the handshake, and for the seed of
// epk_c and the encapsulation randomness of ct_s"; draft internet-slice 5.2:
// "The client erases esk_c, ss_s, ss_e, K_link and k_conf ...; the relay erases
// its copies after sending HELLO_R"; 5.4: "Neither side keeps anything of a
// link after it closes"). AI-written by the oracle session, no human review.
// The fixtures are the S1-U4 units' own (`s1u4/support.rs`); the secrets are
// the known answers of `crates/cairn-relay/tests/vectors/link_vectors.txt`,
// and each run first checks that it reproduces the vector handshake, so a
// wrong needle fails the test instead of passing it.

#[path = "s1u4/support.rs"]
#[allow(dead_code)]
mod link_support;

#[path = "s1u4/heap_scan.rs"]
mod link_scan;

// ---- Appended for HSR-1 as a class (run of 2026-12-19; AI-written, no human
// review). The pushes the units above do not reach: the boot RESYNC a boot
// and a later tick release (`release_next_held`), and the K-04 status of an
// oversize frame. No `unsafe` is added; the allocator, `measure_shift` and
// `leave_on_stack_at` above are reused unchanged.

/// A medium holding two Paired sessions of I (peers `FP_R` and `0x52..`).
fn two_paired_rows() -> MemMedium {
    let mut i = scan_node(MemMedium::new(8, 32), 1 << 20);
    i.install_session(run_seed(Role::I, 0), InstallStatus::Paired)
        .unwrap();
    let mut seed = run_seed(Role::I, 1);
    seed.fp_r = [0x52; 32];
    i.install_session(seed, InstallStatus::Paired).unwrap();
    i.into_medium()
}

/// A boot that loads two Paired rows returns the first boot RESYNC as an
/// `Output::Carrier`, and the tick one gap later returns the second.
#[test]
fn boot_resync_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = x0_of_run_0();
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let medium = two_paired_rows();
        let mut booted = None;
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let (node, outputs) = ScanNode::boot(
                medium.reboot(),
                SeqEntropy { next: 1 << 30 },
                NodeConfig::new(MESHTASTIC),
            )
            .unwrap();
            assert!(
                is_carrier(&outputs),
                "premise: boot releases a boot RESYNC, shift {shift}: {outputs:?}"
            );
            booted = Some(node);
            outputs
        }) {
            found.push((shift, "boot", during, dropped));
        }
        let mut node = booted.unwrap();
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let outputs = node.tick(2_000);
            assert!(
                is_carrier(&outputs),
                "premise: the tick releases the held RESYNC, shift {shift}: {outputs:?}"
            );
            outputs
        }) {
            found.push((shift, "tick", during, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "boot RESYNC outputs over planted stack (shift, call, during, dropping): {found:?}"
    );
}

/// `on_carrier` of a frame longer than max_frame under a held tag: the K-04
/// status (draft section 7.8.6), pushed by `oversize`.
#[test]
fn oversize_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = x0_of_run_0();
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let (_i, mut r, hello) = installed_hello();
        let mut long = hello.clone();
        long.resize(MESHTASTIC.max_frame + 1, 0);
        if let Some((during, dropped)) = measure_shift(&needle, &secret, shift, || {
            let outputs = r.on_carrier(&long);
            assert!(
                is_status(&outputs),
                "premise: the oversize frame is shown (K-04), shift {shift}: {outputs:?}"
            );
            outputs
        }) {
            found.push((shift, during, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "oversize outputs over planted stack (shift, during on_carrier, dropping): {found:?}"
    );
}

// ---------------------------------------------------------------- C-M2
//
// Stage 0 exit review (2026-11-30), finding C-M2: erased contact and group
// secrets must not stay in freed heap blocks (draft
// `docs/spec-drafts/v0.4/contacts.md` §17.6 "erased", §17.9.1 "erases").
// The review names the medium-term key seed, the `ss1` of a pending cold
// contact and the group chain keys. Each unit runs a whole life (made,
// used, erased by the protocol, dropped) with the needle armed, the state
// held in a `Box` as a node holds it. AI-written, no human review.

use cairn_contacts::{Contacts, Group, GroupEvent, CARD_LEN, LABEL_MTK, SUITE, VERSION};
use cairn_primitives::hash::sha256;
use cairn_primitives::xwing;
use cairn_sim::phone::Phone;

const C_NOW: u64 = 1_900_000_000;
const C_DAY: u64 = 86_400;

/// A 32-byte test secret; distinct tags never share a 16-byte window.
fn c_key(tag: &str, n: u8) -> [u8; 32] {
    sha256(&[tag.as_bytes(), &[n]])
}

/// Hands out one fixed 32-byte draw (a medium-term seed), on the stack.
struct OneDraw([u8; 32]);

impl Entropy for OneDraw {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        if out.len() != 32 {
            return Err(PrimError::Entropy);
        }
        out.copy_from_slice(&self.0);
        Ok(())
    }
}

/// A device: its phone, its certificate and static seed, and its card.
struct CDevice {
    phone: Phone,
    cert: Vec<u8>,
    seed: [u8; 32],
}

impl CDevice {
    fn new(tag: u8) -> CDevice {
        let mut phone = Phone::from_seed(7000 + u64::from(tag));
        let seed = c_key("c-m2 static", tag);
        let (_, ek) = xwing::keygen_derand(&SecretBytes::new(seed)).unwrap();
        let cert = phone.issue_certificate(&ek, C_NOW - C_DAY, C_NOW + 30 * C_DAY);
        CDevice { phone, cert, seed }
    }

    fn card(&self) -> &[u8] {
        &self.cert[..CARD_LEN]
    }

    /// The node's §17 state, boxed as a node holds it.
    fn node(&self) -> Box<Contacts> {
        Box::new(Contacts::new(&self.cert, &SecretBytes::new(self.seed), C_NOW).unwrap())
    }

    /// A signed §17.6 medium-term key object for `ek` (draft table "medium-term key
    /// object"; sizes checked by the contacts crate on install).
    fn mtk_object(&self, serial: u32, ek: &[u8]) -> Vec<u8> {
        let mut body = vec![VERSION, SUITE];
        body.extend_from_slice(&cairn_core::cert::device_fingerprint(self.card()));
        body.extend_from_slice(&serial.to_be_bytes());
        body.extend_from_slice(&(C_NOW - C_DAY).to_be_bytes());
        body.extend_from_slice(&(C_NOW + 6 * C_DAY).to_be_bytes());
        body.extend_from_slice(ek);
        body.extend_from_slice(&self.phone.identity_public_key()[2..]);
        self.phone.sign_labelled(LABEL_MTK, &body)
    }
}

fn c_needle(secret: &[u8; 32]) -> [u8; NEEDLE_LEN] {
    secret[..NEEDLE_LEN].try_into().unwrap()
}

/// C-M2 (`erase_mtk`, the rotation of §17.6): three keys installed, so the
/// first is erased by the third's install, and the third at the drop. No
/// freed block holds either seed.
#[test]
fn c_m2_erased_medium_term_seed_leaves_no_copy() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ben = CDevice::new(1);
    for victim in [1u8, 3] {
        let needle = c_needle(&c_key("c-m2 mtk", victim));
        let ((), hits) = freed_blocks_holding(&needle, || {
            let mut node = ben.node();
            for serial in 1..=3u8 {
                let ek = node
                    .begin_medium_term_key(&mut OneDraw(c_key("c-m2 mtk", serial)))
                    .unwrap();
                let object = ben.mtk_object(u32::from(serial), &ek);
                assert_eq!(node.install_medium_term_key(&object), Ok(u32::from(serial)));
            }
            assert_eq!(node.medium_term_serials(), vec![3, 2], "key 1 erased");
            drop(node);
        });
        assert_eq!(hits, NONE, "freed blocks holding medium-term seed {victim}");
    }
}

/// A recipient of cold contacts: card and current medium-term key object.
struct CRecipient {
    card: Vec<u8>,
    mtk: Vec<u8>,
    dk: xwing::DecapsKey,
}

fn c_recipient(tag: u8) -> CRecipient {
    let dev = CDevice::new(tag);
    let (dk, ek) =
        xwing::keygen_derand(&SecretBytes::new(c_key("c-m2 recipient mtk", tag))).unwrap();
    CRecipient {
        card: dev.card().to_vec(),
        mtk: dev.mtk_object(1, &ek),
        dk,
    }
}

/// Ann's cold first messages to each recipient, her state dropped at the end.
fn ann_sends(ann: &CDevice, to: &[CRecipient]) -> Vec<Vec<u8>> {
    let mut node = ann.node();
    let mut rng = SeqEntropy { next: 900 };
    let frames = to
        .iter()
        .map(|r| {
            node.cold_first(&r.card, &r.mtk, b"hello", &mut rng)
                .unwrap()
        })
        .collect();
    drop(node);
    frames
}

/// C-M2 (`pending_out`, §17.8.1): five pending outgoing cold contacts, more
/// than the table's first allocation holds; no freed block holds the first
/// one's `ss1`, while it is pending or after the drop.
#[test]
fn c_m2_pending_cold_secret_leaves_no_copy() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ann = CDevice::new(20);
    let to: Vec<CRecipient> = (21..26).map(c_recipient).collect();
    let frames = ann_sends(&ann, &to);
    let ct1: [u8; xwing::CT_LEN] = frames[0][1..1 + xwing::CT_LEN].try_into().unwrap();
    let ss1 = xwing::decaps(&to[0].dk, &ct1);
    let needle = c_needle(ss1.expose());
    let (again, hits) = freed_blocks_holding(&needle, || ann_sends(&ann, &to));
    assert_eq!(again, frames, "premise: the run is deterministic");
    assert_eq!(hits, NONE, "freed blocks holding the first pending ss1");
}

const C_MEMBERS: usize = 6;

fn c_members() -> Vec<[u8; 32]> {
    (0..C_MEMBERS as u8).map(|i| [0x60 + i; 32]).collect()
}

/// Wipes a distribution body (it carries a chain key) before it is freed.
fn wiped(mut body: Vec<u8>) {
    body.fill(0);
    drop(body);
}

/// A group of six, every distribution delivered (each member then holds
/// five receiving chains), the admin seals twice and every member opens
/// both. Returns the admin's chain key at position 0, read from its first
/// distribution, and drops every member's state.
fn group_life() -> [u8; 32] {
    let fps = c_members();
    let mut rng = SeqEntropy { next: 5000 };
    let mut gs: Vec<Box<Group>> = vec![Box::new(Group::create(&fps[0], &fps, &mut rng).unwrap())];
    let mut ck0 = [0u8; 32];
    for fp in &fps[1..] {
        let body = gs[0].distribution_for(fp).unwrap();
        let at = body.len() - 32 - 4 - 32;
        ck0.copy_from_slice(&body[at..at + 32]);
        gs.push(Box::new(Group::join(fp, &fps[0], &body, &mut rng).unwrap()));
        wiped(body);
    }
    for x in 1..C_MEMBERS {
        for y in 0..C_MEMBERS {
            if x == y {
                continue;
            }
            let body = gs[x].distribution_for(&fps[y]).unwrap();
            assert_eq!(
                gs[y].on_distribution(&fps[x], &body, &mut rng),
                Ok(GroupEvent::SenderKey)
            );
            wiped(body);
        }
    }
    for content in [b"zero".as_slice(), b"one".as_slice()] {
        let frame = gs[0].seal(content).unwrap();
        for g in &mut gs[1..] {
            assert_eq!(g.open(&frame), Ok((fps[0], content.to_vec())));
        }
    }
    drop(gs);
    ck0
}

/// C-M2 (`group.rs` chain keys, §17.9.1): the admin's chain keys at
/// positions 0 and 1, each erased when its position is used, are in no freed
/// block.
#[test]
fn c_m2_used_group_chain_key_leaves_no_copy() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ck0 = group_life();
    let ck1 = cairn_contacts::kdf::group_next(&SecretBytes::new(ck0)).unwrap();
    for (name, key) in [("ck_0", ck0), ("ck_1", *ck1.expose())] {
        let (again, hits) = freed_blocks_holding(&c_needle(&key), group_life);
        assert_eq!(again, ck0, "premise: the run is deterministic");
        assert_eq!(hits, NONE, "freed blocks holding the admin's {name}");
    }
}
