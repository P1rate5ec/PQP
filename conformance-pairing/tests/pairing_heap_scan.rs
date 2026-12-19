//! M7FR-2 residue, ruling of 2026-11-26, item 2 (`stages/00_design/output/
//! decisions.md`): no heap block freed during a pairing, or after it while
//! the paired node runs on and is dropped, holds a secret of the pairing
//! (line 612, M1 erasures of the §6.3 values; R10).
//!
//! The allocator below looks into every block it is asked to free, and into
//! the old block of every reallocation, for the first 16 bytes of one secret.
//! It looks before it hands the block back to the system, records what it
//! found, and frees only then; the tests assert from that record.
//!
//! `unsafe`: this file is the one exception the ruling adds to `CLAUDE.md`'s
//! `forbid(unsafe_code)` line. The allocator, `freed_blocks_holding` and
//! `SCAN_LOCK` are copied verbatim from `conformance/tests/m2_heap_scan.rs` at
//! blob 07ddd4b9bc6b99036438de5b9a35022b580d19fe (commit bd22dca): lines 24
//! and 25, lines 33 to 139, and lines 306 to 309. Only this paragraph and the
//! two marker comments around the copy are new. The allocator never reads a
//! block after freeing it, and never reads memory nobody wrote (see the
//! comments of the copy and of the source file).
//!
//! Method (that of the M7 fix review's scratch probe): a pairing of two nodes
//! on deterministic entropy is run once with the scan off, and the secrets are
//! computed from what crossed the wires: each phone's entropy (PAIR_START),
//! each node's §6.5 RNG bytes (its draw at PAIR_START), and the four flights.
//! Every computed value is checked against a flight (a public key, a
//! ciphertext, `X_0`, `conf_I`, `conf_R`), so a wrong needle fails the test
//! instead of passing it. The identical run is then repeated once per secret
//! with the scan on, during every call into the node under test and during
//! its drop, and must cross the same bytes.

// ---- Copied verbatim from conformance/tests/m2_heap_scan.rs (lines 24-25, 33-139).
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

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

// ---- Copied verbatim from conformance/tests/m2_heap_scan.rs (lines 306-309).
/// The needle, the armed flag and the hit count are process-wide, and the test
/// harness runs test functions on parallel threads, so every test of this file
/// holds this lock for its whole run.
static SCAN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

// ---- End of the copy. What follows is this package's own.

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use cairn_core::cert::parse_certificate;
use cairn_core::controller::{ControllerMsg, Mode, MSG_PEER_VERDICT, MSG_USER_VERDICT};
use cairn_core::node::{Node, NodeConfig, Output};
use cairn_core::pairing::derive::{
    derive, transcript_hash, PairingDraws, RootInputs, I_DRAW_FRODO_KEYGEN,
    I_DRAW_MLKEM1024_KEYGEN, I_DRAW_N_I, I_DRAW_XWING_ENCAPS_S_R, I_DRAW_XWING_KEYGEN,
    R_DRAW_FRODO_ENCAPS, R_DRAW_MLKEM1024_ENCAPS, R_DRAW_X0, R_DRAW_XWING_ENCAPS_EE,
    R_DRAW_XWING_ENCAPS_S_I,
};
use cairn_core::pairing::flights::{
    parse_flight1, parse_flight2, parse_flight3, parse_flight4, FLIGHT1_LEN, FLIGHT1_TYPE,
    FLIGHT2_LEN, FLIGHT2_TYPE, FLIGHT3_LEN, FLIGHT3_TYPE, FLIGHT4_LEN, FLIGHT4_TYPE,
    LINK_HEADER_LEN,
};
use cairn_core::{Role, MESHTASTIC};
use cairn_primitives::{
    frodo1344, hkdf_extract_sha256, mlkem1024, x25519, xwing, Entropy, PrimError, SecretBytes,
};
use cairn_sim::phone::Phone;
use cairn_store::mem::MemMedium;
use cairn_store::SessionStatus;

const ISSUED_AT: u64 = 1_000;
const NOT_AFTER: u64 = 4_000_000_000;
/// The phones' clock, before `NOT_AFTER`.
const NOW: u64 = 2_000_000;
/// The optical secret both phones hold in optical mode (a test value).
const OS: [u8; 32] = [0x5C; 32];

/// Deterministic node entropy (the sequence of `SeqEntropy` in
/// `conformance/tests/m2_heap_scan.rs`) that keeps a copy of its latest
/// 32-byte draw, so the test learns the §6.5 node RNG bytes of a PAIR_START.
struct RecEntropy {
    next: u128,
    last: Rc<Cell<[u8; 32]>>,
}

impl Entropy for RecEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.next += 1;
        let mut state = self.next;
        for chunk in out.chunks_mut(16) {
            chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
            state = state.wrapping_mul(0x9E37).wrapping_add(1);
        }
        if let Ok(draw) = <[u8; 32]>::try_from(&*out) {
            self.last.set(draw);
        }
        Ok(())
    }
}

type ScanNode = Node<MemMedium, RecEntropy>;

/// A provisioned node, its phone, and what the phone was shown.
struct Party {
    node: ScanNode,
    phone: Phone,
    last_draw: Rc<Cell<[u8; 32]>>,
    sas: Option<u32>,
}

fn controller_msgs(outputs: &[Output]) -> Vec<Vec<u8>> {
    let msgs = outputs.iter().filter_map(|output| match output {
        Output::Controller(m) => Some(m.clone()),
        _ => None,
    });
    msgs.collect()
}

/// Boot on a blank medium and provision from a phone seeded `phone_seed`.
fn party(phone_seed: u64, start: u128) -> Party {
    let last_draw = Rc::new(Cell::new([0; 32]));
    let entropy = RecEntropy {
        next: start,
        last: last_draw.clone(),
    };
    let config = NodeConfig::new(MESHTASTIC);
    let mut node = ScanNode::boot(MemMedium::new(8, 32), entropy, config)
        .unwrap()
        .0;
    let mut phone = Phone::from_seed(phone_seed);
    let report = controller_msgs(&node.key_report().unwrap());
    let install = phone
        .on_key_report(&report[0], ISSUED_AT, NOT_AFTER)
        .unwrap();
    node.on_controller(&install);
    assert!(node.certificate().is_some(), "provisioned");
    Party {
        node,
        phone,
        last_draw,
        sas: None,
    }
}

/// How the ceremony ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ending {
    /// Both phones accept; in sas mode both users confirm equal digits.
    Paired,
    /// Sas mode: both users reject the digits (USER_VERDICT 0x00).
    SasRejected,
}

/// What crossed the wires of one run.
#[derive(Default, PartialEq, Eq)]
struct Wire {
    /// The entropy of I's and R's PAIR_START.
    phone_entropy: [[u8; 32]; 2],
    /// The §6.5 node RNG bytes I and R drew at PAIR_START.
    node_entropy: [[u8; 32]; 2],
    /// Every pairing-link chunk, with its sender.
    link: Vec<(Role, Vec<u8>)>,
}

impl Wire {
    /// The flight of type `ty` that `from` sent as one link record.
    fn flight(&self, from: Role, len: usize, ty: u8) -> Option<Vec<u8>> {
        let prefix = u32::try_from(len).ok()?.to_be_bytes();
        let record = self.link.iter().find(|(sender, chunk)| {
            *sender == from
                && chunk.len() == LINK_HEADER_LEN + len
                && chunk[..LINK_HEADER_LEN] == prefix
                && chunk[LINK_HEADER_LEN] == ty
        })?;
        Some(record.1[LINK_HEADER_LEN..].to_vec())
    }
}

/// Which node's calls are searched, for which needle, and what was found.
struct Watch {
    on: Option<(Role, [u8; NEEDLE_LEN])>,
    found: Vec<(&'static str, Vec<usize>)>,
}

impl Watch {
    fn call(
        &mut self,
        to: Role,
        what: &'static str,
        work: impl FnOnce() -> Vec<Output>,
    ) -> Vec<Output> {
        match self.on {
            Some((who, needle)) if who == to => {
                let (out, sizes) = freed_blocks_holding(&needle, work);
                if !sizes.is_empty() {
                    self.found.push((what, sizes));
                }
                out
            }
            _ => work(),
        }
    }
}

type Queue = VecDeque<(Role, bool, Vec<u8>)>;

/// Route one node call's outputs: pairing-link bytes to the other node,
/// controller messages to the sender's phone, which may answer.
fn route(from: Role, outputs: &[Output], me: &mut Party, queue: &mut Queue, wire: &mut Wire) {
    let other = match from {
        Role::I => Role::R,
        Role::R => Role::I,
    };
    for output in outputs {
        match output {
            Output::PairingLink(bytes) => {
                wire.link.push((from, bytes.clone()));
                queue.push_back((other, true, bytes.clone()));
            }
            Output::Controller(m) => match ControllerMsg::parse_from_node(m) {
                Ok(ControllerMsg::PeerCert(cert)) => {
                    let verdict = me.phone.peer_verdict(&cert[..], NOW, false);
                    queue.push_back((from, false, verdict));
                }
                Ok(ControllerMsg::SasShow(digits)) => me.sas = Some(digits),
                _ => {}
            },
            _ => {}
        }
    }
}

/// One pairing of two fresh nodes in `mode`, run until nothing moves; every
/// pairing-link byte is delivered, so after Done I's hello reaches R over the
/// link. Deterministic: the same arguments give the same bytes.
fn run(mode: Mode, ending: Ending, watch: &mut Watch) -> (Wire, Party, Party) {
    let os = match mode {
        Mode::Optical => OS,
        Mode::Sas => [0; 32],
    };
    let mut i = party(11, 10_000);
    let mut r = party(22, 20_000);
    i.node.set_pairing_role(Role::I);
    r.node.set_pairing_role(Role::R);
    let mut wire = Wire::default();
    let mut queue = Queue::new();
    let (start_r, entropy_r) = r.phone.pair_start(mode.byte(), &os);
    let (start_i, entropy_i) = i.phone.pair_start(mode.byte(), &os);
    wire.phone_entropy = [entropy_i, entropy_r];
    let out = watch.call(Role::R, "PAIR_START", || r.node.on_controller(&start_r));
    wire.node_entropy[1] = r.last_draw.get();
    route(Role::R, &out, &mut r, &mut queue, &mut wire);
    let out = watch.call(Role::I, "PAIR_START", || i.node.on_controller(&start_i));
    wire.node_entropy[0] = i.last_draw.get();
    route(Role::I, &out, &mut i, &mut queue, &mut wire);
    let mut confirmed = false;
    loop {
        while let Some((to, link, bytes)) = queue.pop_front() {
            let me = match to {
                Role::I => &mut i,
                Role::R => &mut r,
            };
            let out = if link {
                watch.call(to, "pairing link", || me.node.on_pairing_link(&bytes))
            } else {
                let what = match bytes.first() {
                    Some(&MSG_PEER_VERDICT) => "PEER_VERDICT",
                    Some(&MSG_USER_VERDICT) => "USER_VERDICT",
                    _ => "controller",
                };
                watch.call(to, what, || me.node.on_controller(&bytes))
            };
            route(to, &out, me, &mut queue, &mut wire);
        }
        if mode == Mode::Sas && !confirmed {
            if let (Some(a), Some(b)) = (i.sas, r.sas) {
                confirmed = true;
                let verdict = u8::from(ending == Ending::Paired && a == b);
                queue.push_back((Role::R, false, r.phone.user_verdict(verdict)));
                queue.push_back((Role::I, false, i.phone.user_verdict(verdict)));
                continue;
            }
        }
        break;
    }
    (wire, i, r)
}

fn statuses(party: &Party) -> Vec<SessionStatus> {
    let rows = party.node.sessions().into_iter();
    rows.map(|row| row.status).collect()
}

fn n16(secret: &[u8]) -> [u8; NEEDLE_LEN] {
    secret[..NEEDLE_LEN].try_into().unwrap()
}

type Needles = Vec<(&'static str, [u8; NEEDLE_LEN])>;

/// The secrets of I's and of R's side of the run, computed from `wire` and
/// each checked against a flight.
fn secrets(mode: Mode, wire: &Wire) -> (Needles, Needles) {
    let f1_bytes = wire
        .flight(Role::I, FLIGHT1_LEN, FLIGHT1_TYPE)
        .expect("flight 1");
    let f2_bytes = wire
        .flight(Role::R, FLIGHT2_LEN, FLIGHT2_TYPE)
        .expect("flight 2");
    let f3_bytes = wire
        .flight(Role::I, FLIGHT3_LEN, FLIGHT3_TYPE)
        .expect("flight 3");
    let f4_bytes = wire.flight(Role::R, FLIGHT4_LEN, FLIGHT4_TYPE);
    let f1 = parse_flight1(&f1_bytes).unwrap();
    let f2 = parse_flight2(&f2_bytes).unwrap();
    let f3 = parse_flight3(&f3_bytes).unwrap();
    let cert_i = parse_certificate(f1.cert).unwrap();
    let cert_r = parse_certificate(f2.cert).unwrap();
    let [phone_i, phone_r] = wire.phone_entropy;
    let [node_i, node_r] = wire.node_entropy;
    // §6.5: PRK_rng = HKDF-Extract(salt = phone_entropy, IKM = node RNG bytes).
    let prk_i = hkdf_extract_sha256(&phone_i, &node_i);
    let prk_r = hkdf_extract_sha256(&phone_r, &node_r);

    // I's draws: the ephemeral key pairs (checked against flight 1) and the
    // encapsulation to R's static key (against flight 3).
    let mut draws = PairingDraws::new(&SecretBytes::new(phone_i), SecretBytes::new(node_i));
    let eph_xw: SecretBytes<{ xwing::KEYGEN_SEED_LEN }> =
        draws.draw(I_DRAW_XWING_KEYGEN.index).unwrap();
    let eph_1024: SecretBytes<{ mlkem1024::KEYGEN_SEED_LEN }> =
        draws.draw(I_DRAW_MLKEM1024_KEYGEN.index).unwrap();
    let eph_frodo: SecretBytes<{ frodo1344::KEYGEN_SEED_LEN }> =
        draws.draw(I_DRAW_FRODO_KEYGEN.index).unwrap();
    match mode {
        Mode::Sas => drop(draws.draw::<32>(I_DRAW_N_I.index).unwrap()),
        Mode::Optical => draws.skip(I_DRAW_N_I.index).unwrap(),
    }
    let seed: SecretBytes<{ xwing::ENCAPS_SEED_LEN }> =
        draws.draw(I_DRAW_XWING_ENCAPS_S_R.index).unwrap();
    assert_eq!(&xwing::keygen_derand(&eph_xw).unwrap().1, f1.epk_xw);
    assert_eq!(&mlkem1024::keygen_derand(&eph_1024).unwrap().1, f1.epk_1024);
    assert_eq!(
        &frodo1344::keygen_derand(&eph_frodo).unwrap().1[..],
        f1.epk_frodo
    );
    let (ct_s_r, ss_s_r) = xwing::encaps_derand(cert_r.card.xwing_ek, &seed).unwrap();
    assert_eq!(&ct_s_r, f3.ct_s_r);

    // R's draws: the four encapsulations and x_0 (checked against flight 2).
    let mut draws = PairingDraws::new(&SecretBytes::new(phone_r), SecretBytes::new(node_r));
    let seed: SecretBytes<{ xwing::ENCAPS_SEED_LEN }> =
        draws.draw(R_DRAW_XWING_ENCAPS_S_I.index).unwrap();
    let (ct_s_i, ss_s_i) = xwing::encaps_derand(cert_i.card.xwing_ek, &seed).unwrap();
    assert_eq!(&ct_s_i, f2.ct_s_i);
    let seed_ee: SecretBytes<{ xwing::ENCAPS_SEED_LEN }> =
        draws.draw(R_DRAW_XWING_ENCAPS_EE.index).unwrap();
    let (ct_ee, ss_ee) = xwing::encaps_derand(f1.epk_xw, &seed_ee).unwrap();
    assert_eq!(&ct_ee, f2.ct_ee);
    let seed: SecretBytes<{ mlkem1024::ENCAPS_SEED_LEN }> =
        draws.draw(R_DRAW_MLKEM1024_ENCAPS.index).unwrap();
    let (ct_1024, ss_1024) = mlkem1024::encaps_derand(f1.epk_1024, &seed).unwrap();
    assert_eq!(&ct_1024, f2.ct_1024);
    let seed: SecretBytes<{ frodo1344::ENCAPS_SEED_LEN }> =
        draws.draw(R_DRAW_FRODO_ENCAPS.index).unwrap();
    let (ct_frodo, ss_frodo) = frodo1344::encaps_derand(f1.epk_frodo, &seed).unwrap();
    assert_eq!(&ct_frodo[..], f2.ct_frodo);
    let x_0: SecretBytes<32> = draws.draw(R_DRAW_X0.index).unwrap();
    assert_eq!(&x25519::public_key(&x_0), f2.rk0_r);

    // §6.3: S_0 and B_init, checked through conf_I (flight 3) and conf_R
    // (flight 4, when R sent it).
    let os = SecretBytes::new(OS);
    let inputs = RootInputs {
        os: (mode == Mode::Optical).then_some(&os),
        ss_s_r: &ss_s_r,
        ct_s_r: f3.ct_s_r,
        xwing_ek_r: &cert_r.card.xwing_ek[..],
        ss_s_i: &ss_s_i,
        ct_s_i: f2.ct_s_i,
        xwing_ek_i: &cert_i.card.xwing_ek[..],
        ss_ee: &ss_ee,
        ct_ee: f2.ct_ee,
        epk_xw_i: f1.epk_xw,
        ss_1024: &ss_1024,
        ct_1024: f2.ct_1024,
        epk_1024_i: f1.epk_1024,
        ss_frodo: &ss_frodo,
        ct_frodo: f2.ct_frodo,
        epk_frodo_i: f1.epk_frodo,
    };
    let th = transcript_hash(&f1_bytes, &f2_bytes, f3.head);
    let (fp_i, fp_r) = (cert_i.fingerprint(), cert_r.fingerprint());
    let derived = derive(mode, &fp_i, &fp_r, &th, &inputs).unwrap();
    assert_eq!(derived.conf_i.expose(), f3.conf_i);
    if let Some(f4_bytes) = f4_bytes {
        assert_eq!(
            derived.conf_r.expose(),
            parse_flight4(&f4_bytes).unwrap().conf_r
        );
    }

    let s_0 = n16(derived.s_0.expose());
    let b_init = n16(derived.b_init.expose());
    let initiator = vec![
        ("PRK_rng", n16(prk_i.expose())),
        ("X-Wing ephemeral secret (draw 1)", n16(eph_xw.expose())),
        (
            "ML-KEM-1024 ephemeral d || z (draw 2)",
            n16(eph_1024.expose()),
        ),
        (
            "FrodoKEM-1344 ephemeral seed (draw 3)",
            n16(eph_frodo.expose()),
        ),
        ("ss_s_I, received", n16(ss_s_i.expose())),
        ("ss_ee, received", n16(ss_ee.expose())),
        ("ss_1024, received", n16(ss_1024.expose())),
        ("ss_frodo, received", n16(ss_frodo.expose())),
        ("ss_s_R", n16(ss_s_r.expose())),
        ("S_0", s_0),
        ("B_init", b_init),
    ];
    let responder = vec![
        ("PRK_rng", n16(prk_r.expose())),
        (
            "ct_ee encapsulation randomness (draw 2)",
            n16(seed_ee.expose()),
        ),
        ("x_0 (draw 5)", n16(x_0.expose())),
        ("ss_s_R, received", n16(ss_s_r.expose())),
        ("ss_s_I", n16(ss_s_i.expose())),
        ("ss_ee", n16(ss_ee.expose())),
        ("ss_1024", n16(ss_1024.expose())),
        ("ss_frodo", n16(ss_frodo.expose())),
        ("S_0", s_0),
        ("B_init", b_init),
    ];
    (initiator, responder)
}

/// Scan the `who` side of a pairing in `mode` ending as `ending`: once per
/// secret of that side, the identical run with every call into `who`'s node
/// searched, then the drop of that node.
fn scan_pairing(mode: Mode, ending: Ending, who: Role) {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut off = Watch {
        on: None,
        found: Vec::new(),
    };
    let (wire, i, r) = run(mode, ending, &mut off);
    let want = match ending {
        Ending::Paired => vec![SessionStatus::Paired],
        Ending::SasRejected => vec![],
    };
    assert_eq!((statuses(&i), statuses(&r)), (want.clone(), want));
    let (of_i, of_r) = secrets(mode, &wire);
    drop((i, r));
    let needles = match who {
        Role::I => of_i,
        Role::R => of_r,
    };
    let mut found = Vec::new();
    for (name, needle) in needles {
        let mut watch = Watch {
            on: Some((who, needle)),
            found: Vec::new(),
        };
        let (again, i, r) = run(mode, ending, &mut watch);
        assert!(again == wire, "the run is deterministic");
        let (scanned, other) = match who {
            Role::I => (i, r),
            Role::R => (r, i),
        };
        watch.call(who, "drop", move || {
            drop(scanned);
            Vec::new()
        });
        drop(other);
        found.extend(
            watch
                .found
                .into_iter()
                .map(|(what, sizes)| (name, what, sizes)),
        );
    }
    assert!(
        found.is_empty(),
        "{mode:?} {ending:?}, {who:?}: freed blocks holding a secret: {found:?}"
    );
}

#[test]
fn optical_initiator_frees_no_pairing_secret() {
    scan_pairing(Mode::Optical, Ending::Paired, Role::I);
}

#[test]
fn optical_responder_frees_no_pairing_secret() {
    scan_pairing(Mode::Optical, Ending::Paired, Role::R);
}

#[test]
fn sas_initiator_frees_no_pairing_secret() {
    scan_pairing(Mode::Sas, Ending::Paired, Role::I);
}

#[test]
fn sas_responder_frees_no_pairing_secret() {
    scan_pairing(Mode::Sas, Ending::Paired, Role::R);
}

#[test]
fn sas_rejected_initiator_frees_no_pairing_secret() {
    scan_pairing(Mode::Sas, Ending::SasRejected, Role::I);
}

#[test]
fn sas_rejected_responder_frees_no_pairing_secret() {
    scan_pairing(Mode::Sas, Ending::SasRejected, Role::R);
}

// ---- Appended for L3 (INB-R-1): one controller step's outputs, planted at
// every stack offset. Existing units are unchanged.

const PLANTED_STACK: usize = 32 * 1024;

#[inline(never)]
fn leave_on_stack_at(secret: &[u8; 32], shift: usize) {
    let mut frame = [0u8; PLANTED_STACK];
    for (n, byte) in frame.iter_mut().enumerate() {
        *byte = secret[(n + 32 - shift % 32) % 32];
    }
    std::hint::black_box(&frame);
}

fn planted_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    for (n, byte) in secret.iter_mut().enumerate() {
        *byte = 0xA0 + u8::try_from(n).unwrap();
    }
    secret
}

fn is_wiring_output(outputs: &[Output]) -> bool {
    outputs.iter().any(|output| {
        matches!(
            output,
            Output::PairingLink(_) | Output::Controller(_) | Output::Status { .. }
        )
    })
}

/// I's PAIR_START: a controller step that returns a pairing-link record.
#[test]
fn wiring_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let secret = planted_secret();
    let needle: [u8; NEEDLE_LEN] = secret[..NEEDLE_LEN].try_into().unwrap();
    let mut found = Vec::new();
    for shift in 0..32 {
        let mut initiator = party(81, 510_000);
        initiator.node.set_pairing_role(Role::I);
        let (start, _) = initiator.phone.pair_start(Mode::Optical.byte(), &OS);
        let (outputs, during) = freed_blocks_holding(&needle, || {
            leave_on_stack_at(&secret, shift);
            let outputs = initiator.node.on_controller(&start);
            assert!(
                is_wiring_output(&outputs),
                "premise: PAIR_START returns a wiring output, shift {shift}: {outputs:?}"
            );
            std::hint::black_box(outputs)
        });
        let (_, dropped) = freed_blocks_holding(&needle, || drop(outputs));
        if !during.is_empty() || !dropped.is_empty() {
            found.push((shift, during, dropped));
        }
    }
    assert!(
        found.is_empty(),
        "wiring outputs over planted stack (shift, during PAIR_START, dropping): {found:?}"
    );
}

// ---- Appended for HSR-1 as a class (run of 2026-12-19; AI-written, no human
// review). The wiring pushes the PAIR_START unit above does not reach: the
// refusals returned as `vec![..]`, KEY_REPORT, and every call of a whole
// ceremony (SavePending, SavePaired, SendHello, the hello over the link, the
// mirrored tick). The planted bytes are the non-secret marker of
// `planted_secret`. No `unsafe` is added; the allocator above is reused.

/// Plant at `shift`, run `call`, and report the sizes of freed blocks that
/// held the marker during the call. The outputs are returned for routing.
fn planted_call(shift: usize, call: impl FnOnce() -> Vec<Output>) -> (Vec<Output>, Vec<usize>) {
    let secret = planted_secret();
    freed_blocks_holding(&n16(&secret), || {
        leave_on_stack_at(&secret, shift);
        std::hint::black_box(call())
    })
}

/// The sizes of freed blocks that held the marker while `outputs` dropped.
fn planted_drop(outputs: Vec<Output>) -> Vec<usize> {
    freed_blocks_holding(&n16(&planted_secret()), || drop(outputs)).1
}

/// Controller calls that end in a refusal or a report built without a
/// pairing run: P-11 (bad message), PAIR_START with no role, PAIR_START on a
/// device with no certificate (P-01), and KEY_REPORT.
#[test]
fn controller_refusal_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut found = Vec::new();
    for shift in 0..32 {
        let mut me = party(83, 530_000);
        let (start, _) = me.phone.pair_start(Mode::Optical.byte(), &OS);
        let mut note = |what: &'static str, (outputs, during): (Vec<Output>, Vec<usize>)| {
            assert!(
                is_wiring_output(&outputs),
                "premise: {what} returns an output, shift {shift}: {outputs:?}"
            );
            let dropped = planted_drop(outputs);
            if !during.is_empty() || !dropped.is_empty() {
                found.push((shift, what, during, dropped));
            }
        };
        let out = planted_call(shift, || me.node.on_controller(&[0xFF]));
        note("bad controller message", out);
        let out = planted_call(shift, || me.node.on_controller(&start));
        note("PAIR_START without a role", out);
        let out = planted_call(shift, || me.node.key_report().unwrap());
        note("KEY_REPORT", out);
        // A node with a key and no certificate: P-01.
        let config = NodeConfig::new(MESHTASTIC);
        let entropy = RecEntropy {
            next: 540_000,
            last: Rc::new(Cell::new([0; 32])),
        };
        let mut bare = ScanNode::boot(MemMedium::new(8, 32), entropy, config)
            .unwrap()
            .0;
        bare.key_report().unwrap();
        bare.set_pairing_role(Role::I);
        let out = planted_call(shift, || bare.on_controller(&start));
        note("PAIR_START without a certificate", out);
    }
    assert!(
        found.is_empty(),
        "controller outputs over planted stack (shift, call, during, dropping): {found:?}"
    );
}

/// A ceremony call whose freed blocks held the marker: shift, node, call,
/// sizes during the call, sizes when its outputs dropped.
type CeremonyHit = (usize, Role, &'static str, Vec<usize>, Vec<usize>);

/// One whole ceremony in `mode`, as `run`, with the marker planted before
/// every node call and each call's outputs dropped under the scan; then one
/// tick of each node (the capability statement, mirrored on the link).
fn planted_ceremony(mode: Mode, shift: usize, found: &mut Vec<CeremonyHit>) {
    let os = match mode {
        Mode::Optical => OS,
        Mode::Sas => [0; 32],
    };
    let mut i = party(11, 10_000);
    let mut r = party(22, 20_000);
    i.node.set_pairing_role(Role::I);
    r.node.set_pairing_role(Role::R);
    let mut wire = Wire::default();
    let mut queue = Queue::new();
    let (start_r, _) = r.phone.pair_start(mode.byte(), &os);
    let (start_i, _) = i.phone.pair_start(mode.byte(), &os);
    queue.push_back((Role::R, false, start_r));
    queue.push_back((Role::I, false, start_i));
    let mut confirmed = false;
    let mut kinds = [false; 4];
    loop {
        while let Some((to, link, bytes)) = queue.pop_front() {
            let me = match to {
                Role::I => &mut i,
                Role::R => &mut r,
            };
            let (what, (out, during)) = if link {
                (
                    "pairing link",
                    planted_call(shift, || me.node.on_pairing_link(&bytes)),
                )
            } else {
                (
                    "controller",
                    planted_call(shift, || me.node.on_controller(&bytes)),
                )
            };
            for output in &out {
                match output {
                    Output::PairingLink(_) => kinds[0] = true,
                    Output::Controller(_) => kinds[1] = true,
                    Output::Status { .. } => kinds[2] = true,
                    Output::Carrier { .. } => kinds[3] = true,
                    _ => {}
                }
            }
            route(to, &out, me, &mut queue, &mut wire);
            let dropped = planted_drop(out);
            if !during.is_empty() || !dropped.is_empty() {
                found.push((shift, to, what, during, dropped));
            }
        }
        if mode == Mode::Sas && !confirmed {
            if let (Some(a), Some(b)) = (i.sas, r.sas) {
                confirmed = true;
                queue.push_back((Role::R, false, r.phone.user_verdict(u8::from(a == b))));
                queue.push_back((Role::I, false, i.phone.user_verdict(u8::from(a == b))));
                continue;
            }
        }
        break;
    }
    assert_eq!(
        (statuses(&i), statuses(&r)),
        (vec![SessionStatus::Paired], vec![SessionStatus::Paired]),
        "premise: the ceremony paired both, shift {shift}"
    );
    assert_eq!(
        kinds, [true; 4],
        "premise: the ceremony output a link record, a controller message, a status and a carrier frame"
    );
    for (who, me) in [(Role::I, &mut i), (Role::R, &mut r)] {
        let (out, during) = planted_call(shift, || me.node.tick(1));
        let dropped = planted_drop(out);
        if !during.is_empty() || !dropped.is_empty() {
            found.push((shift, who, "tick", during, dropped));
        }
    }
}

#[test]
fn optical_ceremony_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut found = Vec::new();
    for shift in 0..32 {
        planted_ceremony(Mode::Optical, shift, &mut found);
    }
    assert!(
        found.is_empty(),
        "ceremony outputs over planted stack (shift, node, call, during, dropping): {found:?}"
    );
}

#[test]
fn sas_ceremony_outputs_keep_no_stale_stack_at_any_offset() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut found = Vec::new();
    for shift in 0..32 {
        planted_ceremony(Mode::Sas, shift, &mut found);
    }
    assert!(
        found.is_empty(),
        "ceremony outputs over planted stack (shift, node, call, during, dropping): {found:?}"
    );
}
