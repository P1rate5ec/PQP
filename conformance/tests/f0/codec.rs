//! F0 units: codec version 2 and the persisted state (plan 2026-11-21, 1.1
//! to 1.3, 1.4a, 4.1 "Codec and state"). The cold record is version 3 since
//! M5-WIRE (lead's ruling of 2026-11-30, `decisions.md`: the council's
//! adoption of C1a changes the expected record): its rekey part is the C1a
//! record of draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §6, read from that
//! text by `state.rs`.
//!
//! Offsets inside a version-2 record are this plan's own decision (1.1: the
//! field order of the tables is the byte order); each is reached from a
//! marker the test placed (see `state.rs`) and checked against the value the
//! test put there before it is patched, so a layout that departs from 1.1
//! fails with a message naming the field instead of passing by accident.

use cairn_conformance::record_bounds::{braid_last_index, record_bounds};
use cairn_core::chain::{SendChain, MAX_BLOCK};
use cairn_core::codec::{decode_state, encode_state, hot_bound};
use cairn_core::ratchet::RatchetState;
use cairn_core::rekey::Phase;
use cairn_core::session::{ChainRole, OtherRecvChain, SessionState};
use cairn_core::{CoreError, FailureId, Role, Session, SessionSeed, MESHTASTIC};
use cairn_primitives::hkdf_sha256;
use cairn_primitives::SecretBytes;
use cairn_store::keyring::decode_slot;
use cairn_store::mem::{MemMedium, MemOp, ReadFault};
use cairn_store::{SessionStatus, Store, StoreError};

use crate::state::{self, marker, rekey_at, Shape, ALL_BRAID};
use crate::support::*;

const S02: CoreError = CoreError::Reject(FailureId::S02);

/// R7-C8 (proposed ruling, `stages/00_design/output/u5_capabilities_design.md`
/// section 9; draft `docs/spec-drafts/v0.4/capabilities.md` §7.8.7): the core
/// codec version is 3, and the hot record holds 28 more bytes of capability
/// state: own generation (4), own capability fields (8), the peer's accepted
/// generation (4) and capability fields (8), and `acked` (4). They follow the
/// counters row, before the skipped section (the layout the review measured,
/// `stages/03_verify/output/c8_oracle_review.md` section 4).
const HOT_VERSION: u8 = 3;
const CAPS_HOT: usize = 4 + 8 + 4 + 8 + 4;

fn enc(st: &SessionState) -> (Vec<u8>, Vec<u8>) {
    let (hot, cold) = must(encode_state(st), "encode_state");
    (hot.to_vec(), cold.to_vec())
}

fn assert_s02(hot: &[u8], cold: &[u8], what: &str) {
    match decode_state(hot, cold) {
        Err(e) => assert_eq!(e, S02, "{what}: expected Reject(S02)"),
        Ok(_) => panic!("{what}: decoded, expected Reject(S02)"),
    }
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Offsets of the sending chain's resync part (1.1 row 3), from its `RSK`.
mod send_resync_at {
    pub const A: usize = 32;
    pub const F_FLAG: usize = 36;
    pub const F: usize = 37;
}

fn resync_part_offsets(f_len: usize) -> (usize, usize, usize, usize, usize) {
    // F, F.ack_epoch, F.ack_block, F.flags, m, A (1.1 row 3).
    let ack_epoch = send_resync_at::F + f_len;
    let ack_block = ack_epoch + 4;
    let flags = ack_block + 4;
    let m = flags + 1;
    let a_big = m + 1;
    (ack_epoch, ack_block, flags, m, a_big)
}

/// Unit `f0-hot-v2-round-trip`.
pub fn f0_hot_v2_round_trip() {
    let st = state::state(&Shape::fullest());
    let (hot, cold) = enc(&st);
    assert_eq!(hot[0], HOT_VERSION, "hot version byte is 3 (1.3, R7-C8)");
    let back = must(decode_state(&hot, &cold), "decode_state");
    let (hot2, cold2) = enc(&back);
    assert_eq!(
        hot2, hot,
        "the fullest hot state re-encodes to identical bytes"
    );
    assert_eq!(cold2, cold);
    assert_eq!(back.hot.others.len(), 2);
    assert!(back.hot.proposed.is_some());
    assert_eq!(back.hot.skipped.len(), 64);
    assert_eq!(back.hot.counters.cadence_a, state::CADENCE_A);
    assert_eq!(back.hot.counters.braid, state::BRAID_HOT);
}

/// The cold record version of M5-WIRE (`crates/cairn-core/src/codec.rs`
/// `COLD_VERSION`; lead's ruling of 2026-11-30).
const COLD_VERSION: u8 = 3;

/// Offset of the C1a rekey record in a cold record built by `state.rs`: after
/// the second queued entry (key, confirmed), its present flag (1) and its
/// u16 big-endian length, which runs to the end of the record.
fn rekey_start(cold: &[u8]) -> usize {
    let key2 = find_once(cold, &marker("queued 2"), "second queued key");
    let present = key2 + 32 + 1;
    assert_eq!(cold[present], 1, "layout: rekey present flag");
    let start = present + 3;
    assert_eq!(
        usize::from(u16::from_be_bytes([cold[present + 1], cold[present + 2]])),
        cold.len() - start,
        "layout: rekey length runs to the end"
    );
    start
}

/// Unit `f0-cold-v3-round-trip` (was `f0-cold-v2-round-trip`; M5-WIRE):
/// every ratchet state, every rekey phase and both roles, each byte for
/// byte, the rekey record as draft §6 lays it out; then the emptiest
/// records a session stores: a legacy one (no ratchet, no queue, no rekey)
/// and a fresh full one (Idle(1) and AwaitEk(1), no queue, no body).
pub fn f0_cold_v3_round_trip() {
    for role in [Role::I, Role::R] {
        for ratchet in [
            RatchetState::Wait,
            RatchetState::Turn,
            RatchetState::Proposing,
        ] {
            for braid in ALL_BRAID {
                let shape = Shape {
                    role,
                    ratchet,
                    braid,
                    two_ahead: false,
                };
                let what = format!("{role:?} / {ratchet:?} / {braid:?}");
                let (hot, cold) = enc(&state::state(&shape));
                assert_eq!(cold[0], COLD_VERSION, "{what}: cold version byte is 3");
                assert_eq!(
                    cold[rekey_start(&cold)..],
                    state::rekey_record(&shape)[..],
                    "{what}: the rekey record of draft §6, byte for byte"
                );
                let back = must(decode_state(&hot, &cold), &what);
                assert_eq!(back.cold.queue.len(), 2, "{what}: a queue of two");
                let b = back.cold.braid.as_ref().expect("rekey present");
                let e = shape.braid_epoch();
                assert_eq!((b.role(), b.phase(), b.epoch()), (role, braid, e), "{what}");
                assert_eq!(b.queued(), state::queue_of(braid, e), "{what}: queued key");
                assert_eq!(back.cold.ratchet.as_ref().unwrap().state, ratchet, "{what}");
                assert_eq!(
                    enc(&back),
                    (hot, cold),
                    "{what}: re-encodes to identical bytes"
                );
            }
        }
    }
    let legacy = legacy_pair(MESHTASTIC);
    let full = full_pair();
    for (what, session) in [
        ("legacy I", &legacy.i),
        ("legacy R", &legacy.r),
        ("fresh full I", &full.i),
        ("fresh full R", &full.r),
    ] {
        let (hot, cold) = encoded(session);
        assert_eq!(cold[0], COLD_VERSION, "{what}: cold version byte is 3");
        let back = must(decode_state(&hot, &cold), what);
        assert!(back.cold.queue.is_empty(), "{what}: empty queue");
        assert_eq!(
            back.cold.braid.is_some(),
            what.starts_with("fresh"),
            "{what}: a rekey record exactly in a full session"
        );
        assert_eq!(
            enc(&back),
            (hot, cold),
            "{what}: re-encodes to identical bytes"
        );
    }
}

/// Unit `f0-cold-v2-record-is-s02` (M5-WIRE, lead's ruling of 2026-11-30):
/// there is no migration. A version-2 record, laid out as version 2 was
/// (`crates/cairn-core/src/codec/cold.rs` at `pqp/s0-close`: the Braid
/// present flag, state code, epoch u64, authenticator root and mac, six
/// slot flags; here I's fresh KeysUnsampled(1) with no slot, code 0), is
/// `Reject(S02)`, and so is the version-2 record with no Braid, and a
/// version-3 record with only its version byte set to 2.
pub fn f0_cold_v2_record_is_s02() {
    let shape = Shape::fullest();
    let (hot, cold) = enc(&state::state(&shape));
    let start = rekey_start(&cold);
    let present = start - 3;
    let mut v2 = cold[..present].to_vec();
    v2[0] = 2;
    v2.push(1);
    v2.push(0);
    v2.extend_from_slice(&1u64.to_be_bytes());
    v2.extend_from_slice(&marker("auth root"));
    v2.extend_from_slice(&marker("auth mac"));
    v2.extend_from_slice(&[0; 6]);
    assert_s02(&hot, &v2, "a version-2 record with I's fresh Braid");
    let mut none = cold[..present].to_vec();
    none[0] = 2;
    none.push(0);
    assert_s02(&hot, &none, "a version-2 record with no Braid");
    let mut relabelled = cold.clone();
    relabelled[0] = 2;
    assert_s02(&hot, &relabelled, "a version-3 record labelled 2");
}

/// Unit `f0-hot-v2-strict`: each item of the 1.3 strictness list, versions
/// 0, 1 and 2 (every version below R7-C8's 3), 4 and 0xFF (versions above
/// it; C8O-17), one byte short and one byte past the end give `Reject(S02)`.
pub fn f0_hot_v2_strict() {
    let shape = Shape::fullest();
    let (hot, cold) = enc(&state::state(&shape));
    must(decode_state(&hot, &cold), "the base record decodes");

    // Constructive items (encoder total over the types, state.rs).
    let mut cases: Vec<(&str, SessionState)> = Vec::new();
    let mut s = state::state(&shape);
    s.hot.send_resync.last = None;
    cases.push(("a != 0 with F absent", s));
    let mut s = state::state(&shape);
    s.hot.send_resync.announced = 0;
    cases.push(("F present with a = 0", s));
    let mut s = state::state(&shape);
    s.hot.send = SendChain::restored(
        shape.cs(),
        state::SEND_BLOCK,
        0,
        state::entries("send", 32),
        state::secret("send bk"),
        true,
        state::ANNOUNCED,
    );
    cases.push(("send_lease < a + 1", s));
    let mut s = state::state(&shape);
    s.hot.send_resync.acked = MAX_BLOCK + 1;
    cases.push(("A > MAX_BLOCK", s));
    let mut s = state::state(&shape);
    s.hot.recv_resync.opened = MAX_BLOCK;
    cases.push(("r >= MAX_BLOCK", s));
    let mut s = state::state(&shape);
    s.hot.recv_resync.kept = MAX_BLOCK;
    s.hot.recv_resync.opened = MAX_BLOCK;
    cases.push(("k >= MAX_BLOCK", s));
    let mut s = state::state(&shape);
    s.hot.recv_resync.kept = state::OPENED + 1;
    cases.push(("k > r", s));
    let mut s = state::state(&shape);
    s.hot.others.push(OtherRecvChain {
        role: ChainRole::Ahead,
        chain: state::recv_chain("third", shape.cs() + 1, 1),
        resync: Some((Default::default(), state::secret("third rsk"))),
    });
    cases.push(("three other receive chains", s));
    let mut s = state::state(&shape);
    s.hot.others[1].role = ChainRole::Retained;
    s.hot.others[1].resync = None;
    cases.push(("two retained chains", s));
    let mut s = state::state(&shape);
    s.hot.counters.braid.emit_index = braid_last_index() + 1;
    cases.push(("emission index past the last chunk index", s));
    let mut s = state::state(&shape);
    s.hot.send = SendChain::restored(
        shape.cs(),
        state::SEND_BLOCK,
        0,
        state::entries("send33", 33),
        state::secret("send bk"),
        true,
        state::LEASE,
    );
    cases.push(("33 unused sending entries", s));
    for (what, s) in &cases {
        let (h, c) = enc(s);
        assert_s02(&h, c.as_slice(), what);
    }

    // Byte items, reached from markers through the field order of 1.1.
    let f_len = state::resync_frame_len();
    let rsk = find_once(&hot, &marker("send rsk"), "send RSK");
    let (ack_epoch, _ack_block, flags, m, a_big) = resync_part_offsets(f_len);
    assert_eq!(
        be32(&hot, rsk + send_resync_at::A),
        state::ANNOUNCED,
        "layout: a after RSK"
    );
    assert_eq!(
        hot[rsk + send_resync_at::F_FLAG],
        1,
        "layout: F present flag"
    );
    assert_eq!(
        be32(&hot, rsk + ack_epoch),
        shape.cs(),
        "layout: F.ack_epoch"
    );
    assert_eq!(be32(&hot, rsk + a_big), state::ACKED, "layout: A");
    let patch = |at: usize, value: u8, what: &str| {
        let mut h = hot.clone();
        h[at] = value;
        assert_s02(&h, &cold, what);
    };
    patch(rsk + m, 2, "m = 2");
    patch(rsk + flags, 2, "F.flags = 2");
    patch(rsk + send_resync_at::F_FLAG, 2, "F present flag 2");
    assert_eq!(hot[at::SEND_ENTERED], 1, "layout: entered");
    patch(at::SEND_ENTERED, 2, "entered = 2");
    assert_eq!(hot[at::SEND_INDEX], 0, "layout: sending index");
    patch(
        at::SEND_INDEX,
        u8::try_from(entries_per_block()).unwrap(),
        "sending index past its block",
    );
    let proposed_flag = rsk + a_big + 4;
    assert_eq!(hot[proposed_flag], 1, "layout: proposed-chain present flag");
    patch(proposed_flag, 2, "proposed-chain present flag 2");
    {
        let row = record_bounds().skipped_row;
        let count_at = hot.len() - 1 - 64 * row;
        assert_eq!(hot[count_at], 64, "layout: skipped count");
        let mut h = hot.clone();
        h[count_at] = 65;
        let last = h[h.len() - row..].to_vec();
        h.extend_from_slice(&last);
        assert_s02(&h, &cold, "65 skipped rows");
    }
    // The counters row is the 12 bytes before the capability state, which is
    // the CAPS_HOT bytes before the skipped section (1.1, R7-C8).
    let b = record_bounds();
    let counters = hot.len() - (1 + b.skipped_rows * b.skipped_row) - CAPS_HOT - 12;
    assert_eq!(
        hot[counters], 1,
        "layout: halted byte (the fullest state is halted)"
    );
    assert_eq!(
        u16::from_be_bytes([hot[counters + 1], hot[counters + 2]]),
        state::CADENCE_A,
        "layout: cadence (a) count after halted"
    );
    patch(counters, 2, "halted = 2");
    // Current receive chain: count byte after BK_(b+1); 33 rows.
    let recv_bk = find_once(&hot, &marker("recv bk"), "recv BK");
    assert_eq!(
        hot[recv_bk + 32],
        32,
        "layout: receive entry count after BK"
    );
    patch(recv_bk + 32, 33, "33 receive rows");
    // Other chains: role byte 9 bytes before BK (role, epoch, b).
    let retained = find_once(&hot, &marker("retained bk"), "retained BK") - 9;
    let ahead = find_once(&hot, &marker("ahead bk"), "ahead BK") - 9;
    let (r0, r1) = (hot[retained], hot[ahead]);
    assert_ne!(r0, r1, "layout: retained and ahead role bytes differ");
    let other = (0..=255u8).find(|v| *v != r0 && *v != r1).unwrap();
    patch(retained, other, "unknown chain role");
    assert_eq!(
        hot[retained - 1],
        2,
        "layout: other-chain count before the first role"
    );
    patch(retained - 1, 3, "other-chain count 3");

    for version in [0u8, 1, 2, 4, 0xFF] {
        assert_ne!(version, HOT_VERSION, "a version other than the current one");
        patch(0, version, &format!("hot version {version}"));
    }
    assert_s02(&hot[..hot.len() - 1], &cold, "hot one byte short");
    let mut longer = hot.clone();
    longer.push(0);
    assert_s02(&longer, &cold, "hot one byte past the end");
}

/// Unit `f0-cold-v3-strict` (was `f0-cold-v2-strict`; M5-WIRE): the 1.3
/// list for the session part, as before, and for the C1a rekey record every
/// field of draft §6 out of range, every truncation of the cold record, every
/// trailing byte and every version but 3 give `Reject(S02)`.
pub fn f0_cold_v3_strict() {
    let shape = Shape::fullest();
    let (hot, cold) = enc(&state::state(&shape));
    must(decode_state(&hot, &cold), "the base record decodes");
    let patch_cold = |edit: &dyn Fn(&mut Vec<u8>), what: &str| {
        let mut c = cold.clone();
        edit(&mut c);
        assert_s02(&hot, &c, what);
    };
    // Role byte (version, role first, 1.1).
    let role_r = enc(&state::state(&Shape {
        role: Role::R,
        ..shape
    }))
    .1[1];
    let bad_role = (0..=255u8).find(|v| *v != cold[1] && *v != role_r).unwrap();
    patch_cold(&|c| c[1] = bad_role, "unknown role");
    // Ratchet state byte: 5 bytes before RK (state, cs, RK).
    let rk = find_once(&cold, &marker("rk"), "RK");
    assert_eq!(be32(&cold, rk - 4), shape.cs(), "layout: cs before RK");
    let mut codes = Vec::new();
    for r in [
        RatchetState::Wait,
        RatchetState::Turn,
        RatchetState::Proposing,
    ] {
        let c = enc(&state::state(&Shape {
            ratchet: r,
            ..shape
        }))
        .1;
        codes.push(c[find_once(&c, &marker("rk"), "RK") - 5]);
    }
    for value in [3u8, 0xff] {
        if !codes.contains(&value) {
            patch_cold(
                &|c| c[rk - 5] = value,
                &format!("ratchet state byte {value}"),
            );
        }
    }
    // The ratchet state "Halted" is not stored: the halt is the hot flag (1.1, R7-26).
    let mut halted = state::state(&shape);
    halted.cold.ratchet.as_mut().unwrap().state = RatchetState::Halted;
    // An encoder that has no code for it may refuse it instead (the one
    // exception to the totality assumption of state.rs).
    if let Ok((h, c)) = encode_state(&halted) {
        assert_s02(&h, &c, "ratchet state Halted in the cold record");
    }
    // Queue count: one byte before the first entry (epoch u64, key, confirmed).
    let key1 = find_once(&cold, &marker("queued 1"), "first queued key");
    assert_eq!(cold[key1 - 9], 2, "layout: queue count");
    patch_cold(&|c| c[key1 - 9] = 3, "queue count 3");
    // The rekey part: present flag, u16 length, the draft §6 record.
    let r = rekey_start(&cold);
    let present = r - 3;
    let len = cold.len() - r;
    patch_cold(&|c| c[present] = 2, "rekey present flag 2");
    patch_cold(&|c| c[present] = 0, "rekey absent, its record left behind");
    for wrong in [len - 1, len + 1, 0, 0xffff] {
        patch_cold(
            &|c| c[present + 1..present + 3].copy_from_slice(&(wrong as u16).to_be_bytes()),
            &format!("rekey length {wrong} for {len}"),
        );
    }
    let e = shape.braid_epoch();
    let at = |name: &str| r + rekey_at(name);
    // Single-byte fields: every value but the record's own, except where §6
    // allows another (emit_index 0 to 254, any allowance_used).
    let own_role = cold[at("role")];
    for value in 0..=255u8 {
        if value != 0x01 {
            patch_cold(
                &|c| c[at("version")] = value,
                &format!("rekey version {value}"),
            );
        }
        if value != own_role {
            // Above 0x01, or the other party's role in this party's record.
            patch_cold(&|c| c[at("role")] = value, &format!("rekey role {value}"));
        }
        if value != state::phase_code(shape.braid) {
            // A code above 0x06, a phase of the other role, or one whose body
            // length differs from the record's.
            patch_cold(&|c| c[at("phase")] = value, &format!("rekey phase {value}"));
        }
        if value != 0 {
            patch_cold(
                &|c| c[at("halt_id")] = value,
                &format!("halt_id {value} outside Halted"),
            );
        }
        if value != 0x01 {
            // 0x00 with a non-zero queued key, or above 0x01.
            patch_cold(
                &|c| c[at("queue_len")] = value,
                &format!("queue_len {value}"),
            );
            // 0x00: an unconfirmed key of e - 1 outside CtSending; above 0x01.
            patch_cold(
                &|c| c[at("queue_confirmed")] = value,
                &format!("queue_confirmed {value}"),
            );
        }
        if value != 0 {
            // Present outside AwaitEk, or above 0x01.
            patch_cold(
                &|c| c[at("conf_present")] = value,
                &format!("conf_present {value}"),
            );
        }
    }
    patch_cold(&|c| c[at("emit_index")] = 255, "emit_index 255");
    patch_cold(
        &|c| c[at("epoch")..at("epoch") + 8].fill(0),
        "rekey epoch 0",
    );
    for qe in [0, e, e - 2, e + 1] {
        patch_cold(
            &|c| c[at("queue_epoch")..at("queue_epoch") + 8].copy_from_slice(&qe.to_be_bytes()),
            &format!("queued key of epoch {qe} at e = {e}"),
        );
    }
    patch_cold(&|c| c[at("conf") + 31] = 1, "conf non-zero while absent");
    // Halted: nothing after halt_id, and only a listed halt code.
    let halted = Shape {
        braid: Phase::Halted(cairn_core::rekey::Fail::B02),
        ..shape
    };
    let (hh, hc) = enc(&state::state(&halted));
    must(decode_state(&hh, &hc), "the Halted record decodes");
    let hr = rekey_start(&hc);
    assert_eq!(hc.len() - hr, state::rekey_header_len(), "Halted: no body");
    for offset in rekey_at("halt_id") + 1..state::rekey_header_len() {
        let mut c = hc.clone();
        c[hr + offset] = 0x01;
        assert_s02(&hh, &c, &format!("Halted, byte {offset} non-zero"));
    }
    let listed: Vec<u8> = ["B-02", "B-03", "B-04", "B-05", "B-06", "R-02", "R-05"]
        .iter()
        .map(|id| state::halt_code(id))
        .collect();
    for value in 0..=255u8 {
        let mut c = hc.clone();
        c[hr + rekey_at("halt_id")] = value;
        if listed.contains(&value) {
            must(
                decode_state(&hh, &c),
                &format!("Halted, listed halt_id {value}"),
            );
        } else {
            assert_s02(&hh, &c, &format!("Halted, halt_id {value}"));
        }
    }
    // Every truncation, every trailing byte, every version but 3.
    for cut in 0..cold.len() {
        assert_s02(&hot, &cold[..cut], &format!("cold cut to {cut} bytes"));
    }
    for value in 0..=255u8 {
        let mut longer = cold.clone();
        longer.push(value);
        assert_s02(&hot, &longer, &format!("cold with a trailing {value}"));
        if value != COLD_VERSION {
            patch_cold(&|c| c[0] = value, &format!("cold version {value}"));
        }
    }
}

/// Unit `f0-cold-braid-parity` (Stage E review of PR #28; M5-WIRE: the
/// C1a record's own consistency rules, draft §5 "Role" and the §6 S-02
/// list). A phase must belong to the role's side of its epoch (the ek sender
/// of e is I when e is odd): every phase, for both roles, moved to an epoch
/// of the other parity is S-02, its queued key moved along so that only the
/// parity rule refuses it, while the same move by two epochs decodes. Halted
/// belongs to either side. The queued key and CONF must be the ones the
/// phase holds: a missing, extra or wrongly confirmed key is S-02, and CONF
/// outside AwaitEk too. The review's case: I in EkSending at an even epoch.
pub fn f0_cold_braid_parity() {
    for role in [Role::I, Role::R] {
        for braid in ALL_BRAID {
            let shape = Shape {
                role,
                braid,
                ..Shape::fullest()
            };
            let what = format!("{role:?}, {braid:?}");
            let (hot, cold) = enc(&state::state(&shape));
            must(decode_state(&hot, &cold), &what);
            let r = rekey_start(&cold);
            let at = |name: &str| r + rekey_at(name);
            let epoch = shape.braid_epoch();
            assert_eq!(
                u64::from_be_bytes(cold[at("epoch")..at("epoch") + 8].try_into().unwrap()),
                epoch,
                "{what}: layout: rekey epoch"
            );
            let moved = |to: u64| {
                let mut c = cold.clone();
                c[at("epoch")..at("epoch") + 8].copy_from_slice(&to.to_be_bytes());
                if let Some((qe, _)) = state::queue_of(braid, epoch) {
                    let q = qe + to - epoch;
                    c[at("queue_epoch")..at("queue_epoch") + 8].copy_from_slice(&q.to_be_bytes());
                }
                c
            };
            if let Phase::Halted(_) = braid {
                must(
                    decode_state(&hot, &moved(epoch + 1)),
                    &format!("{what} in epoch {}", epoch + 1),
                );
                continue;
            }
            assert_s02(
                &hot,
                &moved(epoch + 1),
                &format!("{what} in epoch {}", epoch + 1),
            );
            must(
                decode_state(&hot, &moved(epoch + 2)),
                &format!("{what} in epoch {}", epoch + 2),
            );
            // The queued key the phase holds, and nothing else.
            let queue = state::queue_of(braid, epoch);
            let mut c = cold.clone();
            match queue {
                Some((_, confirmed)) => {
                    c[at("queue_len")..at("queue_key") + 32].fill(0);
                    if braid == Phase::CtSending {
                        assert_s02(&hot, &c, &format!("{what} without its queued key"));
                    } else {
                        must(
                            decode_state(&hot, &c),
                            &format!("{what} with no queued key"),
                        );
                    }
                    let mut c = cold.clone();
                    c[at("queue_confirmed")] = u8::from(!confirmed);
                    assert_s02(
                        &hot,
                        &c,
                        &format!("{what}, queued key confirmed {}", !confirmed),
                    );
                }
                None => {
                    c[at("queue_len")] = 1;
                    c[at("queue_epoch")..at("queue_epoch") + 8]
                        .copy_from_slice(&(epoch - 1).to_be_bytes());
                    c[at("queue_confirmed")] = 1;
                    c[at("queue_key")..at("queue_key") + 32].copy_from_slice(&marker("extra"));
                    assert_s02(&hot, &c, &format!("{what} with a queued key"));
                }
            }
            let mut c = cold.clone();
            if braid == Phase::AwaitEk {
                c[at("conf_present")..at("conf") + 32].fill(0);
                must(decode_state(&hot, &c), &format!("{what} without CONF"));
            } else {
                c[at("conf_present")] = 1;
                c[at("conf")..at("conf") + 32].copy_from_slice(&marker("conf"));
                assert_s02(&hot, &c, &format!("{what} with CONF"));
            }
        }
    }
    // The review's case, spelled out for C1a: the ek sender's phase of I is
    // in odd epochs only.
    let shape = Shape {
        role: Role::I,
        braid: Phase::EkSending,
        ..Shape::fullest()
    };
    assert_eq!(shape.braid_epoch() % 2, 1, "I sends ek in odd epochs");
    let (hot, cold) = enc(&state::state(&shape));
    let r = rekey_start(&cold);
    let mut c = cold.clone();
    c[r + rekey_at("epoch")..r + rekey_at("epoch") + 8].copy_from_slice(&4u64.to_be_bytes());
    assert_s02(&hot, &c, "I, EkSending, epoch 4");
}

fn store_records(hot: &[u8], cold: &[u8]) -> (Rng, Store<MemMedium>) {
    let mut r = rng(9);
    let mut store = new_store(&mut r);
    store
        .create_session(0, fp(2), SessionStatus::Paired, hot, cold, &mut r)
        .unwrap();
    (r, store)
}

/// Unit `f0-cross-record-checks`.
pub fn f0_cross_record_checks() {
    let base = Shape::fullest();
    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        {
            // Hot sending epoch cs + 1 against cold cs, in Turn (no proposed
            // chain whose epoch could hide the check).
            let turn = Shape {
                ratchet: RatchetState::Turn,
                ..base
            };
            let mut s = state::state(&turn);
            let cs = turn.cs();
            s.hot.send = SendChain::restored(
                cs + 1,
                state::SEND_BLOCK,
                0,
                state::entries("send", 32),
                state::secret("send bk"),
                true,
                state::LEASE,
            );
            let (h, c) = enc(&s);
            ("hot sending epoch != cold cs", h, c)
        },
        {
            // A proposed chain (hot of Proposing) with the cold of Turn.
            let h = enc(&state::state(&base)).0;
            let c = enc(&state::state(&Shape {
                ratchet: RatchetState::Turn,
                ..base
            }))
            .1;
            ("proposed chain outside Proposing", h, c)
        },
        {
            let mut s = state::state(&base);
            s.hot.others[0].chain = state::recv_chain("retained", base.cs() - 2, 32);
            let (h, c) = enc(&s);
            ("receive chain below cs - 1", h, c)
        },
        {
            let mut s = state::state(&base);
            s.hot.others[1].chain = state::recv_chain("ahead", base.cs() + 2, 32);
            let (h, c) = enc(&s);
            ("receive chain above cs + 1", h, c)
        },
    ];
    let (hot, cold) = enc(&state::state(&base));
    let (_r, mut store) = store_records(&hot, &cold);
    must(
        load(&mut store, 0, MESHTASTIC),
        "the consistent records load",
    );
    for (what, h, c) in cases {
        let (_r, mut store) = store_records(&h, &c);
        let mutations = store.medium().mutations();
        match load(&mut store, 0, MESHTASTIC) {
            Err(e) => assert_eq!(e, S02, "{what}"),
            Ok(_) => panic!("{what}: loaded, expected Reject(S02)"),
        }
        assert_eq!(
            store.medium().mutations(),
            mutations,
            "{what}: load writes nothing"
        );
        assert_eq!(
            records(&store, 0),
            (h, c),
            "{what}: the store keeps both records"
        );
    }
}

/// The M2 version-1 hot layout (`m2_support::at`, plan 1.1): version,
/// sending chain (epoch, block, index, entered, lease, BK, count), receive
/// chain (epoch, b, BK, count), skipped count.
fn v1_hot() -> Vec<u8> {
    let mut out = vec![1u8];
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(0);
    out.push(0);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&marker("v1 send bk"));
    out.push(0);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&marker("v1 recv bk"));
    out.push(0);
    out.push(0);
    out
}

/// Unit `f0-v1-record-is-s02`.
pub fn f0_v1_record_is_s02() {
    let v1 = v1_hot();
    let (_, cold) = enc(&state::state(&Shape::fullest()));
    match decode_state(&v1, &cold) {
        Err(e) => assert_eq!(e, S02, "a version-1 hot record is S-02 (1.3)"),
        Ok(_) => panic!("a version-1 hot record decoded; version 2 refuses it (1.3)"),
    }
    match cairn_core::codec::decode_hot(&v1) {
        Err(e) => assert_eq!(e, S02, "decode_hot refuses version 1 (1.3)"),
        Ok(_) => panic!("decode_hot accepted a version-1 record"),
    }
}

/// Offsets of the M2 version-1 sending chain (`crates/cairn-core/tests/m2_support/mod.rs`,
/// module `at`), which version 2 keeps (plan 1.1).
mod at {
    pub const SEND_BLOCK: usize = 5;
    pub const SEND_INDEX: usize = 9;
    pub const SEND_ENTERED: usize = 10;
    pub const SEND_LEASE: usize = 11;
    pub const SEND_COUNT: usize = 47;
}

/// Unit `f0-hot-prefix-is-m2-layout`. R sends, I receives: a fresh I's first
/// send starts at (1, 0) under rule (d) (M3), R's stays at (0, 0). Rule (b)
/// may put RESYNC(1) before R's message (1, 0); every frame is delivered in
/// order, and the RESYNC changes no position of I (1 is b + 1).
pub fn f0_hot_prefix_is_m2_layout() {
    let mut p = legacy_pair(MESHTASTIC);
    let skip = [3u32, 5];
    for n in 0..40u32 {
        let body = format!("m{n}");
        let frames = message_frames(&must(
            send_msg(&mut p.r, &mut p.sr, body.as_bytes()),
            "send",
        ));
        if skip.contains(&n) {
            assert_eq!(frames.len(), 1, "a skipped send is a message in block 0");
        } else {
            forward(&frames, Some(body.as_bytes()), "on_frame", |f| {
                on_frame(&mut p.i, &mut p.si, f)
            });
        }
    }
    let (hot, _) = records(&p.sr, 0);
    assert_eq!(hot[0], HOT_VERSION, "version byte 3 (R7-C8)");
    assert_eq!(be32(&hot, at::SEND_BLOCK), 1, "block after 40 sends");
    assert_eq!(hot[at::SEND_INDEX], 8, "index after 40 sends");
    assert_eq!(hot[at::SEND_ENTERED], 1, "entered");
    assert_eq!(be32(&hot, at::SEND_LEASE), 2, "lease of block 1");
    assert_eq!(hot[at::SEND_COUNT], 24, "unused entries of block 1");
    // I's hot record ends with the skipped count and rows (epoch, counter, entry).
    let (rhot, _) = records(&p.si, 0);
    let row = record_bounds().skipped_row;
    let start = rhot.len() - 1 - skip.len() * row;
    assert_eq!(usize::from(rhot[start]), skip.len(), "skipped count");
    for (k, n) in skip.iter().enumerate() {
        let at = start + 1 + k * row;
        assert_eq!(be32(&rhot, at), 0, "skipped epoch");
        assert_eq!(be32(&rhot, at + 4), *n, "skipped counter");
        assert_eq!(
            &rhot[at + 8..at + row],
            &spec_entry("r2i", 0, *n as u8),
            "skipped entry"
        );
    }
}

/// The fullest hot length of plan 1.2, from the 1.1 layout and the spec readers.
fn fullest_hot_len() -> (usize, usize, usize) {
    let e = entry_len();
    let key = 32; // BK, RSK, chain keys: 32 bytes (1.1)
    let send_fixed = 4 + 4 + 1 + 1 + 4 + key + 1; // epoch, block, index, entered, lease, BK, count
    let resync = key + 4 + 1 + state::resync_frame_len() + 4 + 4 + 1 + 1 + 4;
    let n = entries_per_block();
    let send = send_fixed + n * e + resync;
    let proposed = 1 + 4 + key + key;
    let recv_fixed = 4 + 4 + key + 1;
    let recv_resync = key + 4 + 4;
    let recv = recv_fixed + n * (1 + e) + recv_resync;
    let other = 1 + recv_fixed + n * (1 + e) + recv_resync;
    // Counters, then the R7-C8 capability state.
    let counters = 1 + 2 + 2 + 2 + 2 + 2 + 1 + CAPS_HOT;
    let b = record_bounds();
    let skipped = 1 + b.skipped_rows * b.skipped_row;
    let total = 1 + send + proposed + recv + (1 + 2 * other) + counters + skipped;
    (total, send, recv + 1 + 2 * other)
}

/// Unit `f0-hot-bound-fullest`.
pub fn f0_hot_bound_fullest() {
    let (total, send, recv_terms) = fullest_hot_len();
    let b = record_bounds();
    let shape = Shape {
        two_ahead: true,
        ..Shape::fullest()
    };
    let (hot, _) = enc(&state::state(&shape));
    assert_eq!(
        hot.len(),
        total,
        "the fullest hot record has the length of 1.2"
    );
    assert_eq!(hot_bound(), total, "codec::hot_bound() is the 1.2 figure");
    assert!(
        total <= b.hot_total,
        "{total} within line 687's {}",
        b.hot_total
    );
    assert!(send <= b.send_chain, "sending-chain term {send}");
    assert!(
        recv_terms <= 3 * b.recv_chain + 102,
        "three receive-chain terms {recv_terms} (Q-8, N1)"
    );
}

/// The cold length of plan 1.2 for a rekey phase (M5-WIRE): the session
/// part as before, then the rekey present flag, its u16 length and the
/// draft §6 record (154 bytes and the phase's body).
fn cold_len(braid: Phase) -> usize {
    let key = 32;
    let fixed = 1 + 1 + 3 * key; // version, role, th, fp_I, fp_R
    let ratchet = 1 + 4 + key + (1 + key + 1) + (1 + key + key + 1);
    let queue = 1 + 2 * (8 + key + 1);
    let rekey = 1 + 2 + state::rekey_header_len() + state::body_len(braid);
    fixed + ratchet + queue + rekey
}

/// The fullest version-3 cold record (M5-WIRE): 98 (version, role, th,
/// fp_I, fp_R) + 137 (ratchet with peer and own secret) + 83 (two queued
/// keys) + 1 + 2 + 154 + 1,184 (rekey flag, length, draft §6 record holding
/// ek in EkReceived) = 1,659. Version 2's fullest (Ct1Received) was about
/// 6.4 KB.
const FULLEST_COLD_V3: usize = 1_659;

/// Unit `f0-cold-bound-fullest` (M5-WIRE: the version-3 record).
pub fn f0_cold_bound_fullest() {
    let b = record_bounds();
    let cold_terms: usize = b.cold_terms.iter().sum();
    let mut largest = 0;
    for role in [Role::I, Role::R] {
        for braid in ALL_BRAID {
            let shape = Shape {
                role,
                braid,
                ..Shape::fullest()
            };
            let (_, cold) = enc(&state::state(&shape));
            assert_eq!(
                cold.len(),
                cold_len(braid),
                "{role:?} {braid:?}: length of 1.2"
            );
            assert!(
                cold.len() <= cold_terms,
                "{role:?} {braid:?} within line 687's terms"
            );
            largest = largest.max(cold.len());
        }
    }
    assert_eq!(
        largest,
        cold_len(Phase::EkReceived),
        "the ek receiver holding ek is the largest"
    );
    assert_eq!(
        largest, FULLEST_COLD_V3,
        "the fullest version-3 cold record"
    );
    assert!(largest <= b.cold_about, "within line 687's about 7.3 KB");
}

/// Unit `f0-cold-written-only-on-change`.
pub fn f0_cold_written_only_on_change() {
    let mut p = legacy_pair(MESHTASTIC);
    let (from_i, from_r) = (p.si.medium().op_log().len(), p.sr.medium().op_log().len());
    for n in 0..100u32 {
        let body = format!("i{n}");
        deliver(
            (&mut p.i, &mut p.si),
            (&mut p.r, &mut p.sr),
            body.as_bytes(),
        );
        let body = format!("r{n}");
        deliver(
            (&mut p.r, &mut p.sr),
            (&mut p.i, &mut p.si),
            body.as_bytes(),
        );
    }
    for (what, store, from) in [("I", &p.si, from_i), ("R", &p.sr, from_r)] {
        let cold_writes = store.medium().op_log()[from..]
            .iter()
            .filter(
                |op| matches!(op, MemOp::WriteRecord { record_id, .. } if *record_id == cold_id(0)),
            )
            .count();
        assert_eq!(
            cold_writes, 0,
            "{what}: no cold-record program after creation"
        );
    }
}

fn decoded(store: &St) -> SessionState {
    let (hot, cold) = records(store, 0);
    must(decode_state(&hot, &cold), "decode_state")
}

/// `A(1)` of draft §4: `Update((0^32, 0^32), 1, B_init)`, HKDF-SHA-256 with
/// salt 0^32 and info `PI ‖ ":auth-update" ‖ u64(1)`, 64 bytes (root, mac).
/// `PI` is read from the draft's §2 table.
fn a1_of(b_init: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let pi = state::C1A
        .lines()
        .find(|l| l.starts_with("| `PI` |"))
        .and_then(|l| l.split('`').nth(3))
        .expect("draft: PI");
    let mut info = pi.as_bytes().to_vec();
    info.extend_from_slice(b":auth-update");
    info.extend_from_slice(&1u64.to_be_bytes());
    let mut okm = [0u8; 64];
    hkdf_sha256(&[0; 32], b_init, &info, &mut okm).unwrap();
    (okm[..32].try_into().unwrap(), okm[32..].try_into().unwrap())
}

/// Unit `f0-establish-full-writes-every-section` (M5-WIRE: the version-3
/// record; draft §6 "Initial state": I in Idle(1), R in AwaitEk(1), each
/// with `A(1)`).
pub fn f0_establish_full_writes_every_section() {
    let p = full_pair();
    let (_, x0_public) = x0();
    let (root, mac) = a1_of(&B_INIT);
    let i = decoded(&p.si);
    let ri = i.cold.ratchet.as_ref().expect("I has a ratchet");
    assert_eq!(
        (ri.state, ri.cs),
        (RatchetState::Turn, 0),
        "I: Turn at c = 0"
    );
    assert_eq!(ri.peer_x, Some(x0_public), "I: peer_x = X_0");
    assert!(i.cold.queue.is_empty(), "I: empty queue");
    let r = decoded(&p.sr);
    let rr = r.cold.ratchet.as_ref().expect("R has a ratchet");
    assert_eq!(
        (rr.state, rr.cs),
        (RatchetState::Wait, 0),
        "R: Wait at c = 0"
    );
    let own = rr.own.as_ref().expect("R holds x_0");
    assert_eq!(own.public, x0_public, "R: its own X_0");
    assert_eq!(own.x.expose(), x0().0.expose(), "R: its own x_0");
    assert!(r.cold.queue.is_empty(), "R: empty queue");
    for (what, st, role, phase, code) in [
        ("I", &i, Role::I, Phase::Idle, 0x00u8),
        ("R", &r, Role::R, Phase::AwaitEk, 0x01),
    ] {
        let b = st
            .cold
            .braid
            .as_ref()
            .unwrap_or_else(|| panic!("{what} has the rekey record"));
        assert_eq!((b.role(), b.phase(), b.epoch()), (role, phase, 1), "{what}");
        assert_eq!(b.queued(), None, "{what}: no queued key");
        let rec = b.encode();
        let field = |name: &str| {
            let at = rekey_at(name);
            rec[at..at + state::rekey_len(name)].to_vec()
        };
        assert_eq!(rec.len(), state::rekey_header_len(), "{what}: no body");
        assert_eq!(field("version"), [0x01], "{what}: version");
        assert_eq!(field("role"), [code], "{what}: role");
        assert_eq!(field("epoch"), 1u64.to_be_bytes(), "{what}: e = 1");
        assert_eq!(field("phase"), [state::phase_code(phase)], "{what}: phase");
        assert_eq!(field("halt_id"), [0], "{what}: halt_id");
        assert_eq!(field("auth_root"), root, "{what}: A(1).root from B_init");
        assert_eq!(field("auth_mac"), mac, "{what}: A(1).mac from B_init");
        for name in [
            "queue_len",
            "queue_epoch",
            "queue_confirmed",
            "queue_key",
            "conf_present",
            "conf",
            "allowance_used",
            "emit_index",
        ] {
            assert!(field(name).iter().all(|&x| x == 0), "{what}: {name} zero");
        }
        let (_, cold) = records(if role == Role::I { &p.si } else { &p.sr }, 0);
        assert_eq!(
            cold[rekey_start_plain(&cold)..],
            rec[..],
            "{what}: stored as encoded"
        );
    }
    assert_eq!(p.i.view().ratchet, Some(RatchetState::Turn));
    assert_eq!(p.i.view().braid, Some((Phase::Idle, 1)));
    assert_eq!(p.r.view().braid, Some((Phase::AwaitEk, 1)));
}

/// The rekey record of a stored cold record with an empty queue: the last
/// `len` bytes after the present flag and the u16 length.
fn rekey_start_plain(cold: &[u8]) -> usize {
    let len = state::rekey_header_len();
    let start = cold.len() - len;
    assert_eq!(cold[start - 3], 1, "layout: rekey present flag");
    assert_eq!(
        usize::from(u16::from_be_bytes([cold[start - 2], cold[start - 1]])),
        len,
        "layout: rekey length"
    );
    start
}

/// Unit `f0-b-init-not-stored`.
pub fn f0_b_init_not_stored() {
    let p = full_pair();
    for (what, store) in [("I", &p.si), ("R", &p.sr)] {
        let (hot, cold) = records(store, 0);
        assert!(!hot.is_empty() && !cold.is_empty());
        assert!(!contains(&hot, &B_INIT), "{what}: B_init in the hot record");
        assert!(
            !contains(&cold, &B_INIT),
            "{what}: B_init in the cold record"
        );
    }
}

/// Unit `f0-load-round-trip`.
pub fn f0_load_round_trip() {
    let mut p = full_pair();
    for (what, session, store) in [("I", p.i, p.si), ("R", p.r, p.sr)] {
        let view = session.view();
        let before = encoded(&session);
        assert_eq!(
            before,
            records(&store, 0),
            "{what}: RAM equals store after creation"
        );
        drop(session);
        let mut store = reboot(store, &mut p.rng);
        let (loaded, released) = must(load(&mut store, 0, MESHTASTIC), "load");
        assert_eq!(
            encoded(&loaded),
            records(&store, 0),
            "{what}: encode_state equals the records"
        );
        assert_eq!(
            encoded(&loaded),
            before,
            "{what}: the same state after the reboot"
        );
        assert_eq!(loaded.view(), view, "{what}: the same view");
        assert!(
            released.frames.is_empty(),
            "{what}: load seals nothing (B4)"
        );
        assert!(
            released.deliver.is_none() && released.notices.is_empty(),
            "{what}: {released:?}"
        );
    }
}

fn seed_k(role: Role, k: u8) -> SessionSeed {
    SessionSeed {
        s0: SecretBytes::new([0x30 + k; 32]),
        ..seed(role)
    }
}

struct Node3 {
    rng: Rng,
    a: Store<Faulty>,
    b: St,
    bs: Vec<Session>,
}

/// Node A holds sessions 0, 1, 2; node B holds their peers at the same indexes.
fn node3() -> Node3 {
    let mut r = rng(5);
    let mut a = Store::format_keeping(Faulty::new(MemMedium::new(8, 16)), &mut r).unwrap();
    let mut b = new_store(&mut r);
    let mut bs = Vec::new();
    for k in 0..3u8 {
        Session::establish(
            &mut a,
            k,
            fp(20 + k),
            seed_k(Role::I, k),
            MESHTASTIC,
            &mut r,
        )
        .unwrap();
        bs.push(
            Session::establish(
                &mut b,
                k,
                fp(10 + k),
                seed_k(Role::R, k),
                MESHTASTIC,
                &mut r,
            )
            .unwrap(),
        );
    }
    Node3 { rng: r, a, b, bs }
}

fn reboot_a(a: Store<Faulty>, r: &mut Rng, edit: impl FnOnce(&mut Faulty)) -> Store<Faulty> {
    let mut medium = a.into_medium();
    medium.inner = medium.inner.reboot();
    medium.io_on_record = None;
    edit(&mut medium);
    Store::boot(medium, r).unwrap().0
}

fn writes_for(ops: &[MemOp], ids: &[u16]) -> usize {
    ops.iter()
        .filter(|op| match op {
            MemOp::WriteRecord { record_id, .. } | MemOp::DestroyRecord { record_id, .. } => {
                ids.contains(record_id)
            }
            MemOp::WriteKeySlot { bytes, .. } => {
                decode_slot(bytes).is_some_and(|slot| ids.contains(&slot.record_id))
            }
            _ => false,
        })
        .count()
}

/// Unit `f0-load-out-of-service-session-is-refused-alone`.
pub fn f0_load_out_of_service_session_is_refused_alone() {
    enum Fault {
        BootCommit,
        LaterVersion,
        Lost,
        ReadError,
    }
    for fault in [
        Fault::BootCommit,
        Fault::LaterVersion,
        Fault::Lost,
        Fault::ReadError,
    ] {
        let mut n = node3();
        let (hot1, cold1) = records(&n.a, 1);
        let originals: Vec<(cairn_store::RecordSlot, Vec<u8>)> =
            [cairn_store::RecordSlot::A, cairn_store::RecordSlot::B]
                .into_iter()
                .filter_map(|slot| {
                    cairn_store::Medium::read_record(&n.a.medium().inner, hot_id(1), slot)
                        .unwrap()
                        .map(|bytes| (slot, bytes))
                })
                .collect();
        let (expect, what) = match fault {
            Fault::BootCommit => (StoreError::BootCommit, "failed boot commit (S-04, R7-38)"),
            Fault::LaterVersion => (StoreError::Unavailable, "later record version (R7-20)"),
            Fault::Lost => (StoreError::Lost, "lost record (S-01)"),
            Fault::ReadError => (
                StoreError::Medium(cairn_store::MediumError::Io),
                "unreadable record (R7-22 (ii))",
            ),
        };
        // The landed store fails a boot commit with S-04 only for a medium
        // error that is not a power loss (store_api.md); `fail_at` is a power
        // loss, so the fault is an `Io` on session 1's record write.
        let mut a = reboot_a(n.a, &mut n.rng, |m| match fault {
            Fault::BootCommit => m.io_on_record = Some(hot_id(1)),
            // A record a later build wrote: sealed at the next version under
            // the record's key, not an edited byte (which the AEAD refuses: S-01).
            Fault::LaterVersion => reseal_at_later_version(&mut m.inner, hot_id(1)),
            Fault::Lost => edit_record_slots(&mut m.inner, hot_id(1), |b| {
                let last = b.len() - 1;
                b[last] ^= 0x01;
            }),
            Fault::ReadError => {}
        });
        if let Fault::ReadError = fault {
            a.medium_mut()
                .inner
                .fail_reads(ReadFault::Record(hot_id(1)));
        }
        let mark = a.medium().inner.op_log().len();
        match Session::load::<_, Seq>(&mut a, 1, MESHTASTIC, false, &mut NoAuditSink, None) {
            Err(e) => assert_eq!(e, CoreError::Store(expect), "{what}"),
            Ok(_) => panic!("{what}: session 1 loaded"),
        }
        let mut s0 = must(
            Session::load::<_, Seq>(&mut a, 0, MESHTASTIC, false, &mut NoAuditSink, None),
            what,
        )
        .0;
        let mut s2 = must(
            Session::load::<_, Seq>(&mut a, 2, MESHTASTIC, false, &mut NoAuditSink, None),
            what,
        )
        .0;
        // Session 0 on A is I: its first send may carry the rule (d) hello
        // first (M3); every frame reaches `bs[0]` in order.
        let frames = message_frames(&must(
            s0.send_message::<_, Seq>(&mut a, b"to b0", 0, &mut NoAuditSink, None),
            what,
        ));
        forward(&frames, Some(&b"to b0"[..]), what, |f| {
            on_frame(&mut n.bs[0], &mut n.b, f)
        });
        let frames = message_frames(&must(send_msg(&mut n.bs[2], &mut n.b, b"to a2"), what));
        forward(&frames, Some(&b"to a2"[..]), what, |f| {
            s2.on_frame::<_, Seq>(&mut a, f, 0, &mut NoAuditSink, None)
        });
        assert_eq!(
            writes_for(&a.medium().inner.op_log()[mark..], &[hot_id(1), cold_id(1)]),
            0,
            "{what}: nothing written for session 1"
        );
        drop((s0, s2));
        let mut a = reboot_a(a, &mut n.rng, |m| {
            for (slot, bytes) in &originals {
                cairn_store::Medium::write_record(&mut m.inner, hot_id(1), *slot, bytes).unwrap();
            }
        });
        let (s1, _) = must(
            Session::load::<_, Seq>(&mut a, 1, MESHTASTIC, false, &mut NoAuditSink, None),
            "session 1 after the fault is removed",
        );
        assert_eq!(
            encoded(&s1),
            (hot1.clone(), cold1.clone()),
            "{what}: session 1 unchanged"
        );
    }
}

/// Unit `f0-decode-state-never-panics` (N22).
pub fn f0_decode_state_never_panics() {
    let (hot, cold) = enc(&state::state(&Shape::fullest()));
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let check = |h: &[u8], c: &[u8], what: &str| {
        let outcome = std::panic::catch_unwind(|| {
            let _ = cairn_core::codec::decode_hot(h);
            let _ = cairn_core::codec::decode_cold(c);
            decode_state(h, c).map(|st| must(encode_state(&st), "re-encode"))
        });
        match outcome {
            Err(_) => panic!("{what}: a decoder panicked"),
            Ok(Ok((h2, c2))) => {
                assert_eq!(
                    (&h2[..], &c2[..]),
                    (h, c),
                    "{what}: Ok only for records that re-encode"
                )
            }
            Ok(Err(_)) => {}
        }
    };
    for n in 0..100_000u32 {
        let len = (next() % 64) as usize + if n % 2 == 0 { 0 } else { hot.len() - 32 };
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        check(&bytes, &cold, "random hot");
        check(&hot, &bytes, "random cold");
    }
    for n in 0..100_000u32 {
        let (mut h, mut c) = (hot.clone(), cold.clone());
        let target = if n % 2 == 0 { &mut h } else { &mut c };
        match next() % 3 {
            0 => {
                let at = (next() as usize) % target.len();
                target[at] = next() as u8;
            }
            1 => {
                let cut = (next() as usize) % target.len();
                target.truncate(cut);
            }
            _ => {
                let extra = (next() % 8) as usize + 1;
                target.extend((0..extra).map(|_| next() as u8));
            }
        }
        check(&h, &c, "mutated record");
    }
}
