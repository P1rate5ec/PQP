//! Hand-built `SessionState` values for the codec units (plan 2026-11-21,
//! 1.1, 1.2, 1.3, 1.6.4). Every secret is a distinct marker (a SHA-256 of a
//! name), so a test can find a field in an encoded record by searching for
//! its marker and then reach its neighbours through the field order of 1.1.
//!
//! Oracle assumption (recorded in progress.md): `codec::encode_state` is
//! total over the types, i.e. it encodes whatever the types hold; strictness
//! is the decoder's (1.3). Units that need an impossible state build it with
//! the types and encode it; units that need an impossible byte patch it.
#![allow(dead_code)]

use cairn_conformance::spec;
use cairn_core::braid::BraidHot;
use cairn_core::chain::{RecvChain, SendChain};
use cairn_core::ratchet::{AbsorbQueue, OwnSecret, RatchetCold, RatchetState};
use cairn_core::rekey::{Fail, Phase, Rekey};
use cairn_core::resync::{LastResync, RecvResync, SendResync, RESYNC_FRAME_LEN};
use cairn_core::session::{
    ChainRole, ColdState, HotState, OtherRecvChain, ProposedChain, SessionCounters, SessionState,
};
use cairn_core::{Entry, Role, Skipped};
use cairn_primitives::hash::sha256;
use cairn_primitives::SecretBytes;

/// A 32-byte marker that occurs nowhere else.
pub fn marker(name: &str) -> [u8; 32] {
    sha256(&[b"f0 marker ", name.as_bytes()])
}

/// `len` marker bytes (a chain of markers).
pub fn marker_bytes(name: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut n = 0u32;
    while out.len() < len {
        out.extend_from_slice(&marker(&format!("{name}/{n}")));
        n += 1;
    }
    out.truncate(len);
    out
}

pub fn entry(name: &str) -> Entry {
    let bytes: [u8; 48] = marker_bytes(name, 48).try_into().unwrap();
    Entry::from_bytes(&bytes, false)
}

pub fn secret(name: &str) -> SecretBytes<32> {
    SecretBytes::new(marker(name))
}

/// The shape of a hand-built state.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    pub role: Role,
    pub ratchet: RatchetState,
    /// The C1a rekey phase of the cold record (M5-WIRE; the field keeps the
    /// name `braid`, as `ColdState::braid` does).
    pub braid: Phase,
    /// Two ahead chains (the fullest hot case of 1.2) instead of retained + ahead.
    pub two_ahead: bool,
}

impl Shape {
    pub fn fullest() -> Self {
        Shape {
            role: Role::I,
            ratchet: RatchetState::Proposing,
            // The longest body of draft §6 (ek, 1,184 bytes), with a queued key.
            braid: Phase::EkReceived,
            two_ahead: false,
        }
    }

    /// `cs` consistent with the turn rule of line 701 (I holds the turn when c is even).
    pub fn cs(&self) -> u32 {
        let even_for_turn = matches!(self.ratchet, RatchetState::Turn | RatchetState::Proposing);
        match (self.role, even_for_turn) {
            (Role::I, true) | (Role::R, false) => 2,
            _ => 3,
        }
    }

    /// The rekey epoch: the ek sender of e is I when e is odd (draft §5
    /// "Role"). Epochs 3 and 4, so that every phase can hold the queued key
    /// of e - 1 (draft §6); Halted is either side's, epoch 3.
    pub fn braid_epoch(&self) -> u64 {
        if matches!(self.braid, Phase::Halted(_)) {
            return 3;
        }
        if is_sender_phase(self.braid) == (self.role == Role::I) {
            3
        } else {
            4
        }
    }
}

/// M5-WIRE, lead's ruling of 2026-11-30 (`decisions.md`): the cold record is
/// version 3 and holds the C1a rekey record of the draft
/// `docs/spec-drafts/v0.4/pq-rekey-c1a.md` (SHA-256
/// `726d273bd09fdc3a87ff93026d6f3b9256d3c6c4475ba2bd4b9cb03ac7850062`).
/// Its layout and codes are read from that text, never typed.
pub const C1A: &str = include_str!("../../../docs/spec-drafts/v0.4/pq-rekey-c1a.md");

/// The lines of the draft from the one starting with `start` to the next
/// heading of any level.
fn section(start: &str) -> Vec<&'static str> {
    let mut lines = C1A.lines().skip_while(|l| !l.starts_with(start));
    let first = lines
        .next()
        .unwrap_or_else(|| panic!("draft: no {start:?}"));
    let mut out = vec![first];
    out.extend(lines.take_while(|l| !l.starts_with('#')));
    out
}

fn cells(line: &str) -> Vec<&str> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(str::trim)
        .collect()
}

fn hex_code(cell: &str) -> u8 {
    u8::from_str_radix(cell.trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("draft: code {cell:?}"))
}

/// Draft §6 "Phases": the code of each phase.
pub fn phase_code(phase: Phase) -> u8 {
    let name = match phase {
        Phase::Idle => "Idle(e)",
        Phase::EkSending => "EkSending(e)",
        Phase::CtReceiving => "CtReceiving(e)",
        Phase::AwaitEk => "AwaitEk(e)",
        Phase::EkReceived => "EkReceived(e)",
        Phase::CtSending => "CtSending(e)",
        Phase::Halted(_) => "Halted",
    };
    section("#### Phases")
        .iter()
        .map(|l| cells(l))
        .find(|c| c.len() > 2 && c[1] == name)
        .map(|c| hex_code(c[0]))
        .unwrap_or_else(|| panic!("draft §6: no phase {name}"))
}

/// Draft §10: the code of a halting row (`B-02` and so on).
pub fn halt_code(id: &str) -> u8 {
    section("## 10. Failure behaviour")
        .iter()
        .map(|l| cells(l))
        .find(|c| c.len() > 2 && c[0] == id)
        .map(|c| hex_code(c[1]))
        .unwrap_or_else(|| panic!("draft §10: no row {id}"))
}

/// Draft §6 "Frame: rekey cold record": each field and its byte count, in
/// order, without the variable body; and the stated total.
pub fn rekey_fields() -> (Vec<(String, usize)>, usize) {
    let lines = section("#### Frame: rekey cold record");
    let mut fields = Vec::new();
    for c in lines.iter().map(|l| cells(l)) {
        if c.len() == 3 {
            if let Ok(n) = c[1].parse::<usize>() {
                if c[0] != "body" {
                    fields.push((c[0].to_string(), n));
                }
            }
        }
    }
    let total = lines
        .iter()
        .find_map(|l| l.strip_prefix("Total: "))
        .and_then(|t| t.trim().parse().ok())
        .expect("draft §6: Total");
    (fields, total)
}

/// The offset of a field of the rekey record (draft §6).
pub fn rekey_at(name: &str) -> usize {
    let (fields, _) = rekey_fields();
    let mut at = 0;
    for (field, n) in fields {
        if field == name {
            return at;
        }
        at += n;
    }
    panic!("draft §6: no field {name}")
}

/// The length of a field of the rekey record (draft §6).
pub fn rekey_len(name: &str) -> usize {
    rekey_fields()
        .0
        .into_iter()
        .find(|(f, _)| f == name)
        .unwrap_or_else(|| panic!("draft §6: no field {name}"))
        .1
}

/// Draft §6, the stated total of the fixed part (154).
pub fn rekey_header_len() -> usize {
    let (fields, total) = rekey_fields();
    assert_eq!(
        fields.iter().map(|(_, n)| n).sum::<usize>(),
        total,
        "draft §6: the fields add up to the stated total"
    );
    total
}

/// The number in `text` right after `after` and before `before`.
fn number_between(text: &str, after: &str, before: &str) -> usize {
    let from = text
        .find(after)
        .unwrap_or_else(|| panic!("draft §6 body: no {after:?}"))
        + after.len();
    let rest = &text[from..];
    rest[..rest.find(before).expect("draft §6 body: end")]
        .parse()
        .unwrap_or_else(|_| panic!("draft §6 body: number after {after:?}"))
}

/// Draft §6, the body row: the body length of each phase.
pub fn body_len(phase: Phase) -> usize {
    let row = section("#### Frame: rekey cold record")
        .into_iter()
        .find(|l| cells(l).first() == Some(&"body"))
        .expect("draft §6: body row");
    match phase {
        Phase::EkSending | Phase::CtReceiving => number_between(row, "the ", "-byte seed"),
        Phase::EkReceived => number_between(row, "EkReceived: ek (", ")"),
        Phase::CtSending => number_between(row, "CtSending: the CT object (", ")"),
        _ => 0,
    }
}

/// Every phase of draft §6; Halted with the first halting row, B-02.
pub const ALL_BRAID: [Phase; 7] = [
    Phase::Idle,
    Phase::EkSending,
    Phase::CtReceiving,
    Phase::AwaitEk,
    Phase::EkReceived,
    Phase::CtSending,
    Phase::Halted(Fail::B02),
];

/// The ek sender's phases (draft §6 "Role for e").
pub fn is_sender_phase(phase: Phase) -> bool {
    matches!(phase, Phase::Idle | Phase::EkSending | Phase::CtReceiving)
}

/// The queued key a consistent record of `phase` holds at epoch `e` (draft
/// §6, the S-02 list): none in EkSending and CtReceiving, (e, unconfirmed)
/// in CtSending, (e - 1, confirmed) in the others, nothing in Halted.
pub fn queue_of(phase: Phase, e: u64) -> Option<(u64, bool)> {
    match phase {
        Phase::EkSending | Phase::CtReceiving | Phase::Halted(_) => None,
        Phase::CtSending => Some((e, false)),
        _ => Some((e - 1, true)),
    }
}

/// `allowance_used` and `emit_index` of the hand-built records.
pub const ALLOWANCE_USED: u16 = 7;
pub const EMIT_INDEX: u8 = 5;

/// The bytes of the draft §6 rekey cold record of `shape`, field by field,
/// every secret a marker: A as "auth root" and "auth mac", the queued key
/// "rekey queued", CONF "rekey conf", the body "rekey body".
pub fn rekey_record(shape: &Shape) -> Vec<u8> {
    let e = shape.braid_epoch();
    let mut out = vec![0u8; rekey_header_len()];
    let put = |out: &mut Vec<u8>, name: &str, bytes: &[u8]| {
        let at = rekey_at(name);
        assert_eq!(bytes.len(), rekey_len(name), "draft §6: {name}");
        out[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(&mut out, "version", &[0x01]);
    put(
        &mut out,
        "role",
        &[match shape.role {
            Role::I => 0x00,
            Role::R => 0x01,
        }],
    );
    put(&mut out, "epoch", &e.to_be_bytes());
    put(&mut out, "phase", &[phase_code(shape.braid)]);
    if let Phase::Halted(_) = shape.braid {
        put(&mut out, "halt_id", &[halt_code("B-02")]);
        return out;
    }
    put(&mut out, "auth_root", &marker("auth root"));
    put(&mut out, "auth_mac", &marker("auth mac"));
    if let Some((qe, confirmed)) = queue_of(shape.braid, e) {
        put(&mut out, "queue_len", &[0x01]);
        put(&mut out, "queue_epoch", &qe.to_be_bytes());
        put(&mut out, "queue_confirmed", &[u8::from(confirmed)]);
        put(&mut out, "queue_key", &marker("rekey queued"));
    }
    if shape.braid == Phase::AwaitEk {
        put(&mut out, "conf_present", &[0x01]);
        put(&mut out, "conf", &marker("rekey conf"));
    }
    put(&mut out, "allowance_used", &ALLOWANCE_USED.to_be_bytes());
    put(&mut out, "emit_index", &[EMIT_INDEX]);
    out.extend_from_slice(&marker_bytes("rekey body", body_len(shape.braid)));
    out
}

/// Block, entries and positions of the hand-built chains (arbitrary values
/// inside the 1.3 rules: a ≠ 0 with F present and send_lease >= a + 1, k <= r).
pub const SEND_BLOCK: u32 = 5;
pub const ANNOUNCED: u32 = 5;
pub const LEASE: u32 = 6;
pub const ACKED: u32 = 4;
pub const RECV_B: u32 = 7;
pub const OPENED: u32 = 9;
pub const KEPT: u32 = 8;
pub const CADENCE_A: u16 = 17;
pub const RETENTION: u16 = 13;
pub const BRAID_HOT: BraidHot = BraidHot {
    user_frames: 150,
    allowance_used: 5,
    refill_user_frames: 3,
    emit_index: 7,
};

pub fn entries(name: &str, n: usize) -> Vec<Entry> {
    (0..n).map(|i| entry(&format!("{name}/{i}"))).collect()
}

pub fn recv_chain(name: &str, epoch: u32, rows: usize) -> RecvChain {
    let index: Vec<u8> = (0..u8::try_from(rows).unwrap()).collect();
    RecvChain::restored(
        epoch,
        RECV_B,
        entries(name, rows),
        index,
        secret(&format!("{name} bk")),
    )
    .unwrap()
}

pub fn last_resync(cs: u32) -> LastResync {
    LastResync {
        frame: marker_bytes("F", RESYNC_FRAME_LEN).try_into().unwrap(),
        ack_epoch: cs,
        ack_block: 3,
        capped: true,
    }
}

/// Every hot field present and non-zero (unit f0-hot-v2-round-trip).
pub fn hot(shape: &Shape) -> HotState {
    let cs = shape.cs();
    let mut skipped = Skipped::new();
    for n in 0..64u32 {
        let epoch = if n % 2 == 0 { cs } else { cs - 1 };
        skipped.push(epoch, n, entry(&format!("skipped/{n}")));
    }
    let others = if shape.two_ahead {
        vec![
            OtherRecvChain {
                role: ChainRole::Ahead,
                chain: recv_chain("ahead a", cs + 1, 32),
                resync: Some((RecvResync { opened: 3, kept: 2 }, secret("ahead a rsk"))),
            },
            OtherRecvChain {
                role: ChainRole::Ahead,
                chain: recv_chain("ahead b", cs + 1, 32),
                resync: Some((RecvResync { opened: 3, kept: 2 }, secret("ahead b rsk"))),
            },
        ]
    } else {
        vec![
            OtherRecvChain {
                role: ChainRole::Retained,
                chain: recv_chain("retained", cs - 1, 32),
                resync: None,
            },
            OtherRecvChain {
                role: ChainRole::Ahead,
                chain: recv_chain("ahead", cs + 1, 32),
                resync: Some((RecvResync { opened: 3, kept: 2 }, secret("ahead rsk"))),
            },
        ]
    };
    HotState {
        send: SendChain::restored(
            cs,
            SEND_BLOCK,
            0,
            entries("send", 32),
            secret("send bk"),
            true,
            LEASE,
        ),
        send_resync: SendResync {
            announced: ANNOUNCED,
            last: Some(last_resync(cs)),
            sealed_since: true,
            acked: ACKED,
        },
        send_rsk: secret("send rsk"),
        proposed: (shape.ratchet == RatchetState::Proposing).then(|| ProposedChain {
            epoch: cs + 1,
            chain_key: secret("proposed ck"),
            rsk: secret("proposed rsk"),
        }),
        recv: recv_chain("recv", cs, 32),
        recv_resync: RecvResync {
            opened: OPENED,
            kept: KEPT,
        },
        recv_rsk: secret("recv rsk"),
        others,
        counters: SessionCounters {
            halted: true,
            cadence_a: CADENCE_A,
            retention: RETENTION,
            braid: BRAID_HOT,
            // R7-C8: the capability state (28 hot bytes) of a fresh full
            // session, own generation 1 (C8O-20: an impossible capability
            // state, such as own generation 0, does not decode). The oracle
            // does not pin the field's own members: it takes the value from
            // the stored record of a session `establish_full` made.
            caps: fresh_counters().caps,
        },
        skipped,
    }
}

/// The counters of a fresh full session (`establish_full`, plan 1.6.4),
/// decoded from its own encoding: their capability state is what a fresh
/// full session stores (draft `docs/spec-drafts/v0.4/capabilities.md`
/// §7.8.7: own generation 1, peer generation 0, `acked` 0). `c8`'s unit
/// `c8-impossible-capability-state-does-not-decode` pins those bytes.
pub fn fresh_counters() -> SessionCounters {
    let pair = crate::support::full_pair();
    let (hot, cold) = crate::support::encoded(&pair.i);
    crate::support::must(
        cairn_core::codec::decode_state(&hot, &cold),
        "decode_state of a fresh full session",
    )
    .hot
    .counters
}

pub fn ratchet(shape: &Shape) -> RatchetCold {
    let own = |name: &str| OwnSecret {
        x: secret(name),
        public: marker(&format!("{name} public")),
        absorb: true,
    };
    RatchetCold {
        state: shape.ratchet,
        cs: shape.cs(),
        rk: secret("rk"),
        peer_x: Some(marker("peer x")),
        peer_absorb: true,
        own: (shape.ratchet != RatchetState::Turn).then(|| own("own x")),
    }
}

pub fn queue_of_two() -> AbsorbQueue {
    let mut queue = AbsorbQueue::new();
    queue.push(3, secret("queued 1"), true).unwrap();
    queue.push(4, secret("queued 2"), false).unwrap();
    queue
}

pub fn cold(shape: &Shape) -> ColdState {
    ColdState {
        role: shape.role,
        th: marker("th"),
        fp_i: marker("fp i"),
        fp_r: marker("fp r"),
        ratchet: Some(ratchet(shape)),
        queue: queue_of_two(),
        braid: Some(
            Rekey::decode(&rekey_record(shape))
                .unwrap_or_else(|e| panic!("{shape:?}: the draft §6 record decodes: {e:?}")),
        ),
    }
}

pub fn state(shape: &Shape) -> SessionState {
    SessionState {
        hot: hot(shape),
        cold: cold(shape),
    }
}

/// Bytes of the §7.1 RESYNC frame as the tables give it.
pub fn resync_frame_len() -> usize {
    spec::frame_total("message") + spec::frame_total("RESYNC plaintext")
}
