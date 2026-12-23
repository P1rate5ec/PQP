//! Application messages and capability statements of full sessions
//! (proposed ruling R7-C8, `stages/00_design/output/u5_capabilities_design.md`;
//! draft text `docs/spec-drafts/v0.4/capabilities.md`, §7.8).
//!
//! Every number here is copied from the draft, which copies it from the
//! frozen `docs/spec/cairn-wire-v0.3.md` (SHA-256
//! `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`) and
//! cites the line. The draft file's SHA-256 when this was written:
//! `939e1cc6f3d3f3ff779ad26025988f9d24f4820e21d51b3d4211273d0fa03547`.
//!
//! This module is pure: the codec of a statement, the limits a sender obeys,
//! and the judgement of a received statement (§7.8.5 "Accepting"). The
//! session applies what it decides, inside its receipt commit.

use crate::frame::FRAME_OVERHEAD;
use crate::profile::Profile;

/// Draft "Application types": a user message.
pub const APP_USER: u8 = 0x00;
/// Draft "Application types": a capability statement.
pub const APP_CAPS: u8 = 0x01;
/// Internet-slice draft §1.1 (`docs/spec-drafts/v0.4/internet-slice.md`,
/// table "Value 0x02, mailbox control"): a mailbox control message. A
/// proposal of that draft (P8), not part of the C8 draft.
pub const APP_MAILBOX: u8 = 0x02;
/// Contacts draft §17.1 (`docs/spec-drafts/v0.4/contacts.md`, table "Frame and
/// application types", and its change to §7.8.1): an introduction, acted on by
/// the contacts layer and never delivered to the user. AI-written draft, no
/// human review.
pub const APP_INTRODUCTION: u8 = 0x03;
/// Contacts draft §17.1, same table: a group sender key distribution.
pub const APP_GROUP_KEY: u8 = 0x04;
/// Internet-slice draft §1.2, table "Bit 0 (value 0x0001), mailbox_control":
/// this side accepts application type 0x02 (proposal P9).
pub const FEATURE_MAILBOX_CONTROL: u16 = 0x0001;
/// Draft §7.8.3 "Statement version".
pub const STATEMENT_VERSION: u8 = 0x01;
/// Draft "Frame: capability statement", Total: 18.
pub const STATEMENT_LEN: usize = 18;
/// Draft §7.8.3 "Flag wants_ack": bit 0 of flags.
pub const FLAG_WANTS_ACK: u8 = 0x01;
/// Draft §7.8.3 "Fragmentation, reassembles §11 objects": bit 0.
pub const FRAG_CHUNKS: u8 = 0x01;

/// Draft "Frame: application message", Total: the type byte.
pub(crate) const APP_TYPE_LEN: usize = 1;
/// v0.3 §7.1 "Frame: DATA_RK plaintext", Total 33 (draft §7.8.2, "What a side states").
const DATA_RK_FIXED: usize = 33;
/// v0.3 §11 "Frame: chunk header", Total 6 (draft §7.8.2 check 6).
const CHUNK_HEADER: usize = 6;
/// v0.3 §11 "Frame: CHUNK plaintext" / §2 "Chunk payload length", largest 249
/// (draft §7.8.2 check 6).
const CHUNK_MAX: usize = 249;
/// Draft §7.8.3 "Floor max_frame": 182, v0.3 line 993 (MeshCore row).
const FLOOR_MAX_FRAME: u16 = 182;
/// Draft §7.8.3 "Floor max_body": 128 = 182 - 21 - 33.
const FLOOR_MAX_BODY: u16 = 128;
/// Draft §7.8.3 "Floor chunk_payload": 155, v0.3 line 993 ("155 = 182 - 21 - 6").
const FLOOR_CHUNK_PAYLOAD: u8 = 155;
/// Draft §7.8.3 "Statement resend interval": 60000 ms.
pub(crate) const RESEND_GAP_MS: u64 = 60_000;
/// Draft §7.8.3 "Statement resend interval": doubling up to 3600000 ms.
pub(crate) const RESEND_CEILING_MS: u64 = 3_600_000;

/// The five capability fields of a statement (draft §7.8.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Capabilities {
    pub max_frame: u16,
    pub max_body: u16,
    pub chunk_payload: u8,
    pub fragmentation: u8,
    pub features: u16,
}

impl Capabilities {
    /// What a side states for `profile` (draft §7.8.2 "What a side states"):
    /// the profile's largest frame, that minus 21 and 33, the profile's P,
    /// fragmentation bit 0, no feature. A field that does not fit its width
    /// is saturated (no profile of §12 needs it).
    #[must_use]
    pub fn of(profile: &Profile) -> Self {
        let max_frame = u16::try_from(profile.max_frame).unwrap_or(u16::MAX);
        let body = profile
            .max_frame
            .saturating_sub(FRAME_OVERHEAD + DATA_RK_FIXED);
        Self {
            max_frame,
            max_body: u16::try_from(body).unwrap_or(u16::MAX),
            chunk_payload: u8::try_from(profile.chunk_payload).unwrap_or(u8::MAX),
            fragmentation: FRAG_CHUNKS,
            features: 0,
        }
    }

    /// `self` with feature bit 0 (internet-slice draft §1.2) set exactly
    /// when `mailbox` is true; the other feature bits stay clear.
    #[must_use]
    pub fn with_mailbox_control(mut self, mailbox: bool) -> Self {
        self.features = if mailbox { FEATURE_MAILBOX_CONTROL } else { 0 };
        self
    }

    /// Feature bit 0 is set.
    #[must_use]
    pub fn mailbox_control(&self) -> bool {
        self.features & FEATURE_MAILBOX_CONTROL != 0
    }

    /// The fixed floor of draft §7.8.3 (equal to `of(&MESHCORE)`).
    #[must_use]
    pub fn floor() -> Self {
        Self {
            max_frame: FLOOR_MAX_FRAME,
            max_body: FLOOR_MAX_BODY,
            chunk_payload: FLOOR_CHUNK_PAYLOAD,
            fragmentation: FRAG_CHUNKS,
            features: 0,
        }
    }

    /// The 8 stored bytes (draft §7.8.7), in statement order, big-endian.
    pub(crate) fn to_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.max_frame.to_be_bytes());
        out[2..4].copy_from_slice(&self.max_body.to_be_bytes());
        out[4] = self.chunk_payload;
        out[5] = self.fragmentation;
        out[6..8].copy_from_slice(&self.features.to_be_bytes());
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8; 8]) -> Self {
        Self {
            max_frame: u16::from_be_bytes([bytes[0], bytes[1]]),
            max_body: u16::from_be_bytes([bytes[2], bytes[3]]),
            chunk_payload: bytes[4],
            fragmentation: bytes[5],
            features: u16::from_be_bytes([bytes[6], bytes[7]]),
        }
    }

    /// Draft §7.8.2 check 6: every field within its range.
    pub(crate) fn in_range(&self) -> bool {
        let floor = Self::floor();
        let frame = usize::from(self.max_frame);
        if self.max_frame < floor.max_frame {
            return false;
        }
        let body_top = frame.saturating_sub(FRAME_OVERHEAD + DATA_RK_FIXED);
        let chunk_top = CHUNK_MAX.min(frame.saturating_sub(FRAME_OVERHEAD + CHUNK_HEADER));
        self.max_body >= floor.max_body
            && usize::from(self.max_body) <= body_top
            && self.chunk_payload >= floor.chunk_payload
            && usize::from(self.chunk_payload) <= chunk_top
    }
}

/// One capability statement (draft "Frame: capability statement").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Statement {
    pub version: u8,
    pub wants_ack: bool,
    pub generation: u32,
    pub ack_generation: u32,
    pub caps: Capabilities,
}

/// The statement's 18 bytes, in the draft's field order, big-endian.
#[must_use]
pub fn encode_statement(s: &Statement) -> [u8; STATEMENT_LEN] {
    let mut out = [0u8; STATEMENT_LEN];
    out[0] = s.version;
    out[1] = if s.wants_ack { FLAG_WANTS_ACK } else { 0 };
    out[2..6].copy_from_slice(&s.generation.to_be_bytes());
    out[6..10].copy_from_slice(&s.ack_generation.to_be_bytes());
    out[10..18].copy_from_slice(&s.caps.to_bytes());
    out
}

/// The checks of draft §7.8.2, in their order: the first that fails decides
/// the row (K-01 or K-02 only).
///
/// # Errors
/// [`CapsFailure::K01`] for an empty content, a length other than 18, a
/// reserved flag bit, generation 0 or a field out of range;
/// [`CapsFailure::K02`] for another version (whatever the length) or
/// fragmentation bit 0 clear.
pub fn decode_statement(content: &[u8]) -> Result<Statement, CapsFailure> {
    let Some(&version) = content.first() else {
        return Err(CapsFailure::K01);
    };
    if version != STATEMENT_VERSION {
        return Err(CapsFailure::K02);
    }
    let Ok(bytes) = <&[u8; STATEMENT_LEN]>::try_from(content) else {
        return Err(CapsFailure::K01);
    };
    let flags = bytes[1];
    if flags & !FLAG_WANTS_ACK != 0 {
        return Err(CapsFailure::K01);
    }
    let generation = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    if generation == 0 {
        return Err(CapsFailure::K01);
    }
    let ack_generation = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
    let mut field = [0u8; 8];
    field.copy_from_slice(&bytes[10..18]);
    let caps = Capabilities::from_bytes(&field);
    if !caps.in_range() {
        return Err(CapsFailure::K01);
    }
    if caps.fragmentation & FRAG_CHUNKS == 0 {
        return Err(CapsFailure::K02);
    }
    Ok(Statement {
        version,
        wants_ack: flags & FLAG_WANTS_ACK != 0,
        generation,
        ack_generation,
        caps,
    })
}

/// The rows of draft §7.8.6. They stay outside [`crate::FailureId`], whose
/// list is §13's, until a specification revision adds them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapsFailure {
    K01,
    K02,
    K03,
    K04,
    K05,
    K06,
    K07,
    K08,
    K09,
    /// Internet-slice draft §1.1 (proposal P5): `send_control` while either
    /// side's feature bit 0 is clear. Not a row of the C8 draft, so not in
    /// [`CapsFailure::all`].
    K10,
    /// Internet-slice draft §1.1 (proposal P5): an authentic application
    /// message of type 0x02 with empty content, own feature bit 0 set. Not
    /// in [`CapsFailure::all`].
    K11,
}

const ALL: [CapsFailure; 9] = [
    CapsFailure::K01,
    CapsFailure::K02,
    CapsFailure::K03,
    CapsFailure::K04,
    CapsFailure::K05,
    CapsFailure::K06,
    CapsFailure::K07,
    CapsFailure::K08,
    CapsFailure::K09,
];

impl CapsFailure {
    /// The id as the draft's table prints it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            CapsFailure::K01 => "K-01",
            CapsFailure::K02 => "K-02",
            CapsFailure::K03 => "K-03",
            CapsFailure::K04 => "K-04",
            CapsFailure::K05 => "K-05",
            CapsFailure::K06 => "K-06",
            CapsFailure::K07 => "K-07",
            CapsFailure::K08 => "K-08",
            CapsFailure::K09 => "K-09",
            CapsFailure::K10 => "K-10",
            CapsFailure::K11 => "K-11",
        }
    }

    /// Every row of the C8 draft's §7.8.6 table, in the table's order (K-01
    /// to K-09). K-10 and K-11 are the internet-slice draft's.
    #[must_use]
    pub fn all() -> &'static [CapsFailure] {
        &ALL
    }
}

/// What a sender obeys (draft §7.8.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub max_frame: usize,
    pub max_user_body: usize,
    pub chunk_payload: usize,
}

/// Draft §7.8.4 for `own` and the peer's accepted statement (`None`: the
/// floor). Pure.
#[must_use]
pub fn limits(own: &Capabilities, peer: Option<&Capabilities>) -> Limits {
    let peer = peer.copied().unwrap_or_else(Capabilities::floor);
    let max_frame = usize::from(own.max_frame.min(peer.max_frame));
    let body = max_frame
        .saturating_sub(FRAME_OVERHEAD + DATA_RK_FIXED)
        .min(usize::from(peer.max_body));
    let chunk = usize::from(own.chunk_payload.min(peer.chunk_payload))
        .min(max_frame.saturating_sub(FRAME_OVERHEAD + CHUNK_HEADER));
    Limits {
        max_frame,
        max_user_body: body.saturating_sub(APP_TYPE_LEN),
        chunk_payload: chunk,
    }
}

/// A session's capability state as a node or a test reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CapsView {
    pub own_generation: u32,
    pub own: Capabilities,
    pub peer: Option<(u32, Capabilities)>,
    pub acked: u32,
    pub limits: Limits,
    pub oversize_frames: u32,
}

/// The stored capability state of one session (draft §7.8.7, 28 hot bytes).
/// The default is "no state" (own generation 0): the value of a session the
/// legacy constructors made, which states nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CapsState {
    pub own_generation: u32,
    pub own: Capabilities,
    /// 0 for none.
    pub peer_generation: u32,
    pub peer: Capabilities,
    pub acked: u32,
}

/// Bytes of [`CapsState`] in the hot record.
pub(crate) const CAPS_WIRE: usize = 4 + 8 + 4 + 8 + 4;

impl CapsState {
    /// A new full session (draft §7.8.5 "Creation"): generation 1 for
    /// `profile`, no peer statement, nothing acknowledged.
    #[must_use]
    pub fn fresh(profile: &Profile) -> Self {
        Self {
            own_generation: 1,
            own: Capabilities::of(profile),
            peer_generation: 0,
            peer: Capabilities::default(),
            acked: 0,
        }
    }

    /// The own statement is owed (draft §7.8.5 "State").
    #[must_use]
    pub fn owed(&self) -> bool {
        self.acked < self.own_generation
    }

    /// The peer acknowledged one of this side's statements: user sends may
    /// leave (draft §7.8.5 "Exchange gate").
    #[must_use]
    pub fn send_open(&self) -> bool {
        self.acked > 0
    }

    /// This side accepted one of the peer's statements: user messages may be
    /// delivered.
    #[must_use]
    pub fn receive_open(&self) -> bool {
        self.peer_generation > 0
    }

    /// The peer's accepted capability fields, if any.
    #[must_use]
    pub fn peer_caps(&self) -> Option<Capabilities> {
        self.receive_open().then_some(self.peer)
    }

    /// The statement this side sends now.
    pub(crate) fn statement(&self) -> Statement {
        Statement {
            version: STATEMENT_VERSION,
            wants_ack: self.owed(),
            generation: self.own_generation,
            ack_generation: self.peer_generation,
            caps: self.own,
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; CAPS_WIRE] {
        let mut out = [0u8; CAPS_WIRE];
        out[0..4].copy_from_slice(&self.own_generation.to_be_bytes());
        out[4..12].copy_from_slice(&self.own.to_bytes());
        out[12..16].copy_from_slice(&self.peer_generation.to_be_bytes());
        out[16..24].copy_from_slice(&self.peer.to_bytes());
        out[24..28].copy_from_slice(&self.acked.to_be_bytes());
        out
    }

    /// The strict decoding of the 28 bytes: `None` for a state no build
    /// writes. The default state (own generation 0, the legacy value) decodes.
    pub(crate) fn from_bytes(bytes: &[u8; CAPS_WIRE]) -> Option<Self> {
        let u32_at = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let caps_at = |at: usize| {
            let mut field = [0u8; 8];
            field.copy_from_slice(&bytes[at..at + 8]);
            Capabilities::from_bytes(&field)
        };
        let state = Self {
            own_generation: u32_at(0),
            own: caps_at(4),
            peer_generation: u32_at(12),
            peer: caps_at(16),
            acked: u32_at(24),
        };
        let none = Capabilities::default();
        // Nothing is acknowledged above what was stated; no peer fields
        // without a peer generation, and accepted fields were valid.
        let consistent = state.acked <= state.own_generation
            && if state.peer_generation == 0 {
                state.peer == none
            } else {
                state.peer.in_range() && state.peer.fragmentation & FRAG_CHUNKS != 0
            }
            && (state.own_generation != 0 || (state.own == none && state.peer_generation == 0));
        consistent.then_some(state)
    }
}

/// What judging one valid statement decided (draft §7.8.5 "Accepting").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Judged {
    /// The state after the statement; equal to the input when refused.
    pub(crate) next: CapsState,
    /// The row shown for it, if any (K-03, K-06 or K-08).
    pub(crate) shown: Option<CapsFailure>,
    /// K-03 with no own-rollback step: dropped before any §9 row.
    pub(crate) refused: bool,
    /// The statement passed step 3 (accepted): answered if it asks.
    pub(crate) accepted: bool,
    /// Step 2 acted (K-06): the own statement is due at the next poll.
    pub(crate) restate_now: bool,
}

/// Steps 2 to 4 of draft §7.8.5 "Accepting" on a statement that passed the
/// checks of §7.8.2. Pure.
pub(crate) fn judge(state: &CapsState, s: &Statement) -> Judged {
    let mut next = *state;
    let mut shown = None;
    let mut restate_now = false;
    let mut acted = false;
    // Step 2: own rollback.
    if s.ack_generation > state.own_generation {
        acted = true;
        if s.ack_generation == u32::MAX {
            shown = Some(CapsFailure::K08);
        } else {
            next.own_generation = s.ack_generation.saturating_add(1);
            next.acked = s.ack_generation;
            shown = Some(CapsFailure::K06);
            restate_now = true;
        }
    }
    // Step 3: order.
    let older = state.peer_generation > 0
        && (s.generation < state.peer_generation
            || (s.generation == state.peer_generation && s.caps != state.peer));
    if older {
        if !acted {
            return Judged {
                next: *state,
                shown: Some(CapsFailure::K03),
                refused: true,
                accepted: false,
                restate_now: false,
            };
        }
        return Judged {
            next,
            shown,
            refused: false,
            accepted: false,
            restate_now,
        };
    }
    // Step 4.
    if s.generation > state.peer_generation {
        next.peer_generation = s.generation;
        next.peer = s.caps;
    }
    if s.ack_generation <= next.own_generation && s.ack_generation > next.acked {
        next.acked = s.ack_generation;
    }
    Judged {
        next,
        shown,
        refused: false,
        accepted: true,
        restate_now,
    }
}
