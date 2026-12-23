#![no_std]
#![forbid(unsafe_code)]
//! Cairn contacts (Phase 2): device certificates and radio cards in use, revocation, the
//! medium-term key, introductions, cold contact and small sender-key groups.
//!
//! The normative text is `docs/spec-drafts/v0.4/contacts.md` (draft §17, AI-written, not
//! reviewed). Built against the oracle under `tests/` (plan unit P2-BUILD, AI-written, no
//! human review, not claimed secure). No cryptographic size here is typed from memory: each
//! constant cites the draft line that cites v0.3 or the primitives crate.
//!
//! A node only verifies signatures; no signing key exists in this crate.

extern crate alloc;

pub mod contacts;
pub mod group;
pub mod kdf;
pub mod node;
pub mod session;

pub use cairn_core::{Fingerprint, Role};
pub use cairn_primitives::SecretBytes;
pub use contacts::Contacts;
pub use group::Group;

use alloc::vec::Vec;
use cairn_primitives::{sig, xwing};

// ---------------------------------------------------------------- sizes (draft §17.1)

/// Radio card (v0.3 line 157), from cairn-core.
pub const CARD_LEN: usize = cairn_core::cert::CARD_LEN;
/// Device certificate (v0.3 line 172), from cairn-core.
pub const CERT_LEN: usize = cairn_core::cert::CERT_LEN;
/// X-Wing encapsulation key (v0.3 line 34), from the X-Wing wrapper.
pub const XWING_EK_LEN: usize = xwing::PK_LEN;
/// X-Wing ciphertext (v0.3 line 36), from the X-Wing wrapper.
pub const XWING_CT_LEN: usize = xwing::CT_LEN;
/// AEAD tag (v0.3 line 48).
pub const AEAD_TAG_LEN: usize = cairn_primitives::aead::TAG_LEN;
/// Fingerprint length (v0.3 line 159).
pub const FP_LEN: usize = 32;

/// Medium-term key object, "Total: 6627" (§17.6).
pub const MTK_LEN: usize = 6627;
/// Bytes of the object covered by the signatures, everything before `sig_ed25519` (§17.6).
pub const MTK_SIGNED_LEN: usize = 3254;
const _: () = assert!(
    MTK_SIGNED_LEN
        == 1 + 1 + FP_LEN + 4 + 8 + 8 + XWING_EK_LEN + sig::ED25519_PK_LEN + sig::MLDSA65_PK_LEN
);
const _: () = assert!(MTK_LEN == MTK_SIGNED_LEN + sig::ED25519_SIG_LEN + sig::MLDSA65_SIG_LEN);

/// Introduction application message, "Total: 66" (§17.7.1).
pub const INTRO_BODY_LEN: usize = 66;
/// INTRO_H1 and INTRO_H2, "Total: 1137" (§17.7.4).
pub const INTRO_H1_LEN: usize = 1137;
pub const INTRO_H2_LEN: usize = 1137;
/// INTRO_H3, "Total: 17" (§17.7.4).
pub const INTRO_H3_LEN: usize = 17;
const _: () = assert!(INTRO_H1_LEN == 1 + XWING_CT_LEN + AEAD_TAG_LEN);
const _: () = assert!(INTRO_H3_LEN == 1 + AEAD_TAG_LEN);

/// Cold content bounds (§17.1).
pub const COLD_CONTENT_MIN: usize = 1;
pub const COLD_CONTENT_MAX: usize = 1024;
/// COLD_FIRST fixed part: type, ct1, card, AEAD tag (§17.8.2 "Total: 2427 + len").
pub const COLD_FIRST_FIXED: usize = 2427;
/// COLD_REPLY fixed part (§17.8.3 "Total: 1137 + len").
pub const COLD_REPLY_FIXED: usize = 1137;
/// COLD_CONFIRM (§17.8.4 "Total: 17").
pub const COLD_CONFIRM_LEN: usize = 17;
const _: () = assert!(COLD_FIRST_FIXED == 1 + XWING_CT_LEN + CARD_LEN + AEAD_TAG_LEN);
const _: () = assert!(COLD_REPLY_FIXED == 1 + XWING_CT_LEN + AEAD_TAG_LEN);

/// REVOKE (§17.5 "Total: 33").
pub const REVOKE_LEN: usize = 33;
/// Group sender key fixed part (§17.9.2 "Total: 91 + 32 n"): type, version, group id,
/// epoch, `n`, chain key, start and the named admin (proposed ruling P2S-2, review C-M1).
pub const GROUP_DIST_FIXED: usize = 91;
const _: () = assert!(GROUP_DIST_FIXED == 1 + 1 + GROUP_ID_LEN + 4 + 1 + 32 + 4 + FP_LEN);
/// GROUP frame overhead (§17.9.3 "Total: 21 + len").
pub const GROUP_OVERHEAD: usize = 21;
/// Group id length (§17.9.2).
pub const GROUP_ID_LEN: usize = 16;

// ---------------------------------------------------------------- limits (draft §17.1)

pub const CONTACT_LIMIT: usize = 64;
pub const COLD_PENDING_CAP: usize = 8;
pub const REPLAY_CAP: usize = 128;
pub const MTK_HELD: usize = 2;
pub const MTK_MAX_LIFETIME_S: u64 = 604_800;
pub const REVOCATION_RECORDS: usize = 128;
pub const GROUP_MIN_MEMBERS: usize = 2;
pub const GROUP_MAX_MEMBERS: usize = 16;
pub const GROUP_WINDOW: u32 = 16;
pub const GROUP_MAX_CANDIDATES: usize = 4;

// ---------------------------------------------------------------- types (draft §17.1)

pub const T_COLD_FIRST: u8 = 0x21;
pub const T_COLD_REPLY: u8 = 0x22;
pub const T_COLD_CONFIRM: u8 = 0x23;
pub const T_INTRO_H1: u8 = 0x24;
pub const T_INTRO_H2: u8 = 0x25;
pub const T_INTRO_H3: u8 = 0x26;
pub const T_REVOKE: u8 = 0x27;
pub const T_GROUP: u8 = 0x28;
pub const APP_INTRODUCTION: u8 = 0x03;
pub const APP_GROUP_KEY: u8 = 0x04;
pub const VERSION: u8 = 0x01;
pub const SUITE: u8 = 0x01;

// ---------------------------------------------------------------- labels (draft §17.2)

pub const LABEL_MTK: &str = "cairn/v1/mtk";
pub const LABEL_INTRO_EARLY: &str = "cairn/v1/intro/early";
pub const LABEL_INTRO_H1: &str = "cairn/v1/intro/h1";
pub const LABEL_INTRO_ROOT: &str = "cairn/v1/intro/root";
pub const LABEL_INTRO_TRANSCRIPT: &str = "cairn/v1/intro/transcript";
pub const LABEL_INTRO_CONFIRM_I: &str = "cairn/v1/intro/confirm-i";
pub const LABEL_INTRO_CONFIRM_R: &str = "cairn/v1/intro/confirm-r";
pub const LABEL_COLD_FIRST: &str = "cairn/v1/cold/first";
pub const LABEL_COLD_REPLY: &str = "cairn/v1/cold/reply";
pub const LABEL_COLD_ROOT: &str = "cairn/v1/cold/root";
pub const LABEL_COLD_TRANSCRIPT: &str = "cairn/v1/cold/transcript";
pub const LABEL_COLD_REPLAY: &str = "cairn/v1/cold/replay";
pub const LABEL_COLD_CONFIRM: &str = "cairn/v1/cold/confirm";
pub const LABEL_GROUP_MSG: &str = "cairn/v1/group/msg";
pub const LABEL_GROUP_NEXT: &str = "cairn/v1/group/next";

/// The §17.2 labels in table order.
pub static LABELS: &[&str] = &[
    LABEL_MTK,
    LABEL_INTRO_EARLY,
    LABEL_INTRO_H1,
    LABEL_INTRO_ROOT,
    LABEL_INTRO_TRANSCRIPT,
    LABEL_INTRO_CONFIRM_I,
    LABEL_INTRO_CONFIRM_R,
    LABEL_COLD_FIRST,
    LABEL_COLD_REPLY,
    LABEL_COLD_ROOT,
    LABEL_COLD_TRANSCRIPT,
    LABEL_COLD_REPLAY,
    LABEL_COLD_CONFIRM,
    LABEL_GROUP_MSG,
    LABEL_GROUP_NEXT,
];

// ---------------------------------------------------------------- errors (draft §17.10)

/// One variant per row of the §17.10 failure table. Carries no data, so an error never
/// carries plaintext or key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactError {
    /// CT-01: card or certificate of the wrong length, version or suite.
    Malformed,
    /// CT-02: certificate identity fingerprint mismatch.
    IdentityMismatch,
    /// CT-03: certificate signature fails.
    BadSignature,
    /// CT-04: `issued_at >= not_after`.
    IssuedNotBeforeExpiry,
    /// CT-05: expired at the node's `now`.
    Expired,
    /// CT-06: revocation hash recorded.
    Revoked,
    /// CT-07: the node's own card.
    OwnDevice,
    /// CT-08: own seed does not give the certificate's key.
    KeyMismatch,
    /// CT-09: fingerprint already in the table or pending.
    AlreadyContact,
    /// CT-10: contact limit.
    ContactLimit,
    /// CT-11: own device revoked.
    OwnRevoked,
    /// CT-12: entropy failed; nothing changed.
    Entropy,
    /// RV-01: REVOKE malformed.
    RevokeMalformed,
    /// MK-01 to MK-09.
    MtkMalformed,
    MtkWrongDevice,
    MtkIdentityMismatch,
    MtkBadSignature,
    MtkBadLifetime,
    MtkNotCurrent,
    MtkNotPending,
    MtkSerial,
    MtkSameAsStatic,
    /// IN-01 to IN-10.
    IntroMalformed,
    IntroNotFromPaired,
    IntroBadPeer,
    IntroPeerRevoked,
    IntroNoPending,
    IntroWrongFingerprint,
    IntroOwnKey,
    IntroFrameMalformed,
    IntroNoMatch,
    IntroNotPaired,
    /// CC-01, CC-02, CC-03, CC-04, CC-06, CC-07.
    ColdMalformed,
    ColdReplayed,
    ColdNoKey,
    ColdBadCard,
    ColdNoPending,
    ColdNoMatch,
    /// GR-01 to GR-09, GR-11.
    GroupMalformed,
    GroupNotMember,
    GroupBadMembers,
    GroupStaleEpoch,
    GroupEpochAhead,
    GroupConflict,
    GroupNotAdmin,
    GroupNoMatch,
    GroupExhausted,
    GroupWrongGroup,
}

impl ContactError {
    /// The §17.10 row identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            ContactError::Malformed => "CT-01",
            ContactError::IdentityMismatch => "CT-02",
            ContactError::BadSignature => "CT-03",
            ContactError::IssuedNotBeforeExpiry => "CT-04",
            ContactError::Expired => "CT-05",
            ContactError::Revoked => "CT-06",
            ContactError::OwnDevice => "CT-07",
            ContactError::KeyMismatch => "CT-08",
            ContactError::AlreadyContact => "CT-09",
            ContactError::ContactLimit => "CT-10",
            ContactError::OwnRevoked => "CT-11",
            ContactError::Entropy => "CT-12",
            ContactError::RevokeMalformed => "RV-01",
            ContactError::MtkMalformed => "MK-01",
            ContactError::MtkWrongDevice => "MK-02",
            ContactError::MtkIdentityMismatch => "MK-03",
            ContactError::MtkBadSignature => "MK-04",
            ContactError::MtkBadLifetime => "MK-05",
            ContactError::MtkNotCurrent => "MK-06",
            ContactError::MtkNotPending => "MK-07",
            ContactError::MtkSerial => "MK-08",
            ContactError::MtkSameAsStatic => "MK-09",
            ContactError::IntroMalformed => "IN-01",
            ContactError::IntroNotFromPaired => "IN-02",
            ContactError::IntroBadPeer => "IN-03",
            ContactError::IntroPeerRevoked => "IN-04",
            ContactError::IntroNoPending => "IN-05",
            ContactError::IntroWrongFingerprint => "IN-06",
            ContactError::IntroOwnKey => "IN-07",
            ContactError::IntroFrameMalformed => "IN-08",
            ContactError::IntroNoMatch => "IN-09",
            ContactError::IntroNotPaired => "IN-10",
            ContactError::ColdMalformed => "CC-01",
            ContactError::ColdReplayed => "CC-02",
            ContactError::ColdNoKey => "CC-03",
            ContactError::ColdBadCard => "CC-04",
            ContactError::ColdNoPending => "CC-06",
            ContactError::ColdNoMatch => "CC-07",
            ContactError::GroupMalformed => "GR-01",
            ContactError::GroupNotMember => "GR-02",
            ContactError::GroupBadMembers => "GR-03",
            ContactError::GroupStaleEpoch => "GR-04",
            ContactError::GroupEpochAhead => "GR-05",
            ContactError::GroupConflict => "GR-06",
            ContactError::GroupNotAdmin => "GR-07",
            ContactError::GroupNoMatch => "GR-08",
            ContactError::GroupExhausted => "GR-09",
            ContactError::GroupWrongGroup => "GR-11",
        }
    }
}

// ---------------------------------------------------------------- outputs (draft §17.4)

/// The mark of a contact-table entry (§17.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Paired,
    IntroducerCanRead { introducer: Fingerprint },
    IntroducedBy { introducer: Fingerprint },
    ColdUnverified,
    ColdAuthenticated,
}

/// What the table holds about one fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactView {
    pub mark: Mark,
    /// The peer's radio card is held.
    pub has_card: bool,
}

/// Handed to the session layer: `(peer, role, mark, th, root)` (§17.4).
#[derive(Debug)]
pub struct Established {
    pub peer: Fingerprint,
    pub role: Role,
    pub mark: Mark,
    pub th: [u8; 32],
    pub root: SecretBytes<32>,
}

/// Outcome of an accepted REVOKE (§17.5 steps 3 to 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationOutcome {
    OwnDevice,
    AlreadyRecorded,
    /// Exactly one held card carried the hash.
    Removed(Fingerprint),
    /// More than one held card carried the hash (a party copied another's public hash,
    /// review C-B1): every one of them was removed, in table order (entries, then pending
    /// out, then pending in).
    RemovedSeveral(Vec<Fingerprint>),
    Recorded,
}

/// Result of an accepted introduction handshake frame (§17.7.4).
#[derive(Debug)]
pub enum IntroStep {
    /// R accepted INTRO_H1; send this INTRO_H2.
    Reply(Vec<u8>),
    /// The handshake completed on this side; I also sends `reply` (INTRO_H3).
    Done {
        established: Established,
        reply: Option<Vec<u8>>,
    },
}

/// An accepted COLD_FIRST (§17.8.2 step 7): deliver `content`, marked ColdUnverified.
#[derive(Debug, PartialEq, Eq)]
pub struct ColdFirst {
    pub peer: Fingerprint,
    pub content: Vec<u8>,
}

/// An accepted COLD_REPLY (§17.8.3): deliver `content`, send `confirm` (COLD_CONFIRM).
#[derive(Debug)]
pub struct ColdReply {
    pub established: Established,
    pub content: Vec<u8>,
    pub confirm: Vec<u8>,
}

/// Outcome of an accepted group sender key (§17.9.2 steps 7 and 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupEvent {
    SenderKey,
    Duplicate,
    /// The epoch changed; the receiver must send its own distribution to every other member.
    Rekeyed,
}

/// The REVOKE frame for a preimage (§17.5).
///
/// # Errors
/// None; the `Result` keeps the oracle's interface.
pub fn revocation_frame(preimage: &[u8; 32]) -> Result<Vec<u8>, ContactError> {
    let mut out = Vec::with_capacity(REVOKE_LEN);
    out.push(T_REVOKE);
    out.extend_from_slice(preimage);
    Ok(out)
}

/// Where a §17 operation takes its randomness. Any [`cairn_primitives::Entropy`] is one
/// (the oracle's test sources); on a node it is `node::ContactNode`'s narrow draw through
/// `Node::holder_draw32`, so randomness enters the node only through its one checked
/// source (threat T7) and no source is lent out (unit C9O-3). P2-SESSION.
pub trait Draw {
    /// Fills `out`.
    ///
    /// # Errors
    /// CT-12 (`Entropy`) when the source fails; `out` is then not to be used.
    fn draw(&mut self, out: &mut [u8]) -> Result<(), ContactError>;
}

impl<T: cairn_primitives::Entropy> Draw for T {
    fn draw(&mut self, out: &mut [u8]) -> Result<(), ContactError> {
        self.fill(out).map_err(|_| ContactError::Entropy)
    }
}

/// Constant-time equality of two byte strings of the same public length (fingerprints,
/// keys, hashes). Strings of different lengths are unequal.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
