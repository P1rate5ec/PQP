//! The C1a post-quantum rekey (v0.4 draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md`),
//! which replaces the ML-KEM Braid of the frozen §10 (AI council ruling of
//! 2026-11-30, `stages/00_design/output/council_2026-11-30.md`; no human review).
//!
//! **Stub for the M5 oracle.** The types and signatures are the surface the M5
//! builder fills; every behaviour returns [`RekeyError::NotImplemented`] or the
//! placeholder its doc comment names, so the oracle
//! `crates/cairn-core/tests/m5c1a_*.rs` compiles and fails. The constants are
//! real (copied through the `ml-kem` crate's type-level sizes; the oracle pins
//! them against FIPS 203 Table 3).
//!
//! Shape: a pure state machine. [`Rekey::on_event`] never mutates `self`; it
//! returns a [`Step`] whose `next` the caller commits (as `next.encode()`, the
//! draft's §6 cold record) **before** releasing any frame in `effects` or
//! handing `absorbed` to the ratchet. A rejected event returns
//! `Err(RekeyError::Reject(_))` and changes nothing. A halting event returns
//! `Ok` with `next` in [`Phase::Halted`] and a [`Effect::Halt`].

use alloc::vec::Vec;
use cairn_primitives::{mlkem768, CheckedEntropy, Entropy, SecretBytes};

use crate::Role;

/// Label prefix of every C1a derivation (draft §4).
pub const PI: &str = "cairn/v1/rekey_mlkem768_hmac-sha256";
/// ML-KEM-768 encapsulation key bytes (FIPS 203 Table 3).
pub const EK_LEN: usize = mlkem768::PK_LEN;
/// ML-KEM-768 ciphertext bytes (FIPS 203 Table 3).
pub const CT_LEN: usize = mlkem768::CT_LEN;
/// FIPS 203 key-generation seed `d || z`, stored instead of the decapsulation key.
pub const SEED_LEN: usize = mlkem768::KEYGEN_SEED_LEN;
/// HMAC-SHA-256 tag bytes.
pub const MAC_LEN: usize = 32;
/// Draft §3 "Frame: rekey EK object".
pub const EK_OBJECT_LEN: usize = EK_LEN + MAC_LEN;
/// Draft §3 "Frame: rekey CT object".
pub const CT_OBJECT_LEN: usize = CT_LEN + MAC_LEN;
/// Draft §3 "Frame: rekey ACK plaintext": object_id then CONF.
pub const ACK_LEN: usize = 2 + MAC_LEN;
/// Draft §6 "Frame: rekey cold record", fixed part before the phase body.
pub const COLD_HEADER_LEN: usize = 154;

/// Object kind in the identifier (draft §3). Kinds 2 and 3 are C-06.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Ek,
    Ct,
}

/// A failure row of draft §10 (and the v0.3 C rows and S-02 it keeps).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fail {
    B01,
    B02,
    B03,
    B04,
    B05,
    B06,
    R02,
    R05,
    C01,
    C02,
    C03,
    C04,
    C05,
    C06,
    C07,
    C08,
    S02,
}

impl Fail {
    /// The id as the failure table prints it.
    pub fn as_str(self) -> &'static str {
        match self {
            Fail::B01 => "B-01",
            Fail::B02 => "B-02",
            Fail::B03 => "B-03",
            Fail::B04 => "B-04",
            Fail::B05 => "B-05",
            Fail::B06 => "B-06",
            Fail::R02 => "R-02",
            Fail::R05 => "R-05",
            Fail::C01 => "C-01",
            Fail::C02 => "C-02",
            Fail::C03 => "C-03",
            Fail::C04 => "C-04",
            Fail::C05 => "C-05",
            Fail::C06 => "C-06",
            Fail::C07 => "C-07",
            Fail::C08 => "C-08",
            Fail::S02 => "S-02",
        }
    }
}

/// Why the rekey refused. Carries an id and nothing else.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RekeyError {
    /// Stub: M5 has not filled this yet.
    NotImplemented,
    /// The event was rejected; nothing changed (the frame's entry was consumed
    /// by the frame layer).
    Reject(Fail),
    /// The machine is Halted; the id is the first halting row.
    Halted(Fail),
}

/// The six phases of draft §6, and Halted with its first id.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Idle,
    EkSending,
    CtReceiving,
    AwaitEk,
    EkReceived,
    CtSending,
    Halted(Fail),
}

/// Per-profile parameters (draft §12): chunk payload P and the two allowances.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Params {
    pub payload: usize,
    pub allowance_sender: u16,
    pub allowance_receiver: u16,
}

/// Draft §8 events. `Chunk` and `Ack` carry the CHUNK or ACK plaintext of an
/// accepted frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event<'a> {
    Due,
    Slot,
    Refill,
    Chunk(&'a [u8]),
    Ack(&'a [u8]),
    /// This party is about to make a §9 proposal (T10).
    Propose,
    /// This party accepted a peer proposal with `absorb = 0x01` (T8, T9).
    PeerAbsorb,
}

/// What the caller does after committing `Step::next`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Effect {
    /// Seal and send this CHUNK plaintext.
    SendChunk(Vec<u8>),
    /// Seal and send this 34-byte ACK plaintext.
    SendAck(Vec<u8>),
    /// A key entered the queue.
    KeyQueued { epoch: u64, confirmed: bool },
    /// The queued key of `epoch` became confirmed.
    Confirmed { epoch: u64 },
    /// The rekey epoch is now `epoch`; the reassembler was cleared.
    EpochAdvanced { epoch: u64 },
    /// Emission of the current object stopped (T3, T7, T8).
    StopEmitting,
    /// C-08: a duplicate or Late chunk, accepted without effect.
    LateNoEffect,
    /// RNG test failed; nothing else happened (T1, T6).
    ShowError,
    /// The machine halted with this id.
    Halt(Fail),
}

/// A key popped from the queue for the classical step (draft §4, §9).
pub struct AbsorbedKey {
    pub epoch: u64,
    pub key: SecretBytes<32>,
}

/// The result of one event: commit `next`, then act on `effects` and `absorbed`.
pub struct Step {
    pub next: Rekey,
    pub effects: Vec<Effect>,
    pub absorbed: Option<AbsorbedKey>,
}

/// The rekey state of one session (draft §6). Not `Clone`: it holds secrets.
pub struct Rekey {
    _stub: (),
}

impl Rekey {
    /// Epoch 1: I in Idle, R in AwaitEk, with `A(1)`. Consumes `B_init`.
    pub fn init(_role: Role, b_init: SecretBytes<32>) -> Result<Rekey, RekeyError> {
        drop(b_init);
        Err(RekeyError::NotImplemented)
    }

    /// Loads a draft §6 cold record; an inconsistent record is `Reject(S02)`.
    /// The reassembler starts empty.
    pub fn decode(_bytes: &[u8]) -> Result<Rekey, RekeyError> {
        Err(RekeyError::NotImplemented)
    }

    /// The draft §6 cold record. Placeholder until M5: empty.
    pub fn encode(&self) -> Vec<u8> {
        Vec::new()
    }

    /// Pairing role. Placeholder until M5: `Role::I`.
    pub fn role(&self) -> Role {
        Role::I
    }

    /// Rekey epoch e. Placeholder until M5: 0.
    pub fn epoch(&self) -> u64 {
        0
    }

    /// Placeholder until M5: `Phase::Halted(Fail::S02)`.
    pub fn phase(&self) -> Phase {
        Phase::Halted(Fail::S02)
    }

    /// The queued key's epoch and confirmed bit. Placeholder until M5: `None`.
    pub fn queued(&self) -> Option<(u64, bool)> {
        None
    }

    /// Draft §7 and §8. Pure: `self` is unchanged.
    pub fn on_event<E: Entropy>(
        &self,
        _p: &Params,
        _ev: Event<'_>,
        _rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Step, RekeyError> {
        Err(RekeyError::NotImplemented)
    }
}

/// `(e mod 2^14) * 4 + kind` (draft §3). Placeholder until M5: 0.
pub fn object_id(_epoch: u64, _kind: Kind) -> u16 {
    0
}

/// I in odd epochs, R in even epochs (draft §5). Placeholder until M5: `Role::I`.
pub fn ek_sender_of(_epoch: u64) -> Role {
    Role::I
}

/// The draft §4 key schedule as pure functions, for known-answer tests.
pub mod kdf {
    use super::RekeyError;
    use cairn_primitives::SecretBytes;

    /// An authenticator `(root, mac)`. Not `Clone`.
    pub struct Auth {
        _root: SecretBytes<32>,
        _mac: SecretBytes<32>,
    }

    impl Auth {
        pub fn from_keys(root: SecretBytes<32>, mac: SecretBytes<32>) -> Self {
            Self {
                _root: root,
                _mac: mac,
            }
        }
    }

    /// `A(1) = Update((0^32, 0^32), 1, B_init)`.
    pub fn init(_b_init: &SecretBytes<32>) -> Result<Auth, RekeyError> {
        Err(RekeyError::NotImplemented)
    }

    /// `Update(A, e, k)`.
    pub fn update(_a: &Auth, _epoch: u64, _k: &SecretBytes<32>) -> Result<Auth, RekeyError> {
        Err(RekeyError::NotImplemented)
    }

    /// `MAC_ek(e)` under `a.mac`.
    pub fn mac_ek(_a: &Auth, _epoch: u64, _ek: &[u8]) -> Result<[u8; 32], RekeyError> {
        Err(RekeyError::NotImplemented)
    }

    /// `MAC_ct(e)` under `a.mac`; the protocol passes the UPDATED authenticator.
    pub fn mac_ct(_a: &Auth, _epoch: u64, _ct: &[u8]) -> Result<[u8; 32], RekeyError> {
        Err(RekeyError::NotImplemented)
    }

    /// `CONF(e)` under `a.mac` (the updated authenticator).
    pub fn conf(_a: &Auth, _epoch: u64, _ct: &[u8]) -> Result<[u8; 32], RekeyError> {
        Err(RekeyError::NotImplemented)
    }

    /// `(K_pq(e), K_auth(e))` from `ss`, bound to `H(ek)` and `H(ct)`.
    pub fn derive(
        _ss: &SecretBytes<32>,
        _epoch: u64,
        _ek: &[u8],
        _ct: &[u8],
    ) -> Result<(SecretBytes<32>, SecretBytes<32>), RekeyError> {
        Err(RekeyError::NotImplemented)
    }
}
