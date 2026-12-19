//! The C1a post-quantum rekey (v0.4 draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md`),
//! which replaces the ML-KEM Braid of the frozen §10 (AI council ruling of
//! 2026-11-30, `stages/00_design/output/council_2026-11-30.md`; no human review).
//!
//! AI-written (M5 build, 2026-11-30), no human review, no security claim.
//! Built against the oracle `crates/cairn-core/tests/m5c1a_*.rs`.
//!
//! Shape: a pure state machine. [`Rekey::on_event`] never mutates `self`; it
//! returns a [`Step`] whose `next` the caller commits (as `next.encode()`, the
//! draft's §6 cold record) **before** releasing any frame in `effects` or
//! handing `absorbed` to the ratchet. A rejected event returns
//! `Err(RekeyError::Reject(_))` and changes nothing. A halting event returns
//! `Ok` with `next` in [`Phase::Halted`] and a [`Effect::Halt`].
//!
//! Files: `kdf.rs` the §4 key schedule, `record.rs` the §6 cold record,
//! `machine.rs` the §7 routing and §8 transitions.

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_primitives::{mlkem768, CheckedEntropy, Entropy, SecretBytes};

use crate::Role;

pub mod kdf;
mod machine;
mod record;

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

/// T13: every this many DUE periods without an epoch advance, the machine
/// emits [`Effect::HealingStalled`] (council page §4: a proposal "to be sized
/// against the R7 budget", not a derived value).
pub const STALL_PERIODS: u16 = 3;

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
    /// A primitive or the chunker failed on input that passed every check, or
    /// `Params::payload` is outside 32 to 249. Nothing changed.
    Internal,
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
    /// T13 (council round 2; AI-written, no human review): `periods` whole
    /// DUE periods ([`STALL_PERIODS`] of them make a stall; one period is
    /// 200 user-body frames) have passed since this party's epoch last
    /// advanced, and `seen` is the count the caller reported last (zero
    /// after a boot or an epoch advance). The caller keeps the count: the
    /// session commits it with every user frame, so the §6 record is
    /// unchanged.
    Overdue {
        periods: u16,
        seen: u16,
    },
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
    /// T13: no rekey epoch has completed for a further [`STALL_PERIODS`]
    /// DUE periods. A diagnostic and nothing else: no halt, no draw, no
    /// frame, no stored byte. It is not authenticated and names no cause (a
    /// dropped CHUNK, a stripped absorb flag, a peer without the rekey and a
    /// quiet peer all look the same).
    HealingStalled,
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

/// The one queued key (capacity one, draft §9).
struct Queued {
    epoch: u64,
    confirmed: bool,
    key: SecretBytes<32>,
}

impl Queued {
    fn dup(&self) -> Queued {
        Queued {
            epoch: self.epoch,
            confirmed: self.confirmed,
            key: SecretBytes::new(*self.key.expose()),
        }
    }
}

/// The phase body of the §6 record.
enum Body {
    Empty,
    /// EkSending, CtReceiving: `d || z`.
    Seed(SecretBytes<SEED_LEN>),
    /// EkReceived: the verified and checked ek (public).
    Ek(Box<[u8; EK_LEN]>),
    /// CtSending: the CT object (public).
    CtObject(Box<[u8; CT_OBJECT_LEN]>),
}

impl Body {
    fn dup(&self) -> Body {
        match self {
            Body::Empty => Body::Empty,
            Body::Seed(s) => Body::Seed(SecretBytes::new(*s.expose())),
            Body::Ek(ek) => Body::Ek(ek.clone()),
            Body::CtObject(o) => Body::CtObject(o.clone()),
        }
    }
}

/// RAM only (draft §6 "The reassembler ... is RAM only"); empty after a load.
/// Everything here is public bytes.
#[derive(Clone, Default)]
struct Ram {
    /// Accepted chunks of the one object this phase expects, as received.
    chunks: Vec<Vec<u8>>,
    /// The EK object, a function of the stored seed and `A(e)`; rebuilt on demand.
    ek_object: Option<Box<[u8; EK_OBJECT_LEN]>>,
}

/// The rekey state of one session (draft §6). Not `Clone`: it holds secrets.
pub struct Rekey {
    role: Role,
    epoch: u64,
    phase: Phase,
    auth: kdf::Auth,
    queue: Option<Queued>,
    /// `CONF(e-1)`, kept in AwaitEk(e) to re-send on a Late CT chunk.
    conf: Option<[u8; MAC_LEN]>,
    allowance_used: u16,
    emit_index: u8,
    body: Body,
    ram: Ram,
}

impl Rekey {
    /// Epoch 1: I in Idle, R in AwaitEk, with `A(1)`. Consumes `B_init`.
    pub fn init(role: Role, b_init: SecretBytes<32>) -> Result<Rekey, RekeyError> {
        let auth = kdf::init(&b_init)?;
        drop(b_init);
        let phase = if ek_sender_of(1) == role {
            Phase::Idle
        } else {
            Phase::AwaitEk
        };
        Ok(Rekey {
            role,
            epoch: 1,
            phase,
            auth,
            queue: None,
            conf: None,
            allowance_used: 0,
            emit_index: 0,
            body: Body::Empty,
            ram: Ram::default(),
        })
    }

    /// Loads a draft §6 cold record; an inconsistent record is `Reject(S02)`.
    /// The reassembler starts empty.
    pub fn decode(bytes: &[u8]) -> Result<Rekey, RekeyError> {
        record::decode(bytes)
    }

    /// The draft §6 cold record. It holds secrets (A, the queued key, the
    /// seed): the caller stores it and wipes its buffer.
    pub fn encode(&self) -> Vec<u8> {
        record::encode(self)
    }

    /// Pairing role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Rekey epoch e.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The queued key's epoch and confirmed bit.
    pub fn queued(&self) -> Option<(u64, bool)> {
        self.queue.as_ref().map(|q| (q.epoch, q.confirmed))
    }

    /// Chunks of the current object sent since its emission started or was
    /// refilled (draft §6 `allowance_used`).
    pub fn allowance_used(&self) -> u16 {
        self.allowance_used
    }

    /// M5-WIRE: a copy of the queued key, for the classical ratchet's view of
    /// the absorb queue (the ratchet decides; the pop goes through T8, T9 or
    /// T10). The copy is wiped when dropped.
    pub(crate) fn queued_copy(&self) -> Option<(u64, bool, SecretBytes<32>)> {
        self.queue
            .as_ref()
            .map(|q| (q.epoch, q.confirmed, SecretBytes::new(*q.key.expose())))
    }

    /// Draft §7 and §8. Pure: `self` is unchanged.
    pub fn on_event<E: Entropy>(
        &self,
        p: &Params,
        ev: Event<'_>,
        rng: Option<&mut CheckedEntropy<E>>,
    ) -> Result<Step, RekeyError> {
        machine::on_event(self, p, ev, rng)
    }

    /// A second copy of the whole state, RAM included, for the next state.
    fn dup(&self) -> Rekey {
        Rekey {
            role: self.role,
            epoch: self.epoch,
            phase: self.phase,
            auth: self.auth.dup(),
            queue: self.queue.as_ref().map(Queued::dup),
            conf: self.conf,
            allowance_used: self.allowance_used,
            emit_index: self.emit_index,
            body: self.body.dup(),
            ram: self.ram.clone(),
        }
    }
}

/// The draft §12 parameters of a carrier profile (M5-WIRE): payload P, and
/// the allowances n_A (ek sender) and n_B (ek receiver) of the 20% column,
/// copied from the table of `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §12
/// (SHA-256 `726d273bd09fdc3a87ff93026d6f3b9256d3c6c4475ba2bd4b9cb03ac7850062`
/// at 5639de0; §12 is unchanged since `c78a711f…`, the file wired first).
/// A payload the table does not list keeps the
/// profile's own v0.3 allowances.
pub fn params_for(profile: &crate::profile::Profile) -> Params {
    let (allowance_sender, allowance_receiver) = match profile.chunk_payload {
        206 => (10, 11),
        194 => (12, 11),
        155 => (13, 14),
        249 => (9, 9),
        _ => profile.allowance_20,
    };
    Params {
        payload: profile.chunk_payload,
        allowance_sender,
        allowance_receiver,
    }
}

/// `(e mod 2^14) * 4 + kind` (draft §3).
pub fn object_id(epoch: u64, kind: Kind) -> u16 {
    let k = match kind {
        Kind::Ek => 0,
        Kind::Ct => 1,
    };
    // The cast keeps 14 bits by construction.
    ((epoch & 0x3FFF) as u16) * 4 + k
}

/// I in odd epochs, R in even epochs (draft §5).
pub fn ek_sender_of(epoch: u64) -> Role {
    if epoch % 2 == 1 {
        Role::I
    } else {
        Role::R
    }
}
