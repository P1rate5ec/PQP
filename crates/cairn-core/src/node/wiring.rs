//! The controller link and the pairing link of a [`Node`] (feature `pairing`):
//! provisioning (§5), the nine controller messages (§6.1, P-11), the pairing
//! machines of §6.4 driven from both links, and the framing of the pairing
//! link (§6.2 records while a run is in its flights, §12 fast link records
//! from Done until the next PAIR_START, §6.2 revision 6).
//!
//! **Device identity** (controller's ruling of 2026-11-22). The 32-byte X-Wing
//! seed and the certificate live in the store's secret settings, encoded as
//! `version 0x01 || seed 32 || has_cert u8 || cert 6655 if has_cert`. The seed
//! is drawn only after the RNG startup test passed, at the first KEY_REPORT,
//! and committed before KEY_REPORT is released. CERT_INSTALL replaces the
//! certificate in one global commit after the §5 checks and the `xwing_ek`
//! equality; on any failure the previous certificate stays (P-13).
//!
//! **Role.** PAIR_START carries no role (§6.1: "I is the device whose user
//! starts pairing ... I's phone scans; R's phone displays"), and the
//! controller link carries exactly nine messages, so the role is the phone
//! user's choice handed to the node by the platform that hosts the controller
//! link, before PAIR_START: [`Node::set_pairing_role`]. It is kept in RAM for
//! later runs; a PAIR_START while no role was ever set starts nothing.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use cairn_primitives::{xwing, Entropy, SecretBytes};
use cairn_store::{Medium, SecretSettings, SessionStatus, StoreError};
use zeroize::Zeroize;

use super::{InstallStatus, Node, Output, Outputs, Status};
use crate::cert::{self, CARD_LEN, CERT_LEN, XWING_EK_LEN};
use crate::controller::{ControllerMsg, PairResult, PairStart};
use crate::error::{CoreError, FailureId};
use crate::fastlink::fast_link_record;
use crate::pairing::flights::{link_record, FlightReader, ReadOutcome};
use crate::pairing::{
    Initiator, NewSession, PairContext, PairEffect, PairEvent, PairFailure, Responder,
};
use crate::session::{CreateAs, FullSeed};
use crate::{Fingerprint, Role};

const IDENTITY_VERSION: u8 = 0x01;
const SEED_LEN: usize = 32;
const IDENTITY_SEED_ONLY: usize = 1 + SEED_LEN + 1;
const IDENTITY_FULL: usize = IDENTITY_SEED_ONLY + CERT_LEN;

/// The device's static key and certificate (§5 "Device static key"). Not
/// `Clone` and not `Debug`; the seed and the decapsulation key wipe
/// themselves when dropped.
struct Identity {
    seed: SecretBytes<SEED_LEN>,
    dk: xwing::DecapsKey,
    ek: Box<[u8; XWING_EK_LEN]>,
    cert: Option<Box<[u8; CERT_LEN]>>,
}

impl Identity {
    fn from_seed(seed: SecretBytes<SEED_LEN>) -> Option<Self> {
        let (dk, ek) = xwing::keygen_derand(&seed).ok()?;
        Some(Self {
            seed,
            dk,
            ek: Box::new(ek),
            cert: None,
        })
    }

    /// The secret settings that hold this identity with `cert`. One buffer of
    /// its exact size, so no unwiped copy is left by a reallocation.
    fn encode(&self, cert: Option<&[u8; CERT_LEN]>) -> SecretSettings {
        let len = if cert.is_some() {
            IDENTITY_FULL
        } else {
            IDENTITY_SEED_ONLY
        };
        let mut out = Vec::with_capacity(len);
        out.push(IDENTITY_VERSION);
        out.extend_from_slice(self.seed.expose());
        match cert {
            Some(cert) => {
                out.push(1);
                out.extend_from_slice(&cert[..]);
            }
            None => out.push(0),
        }
        SecretSettings::new(out)
    }
}

enum Held {
    /// Not provisioned: no seed yet.
    None,
    Loaded(Identity),
    /// Secret settings this build cannot read: nothing is generated over them
    /// and no pairing starts (fail closed, nothing destroyed).
    Unreadable,
}

fn decode_identity(secret: &SecretSettings) -> Held {
    let bytes = secret.expose();
    if bytes.is_empty() {
        return Held::None;
    }
    let (Some(&IDENTITY_VERSION), Some(seed), Some(&flag)) = (
        bytes.first(),
        bytes.get(1..1 + SEED_LEN),
        bytes.get(1 + SEED_LEN),
    ) else {
        return Held::Unreadable;
    };
    let mut buf = [0u8; SEED_LEN];
    buf.copy_from_slice(seed);
    let seed = SecretBytes::new(buf);
    buf.zeroize();
    let cert = match (flag, bytes.len()) {
        (0, IDENTITY_SEED_ONLY) => None,
        (1, IDENTITY_FULL) => match cert::boxed(&bytes[IDENTITY_SEED_ONLY..]) {
            Some(cert) => Some(cert),
            None => return Held::Unreadable,
        },
        _ => return Held::Unreadable,
    };
    match Identity::from_seed(seed) {
        Some(mut identity) => {
            identity.cert = cert;
            Held::Loaded(identity)
        }
        None => Held::Unreadable,
    }
}

/// One value on the heap whose whole block is zeroed before it is freed
/// (HSR-1). A pairing machine's states are enums: the bytes a state does not
/// write keep what the stack held where it was built, and a `Box` would free
/// them unwiped when the run ends (the 176-byte block of I's machine,
/// `optical_ceremony_outputs_keep_no_stale_stack_at_any_offset`, x86_64
/// Linux). Held as a vector of one so that the block can be zeroed in safe
/// code, as `wipe_effects` does.
struct Wiped<T>(Vec<T>);

impl<T: Default> Wiped<T> {
    fn new() -> Self {
        let mut one = Vec::with_capacity(1);
        one.spare_capacity_mut().zeroize();
        one.push(T::default());
        Self(one)
    }
}

impl<T> Wiped<T> {
    fn get(&self) -> Option<&T> {
        self.0.first()
    }

    fn get_mut(&mut self) -> Option<&mut T> {
        self.0.first_mut()
    }
}

impl<T> Drop for Wiped<T> {
    fn drop(&mut self) {
        self.0.clear();
        self.0.spare_capacity_mut().zeroize();
    }
}

enum Machine {
    I(Wiped<Initiator>),
    R(Wiped<Responder>),
}

/// The state name a machine that is not there reads as; never reached, since
/// a `Wiped` always holds its one value.
const GONE: &str = "Failed";

impl Machine {
    fn on_event(&mut self, ev: PairEvent<'_>, ctx: &PairContext<'_>) -> Vec<PairEffect> {
        match self {
            Machine::I(m) => m.get_mut().map(|m| m.on_event(ev, ctx)),
            Machine::R(m) => m.get_mut().map(|m| m.on_event(ev, ctx)),
        }
        .unwrap_or_default()
    }

    fn expected_flight_len(&self) -> Option<usize> {
        match self {
            Machine::I(m) => m.get().and_then(Initiator::expected_flight_len),
            Machine::R(m) => m.get().and_then(Responder::expected_flight_len),
        }
    }

    fn state_name(&self) -> &'static str {
        match self {
            Machine::I(m) => m.get().map_or(GONE, Initiator::state_name),
            Machine::R(m) => m.get().map_or(GONE, Responder::state_name),
        }
    }
}

/// The one pairing instance of this device (§6.4: at most one at a time).
struct Run {
    machine: Machine,
    /// The certificate this run started with; a CERT_INSTALL during the run
    /// does not change what the run presents.
    own_cert: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Framing {
    /// §6.2 pairing link records.
    Flights,
    /// §12 fast link records, from Done until the next PAIR_START.
    FastLink,
}

/// A split-tolerant reader of §12 fast link records. A record longer than
/// the node's largest frame is skipped without being buffered: §7.4 would
/// drop it (M-01). An empty record is dropped the same way.
#[derive(Default)]
struct FastReader {
    header: [u8; 2],
    have: usize,
    want: Option<usize>,
    skip: usize,
    buf: Vec<u8>,
}

impl FastReader {
    fn reset(&mut self) {
        self.buf.zeroize();
        *self = Self::default();
    }

    /// The next whole frame, consuming `input` up to its end; `None` when
    /// `input` is used up first.
    fn next(&mut self, input: &mut &[u8], max_frame: usize) -> Option<Vec<u8>> {
        while !input.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(input.len());
                self.skip -= n;
                *input = &input[n..];
                continue;
            }
            let Some(want) = self.want else {
                let n = (2 - self.have).min(input.len());
                self.header[self.have..self.have + n].copy_from_slice(&input[..n]);
                self.have += n;
                *input = &input[n..];
                if self.have < 2 {
                    return None;
                }
                self.have = 0;
                let len = usize::from(u16::from_be_bytes(self.header));
                if len == 0 {
                    continue;
                }
                if len > max_frame {
                    self.skip = len;
                    continue;
                }
                self.want = Some(len);
                self.buf = Vec::with_capacity(len);
                continue;
            };
            let n = want.saturating_sub(self.buf.len()).min(input.len());
            self.buf.extend_from_slice(&input[..n]);
            *input = &input[n..];
            if self.buf.len() == want {
                self.want = None;
                return Some(core::mem::take(&mut self.buf));
            }
        }
        None
    }
}

impl Drop for FastReader {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// A new session taken out of the effects queue.
struct Saved {
    seed: Box<FullSeed>,
    peer: Fingerprint,
    replaces: bool,
}

impl Saved {
    fn take(session: &mut NewSession) -> Self {
        Self {
            peer: session.peer(),
            replaces: session.replaces_existing,
            seed: session.take_boxed_seed(),
        }
    }
}

/// Zero the whole buffer of a batch of pairing effects, its elements already
/// carried out, before it is given back. The bytes of an effect that are not
/// its fields were copied from the machine's stack and may hold a pairing
/// secret: I's `S_0` and `B_init` lay in the effects buffer of PEER_OK in
/// sas mode (M7FR-2 residue, line 612 and R10; as `session::ratchet::Row`).
fn wipe_effects(mut batch: Vec<PairEffect>) {
    batch.clear();
    batch.spare_capacity_mut().zeroize();
}

/// A check the platform arms before a pairing whose session may be saved
/// only after something of its own is committed: a remote invitation's
/// single use (internet-slice draft §11.1 "Single use", AI-drafted; S-M3 of
/// the S0 exit review). AI-written, no human review.
///
/// The node asks an armed gate once, when its pairing run reaches the save
/// of the new session (after key confirmation: R's Pending save after
/// flight 3, I's Paired save after flight 4) and before the commit that
/// saves it, then drops the gate. `true` lets the save go on. `false` is
/// handled as a refused commit and writes nothing: on R the pairing fails
/// with P-15 and sends no flight 4; on I the save fails and RESULT failed
/// is sent. If the gate committed and the node's save then fails or the
/// power is lost, no session is saved: the invitation is lost, never used
/// twice.
pub trait PairingSaveGate {
    /// Asked once, with the peer of the session about to be saved.
    fn before_save(&mut self, peer: &Fingerprint) -> bool;
}

/// The node's pairing-side state. RAM only, except the identity, which is
/// loaded from the store at boot.
pub(super) struct Wiring {
    identity: Held,
    role: Option<Role>,
    run: Option<Run>,
    reader: FlightReader,
    framing: Framing,
    fast: FastReader,
    /// I's hello for its peer, sealed and committed by the session save,
    /// waiting for the SendHello effect.
    hello: Option<(Fingerprint, Vec<u8>)>,
    /// The peer whose session the last pairing run on this link saved. While
    /// §12 framing is in force, every frame a tick releases for it also goes
    /// on the link (R7-C8, draft §7.8.5 "Over the open pairing link").
    link_peer: Option<Fingerprint>,
    /// The gate armed for the next pairing save, if any (RAM only: a boot
    /// disarms it).
    save_gate: Option<Box<dyn PairingSaveGate>>,
}

impl Wiring {
    pub(super) fn load(secret: &SecretSettings) -> Self {
        Self {
            identity: decode_identity(secret),
            role: None,
            run: None,
            reader: FlightReader::new(),
            framing: Framing::Flights,
            fast: FastReader::default(),
            hello: None,
            link_peer: None,
            save_gate: None,
        }
    }
}

/// The outputs of a refusal: RESULT failed (when `result`), then `status`
/// with no peer.
fn refused(result: bool, status: Status) -> Outputs {
    let mut outputs = Outputs::new();
    if result {
        outputs.controller(ControllerMsg::Result(PairResult::Failed).encode());
    }
    outputs.status(None, status);
    outputs
}

impl<M: Medium, E: Entropy> Node<M, E> {
    /// The pairing role for the next PAIR_START (see the module notes: the
    /// phone's user chose to scan, I, or to display, R).
    pub fn set_pairing_role(&mut self, role: Role) {
        self.wiring.role = Some(role);
    }

    /// Arm (`Some`) or disarm (`None`) the [`PairingSaveGate`] for the next
    /// session a pairing run saves on this node. It is asked once and then
    /// dropped; a boot disarms it. A gate that is never asked (the pairing
    /// failed before its save) stays armed until replaced or disarmed.
    pub fn set_pairing_save_gate(&mut self, gate: Option<Box<dyn PairingSaveGate>>) {
        self.wiring.save_gate = gate;
    }

    /// The installed certificate (§5), if any.
    #[must_use]
    pub fn certificate(&self) -> Option<&[u8]> {
        match &self.wiring.identity {
            Held::Loaded(identity) => identity.cert.as_deref().map(|cert| &cert[..]),
            _ => None,
        }
    }

    /// This device's fingerprint (§5), once a certificate is installed.
    #[must_use]
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        self.certificate()
            .and_then(|cert| cert.get(..CARD_LEN))
            .map(cert::device_fingerprint)
    }

    /// KEY_REPORT (§5 "Provisioning", §6.1): the node's `xwing_ek` for its
    /// phone. The first call draws the seed, only if the RNG startup test
    /// passed, and commits it in the global record before the message is
    /// returned; later calls report the same key.
    ///
    /// # Errors
    /// [`FailureId::P10`] when no seed exists and the RNG test failed or the
    /// draw was refused; a store error when the commit failed, and nothing is
    /// released; `Store(Parse)` when the stored identity cannot be read.
    pub fn key_report(&mut self) -> Result<Vec<Output>, CoreError> {
        match &self.wiring.identity {
            Held::Loaded(identity) => {
                let mut outputs = Outputs::new();
                outputs.controller(ControllerMsg::key_report(&identity.ek).encode());
                return Ok(outputs.into_vec());
            }
            Held::Unreadable => return Err(CoreError::Store(StoreError::Parse)),
            Held::None => {}
        }
        if !self.rng_ok {
            return Err(CoreError::Reject(FailureId::P10));
        }
        let mut buf = [0u8; SEED_LEN];
        let drawn = self.rng.fill(&mut buf);
        let seed = SecretBytes::new(buf);
        buf.zeroize();
        if drawn.is_err() {
            // The continuous test failed (§6.5): block key generation and
            // pairing from now on.
            self.rng_ok = false;
            return Err(CoreError::Reject(FailureId::P10));
        }
        let identity = Identity::from_seed(seed).ok_or(CoreError::Reject(FailureId::P10))?;
        self.store
            .commit_secret_settings(identity.encode(None), &mut self.rng)
            .map_err(CoreError::Store)?;
        let mut outputs = Outputs::new();
        outputs.controller(ControllerMsg::key_report(&identity.ek).encode());
        self.wiring.identity = Held::Loaded(identity);
        Ok(outputs.into_vec())
    }

    /// One controller message from this node's phone (§6.1). A message of
    /// unknown type, wrong length, wrong direction or undefined value is
    /// P-11: refused, and during a pairing it fails the pairing.
    pub fn on_controller(&mut self, bytes: &[u8]) -> Vec<Output> {
        self.controller_msg(bytes).into_vec()
    }

    /// [`Node::on_controller`], its outputs still held.
    fn controller_msg(&mut self, bytes: &[u8]) -> Outputs {
        let msg = match ControllerMsg::parse_from_phone(bytes) {
            Ok(msg) => msg,
            Err(_) => return self.bad_controller(),
        };
        match msg {
            ControllerMsg::CertInstall(cert) => self.cert_install(cert),
            ControllerMsg::PairStart(start) => self.pair_start(start),
            ControllerMsg::PeerVerdict(v) => self.drive(PairEvent::from_peer_verdict(v)),
            ControllerMsg::UserVerdict(v) => self.drive(PairEvent::from_user_verdict(v)),
            ControllerMsg::DeleteSession(peer) => self.delete_from_phone(&peer),
            // `parse_from_phone` refuses the node-to-phone types.
            ControllerMsg::KeyReport(_)
            | ControllerMsg::PeerCert(_)
            | ControllerMsg::SasShow(_)
            | ControllerMsg::Result(_) => self.bad_controller(),
        }
    }

    /// R7-C8 (draft §7.8.5 "Over the open pairing link"): while §12 framing
    /// is in force on the link a session was paired over, each frame a tick
    /// releases for that session also goes on the link as a §12 record, just
    /// before the same frame by carrier: one sealed frame, as the hello is
    /// (§6.4). Nothing changes while §6.2 framing is in force.
    pub(super) fn mirror_on_link(&self, outputs: &mut Outputs) {
        let Some(link_peer) = self.wiring.link_peer else {
            return;
        };
        if self.wiring.framing != Framing::FastLink {
            return;
        }
        let mut at = 0;
        while let Some(output) = outputs.get(at) {
            let record = match output {
                Output::Carrier { peer, frame } if *peer == link_peer => {
                    fast_link_record(frame).ok()
                }
                _ => None,
            };
            if let Some(record) = record {
                outputs.link_at(at, record);
                at += 1;
            }
            at += 1;
        }
    }

    /// Bytes from the pairing link. While §6.2 framing is in force they go
    /// through the flight reader to the running instance, and are ignored when
    /// no instance exists; while §12 framing is in force each record is a §7
    /// frame received as from any carrier (§6.2 revision 6).
    pub fn on_pairing_link(&mut self, bytes: &[u8]) -> Vec<Output> {
        let mut outputs = Outputs::new();
        let mut input = bytes;
        while !input.is_empty() {
            match self.wiring.framing {
                Framing::Flights => {
                    let Some(run) = self.wiring.run.as_ref() else {
                        break;
                    };
                    let expected = run.machine.expected_flight_len();
                    match self.wiring.reader.feed(&mut input, expected) {
                        ReadOutcome::NeedMore => {}
                        ReadOutcome::Flight(mut flight) => {
                            self.step(PairEvent::Flight(&flight), &mut outputs);
                            flight.zeroize();
                        }
                        ReadOutcome::Bad => self.step(PairEvent::Bad, &mut outputs),
                    }
                }
                Framing::FastLink => {
                    let max = self.config.profile.max_frame;
                    if let Some(frame) = self.wiring.fast.next(&mut input, max) {
                        outputs.append(self.carried(&frame).0);
                    }
                }
            }
        }
        outputs.into_vec()
    }

    fn bad_controller(&mut self) -> Outputs {
        if self.wiring.run.is_some() {
            return self.drive(PairEvent::BadController);
        }
        refused(false, Status::Refused(FailureId::P11))
    }

    /// CERT_INSTALL (§5, P-13).
    fn cert_install(&mut self, cert: Box<[u8; CERT_LEN]>) -> Outputs {
        let Held::Loaded(identity) = &self.wiring.identity else {
            return refused(false, Status::Refused(FailureId::P13));
        };
        if cert::check_cert_install(&cert[..], &identity.ek).is_err() {
            return refused(false, Status::Refused(FailureId::P13));
        }
        let secret = identity.encode(Some(&cert));
        if self
            .store
            .commit_secret_settings(secret, &mut self.rng)
            .is_err()
        {
            return refused(false, Status::StoreError);
        }
        if let Held::Loaded(identity) = &mut self.wiring.identity {
            identity.cert = Some(cert);
        }
        Outputs::new()
    }

    /// DELETE_SESSION (§6.1, §8; P-14 sends RESULT failed). §8 says the node
    /// "sends RESULT" after a deletion and §6.1 defines no RESULT value for
    /// it, so a deletion that succeeded sends nothing; the outputs
    /// `delete_session` returned (`Status::InboxDiscarded` for a held
    /// unmarked body, R7-C11 O-6) pass through.
    fn delete_from_phone(&mut self, peer: &Fingerprint) -> Outputs {
        match self.delete_row_of(peer) {
            Ok(outputs) => outputs,
            Err(CoreError::Reject(FailureId::P14)) => {
                refused(true, Status::Refused(FailureId::P14))
            }
            Err(_) => refused(true, Status::StoreError),
        }
    }

    /// PAIR_START: the START row of a running instance, or a fresh instance
    /// in Idle (§6.4). §6.2 framing is in force from here. A RESULT paired
    /// still owed is dropped (ruling of 2026-11-26, item 1).
    fn pair_start(&mut self, start: PairStart) -> Outputs {
        self.drop_owed_results();
        self.wiring.framing = Framing::Flights;
        self.wiring.fast.reset();
        self.wiring.link_peer = None;
        if self.wiring.run.is_some() {
            return self.drive(PairEvent::Start {
                start,
                node_entropy: None,
            });
        }
        let Some(role) = self.wiring.role else {
            return refused(true, Status::Refused(FailureId::P11));
        };
        // A device that is not provisioned has no certificate to present:
        // P-01, as the machines report an unparsable own certificate.
        let own_cert = match &self.wiring.identity {
            Held::Loaded(Identity {
                cert: Some(cert), ..
            }) => cert.to_vec(),
            _ => return refused(true, Status::PairingFailed(FailureId::P01)),
        };
        let node_entropy = self.pairing_draw();
        self.wiring.reader.reset();
        self.wiring.hello = None;
        let machine = match role {
            Role::I => Machine::I(Wiped::new()),
            Role::R => Machine::R(Wiped::new()),
        };
        self.wiring.run = Some(Run { machine, own_cert });
        let mut outputs = Outputs::new();
        self.step(
            PairEvent::Start {
                start,
                node_entropy,
            },
            &mut outputs,
        );
        outputs
    }

    /// The 32 node RNG bytes of §6.5, or `None` when the RNG test failed or
    /// the continuous test refuses the draw (the START guard fails, P-10).
    fn pairing_draw(&mut self) -> Option<SecretBytes<32>> {
        if !self.rng_ok {
            return None;
        }
        let mut buf = [0u8; 32];
        let drawn = self.rng.fill(&mut buf);
        let out = SecretBytes::new(buf);
        buf.zeroize();
        if drawn.is_err() {
            self.rng_ok = false;
            return None;
        }
        Some(out)
    }

    fn drive(&mut self, ev: PairEvent<'_>) -> Outputs {
        let mut outputs = Outputs::new();
        if self.wiring.run.is_some() {
            self.step(ev, &mut outputs);
        }
        outputs
    }

    /// One event into the running instance, then its effects carried out in
    /// order. A Done or Failed instance is discarded afterwards; Done puts the
    /// §12 framing in force (§6.2 revision 6).
    fn step(&mut self, ev: PairEvent<'_>, outputs: &mut Outputs) {
        let effects = self.machine_event(ev);
        let saved = self.carry(effects, outputs);
        let Some(run) = self.wiring.run.as_ref() else {
            return;
        };
        match run.machine.state_name() {
            "Done" => {
                if saved {
                    self.wiring.framing = Framing::FastLink;
                    self.wiring.fast.reset();
                }
                self.wiring.run = None;
            }
            "Failed" => self.wiring.run = None,
            _ => {}
        }
    }

    fn machine_event(&mut self, ev: PairEvent<'_>) -> Vec<PairEffect> {
        let super::wiring::Wiring { identity, run, .. } = &mut self.wiring;
        let (Some(run), Held::Loaded(identity)) = (run.as_mut(), &*identity) else {
            return Vec::new();
        };
        let table = self.store.table();
        let holds =
            |peer: &Fingerprint| table.entries.iter().flatten().any(|(held, _)| held == peer);
        let ctx = PairContext {
            own_cert: &run.own_cert,
            own_static: &identity.dk,
            sessions_held: table.entries.iter().flatten().count(),
            holds_session_with: &holds,
            known_bad: self.config.known_bad,
        };
        run.machine.on_event(ev, &ctx)
    }

    /// Carry out `effects` in order. Returns false when I's save failed: the
    /// effects after it (RESULT paired, the hello) are not carried out and
    /// RESULT failed is sent instead. The effects a commit's answer returns
    /// follow those of `effects`, in order. Each batch's buffer is zeroed
    /// before it is given back ([`wipe_effects`]).
    fn carry(&mut self, effects: Vec<PairEffect>, outputs: &mut Outputs) -> bool {
        let mut batches: VecDeque<Vec<PairEffect>> = VecDeque::new();
        batches.push_back(effects);
        let mut saved = true;
        while let Some(mut batch) = batches.pop_front() {
            for slot in &mut batch {
                // The session's secrets leave the batch first, where they lie:
                // moving the effect out alone would leave a copy in its
                // buffer (R10).
                let mut new = match slot {
                    PairEffect::SavePending(session) | PairEffect::SavePaired(session) => {
                        Some(Saved::take(session))
                    }
                    _ => None,
                };
                let effect = core::mem::replace(slot, PairEffect::Reject);
                if !saved {
                    continue;
                }
                self.carry_one(effect, new.take(), &mut batches, &mut saved, outputs);
            }
            wipe_effects(batch);
        }
        saved
    }

    /// One effect of [`Self::carry`]. `new` is the session a save effect
    /// carried, already taken out of it.
    fn carry_one(
        &mut self,
        effect: PairEffect,
        mut new: Option<Saved>,
        batches: &mut VecDeque<Vec<PairEffect>>,
        saved: &mut bool,
        outputs: &mut Outputs,
    ) {
        match effect {
            PairEffect::SendFlight(mut flight) => {
                let record = link_record(&flight);
                flight.zeroize();
                outputs.link(record);
            }
            PairEffect::ToPhone(msg) => outputs.controller(msg.encode()),
            PairEffect::SavePending(_) => {
                // P-15: commit before flight 4. A failed create destroys
                // what it wrote of the session (§8); the machine then
                // Fails and sends no flight 4.
                let ok = self.save(new.take(), InstallStatus::Pending, outputs);
                let ev = if ok {
                    PairEvent::CommitOk
                } else {
                    PairEvent::CommitFailed
                };
                batches.push_back(self.machine_event(ev));
            }
            PairEffect::SavePaired(_) => {
                if !self.save(new.take(), InstallStatus::Paired, outputs) {
                    *saved = false;
                    outputs.controller(ControllerMsg::Result(PairResult::Failed).encode());
                }
            }
            // Done in the same global commit as the save (I: the store's
            // `create_replacing`).
            PairEffect::EraseOldSession(_) => {}
            // §6.4: the hello goes "over the pairing link while it is still
            // connected and otherwise over the carrier". The node cannot
            // know when the link closes, so it does both with the one
            // frame the save sealed: a byte-identical copy is one
            // ciphertext, not a second use of the entry, and a link closed
            // early does not leave R Pending (controller's ruling of
            // 2026-11-22).
            PairEffect::SendHello => {
                if let Some((peer, frame)) = self.wiring.hello.take() {
                    if let Ok(record) = fast_link_record(&frame) {
                        outputs.link(record);
                    }
                    outputs.carrier(peer, frame);
                }
            }
            PairEffect::Reject => {}
            PairEffect::Fail(failure) => outputs.status(
                None,
                match failure {
                    PairFailure::Row(id) => Status::PairingFailed(id),
                    PairFailure::Cancelled | PairFailure::Restarted | PairFailure::Internal => {
                        Status::PairingStopped
                    }
                },
            ),
        }
    }

    /// Save a new session from a pairing (§8 Session creation): R Pending, I
    /// Paired. A replacement takes a free index (R7-34). R keeps an old row
    /// that is not Pending beside the new one until promotion; an old Pending
    /// row is erased in the same commit, as §6.4 erases a Pending session
    /// "when a later pairing with the same peer reaches Done on R" (S1 review
    /// B1). I removes every row of the peer in the same commit (§6.4). With
    /// two rows held, R's save is refused (P-15 at the commit). I's hello,
    /// sealed and committed here, waits for SendHello.
    fn save(
        &mut self,
        new: Option<Saved>,
        status_as: InstallStatus,
        outputs: &mut Outputs,
    ) -> bool {
        let Some(Saved {
            seed,
            peer,
            replaces,
        }) = new
        else {
            return false;
        };
        // The platform's gate (invitation single use), before any write.
        if let Some(mut gate) = self.wiring.save_gate.take() {
            if !gate.before_save(&peer) {
                drop(seed);
                return false;
            }
        }
        let old = self
            .row_of(&peer)
            .and_then(|index| u8::try_from(index).ok());
        let how = match (replaces, status_as, old) {
            (false, _, _) | (true, _, None) => CreateAs::Fresh,
            (true, InstallStatus::Pending, Some(old)) => {
                let held: Vec<SessionStatus> = self
                    .sessions()
                    .into_iter()
                    .filter(|row| row.peer == peer)
                    .map(|row| row.status)
                    .collect();
                if held == [SessionStatus::Pending] {
                    CreateAs::Replacing(old)
                } else {
                    CreateAs::Beside
                }
            }
            (true, InstallStatus::Paired, Some(old)) => CreateAs::Replacing(old),
        };
        match self.install(seed, status_as, how) {
            Ok(mut out) => {
                self.forget_owed_results(&peer);
                self.wiring.link_peer = Some(peer);
                for carrier in out.take_carriers() {
                    self.wiring.hello = Some(carrier);
                }
                outputs.append(out);
                true
            }
            Err(error) => {
                let shown = match error {
                    CoreError::Reject(FailureId::P10) | CoreError::Store(StoreError::Entropy) => {
                        Status::RngError
                    }
                    CoreError::Reject(id) => Status::PairingFailed(id),
                    _ => Status::StoreError,
                };
                outputs.shown(peer, shown);
                false
            }
        }
    }

    /// Whether a pairing instance runs (§6.4): R's phone then reads a RESULT
    /// as the answer to this ceremony, so a RESULT paired that falls due is
    /// dropped (M7FR-1; ruling of 2026-11-26, item 1).
    pub(super) fn pairing_runs(&self) -> bool {
        self.wiring.run.is_some()
    }

    /// Ruling of 2026-11-26, item 1 (M7FR-1 residue): R's phone started a
    /// ceremony, and reads the next RESULT as its answer (v0.3 §6.4: RESULT
    /// names no peer). Every RESULT paired still owed is dropped, not held;
    /// the sessions stay as they are and their status Paired, which names the
    /// peer, is still shown.
    fn drop_owed_results(&mut self) {
        for row in &mut self.rows {
            row.result_owed = false;
        }
    }

    /// M7FR-1, §6.4 lines 424 and 428: a pairing saved a session with `peer`,
    /// and R's phone now waits for that session's RESULT. A RESULT paired kept
    /// for an earlier session is dropped (it names no peer, so it would read
    /// as this one's); for the replaced rows of `peer` the kept status
    /// Paired goes too. The new session's own promotion shows both.
    fn forget_owed_results(&mut self, peer: &Fingerprint) {
        for index in 0..self.rows.len() {
            let of_peer = self.entry(index).is_some_and(|(held, _)| held == *peer);
            if let Some(row) = self.rows.get_mut(index) {
                row.result_owed = false;
                if of_peer {
                    row.promotion_owed = false;
                }
            }
        }
    }
}
