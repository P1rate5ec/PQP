//! A node's contact table and the operations of draft §17.3 to §17.8.
//!
//! Each method makes its section's checks in that section's order; the first failing check
//! is the error returned. Every method computes its whole result before it changes any
//! state, so a refused call changes nothing and outputs nothing (§17.4, R9).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use cairn_core::cert::{
    identity_fingerprint, identity_public_key, parse_and_verify_certificate, parse_radio_card,
    RadioCard,
};
use cairn_core::error::FailureId;
use cairn_core::Role;
use cairn_primitives::sig::{
    ed25519_verify, mldsa65_verify, ED25519_PK_LEN, ED25519_SIG_LEN, MLDSA65_PK_LEN,
    MLDSA65_SIG_LEN,
};
use cairn_primitives::{aead, xwing, PrimError, SecretBytes};
use zeroize::Zeroizing;

use crate::kdf::{self, ColdSecrets, IntroSecrets};
use crate::{
    ct_eq, ColdFirst, ColdReply, ContactError, ContactView, Draw, Established, Fingerprint,
    IntroStep, Mark, RevocationOutcome, APP_INTRODUCTION, CARD_LEN, COLD_CONFIRM_LEN,
    COLD_CONTENT_MAX, COLD_CONTENT_MIN, COLD_FIRST_FIXED, COLD_PENDING_CAP, COLD_REPLY_FIXED,
    CONTACT_LIMIT, FP_LEN, INTRO_BODY_LEN, INTRO_H1_LEN, INTRO_H2_LEN, INTRO_H3_LEN, LABEL_MTK,
    MTK_HELD, MTK_LEN, MTK_MAX_LIFETIME_S, MTK_SIGNED_LEN, REPLAY_CAP, REVOCATION_RECORDS,
    REVOKE_LEN, SUITE, T_COLD_CONFIRM, T_COLD_FIRST, T_COLD_REPLY, T_INTRO_H1, T_INTRO_H2,
    T_INTRO_H3, T_REVOKE, VERSION, XWING_CT_LEN, XWING_EK_LEN,
};

const N0: [u8; 12] = [0u8; 12];
/// Type byte and X-Wing ciphertext: the head of INTRO_H1, INTRO_H2, COLD_FIRST, COLD_REPLY.
const HEAD: usize = 1 + XWING_CT_LEN;

type Ek = [u8; XWING_EK_LEN];
type Ct = [u8; XWING_CT_LEN];

/// Introduction progress of an entry with mark IntroducerCanRead (§17.7).
enum Intro {
    /// Introduced, no card yet.
    AwaitCard { seed: SecretBytes<32> },
    /// R, card held, waiting for INTRO_H1.
    AwaitH1 { seed: SecretBytes<32> },
    /// I, INTRO_H1 sent (it holds `ct_R`), waiting for INTRO_H2.
    AwaitH2 {
        seed: SecretBytes<32>,
        h1: Vec<u8>,
        ss_r: SecretBytes<32>,
    },
    /// R, INTRO_H2 sent, waiting for INTRO_H3.
    AwaitH3 { root: SecretBytes<32>, th: [u8; 32] },
}

/// One entry of the contact table (§17.4): it has a mark and counts toward the limit.
struct Entry {
    fp: Fingerprint,
    mark: Mark,
    card: Option<Vec<u8>>,
    intro: Option<Intro>,
}

/// A pending outgoing cold contact (§17.8.1); `first` is the COLD_FIRST sent (it holds
/// `ct1`).
struct PendingOut {
    fp: Fingerprint,
    card: Vec<u8>,
    serial: u32,
    ss1: SecretBytes<32>,
    mtk_ek: Box<Ek>,
    first: Vec<u8>,
}

/// A pending incoming cold contact (§17.8.2 step 7).
enum InState {
    Unreplied {
        serial: u32,
        ss1: SecretBytes<32>,
        mtk_ek: Box<Ek>,
        first: Vec<u8>,
    },
    Replied {
        root: SecretBytes<32>,
        th: [u8; 32],
    },
}

struct PendingIn {
    fp: Fingerprint,
    card: Vec<u8>,
    state: InState,
}

/// A medium-term key pair, in a heap block of its own that never moves: the pending key
/// becomes the held key by moving the box, so no copy of the seed is left behind in a
/// freed or reused block (review C-M2).
struct MtkKeys {
    ek: Ek,
    dk: xwing::DecapsKey,
}

/// A held medium-term key (§17.6).
struct HeldMtk {
    serial: u32,
    not_after: u64,
    keys: Box<MtkKeys>,
}

/// A revocation record (§17.5): the hash, and the fingerprint when a held card matched.
struct Record {
    h: [u8; 32],
    fp: Option<Fingerprint>,
}

/// The fields of a medium-term key object (§17.6) that its checks use.
struct MtkView<'a> {
    serial: u32,
    xwing_ek: &'a Ek,
}

// Review C-M2: the boxes in the tables are deliberate (see the fields).
#[allow(clippy::vec_box)]
/// One node's §17 state (§17.4): own certificate and static seed, contact table, pending
/// cold contacts, medium-term keys, replay cache, revocation records and the highest `now`.
pub struct Contacts {
    own_fp: Fingerprint,
    own_card: Vec<u8>,
    own_ek: Box<Ek>,
    own_rev_hash: [u8; 32],
    own_dk: xwing::DecapsKey,
    now: u64,
    revoked: bool,
    // Review C-M2: every element that holds a secret is boxed, so the table's own buffer
    // holds only pointers; `Vec::remove`, `insert` and growth then move no secret, and an
    // element is wiped in place when it is dropped.
    entries: Vec<Box<Entry>>,
    pending_out: Vec<Box<PendingOut>>,
    pending_in: Vec<Box<PendingIn>>,
    /// Newest first, at most [`MTK_HELD`].
    mtks: Vec<HeldMtk>,
    /// The one pending medium-term key (§17.6 step 1).
    pending_mtk: Option<Box<MtkKeys>>,
    /// `(replay id, serial of the key that opened it)`, oldest first.
    replay: VecDeque<([u8; 32], u32)>,
    records: VecDeque<Record>,
}

fn cert_error(f: FailureId) -> ContactError {
    match f {
        FailureId::P02 => ContactError::IdentityMismatch,
        FailureId::P03 => ContactError::BadSignature,
        FailureId::P04 => ContactError::IssuedNotBeforeExpiry,
        _ => ContactError::Malformed,
    }
}

/// CT-01 for a radio card: length, version and suite.
fn parse_card(card: &[u8]) -> Result<RadioCard<'_>, ContactError> {
    let c = parse_radio_card(card).map_err(|_| ContactError::Malformed)?;
    if c.version != VERSION || c.suite != SUITE {
        return Err(ContactError::Malformed);
    }
    Ok(c)
}

/// The `xwing_ek` of a stored card.
fn card_ek(card: &[u8]) -> Result<&Ek, ContactError> {
    parse_radio_card(card)
        .map(|c| c.xwing_ek)
        .map_err(|_| ContactError::Malformed)
}

/// The X-Wing ciphertext of a frame that starts with a type byte and one.
fn ct_of(frame: &[u8]) -> Result<&Ct, ContactError> {
    frame
        .get(1..HEAD)
        .and_then(|s| s.try_into().ok())
        .ok_or(ContactError::Malformed)
}

/// Encapsulates to a peer's key: CT-12 when the entropy fails, `bad_key` when the key
/// fails the FIPS 203 check (no stored key was checked by then).
fn encaps(
    ek: &Ek,
    rng: &mut impl Draw,
    bad_key: ContactError,
) -> Result<(Ct, SecretBytes<32>), ContactError> {
    // The key check before the draw, as `xwing::encaps` orders them.
    xwing::check_encaps_key(ek).map_err(|_| bad_key)?;
    let mut raw = Zeroizing::new([0u8; xwing::ENCAPS_SEED_LEN]);
    rng.draw(raw.as_mut_slice())?;
    let seed = SecretBytes::new(*raw);
    xwing::encaps_derand(ek, &seed).map_err(|e| match e {
        PrimError::Entropy => ContactError::Entropy,
        _ => bad_key,
    })
}

/// `head || AEAD-Seal(key, N0, aad, plaintext)`.
fn seal_frame(
    head: &[u8],
    key: &SecretBytes<32>,
    aad: &[u8],
    plaintext: &[u8],
    err: ContactError,
) -> Result<Vec<u8>, ContactError> {
    let sealed = aead::try_seal(key, &N0, aad, plaintext).map_err(|_| err)?;
    let mut out = Vec::with_capacity(head.len() + sealed.len());
    out.extend_from_slice(head);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// `type || ct`.
fn head_of(ty: u8, ct: &Ct) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEAD);
    h.push(ty);
    h.extend_from_slice(ct);
    h
}

/// Splits a medium-term key object and makes the checks against `card` (§17.6), in order:
/// MK-01, MK-02, MK-03, MK-04, MK-05, MK-06, MK-09.
fn check_mtk<'a>(
    obj: &'a [u8],
    card: &RadioCard<'_>,
    now: u64,
) -> Result<MtkView<'a>, ContactError> {
    let bad = ContactError::MtkMalformed;
    if obj.len() != MTK_LEN {
        return Err(bad);
    }
    let (&[version, suite], rest) = obj.split_first_chunk::<2>().ok_or(bad)?;
    if version != VERSION || suite != SUITE {
        return Err(bad);
    }
    let (device_fp, rest) = rest.split_first_chunk::<FP_LEN>().ok_or(bad)?;
    let (serial, rest) = rest.split_first_chunk::<4>().ok_or(bad)?;
    let (not_before, rest) = rest.split_first_chunk::<8>().ok_or(bad)?;
    let (not_after, rest) = rest.split_first_chunk::<8>().ok_or(bad)?;
    let (xwing_ek, rest) = rest.split_first_chunk::<XWING_EK_LEN>().ok_or(bad)?;
    let (ed_pk, rest) = rest.split_first_chunk::<ED25519_PK_LEN>().ok_or(bad)?;
    let (ml_pk, rest) = rest.split_first_chunk::<MLDSA65_PK_LEN>().ok_or(bad)?;
    let (sig_ed, rest) = rest.split_first_chunk::<ED25519_SIG_LEN>().ok_or(bad)?;
    let sig_ml = rest.first_chunk::<MLDSA65_SIG_LEN>().ok_or(bad)?;
    if !ct_eq(device_fp, &card.fingerprint()) {
        return Err(ContactError::MtkWrongDevice);
    }
    let ifp = identity_fingerprint(&identity_public_key(ed_pk, ml_pk));
    if !ct_eq(&ifp, card.identity_fp) {
        return Err(ContactError::MtkIdentityMismatch);
    }
    let signed = obj.get(..MTK_SIGNED_LEN).ok_or(bad)?;
    let mut m = Vec::with_capacity(LABEL_MTK.len() + MTK_SIGNED_LEN);
    m.extend_from_slice(LABEL_MTK.as_bytes());
    m.extend_from_slice(signed);
    ed25519_verify(ed_pk, &m, sig_ed).map_err(|_| ContactError::MtkBadSignature)?;
    mldsa65_verify(ml_pk, &m, sig_ml).map_err(|_| ContactError::MtkBadSignature)?;
    let nb = u64::from_be_bytes(*not_before);
    let na = u64::from_be_bytes(*not_after);
    if nb >= na || na - nb > MTK_MAX_LIFETIME_S {
        return Err(ContactError::MtkBadLifetime);
    }
    if !(nb <= now && now < na) {
        return Err(ContactError::MtkNotCurrent);
    }
    if ct_eq(xwing_ek, card.xwing_ek) {
        return Err(ContactError::MtkSameAsStatic);
    }
    Ok(MtkView {
        serial: u32::from_be_bytes(*serial),
        xwing_ek,
    })
}

/// `not_after` of a medium-term key object already checked by [`check_mtk`].
fn mtk_not_after(obj: &[u8]) -> Result<u64, ContactError> {
    let at = 2 + FP_LEN + 4 + 8;
    obj.get(at..at + 8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_be_bytes)
        .ok_or(ContactError::MtkMalformed)
}

fn role_of(own: &Fingerprint, peer: &Fingerprint) -> Role {
    if own < peer {
        Role::I
    } else {
        Role::R
    }
}

impl Contacts {
    /// Starts from the node's own certificate and X-Wing static seed (§17.4.1): CT-01 to
    /// CT-05 on the certificate at `now`, then CT-08.
    ///
    /// # Errors
    /// The §17.10 row of the first failing check.
    pub fn new(
        own_cert: &[u8],
        static_seed: &SecretBytes<32>,
        now: u64,
    ) -> Result<Contacts, ContactError> {
        let cert = parse_and_verify_certificate(own_cert).map_err(cert_error)?;
        if now >= cert.card.not_after {
            return Err(ContactError::Expired);
        }
        let (dk, ek) = xwing::keygen_derand(static_seed).map_err(|_| ContactError::KeyMismatch)?;
        if !ct_eq(&ek, cert.card.xwing_ek) {
            return Err(ContactError::KeyMismatch);
        }
        Ok(Contacts {
            own_fp: cert.fingerprint(),
            own_card: cert.card.bytes.to_vec(),
            own_ek: Box::new(ek),
            own_rev_hash: *cert.card.revocation_hash,
            own_dk: dk,
            now,
            revoked: false,
            entries: Vec::new(),
            pending_out: Vec::new(),
            pending_in: Vec::new(),
            mtks: Vec::new(),
            pending_mtk: None,
            replay: VecDeque::new(),
            records: VecDeque::new(),
        })
    }

    /// The node's own device fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.own_fp
    }

    /// The highest time given (§17.3).
    #[must_use]
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Raises the node's time; a lower value is ignored. Erases every medium-term key whose
    /// `not_after <= now`, with its replay cache entries (§17.3, §17.6).
    pub fn advance_time(&mut self, now: u64) {
        if now <= self.now {
            return;
        }
        self.now = now;
        let mut erased = Vec::new();
        self.mtks.retain(|k| {
            let keep = k.not_after > now;
            if !keep {
                erased.push(k.serial);
            }
            keep
        });
        self.replay.retain(|(_, s)| !erased.contains(s));
    }

    /// The entry for `peer`, including a pending cold contact (mark ColdUnverified).
    #[must_use]
    pub fn contact(&self, peer: &Fingerprint) -> Option<ContactView> {
        if let Some(e) = self.entry(peer) {
            return Some(ContactView {
                mark: e.mark,
                has_card: e.card.is_some(),
            });
        }
        let pending = self.pending_out.iter().any(|p| ct_eq(&p.fp, peer))
            || self.pending_in.iter().any(|p| ct_eq(&p.fp, peer));
        pending.then_some(ContactView {
            mark: Mark::ColdUnverified,
            has_card: true,
        })
    }

    /// Entries with a mark that count toward the contact limit (§17.4).
    #[must_use]
    pub fn contact_count(&self) -> usize {
        self.entries.len()
    }

    /// Entries in the replay cache (§17.8.5).
    #[must_use]
    pub fn replay_cache_len(&self) -> usize {
        self.replay.len()
    }

    /// Serials of the held medium-term keys, newest first (§17.6).
    #[must_use]
    pub fn medium_term_serials(&self) -> Vec<u32> {
        self.mtks.iter().map(|k| k.serial).collect()
    }

    // ------------------------------------------------------------ shared checks

    /// CT-11.
    fn guard(&self) -> Result<(), ContactError> {
        if self.revoked {
            Err(ContactError::OwnRevoked)
        } else {
            Ok(())
        }
    }

    fn entry(&self, fp: &Fingerprint) -> Option<&Entry> {
        self.entries.iter().find(|e| ct_eq(&e.fp, fp)).map(|e| &**e)
    }

    fn is_paired(&self, fp: &Fingerprint) -> bool {
        matches!(self.entry(fp), Some(e) if e.mark == Mark::Paired)
    }

    /// In the table or pending in either direction (CT-09).
    fn is_known(&self, fp: &Fingerprint) -> bool {
        self.contact(fp).is_some()
    }

    /// CT-05 at the node's time.
    fn check_current(&self, not_after: u64) -> Result<(), ContactError> {
        if self.now < not_after {
            Ok(())
        } else {
            Err(ContactError::Expired)
        }
    }

    /// CT-06: the card's revocation hash is recorded.
    fn check_not_revoked(&self, rev_hash: &[u8; 32]) -> Result<(), ContactError> {
        if self.records.iter().any(|r| ct_eq(&r.h, rev_hash)) {
            Err(ContactError::Revoked)
        } else {
            Ok(())
        }
    }

    fn check_limit(&self) -> Result<(), ContactError> {
        if self.entries.len() >= CONTACT_LIMIT {
            Err(ContactError::ContactLimit)
        } else {
            Ok(())
        }
    }

    fn record(&mut self, h: [u8; 32], fp: Option<Fingerprint>) {
        if self.records.len() >= REVOCATION_RECORDS {
            self.records.pop_front();
        }
        self.records.push_back(Record { h, fp });
    }

    /// Erases the held key at `idx` with its replay cache entries.
    fn erase_mtk(&mut self, idx: usize) {
        if idx < self.mtks.len() {
            let k = self.mtks.remove(idx);
            self.replay.retain(|(_, s)| *s != k.serial);
        }
    }

    // ------------------------------------------------------------ §17.4.1

    /// Checks a peer's device certificate (§17.4.1, CT-01 to CT-06) and returns its
    /// fingerprint.
    ///
    /// # Errors
    /// The §17.10 row of the first failing check.
    pub fn check_certificate(&self, cert: &[u8]) -> Result<Fingerprint, ContactError> {
        self.guard()?;
        let c = parse_and_verify_certificate(cert).map_err(cert_error)?;
        self.check_current(c.card.not_after)?;
        self.check_not_revoked(c.card.revocation_hash)?;
        Ok(c.fingerprint())
    }

    /// Registers the card of a peer paired in person, mark Paired (§17.4.1).
    ///
    /// # Errors
    /// CT-01, CT-05, CT-06, CT-07, CT-09, CT-10, CT-11.
    pub fn add_paired(&mut self, card: &[u8]) -> Result<Fingerprint, ContactError> {
        self.guard()?;
        let c = parse_card(card)?;
        self.check_current(c.not_after)?;
        self.check_not_revoked(c.revocation_hash)?;
        let fp = c.fingerprint();
        if ct_eq(&fp, &self.own_fp) {
            return Err(ContactError::OwnDevice);
        }
        if self.is_known(&fp) {
            return Err(ContactError::AlreadyContact);
        }
        self.check_limit()?;
        self.entries.push(Box::new(Entry {
            fp,
            mark: Mark::Paired,
            card: Some(card.to_vec()),
            intro: None,
        }));
        Ok(fp)
    }

    // ------------------------------------------------------------ §17.5

    /// A received REVOKE (§17.5).
    ///
    /// # Errors
    /// CT-11, RV-01.
    pub fn on_revocation(&mut self, frame: &[u8]) -> Result<RevocationOutcome, ContactError> {
        self.guard()?;
        let preimage = match frame.split_first() {
            Some((&T_REVOKE, rest)) if frame.len() == REVOKE_LEN => {
                <&[u8; 32]>::try_from(rest).map_err(|_| ContactError::RevokeMalformed)?
            }
            _ => return Err(ContactError::RevokeMalformed),
        };
        let h = kdf::revocation_hash(preimage)?;
        if ct_eq(&h, &self.own_rev_hash) {
            self.entries.clear();
            self.pending_out.clear();
            self.pending_in.clear();
            self.mtks.clear();
            self.pending_mtk = None;
            self.replay.clear();
            self.revoked = true;
            return Ok(RevocationOutcome::OwnDevice);
        }
        if self.records.iter().any(|r| ct_eq(&r.h, &h)) {
            return Ok(RevocationOutcome::AlreadyRecorded);
        }
        let matches = |card: &[u8]| {
            parse_radio_card(card)
                .map(|c| ct_eq(c.revocation_hash, &h))
                .unwrap_or(false)
        };
        // Every held card that carries `h`, not only the first one: a party controls its
        // own card's hash, so a copier must not shield the revoked device (review C-B1).
        let mut held: Vec<Fingerprint> = Vec::new();
        let cards = self
            .entries
            .iter()
            .filter_map(|e| e.card.as_deref().map(|c| (e.fp, c)))
            .chain(self.pending_out.iter().map(|p| (p.fp, p.card.as_slice())))
            .chain(self.pending_in.iter().map(|p| (p.fp, p.card.as_slice())));
        for (fp, card) in cards {
            if matches(card) && !held.iter().any(|f| ct_eq(f, &fp)) {
                held.push(fp);
            }
        }
        if held.is_empty() {
            self.record(h, None);
            return Ok(RevocationOutcome::Recorded);
        }
        let is_held = |fp: &Fingerprint| held.iter().any(|f| ct_eq(f, fp));
        self.entries.retain(|e| {
            let introduced_by_held = matches!(
                e.mark,
                Mark::IntroducerCanRead { introducer } if is_held(&introducer)
            );
            !is_held(&e.fp) && !introduced_by_held
        });
        self.pending_out.retain(|p| !is_held(&p.fp));
        self.pending_in.retain(|p| !is_held(&p.fp));
        for fp in &held {
            self.record(h, Some(*fp));
        }
        Ok(match held.as_slice() {
            [fp] => RevocationOutcome::Removed(*fp),
            _ => RevocationOutcome::RemovedSeveral(held),
        })
    }

    // ------------------------------------------------------------ §17.7

    /// Introducer side (§17.7.1): the introduction messages for `a` and for `b`, in that
    /// order.
    ///
    /// # Errors
    /// CT-11, IN-10, IN-03, CT-12.
    pub fn introduce(
        &mut self,
        a: &Fingerprint,
        b: &Fingerprint,
        rng: &mut impl Draw,
    ) -> Result<(Vec<u8>, Vec<u8>), ContactError> {
        self.guard()?;
        if !self.is_paired(a) || !self.is_paired(b) {
            return Err(ContactError::IntroNotPaired);
        }
        if ct_eq(a, b) {
            return Err(ContactError::IntroBadPeer);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.draw(seed.as_mut_slice())?;
        let msg = |peer: &Fingerprint| {
            let mut m = Vec::with_capacity(INTRO_BODY_LEN);
            m.push(APP_INTRODUCTION);
            m.push(VERSION);
            m.extend_from_slice(peer);
            m.extend_from_slice(seed.as_slice());
            m
        };
        Ok((msg(b), msg(a)))
    }

    /// A received introduction message from the paired session with `from` (§17.7.1);
    /// returns the early root (§17.7.2), mark IntroducerCanRead.
    ///
    /// # Errors
    /// CT-11, then IN-01, IN-02, IN-03, IN-04, CT-09, CT-10.
    pub fn on_introduction(
        &mut self,
        from: &Fingerprint,
        body: &[u8],
    ) -> Result<Established, ContactError> {
        self.guard()?;
        let bad = ContactError::IntroMalformed;
        if body.len() != INTRO_BODY_LEN {
            return Err(bad);
        }
        let (&[app, version], rest) = body.split_first_chunk::<2>().ok_or(bad)?;
        if app != APP_INTRODUCTION || version != VERSION {
            return Err(bad);
        }
        let (peer, rest) = rest.split_first_chunk::<FP_LEN>().ok_or(bad)?;
        let seed = rest.first_chunk::<32>().ok_or(bad)?;
        if !self.is_paired(from) {
            return Err(ContactError::IntroNotFromPaired);
        }
        if ct_eq(peer, &self.own_fp) || ct_eq(peer, from) {
            return Err(ContactError::IntroBadPeer);
        }
        if self
            .records
            .iter()
            .any(|r| r.fp.is_some_and(|f| ct_eq(&f, peer)))
        {
            return Err(ContactError::IntroPeerRevoked);
        }
        if self.is_known(peer) {
            return Err(ContactError::AlreadyContact);
        }
        self.check_limit()?;
        let role = role_of(&self.own_fp, peer);
        let (fp_i, fp_r) = match role {
            Role::I => (&self.own_fp, peer),
            Role::R => (peer, &self.own_fp),
        };
        let root = kdf::intro_early_root(from, fp_i, fp_r, seed)?;
        let mark = Mark::IntroducerCanRead { introducer: *from };
        self.entries.push(Box::new(Entry {
            fp: *peer,
            mark,
            card: None,
            intro: Some(Intro::AwaitCard {
                seed: SecretBytes::new(*seed),
            }),
        }));
        Ok(Established {
            peer: *peer,
            role,
            mark,
            th: [0u8; 32],
            root,
        })
    }

    /// The radio card of an introduced peer (§17.7.3). Returns INTRO_H1 when this side is I.
    ///
    /// # Errors
    /// CT-11, then IN-05, CT-01, IN-06, CT-05, CT-06, IN-07, CT-12.
    pub fn on_intro_card(
        &mut self,
        peer: &Fingerprint,
        card: &[u8],
        rng: &mut impl Draw,
    ) -> Result<Option<Vec<u8>>, ContactError> {
        self.guard()?;
        let idx = self
            .entries
            .iter()
            .position(|e| {
                ct_eq(&e.fp, peer)
                    && matches!(e.mark, Mark::IntroducerCanRead { .. })
                    && e.card.is_none()
                    && matches!(e.intro, Some(Intro::AwaitCard { .. }))
            })
            .ok_or(ContactError::IntroNoPending)?;
        let c = parse_card(card)?;
        if !ct_eq(&c.fingerprint(), peer) {
            return Err(ContactError::IntroWrongFingerprint);
        }
        self.check_current(c.not_after)?;
        self.check_not_revoked(c.revocation_hash)?;
        if ct_eq(c.xwing_ek, self.own_ek.as_slice()) {
            return Err(ContactError::IntroOwnKey);
        }
        let entry = self.entries.get(idx).ok_or(ContactError::IntroNoPending)?;
        let (Mark::IntroducerCanRead { introducer }, Some(Intro::AwaitCard { seed })) =
            (entry.mark, entry.intro.as_ref())
        else {
            return Err(ContactError::IntroNoPending);
        };
        let (out, next) = match role_of(&self.own_fp, peer) {
            Role::I => {
                let (ct_r, ss_r) = encaps(c.xwing_ek, rng, ContactError::Malformed)?;
                let k_h1 = kdf::intro_h1_key(
                    &introducer,
                    &self.own_fp,
                    peer,
                    seed.expose(),
                    ss_r.expose(),
                    &ct_r,
                    c.xwing_ek,
                )?;
                let head = head_of(T_INTRO_H1, &ct_r);
                let h1 = seal_frame(&head, &k_h1, &head, &[], ContactError::Malformed)?;
                let next = Intro::AwaitH2 {
                    seed: SecretBytes::new(*seed.expose()),
                    h1: h1.clone(),
                    ss_r,
                };
                (Some(h1), next)
            }
            Role::R => (
                None,
                Intro::AwaitH1 {
                    seed: SecretBytes::new(*seed.expose()),
                },
            ),
        };
        let entry = self
            .entries
            .get_mut(idx)
            .ok_or(ContactError::IntroNoPending)?;
        entry.card = Some(card.to_vec());
        entry.intro = Some(next);
        Ok(out)
    }

    /// A received INTRO_H1, INTRO_H2 or INTRO_H3 (§17.7.4).
    ///
    /// # Errors
    /// CT-11, IN-08, IN-09, CT-12.
    pub fn on_intro_frame(
        &mut self,
        frame: &[u8],
        rng: &mut impl Draw,
    ) -> Result<IntroStep, ContactError> {
        self.guard()?;
        match (frame.first().copied(), frame.len()) {
            (Some(T_INTRO_H1), INTRO_H1_LEN) => self.on_h1(frame, rng),
            (Some(T_INTRO_H2), INTRO_H2_LEN) => self.on_h2(frame),
            (Some(T_INTRO_H3), INTRO_H3_LEN) => self.on_h3(frame),
            _ => Err(ContactError::IntroFrameMalformed),
        }
    }

    /// INTRO_H1 at R.
    fn on_h1(&mut self, frame: &[u8], rng: &mut impl Draw) -> Result<IntroStep, ContactError> {
        let ct_r = ct_of(frame)?;
        let (head, tag) = frame
            .split_at_checked(HEAD)
            .ok_or(ContactError::IntroFrameMalformed)?;
        // Implicit rejection: a changed ciphertext decapsulates to an unrelated secret and
        // no tag opens; there is no separate KEM failure path.
        let ss_r = xwing::decaps(&self.own_dk, ct_r);
        let mut found = None;
        for (i, e) in self.entries.iter().enumerate() {
            let (Mark::IntroducerCanRead { introducer }, Some(Intro::AwaitH1 { seed })) =
                (e.mark, e.intro.as_ref())
            else {
                continue;
            };
            let k_h1 = kdf::intro_h1_key(
                &introducer,
                &e.fp,
                &self.own_fp,
                seed.expose(),
                ss_r.expose(),
                ct_r,
                &self.own_ek,
            )?;
            if aead::open(&k_h1, &N0, head, tag).is_ok() {
                found = Some(i);
                break;
            }
        }
        let idx = found.ok_or(ContactError::IntroNoMatch)?;
        let e = self.entries.get(idx).ok_or(ContactError::IntroNoMatch)?;
        let (Mark::IntroducerCanRead { introducer }, Some(Intro::AwaitH1 { seed }), Some(card)) =
            (e.mark, e.intro.as_ref(), e.card.as_deref())
        else {
            return Err(ContactError::IntroNoMatch);
        };
        let ek_i = card_ek(card)?;
        let (ct_i, ss_i) = encaps(ek_i, rng, ContactError::Malformed)?;
        let h2_head = head_of(T_INTRO_H2, &ct_i);
        let th = kdf::intro_transcript(frame, &h2_head)?;
        let s = IntroSecrets {
            seed: seed.expose(),
            ss_r: ss_r.expose(),
            ct_r,
            ek_r: &self.own_ek,
            ss_i: ss_i.expose(),
            ct_i: &ct_i,
            ek_i,
        };
        let root = kdf::intro_root(&introducer, &e.fp, &self.own_fp, &th, &s)?;
        let (_, k_cr) = kdf::intro_confirm_keys(&root)?;
        let h2 = seal_frame(&h2_head, &k_cr, &th, &[], ContactError::Malformed)?;
        let e = self
            .entries
            .get_mut(idx)
            .ok_or(ContactError::IntroNoMatch)?;
        e.intro = Some(Intro::AwaitH3 { root, th });
        Ok(IntroStep::Reply(h2))
    }

    /// INTRO_H2 at I.
    fn on_h2(&mut self, frame: &[u8]) -> Result<IntroStep, ContactError> {
        let ct_i = ct_of(frame)?;
        let (head, tag) = frame
            .split_at_checked(HEAD)
            .ok_or(ContactError::IntroFrameMalformed)?;
        let ss_i = xwing::decaps(&self.own_dk, ct_i);
        let mut found = None;
        for (i, e) in self.entries.iter().enumerate() {
            let (
                Mark::IntroducerCanRead { introducer },
                Some(Intro::AwaitH2 { seed, h1, ss_r }),
                Some(card),
            ) = (e.mark, e.intro.as_ref(), e.card.as_deref())
            else {
                continue;
            };
            let th = kdf::intro_transcript(h1, head)?;
            let s = IntroSecrets {
                seed: seed.expose(),
                ss_r: ss_r.expose(),
                ct_r: ct_of(h1)?,
                ek_r: card_ek(card)?,
                ss_i: ss_i.expose(),
                ct_i,
                ek_i: &self.own_ek,
            };
            let root = kdf::intro_root(&introducer, &self.own_fp, &e.fp, &th, &s)?;
            let (k_ci, k_cr) = kdf::intro_confirm_keys(&root)?;
            if aead::open(&k_cr, &N0, &th, tag).is_ok() {
                found = Some((i, introducer, th, root, k_ci));
                break;
            }
        }
        let (idx, introducer, th, root, k_ci) = found.ok_or(ContactError::IntroNoMatch)?;
        let h3 = seal_frame(&[T_INTRO_H3], &k_ci, &th, &[], ContactError::Malformed)?;
        let e = self
            .entries
            .get_mut(idx)
            .ok_or(ContactError::IntroNoMatch)?;
        let mark = Mark::IntroducedBy { introducer };
        e.mark = mark;
        e.intro = None;
        Ok(IntroStep::Done {
            established: Established {
                peer: e.fp,
                role: Role::I,
                mark,
                th,
                root,
            },
            reply: Some(h3),
        })
    }

    /// INTRO_H3 at R.
    fn on_h3(&mut self, frame: &[u8]) -> Result<IntroStep, ContactError> {
        let tag = frame.get(1..).ok_or(ContactError::IntroFrameMalformed)?;
        let mut found = None;
        for (i, e) in self.entries.iter().enumerate() {
            let (Mark::IntroducerCanRead { introducer }, Some(Intro::AwaitH3 { root, th })) =
                (e.mark, e.intro.as_ref())
            else {
                continue;
            };
            let (k_ci, _) = kdf::intro_confirm_keys(root)?;
            if aead::open(&k_ci, &N0, th, tag).is_ok() {
                found = Some((i, introducer));
                break;
            }
        }
        let (idx, introducer) = found.ok_or(ContactError::IntroNoMatch)?;
        let e = self
            .entries
            .get_mut(idx)
            .ok_or(ContactError::IntroNoMatch)?;
        // Copied out, then the held one is wiped in place (review C-M2): moving it out
        // would leave its bytes in the entry's block.
        let (root, th) = match &e.intro {
            Some(Intro::AwaitH3 { root, th }) => (SecretBytes::new(*root.expose()), *th),
            _ => return Err(ContactError::IntroNoMatch),
        };
        e.intro = None;
        let mark = Mark::IntroducedBy { introducer };
        e.mark = mark;
        Ok(IntroStep::Done {
            established: Established {
                peer: e.fp,
                role: Role::R,
                mark,
                th,
                root,
            },
            reply: None,
        })
    }

    // ------------------------------------------------------------ §17.6

    /// Draws a pending medium-term X-Wing seed (32 bytes, one draw) and returns its
    /// encapsulation key for the phone to sign (§17.6 step 1).
    ///
    /// # Errors
    /// CT-11, CT-12.
    pub fn begin_medium_term_key(
        &mut self,
        rng: &mut impl Draw,
    ) -> Result<[u8; XWING_EK_LEN], ContactError> {
        self.guard()?;
        let mut raw = Zeroizing::new([0u8; 32]);
        rng.draw(raw.as_mut_slice())?;
        let (dk, ek) =
            xwing::keygen_derand(&SecretBytes::new(*raw)).map_err(|_| ContactError::Entropy)?;
        self.pending_mtk = Some(Box::new(MtkKeys { ek, dk }));
        Ok(ek)
    }

    /// Installs a signed medium-term key object for the pending seed (§17.6 step 2);
    /// returns its serial.
    ///
    /// # Errors
    /// CT-11, MK-01 to MK-06, MK-09, MK-07, MK-08.
    pub fn install_medium_term_key(&mut self, object: &[u8]) -> Result<u32, ContactError> {
        self.guard()?;
        let own = parse_radio_card(&self.own_card).map_err(|_| ContactError::Malformed)?;
        let v = check_mtk(object, &own, self.now)?;
        match &self.pending_mtk {
            Some(p) if ct_eq(p.ek.as_slice(), v.xwing_ek) => {}
            _ => return Err(ContactError::MtkNotPending),
        }
        let newest = self.mtks.first().map_or(0, |k| k.serial);
        if v.serial <= newest {
            return Err(ContactError::MtkSerial);
        }
        let serial = v.serial;
        let not_after = mtk_not_after(object)?;
        let keys = self.pending_mtk.take().ok_or(ContactError::MtkNotPending)?;
        self.mtks.insert(
            0,
            HeldMtk {
                serial,
                not_after,
                keys,
            },
        );
        while self.mtks.len() > MTK_HELD {
            self.erase_mtk(self.mtks.len() - 1);
        }
        Ok(serial)
    }

    // ------------------------------------------------------------ §17.8

    /// Sender side of a cold contact (§17.8.1, §17.8.2): the COLD_FIRST frame.
    ///
    /// # Errors
    /// CT-11, CC-01, CT-01, CT-05, CT-06, CT-07, CT-09, MK-01 to MK-06, MK-09, CT-12.
    pub fn cold_first(
        &mut self,
        peer_card: &[u8],
        peer_mtk: &[u8],
        content: &[u8],
        rng: &mut impl Draw,
    ) -> Result<Vec<u8>, ContactError> {
        self.guard()?;
        if !(COLD_CONTENT_MIN..=COLD_CONTENT_MAX).contains(&content.len()) {
            return Err(ContactError::ColdMalformed);
        }
        let c = parse_card(peer_card)?;
        self.check_current(c.not_after)?;
        self.check_not_revoked(c.revocation_hash)?;
        let fp_b = c.fingerprint();
        if ct_eq(&fp_b, &self.own_fp) {
            return Err(ContactError::OwnDevice);
        }
        if self.is_known(&fp_b) {
            return Err(ContactError::AlreadyContact);
        }
        let v = check_mtk(peer_mtk, &c, self.now)?;
        let (ct1, ss1) = encaps(v.xwing_ek, rng, ContactError::MtkMalformed)?;
        let k1 = kdf::cold_first_key(&fp_b, v.serial, ss1.expose(), &ct1, v.xwing_ek)?;
        let mut plain = Zeroizing::new(Vec::with_capacity(CARD_LEN + content.len()));
        plain.extend_from_slice(&self.own_card);
        plain.extend_from_slice(content);
        let head = head_of(T_COLD_FIRST, &ct1);
        let frame = seal_frame(&head, &k1, &head, &plain, ContactError::ColdMalformed)?;
        if self.pending_out.len() >= COLD_PENDING_CAP {
            self.pending_out.remove(0);
        }
        self.pending_out.push(Box::new(PendingOut {
            fp: fp_b,
            card: peer_card.to_vec(),
            serial: v.serial,
            ss1,
            mtk_ek: Box::new(*v.xwing_ek),
            first: frame.clone(),
        }));
        Ok(frame)
    }

    /// A received COLD_FIRST (§17.8.2).
    ///
    /// # Errors
    /// CT-11, CC-01, CC-02, CC-03, CC-04, CT-05, CT-06, CT-07, CT-09.
    pub fn on_cold_first(&mut self, frame: &[u8]) -> Result<ColdFirst, ContactError> {
        self.guard()?;
        let min = COLD_FIRST_FIXED + COLD_CONTENT_MIN;
        let max = COLD_FIRST_FIXED + COLD_CONTENT_MAX;
        if !(min..=max).contains(&frame.len()) || frame.first() != Some(&T_COLD_FIRST) {
            return Err(ContactError::ColdMalformed);
        }
        let ct1 = ct_of(frame).map_err(|_| ContactError::ColdMalformed)?;
        let (head, sealed) = frame
            .split_at_checked(HEAD)
            .ok_or(ContactError::ColdMalformed)?;
        let rid = kdf::cold_replay_id(ct1)?;
        if self.replay.iter().any(|(r, _)| ct_eq(r, &rid)) {
            return Err(ContactError::ColdReplayed);
        }
        let mut opened = None;
        for k in &self.mtks {
            // Implicit rejection, as in the introduction: no separate KEM failure path.
            let ss1 = xwing::decaps(&k.keys.dk, ct1);
            let k1 = kdf::cold_first_key(&self.own_fp, k.serial, ss1.expose(), ct1, &k.keys.ek)?;
            if let Ok(p) = aead::open(&k1, &N0, head, sealed) {
                opened = Some((Zeroizing::new(p), k.serial, ss1, Box::new(k.keys.ek)));
                break;
            }
        }
        let (plain, serial, ss1, mtk_ek) = opened.ok_or(ContactError::ColdNoKey)?;
        let (card, content) = plain
            .split_at_checked(CARD_LEN)
            .ok_or(ContactError::ColdBadCard)?;
        let c = parse_card(card).map_err(|_| ContactError::ColdBadCard)?;
        self.check_current(c.not_after)?;
        self.check_not_revoked(c.revocation_hash)?;
        let fp = c.fingerprint();
        if ct_eq(&fp, &self.own_fp) {
            return Err(ContactError::OwnDevice);
        }
        let replied = self
            .pending_in
            .iter()
            .any(|p| ct_eq(&p.fp, &fp) && matches!(p.state, InState::Replied { .. }));
        if self.entry(&fp).is_some()
            || self.pending_out.iter().any(|p| ct_eq(&p.fp, &fp))
            || replied
        {
            return Err(ContactError::AlreadyContact);
        }
        // Accept.
        if self.replay.len() >= REPLAY_CAP {
            self.replay.pop_front();
        }
        self.replay.push_back((rid, serial));
        let pending = Box::new(PendingIn {
            fp,
            card: card.to_vec(),
            state: InState::Unreplied {
                serial,
                ss1,
                mtk_ek,
                first: frame.to_vec(),
            },
        });
        if let Some(slot) = self.pending_in.iter_mut().find(|p| ct_eq(&p.fp, &fp)) {
            *slot = pending;
        } else {
            if self.pending_in.len() >= COLD_PENDING_CAP {
                self.pending_in.remove(0);
            }
            self.pending_in.push(pending);
        }
        Ok(ColdFirst {
            peer: fp,
            content: content.to_vec(),
        })
    }

    /// Recipient's reply to a pending first message (§17.8.3): the COLD_REPLY frame.
    ///
    /// # Errors
    /// CT-11, CC-06, CC-01, CT-12.
    pub fn cold_reply(
        &mut self,
        peer: &Fingerprint,
        content: &[u8],
        rng: &mut impl Draw,
    ) -> Result<Vec<u8>, ContactError> {
        self.guard()?;
        let idx = self
            .pending_in
            .iter()
            .position(|p| ct_eq(&p.fp, peer) && matches!(p.state, InState::Unreplied { .. }))
            .ok_or(ContactError::ColdNoPending)?;
        if !(COLD_CONTENT_MIN..=COLD_CONTENT_MAX).contains(&content.len()) {
            return Err(ContactError::ColdMalformed);
        }
        let p = self
            .pending_in
            .get(idx)
            .ok_or(ContactError::ColdNoPending)?;
        let InState::Unreplied {
            serial,
            ss1,
            mtk_ek,
            first,
        } = &p.state
        else {
            return Err(ContactError::ColdNoPending);
        };
        let ek_a = card_ek(&p.card)?;
        let (ct2, ss2) = encaps(ek_a, rng, ContactError::Malformed)?;
        let head = head_of(T_COLD_REPLY, &ct2);
        let th = kdf::cold_transcript(first, &head)?;
        let s = ColdSecrets {
            serial: *serial,
            ss1: ss1.expose(),
            ct1: ct_of(first)?,
            mtk_ek,
            ss2: ss2.expose(),
            ct2: &ct2,
            ek_i: ek_a,
        };
        let k2 = kdf::cold_reply_key(&p.fp, &self.own_fp, &th, &s)?;
        let root = kdf::cold_root(&p.fp, &self.own_fp, &th, &s)?;
        let frame = seal_frame(&head, &k2, &head, content, ContactError::ColdMalformed)?;
        let p = self
            .pending_in
            .get_mut(idx)
            .ok_or(ContactError::ColdNoPending)?;
        p.state = InState::Replied { root, th };
        Ok(frame)
    }

    /// A received COLD_REPLY (§17.8.3).
    ///
    /// # Errors
    /// CT-11, CC-01, CC-07, CT-10.
    pub fn on_cold_reply(&mut self, frame: &[u8]) -> Result<ColdReply, ContactError> {
        self.guard()?;
        let min = COLD_REPLY_FIXED + COLD_CONTENT_MIN;
        let max = COLD_REPLY_FIXED + COLD_CONTENT_MAX;
        if !(min..=max).contains(&frame.len()) || frame.first() != Some(&T_COLD_REPLY) {
            return Err(ContactError::ColdMalformed);
        }
        let ct2 = ct_of(frame).map_err(|_| ContactError::ColdMalformed)?;
        let (head, sealed) = frame
            .split_at_checked(HEAD)
            .ok_or(ContactError::ColdMalformed)?;
        let ss2 = xwing::decaps(&self.own_dk, ct2);
        let mut found = None;
        for (i, p) in self.pending_out.iter().enumerate() {
            let th = kdf::cold_transcript(&p.first, head)?;
            let s = ColdSecrets {
                serial: p.serial,
                ss1: p.ss1.expose(),
                ct1: ct_of(&p.first)?,
                mtk_ek: &p.mtk_ek,
                ss2: ss2.expose(),
                ct2,
                ek_i: &self.own_ek,
            };
            let k2 = kdf::cold_reply_key(&self.own_fp, &p.fp, &th, &s)?;
            if let Ok(content) = aead::open(&k2, &N0, head, sealed) {
                let root = kdf::cold_root(&self.own_fp, &p.fp, &th, &s)?;
                found = Some((i, th, root, content));
                break;
            }
        }
        let (idx, th, root, content) = found.ok_or(ContactError::ColdNoMatch)?;
        self.check_limit()?;
        let k3 = kdf::cold_confirm_key(&root)?;
        let confirm = seal_frame(
            &[T_COLD_CONFIRM],
            &k3,
            &th,
            &[],
            ContactError::ColdMalformed,
        )?;
        if idx >= self.pending_out.len() {
            return Err(ContactError::ColdNoMatch);
        }
        let p = self.pending_out.remove(idx);
        let mark = Mark::ColdAuthenticated;
        self.entries.push(Box::new(Entry {
            fp: p.fp,
            mark,
            card: Some(p.card),
            intro: None,
        }));
        Ok(ColdReply {
            established: Established {
                peer: p.fp,
                role: Role::I,
                mark,
                th,
                root,
            },
            content,
            confirm,
        })
    }

    /// A received COLD_CONFIRM (§17.8.4).
    ///
    /// # Errors
    /// CT-11, CC-01, CC-07, CT-10.
    pub fn on_cold_confirm(&mut self, frame: &[u8]) -> Result<Established, ContactError> {
        self.guard()?;
        if frame.len() != COLD_CONFIRM_LEN || frame.first() != Some(&T_COLD_CONFIRM) {
            return Err(ContactError::ColdMalformed);
        }
        let tag = frame.get(1..).ok_or(ContactError::ColdMalformed)?;
        let mut found = None;
        for (i, p) in self.pending_in.iter().enumerate() {
            let InState::Replied { root, th } = &p.state else {
                continue;
            };
            let k3 = kdf::cold_confirm_key(root)?;
            if aead::open(&k3, &N0, th, tag).is_ok() {
                found = Some(i);
                break;
            }
        }
        let idx = found.ok_or(ContactError::ColdNoMatch)?;
        self.check_limit()?;
        if idx >= self.pending_in.len() {
            return Err(ContactError::ColdNoMatch);
        }
        let p = self.pending_in.remove(idx);
        // Copied out; the box is then dropped, which wipes the held root in place (review
        // C-M2).
        let (root, th) = match &p.state {
            InState::Replied { root, th } => (SecretBytes::new(*root.expose()), *th),
            InState::Unreplied { .. } => return Err(ContactError::ColdNoMatch),
        };
        let mark = Mark::ColdAuthenticated;
        self.entries.push(Box::new(Entry {
            fp: p.fp,
            mark,
            card: Some(p.card),
            intro: None,
        }));
        Ok(Established {
            peer: p.fp,
            role: Role::R,
            mark,
            th,
            root,
        })
    }
}
