//! A node's contact table and the operations of draft §17.3 to §17.8.
//!
//! Oracle stage: every operation returns [`ContactError::Unbuilt`] and every query returns
//! an empty value. Each method names the draft section whose checks it makes, in that
//! section's order; the first failing check is the error returned, and a refused call
//! changes no state (§17.4).

use alloc::vec::Vec;
use cairn_primitives::{Entropy, SecretBytes};

use crate::{
    ColdFirst, ColdReply, ContactError, ContactView, Established, Fingerprint, IntroStep,
    RevocationOutcome, XWING_EK_LEN,
};

/// One node's §17 state (§17.4): own certificate and static seed, contact table, pending
/// cold contacts, medium-term keys, replay cache, revocation records and the highest `now`.
pub struct Contacts {
    _state: (),
}

impl Contacts {
    /// Starts from the node's own certificate and X-Wing static seed (§17.4.1): CT-01 to
    /// CT-05 on the certificate at `now`, then CT-08.
    ///
    /// # Errors
    /// The §17.10 row of the first failing check.
    pub fn new(
        _own_cert: &[u8],
        _static_seed: &SecretBytes<32>,
        _now: u64,
    ) -> Result<Contacts, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// The node's own device fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        [0u8; 32]
    }

    /// The highest time given (§17.3).
    #[must_use]
    pub fn now(&self) -> u64 {
        0
    }

    /// Raises the node's time; a lower value is ignored. Erases every medium-term key whose
    /// `not_after <= now`, with its replay cache entries (§17.3, §17.6).
    pub fn advance_time(&mut self, _now: u64) {}

    /// The entry for `peer`, including a pending cold contact (mark ColdUnverified).
    #[must_use]
    pub fn contact(&self, _peer: &Fingerprint) -> Option<ContactView> {
        None
    }

    /// Entries with a mark that count toward the contact limit (§17.4).
    #[must_use]
    pub fn contact_count(&self) -> usize {
        0
    }

    /// Entries in the replay cache (§17.8.5).
    #[must_use]
    pub fn replay_cache_len(&self) -> usize {
        0
    }

    /// Serials of the held medium-term keys, newest first (§17.6).
    #[must_use]
    pub fn medium_term_serials(&self) -> Vec<u32> {
        Vec::new()
    }

    /// Checks a peer's device certificate (§17.4.1, CT-01 to CT-06) and returns its
    /// fingerprint.
    ///
    /// # Errors
    /// The §17.10 row of the first failing check.
    pub fn check_certificate(&self, _cert: &[u8]) -> Result<Fingerprint, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Registers the card of a peer paired in person, mark Paired (§17.4.1).
    ///
    /// # Errors
    /// CT-01, CT-05, CT-06, CT-07, CT-09, CT-10, CT-11.
    pub fn add_paired(&mut self, _card: &[u8]) -> Result<Fingerprint, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// A received REVOKE (§17.5).
    ///
    /// # Errors
    /// CT-11, RV-01.
    pub fn on_revocation(&mut self, _frame: &[u8]) -> Result<RevocationOutcome, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Introducer side (§17.7.1): the introduction messages for `a` and for `b`, in that
    /// order.
    ///
    /// # Errors
    /// CT-11, IN-10, IN-03, CT-12.
    pub fn introduce(
        &mut self,
        _a: &Fingerprint,
        _b: &Fingerprint,
        _rng: &mut impl Entropy,
    ) -> Result<(Vec<u8>, Vec<u8>), ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// A received introduction message from the paired session with `from` (§17.7.1);
    /// returns the early root (§17.7.2), mark IntroducerCanRead.
    ///
    /// # Errors
    /// CT-11, then IN-01, IN-02, IN-03, IN-04, CT-09, CT-10.
    pub fn on_introduction(
        &mut self,
        _from: &Fingerprint,
        _body: &[u8],
    ) -> Result<Established, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// The radio card of an introduced peer (§17.7.3). Returns INTRO_H1 when this side is I.
    ///
    /// # Errors
    /// CT-11, then IN-05, CT-01, IN-06, CT-05, CT-06, IN-07, CT-12.
    pub fn on_intro_card(
        &mut self,
        _peer: &Fingerprint,
        _card: &[u8],
        _rng: &mut impl Entropy,
    ) -> Result<Option<Vec<u8>>, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// A received INTRO_H1, INTRO_H2 or INTRO_H3 (§17.7.4).
    ///
    /// # Errors
    /// CT-11, IN-08, IN-09, CT-12.
    pub fn on_intro_frame(
        &mut self,
        _frame: &[u8],
        _rng: &mut impl Entropy,
    ) -> Result<IntroStep, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Draws a pending medium-term X-Wing seed (32 bytes, one draw) and returns its
    /// encapsulation key for the phone to sign (§17.6 step 1).
    ///
    /// # Errors
    /// CT-11, CT-12.
    pub fn begin_medium_term_key(
        &mut self,
        _rng: &mut impl Entropy,
    ) -> Result<[u8; XWING_EK_LEN], ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Installs a signed medium-term key object for the pending seed (§17.6 step 2);
    /// returns its serial.
    ///
    /// # Errors
    /// CT-11, MK-01 to MK-06, MK-09, MK-07, MK-08.
    pub fn install_medium_term_key(&mut self, _object: &[u8]) -> Result<u32, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Sender side of a cold contact (§17.8.1, §17.8.2): the COLD_FIRST frame.
    ///
    /// # Errors
    /// CT-11, CC-01, CT-01, CT-05, CT-06, CT-07, CT-09, MK-01 to MK-06, MK-09, CT-12.
    pub fn cold_first(
        &mut self,
        _peer_card: &[u8],
        _peer_mtk: &[u8],
        _content: &[u8],
        _rng: &mut impl Entropy,
    ) -> Result<Vec<u8>, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// A received COLD_FIRST (§17.8.2).
    ///
    /// # Errors
    /// CT-11, CC-01, CC-02, CC-03, CC-04, CT-05, CT-06, CT-07, CT-09.
    pub fn on_cold_first(&mut self, _frame: &[u8]) -> Result<ColdFirst, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Recipient's reply to a pending first message (§17.8.3): the COLD_REPLY frame.
    ///
    /// # Errors
    /// CT-11, CC-06, CC-01, CT-12.
    pub fn cold_reply(
        &mut self,
        _peer: &Fingerprint,
        _content: &[u8],
        _rng: &mut impl Entropy,
    ) -> Result<Vec<u8>, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// A received COLD_REPLY (§17.8.3).
    ///
    /// # Errors
    /// CT-11, CC-01, CC-07, CT-10.
    pub fn on_cold_reply(&mut self, _frame: &[u8]) -> Result<ColdReply, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// A received COLD_CONFIRM (§17.8.4).
    ///
    /// # Errors
    /// CT-11, CC-01, CC-07, CT-10.
    pub fn on_cold_confirm(&mut self, _frame: &[u8]) -> Result<Established, ContactError> {
        Err(ContactError::Unbuilt)
    }
}
