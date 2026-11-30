//! A small sender-key group (draft §17.9), one member's view.
//!
//! Oracle stage: every operation returns [`ContactError::Unbuilt`].

use alloc::vec::Vec;
use cairn_primitives::Entropy;

use crate::{ContactError, Fingerprint, GroupEvent, GROUP_ID_LEN};

/// One member's state of one group: id, epoch, members, admin, its own sending chain and
/// the other members' receiving chains of the current epoch.
pub struct Group {
    _state: (),
}

impl Group {
    /// Creates a group with `own` as admin, epoch 1, a fresh group id and own chain
    /// (§17.9). `members` includes `own`, in any order.
    ///
    /// # Errors
    /// GR-03 (count or duplicates), GR-02 (`own` missing), CT-12.
    pub fn create(
        _own: &Fingerprint,
        _members: &[Fingerprint],
        _rng: &mut impl Entropy,
    ) -> Result<Group, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Joins from the first distribution received, `from` taken as the admin (§17.9.2,
    /// "Join").
    ///
    /// # Errors
    /// GR-01, GR-03, GR-02, CT-12.
    pub fn join(
        _own: &Fingerprint,
        _from: &Fingerprint,
        _body: &[u8],
        _rng: &mut impl Entropy,
    ) -> Result<Group, ContactError> {
        Err(ContactError::Unbuilt)
    }

    #[must_use]
    pub fn id(&self) -> [u8; GROUP_ID_LEN] {
        [0u8; GROUP_ID_LEN]
    }

    #[must_use]
    pub fn epoch(&self) -> u32 {
        0
    }

    /// Current members, ascending.
    #[must_use]
    pub fn members(&self) -> Vec<Fingerprint> {
        Vec::new()
    }

    #[must_use]
    pub fn admin(&self) -> Fingerprint {
        [0u8; 32]
    }

    /// This member's sender key distribution for `member` (§17.9.2).
    ///
    /// # Errors
    /// GR-02 when `member` is not another current member.
    pub fn distribution_for(&self, _member: &Fingerprint) -> Result<Vec<u8>, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// A received distribution from the pairwise session with `from` (§17.9.2).
    ///
    /// # Errors
    /// GR-01, GR-11, GR-03, GR-02, GR-04, GR-05, GR-06, CT-12.
    pub fn on_distribution(
        &mut self,
        _from: &Fingerprint,
        _body: &[u8],
        _rng: &mut impl Entropy,
    ) -> Result<GroupEvent, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Admin only: removes `member` and re-keys (§17.9.2, "Removal").
    ///
    /// # Errors
    /// GR-07, GR-02, GR-03, CT-12.
    pub fn remove_member(
        &mut self,
        _member: &Fingerprint,
        _rng: &mut impl Entropy,
    ) -> Result<(), ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Seals `content` at this member's next position (§17.9.3): a GROUP frame.
    ///
    /// # Errors
    /// GR-01 (empty content), GR-09.
    pub fn seal(&mut self, _content: &[u8]) -> Result<Vec<u8>, ContactError> {
        Err(ContactError::Unbuilt)
    }

    /// Opens a GROUP frame (§17.9.3): the sender and the content.
    ///
    /// # Errors
    /// GR-01, GR-08.
    pub fn open(&mut self, _frame: &[u8]) -> Result<(Fingerprint, Vec<u8>), ContactError> {
        Err(ContactError::Unbuilt)
    }
}
