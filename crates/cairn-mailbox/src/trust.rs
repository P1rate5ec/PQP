//! The five trust states of a contact and their allowed transitions (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` section 11.3, AI-drafted
//! 2026-11-30). Unit S1-REST; AI-written, no human review.
//!
//! Experimental: do not rely on this for safety. Where the state is stored is
//! not defined yet.

/// A contact's trust state (draft 11.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrustState {
    /// An invitation exists for this contact; nothing is paired.
    Invited,
    /// Paired through an invitation; the root holds the invitation secret.
    Authenticated,
    /// Paired in person, or confirmed later in person or by SAS.
    Verified,
    /// The peer's fingerprint changed: a new pairing replaced the session.
    Changed,
    /// Deleted, or the invitation expired, was exhausted or cancelled. Terminal.
    Revoked,
}

impl TrustState {
    /// Only `Verified` may be shown as equal to an in-person pairing.
    #[must_use]
    pub fn equals_in_person(self) -> bool {
        self == TrustState::Verified
    }
}

/// What can happen to a contact (draft 11.3, the "Event" column).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrustEvent {
    Invite,
    PairedByInvitation,
    PairedInPerson,
    /// Confirmed in person or by SAS: the user's action, never automatic.
    Confirmed,
    KeyChanged,
    /// Revoked, deleted, or the invitation expired, was exhausted or cancelled.
    Revoke,
}

/// A transition the table does not allow; the state does not change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadTransition;

/// The state after `event` from `from` (`None`: no state yet), exactly as the
/// table of draft 11.3 allows.
///
/// # Errors
/// `BadTransition` for any other pair.
pub fn next_state(
    from: Option<TrustState>,
    event: TrustEvent,
) -> Result<TrustState, BadTransition> {
    use TrustEvent as E;
    use TrustState as S;
    match (from, event) {
        (None, E::Invite) => Ok(S::Invited),
        (None, E::PairedInPerson) => Ok(S::Verified),
        (Some(S::Invited | S::Changed), E::PairedByInvitation) => Ok(S::Authenticated),
        (Some(S::Authenticated | S::Changed), E::Confirmed) => Ok(S::Verified),
        (Some(S::Authenticated | S::Verified), E::KeyChanged) => Ok(S::Changed),
        (Some(S::Invited | S::Authenticated | S::Verified | S::Changed), E::Revoke) => {
            Ok(S::Revoked)
        }
        _ => Err(BadTransition),
    }
}
