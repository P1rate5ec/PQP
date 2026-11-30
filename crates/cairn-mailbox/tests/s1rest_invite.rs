//! S1-REST: remote single-use invitations and the five trust states (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` section 11, AI-drafted
//! 2026-11-30). AI-written, no human review. Experimental.
#![forbid(unsafe_code)]

use cairn_mailbox::invite::{
    Invitation, InviteError, InviteState, InviteToken, RECORD_LEN, TOKEN_LEN,
};
use cairn_mailbox::layer::{Draw32, Region, RegionError};
use cairn_mailbox::trust::{next_state, TrustEvent, TrustState};
use cairn_primitives::SecretBytes;

#[derive(Default)]
struct Mem {
    durable: Option<Vec<u8>>,
    fail_next: bool,
    cut_next: Option<bool>,
}

impl Region for Mem {
    fn commit(&mut self, record: &[u8]) -> Result<(), RegionError> {
        if std::mem::take(&mut self.fail_next) {
            return Err(RegionError::Refused);
        }
        if let Some(lands) = self.cut_next.take() {
            if lands {
                self.durable = Some(record.to_vec());
            }
            return Err(RegionError::PowerLost);
        }
        self.durable = Some(record.to_vec());
        Ok(())
    }
}

struct Draws(u8, bool);
impl Draw32 for Draws {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        if self.1 {
            return None;
        }
        self.0 = self.0.wrapping_add(1);
        Some(SecretBytes::new([self.0; 32]))
    }
}

const NOW: u32 = 1_800_000_000;

fn issue(region: &mut Mem, max: u8) -> (Invitation, InviteToken) {
    Invitation::issue(&mut Draws(0x40, false), region, NOW, 3_600, max).unwrap()
}

fn reboot(region: &Mem) -> Invitation {
    Invitation::boot(region.durable.as_ref().unwrap()).unwrap()
}

#[test]
fn the_token_is_the_drafts_frame_and_round_trips() {
    let mut region = Mem::default();
    let (_, token) = issue(&mut region, 3);
    let bytes = token.encode();
    assert_eq!(bytes.len(), TOKEN_LEN);
    assert_eq!(TOKEN_LEN, 53);
    assert_eq!(bytes[0], 0x01);
    assert_eq!(&bytes[1..17], &token.id);
    assert_eq!(&bytes[17..49], token.secret.expose());
    assert_eq!(&bytes[49..53], &(NOW + 3_600).to_be_bytes());
    let back = InviteToken::parse(&bytes).unwrap();
    assert_eq!(back.id, token.id);
    assert_eq!(back.secret, token.secret);
    assert_eq!(back.not_after, token.not_after);
    // I-06: length, version, not_after 0.
    assert_eq!(
        InviteToken::parse(&bytes[..52]).err(),
        Some(InviteError::I06)
    );
    let mut v = bytes.clone();
    v[0] = 2;
    assert_eq!(InviteToken::parse(&v).err(), Some(InviteError::I06));
    let mut z = bytes.clone();
    z[49..53].copy_from_slice(&[0; 4]);
    assert_eq!(InviteToken::parse(&z).err(), Some(InviteError::I06));
}

#[test]
fn issue_commits_before_the_token_is_handed_out() {
    let mut region = Mem::default();
    let (inv, token) = issue(&mut region, 3);
    assert_eq!(region.durable.as_ref().unwrap().len(), RECORD_LEN);
    assert_eq!(RECORD_LEN, 56);
    assert_eq!(inv.state(), InviteState::Open);
    assert_ne!(token.id, [0; 16]);
    let mut refusing = Mem {
        fail_next: true,
        ..Mem::default()
    };
    assert_eq!(
        Invitation::issue(&mut Draws(1, false), &mut refusing, NOW, 60, 3).err(),
        Some(InviteError::I05)
    );
    assert!(refusing.durable.is_none());
    assert_eq!(
        Invitation::issue(&mut Draws(1, true), &mut Mem::default(), NOW, 60, 3).err(),
        Some(InviteError::Draw)
    );
    assert_eq!(
        Invitation::issue(&mut Draws(1, false), &mut Mem::default(), NOW, 60, 0).err(),
        Some(InviteError::I06),
        "max_attempts 0"
    );
}

#[test]
fn an_attempt_is_counted_before_the_secret_is_given() {
    let mut region = Mem::default();
    let (mut inv, token) = issue(&mut region, 3);
    let os = inv.begin_attempt(&mut region, &token.id, NOW).unwrap();
    assert_eq!(os, token.secret, "the token's secret is the pairing's os");
    assert_eq!(inv.attempts(), 1);
    assert_eq!(reboot(&region).attempts(), 1, "committed");
    // A refused commit gives nothing and counts nothing.
    region.fail_next = true;
    assert_eq!(
        inv.begin_attempt(&mut region, &token.id, NOW).err(),
        Some(InviteError::I05)
    );
    assert_eq!(reboot(&region).attempts(), 1);
    // A power loss in the commit: the next boot reads what landed.
    region.cut_next = Some(true);
    assert_eq!(
        inv.begin_attempt(&mut region, &token.id, NOW).err(),
        Some(InviteError::PowerLost)
    );
    assert_eq!(reboot(&region).attempts(), 2);
}

#[test]
fn another_id_is_refused_and_not_counted() {
    let mut region = Mem::default();
    let (mut inv, token) = issue(&mut region, 3);
    let mut other = token.id;
    other[0] ^= 1;
    assert_eq!(
        inv.begin_attempt(&mut region, &other, NOW).err(),
        Some(InviteError::I01)
    );
    assert_eq!(inv.attempts(), 0);
}

#[test]
fn the_attempt_limit_exhausts_the_invitation_and_erases_its_secret() {
    let mut region = Mem::default();
    let (mut inv, token) = issue(&mut region, 3);
    for _ in 0..3 {
        inv.begin_attempt(&mut region, &token.id, NOW).unwrap();
        inv.fail_attempt(&mut region).unwrap();
    }
    assert_eq!(inv.state(), InviteState::Exhausted);
    assert_eq!(
        inv.begin_attempt(&mut region, &token.id, NOW).err(),
        Some(InviteError::I04)
    );
    let record = region.durable.clone().unwrap();
    assert_eq!(&record[24..56], &[0; 32], "the secret is erased");
    let mut back = reboot(&region);
    assert_eq!(back.state(), InviteState::Exhausted);
    assert_eq!(
        back.begin_attempt(&mut region, &token.id, NOW).err(),
        Some(InviteError::I04)
    );
}

#[test]
fn an_expired_invitation_is_refused_and_erased() {
    let mut region = Mem::default();
    let (mut inv, token) = issue(&mut region, 3);
    assert!(inv
        .begin_attempt(&mut region, &token.id, NOW + 3_600)
        .is_ok());
    inv.fail_attempt(&mut region).unwrap();
    assert_eq!(
        inv.begin_attempt(&mut region, &token.id, NOW + 3_601).err(),
        Some(InviteError::I03)
    );
    assert_eq!(reboot(&region).state(), InviteState::Expired);
    assert_eq!(&region.durable.clone().unwrap()[24..56], &[0; 32]);
}

#[test]
fn an_invitation_is_used_once() {
    let mut region = Mem::default();
    let (mut inv, token) = issue(&mut region, 3);
    inv.begin_attempt(&mut region, &token.id, NOW).unwrap();
    // Consumed before the new session is committed.
    inv.consume(&mut region).unwrap();
    assert_eq!(inv.state(), InviteState::Used);
    assert_eq!(
        inv.begin_attempt(&mut region, &token.id, NOW).err(),
        Some(InviteError::I02)
    );
    let mut back = reboot(&region);
    assert_eq!(
        back.begin_attempt(&mut region, &token.id, NOW).err(),
        Some(InviteError::I02)
    );
    // Consume needs an attempt in progress.
    let (mut fresh, _) = issue(&mut Mem::default(), 3);
    assert_eq!(
        fresh.consume(&mut Mem::default()).err(),
        Some(InviteError::NoAttempt)
    );
}

#[test]
fn a_power_loss_at_consume_never_leaves_a_second_use() {
    for lands in [false, true] {
        let mut region = Mem::default();
        let (mut inv, token) = issue(&mut region, 3);
        inv.begin_attempt(&mut region, &token.id, NOW).unwrap();
        region.cut_next = Some(lands);
        assert_eq!(inv.consume(&mut region).err(), Some(InviteError::PowerLost));
        // The pairing did not complete (consume failed). After the boot the
        // invitation is used (the commit landed) or open with the attempt
        // counted; never used and open at once.
        let back = reboot(&region);
        if lands {
            assert_eq!(back.state(), InviteState::Used);
        } else {
            assert_eq!((back.state(), back.attempts()), (InviteState::Open, 1));
        }
    }
    // A refused consume: the pairing must not complete.
    let mut region = Mem::default();
    let (mut inv, token) = issue(&mut region, 3);
    inv.begin_attempt(&mut region, &token.id, NOW).unwrap();
    region.fail_next = true;
    assert_eq!(inv.consume(&mut region).err(), Some(InviteError::I05));
}

#[test]
fn an_unreadable_record_is_refused() {
    let mut region = Mem::default();
    let _ = issue(&mut region, 3);
    let good = region.durable.clone().unwrap();
    assert!(Invitation::boot(&good[..55]).is_err());
    let mut bad_state = good.clone();
    bad_state[17] = 9;
    assert_eq!(Invitation::boot(&bad_state).err(), Some(InviteError::I06));
    let mut bad_max = good.clone();
    bad_max[19] = 0;
    assert_eq!(Invitation::boot(&bad_max).err(), Some(InviteError::I06));
}

// ------------------------------------------------------------ trust states

#[test]
fn the_trust_transitions_are_exactly_the_drafts_table() {
    use TrustEvent::*;
    use TrustState::*;
    let allowed: &[(Option<TrustState>, TrustEvent, TrustState)] = &[
        (None, Invite, Invited),
        (None, PairedInPerson, Verified),
        (Some(Invited), PairedByInvitation, Authenticated),
        (Some(Changed), PairedByInvitation, Authenticated),
        (Some(Authenticated), Confirmed, Verified),
        (Some(Changed), Confirmed, Verified),
        (Some(Authenticated), KeyChanged, Changed),
        (Some(Verified), KeyChanged, Changed),
        (Some(Invited), Revoke, Revoked),
        (Some(Authenticated), Revoke, Revoked),
        (Some(Verified), Revoke, Revoked),
        (Some(Changed), Revoke, Revoked),
    ];
    let froms = [
        None,
        Some(Invited),
        Some(Authenticated),
        Some(Verified),
        Some(Changed),
        Some(Revoked),
    ];
    let events = [
        Invite,
        PairedByInvitation,
        PairedInPerson,
        Confirmed,
        KeyChanged,
        Revoke,
    ];
    for from in froms {
        for event in events {
            let want = allowed
                .iter()
                .find(|(f, e, _)| *f == from && *e == event)
                .map(|(_, _, to)| *to);
            assert_eq!(next_state(from, event).ok(), want, "{from:?} + {event:?}");
        }
    }
}

#[test]
fn only_verified_is_shown_as_equal_to_an_in_person_pairing() {
    for state in [
        TrustState::Invited,
        TrustState::Authenticated,
        TrustState::Changed,
        TrustState::Revoked,
    ] {
        assert!(!state.equals_in_person(), "{state:?}");
    }
    assert!(TrustState::Verified.equals_in_person());
}

// ------------------------------------------------- binding into the root

/// Draft 11.1: the secret enters the pairing as the optical secret `os` of the
/// existing `PAIR_START` (optical mode), on both sides; the core is unchanged.
#[test]
fn both_sides_start_the_pairing_with_the_invitation_secret_as_os() {
    use cairn_core::controller::Mode;
    use cairn_mailbox::invite::pair_start;
    let mut region = Mem::default();
    let (mut inv, token) = issue(&mut region, 3);
    let inviter_os = inv.begin_attempt(&mut region, &token.id, NOW).unwrap();
    let inviter = pair_start(inviter_os, SecretBytes::new([1; 32]));
    let invitee = pair_start(
        SecretBytes::new(*token.secret.expose()),
        SecretBytes::new([2; 32]),
    );
    assert_eq!(inviter.mode, Mode::Optical);
    assert_eq!(invitee.mode, Mode::Optical);
    assert_eq!(inviter.os, invitee.os);
    assert_eq!(inviter.os, token.secret);
}
