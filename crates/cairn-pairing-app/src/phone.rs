//! The phone's pairing messages on the controller link (spec §6.1), built and parsed with
//! cairn-core's `ControllerMsg`.

use cairn_core::cert::parse_and_verify_certificate;
use cairn_core::controller::{ControllerMsg, Mode, PairStart, Verdict};
use cairn_primitives::SecretBytes;
use zeroize::Zeroizing;

use crate::{draw, AppError, OpticalSecret, RandomSource};

/// PAIR_START in optical mode (spec §6.1): `os` and 32 bytes of fresh phone entropy. The
/// secret is consumed, so the phone keeps no copy once the message is built (review2
/// N6); the returned message is wiped on drop.
///
/// # Errors
/// [`AppError::Rng`].
pub fn pair_start(
    os: OpticalSecret,
    rng: &mut impl RandomSource,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let entropy = draw::<32>(rng)?;
    let msg = ControllerMsg::PairStart(PairStart {
        mode: Mode::Optical,
        os: SecretBytes::new(*os.expose()),
        phone_entropy: SecretBytes::new(*entropy),
    });
    Ok(Zeroizing::new(msg.encode()))
}

/// PEER_VERDICT for a PEER_CERT controller message from the node. The phone has the clock
/// (spec §5 "Expiry and clocks"): accept (0x01, or 0x02 with `replace`) only a
/// certificate that is valid by spec §5 and whose `not_after` is after `now`; reject
/// (0x00) anything else, including a message that is not a PEER_CERT.
#[must_use]
pub fn peer_verdict(peer_cert_msg: &[u8], now: u64, replace: bool) -> Vec<u8> {
    let ok = match ControllerMsg::parse_from_node(peer_cert_msg) {
        Ok(ControllerMsg::PeerCert(cert)) => {
            parse_and_verify_certificate(&cert[..]).is_ok_and(|c| now < c.card.not_after)
        }
        _ => false,
    };
    let verdict = match (ok, replace) {
        (false, _) => Verdict::Reject,
        (true, false) => Verdict::Accept,
        (true, true) => Verdict::AcceptReplace,
    };
    ControllerMsg::PeerVerdict(verdict).encode()
}
