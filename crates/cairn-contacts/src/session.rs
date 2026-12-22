//! P2-SESSION: the §7 session derived from an Established `(peer, role, mark, th, root)`
//! (draft §17.4, §17.13). AI-written, no human review.
//!
//! Proposed ruling P2S-3 (not adopted by the owner): `root` takes the place of v0.3's RK0
//! and `th` of its transcript hash. `S_0` and `B_init` are expanded from `root` under the
//! v0.3 §6.3 labels, as a pairing expands them from RK0. A pairing also carries R's initial
//! classical ratchet key `X_0` in flight 2; no contact handshake frame carries one, so
//! both sides expand `x_0` from `root` under the new label [`LABEL_CONTACT_X0`] and R
//! holds it. The first ratchet step therefore adds nothing that `root` does not already
//! give (I knows `x_0` too); from the second step on, each step's X25519 secret is fresh
//! as in a paired session. No frame and no frozen derivation changes.

use cairn_core::labels::{LABEL_SESSION_BRAID_INIT, LABEL_SESSION_CLASSICAL_ROOT};
use cairn_core::FullSeed;
use cairn_primitives::{hkdf_expand_sha256, x25519, SecretBytes};
use zeroize::Zeroizing;

use crate::{ContactError, Established, Fingerprint, Role};

/// HKDF info of R's initial classical ratchet secret `x_0` of a contact session
/// (proposed ruling P2S-3; not in the v0.3 registry or the §17.2 table).
pub const LABEL_CONTACT_X0: &str = "cairn/v1/contact/x0";

fn expand(root: &SecretBytes<32>, label: &str) -> Result<SecretBytes<32>, ContactError> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_expand_sha256(root, label.as_bytes(), out.as_mut_slice())
        .map_err(|_| ContactError::Malformed)?;
    Ok(SecretBytes::new(*out))
}

/// The seed of `Node::install_session` for `est`, `own` being this node's fingerprint.
///
/// # Errors
/// CT-01 (`Malformed`) if an expansion fails, which HKDF-SHA-256 does not for 32 bytes.
pub fn session_seed(own: &Fingerprint, est: &Established) -> Result<FullSeed, ContactError> {
    let s0 = expand(&est.root, LABEL_SESSION_CLASSICAL_ROOT)?;
    let b_init = expand(&est.root, LABEL_SESSION_BRAID_INIT)?;
    let x0 = expand(&est.root, LABEL_CONTACT_X0)?;
    let (fp_i, fp_r) = match est.role {
        Role::I => (*own, est.peer),
        Role::R => (est.peer, *own),
    };
    Ok(FullSeed {
        role: est.role,
        s0,
        th: est.th,
        fp_i,
        fp_r,
        x0_public: x25519::public_key(&x0),
        x0_secret: (est.role == Role::R).then_some(x0),
        b_init,
    })
}
