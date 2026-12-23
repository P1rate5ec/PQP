//! A test-only phone: it holds an identity (Ed25519 plus ML-DSA-65 secret keys), signs
//! device certificates (specification §5) and plays the phone's side of the controller
//! link (§6.1) for tests. Host only. Signing keys exist here and nowhere in `cairn-core`.
//!
//! Every key is deterministic from the seed given to [`Phone::from_seed`]: the seed drives
//! a ChaCha8 stream from which the Ed25519 secret key, the ML-DSA-65 key-generation seed
//! (FIPS 204 `ML-DSA.KeyGen_internal`), revocation preimages and phone entropy are drawn
//! in a fixed order. ML-DSA-65 signing uses the deterministic variant with the empty
//! context string, as §5 requires of the signature it verifies.
//!
//! This crate does not depend on `cairn-core`, so the constants below are copied here
//! from the frozen specification (`docs/spec/cairn-wire-v0.3.md`, line numbers cited) and
//! `cairn-core`'s tests check the certificates and messages built here against its own
//! parser.

use cairn_primitives::hash::sha256;
use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// `cairn/v1/fp/identity`, spec line 73.
pub const LABEL_FP_IDENTITY: &str = "cairn/v1/fp/identity";
/// `cairn/v1/cert`, spec line 75.
pub const LABEL_CERT: &str = "cairn/v1/cert";
/// `cairn/v1/revoke`, spec line 76.
pub const LABEL_REVOKE: &str = "cairn/v1/revoke";
/// Version byte of the identity public key and of the radio card, spec lines 137 and 150.
pub const VERSION: u8 = 0x01;
/// Suite byte, spec lines 138 and 151.
pub const SUITE: u8 = 0x01;
/// Radio card length, spec line 157.
pub const CARD_LEN: usize = 1290;
/// Device certificate length, spec line 172.
pub const CERT_LEN: usize = 6655;
/// X-Wing encapsulation key length (`xwing_ek`), spec line 234 (KEY_REPORT body).
pub const XWING_EK_LEN: usize = 1216;
/// Controller message types, spec lines 234 to 242.
pub const MSG_KEY_REPORT: u8 = 0x01;
pub const MSG_CERT_INSTALL: u8 = 0x02;
pub const MSG_PAIR_START: u8 = 0x03;
pub const MSG_PEER_VERDICT: u8 = 0x05;
pub const MSG_USER_VERDICT: u8 = 0x07;
pub const MSG_DELETE_SESSION: u8 = 0x09;

/// Offset of `not_after` in the radio card: version, suite, xwing_ek, identity_fp and
/// revocation_hash come first (spec lines 150 to 155).
const NOT_AFTER_OFFSET: usize = 1 + 1 + XWING_EK_LEN + 32 + 32;
/// Length of the signed part after the card: ed25519_pk, mldsa65_pk, issued_at (spec
/// lines 166 to 168).
const SIGNED_TAIL_LEN: usize = 32 + MLDSA65_PK_LEN + 8;
const MLDSA65_PK_LEN: usize = 1952;

/// A phone with one identity.
pub struct Phone {
    ed: SigningKey,
    mldsa: ExpandedSigningKey<MlDsa65>,
    ed_pk: [u8; 32],
    mldsa_pk: Vec<u8>,
    rng: ChaCha8Rng,
}

impl Phone {
    /// A phone whose identity and later draws are fixed by `seed`.
    #[must_use]
    pub fn from_seed(seed: u64) -> Phone {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut ed_secret = [0u8; 32];
        rng.fill_bytes(&mut ed_secret);
        let mut xi = [0u8; 32];
        rng.fill_bytes(&mut xi);
        let ed = SigningKey::from_bytes(&ed_secret);
        let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&xi.into());
        let ed_pk = ed.verifying_key().to_bytes();
        let mldsa_pk = mldsa.verifying_key().encode().to_vec();
        Phone {
            ed,
            mldsa,
            ed_pk,
            mldsa_pk,
            rng,
        }
    }

    /// The identity public key frame of §5: version, suite, Ed25519 key, ML-DSA-65 key.
    #[must_use]
    pub fn identity_public_key(&self) -> Vec<u8> {
        let mut out = vec![VERSION, SUITE];
        out.extend_from_slice(&self.ed_pk);
        out.extend_from_slice(&self.mldsa_pk);
        out
    }

    /// `identity_fp = SHA-256("cairn/v1/fp/identity" || identity public key)` (spec line 144).
    #[must_use]
    pub fn identity_fp(&self) -> [u8; 32] {
        sha256(&[LABEL_FP_IDENTITY.as_bytes(), &self.identity_public_key()])
    }

    /// A radio card for `xwing_ek` with this identity's fingerprint and a fresh revocation
    /// hash (`SHA-256("cairn/v1/revoke" || preimage)`, spec line 154).
    #[must_use]
    pub fn card(&mut self, xwing_ek: &[u8], not_after: u64) -> Vec<u8> {
        let mut preimage = [0u8; 32];
        self.rng.fill_bytes(&mut preimage);
        let mut out = vec![VERSION, SUITE];
        out.extend_from_slice(xwing_ek);
        out.extend_from_slice(&self.identity_fp());
        out.extend_from_slice(&sha256(&[LABEL_REVOKE.as_bytes(), &preimage]));
        out.extend_from_slice(&not_after.to_be_bytes());
        out
    }

    /// The signed part of a certificate for `card`: `card || ed25519_pk || mldsa65_pk ||
    /// issued_at` (spec line 174 without the label).
    #[must_use]
    pub fn certificate_body(&self, card: &[u8], issued_at: u64) -> Vec<u8> {
        let mut out = card.to_vec();
        out.extend_from_slice(&self.ed_pk);
        out.extend_from_slice(&self.mldsa_pk);
        out.extend_from_slice(&issued_at.to_be_bytes());
        out
    }

    /// Signs `body` as given (a test may have altered it) and returns `body || sig_ed25519
    /// || sig_mldsa65`. Both signatures are over `"cairn/v1/cert" || body`.
    ///
    /// # Panics
    /// If deterministic ML-DSA-65 signing fails, which FIPS 204 makes negligibly rare.
    #[must_use]
    pub fn sign_body(&self, body: &[u8]) -> Vec<u8> {
        self.sign_labelled(LABEL_CERT, body)
    }

    /// `body || sig_ed25519 || sig_mldsa65`, both signatures over `label || body`: the
    /// certificate's shape under another signature domain, such as the draft §17.6
    /// medium-term key object (`cairn/v1/mtk`, `docs/spec-drafts/v0.4/contacts.md`).
    ///
    /// # Panics
    /// If deterministic ML-DSA-65 signing fails, which FIPS 204 makes negligibly rare.
    #[must_use]
    pub fn sign_labelled(&self, label: &str, body: &[u8]) -> Vec<u8> {
        let mut m = label.as_bytes().to_vec();
        m.extend_from_slice(body);
        let sig_ed = self.ed.sign(&m).to_bytes();
        let sig_ml = self
            .mldsa
            .sign_deterministic(&m, &[])
            .expect("ML-DSA-65 deterministic signing")
            .encode();
        let mut out = body.to_vec();
        out.extend_from_slice(&sig_ed);
        out.extend_from_slice(sig_ml.as_slice());
        out
    }

    /// A valid certificate for `xwing_ek`.
    #[must_use]
    pub fn issue_certificate(
        &mut self,
        xwing_ek: &[u8],
        issued_at: u64,
        not_after: u64,
    ) -> Vec<u8> {
        let card = self.card(xwing_ek, not_after);
        let body = self.certificate_body(&card, issued_at);
        self.sign_body(&body)
    }

    /// Provisioning (§5): answers a KEY_REPORT controller message with a CERT_INSTALL
    /// message, or returns `None` for anything else.
    #[must_use]
    pub fn on_key_report(&mut self, msg: &[u8], issued_at: u64, not_after: u64) -> Option<Vec<u8>> {
        let (&kind, ek) = msg.split_first()?;
        if kind != MSG_KEY_REPORT || ek.len() != XWING_EK_LEN {
            return None;
        }
        let mut out = vec![MSG_CERT_INSTALL];
        out.extend_from_slice(&self.issue_certificate(ek, issued_at, not_after));
        Some(out)
    }

    /// 32 bytes of phone entropy from this phone's stream.
    pub fn entropy(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.rng.fill_bytes(&mut out);
        out
    }

    /// A PAIR_START message (§6.1): version 0x01, `mode`, `os`, phone entropy. Returns the
    /// message and the entropy it carries.
    pub fn pair_start(&mut self, mode: u8, os: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
        let entropy = self.entropy();
        let mut out = vec![MSG_PAIR_START, VERSION, mode];
        out.extend_from_slice(os);
        out.extend_from_slice(&entropy);
        (out, entropy)
    }

    /// A PEER_VERDICT message: the phone checks the peer certificate's `not_after` against
    /// its clock `now` (§5, "Expiry and clocks"). 0x00 reject if it has expired or is not a
    /// certificate, 0x02 accept and replace if `replace`, else 0x01 accept.
    #[must_use]
    pub fn peer_verdict(&self, peer_cert: &[u8], now: u64, replace: bool) -> Vec<u8> {
        let not_after = peer_cert
            .get(NOT_AFTER_OFFSET..NOT_AFTER_OFFSET + 8)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_be_bytes);
        let verdict = match not_after {
            Some(t) if peer_cert.len() == CERT_LEN && now < t => {
                if replace {
                    0x02
                } else {
                    0x01
                }
            }
            _ => 0x00,
        };
        vec![MSG_PEER_VERDICT, verdict]
    }

    /// A USER_VERDICT message: 0x00 SAS rejected, 0x01 SAS confirmed, 0x02 cancel.
    #[must_use]
    pub fn user_verdict(&self, value: u8) -> Vec<u8> {
        vec![MSG_USER_VERDICT, value]
    }

    /// A DELETE_SESSION message naming `fingerprint`.
    #[must_use]
    pub fn delete_session(&self, fingerprint: &[u8; 32]) -> Vec<u8> {
        let mut out = vec![MSG_DELETE_SESSION];
        out.extend_from_slice(fingerprint);
        out
    }
}

/// Length of the signed part of a certificate (card plus the signed tail).
pub const CERT_BODY_LEN: usize = CARD_LEN + SIGNED_TAIL_LEN;
