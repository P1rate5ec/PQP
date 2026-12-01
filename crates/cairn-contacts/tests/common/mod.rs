//! Shared fixtures for the cairn-contacts oracle (draft v0.4 contacts, §17).
//! AI-written, no human review.
//!
//! A test identity signs device certificates (v0.3 §5, label `cairn/v1/cert`) and
//! medium-term key objects (§17.6, label `cairn/v1/mtk`) with Ed25519 and deterministic
//! ML-DSA-65 (empty context), as `cairn-sim`'s test phone does. Every key is derived from a
//! small integer tag, so every run is the same. Signing keys exist only here.
#![allow(dead_code)]

use cairn_contacts::*;
use cairn_core::cert::{device_fingerprint, identity_fingerprint};
use cairn_core::labels::{LABEL_CERT, LABEL_REVOKE};
use cairn_primitives::hash::sha256;
use cairn_primitives::{xwing, Entropy, PrimError};
use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa65};

/// The time every fixture starts at (2027-01-15).
pub const NOW: u64 = 1_800_000_000;
pub const DAY: u64 = 86_400;

/// Deterministic entropy: SHA-256(seed || counter) blocks.
pub struct TestRng {
    seed: [u8; 32],
    ctr: u64,
}

impl TestRng {
    pub fn new(tag: u64) -> TestRng {
        TestRng {
            seed: sha256(&[b"cairn-contacts test rng", &tag.to_be_bytes()]),
            ctr: 0,
        }
    }
}

impl Entropy for TestRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        for chunk in out.chunks_mut(32) {
            let block = sha256(&[&self.seed, &self.ctr.to_be_bytes()]);
            self.ctr += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

/// Gives exactly these bytes, in order, then fails.
pub struct ScriptRng {
    data: Vec<u8>,
    pos: usize,
}

impl ScriptRng {
    pub fn new(data: &[u8]) -> ScriptRng {
        ScriptRng {
            data: data.to_vec(),
            pos: 0,
        }
    }
}

impl Entropy for ScriptRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        let end = self.pos + out.len();
        if end > self.data.len() {
            return Err(PrimError::Entropy);
        }
        out.copy_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

/// Always fails.
pub struct FailRng;

impl Entropy for FailRng {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), PrimError> {
        Err(PrimError::Entropy)
    }
}

/// A test identity (Ed25519 + ML-DSA-65), deterministic from `tag`.
pub struct Identity {
    ed: SigningKey,
    ml: ExpandedSigningKey<MlDsa65>,
    pub ed_pk: [u8; 32],
    pub ml_pk: Vec<u8>,
}

impl Identity {
    pub fn new(tag: u64) -> Identity {
        let ed = SigningKey::from_bytes(&sha256(&[b"test identity ed25519", &tag.to_be_bytes()]));
        let xi = sha256(&[b"test identity ml-dsa-65", &tag.to_be_bytes()]);
        let ml = ExpandedSigningKey::<MlDsa65>::from_seed(&xi.into());
        let ed_pk = ed.verifying_key().to_bytes();
        let ml_pk = ml.verifying_key().encode().to_vec();
        Identity {
            ed,
            ml,
            ed_pk,
            ml_pk,
        }
    }

    /// v0.3 §5 identity public key frame.
    pub fn public_key(&self) -> Vec<u8> {
        let mut out = vec![VERSION, SUITE];
        out.extend_from_slice(&self.ed_pk);
        out.extend_from_slice(&self.ml_pk);
        out
    }

    pub fn fp(&self) -> [u8; 32] {
        identity_fingerprint(&self.public_key())
    }

    /// `body || Ed25519(label || body) || ML-DSA-65(label || body)`.
    pub fn sign(&self, label: &str, body: &[u8]) -> Vec<u8> {
        let mut m = label.as_bytes().to_vec();
        m.extend_from_slice(body);
        let sig_ed = self.ed.sign(&m).to_bytes();
        let sig_ml = self.ml.sign_deterministic(&m, &[]).unwrap().encode();
        let mut out = body.to_vec();
        out.extend_from_slice(&sig_ed);
        out.extend_from_slice(sig_ml.as_slice());
        out
    }
}

pub fn revocation_hash_ref(preimage: &[u8; 32]) -> [u8; 32] {
    sha256(&[LABEL_REVOKE.as_bytes(), preimage])
}

/// v0.3 §5 radio card.
pub fn make_card(
    ek: &[u8],
    identity_fp: &[u8; 32],
    rev_hash: &[u8; 32],
    not_after: u64,
) -> Vec<u8> {
    let mut out = vec![VERSION, SUITE];
    out.extend_from_slice(ek);
    out.extend_from_slice(identity_fp);
    out.extend_from_slice(rev_hash);
    out.extend_from_slice(&not_after.to_be_bytes());
    assert_eq!(out.len(), CARD_LEN);
    out
}

/// A device: identity, static X-Wing seed, revocation preimage, card and certificate.
pub struct Dev {
    pub tag: u64,
    pub id: Identity,
    pub seed: [u8; 32],
    pub ek: [u8; XWING_EK_LEN],
    pub preimage: [u8; 32],
    pub not_after: u64,
    pub card: Vec<u8>,
    pub cert: Vec<u8>,
    pub fp: [u8; 32],
}

impl Dev {
    pub fn new(tag: u64) -> Dev {
        Dev::with_times(tag, NOW - DAY, NOW + 30 * DAY)
    }

    pub fn with_times(tag: u64, issued_at: u64, not_after: u64) -> Dev {
        Dev::build(tag, issued_at, not_after, None)
    }

    /// A device whose card carries `rev_hash` (copied from another device's public card)
    /// instead of the hash of its own preimage (review C-B1). Its own `preimage` then
    /// revokes nothing it holds.
    pub fn copying_revocation_hash(tag: u64, rev_hash: &[u8; 32]) -> Dev {
        Dev::build(tag, NOW - DAY, NOW + 30 * DAY, Some(*rev_hash))
    }

    fn build(tag: u64, issued_at: u64, not_after: u64, rev_hash: Option<[u8; 32]>) -> Dev {
        let id = Identity::new(tag);
        let seed = sha256(&[b"test device static seed", &tag.to_be_bytes()]);
        let (_, ek) = xwing::keygen_derand(&SecretBytes::new(seed)).unwrap();
        let preimage = sha256(&[b"test device revocation preimage", &tag.to_be_bytes()]);
        let h = rev_hash.unwrap_or_else(|| revocation_hash_ref(&preimage));
        let card = make_card(&ek, &id.fp(), &h, not_after);
        let cert = Dev::certificate(&id, &card, issued_at);
        let fp = device_fingerprint(&card);
        Dev {
            tag,
            id,
            seed,
            ek,
            preimage,
            not_after,
            card,
            cert,
            fp,
        }
    }

    /// v0.3 §5 device certificate for `card`, signed by `id`.
    pub fn certificate(id: &Identity, card: &[u8], issued_at: u64) -> Vec<u8> {
        let mut body = card.to_vec();
        body.extend_from_slice(&id.ed_pk);
        body.extend_from_slice(&id.ml_pk);
        body.extend_from_slice(&issued_at.to_be_bytes());
        let cert = id.sign(LABEL_CERT, &body);
        assert_eq!(cert.len(), CERT_LEN);
        cert
    }

    pub fn node(&self) -> Contacts {
        Contacts::new(&self.cert, &SecretBytes::new(self.seed), NOW).expect("own node starts")
    }

    pub fn static_dk(&self) -> xwing::DecapsKey {
        xwing::keygen_derand(&SecretBytes::new(self.seed))
            .unwrap()
            .0
    }

    /// The signed part of a §17.6 object (before `sig_ed25519`).
    pub fn mtk_body(
        &self,
        device_fp: &[u8; 32],
        serial: u32,
        nb: u64,
        na: u64,
        ek: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![VERSION, SUITE];
        out.extend_from_slice(device_fp);
        out.extend_from_slice(&serial.to_be_bytes());
        out.extend_from_slice(&nb.to_be_bytes());
        out.extend_from_slice(&na.to_be_bytes());
        out.extend_from_slice(ek);
        out.extend_from_slice(&self.id.ed_pk);
        out.extend_from_slice(&self.id.ml_pk);
        assert_eq!(out.len(), MTK_SIGNED_LEN);
        out
    }

    /// A valid §17.6 object for this device.
    pub fn mtk_object(&self, serial: u32, nb: u64, na: u64, ek: &[u8]) -> Vec<u8> {
        let obj = self
            .id
            .sign(LABEL_MTK, &self.mtk_body(&self.fp, serial, nb, na, ek));
        assert_eq!(obj.len(), MTK_LEN);
        obj
    }
}

/// The 32-byte medium-term seed used for `serial` in tests.
pub fn mtk_seed(tag: u64, serial: u32) -> [u8; 32] {
    sha256(&[b"test mtk seed", &tag.to_be_bytes(), &serial.to_be_bytes()])
}

/// Rotates a medium-term key into `node` (§17.6) with a known seed, checking that the node
/// draws exactly that seed. Returns the object (what senders fetch) and the key pair.
pub fn install_mtk(
    node: &mut Contacts,
    dev: &Dev,
    serial: u32,
    nb: u64,
    na: u64,
) -> (Vec<u8>, xwing::DecapsKey, [u8; XWING_EK_LEN]) {
    let seed = mtk_seed(dev.tag, serial);
    let ek = node
        .begin_medium_term_key(&mut ScriptRng::new(&seed))
        .expect("pending medium-term key");
    let (dk, ek_ref) = xwing::keygen_derand(&SecretBytes::new(seed)).unwrap();
    assert_eq!(
        ek, ek_ref,
        "the node's medium-term key is X-Wing of its one 32-byte draw"
    );
    let obj = dev.mtk_object(serial, nb, na, &ek);
    assert_eq!(node.install_medium_term_key(&obj), Ok(serial));
    (obj, dk, ek)
}

/// Two devices that know each other only by card: Ann (tag a) and Ben (tag b), Ben holding
/// medium-term key serial 1.
pub struct ColdPair {
    pub ann: Dev,
    pub ben: Dev,
    pub an: Contacts,
    pub bn: Contacts,
    pub mtk: Vec<u8>,
    pub mtk_dk: xwing::DecapsKey,
    pub mtk_ek: [u8; XWING_EK_LEN],
}

pub fn cold_pair(a: u64, b: u64) -> ColdPair {
    let ann = Dev::new(a);
    let ben = Dev::new(b);
    let an = ann.node();
    let mut bn = ben.node();
    let (mtk, mtk_dk, mtk_ek) = install_mtk(&mut bn, &ben, 1, NOW - DAY, NOW + 6 * DAY);
    ColdPair {
        ann,
        ben,
        an,
        bn,
        mtk,
        mtk_dk,
        mtk_ek,
    }
}

/// Alice paired with Bob and Carol; Bob and Carol paired with Alice only.
pub struct Trio {
    pub alice: Dev,
    pub bob: Dev,
    pub carol: Dev,
    pub an: Contacts,
    pub bn: Contacts,
    pub cn: Contacts,
}

pub fn trio(a: u64, b: u64, c: u64) -> Trio {
    let alice = Dev::new(a);
    let bob = Dev::new(b);
    let carol = Dev::new(c);
    let mut an = alice.node();
    let mut bn = bob.node();
    let mut cn = carol.node();
    assert_eq!(an.add_paired(&bob.card), Ok(bob.fp));
    assert_eq!(an.add_paired(&carol.card), Ok(carol.fp));
    assert_eq!(bn.add_paired(&alice.card), Ok(alice.fp));
    assert_eq!(cn.add_paired(&alice.card), Ok(alice.fp));
    Trio {
        alice,
        bob,
        carol,
        an,
        bn,
        cn,
    }
}

/// `(lower, higher)` by unsigned bytewise comparison (§17.7.2).
pub fn order(x: [u8; 32], y: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    if x < y {
        (x, y)
    } else {
        (y, x)
    }
}

/// A fingerprint-like value for group tests (groups do not check cards).
pub fn gfp(tag: u64) -> [u8; 32] {
    sha256(&[b"group member", &tag.to_be_bytes()])
}

pub fn flip(frame: &[u8], at: usize) -> Vec<u8> {
    let mut f = frame.to_vec();
    f[at] ^= 0x01;
    f
}
