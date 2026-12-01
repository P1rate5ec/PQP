//! The identity and the nodes it certified, sealed under a passphrase.
//!
//! The identity is the certification key pair of spec §5: an Ed25519 key and an
//! ML-DSA-65 key. The vault stores their two 32-byte seeds (the Ed25519 secret key, and
//! the FIPS 204 `ML-DSA.KeyGen_internal` seed ξ) and derives the signing keys only for the
//! moment of a signature. Every secret field is `Zeroizing`, so a dropped vault is wiped.
//!
//! # Sealed format (this crate's own, version 0x01; not a wire format)
//!
//! | Field | Bytes | |
//! |---|---|---|
//! | magic | 8 | `CAIRNVLT` |
//! | format | 1 | 0x01 |
//! | kdf | 1 | [`KDF_PLACEHOLDER`] (0xF0) |
//! | salt | 16 | random per seal |
//! | nonce | 12 | random per seal |
//! | sealed | rest | AES-256-GCM-SIV (cairn-primitives) of the plaintext, AAD = the 38 bytes above |
//!
//! Plaintext: `ed25519_seed (32) || mldsa65_seed (32) || u32 count || count records`,
//! each record `fingerprint (32) || revocation_preimage (32) || issued_at (8) ||
//! not_after (8)`, integers big-endian.
//!
//! # The passphrase KDF is a placeholder
//!
//! Argon2id is the intended KDF, but no Argon2 crate is in the dependency tree and a new
//! crate is the owner's dependency decision. Until then the key comes from
//! [`placeholder_kdf`]: an iterated HMAC-SHA-256 chain followed by HKDF-SHA-256, all from
//! cairn-primitives. It is **not memory-hard** ([`KDF_IS_MEMORY_HARD`] is `false`) and
//! gives far less protection against passphrase guessing than Argon2id. The kdf byte
//! names it, so a later format can move vaults to Argon2id.

use cairn_core::cert::{
    check_cert_install, identity_fingerprint, identity_public_key, CARD_LEN, CERT_LEN, SUITE,
    VERSION,
};
use cairn_core::controller::ControllerMsg;
use cairn_core::labels::LABEL_CERT;
use cairn_core::Fingerprint;
use cairn_primitives::sig::{ED25519_PK_LEN, MLDSA65_PK_LEN};
use cairn_primitives::{aead, hkdf_sha256, hmac_sha256, SecretBytes};
use ed25519_dalek::{Signer, SigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed};
use zeroize::{Zeroize, Zeroizing};

use crate::{draw, AppError, RandomSource};

/// `CAIRNVLT`.
pub const MAGIC: &[u8; 8] = b"CAIRNVLT";
/// The only sealed format this build reads and writes.
pub const FORMAT: u8 = 0x01;
/// KDF id of [`placeholder_kdf`]. Not Argon2id.
pub const KDF_PLACEHOLDER: u8 = 0xF0;
/// False: the placeholder KDF is not memory-hard.
pub const KDF_IS_MEMORY_HARD: bool = false;
/// Rounds of the placeholder's HMAC chain. This build's choice, not a sourced value.
pub const PLACEHOLDER_ROUNDS: u32 = 10_000;
/// Shortest passphrase [`Vault::seal`] accepts, in bytes.
pub const MIN_PASSPHRASE_LEN: usize = 10;
/// Most node records a vault holds.
pub const MAX_NODES: usize = 1024;

const SALT_LEN: usize = 16;
/// magic, format, kdf, salt, nonce.
pub const SEALED_HEADER_LEN: usize = 8 + 1 + 1 + SALT_LEN + aead::NONCE_LEN;
const SEEDS_LEN: usize = 64;
const RECORD_LEN: usize = 32 + 32 + 8 + 8;
const KDF_LABEL: &[u8] = b"cairn-pairing-app/v1/vault-kdf";
const KEY_INFO: &[u8] = b"cairn-pairing-app/v1/vault-key";

/// A node this vault certified. The revocation preimage stays in the vault (spec §5: "the
/// preimage is kept off the node"); [`Vault::revocation_frame`] releases it as the REVOKE
/// frame of contacts draft §17.5 when the user revokes the node.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeRecord {
    /// The device fingerprint of the node's radio card.
    pub fingerprint: Fingerprint,
    pub issued_at: u64,
    pub not_after: u64,
    revocation_preimage: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for NodeRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeRecord")
            .field("fingerprint", &crate::to_hex(&self.fingerprint))
            .field("issued_at", &self.issued_at)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// The identity and its node records. Wiped on drop.
pub struct Vault {
    ed_seed: Zeroizing<[u8; 32]>,
    mldsa_seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
    fingerprint: Fingerprint,
    nodes: Vec<NodeRecord>,
}

// Every secret field is `Zeroizing`, which wipes itself on drop.
impl zeroize::ZeroizeOnDrop for Vault {}

/// The ML-DSA-65 signing key for seed ξ; the seed copy the library takes is wiped.
fn mldsa_key(xi: &[u8; 32]) -> ExpandedSigningKey<MlDsa65> {
    let mut seed = Seed::default();
    seed.copy_from_slice(xi);
    let key = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
    seed.as_mut_slice().zeroize();
    key
}

/// The identity public key frame of spec §5 for the two seeds.
fn public_key_of(ed_seed: &[u8; 32], xi: &[u8; 32]) -> Result<Vec<u8>, AppError> {
    let ed_pk = SigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
    let ml_pk = mldsa_key(xi).verifying_key().encode();
    let ml_pk: &[u8; MLDSA65_PK_LEN] = ml_pk.as_slice().try_into().map_err(|_| AppError::Sign)?;
    Ok(identity_public_key(&ed_pk, ml_pk))
}

/// PLACEHOLDER passphrase KDF, not Argon2id and not memory-hard (see the module text):
/// `u_1 = HMAC(passphrase, label || salt)`, `u_i = HMAC(passphrase, u_{i-1})`,
/// `acc = u_1 xor ... xor u_n` for [`PLACEHOLDER_ROUNDS`] rounds, then the key is
/// `HKDF-SHA-256(salt, acc, "cairn-pairing-app/v1/vault-key")`.
///
/// # Errors
/// [`AppError::Sign`] if a primitive refuses (not reachable with these lengths).
pub fn placeholder_kdf(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<SecretBytes<32>, AppError> {
    let mut first = Zeroizing::new(Vec::with_capacity(KDF_LABEL.len() + SALT_LEN));
    first.extend_from_slice(KDF_LABEL);
    first.extend_from_slice(salt);
    let mut u = Zeroizing::new(hmac_sha256(passphrase, &first).map_err(|_| AppError::Sign)?);
    let mut acc = Zeroizing::new(*u);
    for _ in 1..PLACEHOLDER_ROUNDS {
        *u = hmac_sha256(passphrase, &u[..]).map_err(|_| AppError::Sign)?;
        for (a, b) in acc.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf_sha256(salt, &acc[..], KEY_INFO, &mut key[..]).map_err(|_| AppError::Sign)?;
    Ok(SecretBytes::new(*key))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8)?.try_into().ok().map(u64::from_be_bytes)
}

fn array32(b: &[u8], at: usize) -> Option<[u8; 32]> {
    b.get(at..at + 32)?.try_into().ok()
}

impl Vault {
    /// A new identity: the Ed25519 seed, then the ML-DSA-65 seed, drawn from `rng`.
    ///
    /// # Errors
    /// [`AppError::Rng`] when a draw fails or is all-equal.
    pub fn create(rng: &mut impl RandomSource) -> Result<Vault, AppError> {
        let ed_seed = draw::<32>(rng)?;
        let mldsa_seed = draw::<32>(rng)?;
        Self::from_parts(ed_seed, mldsa_seed, Vec::new())
    }

    fn from_parts(
        ed_seed: Zeroizing<[u8; 32]>,
        mldsa_seed: Zeroizing<[u8; 32]>,
        nodes: Vec<NodeRecord>,
    ) -> Result<Vault, AppError> {
        let public = public_key_of(&ed_seed, &mldsa_seed)?;
        let fingerprint = identity_fingerprint(&public);
        Ok(Vault {
            ed_seed,
            mldsa_seed,
            public,
            fingerprint,
            nodes,
        })
    }

    /// The identity public key frame (spec §5, 1986 bytes).
    #[must_use]
    pub fn identity_public_key(&self) -> &[u8] {
        &self.public
    }

    /// `identity_fp` (spec §5).
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The nodes this vault certified, oldest first.
    #[must_use]
    pub fn nodes(&self) -> &[NodeRecord] {
        &self.nodes
    }

    /// Export: the vault sealed under `passphrase`, with a fresh salt and nonce.
    ///
    /// # Errors
    /// [`AppError::WeakPassphrase`], [`AppError::Rng`].
    pub fn seal(
        &self,
        passphrase: &[u8],
        rng: &mut impl RandomSource,
    ) -> Result<Vec<u8>, AppError> {
        if passphrase.len() < MIN_PASSPHRASE_LEN {
            return Err(AppError::WeakPassphrase);
        }
        let salt = draw::<SALT_LEN>(rng)?;
        let nonce = draw::<{ aead::NONCE_LEN }>(rng)?;
        let mut out = Vec::with_capacity(SEALED_HEADER_LEN + SEEDS_LEN + 4 + 16);
        out.extend_from_slice(MAGIC);
        out.push(FORMAT);
        out.push(KDF_PLACEHOLDER);
        out.extend_from_slice(&salt[..]);
        out.extend_from_slice(&nonce[..]);
        let mut plain = Zeroizing::new(Vec::with_capacity(
            SEEDS_LEN + 4 + self.nodes.len() * RECORD_LEN,
        ));
        plain.extend_from_slice(&self.ed_seed[..]);
        plain.extend_from_slice(&self.mldsa_seed[..]);
        let count = u32::try_from(self.nodes.len()).map_err(|_| AppError::Full)?;
        plain.extend_from_slice(&count.to_be_bytes());
        for n in &self.nodes {
            plain.extend_from_slice(&n.fingerprint);
            plain.extend_from_slice(&n.revocation_preimage[..]);
            plain.extend_from_slice(&n.issued_at.to_be_bytes());
            plain.extend_from_slice(&n.not_after.to_be_bytes());
        }
        let key = placeholder_kdf(passphrase, &salt)?;
        let sealed = aead::try_seal(&key, &nonce, &out, &plain).map_err(|_| AppError::Sign)?;
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Import: opens a sealed vault.
    ///
    /// # Errors
    /// [`AppError::Malformed`] for a blob not in this format; [`AppError::Unlock`] for a
    /// wrong passphrase or any alteration. Never panics.
    pub fn open(blob: &[u8], passphrase: &[u8]) -> Result<Vault, AppError> {
        if blob.len() < SEALED_HEADER_LEN + aead::TAG_LEN
            || blob.get(..8) != Some(&MAGIC[..])
            || blob.get(8) != Some(&FORMAT)
            || blob.get(9) != Some(&KDF_PLACEHOLDER)
        {
            return Err(AppError::Malformed);
        }
        let (header, sealed) = blob.split_at(SEALED_HEADER_LEN);
        let salt: [u8; SALT_LEN] = header[10..10 + SALT_LEN]
            .try_into()
            .map_err(|_| AppError::Malformed)?;
        let nonce: [u8; aead::NONCE_LEN] = header[10 + SALT_LEN..]
            .try_into()
            .map_err(|_| AppError::Malformed)?;
        let key = placeholder_kdf(passphrase, &salt)?;
        let plain =
            Zeroizing::new(aead::open(&key, &nonce, header, sealed).map_err(|_| AppError::Unlock)?);
        Self::parse_plain(&plain).ok_or(AppError::Malformed)
    }

    fn parse_plain(p: &[u8]) -> Option<Vault> {
        let ed_seed = Zeroizing::new(array32(p, 0)?);
        let mldsa_seed = Zeroizing::new(array32(p, 32)?);
        let count = usize::try_from(u32::from_be_bytes(p.get(64..68)?.try_into().ok()?)).ok()?;
        if count > MAX_NODES || p.len() != SEEDS_LEN + 4 + count * RECORD_LEN {
            return None;
        }
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            let at = SEEDS_LEN + 4 + i * RECORD_LEN;
            nodes.push(NodeRecord {
                fingerprint: array32(p, at)?,
                revocation_preimage: Zeroizing::new(array32(p, at + 32)?),
                issued_at: u64_at(p, at + 64)?,
                not_after: u64_at(p, at + 72)?,
            });
        }
        Self::from_parts(ed_seed, mldsa_seed, nodes).ok()
    }

    /// Signs a certificate body (spec §5: `M = "cairn/v1/cert" || body`, both signatures,
    /// ML-DSA-65 deterministic with the empty context) and returns `body || sig_ed25519 ||
    /// sig_mldsa65`.
    fn sign_certificate(&self, body: &[u8]) -> Result<Vec<u8>, AppError> {
        let mut m = Vec::with_capacity(LABEL_CERT.len() + body.len());
        m.extend_from_slice(LABEL_CERT.as_bytes());
        m.extend_from_slice(body);
        let sig_ed = SigningKey::from_bytes(&self.ed_seed).sign(&m).to_bytes();
        let sig_ml = mldsa_key(&self.mldsa_seed)
            .sign_deterministic(&m, &[])
            .map_err(|_| AppError::Sign)?
            .encode();
        let mut out = Vec::with_capacity(CERT_LEN);
        out.extend_from_slice(body);
        out.extend_from_slice(&sig_ed);
        out.extend_from_slice(sig_ml.as_slice());
        Ok(out)
    }

    /// Provisioning (spec §5): answers a node's KEY_REPORT controller message with a
    /// CERT_INSTALL for its `xwing_ek`, `issued_at = now`, expiring at `not_after`, and a
    /// fresh revocation preimage that stays in the vault. The certificate passes
    /// cairn-core's own install check before it is returned; on any failure the vault is
    /// unchanged. Re-seal the vault afterwards to keep the new record.
    ///
    /// # Errors
    /// [`AppError::KeyReport`] for anything but a well-formed KEY_REPORT;
    /// [`AppError::Expiry`] when `not_after <= now`; [`AppError::Full`];
    /// [`AppError::Rng`]; [`AppError::Sign`]; [`AppError::SelfCheck`].
    pub fn on_key_report(
        &mut self,
        msg: &[u8],
        now: u64,
        not_after: u64,
        rng: &mut impl RandomSource,
    ) -> Result<Vec<u8>, AppError> {
        let Ok(ControllerMsg::KeyReport(ek)) = ControllerMsg::parse_from_node(msg) else {
            return Err(AppError::KeyReport);
        };
        if not_after <= now {
            return Err(AppError::Expiry);
        }
        if self.nodes.len() >= MAX_NODES {
            return Err(AppError::Full);
        }
        let preimage = draw::<32>(rng)?;
        let revocation_hash =
            cairn_contacts::kdf::revocation_hash(&preimage).map_err(|_| AppError::SelfCheck)?;
        let mut body = Vec::with_capacity(CERT_LEN);
        body.push(VERSION);
        body.push(SUITE);
        body.extend_from_slice(&ek[..]);
        body.extend_from_slice(&self.fingerprint);
        body.extend_from_slice(&revocation_hash);
        body.extend_from_slice(&not_after.to_be_bytes());
        if body.len() != CARD_LEN {
            return Err(AppError::SelfCheck);
        }
        let keys = self
            .public
            .get(2..2 + ED25519_PK_LEN + MLDSA65_PK_LEN)
            .ok_or(AppError::SelfCheck)?;
        body.extend_from_slice(keys);
        body.extend_from_slice(&now.to_be_bytes());
        let cert = self.sign_certificate(&body)?;
        let fingerprint = {
            let c = check_cert_install(&cert, &ek).map_err(|_| AppError::SelfCheck)?;
            if c.issued_at != now
                || c.card.not_after != not_after
                || *c.card.identity_fp != self.fingerprint
            {
                return Err(AppError::SelfCheck);
            }
            c.fingerprint()
        };
        let boxed: Box<[u8; CERT_LEN]> = cert
            .into_boxed_slice()
            .try_into()
            .map_err(|_| AppError::SelfCheck)?;
        let install = ControllerMsg::CertInstall(boxed).encode();
        self.nodes.push(NodeRecord {
            fingerprint,
            issued_at: now,
            not_after,
            revocation_preimage: preimage,
        });
        Ok(install)
    }

    /// The REVOKE frame (contacts draft §17.5, `0x27 || preimage`) for a node this vault
    /// certified. The frame publishes the preimage: send it only to revoke.
    ///
    /// # Errors
    /// [`AppError::UnknownNode`].
    pub fn revocation_frame(&self, node: &Fingerprint) -> Result<Vec<u8>, AppError> {
        let rec = self
            .nodes
            .iter()
            .find(|n| n.fingerprint == *node)
            .ok_or(AppError::UnknownNode)?;
        cairn_contacts::revocation_frame(&rec.revocation_preimage)
            .map_err(|_| AppError::UnknownNode)
    }
}
