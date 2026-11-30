//! The key schedule of draft §17, one function per formula, public so that the oracle can
//! pin each against values computed independently in python3.11 (`tests/kat.rs`).
//!
//! `Combine` is v0.3 §4.2 (`cairn_core::combine`), `Expand` is HKDF-Expand-SHA-256, and a
//! SHA-256 domain hashes `label || data` (draft §17.2).
//!
//! Every input here has a fixed length or a length bounded by a frame, so the primitives
//! cannot refuse it; an error from them is still returned (as CT-01) rather than unwrapped.

use cairn_core::combine::{combine, Component};
use cairn_core::labels::LABEL_REVOKE;
use cairn_primitives::hash::sha256;
use cairn_primitives::hkdf_expand_sha256;
use zeroize::Zeroize;

use crate::{
    ContactError, Fingerprint, SecretBytes, LABEL_COLD_CONFIRM, LABEL_COLD_FIRST,
    LABEL_COLD_REPLAY, LABEL_COLD_REPLY, LABEL_COLD_ROOT, LABEL_COLD_TRANSCRIPT, LABEL_GROUP_MSG,
    LABEL_GROUP_NEXT, LABEL_INTRO_CONFIRM_I, LABEL_INTRO_CONFIRM_R, LABEL_INTRO_EARLY,
    LABEL_INTRO_H1, LABEL_INTRO_ROOT, LABEL_INTRO_TRANSCRIPT, SUITE, XWING_CT_LEN, XWING_EK_LEN,
};

/// Inputs of the introduction root (§17.7.4).
pub struct IntroSecrets<'a> {
    pub seed: &'a [u8; 32],
    pub ss_r: &'a [u8; 32],
    pub ct_r: &'a [u8; XWING_CT_LEN],
    pub ek_r: &'a [u8; XWING_EK_LEN],
    pub ss_i: &'a [u8; 32],
    pub ct_i: &'a [u8; XWING_CT_LEN],
    pub ek_i: &'a [u8; XWING_EK_LEN],
}

/// Inputs of the cold reply key and root (§17.8.3). `ek_i` is the sender's static key.
pub struct ColdSecrets<'a> {
    pub serial: u32,
    pub ss1: &'a [u8; 32],
    pub ct1: &'a [u8; XWING_CT_LEN],
    pub mtk_ek: &'a [u8; XWING_EK_LEN],
    pub ss2: &'a [u8; 32],
    pub ct2: &'a [u8; XWING_CT_LEN],
    pub ek_i: &'a [u8; XWING_EK_LEN],
}

const ZERO32: [u8; 32] = [0u8; 32];

fn comb(
    label: &str,
    fp_i: &Fingerprint,
    fp_r: &Fingerprint,
    th: &[u8; 32],
    ctx: &[u8],
    components: &[Component<'_>],
) -> Result<SecretBytes<32>, ContactError> {
    combine(label, SUITE, fp_i, fp_r, th, ctx, components).map_err(|_| ContactError::Malformed)
}

/// `Expand(prk, info, N)`.
fn expand<const N: usize>(
    prk: &SecretBytes<32>,
    info: &str,
) -> Result<SecretBytes<N>, ContactError> {
    let mut out = [0u8; N];
    if hkdf_expand_sha256(prk, info.as_bytes(), &mut out).is_err() {
        out.zeroize();
        return Err(ContactError::Malformed);
    }
    let secret = SecretBytes::new(out);
    out.zeroize();
    Ok(secret)
}

/// `SHA-256(label || LP(a) || LP(b))`.
fn transcript(label: &str, a: &[u8], b: &[u8]) -> Result<[u8; 32], ContactError> {
    let la = u32::try_from(a.len()).map_err(|_| ContactError::Malformed)?;
    let lb = u32::try_from(b.len()).map_err(|_| ContactError::Malformed)?;
    Ok(sha256(&[
        label.as_bytes(),
        &la.to_be_bytes(),
        a,
        &lb.to_be_bytes(),
        b,
    ]))
}

/// `SHA-256("cairn/v1/revoke" || preimage)` (§17.5 step 2).
///
/// # Errors
/// None; the `Result` keeps the oracle's interface.
pub fn revocation_hash(preimage: &[u8; 32]) -> Result<[u8; 32], ContactError> {
    Ok(sha256(&[LABEL_REVOKE.as_bytes(), preimage]))
}

/// `early_root` (§17.7.2). `fp_i` is the lower fingerprint.
///
/// # Errors
/// Unreachable for these fixed-size inputs (CT-01).
pub fn intro_early_root(
    introducer: &Fingerprint,
    fp_i: &Fingerprint,
    fp_r: &Fingerprint,
    seed: &[u8; 32],
) -> Result<SecretBytes<32>, ContactError> {
    comb(
        LABEL_INTRO_EARLY,
        fp_i,
        fp_r,
        &ZERO32,
        introducer,
        &[Component {
            name: "seed",
            ss: seed,
            ct: &[],
            pk: &[],
        }],
    )
}

/// `k_h1` (§17.7.4).
///
/// # Errors
/// Unreachable for these fixed-size inputs (CT-01).
pub fn intro_h1_key(
    introducer: &Fingerprint,
    fp_i: &Fingerprint,
    fp_r: &Fingerprint,
    seed: &[u8; 32],
    ss_r: &[u8; 32],
    ct_r: &[u8; XWING_CT_LEN],
    ek_r: &[u8; XWING_EK_LEN],
) -> Result<SecretBytes<32>, ContactError> {
    comb(
        LABEL_INTRO_H1,
        fp_i,
        fp_r,
        &ZERO32,
        introducer,
        &[
            Component {
                name: "seed",
                ss: seed,
                ct: &[],
                pk: &[],
            },
            Component {
                name: "xwing-r",
                ss: ss_r,
                ct: ct_r,
                pk: ek_r,
            },
        ],
    )
}

/// `th = SHA-256("cairn/v1/intro/transcript" || LP(H1) || LP(h2_head))` (§17.7.4), with
/// `h2_head = 0x25 || ct_I`.
///
/// # Errors
/// CT-01 for an input longer than a `u32` length (not reachable from a frame).
pub fn intro_transcript(h1: &[u8], h2_head: &[u8]) -> Result<[u8; 32], ContactError> {
    transcript(LABEL_INTRO_TRANSCRIPT, h1, h2_head)
}

/// `root` of an introduction (§17.7.4).
///
/// # Errors
/// Unreachable for these fixed-size inputs (CT-01).
pub fn intro_root(
    introducer: &Fingerprint,
    fp_i: &Fingerprint,
    fp_r: &Fingerprint,
    th: &[u8; 32],
    s: &IntroSecrets<'_>,
) -> Result<SecretBytes<32>, ContactError> {
    comb(
        LABEL_INTRO_ROOT,
        fp_i,
        fp_r,
        th,
        introducer,
        &[
            Component {
                name: "seed",
                ss: s.seed,
                ct: &[],
                pk: &[],
            },
            Component {
                name: "xwing-r",
                ss: s.ss_r,
                ct: s.ct_r,
                pk: s.ek_r,
            },
            Component {
                name: "xwing-i",
                ss: s.ss_i,
                ct: s.ct_i,
                pk: s.ek_i,
            },
        ],
    )
}

/// `(k_ci, k_cr)` (§17.7.4).
///
/// # Errors
/// Unreachable for a 32-byte output (CT-01).
pub fn intro_confirm_keys(
    root: &SecretBytes<32>,
) -> Result<(SecretBytes<32>, SecretBytes<32>), ContactError> {
    Ok((
        expand(root, LABEL_INTRO_CONFIRM_I)?,
        expand(root, LABEL_INTRO_CONFIRM_R)?,
    ))
}

/// `k1` (§17.8.2).
///
/// # Errors
/// Unreachable for these fixed-size inputs (CT-01).
pub fn cold_first_key(
    fp_r: &Fingerprint,
    serial: u32,
    ss1: &[u8; 32],
    ct1: &[u8; XWING_CT_LEN],
    mtk_ek: &[u8; XWING_EK_LEN],
) -> Result<SecretBytes<32>, ContactError> {
    comb(
        LABEL_COLD_FIRST,
        &ZERO32,
        fp_r,
        &ZERO32,
        &serial.to_be_bytes(),
        &[Component {
            name: "xwing-mtk",
            ss: ss1,
            ct: ct1,
            pk: mtk_ek,
        }],
    )
}

/// `SHA-256("cairn/v1/cold/replay" || ct1)` (§17.8.2 step 2).
///
/// # Errors
/// None; the `Result` keeps the oracle's interface.
pub fn cold_replay_id(ct1: &[u8; XWING_CT_LEN]) -> Result<[u8; 32], ContactError> {
    Ok(sha256(&[LABEL_COLD_REPLAY.as_bytes(), ct1]))
}

/// `th = SHA-256("cairn/v1/cold/transcript" || LP(COLD_FIRST) || LP(0x22 || ct2))` (§17.8.3).
///
/// # Errors
/// CT-01 for an input longer than a `u32` length (not reachable from a frame).
pub fn cold_transcript(cold_first: &[u8], reply_head: &[u8]) -> Result<[u8; 32], ContactError> {
    transcript(LABEL_COLD_TRANSCRIPT, cold_first, reply_head)
}

fn cold_components<'a>(s: &'a ColdSecrets<'a>) -> [Component<'a>; 2] {
    [
        Component {
            name: "xwing-mtk",
            ss: s.ss1,
            ct: s.ct1,
            pk: s.mtk_ek,
        },
        Component {
            name: "xwing-static",
            ss: s.ss2,
            ct: s.ct2,
            pk: s.ek_i,
        },
    ]
}

/// `k2` (§17.8.3).
///
/// # Errors
/// Unreachable for these fixed-size inputs (CT-01).
pub fn cold_reply_key(
    fp_i: &Fingerprint,
    fp_r: &Fingerprint,
    th: &[u8; 32],
    s: &ColdSecrets<'_>,
) -> Result<SecretBytes<32>, ContactError> {
    comb(
        LABEL_COLD_REPLY,
        fp_i,
        fp_r,
        th,
        &s.serial.to_be_bytes(),
        &cold_components(s),
    )
}

/// `root` of a cold contact (§17.8.3).
///
/// # Errors
/// Unreachable for these fixed-size inputs (CT-01).
pub fn cold_root(
    fp_i: &Fingerprint,
    fp_r: &Fingerprint,
    th: &[u8; 32],
    s: &ColdSecrets<'_>,
) -> Result<SecretBytes<32>, ContactError> {
    comb(
        LABEL_COLD_ROOT,
        fp_i,
        fp_r,
        th,
        &s.serial.to_be_bytes(),
        &cold_components(s),
    )
}

/// `k3 = Expand(root, "cairn/v1/cold/confirm", 32)` (§17.8.4).
///
/// # Errors
/// Unreachable for a 32-byte output (CT-01).
pub fn cold_confirm_key(root: &SecretBytes<32>) -> Result<SecretBytes<32>, ContactError> {
    expand(root, LABEL_COLD_CONFIRM)
}

/// `(mk_n, nonce_n, tag_n)` from `ck_n` (§17.9.1): `E = Expand(ck_n, "cairn/v1/group/msg",
/// 48)`, `mk = E[0..32]`, `nonce = E[32..44]`, `tag = E[44..48]`.
///
/// # Errors
/// Unreachable for a 48-byte output (GR-01).
pub fn group_position(
    ck: &SecretBytes<32>,
) -> Result<(SecretBytes<32>, [u8; 12], [u8; 4]), ContactError> {
    let e: SecretBytes<48> =
        expand(ck, LABEL_GROUP_MSG).map_err(|_| ContactError::GroupMalformed)?;
    let (mk, rest) = e
        .expose()
        .split_first_chunk::<32>()
        .ok_or(ContactError::GroupMalformed)?;
    let (nonce, rest) = rest
        .split_first_chunk::<12>()
        .ok_or(ContactError::GroupMalformed)?;
    let tag = rest
        .first_chunk::<4>()
        .ok_or(ContactError::GroupMalformed)?;
    Ok((SecretBytes::new(*mk), *nonce, *tag))
}

/// `ck_(n + 1) = Expand(ck_n, "cairn/v1/group/next", 32)` (§17.9.1).
///
/// # Errors
/// Unreachable for a 32-byte output (GR-01).
pub fn group_next(ck: &SecretBytes<32>) -> Result<SecretBytes<32>, ContactError> {
    expand(ck, LABEL_GROUP_NEXT).map_err(|_| ContactError::GroupMalformed)
}
