//! State-record frame, the global-record table and the hot-record envelope (§8).
//!
//! The on-medium frame is version, record_id, generation, then AES-256-GCM-SIV
//! with a 12-byte zero nonce. Associated data is the label
//! `cairn/v1/store/record` followed by those three header fields.
//!
//! The specification fixes that frame and not the plaintext inside it. The
//! table encoding and the hot envelope below are this crate's layout; they are
//! recorded in the crate README.

use alloc::vec::Vec;
use cairn_primitives::{aead, SecretBytes};
use zeroize::Zeroize;

use crate::medium::{RecordSlot, SecretSettings, SessionStatus, SessionTable};
use crate::wipe::SecretBuf;
use crate::StoreError;
use crate::MAX_SESSIONS;

/// Header bytes of "Frame: state record", which is the frame's Total minus the
/// AEAD tag. Conformance tests compare this with the specification.
pub const RECORD_HEADER_LEN: usize = 11;

pub(crate) const GLOBAL_ID: u16 = 0;
const RECORD_VERSION: u8 = 0x01;
const LABEL_RECORD: &[u8] = b"cairn/v1/store/record";
const NONCE: [u8; 12] = [0u8; 12];

const TABLE_VERSION: u8 = 0x01;
const TABLE_ENTRY: usize = 33;

const HOT_VERSION: u8 = 0x01;
const HOT_PREFIX: usize = 46;

/// record_id of session `s`'s hot record, `2s+1`.
pub(crate) const fn hot_id(session: usize) -> u16 {
    (session as u16) * 2 + 1
}

/// record_id of session `s`'s cold record, `2s+2`.
pub(crate) const fn cold_id(session: usize) -> u16 {
    (session as u16) * 2 + 2
}

/// A record that opened under `key`. `plaintext` may hold a cold key and
/// session state: it is wiped when this value is dropped. Not `Clone` and not
/// `Debug`.
pub struct OpenedRecord {
    pub record_id: u16,
    pub generation: u64,
    pub plaintext: Vec<u8>,
}

impl Drop for OpenedRecord {
    fn drop(&mut self) {
        self.plaintext.zeroize();
    }
}

/// Seal `plaintext` into a state-record frame. The plaintext is not wiped here.
pub fn seal_record(
    record_id: u16,
    generation: u64,
    key: &SecretBytes<32>,
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let aad = aad(record_id, generation);
    let sealed = aead::try_seal(key, &NONCE, &aad, plaintext).map_err(|_| StoreError::Parse)?;
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + sealed.len());
    out.push(RECORD_VERSION);
    out.extend_from_slice(&record_id.to_be_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Open a frame. `None` if it is short, the wrong version, or the AEAD rejects
/// it. The header is in the associated data, so a swapped header does not open.
#[must_use]
pub fn open_record(bytes: &[u8], key: &SecretBytes<32>) -> Option<OpenedRecord> {
    if bytes.len() < RECORD_HEADER_LEN + aead::TAG_LEN || bytes[0] != RECORD_VERSION {
        return None;
    }
    let record_id = u16::from_be_bytes([bytes[1], bytes[2]]);
    let mut gen_bytes = [0u8; 8];
    gen_bytes.copy_from_slice(&bytes[3..11]);
    let generation = u64::from_be_bytes(gen_bytes);
    let aad = aad(record_id, generation);
    let plaintext = aead::open(key, &NONCE, &aad, &bytes[RECORD_HEADER_LEN..]).ok()?;
    Some(OpenedRecord {
        record_id,
        generation,
        plaintext,
    })
}

/// True when `bytes` is a frame of `record_id` whose `version` byte is not the
/// one this build writes and that opens under `key` with its own header as
/// associated data (§8 AAD). Such a record was written by a build that held
/// this key and knows a later layout: it is unavailable, not S-02 (R7-20).
/// Bytes that do not open, noise included, are not such a record. The opened
/// plaintext is wiped at once.
pub(crate) fn opens_as_other_version(bytes: &[u8], record_id: u16, key: &SecretBytes<32>) -> bool {
    if bytes.len() < RECORD_HEADER_LEN + aead::TAG_LEN || bytes[0] == RECORD_VERSION {
        return false;
    }
    if u16::from_be_bytes([bytes[1], bytes[2]]) != record_id {
        return false;
    }
    let mut aad = Vec::with_capacity(LABEL_RECORD.len() + RECORD_HEADER_LEN);
    aad.extend_from_slice(LABEL_RECORD);
    aad.extend_from_slice(&bytes[..RECORD_HEADER_LEN]);
    match aead::open(key, &NONCE, &aad, &bytes[RECORD_HEADER_LEN..]) {
        Ok(mut plaintext) => {
            plaintext.zeroize();
            true
        }
        Err(_) => false,
    }
}

/// record_id and generation of a programmed frame, read without opening it.
/// `None` if the bytes are shorter than the header or the version is wrong.
/// Nothing here is authenticated.
pub(crate) fn frame_header(bytes: &[u8]) -> Option<(u16, u64)> {
    if bytes.len() < RECORD_HEADER_LEN || bytes[0] != RECORD_VERSION {
        return None;
    }
    let record_id = u16::from_be_bytes([bytes[1], bytes[2]]);
    let mut gen_bytes = [0u8; 8];
    gen_bytes.copy_from_slice(&bytes[3..11]);
    Some((record_id, u64::from_be_bytes(gen_bytes)))
}

fn aad(record_id: u16, generation: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(LABEL_RECORD.len() + RECORD_HEADER_LEN);
    aad.extend_from_slice(LABEL_RECORD);
    aad.push(RECORD_VERSION);
    aad.extend_from_slice(&record_id.to_be_bytes());
    aad.extend_from_slice(&generation.to_be_bytes());
    aad
}

/// The global record's plaintext: the table, the caller's settings and the
/// secret settings. The buffer is reserved once at its exact size, so the
/// secret settings are never left behind in a reallocated copy; the caller
/// wraps it in a `SecretBuf` at once.
pub(crate) fn encode_global(table: &SessionTable, secret: &[u8]) -> Result<Vec<u8>, StoreError> {
    if table.entries.len() != MAX_SESSIONS
        || table.settings.len() > u16::MAX as usize
        || secret.len() > u16::MAX as usize
    {
        return Err(StoreError::Parse);
    }
    if !fingerprints_ok(table) {
        return Err(StoreError::SessionExists);
    }
    let mut out = Vec::with_capacity(
        1 + MAX_SESSIONS * TABLE_ENTRY + 2 + table.settings.len() + 2 + secret.len(),
    );
    out.push(TABLE_VERSION);
    for entry in &table.entries {
        match entry {
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
            Some((fingerprint, status)) => {
                out.push(status_byte(*status));
                out.extend_from_slice(fingerprint);
            }
        }
    }
    let len = u16::try_from(table.settings.len()).map_err(|_| StoreError::Parse)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&table.settings);
    let secret_len = u16::try_from(secret.len()).map_err(|_| StoreError::Parse)?;
    out.extend_from_slice(&secret_len.to_be_bytes());
    out.extend_from_slice(secret);
    Ok(out)
}

/// The table of a global record, the secret settings dropped (and wiped).
/// Errors as [`decode_global`].
pub(crate) fn decode_table(bytes: &[u8]) -> Result<SessionTable, StoreError> {
    decode_global(bytes).map(|(table, _secret)| table)
}

/// The table and the secret settings of a global record. A record that ends
/// right after the caller's settings was written before the secret settings
/// existed and holds none.
///
/// # Errors
/// [`StoreError::Unavailable`] when the plaintext opened but its version byte
/// is not one this build knows (ruling U7-S1: written by another build, so
/// unavailable and not S-02); [`StoreError::Parse`] for anything else that is
/// not this layout.
pub(crate) fn decode_global(bytes: &[u8]) -> Result<(SessionTable, SecretSettings), StoreError> {
    let need = 1 + MAX_SESSIONS * TABLE_ENTRY + 2;
    match bytes.first() {
        None => return Err(StoreError::Parse),
        Some(&version) if version != TABLE_VERSION => return Err(StoreError::Unavailable),
        Some(_) => {}
    }
    if bytes.len() < need {
        return Err(StoreError::Parse);
    }
    let mut entries = [None; MAX_SESSIONS];
    for (index, entry) in entries.iter_mut().enumerate() {
        let start = 1 + index * TABLE_ENTRY;
        let status = bytes[start];
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&bytes[start + 1..start + 33]);
        *entry = match status {
            0 => {
                if fingerprint != [0u8; 32] {
                    return Err(StoreError::Parse);
                }
                None
            }
            1 => Some((fingerprint, SessionStatus::Pending)),
            2 => Some((fingerprint, SessionStatus::Paired)),
            3 => Some((fingerprint, SessionStatus::Halted)),
            4 => Some((fingerprint, SessionStatus::Lost)),
            _ => return Err(StoreError::Parse),
        };
    }
    let len_at = 1 + MAX_SESSIONS * TABLE_ENTRY;
    let settings_len = usize::from(u16::from_be_bytes([bytes[len_at], bytes[len_at + 1]]));
    let settings_end = len_at + 2 + settings_len;
    let settings = bytes
        .get(len_at + 2..settings_end)
        .ok_or(StoreError::Parse)?;
    let secret = match bytes.get(settings_end..) {
        Some([]) => SecretSettings::empty(),
        Some([high, low, rest @ ..]) => {
            if rest.len() != usize::from(u16::from_be_bytes([*high, *low])) {
                return Err(StoreError::Parse);
            }
            SecretSettings::new(rest.to_vec())
        }
        _ => return Err(StoreError::Parse),
    };
    let table = SessionTable {
        entries,
        settings: settings.to_vec(),
    };
    if !fingerprints_ok(&table) {
        return Err(StoreError::Parse);
    }
    Ok((table, secret))
}

fn status_byte(status: SessionStatus) -> u8 {
    match status {
        SessionStatus::Pending => 1,
        SessionStatus::Paired => 2,
        SessionStatus::Halted => 3,
        SessionStatus::Lost => 4,
    }
}

/// A fingerprint is listed at most twice, and twice only while one of the
/// two rows is Pending: a replacing pairing on R keeps the old session until
/// the new Pending one is promoted (§6.4 "Re-keying in person"; R7-34: the
/// replacement takes a free index).
pub(crate) fn fingerprints_ok(table: &SessionTable) -> bool {
    for i in 0..MAX_SESSIONS {
        let Some((fingerprint, status)) = &table.entries[i] else {
            continue;
        };
        let mut others = table
            .entries
            .iter()
            .skip(i + 1)
            .flatten()
            .filter(|(other, _)| other == fingerprint);
        if let Some((_, other_status)) = others.next() {
            if others.next().is_some() {
                return false;
            }
            if *status != SessionStatus::Pending && *other_status != SessionStatus::Pending {
                return false;
            }
        }
    }
    true
}

/// Hot plaintext: version, cold slot, cold generation, cold key, then the
/// caller's hot bytes with a u32 length. The cold key is inside the encrypted
/// record, which is the only copy the next boot has.
pub(crate) fn encode_hot(
    cold_slot: RecordSlot,
    cold_generation: u64,
    cold_key: &SecretBytes<32>,
    hot: &[u8],
) -> Result<SecretBuf, StoreError> {
    let hot_len = u32::try_from(hot.len()).map_err(|_| StoreError::Parse)?;
    // Exact capacity: the buffer is never reallocated, so no unwiped copy of
    // the cold key or the hot state is left behind.
    let mut out = Vec::with_capacity(HOT_PREFIX + hot.len());
    out.push(HOT_VERSION);
    out.push(match cold_slot {
        RecordSlot::A => 0,
        RecordSlot::B => 1,
    });
    out.extend_from_slice(&cold_generation.to_be_bytes());
    out.extend_from_slice(cold_key.expose());
    out.extend_from_slice(&hot_len.to_be_bytes());
    out.extend_from_slice(hot);
    Ok(SecretBuf::new(out))
}

/// A decoded hot envelope. Both secret fields wipe themselves when dropped.
pub(crate) struct HotParts {
    pub cold_slot: RecordSlot,
    pub cold_generation: u64,
    pub cold_key: SecretBytes<32>,
    pub hot: SecretBuf,
}

/// # Errors
/// [`StoreError::Unavailable`] when the envelope's version byte is not one
/// this build knows (ruling U7-S1); [`StoreError::Parse`] for anything else
/// that is not this layout.
pub(crate) fn decode_hot(bytes: &[u8]) -> Result<HotParts, StoreError> {
    match bytes.first() {
        None => return Err(StoreError::Parse),
        Some(&version) if version != HOT_VERSION => return Err(StoreError::Unavailable),
        Some(_) => {}
    }
    if bytes.len() < HOT_PREFIX {
        return Err(StoreError::Parse);
    }
    let cold_slot = match bytes[1] {
        0 => RecordSlot::A,
        1 => RecordSlot::B,
        _ => return Err(StoreError::Parse),
    };
    let mut gen_bytes = [0u8; 8];
    gen_bytes.copy_from_slice(&bytes[2..10]);
    let cold_generation = u64::from_be_bytes(gen_bytes);
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&bytes[10..42]);
    let cold_key = SecretBytes::new(key_bytes);
    key_bytes.zeroize();
    let hot_len = usize::try_from(u32::from_be_bytes([
        bytes[42], bytes[43], bytes[44], bytes[45],
    ]))
    .map_err(|_| StoreError::Parse)?;
    let rest = bytes.get(HOT_PREFIX..).ok_or(StoreError::Parse)?;
    if rest.len() != hot_len {
        return Err(StoreError::Parse);
    }
    Ok(HotParts {
        cold_slot,
        cold_generation,
        cold_key,
        hot: SecretBuf::new(rest.to_vec()),
    })
}

/// Bounded model-checking harnesses (`make kani`).
#[cfg(kani)]
mod kani_proofs;

/// Unit "B" (2026-12-11): the shortest frames, which kill the `<` to `<=`
/// mutants of the three length checks above. AI-written, no human review.
#[cfg(test)]
mod mutant_tests {
    use super::*;

    fn key() -> SecretBytes<32> {
        SecretBytes::new([0x4D; 32])
    }

    #[test]
    fn an_empty_plaintext_record_opens() {
        let frame = seal_record(3, 9, &key(), &[]).unwrap();
        assert_eq!(frame.len(), RECORD_HEADER_LEN + aead::TAG_LEN);
        let opened = open_record(&frame, &key()).unwrap();
        assert_eq!((opened.record_id, opened.generation), (3, 9));
        assert!(opened.plaintext.is_empty());
    }

    #[test]
    fn the_shortest_other_version_record_is_recognised() {
        let mut header = [0u8; RECORD_HEADER_LEN];
        header[0] = RECORD_VERSION + 1;
        header[1..3].copy_from_slice(&3u16.to_be_bytes());
        let mut aad = Vec::new();
        aad.extend_from_slice(LABEL_RECORD);
        aad.extend_from_slice(&header);
        let sealed = aead::try_seal(&key(), &NONCE, &aad, &[]).unwrap();
        let mut frame = header.to_vec();
        frame.extend_from_slice(&sealed);
        assert_eq!(frame.len(), RECORD_HEADER_LEN + aead::TAG_LEN);
        assert!(opens_as_other_version(&frame, 3, &key()));
    }

    #[test]
    fn a_bare_header_reads() {
        let frame = seal_record(5, 7, &key(), &[]).unwrap();
        assert_eq!(frame_header(&frame[..RECORD_HEADER_LEN]), Some((5, 7)));
        assert_eq!(frame_header(&frame[..RECORD_HEADER_LEN - 1]), None);
    }

    fn table(settings: usize, duplicate: bool) -> SessionTable {
        let mut entries = [None; MAX_SESSIONS];
        entries[0] = Some(([1u8; 32], SessionStatus::Paired));
        if duplicate {
            entries[1] = Some(([1u8; 32], SessionStatus::Paired));
        }
        SessionTable {
            entries,
            settings: alloc::vec![0u8; settings],
        }
    }

    #[test]
    fn global_lengths_up_to_u16_max_encode() {
        let max = u16::MAX as usize;
        assert!(encode_global(&table(max, false), &alloc::vec![0u8; max]).is_ok());
    }

    #[test]
    fn global_length_checks_come_before_the_fingerprint_check() {
        let over = u16::MAX as usize + 1;
        let bad = table(over, true);
        assert_eq!(encode_global(&bad, &[]).err(), Some(StoreError::Parse));
        let bad = table(0, true);
        let secret = alloc::vec![0u8; over];
        assert_eq!(encode_global(&bad, &secret).err(), Some(StoreError::Parse));
        assert_eq!(
            encode_global(&bad, &[]).err(),
            Some(StoreError::SessionExists)
        );
    }

    #[test]
    fn a_global_record_short_of_the_settings_length_is_parse() {
        let full = encode_global(&table(0, false), &[]).unwrap();
        let need = 1 + MAX_SESSIONS * TABLE_ENTRY + 2;
        for cut in 1..=4 {
            assert_eq!(
                decode_global(&full[..need - cut]).err(),
                Some(StoreError::Parse)
            );
        }
    }

    #[test]
    fn a_global_record_without_secret_settings_and_a_lost_row_decode() {
        let mut t = table(0, false);
        t.entries[5] = Some(([9u8; 32], SessionStatus::Lost));
        let full = encode_global(&t, &[]).unwrap();
        let need = 1 + MAX_SESSIONS * TABLE_ENTRY + 2;
        assert_eq!(full.len(), need + 2);
        let (back, _) = decode_global(&full[..need]).expect("written before secret settings");
        assert_eq!(back.entries[5], Some(([9u8; 32], SessionStatus::Lost)));
        assert_eq!(back.entries[0], t.entries[0]);
    }

    #[test]
    fn an_empty_hot_envelope_decodes() {
        let buf = encode_hot(RecordSlot::B, 4, &key(), &[]).unwrap();
        let parts = decode_hot(buf.as_slice()).expect("prefix only, hot_len 0");
        assert_eq!(parts.cold_generation, 4);
        assert!(parts.hot.as_slice().is_empty());
    }
}
