//! `FlashMedium` over the simulated NOR flash: the `Medium` contract, the
//! sector reclaim, and worn or stuck bits. AI-written, no human review.

mod common;

use cairn_flash::{FlashMedium, Geometry, Nor};
use cairn_primitives::CheckedEntropy;
use cairn_store::{
    Medium, MediumError, RecordSlot, SessionStatus, SlotAddr, Store, StoreError, KEY_SLOT_LEN,
    RECORD_HEADER_LEN,
};
use common::{entropy, fp, small_flash, small_geometry, MixEntropy, SimNor};

fn slot_bytes(fill: u8) -> [u8; KEY_SLOT_LEN] {
    let mut out = [0u8; KEY_SLOT_LEN];
    let mut x = u64::from(fill) | 0x100;
    for b in out.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x >> 24) as u8 | 0x01;
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn no_reseed() -> Option<&'static mut CheckedEntropy<MixEntropy>> {
    None
}

#[test]
fn sim_programs_only_one_to_zero_and_erase_sets_ff() {
    let mut nor = SimNor::new(2, 256);
    nor.program(0, &[0x0f]).unwrap();
    nor.program(0, &[0xf0]).unwrap();
    nor.program(1, &[0x00]).unwrap();
    nor.program(1, &[0xff]).unwrap();
    assert_eq!(&nor.dump()[..2], &[0x00, 0x00]);
    nor.erase(0).unwrap();
    assert!(nor.dump()[..256].iter().all(|b| *b == 0xff));
}

#[test]
fn geometry_that_does_not_fit_is_refused() {
    let geometry = small_geometry();
    let nor = SimNor::new(geometry.blocks_needed() - 1, geometry.erase_size);
    assert!(FlashMedium::new(nor, geometry).is_err());
    let bad = Geometry {
        erase_size: 32,
        ..small_geometry()
    };
    let nor = SimNor::new(bad.blocks_needed(), 32);
    assert!(FlashMedium::new(nor, bad).is_err());
}

#[test]
fn key_slot_round_trip_and_destroy_overwrites_in_place() {
    let mut medium = small_flash();
    let bytes = slot_bytes(3);
    let at = medium.write_key_slot(&bytes, None).unwrap();
    let slots = medium.key_slots().unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0], (at, bytes));
    let other = medium.write_key_slot(&slot_bytes(9), Some(at)).unwrap();
    assert_ne!(other.sector, at.sector, "§8: a different erase sector");
    medium.destroy_key_slot(at).unwrap();
    assert!(!contains(medium.flash().dump(), &bytes[10..18]));
    let left = medium.key_slots().unwrap();
    assert!(left.iter().all(|(_, b)| *b != bytes));
}

#[test]
fn record_round_trip_erased_and_destroyed() {
    let mut medium = small_flash();
    assert_eq!(medium.read_record(3, RecordSlot::A).unwrap(), None);
    assert!(medium.record_ids().unwrap().is_empty());
    let data: Vec<u8> = (0..700u32).map(|i| (i * 7 + 1) as u8).collect();
    medium.write_record(3, RecordSlot::B, &data).unwrap();
    assert_eq!(
        medium.read_record(3, RecordSlot::B).unwrap(),
        Some(data.clone())
    );
    assert_eq!(medium.record_ids().unwrap(), vec![3]);
    let shorter = vec![0x42u8; 20];
    medium.write_record(3, RecordSlot::B, &shorter).unwrap();
    assert_eq!(medium.read_record(3, RecordSlot::B).unwrap(), Some(shorter));
    medium.destroy_record(3, RecordSlot::B).unwrap();
    assert_eq!(medium.read_record(3, RecordSlot::B).unwrap(), None);
    assert!(medium.record_ids().unwrap().is_empty());
    assert!(!contains(medium.flash().dump(), &data[100..108]));
}

#[test]
fn out_of_range_and_oversized_are_io_and_change_nothing() {
    let mut medium = small_flash();
    assert_eq!(
        medium.write_record(7, RecordSlot::A, &[1]),
        Err(MediumError::Io)
    );
    assert_eq!(
        medium.write_record(1, RecordSlot::A, &vec![1u8; 12 * 256]),
        Err(MediumError::Io)
    );
    assert_eq!(
        medium.destroy_key_slot(SlotAddr {
            sector: 3,
            index: 0
        }),
        Err(MediumError::Io)
    );
    // An id outside the layout holds nothing: it reads as erased.
    assert_eq!(medium.read_record(9, RecordSlot::A), Ok(None));
    assert_eq!(medium.flash().steps(), 0);
}

#[test]
fn ring_reclaims_sectors_over_many_commits() {
    let mut rng = entropy(5);
    let mut store = Store::format_keeping(small_flash(), &mut rng).expect("format");
    store
        .create_session(0, fp(0), SessionStatus::Paired, b"hot0", b"cold0", &mut rng)
        .unwrap();
    store
        .create_session(1, fp(1), SessionStatus::Paired, b"hot1", b"cold1", &mut rng)
        .unwrap();
    for n in 0..60u32 {
        let hot = n.to_be_bytes();
        store
            .commit_session((n % 2) as u8, &hot, None, no_reseed())
            .unwrap_or_else(|e| panic!("commit {n}: {e:?}"));
    }
    let medium = store.into_medium();
    let (store, report) = Store::boot_keeping(medium, &mut rng).expect("boot");
    assert!(report.lost_sessions.is_empty());
    assert_eq!(
        store.load_session(0).unwrap().0,
        58u32.to_be_bytes().to_vec()
    );
    assert_eq!(
        store.load_session(1).unwrap().0,
        59u32.to_be_bytes().to_vec()
    );
}

#[test]
fn stuck_one_bit_in_a_key_location_moves_the_write_and_destroy_still_erases() {
    // Location (0, 0) has a bit of key byte 0 stuck at one. A key whose bit
    // there is zero cannot be programmed: the medium detects it on read-back
    // and writes elsewhere.
    let mut medium = small_flash();
    medium.flash_mut().stick_one(10, 0x80);
    let mut bytes = slot_bytes(4);
    bytes[10] &= 0x7f;
    let at = medium.write_key_slot(&bytes, None).unwrap();
    assert_ne!(
        at,
        SlotAddr {
            sector: 0,
            index: 0
        }
    );
    let slots = medium.key_slots().unwrap();
    assert!(slots.iter().any(|(a, b)| *a == at && *b == bytes));
    medium.destroy_key_slot(at).unwrap();
    assert!(!contains(medium.flash().dump(), &bytes[10..18]));
    assert!(!contains(medium.flash().dump(), &bytes[20..28]));

    // A key whose bit there is one programs fine; destroying it cannot clear
    // the stuck bit, so the medium erases the sector instead.
    let mut bytes = slot_bytes(6);
    bytes[10] |= 0x80;
    let mut medium = small_flash();
    medium.flash_mut().stick_one(10, 0x80);
    let at = medium.write_key_slot(&bytes, None).unwrap();
    assert_eq!(
        at,
        SlotAddr {
            sector: 0,
            index: 0
        }
    );
    let neighbour = slot_bytes(77);
    let near = medium.write_key_slot(&neighbour, None).unwrap();
    assert_eq!(near.sector, 0);
    medium.destroy_key_slot(at).unwrap();
    let dump = medium.flash().dump();
    assert!(!contains(dump, &bytes[11..19]));
    assert!(!contains(dump, &bytes[30..38]));
    // The neighbour survived the sector erase (moved first, §8 case b).
    let slots = medium.key_slots().unwrap();
    assert!(slots.iter().any(|(_, b)| *b == neighbour));
    assert!(slots.iter().all(|(_, b)| *b != bytes));
}

#[test]
fn stuck_bit_in_a_record_slot_fails_the_commit_and_loses_nothing() {
    let mut rng = entropy(8);
    let mut store = Store::format_keeping(small_flash(), &mut rng).expect("format");
    store
        .create_session(
            0,
            fp(0),
            SessionStatus::Paired,
            b"hot-zero",
            b"cold",
            &mut rng,
        )
        .unwrap();
    // Hot record id 1: the slot that does not hold generation 0 is the one
    // the next commit writes. Four ciphertext bytes of it are stuck at 0xff,
    // so its program fails read-back.
    let free = if store
        .medium()
        .read_record(1, RecordSlot::A)
        .unwrap()
        .is_none()
    {
        0
    } else {
        1
    };
    let base = small_geometry().record_slot_offset(1, free).unwrap() as usize;
    for i in 0..4 {
        store
            .medium_mut()
            .flash_mut()
            .stick_one(base + 4 + RECORD_HEADER_LEN + 2 + i, 0xff);
    }
    let result = store.commit_session(0, &[0x33; 40], None, no_reseed());
    assert!(result.is_err(), "a stuck byte was not detected");
    let mut medium = store.into_medium();
    medium.flash_mut().reboot();
    let (store, report) = Store::boot_keeping(medium, &mut rng).expect("boot");
    // The boot commit writes the same worn slot and fails too (S-04): the
    // session is out of service for this boot, not lost, and nothing of it
    // was destroyed. Remapping a worn slot is not built (harden later).
    assert!(report.lost_sessions.is_empty(), "{report:?}");
    assert_eq!(report.unavailable_sessions, vec![0], "{report:?}");
    assert_eq!(store.load_session(0).err(), Some(StoreError::BootCommit));
    // Generation 0 is still whole: its key slot and its record.
    let medium = store.into_medium();
    let held = 1 - free;
    let slot = if held == 0 {
        RecordSlot::A
    } else {
        RecordSlot::B
    };
    assert!(medium.read_record(1, slot).unwrap().is_some());
    let keys = medium.key_slots().unwrap();
    assert!(keys
        .iter()
        .filter_map(|(_, b)| cairn_store::keyring::decode_slot(b))
        .any(|k| k.record_id == 1));
}
