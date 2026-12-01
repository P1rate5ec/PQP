//! R10 on flash: after every deletion path, a dump of the whole simulated NOR
//! flash holds no 8-byte window of any deleted wrapping key and no window of
//! any plaintext, with a power cut (clean and torn) at every device step of
//! the script. AI-written, no human review.

// Test code: the medium is moved by value between steps on purpose.
#![allow(clippy::large_enum_variant, clippy::result_large_err)]

mod common;

use cairn_flash::FlashMedium;
use cairn_primitives::CheckedEntropy;
use cairn_store::{SessionStatus, Store, StoreError};
use common::{check_dump, entropy, fp, listed_ids, small_flash, MixEntropy, SimNor};

type Flash = FlashMedium<SimNor>;

#[derive(Clone, Copy, Debug)]
enum Op {
    Format,
    /// Session index, fingerprint tag.
    Create(u8, u8),
    /// Session index, payload number.
    Commit(u8, u8),
    Delete(u8),
    Reboot,
}

const SCRIPT: &[Op] = &[
    Op::Format,
    Op::Create(0, 0),
    Op::Create(1, 1),
    Op::Commit(0, 1),
    Op::Commit(0, 2),
    Op::Commit(0, 3),
    Op::Commit(1, 1),
    Op::Delete(0),
    Op::Create(0, 10),
    Op::Commit(0, 4),
    Op::Reboot,
    Op::Commit(1, 2),
    Op::Delete(1),
    Op::Create(2, 2),
    Op::Commit(2, 1),
    Op::Commit(2, 2),
    Op::Delete(0),
    Op::Delete(2),
];

/// 24 random-looking bytes per (kind, session, number).
fn payload(kind: u8, s: u8, n: u8) -> Vec<u8> {
    let mut seed = u64::from(kind) << 16 | u64::from(s) << 8 | u64::from(n);
    let mut out = Vec::new();
    for _ in 0..3 {
        seed = seed
            .wrapping_mul(0x5851_F42D_4C95_7F2D)
            .wrapping_add(0x1405_7B7E_F767_814F);
        out.extend_from_slice(&(seed ^ (seed >> 29)).to_le_bytes());
    }
    out
}

fn all_plaintexts() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for kind in 0..2u8 {
        for s in 0..3u8 {
            for n in 0..5u8 {
                out.push(payload(kind, s, n));
            }
        }
    }
    out
}

enum State {
    Bare(Flash),
    Up(Store<Flash>),
}

fn no_reseed() -> Option<&'static mut CheckedEntropy<MixEntropy>> {
    None
}

/// Runs one op. On failure returns the error and the medium.
fn step(
    state: State,
    op: Op,
    rng: &mut CheckedEntropy<MixEntropy>,
) -> Result<Store<Flash>, (StoreError, Flash)> {
    match (state, op) {
        (State::Bare(medium), Op::Format) => {
            Store::format_keeping(medium, rng).map_err(|k| (k.error, k.medium))
        }
        (State::Up(mut store), op) => {
            let outcome = match op {
                Op::Create(s, tag) => store.create_session(
                    s,
                    fp(tag),
                    SessionStatus::Paired,
                    &payload(0, s, 0),
                    &payload(1, s, 0),
                    rng,
                ),
                Op::Commit(s, n) => {
                    store.commit_session(s, &payload(0, s, n), Some(&payload(1, s, n)), no_reseed())
                }
                Op::Delete(s) => store.delete_session(s, rng),
                Op::Reboot => {
                    let medium = store.into_medium();
                    return match Store::boot_keeping(medium, rng) {
                        Ok((store, report)) => {
                            assert!(report.lost_sessions.is_empty(), "{report:?}");
                            assert!(report.unavailable_sessions.is_empty(), "{report:?}");
                            Ok(store)
                        }
                        Err(k) => Err((k.error, k.medium)),
                    };
                }
                Op::Format => unreachable!("format only on a bare medium"),
            };
            match outcome {
                Ok(()) => Ok(store),
                Err(error) => Err((error, store.into_medium())),
            }
        }
        (State::Bare(_), op) => panic!("op {op:?} before format"),
    }
}

fn check(store: &Store<Flash>, plain: &[Vec<u8>], at: &str) {
    let refs: Vec<&[u8]> = plain.iter().map(Vec::as_slice).collect();
    if let Err(why) = check_dump(store.medium(), &listed_ids(store), &refs) {
        panic!("{at}: {why}");
    }
}

/// Power returns: boot (or finish an interrupted first format), check the
/// dump, then delete every listed session and check the dump after each.
fn recover(mut medium: Flash, first_format: bool, plain: &[Vec<u8>], at: &str) {
    medium.flash_mut().reboot();
    let mut rng = entropy(0xB007);
    let mut store = match Store::boot_keeping(medium, &mut rng) {
        Ok((store, report)) => {
            assert!(report.lost_sessions.is_empty(), "{at}: {report:?}");
            assert!(report.unavailable_sessions.is_empty(), "{at}: {report:?}");
            store
        }
        Err(kept) if first_format => Store::format_keeping(kept.medium, &mut rng)
            .unwrap_or_else(|k| panic!("{at}: format after cut: {:?}", k.error)),
        Err(kept) => panic!("{at}: boot after cut: {:?}", kept.error),
    };
    check(&store, plain, &format!("{at}, after boot"));
    for s in 0..3u8 {
        if store.table().entries[usize::from(s)].is_some() {
            store
                .delete_session(s, &mut rng)
                .unwrap_or_else(|e| panic!("{at}: delete {s} after boot: {e:?}"));
            check(&store, plain, &format!("{at}, after deleting {s}"));
        }
    }
}

/// Runs the script with an optional cut. Returns the device steps used when
/// it ran to the end.
fn run(cut: Option<(u64, bool)>) -> u64 {
    let plain = all_plaintexts();
    let mut medium = small_flash();
    if let Some((at, torn)) = cut {
        medium.flash_mut().cut_at(at, torn);
    }
    let mut rng = entropy(1);
    let mut state = State::Bare(medium);
    for (index, op) in SCRIPT.iter().enumerate() {
        let at = format!("cut {cut:?}, op {index} {op:?}");
        match step(state, *op, &mut rng) {
            Ok(store) => {
                check(&store, &plain, &at);
                state = State::Up(store);
            }
            Err((error, medium)) => {
                assert!(cut.is_some(), "{at}: failed without a cut: {error:?}");
                recover(medium, index == 0, &plain, &at);
                return 0;
            }
        }
    }
    let State::Up(store) = state else {
        unreachable!("script starts with a format")
    };
    assert!(cut.is_none(), "cut {cut:?} never reached");
    let ring = u32::from(store.medium().geometry().ring_sectors);
    let reclaims = store
        .medium()
        .flash()
        .erases()
        .iter()
        .filter(|b| **b < ring)
        .count();
    assert!(
        reclaims >= 2,
        "the script reclaimed {reclaims} ring sectors"
    );
    store.medium().flash().steps()
}

#[test]
fn deleted_keys_leave_no_trace_in_a_flash_dump() {
    let steps = run(None);
    assert!(
        steps > 40,
        "script too short to reach a sector reclaim: {steps}"
    );
}

#[test]
fn deleted_keys_leave_no_trace_after_a_power_cut_at_every_step() {
    let steps = run(None);
    for at in 0..steps {
        run(Some((at, false)));
    }
}

#[test]
fn deleted_keys_leave_no_trace_after_a_torn_step_at_every_step() {
    let steps = run(None);
    for at in 0..steps {
        run(Some((at, true)));
    }
}
