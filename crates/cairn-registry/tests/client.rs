//! The client's bounds, ordering, confirmation and sticky conflict.

mod common;

use cairn_registry::{
    Checkpoint, Client, Config, IdentityKey, KeyStatus, LogEntry, RegistryError, SourceId,
    GENESIS_HEAD, MAX_SIGNATURE_BYTES,
};
use common::{bundle, Chain, Holder, REGISTRY};

const CFG: Config = Config {
    min_sources: 2,
    max_entries: 64,
    max_sources: 16,
    max_watched: 4,
    max_kept: 64,
};

fn synced(chain: &Chain, watched: &[IdentityKey]) -> Client {
    let mut c = Client::new(REGISTRY, CFG, watched).unwrap();
    for e in &chain.entries {
        c.ingest(e.clone()).unwrap();
    }
    c
}

#[test]
fn config_is_validated() {
    for cfg in [
        Config {
            min_sources: 1,
            ..CFG
        },
        Config {
            min_sources: 0,
            ..CFG
        },
        Config {
            max_entries: 0,
            ..CFG
        },
        Config {
            max_sources: 1,
            ..CFG
        },
    ] {
        assert_eq!(
            Client::new(REGISTRY, cfg, &[]).err(),
            Some(RegistryError::InvalidConfig)
        );
    }
}

#[test]
fn empty_client_is_at_genesis() {
    let c = Client::new(REGISTRY, CFG, &[]).unwrap();
    assert_eq!(
        c.checkpoint(),
        Checkpoint {
            count: 0,
            head: GENESIS_HEAD
        }
    );
}

#[test]
fn replica_head_matches_chain() {
    let h = Holder::new(1);
    let mut chain = Chain::default();
    chain.append(h.publish(1, bundle(1)));
    chain.append(h.publish(2, bundle(2)));
    let c = synced(&chain, &[]);
    assert_eq!(c.checkpoint(), chain.checkpoint());
}

#[test]
fn ingest_refuses_out_of_order_and_malformed() {
    let h = Holder::new(1);
    let mut chain = Chain::default();
    chain.append(h.publish(1, bundle(1)));
    let e = chain.entries[0].clone();
    let mut c = Client::new(REGISTRY, CFG, &[]).unwrap();
    assert_eq!(
        c.ingest(LogEntry {
            index: 1,
            ..e.clone()
        }),
        Err(RegistryError::OutOfOrder)
    );
    assert_eq!(
        c.ingest(LogEntry {
            version: 0,
            ..e.clone()
        }),
        Err(RegistryError::MalformedEntry)
    );
    assert_eq!(
        c.ingest(LogEntry {
            signature: vec![],
            ..e.clone()
        }),
        Err(RegistryError::MalformedEntry)
    );
    assert_eq!(
        c.ingest(LogEntry {
            signature: vec![1; MAX_SIGNATURE_BYTES + 1],
            ..e.clone()
        }),
        Err(RegistryError::MalformedEntry)
    );
    assert_eq!(c.checkpoint().count, 0, "nothing appended on error");
    c.ingest(LogEntry {
        signature: vec![1; MAX_SIGNATURE_BYTES],
        ..e.clone()
    })
    .unwrap();
    assert_eq!(c.ingest(e), Err(RegistryError::OutOfOrder));
}

// `max_entries` bounds the
// heads held, not the log. A log that stopped there let junk block every lookup and hide
// later revocations (`tests/junk_flood.rs`).
#[test]
fn the_log_goes_on_past_max_entries() {
    let h = Holder::new(1);
    let mut chain = Chain::default();
    for v in 1..=3 {
        chain.append(h.publish(v, bundle(v as u8)));
    }
    for max_entries in [1, 2] {
        let cfg = Config { max_entries, ..CFG };
        let mut c = Client::new(REGISTRY, cfg, &[]).unwrap();
        for e in &chain.entries {
            c.ingest(e.clone()).unwrap();
        }
        assert_eq!(c.checkpoint(), chain.checkpoint());
        let old = Checkpoint {
            count: 1,
            head: [9; 32],
        };
        assert_eq!(c.observe(SourceId(0), old), Err(RegistryError::TooOld));
    }
}

#[test]
fn lookup_needs_min_sources_exactly_at_local_checkpoint() {
    let h = Holder::new(1);
    let mut chain = Chain::default();
    chain.append(h.publish(1, bundle(1)));
    let mut c = synced(&chain, &[h.key()]);
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::NotConfirmed));
    c.observe(SourceId(0), chain.checkpoint()).unwrap();
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::NotConfirmed));
    // The same source again does not count twice.
    c.observe(SourceId(0), chain.checkpoint()).unwrap();
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::NotConfirmed));
    // A consistent but older checkpoint from a second source does not confirm.
    c.observe(
        SourceId(1),
        Checkpoint {
            count: 0,
            head: GENESIS_HEAD,
        },
    )
    .unwrap();
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::NotConfirmed));
    c.observe(SourceId(1), chain.checkpoint()).unwrap();
    assert_eq!(
        c.lookup(h.frame()),
        Ok(KeyStatus::Current {
            version: 1,
            bundle_hash: bundle(1)
        })
    );
}

#[test]
fn a_source_ahead_makes_the_client_stale_until_it_syncs() {
    let h = Holder::new(1);
    let mut chain = Chain::default();
    chain.append(h.publish(1, bundle(1)));
    let prefix = chain.clone();
    chain.append(h.revoke(2));
    let mut c = synced(&prefix, &[h.key()]);
    c.observe(SourceId(0), prefix.checkpoint()).unwrap();
    c.observe(SourceId(1), prefix.checkpoint()).unwrap();
    assert!(c.lookup(h.frame()).is_ok());
    c.observe(SourceId(2), chain.checkpoint()).unwrap();
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::Stale));
    c.ingest(chain.entries[1].clone()).unwrap();
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::NotConfirmed));
    c.observe(SourceId(0), chain.checkpoint()).unwrap();
    assert_eq!(c.lookup(h.frame()), Ok(KeyStatus::Revoked { version: 2 }));
}

#[test]
fn unwatched_and_malformed_keys_are_refused() {
    let a = Holder::new(1);
    let b = Holder::new(2);
    let mut chain = Chain::default();
    chain.append(a.publish(1, bundle(1)));
    chain.append(b.publish(1, bundle(2)));
    let mut c = synced(&chain, &[a.key()]);
    c.observe(SourceId(0), chain.checkpoint()).unwrap();
    c.observe(SourceId(1), chain.checkpoint()).unwrap();
    assert_eq!(c.lookup(b.frame()), Err(RegistryError::NotWatched));
    assert_eq!(
        c.lookup(&a.frame()[1..]),
        Err(RegistryError::InvalidIdentityKey)
    );
    assert!(c.lookup(a.frame()).is_ok());
}

#[test]
fn observation_capacity_is_enforced() {
    let mut c = Client::new(
        REGISTRY,
        Config {
            max_sources: 2,
            ..CFG
        },
        &[],
    )
    .unwrap();
    let cp = c.checkpoint();
    c.observe(SourceId(0), cp).unwrap();
    c.observe(SourceId(1), cp).unwrap();
    c.observe(SourceId(1), cp).unwrap(); // a known source, not a new one
    assert_eq!(
        c.observe(SourceId(2), cp),
        Err(RegistryError::CapacityExceeded)
    );
}

#[test]
fn conflict_against_local_head_is_sticky() {
    let h = Holder::new(1);
    let mut chain = Chain::default();
    chain.append(h.publish(1, bundle(1)));
    let mut c = synced(&chain, &[h.key()]);
    let lie = Checkpoint {
        count: 1,
        head: [9; 32],
    };
    assert_eq!(c.observe(SourceId(3), lie), Err(RegistryError::Conflict));
    let ev = c.conflict().unwrap();
    assert_eq!(
        (ev.count, ev.head_a, ev.head_b),
        (1, chain.checkpoint().head, [9; 32])
    );
    // Everything refuses afterwards, honest input included.
    assert_eq!(
        c.observe(SourceId(0), chain.checkpoint()),
        Err(RegistryError::Conflict)
    );
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::Conflict));
    assert_eq!(c.confirmed(), Err(RegistryError::Conflict));
    let mut next = chain.clone();
    next.append(h.publish(2, bundle(2)));
    assert_eq!(
        c.ingest(next.entries[1].clone()),
        Err(RegistryError::Conflict)
    );
}

#[test]
fn conflict_at_genesis_is_detected() {
    let mut c = Client::new(REGISTRY, CFG, &[]).unwrap();
    assert_eq!(
        c.observe(
            SourceId(0),
            Checkpoint {
                count: 0,
                head: [1; 32]
            }
        ),
        Err(RegistryError::Conflict)
    );
}

#[test]
fn two_sources_ahead_with_different_heads_conflict() {
    let mut c = Client::new(REGISTRY, CFG, &[]).unwrap();
    c.observe(
        SourceId(0),
        Checkpoint {
            count: 5,
            head: [1; 32],
        },
    )
    .unwrap();
    assert_eq!(
        c.observe(
            SourceId(1),
            Checkpoint {
                count: 5,
                head: [2; 32]
            }
        ),
        Err(RegistryError::Conflict)
    );
}

#[test]
fn an_observation_ahead_is_checked_when_the_log_reaches_it() {
    let h = Holder::new(1);
    let mut chain = Chain::default();
    chain.append(h.publish(1, bundle(1)));
    let mut c = Client::new(REGISTRY, CFG, &[h.key()]).unwrap();
    c.observe(
        SourceId(0),
        Checkpoint {
            count: 1,
            head: [7; 32],
        },
    )
    .unwrap();
    assert_eq!(
        c.ingest(chain.entries[0].clone()),
        Err(RegistryError::Conflict)
    );
    assert!(c.conflict().is_some());
}
