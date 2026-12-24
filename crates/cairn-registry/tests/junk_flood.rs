//! Junk past `max_entries` must stop neither lookups nor
//! revocations, with bounded memory, and an unchecked view is never taken as fresh.
//! AI-written, no human review.

mod common;

use cairn_registry::{
    next_head, Checkpoint, Client, Config, KeyStatus, RegistryError, SourceId, GENESIS_HEAD,
};
use common::{bundle, junk, Chain, Holder, REGISTRY};

const CFG: Config = Config {
    min_sources: 2,
    max_entries: 8,
    max_sources: 4,
    max_watched: 4,
    max_kept: 4,
};

/// The log and its head after every count.
struct Log {
    chain: Chain,
    heads: Vec<[u8; 32]>,
}

impl Log {
    fn at(&self, count: u64) -> Checkpoint {
        Checkpoint {
            count,
            head: self.heads[count as usize],
        }
    }
    fn append(&mut self, d: common::Draft) {
        self.chain.append(d);
        let head = next_head(
            self.heads.last().unwrap(),
            self.chain.entries.last().unwrap(),
        );
        self.heads.push(head);
    }
}

fn confirm(c: &mut Client, log: &Log) {
    let cp = log.at(log.chain.entries.len() as u64);
    c.observe(SourceId(0), cp).unwrap();
    c.observe(SourceId(1), cp).unwrap();
}

/// A client that ingested `h`'s version 1 and then a flood of junk, half of it for `h`.
fn flooded(h: &Holder) -> (Client, Log) {
    let mut log = Log {
        chain: Chain::default(),
        heads: vec![GENESIS_HEAD],
    };
    log.append(h.publish(1, bundle(1)));
    for i in 0..100u8 {
        let id = if i % 2 == 0 { h.identity() } else { [i; 32] };
        log.append(junk(id, u64::from(i) + 1, bundle(i), i));
    }
    let mut c = Client::new(REGISTRY, CFG, &[h.key()]).unwrap();
    for e in &log.chain.entries {
        c.ingest(e.clone())
            .expect("the log goes on past max_entries");
    }
    (c, log)
}

#[test]
fn a_junk_flood_blocks_neither_lookups_nor_a_later_revocation() {
    let h = Holder::new(1);
    let (mut c, mut log) = flooded(&h);
    confirm(&mut c, &log);
    let current = KeyStatus::Current {
        version: 1,
        bundle_hash: bundle(1),
    };
    assert_eq!(c.lookup(h.frame()), Ok(current));
    assert_eq!(c.kept_len(), 1, "junk is not kept");
    // A revocation after the flood: stale until ingested, then revoked.
    log.append(h.revoke(2));
    c.observe(SourceId(1), log.at(102)).unwrap();
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::Stale));
    c.ingest(log.chain.entries.last().unwrap().clone()).unwrap();
    assert_eq!(c.lookup(h.frame()), Err(RegistryError::NotConfirmed));
    confirm(&mut c, &log);
    assert_eq!(c.lookup(h.frame()), Ok(KeyStatus::Revoked { version: 2 }));
}

/// The heads held are the last `max_entries`: inside them a false report is a conflict;
/// below them a report cannot be checked, which is said, and it confirms nothing.
#[test]
fn a_report_too_old_to_check_is_refused_and_confirms_nothing() {
    let h = Holder::new(1);
    let (mut c, log) = flooded(&h);
    confirm(&mut c, &log);
    let n = log.chain.entries.len() as u64;
    let oldest = n + 1 - CFG.max_entries as u64;
    assert_eq!(c.observe(SourceId(2), log.at(oldest)), Ok(()));
    assert_eq!(
        c.observe(SourceId(1), log.at(oldest - 1)),
        Err(RegistryError::TooOld)
    );
    assert_eq!(c.conflict(), None);
    assert_eq!(
        c.lookup(h.frame()),
        Err(RegistryError::NotConfirmed),
        "the source no longer stands behind the local checkpoint"
    );
    confirm(&mut c, &log);
    assert!(c.lookup(h.frame()).is_ok());
    // The genesis head is always known.
    assert_eq!(c.observe(SourceId(2), log.at(0)), Ok(()));
    let mut lie = log.at(oldest);
    lie.head[0] ^= 1;
    assert_eq!(c.observe(SourceId(2), lie), Err(RegistryError::Conflict));
}
