//! The sans-I/O gossip client: a local replica of the log, checkpoints observed from
//! sources, split-view detection and confirmed lookups.

use crate::entry::{
    next_head, resolve, verify_entry, Checkpoint, IdentityKey, KeyStatus, LogEntry, RegistryId,
    GENESIS_HEAD, MAX_SIGNATURE_BYTES, SIGNATURE_LEN,
};
use crate::RegistryError;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Most conflict records kept for audit; the oldest is dropped beyond it.
pub const MAX_CONFLICT_HISTORY: usize = 32;

/// A checkpoint source, named by the caller (an RPC endpoint, a relay, a peer). The
/// client counts distinct ids; that distinct ids are independent, authenticated sources
/// is the caller's responsibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceId(pub u32);

/// Client bounds. Every bound is enforced; exceeding one is a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Distinct sources that must report exactly the local checkpoint before a lookup
    /// is answered. At least 2: the source the log came from and one independent one.
    pub min_sources: usize,
    /// Most recent log heads held (32 bytes each), not a bound on the log: anyone can
    /// append junk, so a bounded log would let junk stop every lookup and hide every later
    /// revocation. A report older than the heads held cannot be checked
    /// ([`RegistryError::TooOld`]).
    pub max_entries: usize,
    /// Most distinct sources tracked at once (each: its latest report and its
    /// high-water report). At least `min_sources`.
    pub max_sources: usize,
    /// Most watched identities.
    pub max_watched: usize,
    /// Most entries kept per watched identity. Only valid, distinct entries are kept,
    /// so only holders of that identity's signing keys can fill it. An identity that
    /// would exceed it is refused alone ([`Client::lookup`] returns
    /// [`RegistryError::CapacityExceeded`] for it, its entries are dropped); the heads
    /// and every other identity go on. Memory: at most `max_watched * max_kept` entries.
    pub max_kept: usize,
}

/// Two checkpoints with the same count and different heads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConflictEvidence {
    /// The shared count.
    pub count: u64,
    /// One head.
    pub head_a: [u8; 32],
    /// The other head.
    pub head_b: [u8; 32],
    /// Who reported `head_a`: `None` is the local log.
    pub source_a: Option<SourceId>,
    /// Who reported `head_b`.
    pub source_b: Option<SourceId>,
}

impl ConflictEvidence {
    fn involves(&self, source: SourceId) -> bool {
        self.source_a == Some(source) || self.source_b == Some(source)
    }
}

/// The client. Feed it the log in order ([`Client::ingest`]) and the checkpoints that
/// sources report ([`Client::observe`]); it answers [`Client::lookup`] only when enough
/// sources confirm the local checkpoint and no conflict is active.
pub struct Client {
    registry: RegistryId,
    config: Config,
    watched: Vec<Watched>,
    /// Number of entries ingested.
    count: u64,
    /// The heads after the last entries, oldest first: the back is the head after `count`
    /// entries. At least 1, at most `max_entries`.
    heads: VecDeque<[u8; 32]>,
    sources: Vec<SourceState>,
    conflict: Option<ConflictEvidence>,
    history: Vec<ConflictEvidence>,
}

/// A watched identity and its kept entries.
struct Watched {
    key: IdentityKey,
    /// Valid, distinct entries, in log order; at most `max_kept`.
    kept: Vec<LogEntry>,
    /// Set when one more entry would have exceeded `max_kept`: the identity is refused
    /// for good and `kept` is emptied.
    overflowed: bool,
}

/// What a source has reported.
#[derive(Clone, Copy)]
struct SourceState {
    source: SourceId,
    /// Its latest report (replaced by its next report).
    latest: Checkpoint,
    /// Its highest-count report. A lower report never lowers it; only
    /// [`Client::forget_source`] clears it. Staleness is judged on it.
    high: Checkpoint,
}

impl Client {
    /// A client for `registry` that keeps the valid entries of the `watched` identities.
    ///
    /// # Errors
    /// [`RegistryError::InvalidConfig`] when `min_sources < 2`, `max_entries == 0` or
    /// `max_sources < min_sources`; [`RegistryError::CapacityExceeded`] when `watched`
    /// holds more than `max_watched` distinct identities.
    pub fn new(
        registry: RegistryId,
        config: Config,
        watched: &[IdentityKey],
    ) -> Result<Client, RegistryError> {
        if config.min_sources < 2
            || config.max_entries == 0
            || config.max_sources < config.min_sources
        {
            return Err(RegistryError::InvalidConfig);
        }
        let mut keys: Vec<Watched> = Vec::new();
        for key in watched {
            if keys.iter().any(|w| w.key.identity() == key.identity()) {
                continue;
            }
            if keys.len() >= config.max_watched {
                return Err(RegistryError::CapacityExceeded);
            }
            keys.push(Watched {
                key: key.clone(),
                kept: Vec::new(),
                overflowed: false,
            });
        }
        Ok(Client {
            registry,
            config,
            watched: keys,
            count: 0,
            heads: VecDeque::from([GENESIS_HEAD]),
            sources: Vec::new(),
            conflict: None,
            history: Vec::new(),
        })
    }

    /// The local checkpoint: the number of entries ingested and the head after them.
    #[must_use]
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            count: self.count,
            head: self.heads.back().copied().unwrap_or(GENESIS_HEAD),
        }
    }

    /// The active conflict, if any. While it is set every call refuses.
    #[must_use]
    pub fn conflict(&self) -> Option<ConflictEvidence> {
        self.conflict
    }

    /// Every conflict recorded (the active one included), oldest first, at most
    /// [`MAX_CONFLICT_HISTORY`]. [`Client::forget_source`] never removes a record.
    #[must_use]
    pub fn conflict_history(&self) -> &[ConflictEvidence] {
        &self.history
    }

    /// Number of entries kept for watched identities.
    #[must_use]
    pub fn kept_len(&self) -> usize {
        self.watched.iter().map(|w| w.kept.len()).sum()
    }

    /// The head after `count` entries: `None` when the log has not reached it.
    ///
    /// # Errors
    /// [`RegistryError::TooOld`] when it is no longer held.
    fn head_at(&self, count: u64) -> Result<Option<[u8; 32]>, RegistryError> {
        let Some(back) = self.count.checked_sub(count) else {
            return Ok(None);
        };
        if count == 0 {
            return Ok(Some(GENESIS_HEAD));
        }
        usize::try_from(back)
            .ok()
            .and_then(|back| self.heads.iter().rev().nth(back))
            .map(|head| Some(*head))
            .ok_or(RegistryError::TooOld)
    }

    fn refuse_if_conflicted(&self) -> Result<(), RegistryError> {
        if self.conflict.is_some() {
            Err(RegistryError::Conflict)
        } else {
            Ok(())
        }
    }

    fn record_conflict(&mut self, evidence: ConflictEvidence) -> RegistryError {
        if self.conflict.is_none() {
            self.conflict = Some(evidence);
            if self.history.len() >= MAX_CONFLICT_HISTORY {
                self.history.remove(0);
            }
            self.history.push(evidence);
        }
        RegistryError::Conflict
    }

    /// Every report held: each source's latest and high-water report.
    fn reports(&self) -> impl Iterator<Item = (SourceId, Checkpoint)> + '_ {
        self.sources
            .iter()
            .flat_map(|s| [(s.source, s.latest), (s.source, s.high)])
    }

    /// The watched identity `entry` is kept for: a watched, not overflowed identity, the
    /// exact signature length, valid, and not equal to an entry already kept.
    fn keeper(&self, entry: &LogEntry) -> Option<usize> {
        if entry.signature.len() != SIGNATURE_LEN {
            return None;
        }
        let i = self
            .watched
            .iter()
            .position(|w| w.key.identity() == entry.identity)?;
        let w = self.watched.get(i)?;
        let duplicate = w
            .kept
            .iter()
            .any(|k| k.version == entry.version && k.bundle_hash == entry.bundle_hash);
        if w.overflowed || duplicate || !verify_entry(&self.registry, &w.key, entry) {
            return None;
        }
        Some(i)
    }

    /// Appends the next log entry and advances the head. Reports at the new count are
    /// checked against the new head. A watched identity whose kept entries would exceed
    /// `max_kept` is refused alone; the head still advances.
    ///
    /// # Errors
    /// [`RegistryError::Conflict`] while a conflict is active, or when the new head
    /// contradicts a report at the new count (the entry is then appended and the
    /// conflict recorded); [`RegistryError::OutOfOrder`] when `entry.index` is not the
    /// local count; [`RegistryError::CapacityExceeded`] at `u64::MAX` entries;
    /// [`RegistryError::MalformedEntry`] for an entry the contract refuses. Nothing is
    /// appended on any other error.
    pub fn ingest(&mut self, entry: LogEntry) -> Result<(), RegistryError> {
        self.refuse_if_conflicted()?;
        let local = self.checkpoint();
        if entry.index != local.count {
            return Err(RegistryError::OutOfOrder);
        }
        let count = local
            .count
            .checked_add(1)
            .ok_or(RegistryError::CapacityExceeded)?;
        if entry.version == 0
            || entry.signature.is_empty()
            || entry.signature.len() > MAX_SIGNATURE_BYTES
        {
            return Err(RegistryError::MalformedEntry);
        }
        let keeper = self.keeper(&entry);
        let head = next_head(&local.head, &entry);
        while self.heads.len() >= self.config.max_entries {
            self.heads.pop_front();
        }
        self.heads.push_back(head);
        self.count = count;
        let max_kept = self.config.max_kept;
        if let Some(w) = keeper.and_then(|i| self.watched.get_mut(i)) {
            if w.kept.len() >= max_kept {
                w.overflowed = true;
                w.kept = Vec::new();
            } else {
                w.kept.push(entry);
            }
        }
        let contradicted = self
            .reports()
            .find(|(_, cp)| cp.count == count && cp.head != head);
        if let Some((source, cp)) = contradicted {
            return Err(self.record_conflict(ConflictEvidence {
                count,
                head_a: head,
                head_b: cp.head,
                source_a: None,
                source_b: Some(source),
            }));
        }
        Ok(())
    }

    /// Records the checkpoint `source` reports, replacing that source's latest report
    /// (its high-water report only rises), and checks it against the local log and
    /// every report held.
    ///
    /// # Errors
    /// [`RegistryError::Conflict`] when it contradicts the local head at its count or
    /// another report with the same count (recorded; active until
    /// [`Client::forget_source`] removes a source it involves), or while a conflict is
    /// active; [`RegistryError::CapacityExceeded`] for a new source when `max_sources`
    /// sources are tracked; [`RegistryError::TooOld`] when the local head at its count is
    /// no longer held, so the report was not checked against the log. It then still
    /// replaces a tracked source's latest report, so that source confirms nothing until it
    /// reports again; a new source is not tracked.
    pub fn observe(&mut self, source: SourceId, cp: Checkpoint) -> Result<(), RegistryError> {
        self.refuse_if_conflicted()?;
        let known = self.head_at(cp.count);
        if let Ok(Some(local)) = known {
            if local != cp.head {
                return Err(self.record_conflict(ConflictEvidence {
                    count: cp.count,
                    head_a: local,
                    head_b: cp.head,
                    source_a: None,
                    source_b: Some(source),
                }));
            }
        }
        let other = self
            .reports()
            .find(|(_, seen)| seen.count == cp.count && seen.head != cp.head);
        if let Some((other_source, seen)) = other {
            return Err(self.record_conflict(ConflictEvidence {
                count: cp.count,
                head_a: seen.head,
                head_b: cp.head,
                source_a: Some(other_source),
                source_b: Some(source),
            }));
        }
        if let Some(state) = self.sources.iter_mut().find(|s| s.source == source) {
            state.latest = cp;
            if cp.count > state.high.count {
                state.high = cp;
            }
            return known.map(|_| ());
        }
        known?;
        if self.sources.len() >= self.config.max_sources {
            return Err(RegistryError::CapacityExceeded);
        }
        self.sources.push(SourceState {
            source,
            latest: cp,
            high: cp,
        });
        Ok(())
    }

    /// Stops tracking `source`: its reports (its high-water mark included) are dropped,
    /// and an active conflict that it
    /// is part of is cleared. The record stays in [`Client::conflict_history`]. This is a
    /// trust decision (that source is judged faulty) and belongs to policy or a human,
    /// never to an automatic retry.
    pub fn forget_source(&mut self, source: SourceId) {
        self.sources.retain(|s| s.source != source);
        if self.conflict.is_some_and(|c| c.involves(source)) {
            self.conflict = None;
        }
    }

    /// The local checkpoint, if it is confirmed: no active conflict, no source's
    /// high-water report ahead of it (a source that once reported more entries keeps
    /// the client stale until the log catches up or the source is forgotten), and at
    /// least `min_sources` distinct sources whose latest report is exactly the local
    /// checkpoint.
    ///
    /// # Errors
    /// [`RegistryError::Conflict`], [`RegistryError::Stale`] or
    /// [`RegistryError::NotConfirmed`].
    pub fn confirmed(&self) -> Result<Checkpoint, RegistryError> {
        self.refuse_if_conflicted()?;
        let local = self.checkpoint();
        let mut agreeing = 0usize;
        for state in &self.sources {
            if state.high.count > local.count {
                return Err(RegistryError::Stale);
            }
            if state.latest == local {
                agreeing = agreeing.saturating_add(1);
            }
        }
        if agreeing < self.config.min_sources {
            return Err(RegistryError::NotConfirmed);
        }
        Ok(local)
    }

    /// What the confirmed log says about the identity of `identity_key` (a spec §5
    /// identity public key frame). See [`resolve`] for the rules.
    ///
    /// # Errors
    /// Any error of [`Client::confirmed`]; [`RegistryError::InvalidIdentityKey`];
    /// [`RegistryError::NotWatched`]; [`RegistryError::CapacityExceeded`] for an
    /// identity that overflowed `max_kept`; any error of [`resolve`].
    pub fn lookup(&self, identity_key: &[u8]) -> Result<KeyStatus, RegistryError> {
        self.confirmed()?;
        let key = IdentityKey::parse(identity_key)?;
        let Some(w) = self
            .watched
            .iter()
            .find(|w| w.key.identity() == key.identity())
        else {
            return Err(RegistryError::NotWatched);
        };
        if w.overflowed {
            return Err(RegistryError::CapacityExceeded);
        }
        resolve(&self.registry, &w.key, &w.kept)
    }
}
