//! The relay's store: commit before acknowledge (draft section 4.3).
//!
//! Experimental: do not rely on this for safety.

use cairn_primitives::SecretBytes;

/// A CREATE request as sent (not as granted), kept so an equal repeat is
/// answered CREATED whatever the relay's policy is now (draft section 4.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CreateRequest {
    pub send_verifier: [u8; 32],
    pub cell_len: u16,
    pub quota_cells: u16,
    pub retention_s: u32,
    pub lifetime_s: u32,
    pub token: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredCell {
    pub seq: u64,
    /// The relay's clock (seconds) when the cell was stored; retention counts
    /// from here (draft 4.3, Retention).
    pub stored_s: u64,
    /// SHA-256 of `cell`.
    pub digest: [u8; 32],
    pub cell: Vec<u8>,
}

/// One queue as the store holds it. `quota_cells`, `retention_s` and
/// `lifetime_s` are the granted values; `requested` is the request as sent.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct QueueRecord {
    pub recv_id: [u8; 16],
    pub send_id: [u8; 16],
    pub recv_verifier: [u8; 32],
    pub send_verifier: [u8; 32],
    pub cell_len: u16,
    pub quota_cells: u16,
    pub retention_s: u32,
    pub lifetime_s: u32,
    pub requested: CreateRequest,
    /// The sequence number the next stored cell takes. Starts at 1; never
    /// decreases, so a number is never reused after a delete.
    pub next_seq: u64,
    /// Held cells, in increasing `seq`.
    pub cells: Vec<StoredCell>,
    /// CLOSE was committed: every later PUT is NOQUEUE (draft 4.3, CLOSE).
    pub closed: bool,
    /// The relay's clock (seconds) at creation; the lifetime counts from here.
    pub created_s: u64,
    /// Cells erased by retention in the queue's life; only rises, saturating
    /// (draft 4.3, Retention, S1D-9).
    pub expired_total: u32,
}

/// One atomic step of a commit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Change {
    CreateQueue(QueueRecord),
    /// Appends the cell and sets `next_seq` to `cell.seq + 1`.
    AppendCell {
        recv_id: [u8; 16],
        cell: StoredCell,
    },
    EraseCell {
        recv_id: [u8; 16],
        seq: u64,
    },
    /// Marks the queue closed for PUT (CLOSE).
    CloseQueue {
        recv_id: [u8; 16],
    },
    /// Erases the queue and every cell (DESTROY).
    DestroyQueue {
        recv_id: [u8; 16],
    },
    /// Erases a cell by retention and raises `expired_total` by one, in the
    /// same commit as the erasure (draft 4.3, Retention).
    ExpireCell {
        recv_id: [u8; 16],
        seq: u64,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// The store refused cleanly: nothing changed. The relay answers BUSY.
    Failed,
    /// The relay process died at this commit (crash injection). `committed`
    /// says whether the changes reached the store before it died.
    Crashed { committed: bool },
}

/// Where an armed crash strikes the next commit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CrashPoint {
    /// Nothing is committed and the relay dies without answering.
    BeforeCommit,
    /// The changes are committed and the relay dies before answering.
    AfterCommit,
}

pub trait Store {
    fn find_by_recv_id(&self, id: &[u8; 16]) -> Option<&QueueRecord>;
    fn find_by_send_id(&self, id: &[u8; 16]) -> Option<&QueueRecord>;
    fn find_by_recv_verifier(&self, verifier: &[u8; 32]) -> Option<&QueueRecord>;
    /// Every queue, for the retention sweep.
    fn queues(&self) -> &[QueueRecord];
    /// Applies every change atomically and durably, or none of them.
    ///
    /// # Errors
    /// `StoreError::Failed` with nothing changed, or `StoreError::Crashed`.
    fn commit(&mut self, changes: Vec<Change>) -> Result<(), StoreError>;
}

/// The in-memory store, with crash and failure injection for tests.
#[derive(Debug, Default)]
pub struct MemStore {
    queues: Vec<QueueRecord>,
    fail_next: bool,
    crash: Option<CrashPoint>,
    commits: u64,
}

impl MemStore {
    #[must_use]
    pub fn new() -> Self {
        MemStore::default()
    }

    /// The next `commit` fails cleanly with `StoreError::Failed`, changing
    /// nothing.
    pub fn fail_next_commit(&mut self) {
        self.fail_next = true;
    }

    /// Arms a crash for the next `commit`.
    pub fn arm_crash(&mut self, point: CrashPoint) {
        self.crash = Some(point);
    }

    /// Commits that reached the store (a commit that crashed after applying
    /// counts; one that failed or crashed before applying does not).
    #[must_use]
    pub fn commit_count(&self) -> u64 {
        self.commits
    }

    /// Every queue, in creation order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<QueueRecord> {
        self.queues.clone()
    }

    /// Applies every change, or none: on a refusal the queues are put back as
    /// they were.
    fn apply(&mut self, changes: Vec<Change>) -> Result<(), StoreError> {
        let before = self.queues.clone();
        for change in changes {
            if self.apply_one(change).is_err() {
                self.queues = before;
                return Err(StoreError::Failed);
            }
        }
        Ok(())
    }

    fn apply_one(&mut self, change: Change) -> Result<(), StoreError> {
        match change {
            Change::CreateQueue(record) => {
                let clash = self.queues.iter().any(|q| {
                    q.recv_id == record.recv_id
                        || q.send_id == record.send_id
                        || q.recv_verifier == record.recv_verifier
                });
                if clash {
                    return Err(StoreError::Failed);
                }
                self.queues.push(record);
            }
            Change::AppendCell { recv_id, cell } => {
                let index = self.index_of(&recv_id).ok_or(StoreError::Failed)?;
                let queue = self.queues.get_mut(index).ok_or(StoreError::Failed)?;
                // A sequence number is never reused and always rises.
                let rises = cell.seq >= queue.next_seq
                    && queue.cells.last().is_none_or(|last| cell.seq > last.seq);
                if !rises {
                    return Err(StoreError::Failed);
                }
                queue.next_seq = cell.seq.checked_add(1).ok_or(StoreError::Failed)?;
                queue.cells.push(cell);
            }
            Change::EraseCell { recv_id, seq } | Change::ExpireCell { recv_id, seq } => {
                let expire = matches!(change, Change::ExpireCell { .. });
                let index = self.index_of(&recv_id).ok_or(StoreError::Failed)?;
                let queue = self.queues.get_mut(index).ok_or(StoreError::Failed)?;
                let at = queue
                    .cells
                    .iter()
                    .position(|c| c.seq == seq)
                    .ok_or(StoreError::Failed)?;
                queue.cells.remove(at);
                if expire {
                    queue.expired_total = queue.expired_total.saturating_add(1);
                }
            }
            Change::CloseQueue { recv_id } => {
                let index = self.index_of(&recv_id).ok_or(StoreError::Failed)?;
                let queue = self.queues.get_mut(index).ok_or(StoreError::Failed)?;
                queue.closed = true;
            }
            Change::DestroyQueue { recv_id } => {
                let index = self.index_of(&recv_id).ok_or(StoreError::Failed)?;
                self.queues.remove(index);
            }
        }
        Ok(())
    }

    fn index_of(&self, recv_id: &[u8; 16]) -> Option<usize> {
        self.queues.iter().position(|q| &q.recv_id == recv_id)
    }
}

impl Store for MemStore {
    fn queues(&self) -> &[QueueRecord] {
        &self.queues
    }

    fn find_by_recv_id(&self, id: &[u8; 16]) -> Option<&QueueRecord> {
        self.queues.iter().find(|q| &q.recv_id == id)
    }

    fn find_by_send_id(&self, id: &[u8; 16]) -> Option<&QueueRecord> {
        self.queues.iter().find(|q| &q.send_id == id)
    }

    fn find_by_recv_verifier(&self, verifier: &[u8; 32]) -> Option<&QueueRecord> {
        // Every stored verifier is compared, in constant time, whether or not an
        // earlier one matched: the time does not depend on a verifier's prefix.
        let presented = SecretBytes::new(*verifier);
        let mut found = None;
        for queue in &self.queues {
            let same = SecretBytes::new(queue.recv_verifier) == presented;
            if same && found.is_none() {
                found = Some(queue);
            }
        }
        found
    }

    fn commit(&mut self, changes: Vec<Change>) -> Result<(), StoreError> {
        if self.fail_next {
            self.fail_next = false;
            return Err(StoreError::Failed);
        }
        let crash = self.crash.take();
        if crash == Some(CrashPoint::BeforeCommit) {
            return Err(StoreError::Crashed { committed: false });
        }
        self.apply(changes)?;
        self.commits = self.commits.saturating_add(1);
        if crash == Some(CrashPoint::AfterCommit) {
            return Err(StoreError::Crashed { committed: true });
        }
        Ok(())
    }
}
