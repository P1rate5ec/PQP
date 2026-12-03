//! The relay: the six requests of draft section 4.2 (CREATE, PUT, FETCH,
//! DELETE from plan unit S1-U1; CLOSE and DESTROY from unit S1-REST), each
//! with the ordered checks of draft section 4.3.
//!
//! Experimental: do not rely on this for safety. No link, no rate policy. The
//! relay sees which queue each request names and when.

use crate::store::{Change, CreateRequest, QueueRecord, Store, StoreError, StoredCell};
use cairn_mailbox::link::{RECORD_OVERHEAD, STREAM_MAX};
use cairn_mailbox::wire::{self, CreateFields};
use cairn_mailbox::{cell_digest, recv_verifier, send_verifier};
use cairn_primitives::SecretBytes;

/// The relay's creation policy (draft section 4.3, CREATE step 4 and step 5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    /// The most `quota_cells` the relay grants; a larger request is lowered,
    /// never raised, and CREATED says so.
    pub max_quota_cells: u16,
    /// The policy refuses a new queue: REFUSED.
    pub refuse_create: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_quota_cells: u16::MAX,
            refuse_create: false,
        }
    }
}

/// The relay's global budget (cross-family review, Kimi item 2): the relay
/// authenticates no client, so without an aggregate bound anyone could grow
/// its memory without limit. Past the queue budget a new CREATE is REFUSED
/// (draft 4.3 CREATE step 4, "the relay's policy refuses"); past the byte
/// budget a PUT is QUOTA (PUT step 4, "nothing stored, nothing evicted").
/// Nothing is ever evicted to make room. Kept apart from [`Policy`] so that
/// the existing struct literals of `Policy` stay valid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Budget {
    /// The most queues the relay holds at once.
    pub max_queues: usize,
    /// The most bytes of stored cells, over every queue.
    pub max_cell_bytes: u64,
}

impl Default for Budget {
    /// 4096 queues and 256 MiB of cells: a host-demo figure, not a measured
    /// one (harden later: the store also clones itself at every commit, so
    /// the peak is about twice this).
    fn default() -> Self {
        Budget {
            max_queues: 4096,
            max_cell_bytes: 256 << 20,
        }
    }
}

/// Where the relay's `recv_id` and `send_id` come from (draft section 4.3:
/// 16 bytes each, drawn independently). The test supplies a counter.
pub trait IdSource {
    fn draw_id(&mut self) -> [u8; 16];
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RelayError {
    /// The relay died (crash injection) and gives no answer until `restart`.
    Crashed,
}

/// How many times CREATE redraws an identifier that collides with a held one
/// before it answers BUSY. A collision of two uniform 128-bit draws is not
/// expected; the bound only keeps the loop finite for a faulty source.
const ID_DRAW_ATTEMPTS: usize = 8;

pub struct Relay<S: Store> {
    store: S,
    ids: Box<dyn IdSource + Send>,
    policy: Policy,
    budget: Budget,
    dead: bool,
    /// The relay's clock, seconds; starts at 0 and never goes back.
    now_s: u64,
}

/// What a state-changing step returns: the answer, or the relay's death.
type Answer = Result<Vec<u8>, RelayError>;

/// A request handler of the relay.
type Handler<S> = fn(&mut Relay<S>, &[u8]) -> Answer;

fn status_only(status: u8) -> Vec<u8> {
    vec![status]
}

/// Compares two verifiers in constant time (`SecretBytes` equality) and wipes
/// both copies.
fn same_verifier(stored: &[u8; 32], presented: &[u8; 32]) -> bool {
    SecretBytes::new(*stored) == SecretBytes::new(*presented)
}

/// How many cells of `cell_len` a CELLS answer can carry so that its link
/// record stays within the stream message limit (draft 5.3: `CELLS_FIXED_LEN +
/// k x (SEQ_LEN + cell_len) + RECORD_OVERHEAD <= STREAM_MAX`).
fn cells_that_fit(cell_len: u16) -> usize {
    let room = STREAM_MAX.saturating_sub(RECORD_OVERHEAD + wire::CELLS_FIXED_LEN);
    room / (wire::SEQ_LEN + usize::from(cell_len))
}

fn be_u64(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

fn be_u32(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

fn be_u16(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.try_into().ok()?))
}

/// The identifier and capability of a PUT, FETCH or DELETE (draft 4.2: the
/// bytes after `op`).
fn id_and_cap(request: &[u8]) -> Option<([u8; 16], SecretBytes<32>)> {
    let id: [u8; 16] = request.get(1..1 + wire::ID_LEN)?.try_into().ok()?;
    let cap: [u8; 32] = request
        .get(1 + wire::ID_LEN..1 + wire::ID_LEN + wire::CAP_LEN)?
        .try_into()
        .ok()?;
    Some((id, SecretBytes::new(cap)))
}

impl<S: Store> Relay<S> {
    #[must_use]
    pub fn new(store: S, ids: Box<dyn IdSource + Send>) -> Self {
        Relay {
            store,
            ids,
            policy: Policy::default(),
            budget: Budget::default(),
            dead: false,
            now_s: 0,
        }
    }

    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
    }

    /// Sets the global budget (queues and stored cell bytes).
    pub fn set_budget(&mut self, budget: Budget) {
        self.budget = budget;
    }

    /// Bytes of every stored cell, over every queue.
    fn stored_cell_bytes(&self) -> u64 {
        self.store
            .queues()
            .iter()
            .map(|q| {
                u64::try_from(q.cells.len())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(u64::from(q.cell_len))
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Brings a crashed relay back; it answers again from what the store holds.
    pub fn restart(&mut self) {
        self.dead = false;
    }

    /// Moves the relay's clock to `now_s` (seconds; a value below the current
    /// one is ignored: the clock never goes back) and erases every cell older
    /// than its queue's `retention_s`, raising that queue's `expired_total` in
    /// the same commit (draft 4.3, Retention). A refused commit erases and
    /// counts nothing; the next call tries again.
    ///
    /// # Errors
    /// `RelayError::Crashed` when the relay is dead or dies at this commit.
    pub fn advance_to(&mut self, now_s: u64) -> Result<(), RelayError> {
        if self.dead {
            return Err(RelayError::Crashed);
        }
        self.now_s = self.now_s.max(now_s);
        let now = self.now_s;
        let changes: Vec<Change> = self
            .store
            .queues()
            .iter()
            .flat_map(|q| {
                q.cells
                    .iter()
                    .filter(move |c| now.saturating_sub(c.stored_s) > u64::from(q.retention_s))
                    .map(move |c| Change::ExpireCell {
                        recv_id: q.recv_id,
                        seq: c.seq,
                    })
            })
            .collect();
        if changes.is_empty() {
            return Ok(());
        }
        self.commit(changes).map(|_| ())
    }

    /// The relay's clock, seconds.
    #[must_use]
    pub fn now_s(&self) -> u64 {
        self.now_s
    }

    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Handles one request (draft section 4.3) and returns its response
    /// (section 4.4), or `Crashed` when the relay died before answering.
    ///
    /// Every failure is an answer (SIZE, NOQUEUE, ...) with nothing changed;
    /// only the injected crash gives none. No input makes it panic.
    ///
    /// # Errors
    /// `RelayError::Crashed`, now and for every request until `restart`.
    pub fn handle(&mut self, request: &[u8]) -> Result<Vec<u8>, RelayError> {
        if self.dead {
            return Err(RelayError::Crashed);
        }
        // "Any request": an unknown first byte, or a request shorter than its
        // operation's fixed part, is SIZE.
        let (fixed, handler): (usize, Handler<S>) = match request.first() {
            Some(&wire::OP_CREATE) => (wire::CREATE_FIXED_LEN, Self::create),
            Some(&wire::OP_PUT) => (wire::PUT_FIXED_LEN, Self::put),
            Some(&wire::OP_FETCH) => (wire::FETCH_LEN, Self::fetch),
            Some(&wire::OP_DELETE) => (wire::DELETE_FIXED_LEN, Self::delete),
            Some(&wire::OP_CLOSE) => (wire::CLOSE_LEN, Self::close),
            Some(&wire::OP_DESTROY) => (wire::CLOSE_LEN, Self::destroy),
            _ => return Ok(status_only(wire::ST_SIZE)),
        };
        if request.len() < fixed {
            return Ok(status_only(wire::ST_SIZE));
        }
        handler(self, request)
    }

    /// Commits `changes`. `Ok(None)`: committed, the caller may answer.
    /// `Ok(Some(busy))`: the store refused cleanly, nothing changed. `Err`: the
    /// relay died at this commit and answers nothing.
    fn commit(&mut self, changes: Vec<Change>) -> Result<Option<Vec<u8>>, RelayError> {
        match self.store.commit(changes) {
            Ok(()) => Ok(None),
            Err(StoreError::Failed) => Ok(Some(status_only(wire::ST_BUSY))),
            Err(StoreError::Crashed { .. }) => {
                self.dead = true;
                Err(RelayError::Crashed)
            }
        }
    }

    fn id_in_use(&self, id: &[u8; 16]) -> bool {
        self.store.find_by_recv_id(id).is_some() || self.store.find_by_send_id(id).is_some()
    }

    /// Draws the two independent identifiers of a new queue.
    fn draw_ids(&mut self) -> Option<([u8; 16], [u8; 16])> {
        for _ in 0..ID_DRAW_ATTEMPTS {
            let recv_id = self.ids.draw_id();
            let send_id = self.ids.draw_id();
            if recv_id != send_id && !self.id_in_use(&recv_id) && !self.id_in_use(&send_id) {
                return Some((recv_id, send_id));
            }
        }
        None
    }

    // ------------------------------------------------------------------ CREATE

    /// Seconds of lifetime left: 0 once closed or past the lifetime (draft 4.4).
    fn remaining_s(&self, record: &QueueRecord) -> u32 {
        if record.closed {
            return 0;
        }
        let end = record
            .created_s
            .saturating_add(u64::from(record.lifetime_s));
        u32::try_from(end.saturating_sub(self.now_s)).unwrap_or(u32::MAX)
    }

    fn created(&self, record: &QueueRecord) -> Vec<u8> {
        let mut out = Vec::with_capacity(wire::CREATED_LEN);
        out.push(wire::ST_CREATED);
        out.extend_from_slice(&record.recv_id);
        out.extend_from_slice(&record.send_id);
        out.extend_from_slice(&record.cell_len.to_be_bytes());
        out.extend_from_slice(&record.quota_cells.to_be_bytes());
        out.extend_from_slice(&record.retention_s.to_be_bytes());
        out.extend_from_slice(&record.lifetime_s.to_be_bytes());
        out.extend_from_slice(&self.remaining_s(record).to_be_bytes());
        out
    }

    /// Parses a CREATE whose length has already been checked against its token.
    fn parse_create(request: &[u8]) -> Option<CreateFields> {
        let token_len = usize::from(*request.get(wire::CREATE_FIXED_LEN - 1)?);
        Some(CreateFields {
            recv_verifier: request.get(1..33)?.try_into().ok()?,
            send_verifier: request.get(33..65)?.try_into().ok()?,
            cell_len: be_u16(request.get(65..67)?)?,
            quota_cells: be_u16(request.get(67..69)?)?,
            retention_s: be_u32(request.get(69..73)?)?,
            lifetime_s: be_u32(request.get(73..77)?)?,
            token: request
                .get(wire::CREATE_FIXED_LEN..wire::CREATE_FIXED_LEN + token_len)?
                .to_vec(),
        })
    }

    fn create(&mut self, request: &[u8]) -> Answer {
        let size = || Ok(status_only(wire::ST_SIZE));
        // C1: token_len above 64, or a length other than 78 + token_len.
        let Some(&token_len) = request.get(wire::CREATE_FIXED_LEN - 1) else {
            return size();
        };
        let token_len = usize::from(token_len);
        if token_len > wire::TOKEN_MAX || request.len() != wire::CREATE_FIXED_LEN + token_len {
            return size();
        }
        let Some(fields) = Self::parse_create(request) else {
            return size();
        };
        // C2: cell_len below 212; quota, retention or lifetime 0.
        if fields.cell_len < wire::MIN_CELL_LEN
            || fields.quota_cells == 0
            || fields.retention_s == 0
            || fields.lifetime_s == 0
        {
            return size();
        }
        // C3: a queue with this recv_verifier exists. Compared as requested.
        let requested = CreateRequest {
            send_verifier: fields.send_verifier,
            cell_len: fields.cell_len,
            quota_cells: fields.quota_cells,
            retention_s: fields.retention_s,
            lifetime_s: fields.lifetime_s,
            token: fields.token,
        };
        if let Some(existing) = self.store.find_by_recv_verifier(&fields.recv_verifier) {
            return Ok(if existing.requested == requested {
                self.created(existing)
            } else {
                status_only(wire::ST_CONFLICT)
            });
        }
        // C4: the policy refuses. A policy that grants no cell at all (maximum
        // 0) is read as refusing: a queue of quota 0 could hold nothing.
        // The global queue budget is part of the policy (Kimi item 2).
        if self.policy.refuse_create
            || self.policy.max_quota_cells == 0
            || self.store.queues().len() >= self.budget.max_queues
        {
            return Ok(status_only(wire::ST_REFUSED));
        }
        // C5: draw the identifiers, store with the request as sent and the
        // granted values, answer only after the commit. The quota is lowered to
        // the policy's maximum, never raised; `cell_len` is never changed.
        let Some((recv_id, send_id)) = self.draw_ids() else {
            return Ok(status_only(wire::ST_BUSY));
        };
        let record = QueueRecord {
            recv_id,
            send_id,
            recv_verifier: fields.recv_verifier,
            send_verifier: requested.send_verifier,
            cell_len: requested.cell_len,
            quota_cells: requested.quota_cells.min(self.policy.max_quota_cells),
            retention_s: requested.retention_s,
            lifetime_s: requested.lifetime_s,
            requested,
            next_seq: wire::FIRST_SEQ,
            cells: Vec::new(),
            closed: false,
            created_s: self.now_s,
            expired_total: 0,
        };
        let answer = self.created(&record);
        if let Some(busy) = self.commit(vec![Change::CreateQueue(record)])? {
            return Ok(busy);
        }
        Ok(answer)
    }

    // --------------------------------------------------------------------- PUT

    fn put(&mut self, request: &[u8]) -> Answer {
        let noqueue = || Ok(status_only(wire::ST_NOQUEUE));
        // P1: look up by send_id with send_cap, before the length check.
        let Some((send_id, send_cap)) = id_and_cap(request) else {
            return Ok(status_only(wire::ST_SIZE));
        };
        let presented = send_verifier(&send_cap);
        let Some(queue) = self.store.find_by_send_id(&send_id) else {
            return noqueue();
        };
        if !same_verifier(&queue.send_verifier, &presented) {
            return noqueue();
        }
        // Closed, or past its lifetime: the same NOQUEUE (draft 4.3 PUT step 1).
        if self.remaining_s(queue) == 0 {
            return noqueue();
        }
        // P2: a length other than 49 + cell_len.
        let Some(cell) = request.get(wire::PUT_FIXED_LEN..) else {
            return Ok(status_only(wire::ST_SIZE));
        };
        if cell.len() != usize::from(queue.cell_len) {
            return Ok(status_only(wire::ST_SIZE));
        }
        // P3: the same digest already held: STORED, dup 1, nothing stored.
        let digest = cell_digest(cell);
        if queue.cells.iter().any(|c| c.digest == digest) {
            return Ok(vec![wire::ST_STORED, 1]);
        }
        // P4: the queue holds quota_cells: QUOTA, nothing stored or evicted.
        // The global byte budget (Kimi item 2): QUOTA too, never an eviction.
        if queue.cells.len() >= usize::from(queue.quota_cells)
            || self
                .stored_cell_bytes()
                .saturating_add(u64::try_from(cell.len()).unwrap_or(u64::MAX))
                > self.budget.max_cell_bytes
        {
            return Ok(status_only(wire::ST_QUOTA));
        }
        // P5: the next sequence number; answer only after the commit.
        let change = Change::AppendCell {
            recv_id: queue.recv_id,
            cell: StoredCell {
                seq: queue.next_seq,
                stored_s: self.now_s,
                digest,
                cell: cell.to_vec(),
            },
        };
        if let Some(busy) = self.commit(vec![change])? {
            return Ok(busy);
        }
        Ok(vec![wire::ST_STORED, 0])
    }

    // ------------------------------------------------------------------- FETCH

    /// Look up by recv_id with recv_cap (NOQUEUE for unknown or mismatched).
    fn find_recv(&self, request: &[u8]) -> Option<&QueueRecord> {
        let (recv_id, recv_cap) = id_and_cap(request)?;
        let presented = recv_verifier(&recv_cap);
        let queue = self.store.find_by_recv_id(&recv_id)?;
        same_verifier(&queue.recv_verifier, &presented).then_some(queue)
    }

    fn fetch(&mut self, request: &[u8]) -> Answer {
        // F1: a length other than 58, or max_cells 0 or above 16.
        let max_cells = request.get(wire::FETCH_LEN - 1).copied().unwrap_or(0);
        if request.len() != wire::FETCH_LEN || max_cells == 0 || max_cells > wire::MAX_PAGE {
            return Ok(status_only(wire::ST_SIZE));
        }
        let Some(after_seq) = request
            .get(wire::FETCH_LEN - 1 - wire::SEQ_LEN..wire::FETCH_LEN - 1)
            .and_then(be_u64)
        else {
            return Ok(status_only(wire::ST_SIZE));
        };
        // F2: unknown or mismatched.
        let Some(queue) = self.find_recv(request) else {
            return Ok(status_only(wire::ST_NOQUEUE));
        };
        // F3: the stored cells above after_seq, lowest first, at most max_cells
        // and at most what fits the record limit (draft 5.3: at cell_len 65535,
        // 15). Nothing changes.
        let fit = cells_that_fit(queue.cell_len);
        let page: Vec<&StoredCell> = queue
            .cells
            .iter()
            .filter(|c| c.seq > after_seq)
            .take(usize::from(max_cells).min(fit))
            .collect();
        let count = u8::try_from(page.len()).unwrap_or(0);
        let mut out = Vec::with_capacity(
            wire::CELLS_FIXED_LEN + page.len() * (wire::SEQ_LEN + usize::from(queue.cell_len)),
        );
        out.push(wire::ST_CELLS);
        out.extend_from_slice(&self.remaining_s(queue).to_be_bytes());
        out.extend_from_slice(&queue.expired_total.to_be_bytes());
        out.push(count);
        for cell in page {
            out.extend_from_slice(&cell.seq.to_be_bytes());
            out.extend_from_slice(&cell.cell);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ DELETE

    fn delete(&mut self, request: &[u8]) -> Answer {
        // D1: count 0 or above 16, or a length other than 50 + 40 x count.
        let count = request
            .get(wire::DELETE_FIXED_LEN - 1)
            .copied()
            .unwrap_or(0);
        let expected = wire::DELETE_FIXED_LEN + wire::DELETE_ENTRY_LEN * usize::from(count);
        if count == 0 || count > wire::MAX_PAGE || request.len() != expected {
            return Ok(status_only(wire::ST_SIZE));
        }
        // D2: unknown or mismatched.
        let Some(queue) = self.find_recv(request) else {
            return Ok(status_only(wire::ST_NOQUEUE));
        };
        // D3: erase every named cell whose seq and digest both match; ignore the
        // rest. A cell named twice is erased once.
        let recv_id = queue.recv_id;
        let mut erase: Vec<u64> = Vec::new();
        let entries = request.get(wire::DELETE_FIXED_LEN..).unwrap_or(&[]);
        for entry in entries.as_chunks::<{ wire::DELETE_ENTRY_LEN }>().0 {
            let (Some(seq), Some(digest)) = (
                entry.get(..wire::SEQ_LEN).and_then(be_u64),
                entry.get(wire::SEQ_LEN..),
            ) else {
                continue;
            };
            let matches = queue
                .cells
                .iter()
                .any(|c| c.seq == seq && c.digest.as_slice() == digest);
            if matches && !erase.contains(&seq) {
                erase.push(seq);
            }
        }
        let erased = u8::try_from(erase.len()).unwrap_or(0);
        if erase.is_empty() {
            return Ok(vec![wire::ST_DONE, 0]);
        }
        let changes = erase
            .into_iter()
            .map(|seq| Change::EraseCell { recv_id, seq })
            .collect();
        if let Some(busy) = self.commit(changes)? {
            return Ok(busy);
        }
        Ok(vec![wire::ST_DONE, erased])
    }

    // ------------------------------------------------------- CLOSE and DESTROY

    fn close(&mut self, request: &[u8]) -> Answer {
        // 1: a length other than 49.
        if request.len() != wire::CLOSE_LEN {
            return Ok(status_only(wire::ST_SIZE));
        }
        // 2: look up; NOQUEUE.
        let Some(queue) = self.find_recv(request) else {
            return Ok(status_only(wire::ST_NOQUEUE));
        };
        // 3: closed for PUT; idempotent; DONE 0 after the commit.
        if queue.closed {
            return Ok(vec![wire::ST_DONE, 0]);
        }
        let recv_id = queue.recv_id;
        if let Some(busy) = self.commit(vec![Change::CloseQueue { recv_id }])? {
            return Ok(busy);
        }
        Ok(vec![wire::ST_DONE, 0])
    }

    fn destroy(&mut self, request: &[u8]) -> Answer {
        // 1: a length other than 49.
        if request.len() != wire::CLOSE_LEN {
            return Ok(status_only(wire::ST_SIZE));
        }
        // 2: look up; NOQUEUE.
        let Some(queue) = self.find_recv(request) else {
            return Ok(status_only(wire::ST_NOQUEUE));
        };
        // 3: erase the queue and every cell; DONE 0 after the commit.
        let recv_id = queue.recv_id;
        if let Some(busy) = self.commit(vec![Change::DestroyQueue { recv_id }])? {
            return Ok(busy);
        }
        Ok(vec![wire::ST_DONE, 0])
    }
}
