//! The minimal queue client of plan unit S1-U1 (draft sections 4.2 and 4.6).
//!
//! Experimental: do not rely on this for safety. No link, no control messages,
//! no rotation: the queue identifiers and secrets are installed by the caller.

use crate::cell::{
    cell_digest, open_cell, seal_cell, CellKeys, QueueShape, SealError, MIN_FRAME_LEN,
};
use crate::transport::Transport;
use crate::wire::{self, Response};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use cairn_core::node::Disposition;
use cairn_primitives::SecretBytes;
use zeroize::Zeroize;

/// The deleted-digest set holds "the digests of the last 256 cells this client
/// deleted after `Accepted`" (draft 4.6 step 3).
const DELETED_SET_LEN: usize = 256;

/// The most pages one cycle will read. A queue holds at most `quota_cells`
/// cells, a u16 (draft 4.2 CREATE), so at most 65535 cells, and a page holds at
/// least one: a relay that answers more non-empty pages than that is not
/// honest, and the cycle stops as a bad response.
const MAX_PAGES_PER_CYCLE: u32 = 65_536;

/// The bounds of `max_cells` (draft 4.2 FETCH: "1 to 16").
const MIN_MAX_CELLS: u8 = 1;

/// What the node offers the client: whether it serves a session, and the
/// receive path of one frame.
pub trait CoreSink {
    /// True while the node serves the session: Paired or Pending in the core;
    /// not halted; not unavailable after a read error (draft section 4.6 step 1).
    fn serves(&self, session: u32) -> bool;
    /// Offers one frame to the core's carrier entry point and returns the
    /// frame's disposition (plan unit S1-U1a).
    fn offer(&mut self, session: u32, frame: &[u8]) -> Disposition;
}

/// A queue this node fetches from, with what the harness installed for it
/// (control messages and descriptors come in S1-U3).
#[derive(Debug)]
pub struct RecvQueue {
    /// Opaque to the client: handed back to `CoreSink`.
    pub session: u32,
    pub recv_id: [u8; 16],
    pub recv_cap: SecretBytes<32>,
    pub keys: CellKeys,
    pub shape: QueueShape,
}

/// How a fetch cycle ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CycleEnd {
    /// A FETCH returned 0 cells.
    Drained,
    /// A frame came back `NotCommitted`: the eligible cells were deleted and
    /// the cycle ended (draft section 4.6 step 4).
    NotCommitted,
    /// The node does not serve the session: nothing was sent.
    NotServed,
    /// A FETCH was answered NOQUEUE (draft 4.3: unknown, closed past its
    /// cells, or past its lifetime): the relay no longer has the queue.
    /// Nothing of that answer is offered or deleted. The layer counts it as
    /// drained for a `Closing` queue only (draft 6.3 step 5).
    NoQueue,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CycleReport {
    pub end: CycleEnd,
    /// Cells the relay confirmed erased (DONE) in this cycle.
    pub deleted: usize,
    /// Cells refused by an E-row in this cycle.
    pub envelope_refused: usize,
    /// Cells the relay returned in this cycle (0 with `Drained`: the queue
    /// held no cell when the cycle began, unit S1-REST).
    pub fetched: usize,
    /// `remaining_s` of the last CELLS answer (draft 4.4); `None` if none came.
    pub remaining_s: Option<u32>,
    /// `expired_total` of the last CELLS answer (draft 4.3, Retention).
    pub expired_total: Option<u32>,
}

/// Why a poll or put stopped without a complete result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientError {
    /// The transport lost a request or its response.
    Link,
    /// A response that is malformed or does not answer the request (Q-01, Q-06).
    BadResponse,
    /// The delete list could not be committed (point M8, draft 4.6 step 6):
    /// no DELETE was sent. The caller holds the commit's own error.
    Commit,
}

/// Where a page's delete list is committed before its DELETE is sent (point
/// M8, draft 4.6 step 6 and 7.5). The mailbox layer commits it in the
/// mailbox region; [`QueueClient::poll`] keeps S1-U1's RAM-only list.
pub trait DeleteCommit {
    /// Commits `list` for queue `recv_id`, replacing the previous list.
    /// Returns false when nothing was committed for certain (a refusal, or a
    /// power loss): then no DELETE is sent.
    fn commit_delete_list(&mut self, recv_id: &[u8; 16], list: &[(u64, [u8; 32])]) -> bool;
}

/// S1-U1's RAM-only delete list: nothing to commit.
struct RamOnly;

impl DeleteCommit for RamOnly {
    fn commit_delete_list(&mut self, _recv_id: &[u8; 16], _list: &[(u64, [u8; 32])]) -> bool {
        true
    }
}

/// How one page ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PageEnd {
    Next,
    NotCommitted,
    NoQueue,
}

impl From<crate::transport::TransportError> for ClientError {
    fn from(_: crate::transport::TransportError) -> Self {
        ClientError::Link
    }
}

/// One receive queue's client state: its queue, the fetch bound `max_cells`
/// (1 to 16) and the RAM deleted-digest set (draft section 4.6 step 3).
#[derive(Debug)]
pub struct QueueClient {
    queue: RecvQueue,
    max_cells: u8,
    deleted: VecDeque<[u8; 32]>,
}

/// One CELLS answer: the cells (seq, cell), `remaining_s`, `expired_total`.
type Page = (Vec<(u64, Vec<u8>)>, u32, u32);

/// One cell of a page that opened and waits for the core.
struct Candidate {
    seq: u64,
    digest: [u8; 32],
    frame: Vec<u8>,
}

impl QueueClient {
    /// `max_cells` is clamped to the draft's 1 to 16.
    #[must_use]
    pub fn new(queue: RecvQueue, max_cells: u8) -> Self {
        QueueClient {
            queue,
            max_cells: max_cells.clamp(MIN_MAX_CELLS, wire::MAX_PAGE),
            deleted: VecDeque::new(),
        }
    }

    /// One fetch cycle (draft section 4.6, steps 1 to 7).
    ///
    /// # Errors
    /// `Link` when a request or its response was lost; `BadResponse` for a
    /// response that is malformed or does not answer (Q-01, Q-06). Nothing in a
    /// refused response is offered or deleted.
    pub fn poll(
        &mut self,
        link: &mut dyn Transport,
        core: &mut dyn CoreSink,
    ) -> Result<CycleReport, ClientError> {
        self.poll_committed(link, core, &mut RamOnly)
    }

    /// [`QueueClient::poll`] with each page's delete list committed through
    /// `lists` before its DELETE is sent (point M8, draft 4.6 step 6). A
    /// DELETE answered NOQUEUE ends the cycle as [`CycleEnd::NoQueue`] (draft
    /// 8.3 Q-05: NOQUEUE on FETCH or DELETE).
    ///
    /// # Errors
    /// As [`QueueClient::poll`]; `Commit` when `lists` refused: no DELETE was
    /// sent for that page and the cycle stopped.
    pub fn poll_committed(
        &mut self,
        link: &mut dyn Transport,
        core: &mut dyn CoreSink,
        lists: &mut dyn DeleteCommit,
    ) -> Result<CycleReport, ClientError> {
        let mut report = CycleReport {
            end: CycleEnd::NotServed,
            deleted: 0,
            envelope_refused: 0,
            fetched: 0,
            remaining_s: None,
            expired_total: None,
        };
        // Step 1: a queue of a session the node does not serve is not fetched.
        if !core.serves(self.queue.session) {
            return Ok(report);
        }
        report.end = CycleEnd::Drained;
        let mut after_seq = 0u64;
        // Step 2: pages, until one returns no cell.
        for _ in 0..MAX_PAGES_PER_CYCLE {
            let Some((page, remaining_s, expired_total)) = self.fetch_page(link, after_seq)? else {
                report.end = CycleEnd::NoQueue;
                return Ok(report);
            };
            report.remaining_s = Some(remaining_s);
            report.expired_total = Some(expired_total);
            report.fetched += page.len();
            let Some((last_seq, _)) = page.last() else {
                return Ok(report);
            };
            after_seq = *last_seq;
            match self.process_page(link, core, lists, page, &mut report)? {
                PageEnd::Next => {}
                PageEnd::NotCommitted => {
                    report.end = CycleEnd::NotCommitted;
                    return Ok(report);
                }
                PageEnd::NoQueue => {
                    report.end = CycleEnd::NoQueue;
                    return Ok(report);
                }
            }
        }
        Err(ClientError::BadResponse)
    }

    /// One FETCH, with the response checks of draft 8.3 Q-01 and Q-06;
    /// `None` when the relay answered NOQUEUE.
    fn fetch_page(
        &self,
        link: &mut dyn Transport,
        after_seq: u64,
    ) -> Result<Option<Page>, ClientError> {
        let mut request = wire::fetch_request(
            &self.queue.recv_id,
            self.queue.recv_cap.expose(),
            after_seq,
            self.max_cells,
        );
        // F-1: the answer is at most a page of this queue's own cells.
        let bound = wire::cells_answer_len(self.max_cells, self.queue.shape.cell_len);
        let answer = link.exchange_within(&request, bound);
        request.zeroize();
        let answer = answer?;
        let parsed = wire::parse_response(&answer, self.queue.shape.cell_len);
        if matches!(parsed, Ok(Response::NoQueue)) {
            return Ok(None);
        }
        let Ok(Response::Cells {
            cells,
            remaining_s,
            expired_total,
        }) = parsed
        else {
            return Err(ClientError::BadResponse);
        };
        // Q-06: count above max_cells; a sequence number not above after_seq or
        // not strictly increasing. (A cell of the wrong length cannot be parsed.)
        if cells.len() > usize::from(self.max_cells) {
            return Err(ClientError::BadResponse);
        }
        let mut floor = after_seq;
        for (seq, _) in &cells {
            if *seq <= floor {
                return Err(ClientError::BadResponse);
            }
            floor = *seq;
        }
        Ok(Some((cells, remaining_s, expired_total)))
    }

    /// Steps 3 to 6 for one page: `NotCommitted` when a frame came back
    /// `NotCommitted` (the cycle ends after the delete), `NoQueue` when the
    /// DELETE was answered NOQUEUE.
    fn process_page(
        &mut self,
        link: &mut dyn Transport,
        core: &mut dyn CoreSink,
        lists: &mut dyn DeleteCommit,
        page: Vec<(u64, Vec<u8>)>,
        report: &mut CycleReport,
    ) -> Result<PageEnd, ClientError> {
        let mut delete_list: Vec<(u64, [u8; 32])> = Vec::new();
        let mut accepted: Vec<[u8; 32]> = Vec::new();
        let mut candidates: Vec<Candidate> = Vec::new();
        // Step 3: open every cell. An E-refused cell, and a cell whose digest is
        // in the deleted-digest set, go on the delete list without an offer.
        for (seq, cell) in page {
            let digest = cell_digest(&cell);
            if self.deleted.contains(&digest) {
                delete_list.push((seq, digest));
                continue;
            }
            match open_cell(&self.queue.keys, &self.queue.shape, &cell) {
                Err(_) => {
                    delete_list.push((seq, digest));
                    report.envelope_refused += 1;
                }
                Ok(frame) => candidates.push(Candidate { seq, digest, frame }),
            }
        }
        // Steps 4 and 5: offer in sequence order; then passes over the kept
        // frames while the last pass made progress, at most `max_cells` passes
        // (the first offer is pass 1: oracle decision 4d).
        let mut pending: Vec<usize> = (0..candidates.len()).collect();
        let mut passes: u8 = 0;
        let mut not_committed = false;
        'passes: while !pending.is_empty() {
            passes = passes.saturating_add(1);
            let mut kept: Vec<usize> = Vec::new();
            let mut progress = false;
            for &index in &pending {
                let Some(candidate) = candidates.get(index) else {
                    continue;
                };
                match core.offer(self.queue.session, &candidate.frame) {
                    Disposition::Accepted => {
                        delete_list.push((candidate.seq, candidate.digest));
                        accepted.push(candidate.digest);
                        progress = true;
                    }
                    Disposition::NoTag | Disposition::Kept => kept.push(index),
                    Disposition::NotCommitted => {
                        not_committed = true;
                        break 'passes;
                    }
                }
            }
            pending = kept;
            if !progress || passes >= self.max_cells {
                break;
            }
        }
        // Step 6: commit the list (M8), then DELETE it, after every listed
        // frame's disposition was returned. An empty list commits and sends
        // nothing (draft `count` is 1 to 16).
        if !delete_list.is_empty() && !lists.commit_delete_list(&self.queue.recv_id, &delete_list) {
            return Err(ClientError::Commit);
        }
        if !self.delete_listed(link, &delete_list, &accepted, report)? {
            return Ok(PageEnd::NoQueue);
        }
        Ok(if not_committed {
            PageEnd::NotCommitted
        } else {
            PageEnd::Next
        })
    }

    /// DELETE of `delete_list`; on DONE the `accepted` digests join the
    /// deleted-digest set. False when the relay answered NOQUEUE.
    fn delete_listed(
        &mut self,
        link: &mut dyn Transport,
        delete_list: &[(u64, [u8; 32])],
        accepted: &[[u8; 32]],
        report: &mut CycleReport,
    ) -> Result<bool, ClientError> {
        let Some(mut request) = wire::delete_request(
            &self.queue.recv_id,
            self.queue.recv_cap.expose(),
            delete_list,
        ) else {
            return Ok(true);
        };
        let answer = link.exchange(&request);
        request.zeroize();
        let answer = answer?;
        let n = match wire::parse_response(&answer, self.queue.shape.cell_len) {
            Ok(Response::Done { n }) => n,
            Ok(Response::NoQueue) => return Ok(false),
            _ => return Err(ClientError::BadResponse),
        };
        // A relay cannot have erased more cells than were named.
        if usize::from(n) > delete_list.len() {
            return Err(ClientError::BadResponse);
        }
        report.deleted += usize::from(n);
        for digest in accepted {
            if self.deleted.len() >= DELETED_SET_LEN {
                self.deleted.pop_front();
            }
            self.deleted.push_back(*digest);
        }
        Ok(true)
    }

    /// Sends a committed delete list again (draft 4.6 step 6: "At boot, a
    /// committed list is sent as DELETE before anything else"). On DONE the
    /// listed digests join the deleted-digest set (each was `Accepted` or
    /// refused by an E-row, so none can be needed again). Returns the cells
    /// the relay erased, or `None` when it answered NOQUEUE.
    ///
    /// # Errors
    /// `Link`; `BadResponse` for any other answer, or a list of more than 16.
    pub fn resend_delete(
        &mut self,
        link: &mut dyn Transport,
        list: &[(u64, [u8; 32])],
    ) -> Result<Option<usize>, ClientError> {
        if list.len() > usize::from(wire::MAX_PAGE) {
            return Err(ClientError::BadResponse);
        }
        let digests: Vec<[u8; 32]> = list.iter().map(|(_, d)| *d).collect();
        let mut report = CycleReport {
            end: CycleEnd::Drained,
            deleted: 0,
            envelope_refused: 0,
            fetched: 0,
            remaining_s: None,
            expired_total: None,
        };
        if self.delete_listed(link, list, &digests, &mut report)? {
            Ok(Some(report.deleted))
        } else {
            Ok(None)
        }
    }

    /// CLOSE (draft 4.2, 4.3): the relay refuses every later PUT; FETCH and
    /// DELETE still work. `Ok` only on DONE, which the relay sends after its
    /// commit; CLOSE is idempotent.
    ///
    /// # Errors
    /// `Link` when the request or its answer was lost; `BadResponse` for any
    /// other answer (NOQUEUE included: the queue is not known to be closed).
    pub fn close(&self, link: &mut dyn Transport) -> Result<(), ClientError> {
        let mut request = wire::close_request(&self.queue.recv_id, self.queue.recv_cap.expose());
        let answer = link.exchange(&request);
        request.zeroize();
        match wire::parse_response(&answer?, self.queue.shape.cell_len) {
            Ok(Response::Done { n: 0 }) => Ok(()),
            _ => Err(ClientError::BadResponse),
        }
    }

    /// DESTROY (draft 4.2, 4.3): the relay erases the queue and every cell.
    /// `Ok` on DONE and on NOQUEUE ("the client treats NOQUEUE after its own
    /// DESTROY as done", draft 4.3).
    ///
    /// # Errors
    /// `Link` when the request or its answer was lost; `BadResponse` otherwise.
    pub fn destroy(&self, link: &mut dyn Transport) -> Result<(), ClientError> {
        let mut request = wire::destroy_request(&self.queue.recv_id, self.queue.recv_cap.expose());
        let answer = link.exchange(&request);
        request.zeroize();
        match wire::parse_response(&answer?, self.queue.shape.cell_len) {
            Ok(Response::Done { n: 0 } | Response::NoQueue) => Ok(()),
            _ => Err(ClientError::BadResponse),
        }
    }

    /// The queue's receive identifier.
    #[must_use]
    pub fn recv_id(&self) -> [u8; 16] {
        self.queue.recv_id
    }

    /// Whether the digest is in the deleted-digest set.
    #[must_use]
    pub fn deleted_set_contains(&self, digest: &[u8; 32]) -> bool {
        self.deleted.contains(digest)
    }

    /// Size of the deleted-digest set.
    #[must_use]
    pub fn deleted_set_len(&self) -> usize {
        self.deleted.len()
    }
}

/// What a PUT came to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PutOutcome {
    /// STORED; `dup` is true when the relay already held the cell.
    Stored { dup: bool },
    /// NOQUEUE (Q-02).
    NoQueue,
    /// QUOTA (Q-03): the frame stays with the sender.
    Quota,
    /// RATE or BUSY (Q-04): back off.
    Backoff,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PutError {
    /// Longer than `cell_len - 30`: never put (draft section 3.3). No request sent.
    FrameTooLong,
    /// Shorter than 21 bytes. No request sent.
    FrameTooShort,
    /// The queue's `cell_len` is below the draft's smallest. No request sent.
    CellLen,
    /// A primitive refused while sealing. No request sent.
    Primitive,
    Link,
    BadResponse,
}

/// Seals `frame` into the queue named by `send_id`/`keys`/`cell_len` and puts it.
///
/// # Errors
/// `FrameTooShort`, `FrameTooLong`, `CellLen` or `Primitive` before anything is
/// sent; `Link` when the request or its answer was lost; `BadResponse` for an
/// answer that does not answer a PUT.
pub fn put_frame(
    link: &mut dyn Transport,
    shape: &QueueShape,
    keys: &CellKeys,
    frame: &[u8],
) -> Result<PutOutcome, PutError> {
    let cell = seal_cell(keys, shape, frame).map_err(|e| match e {
        SealError::FrameLen if frame.len() < MIN_FRAME_LEN => PutError::FrameTooShort,
        SealError::FrameLen => PutError::FrameTooLong,
        SealError::CellLen => PutError::CellLen,
        SealError::Primitive => PutError::Primitive,
    })?;
    let mut request = wire::put_request(&shape.send_id, keys.send_cap().expose(), &cell);
    let answer = link.exchange(&request);
    request.zeroize();
    let answer = answer.map_err(|_| PutError::Link)?;
    match wire::parse_response(&answer, shape.cell_len) {
        Ok(Response::Stored { dup }) => Ok(PutOutcome::Stored { dup }),
        Ok(Response::NoQueue) => Ok(PutOutcome::NoQueue),
        Ok(Response::Quota) => Ok(PutOutcome::Quota),
        Ok(Response::Rate { .. } | Response::Busy) => Ok(PutOutcome::Backoff),
        _ => Err(PutError::BadResponse),
    }
}
