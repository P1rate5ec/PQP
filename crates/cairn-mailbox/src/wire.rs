//! The wire of the queue protocol (draft section 4.2 requests, section 4.4
//! responses): operation codes, status codes, sizes, request builders and a
//! strict response parser. Shared by the client here and by `cairn-relay`.
//!
//! Every constant cites the draft table it is read from; none is typed from
//! memory. All integers are big-endian (v0.3 section 1).
//!
//! Experimental: do not rely on this for safety.

use alloc::vec::Vec;

// Operations: draft 4.2, the `op` row of each request frame.
/// CREATE (draft 4.2 "Frame: CREATE", op 0x01).
pub const OP_CREATE: u8 = 0x01;
/// PUT (draft 4.2 "Frame: PUT", op 0x02).
pub const OP_PUT: u8 = 0x02;
/// FETCH (draft 4.2 "Frame: FETCH", op 0x03).
pub const OP_FETCH: u8 = 0x03;
/// DELETE (draft 4.2 "Frame: DELETE", op 0x04).
pub const OP_DELETE: u8 = 0x04;
/// CLOSE (draft 4.2 "Frame: CLOSE and DESTROY", op 0x05).
pub const OP_CLOSE: u8 = 0x05;
/// DESTROY (draft 4.2 "Frame: CLOSE and DESTROY", op 0x06).
pub const OP_DESTROY: u8 = 0x06;

// Statuses: draft 4.4, the first column of the responses table.
pub const ST_CREATED: u8 = 0x81;
pub const ST_STORED: u8 = 0x82;
pub const ST_CELLS: u8 = 0x83;
pub const ST_DONE: u8 = 0x84;
pub const ST_NOQUEUE: u8 = 0xE1;
pub const ST_QUOTA: u8 = 0xE2;
pub const ST_SIZE: u8 = 0xE3;
pub const ST_RATE: u8 = 0xE4;
pub const ST_REFUSED: u8 = 0xE5;
pub const ST_CONFLICT: u8 = 0xE6;
pub const ST_BUSY: u8 = 0xE7;

// Field sizes: draft 4.2.
/// `send_id` and `recv_id` (draft 4.2 PUT and FETCH rows, 16 bytes).
pub const ID_LEN: usize = 16;
/// `send_cap` and `recv_cap` (draft 4.2 PUT and FETCH rows, 32 bytes).
pub const CAP_LEN: usize = 32;
/// A SHA-256 digest or verifier (draft 4.2 DELETE and CREATE rows, 32 bytes).
pub const DIGEST_LEN: usize = 32;
/// A sequence number (draft 4.2 FETCH `after_seq`, u64).
pub const SEQ_LEN: usize = 8;
/// CREATE without its token (draft 4.2: "Total: 78 plus the token").
pub const CREATE_FIXED_LEN: usize = 78;
/// PUT without its cell (draft 4.2: "Total: 49 plus the cell").
pub const PUT_FIXED_LEN: usize = 49;
/// FETCH (draft 4.2: "Total: 58").
pub const FETCH_LEN: usize = 58;
/// DELETE without its entries (draft 4.2: "Total: 50 plus 40 per entry").
pub const DELETE_FIXED_LEN: usize = 50;
/// CLOSE and DESTROY (draft 4.2: "Total: 49").
pub const CLOSE_LEN: usize = 49;
/// One DELETE entry: seq u64 and digest (draft 4.2: "40 x count").
pub const DELETE_ENTRY_LEN: usize = 40;
/// The longest creation token (draft 4.2 CREATE `token_len`: "0 to 64").
pub const TOKEN_MAX: usize = 64;
/// The smallest `cell_len` (draft 4.2 CREATE `cell_len`: "at least 212").
pub const MIN_CELL_LEN: u16 = 212;
/// `max_cells` of FETCH and `count` of DELETE are 1 to 16 (draft 4.2).
pub const MAX_PAGE: u8 = 16;
/// The first sequence number of a queue (draft 4.3 PUT step 5: "from 1").
pub const FIRST_SEQ: u64 = 1;
/// CELLS without its cells (draft 4.4: "10 + count x (8 + cell_len)").
pub const CELLS_FIXED_LEN: usize = 10;

/// The longest CELLS answer to a FETCH of `max_cells` (at most [`MAX_PAGE`])
/// from a queue of `cell_len`: the fixed part and that many `seq || cell`.
#[must_use]
pub fn cells_answer_len(max_cells: u8, cell_len: u16) -> usize {
    let cells = usize::from(max_cells.min(MAX_PAGE));
    CELLS_FIXED_LEN + cells * (SEQ_LEN + usize::from(cell_len))
}
/// CREATED in all (draft 4.4: "49").
pub const CREATED_LEN: usize = 49;

/// The fields of a CREATE request (draft 4.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CreateFields {
    pub recv_verifier: [u8; 32],
    pub send_verifier: [u8; 32],
    pub cell_len: u16,
    pub quota_cells: u16,
    pub retention_s: u32,
    pub lifetime_s: u32,
    pub token: Vec<u8>,
}

/// Builds a CREATE request. A token over 64 bytes is not encoded: the length
/// byte could not state it.
#[must_use]
pub fn create_request(fields: &CreateFields) -> Option<Vec<u8>> {
    if fields.token.len() > TOKEN_MAX {
        return None;
    }
    let token_len = u8::try_from(fields.token.len()).ok()?;
    let mut out = Vec::with_capacity(CREATE_FIXED_LEN + fields.token.len());
    out.push(OP_CREATE);
    out.extend_from_slice(&fields.recv_verifier);
    out.extend_from_slice(&fields.send_verifier);
    out.extend_from_slice(&fields.cell_len.to_be_bytes());
    out.extend_from_slice(&fields.quota_cells.to_be_bytes());
    out.extend_from_slice(&fields.retention_s.to_be_bytes());
    out.extend_from_slice(&fields.lifetime_s.to_be_bytes());
    out.push(token_len);
    out.extend_from_slice(&fields.token);
    Some(out)
}

/// Builds a PUT request.
#[must_use]
pub fn put_request(send_id: &[u8; 16], send_cap: &[u8; 32], cell: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PUT_FIXED_LEN + cell.len());
    out.push(OP_PUT);
    out.extend_from_slice(send_id);
    out.extend_from_slice(send_cap);
    out.extend_from_slice(cell);
    out
}

/// Builds a FETCH request.
#[must_use]
pub fn fetch_request(
    recv_id: &[u8; 16],
    recv_cap: &[u8; 32],
    after_seq: u64,
    max_cells: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FETCH_LEN);
    out.push(OP_FETCH);
    out.extend_from_slice(recv_id);
    out.extend_from_slice(recv_cap);
    out.extend_from_slice(&after_seq.to_be_bytes());
    out.push(max_cells);
    out
}

/// Builds a DELETE request from entries (seq, digest). `None` for no entries
/// or more than 16: the draft's `count` is 1 to 16.
#[must_use]
pub fn delete_request(
    recv_id: &[u8; 16],
    recv_cap: &[u8; 32],
    entries: &[(u64, [u8; 32])],
) -> Option<Vec<u8>> {
    if entries.is_empty() || entries.len() > usize::from(MAX_PAGE) {
        return None;
    }
    let count = u8::try_from(entries.len()).ok()?;
    let mut out = Vec::with_capacity(DELETE_FIXED_LEN + DELETE_ENTRY_LEN * entries.len());
    out.push(OP_DELETE);
    out.extend_from_slice(recv_id);
    out.extend_from_slice(recv_cap);
    out.push(count);
    for (seq, digest) in entries {
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(digest);
    }
    Some(out)
}

/// Builds a CLOSE request (draft 4.2): op, `recv_id`, `recv_cap`.
#[must_use]
pub fn close_request(recv_id: &[u8; 16], recv_cap: &[u8; 32]) -> Vec<u8> {
    id_cap_request(OP_CLOSE, recv_id, recv_cap)
}

/// Builds a DESTROY request (draft 4.2): op, `recv_id`, `recv_cap`.
#[must_use]
pub fn destroy_request(recv_id: &[u8; 16], recv_cap: &[u8; 32]) -> Vec<u8> {
    id_cap_request(OP_DESTROY, recv_id, recv_cap)
}

fn id_cap_request(op: u8, recv_id: &[u8; 16], recv_cap: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CLOSE_LEN);
    out.push(op);
    out.extend_from_slice(recv_id);
    out.extend_from_slice(recv_cap);
    out
}

/// A parsed response (draft 4.4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Response {
    Created {
        recv_id: [u8; 16],
        send_id: [u8; 16],
        cell_len: u16,
        quota_cells: u16,
        retention_s: u32,
        lifetime_s: u32,
        remaining_s: u32,
    },
    Stored {
        dup: bool,
    },
    Cells {
        remaining_s: u32,
        expired_total: u32,
        cells: Vec<(u64, Vec<u8>)>,
    },
    Done {
        n: u8,
    },
    NoQueue,
    Quota,
    Size,
    Rate {
        retry_after_s: u32,
    },
    Refused,
    Conflict,
    Busy,
}

/// A response that is malformed: a status that is none of draft 4.4's, a length
/// that is not exactly what its status says, or a field out of range (Q-01).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Malformed;

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, at: 0 }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let end = self.at.checked_add(n).ok_or(Malformed)?;
        let out = self.bytes.get(self.at..end).ok_or(Malformed)?;
        self.at = end;
        Ok(out)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub(crate) fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub(crate) fn finished(&self) -> Result<(), Malformed> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }
}

/// Parses one response. `cell_len` is the queue's, needed to size a CELLS
/// answer; the length must be exactly what the status and the count give, so a
/// cell of the wrong length makes the whole answer malformed (draft 8.3 Q-06).
///
/// # Errors
/// `Malformed` for anything else; nothing partial is returned.
pub fn parse_response(bytes: &[u8], cell_len: u16) -> Result<Response, Malformed> {
    let mut r = Reader { bytes, at: 0 };
    let status = r.u8()?;
    let response = match status {
        ST_CREATED => Response::Created {
            recv_id: r.array()?,
            send_id: r.array()?,
            cell_len: r.u16()?,
            quota_cells: r.u16()?,
            retention_s: r.u32()?,
            lifetime_s: r.u32()?,
            remaining_s: r.u32()?,
        },
        ST_STORED => match r.u8()? {
            0 => Response::Stored { dup: false },
            1 => Response::Stored { dup: true },
            _ => return Err(Malformed),
        },
        ST_CELLS => {
            let remaining_s = r.u32()?;
            let expired_total = r.u32()?;
            let count = r.u8()?;
            if count > MAX_PAGE {
                return Err(Malformed);
            }
            let mut cells = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                let seq = r.u64()?;
                cells.push((seq, r.take(usize::from(cell_len))?.to_vec()));
            }
            Response::Cells {
                remaining_s,
                expired_total,
                cells,
            }
        }
        ST_DONE => Response::Done { n: r.u8()? },
        ST_NOQUEUE => Response::NoQueue,
        ST_QUOTA => Response::Quota,
        ST_SIZE => Response::Size,
        ST_RATE => Response::Rate {
            retry_after_s: r.u32()?,
        },
        ST_REFUSED => Response::Refused,
        ST_CONFLICT => Response::Conflict,
        ST_BUSY => Response::Busy,
        _ => return Err(Malformed),
    };
    r.finished()?;
    Ok(response)
}
