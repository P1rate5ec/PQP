//! The transport the client talks through. It owns no socket (plan section 1).

use alloc::vec::Vec;

/// A link failure: the request may or may not have reached the relay and no
/// response arrived. The client acts on nothing it did not receive.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportError {
    Lost,
}

/// One request, one response (draft section 4: every request has exactly one
/// response). Synchronous and sans-I/O on the client's side: the client holds
/// a `&mut dyn Transport` for the length of a call.
pub trait Transport {
    /// # Errors
    /// `TransportError::Lost` when no response arrived.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError>;

    /// As [`Transport::exchange`], for a request whose answer the caller
    /// knows to be at most `max_answer` plaintext bytes (fix-round review
    /// F-1: a FETCH answer is bounded by the queue's own `cell_len`). A
    /// transport that reads a length it cannot yet authenticate (a link)
    /// refuses a longer claimed answer before reading it; it never accepts
    /// more than it would for `exchange`. The default is for a transport
    /// with no such length: it ignores the bound.
    ///
    /// # Errors
    /// As [`Transport::exchange`].
    fn exchange_within(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, TransportError> {
        let _ = max_answer;
        self.exchange(request)
    }

    /// The end of a queue operation batch (draft 5.4: one link per batch).
    /// A transport that keeps a link drops it here, so no idle link is left
    /// for the relay's idle close and the next batch opens a fresh one
    /// (fix-round review F-3, F-4). The default does nothing.
    fn end_batch(&mut self) {}
}
