//! STUB (red phase): S1-U9 loopback transport. Replaced by the real code.
use crate::link::SharedRelay;
use cairn_mailbox::{Transport, TransportError};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::time::Duration;

pub const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub const MAX_FRAME: usize = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    Io,
    TooLong,
    Closed,
}

/// # Errors
/// Stub.
pub fn write_frame<W: Write>(_w: &mut W, _payload: &[u8]) -> Result<(), FrameError> {
    Err(FrameError::Io)
}

/// # Errors
/// Stub.
pub fn read_frame<R: Read>(_r: &mut R) -> Result<Vec<u8>, FrameError> {
    Err(FrameError::Io)
}

pub struct TcpTransport {
    _port: u16,
}

impl TcpTransport {
    #[must_use]
    pub fn new(port: u16) -> Self {
        TcpTransport { _port: port }
    }
    #[must_use]
    pub fn with_timeout(port: u16, _timeout: Duration) -> Self {
        TcpTransport { _port: port }
    }
}

impl Transport for TcpTransport {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::Lost)
    }
}

pub struct LoopbackServer {
    port: u16,
}

impl LoopbackServer {
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn stop(self) {}
}

/// # Errors
/// Stub.
pub fn serve_loopback(_relay: SharedRelay, _port: u16) -> std::io::Result<LoopbackServer> {
    Err(std::io::Error::other("stub"))
}
