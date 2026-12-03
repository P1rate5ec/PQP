//! The loopback transport of plan unit S1-U9: `std::net` only, bound to
//! 127.0.0.1, for a two-process demonstration and the loopback tests.
//!
//! **Experimental; AI-written, no human review. Requests travel in the clear
//! until S1-U4 (the link) lands.** Nothing here is a network transport: the
//! address is the constant [`LOOPBACK`], never configuration or input. Host
//! only.
//!
//! Wire format: one frame is a `u32` big-endian length then that many bytes.
//! The largest frame is [`MAX_FRAME`], the draft's record limit (2^20 bytes,
//! `docs/spec-drafts/v0.4/internet-slice.md` section 4.4), which bounds every
//! request and every response; a longer length is refused and the connection
//! closed. One request frame gets one response frame.

use crate::link::SharedRelay;
use cairn_mailbox::{Transport, TransportError};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// The only address this module ever binds or connects to.
pub const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// The draft's record limit: the largest request or response frame.
pub const MAX_FRAME: usize = 1 << 20;
/// The client's default read and write timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a frame could not be read or written.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    /// An IO error, or the stream ended inside a frame.
    Io,
    /// A length above [`MAX_FRAME`]; nothing was read past the header or written.
    TooLong,
    /// The stream ended cleanly before the first byte of a frame.
    Closed,
}

/// Writes one frame: length (`u32` big-endian), then `payload`. Short writes
/// are continued.
///
/// # Errors
/// `TooLong` (nothing written) above [`MAX_FRAME`]; `Io` on a write error.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME {
        return Err(FrameError::TooLong);
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLong)?;
    w.write_all(&len.to_be_bytes())
        .map_err(|_| FrameError::Io)?;
    w.write_all(payload).map_err(|_| FrameError::Io)?;
    w.flush().map_err(|_| FrameError::Io)
}

/// Reads one frame. Partial reads are continued; a frame that ends early is
/// `Io`, never a short result.
///
/// # Errors
/// `Closed` at a clean end before a frame; `TooLong` for a length above
/// [`MAX_FRAME`]; `Io` otherwise.
pub fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < header.len() {
        match r.read(&mut header[got..]) {
            Ok(0) if got == 0 => return Err(FrameError::Closed),
            Ok(0) => return Err(FrameError::Io),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(FrameError::Io),
        }
    }
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| FrameError::TooLong)?;
    if len > MAX_FRAME {
        return Err(FrameError::TooLong);
    }
    // `take` so a lying header allocates only what actually arrives.
    let mut body = Vec::new();
    let n = r
        .take(len as u64)
        .read_to_end(&mut body)
        .map_err(|_| FrameError::Io)?;
    if n != len {
        return Err(FrameError::Io);
    }
    Ok(body)
}

/// The client side: one connection to 127.0.0.1 per exchange.
pub struct TcpTransport {
    port: u16,
    timeout: Duration,
}

impl TcpTransport {
    #[must_use]
    pub fn new(port: u16) -> Self {
        Self::with_timeout(port, DEFAULT_TIMEOUT)
    }

    #[must_use]
    pub fn with_timeout(port: u16, timeout: Duration) -> Self {
        TcpTransport { port, timeout }
    }

    fn try_exchange(&self, request: &[u8]) -> Result<Vec<u8>, FrameError> {
        let addr = SocketAddr::from((LOOPBACK, self.port));
        let mut s = TcpStream::connect_timeout(&addr, self.timeout).map_err(|_| FrameError::Io)?;
        s.set_read_timeout(Some(self.timeout))
            .map_err(|_| FrameError::Io)?;
        s.set_write_timeout(Some(self.timeout))
            .map_err(|_| FrameError::Io)?;
        write_frame(&mut s, request)?;
        read_frame(&mut s)
    }
}

impl Transport for TcpTransport {
    /// Any IO error, timeout, closed socket or bad length is `Lost`; only a
    /// whole response frame is returned.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.try_exchange(request).map_err(|_| TransportError::Lost)
    }
}

/// A running loopback server. Dropping it stops it.
pub struct LoopbackServer {
    port: u16,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    /// The bound port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Stops accepting and waits for the accept thread; the listener closes.
    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
    }
}

/// Binds 127.0.0.1:`port` (0 picks one) and answers each request frame with
/// `relay.handle`, one response frame per request, on the same connection.
/// A relay that answers nothing (a crash) closes the connection with no
/// response; a bad or oversize frame closes it too. The relay's logic is not
/// changed.
///
/// # Errors
/// The bind or the thread start failed.
pub fn serve_loopback(relay: SharedRelay, port: u16) -> std::io::Result<LoopbackServer> {
    let listener = TcpListener::bind((LOOPBACK, port))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let accept = std::thread::Builder::new()
        .name("cairn-relay-loopback".into())
        .spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let relay = relay.clone();
                        let flag = flag.clone();
                        let _ = std::thread::Builder::new()
                            .name("cairn-relay-conn".into())
                            .spawn(move || serve_connection(stream, &relay, &flag));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        })?;
    Ok(LoopbackServer {
        port,
        stop,
        accept: Some(accept),
    })
}

fn serve_connection(mut stream: TcpStream, relay: &SharedRelay, stop: &AtomicBool) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(DEFAULT_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(DEFAULT_TIMEOUT)).is_err()
    {
        return;
    }
    while !stop.load(Ordering::SeqCst) {
        let Ok(request) = read_frame(&mut stream) else {
            return;
        };
        let answer = {
            let Ok(mut relay) = relay.lock() else {
                return;
            };
            relay.handle(&request)
        };
        let Ok(answer) = answer else {
            return;
        };
        if write_frame(&mut stream, &answer).is_err() {
            return;
        }
    }
}
