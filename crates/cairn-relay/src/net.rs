//! The loopback transport of plan unit S1-U9, carrying the link of plan unit
//! S1-U4 (review finding N-3): `std::net` only, bound to 127.0.0.1, for a
//! two-process demonstration, the loopback tests and the acceptance cell
//! `internet-tcp`.
//!
//! **Experimental; AI-written, no human review.** Every request travels inside
//! a link opened with the relay's pin (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` section 5): the server runs one
//! [`LinkServer`] per connection, and the TCP byte stream is the link's
//! stream (its message is the frame below). Nothing here is a network
//! transport: the address is the constant [`LOOPBACK`], never configuration
//! or input. Host only.
//!
//! Wire format: one frame is a `u32` big-endian length then that many bytes,
//! the link stream message of draft 5.3. The largest frame is [`MAX_FRAME`],
//! the draft's limit of 2^20 bytes; a longer length is refused and the
//! connection closed.

use crate::link::SharedRelay;
use crate::server::{LinkServer, RelayKey};
use cairn_mailbox::control::Addr;
use cairn_mailbox::layer::Draw32;
use cairn_mailbox::link::{max_answer_len, STREAM_MAX};
use cairn_mailbox::{
    fetch_relay_key, ByteStream, LinkError, OwnedLink, RelayDialer, StreamError, Transport,
    TransportError,
};
use cairn_primitives::xwing::PK_LEN;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The only address this module ever binds or connects to.
pub const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// The draft's stream message limit: the largest frame.
pub const MAX_FRAME: usize = STREAM_MAX;
/// The client's default read and write timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The loopback server's limits (review N-7). The defaults are host-demo
/// figures, not measured ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServeLimits {
    /// The most connections served at once; one more is closed at accept.
    pub max_connections: usize,
    /// A connection with nothing to read for this long is closed.
    pub idle: Duration,
    /// A stream message that has started must be whole within this, however
    /// its bytes trickle in.
    pub frame_deadline: Duration,
}

impl Default for ServeLimits {
    /// 64 connections, [`DEFAULT_TIMEOUT`] idle and per message.
    fn default() -> Self {
        ServeLimits {
            max_connections: 64,
            idle: DEFAULT_TIMEOUT,
            frame_deadline: DEFAULT_TIMEOUT,
        }
    }
}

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

/// One TCP connection to 127.0.0.1 as a link byte stream. Short reads and
/// writes, and `Interrupted`, are continued by `std`; a timeout or an end is
/// `Closed`.
pub struct TcpByteStream(TcpStream);

impl TcpByteStream {
    /// Connects to 127.0.0.1:`port` with `timeout` for the connect, each read
    /// and each write.
    ///
    /// # Errors
    /// The connect or a socket option failed.
    pub fn connect(port: u16, timeout: Duration) -> std::io::Result<TcpByteStream> {
        let addr = SocketAddr::from((LOOPBACK, port));
        let s = TcpStream::connect_timeout(&addr, timeout)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        s.set_nodelay(true)?;
        Ok(TcpByteStream(s))
    }
}

impl ByteStream for TcpByteStream {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        self.0.write_all(bytes).map_err(|_| StreamError::Closed)
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError> {
        self.0.read_exact(out).map_err(|_| StreamError::Closed)
    }
}

/// The mailbox layer's way to the loopback relay: every dial goes to
/// 127.0.0.1 on this dialer's port, whatever the address says (the address
/// only selects the configured pin). Pins are this node's own configuration
/// (draft 5.1); a relay key fetched by KEY_REQUEST is kept per pin.
pub struct TcpDialer {
    port: u16,
    timeout: Duration,
    pins: Vec<(Addr, [u8; 32])>,
    keys: Vec<([u8; 32], [u8; PK_LEN])>,
    dials: u64,
}

impl TcpDialer {
    /// No pin configured.
    #[must_use]
    pub fn new(port: u16) -> TcpDialer {
        TcpDialer {
            port,
            timeout: DEFAULT_TIMEOUT,
            pins: Vec::new(),
            keys: Vec::new(),
            dials: 0,
        }
    }

    /// Configures `pin` for the relay at `addr`.
    #[must_use]
    pub fn with_pin(mut self, addr: Addr, pin: [u8; 32]) -> TcpDialer {
        self.pins.retain(|(a, _)| *a != addr);
        self.pins.push((addr, pin));
        self
    }

    /// How many streams this dialer opened (a test observable).
    #[must_use]
    pub fn dials(&self) -> u64 {
        self.dials
    }
}

impl RelayDialer for TcpDialer {
    fn configured_pin(&self, addr: &Addr) -> Option<[u8; 32]> {
        self.pins.iter().find(|(a, _)| a == addr).map(|(_, p)| *p)
    }
    fn dial(&mut self, _addr: &Addr) -> Option<Box<dyn ByteStream>> {
        self.dials += 1;
        let s = TcpByteStream::connect(self.port, self.timeout).ok()?;
        Some(Box::new(s))
    }
    fn cached_key(&self, pin: &[u8; 32]) -> Option<[u8; PK_LEN]> {
        self.keys.iter().find(|(p, _)| p == pin).map(|(_, k)| *k)
    }
    fn keep_key(&mut self, pin: &[u8; 32], relay_ek: &[u8; PK_LEN]) {
        if self.cached_key(pin).is_none() {
            self.keys.push((*pin, *relay_ek));
        }
    }
}

/// A queue transport to the loopback relay over one link at a time: opened
/// at the first request with the pin (KEY_REQUEST on its own connection the
/// first time, then HELLO on a second), kept for the requests that follow
/// until [`Transport::end_batch`] (draft 5.4: one link per queue operation
/// batch; use one transport per queue), and dropped at any error, so the next
/// request opens a new link.
/// With no pin nothing is sent (Q-11).
pub struct TcpTransport {
    port: u16,
    timeout: Duration,
    pin: Option<[u8; 32]>,
    draw: Box<dyn Draw32 + Send>,
    relay_ek: Option<[u8; PK_LEN]>,
    link: Option<OwnedLink<TcpByteStream>>,
    last_error: Option<LinkError>,
}

impl TcpTransport {
    /// `pin`: the relay's pin (a recipient's own configuration, or a
    /// DESCRIPTOR's); `draw`: the node's checked source for the link's draws.
    #[must_use]
    pub fn new(port: u16, pin: Option<[u8; 32]>, draw: Box<dyn Draw32 + Send>) -> TcpTransport {
        Self::with_timeout(port, pin, draw, DEFAULT_TIMEOUT)
    }

    #[must_use]
    pub fn with_timeout(
        port: u16,
        pin: Option<[u8; 32]>,
        draw: Box<dyn Draw32 + Send>,
        timeout: Duration,
    ) -> TcpTransport {
        TcpTransport {
            port,
            timeout,
            pin,
            draw,
            relay_ek: None,
            link: None,
            last_error: None,
        }
    }

    /// Why the last request failed, if it did.
    #[must_use]
    pub fn last_error(&self) -> Option<LinkError> {
        self.last_error
    }

    fn connect(&self) -> Result<TcpByteStream, LinkError> {
        TcpByteStream::connect(self.port, self.timeout).map_err(|_| LinkError::Stream)
    }

    fn open(&mut self) -> Result<OwnedLink<TcpByteStream>, LinkError> {
        let pin = self.pin.ok_or(LinkError::Q11)?;
        let relay_ek = match self.relay_ek {
            Some(ek) => ek,
            None => {
                let mut key_stream = self.connect()?;
                let ek = fetch_relay_key(&mut key_stream, &pin)?;
                self.relay_ek = Some(ek);
                ek
            }
        };
        let stream = self.connect()?;
        OwnedLink::open(stream, Some(&pin), &relay_ek, &mut *self.draw)
    }

    fn try_exchange(&mut self, request: &[u8], max_answer: usize) -> Result<Vec<u8>, LinkError> {
        let mut link = match self.link.take() {
            Some(link) if !link.is_closed() => link,
            _ => self.open()?,
        };
        let bound = max_answer.min(max_answer_len(request));
        let answer = link.request_expecting(request, bound)?;
        self.link = Some(link);
        Ok(answer)
    }
}

impl Transport for TcpTransport {
    /// Any IO error, timeout, closed socket, link failure or bad length is
    /// `Lost`; only an authenticated answer is returned.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.exchange_within(request, usize::MAX)
    }

    /// As `exchange`, the answer also bounded by the caller (F-1).
    fn exchange_within(
        &mut self,
        request: &[u8],
        max_answer: usize,
    ) -> Result<Vec<u8>, TransportError> {
        match self.try_exchange(request, max_answer) {
            Ok(answer) => {
                self.last_error = None;
                Ok(answer)
            }
            Err(e) => {
                self.link = None;
                self.last_error = Some(e);
                Err(TransportError::Lost)
            }
        }
    }

    /// Drops the link (fix-round review F-3, F-4): the next request opens a
    /// fresh one; the relay's key, already checked against the pin, is kept.
    fn end_batch(&mut self) {
        self.link = None;
    }
}

/// Makes the relay's source for each connection's link (`ct_e`'s
/// randomness): the host supplies it.
pub type DrawFactory = Arc<dyn Fn() -> Box<dyn Draw32 + Send> + Send + Sync>;

/// One served connection: a handle on its socket, to shut it down at stop,
/// and its thread.
type Live = Vec<(TcpStream, JoinHandle<()>)>;

/// A running loopback server. Dropping it stops it.
pub struct LoopbackServer {
    local: SocketAddr,
    port: u16,
    key: Arc<RelayKey>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    live: Arc<Mutex<Live>>,
    accepted: Arc<AtomicU64>,
}

impl LoopbackServer {
    /// The bound port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The address the listener reported when bound: always 127.0.0.1 and
    /// the bound port (review finding N-8 pins it in a test).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The relay's key; its `key_hash` is the pin clients configure.
    #[must_use]
    pub fn relay_key(&self) -> &RelayKey {
        &self.key
    }

    /// The connections accepted and served so far (one refused above the
    /// cap is not counted).
    #[must_use]
    pub fn connections(&self) -> u64 {
        self.accepted.load(Ordering::SeqCst)
    }

    /// Stops accepting, shuts every live connection down and waits for every
    /// thread (fix-round review F-2): a link open before `stop` is not served
    /// after it.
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
        let live = match self.live.lock() {
            Ok(mut live) => std::mem::take(&mut *live),
            Err(_) => return,
        };
        for (socket, _) in &live {
            let _ = socket.shutdown(Shutdown::Both);
        }
        for (_, thread) in live {
            let _ = thread.join();
        }
    }
}

/// Binds 127.0.0.1:`port` (0 picks one) and runs one link server per
/// connection, handing each opened request to `relay`. A relay that answers
/// nothing (a crash), any link close, or an idle read past the timeout
/// closes the connection with no answer. The relay's logic is not changed.
///
/// # Errors
/// The bind or the thread start failed.
pub fn serve_loopback(
    relay: SharedRelay,
    key: Arc<RelayKey>,
    draws: DrawFactory,
    port: u16,
) -> std::io::Result<LoopbackServer> {
    serve(relay, key, draws, port, ServeLimits::default(), None)
}

/// As [`serve_loopback`], with explicit limits and an optional tap.
///
/// # Errors
/// As [`serve_loopback`].
pub fn serve_loopback_limited(
    relay: SharedRelay,
    key: Arc<RelayKey>,
    draws: DrawFactory,
    port: u16,
    limits: ServeLimits,
    tap: Option<Arc<Mutex<Vec<u8>>>>,
) -> std::io::Result<LoopbackServer> {
    serve(relay, key, draws, port, limits, tap)
}

/// As [`serve_loopback`], appending every byte the server's sockets read and
/// wrote to `tap` (tests: what crossed the socket).
///
/// # Errors
/// As [`serve_loopback`].
pub fn serve_loopback_with_tap(
    relay: SharedRelay,
    key: Arc<RelayKey>,
    draws: DrawFactory,
    port: u16,
    tap: Arc<Mutex<Vec<u8>>>,
) -> std::io::Result<LoopbackServer> {
    serve(relay, key, draws, port, ServeLimits::default(), Some(tap))
}

type Tap = Option<Arc<Mutex<Vec<u8>>>>;

fn serve(
    relay: SharedRelay,
    key: Arc<RelayKey>,
    draws: DrawFactory,
    port: u16,
    limits: ServeLimits,
    tap: Tap,
) -> std::io::Result<LoopbackServer> {
    let listener = TcpListener::bind((LOOPBACK, port))?;
    let local = listener.local_addr()?;
    let port = local.port();
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let server_key = key.clone();
    let live: Arc<Mutex<Live>> = Arc::new(Mutex::new(Vec::new()));
    let accepted = Arc::new(AtomicU64::new(0));
    let (conns, count) = (live.clone(), accepted.clone());
    let accept = std::thread::Builder::new()
        .name("cairn-relay-loopback".into())
        .spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let Ok(mut live) = conns.lock() else { return };
                        // Ended connections free their place (N-7).
                        let (ended, running): (Live, Live) = std::mem::take(&mut *live)
                            .into_iter()
                            .partition(|(_, t)| t.is_finished());
                        *live = running;
                        for (_, t) in ended {
                            let _ = t.join();
                        }
                        if live.len() >= limits.max_connections {
                            // Above the cap: closed at once, nothing read.
                            drop(stream);
                            continue;
                        }
                        let Ok(handle) = stream.try_clone() else {
                            continue;
                        };
                        let relay = relay.clone();
                        let flag = flag.clone();
                        let link = LinkServer::with_draws(server_key.clone(), draws());
                        let tap = tap.clone();
                        if let Ok(thread) = std::thread::Builder::new()
                            .name("cairn-relay-conn".into())
                            .spawn(move || {
                                let mut stream = stream;
                                serve_connection(&mut stream, link, &relay, &flag, &tap, limits);
                                // The kept handle shares the socket: end it
                                // here, or the client never sees the close.
                                let _ = stream.shutdown(Shutdown::Both);
                            })
                        {
                            count.fetch_add(1, Ordering::SeqCst);
                            live.push((handle, thread));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        })?;
    Ok(LoopbackServer {
        local,
        port,
        key,
        stop,
        accept: Some(accept),
        live,
        accepted,
    })
}

/// The most bytes read from the socket at once; the link server buffers at
/// most one message and its header on top.
const READ_CHUNK: usize = 16 * 1024;

fn note(tap: &Tap, bytes: &[u8]) {
    if let Some(tap) = tap {
        if let Ok(mut t) = tap.lock() {
            t.extend_from_slice(bytes);
        }
    }
}

fn serve_connection(
    stream: &mut TcpStream,
    mut link: LinkServer,
    relay: &SharedRelay,
    stop: &AtomicBool,
    tap: &Tap,
    limits: ServeLimits,
) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(limits.idle)).is_err()
        || stream.set_write_timeout(Some(DEFAULT_TIMEOUT)).is_err()
        || stream.set_nodelay(true).is_err()
    {
        return;
    }
    let mut buf = vec![0u8; READ_CHUNK];
    // When the stream message now being received started (N-7).
    let mut started: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        let n = match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        // F-2: a server stopped while this read waited hands nothing on.
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Some(input) = buf.get(..n) else { return };
        note(tap, input);
        let answer = {
            let Ok(mut relay) = relay.lock() else {
                return;
            };
            link.on_bytes(input, &mut *relay)
        };
        // A close shows to the client as a connection that ends.
        let Ok(answer) = answer else {
            return;
        };
        if !answer.is_empty() {
            note(tap, &answer);
            if stream.write_all(&answer).is_err() {
                return;
            }
        }
        if link.is_closed() {
            // After KEY: the relay closes the stream (draft 5.2).
            return;
        }
        if link.pending() == 0 {
            started = None;
        } else {
            let since = *started.get_or_insert_with(Instant::now);
            if since.elapsed() >= limits.frame_deadline {
                return;
            }
        }
    }
}
