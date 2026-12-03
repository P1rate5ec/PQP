//! The API target of plan unit S1-U4, as signatures the compiler checks. The
//! prose version is `stages/02_build/loop/s1-u4/progress.md` ("API target").
//! Nothing here runs: `check_signatures` only coerces each public item to the
//! function-pointer type the units rely on, so a signature that drifts from the
//! target stops this target from compiling. The skeleton modules
//! (`crates/cairn-mailbox/src/link.rs`, `crates/cairn-relay/src/server.rs`) meet
//! it with "not implemented" bodies. AI-written, no human review.
#![allow(dead_code, clippy::type_complexity)]

use std::sync::Arc;

use cairn_mailbox::layer::Draw32;
use cairn_mailbox::{
    fetch_relay_key, relay_key_hash, ByteStream, LinkError, SecureLink, StreamError, Transport,
};
use cairn_primitives::xwing::PK_LEN;
use cairn_primitives::{Entropy, SecretBytes};
use cairn_relay::{InProcessStream, LinkClose, LinkServer, RelayKey, RequestHandler, SharedRelay};

pub fn check_signatures() {
    // cairn-mailbox (no_std): the link client.
    let _: fn(&[u8; PK_LEN]) -> [u8; 32] = relay_key_hash;
    let _: fn(&mut dyn ByteStream, &[u8; 32]) -> Result<[u8; PK_LEN], LinkError> = fetch_relay_key;
    // `SecureLink` carries the stream's lifetime, so its methods are pinned by
    // functions with the target signature rather than by function pointers.
    fn open<'s>(
        stream: &'s mut dyn ByteStream,
        pin: Option<&[u8; 32]>,
        relay_ek: &[u8; PK_LEN],
        draw: &mut dyn Draw32,
    ) -> Result<SecureLink<'s>, LinkError> {
        SecureLink::open(stream, pin, relay_ek, draw)
    }
    fn request(link: &mut SecureLink<'_>, request: &[u8]) -> Result<Vec<u8>, LinkError> {
        link.request(request)
    }
    fn is_closed(link: &SecureLink<'_>) -> bool {
        link.is_closed()
    }
    fn advance(link: &mut SecureLink<'_>, next: u64) {
        link.test_advance_counters(next);
    }
    let _ = (open, request, is_closed, advance);
    fn transport<T: Transport>() {}
    transport::<SecureLink<'static>>();
    let _ = [
        LinkError::L01,
        LinkError::L02,
        LinkError::L03,
        LinkError::L04,
        LinkError::L05,
        LinkError::Q11,
        LinkError::Draw,
        LinkError::TooLong,
        LinkError::CounterLimit,
        LinkError::Stream,
        LinkError::Closed,
    ];
    let _ = StreamError::Closed;
    // cairn-relay (host only): the link server and the in-process stream.
    let _: fn(SecretBytes<32>) -> RelayKey = RelayKey::from_seed;
    let _: fn(&RelayKey) -> &[u8; PK_LEN] = RelayKey::ek;
    let _: fn(&RelayKey) -> [u8; 32] = RelayKey::key_hash;
    let _: fn(Arc<RelayKey>, Box<dyn Entropy + Send>) -> LinkServer = LinkServer::new;
    let _: fn(&mut LinkServer, &[u8], &mut dyn RequestHandler) -> Result<Vec<u8>, LinkClose> =
        LinkServer::on_bytes;
    let _: fn(&LinkServer) -> bool = LinkServer::is_closed;
    let _: fn(&LinkServer) -> u64 = LinkServer::decapsulations;
    let _: fn(&mut LinkServer, u64) = LinkServer::test_advance_counters;
    let _: fn(SharedRelay, Arc<RelayKey>, Box<dyn Entropy + Send>) -> InProcessStream =
        InProcessStream::new;
    let _: fn(&InProcessStream) -> &[u8] = InProcessStream::sent;
    let _: fn(&InProcessStream) -> &[u8] = InProcessStream::received;
    fn stream<T: ByteStream>() {}
    stream::<InProcessStream>();
    fn handler<T: RequestHandler>() {}
    handler::<cairn_relay::Relay<cairn_relay::MemStore>>();
    fn send<T: Send>() {}
    send::<LinkServer>();
    let _ = [
        LinkClose::L03,
        LinkClose::L04,
        LinkClose::L05,
        LinkClose::Entropy,
        LinkClose::CounterLimit,
        LinkClose::Relay,
        LinkClose::Closed,
    ];
}
