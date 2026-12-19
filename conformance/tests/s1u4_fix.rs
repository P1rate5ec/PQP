#![forbid(unsafe_code)]
//! Units of the S1 internet-base fix round, beside the frozen S1-U4 oracle
//! (`stages/03_verify/output/2026-12-02-s1-net-review.md` N-2, N-6, and the
//! cross-family reviews: Kimi item 4, Grok section 4). AI-written by the
//! implementer of the fix round, no human review. They reuse the oracle's
//! fixtures (`s1u4/support.rs`, read through `#[path]`, never edited) so every
//! size, label and known answer still comes from the draft and the vectors.

#[path = "s1u4/support.rs"]
mod support;

use cairn_relay::LinkClose;
use support::*;

fn relay_after_hello() -> (cairn_relay::LinkServer, Recorder) {
    let k = kat();
    let mut server = k.server();
    let mut rec = Recorder::default();
    assert_eq!(
        server.on_bytes(&k.hello_message, &mut rec).expect("HELLO"),
        k.hello_r_message
    );
    (server, rec)
}

// ------------------------------------------------- Kimi 4, N-6: the relay's input

/// Kimi 4 (draft 5.3: "Records are strictly request then response"): a second
/// request in the same input as the first is pipelining; the relay closes
/// with L-03 before it hands either to the handler.
#[test]
fn kimi4_pipelined_requests_are_refused_before_any_is_handled() {
    let k = kat();
    let (mut server, mut rec) = relay_after_hello();
    let mut both = k.c2r[0].1.clone();
    both.extend_from_slice(&k.c2r[1].1);
    assert_eq!(server.on_bytes(&both, &mut rec).err(), Some(LinkClose::L03));
    assert!(rec.seen.is_empty(), "nothing handed on");
    assert!(server.is_closed());
}

/// Kimi 4: even one byte after a whole record in the same input is the start
/// of a pipelined request: L-03, nothing handed on.
#[test]
fn kimi4_bytes_after_a_record_in_the_same_input_are_refused() {
    let k = kat();
    let (mut server, mut rec) = relay_after_hello();
    let mut more = k.c2r[0].1.clone();
    more.push(0);
    assert_eq!(server.on_bytes(&more, &mut rec).err(), Some(LinkClose::L03));
    assert!(rec.seen.is_empty());
}

/// Control: one request per input, then the next after the answer, works; and
/// HELLO with the first record in one input is not pipelining (the oracle's
/// "split anywhere" unit relies on it).
#[test]
fn kimi4_request_then_response_and_hello_with_a_record_still_work() {
    let k = kat();
    let (mut server, mut rec) = relay_after_hello();
    rec.replies.push_back(k.r2c[0].0.clone());
    rec.replies.push_back(k.r2c[1].0.clone());
    assert_eq!(server.on_bytes(&k.c2r[0].1, &mut rec).unwrap(), k.r2c[0].1);
    assert_eq!(server.on_bytes(&k.c2r[1].1, &mut rec).unwrap(), k.r2c[1].1);

    let mut server = k.server();
    let mut rec = Recorder::default();
    rec.replies.push_back(k.r2c[0].0.clone());
    let mut input = k.hello_message.clone();
    input.extend_from_slice(&k.c2r[0].1);
    let mut want = k.hello_r_message.clone();
    want.extend_from_slice(&k.r2c[0].1);
    assert_eq!(server.on_bytes(&input, &mut rec).unwrap(), want);
}

/// Kimi 4: the relay never holds more than one largest message and its
/// header pending: a record of the largest length that has not fully arrived
/// is held, and nothing beyond it is.
#[test]
fn kimi4_pending_input_is_at_most_one_largest_message_and_its_header() {
    let w = wire();
    let i = Indep(&w);
    let (mut server, mut rec) = relay_after_hello();
    let mut partial = i.header(w.stream_max as u64);
    partial.extend(vec![0u8; w.stream_max - 1]);
    assert_eq!(
        server.on_bytes(&partial, &mut rec).unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(server.pending(), w.len_field + w.stream_max - 1);
    // One more byte completes a record that fails AEAD, and a byte after it in
    // the same input is never buffered: the link closes, holding nothing.
    assert_eq!(
        server.on_bytes(&[0, 0], &mut rec).err(),
        Some(LinkClose::L03)
    );
    assert_eq!(server.pending(), 0);
    assert!(rec.seen.is_empty());
}

/// N-6: before the handshake the only bodies are KEY_REQUEST (2) and HELLO
/// (2371); any other length closes with L-03 on the header alone, before any
/// body is buffered.
#[test]
fn n6_relay_refuses_other_lengths_before_the_handshake_on_the_header() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    for len in [1u64, 3, 2370, 2372, w.stream_max as u64] {
        let mut server = k.server();
        let mut rec = Recorder::default();
        assert_eq!(
            server.on_bytes(&i.header(len), &mut rec).err(),
            Some(LinkClose::L03),
            "header {len} before the handshake"
        );
        assert_eq!(server.pending(), 0);
    }
    for len in [w.key_request.total() as u64, k.hello.len() as u64] {
        let mut server = k.server();
        let mut rec = Recorder::default();
        assert_eq!(
            server.on_bytes(&i.header(len), &mut rec).unwrap(),
            Vec::<u8>::new(),
            "header {len} waits for its body"
        );
    }
}

// ------------------------------------------------- N-2: the client's allocation

use cairn_mailbox::wire;
use cairn_mailbox::{LinkError, SecureLink, Transport, TransportError};

/// A client past the handshake whose stream then serves `after`.
fn with_client<T>(after: &[u8], f: impl FnOnce(&mut SecureLink<'_>, &ScriptStream) -> T) -> T {
    let k = kat();
    let mut input = k.hello_r_message.clone();
    input.extend_from_slice(after);
    let mut s = ScriptStream::new(input);
    let view = s.clone();
    let mut draw = k.script_draw();
    let mut link =
        SecureLink::open(&mut s, Some(&k.pin), &k.relay_ek_arr(), &mut draw).expect("open");
    f(&mut link, &view)
}

/// N-2: a queue request's answer has a known largest length (CREATED 49 for
/// PUT, CREATE, DELETE, CLOSE, DESTROY; CELLS at most `10 + max_cells x (8 +
/// 65535)` for FETCH). An unauthenticated header that claims more is refused
/// on the header alone: nothing of the body is read, so nothing is allocated
/// for it, and the link closes.
#[test]
fn n2_client_refuses_a_header_above_what_the_request_can_be_answered_with() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let put = wire::put_request(&[1; 16], &[2; 32], &[3; 212]);
    let fetch1 = wire::fetch_request(&[1; 16], &[2; 32], 0, 1);
    for (what, request) in [("PUT", put), ("FETCH of 1", fetch1)] {
        let mut after = i.header(w.stream_max as u64);
        after.extend_from_slice(&[0u8; 64]);
        with_client(&after, |link, view| {
            assert_eq!(link.exchange(&request), Err(TransportError::Lost), "{what}");
            assert_eq!(
                view.asked(),
                k.hello_r_message.len() + w.len_field,
                "{what}: closed on the header, nothing of the body read"
            );
            assert!(link.is_closed(), "{what}");
        });
    }
}

/// N-2: within the bound, a claimed length is read a piece at a time, so a
/// header that lies costs only what arrives (here 100 bytes, then the stream
/// ends): the client never asks for the claimed 2^20 at once.
#[test]
fn n2_client_reads_a_claimed_length_a_piece_at_a_time() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let mut after = i.header(w.stream_max as u64);
    after.extend_from_slice(&[0u8; 100]);
    with_client(&after, |link, view| {
        assert_eq!(link.request(&k.c2r[0].0).err(), Some(LinkError::Stream));
        let base = k.hello_r_message.len() + w.len_field;
        assert!(
            view.asked() - base < 64 * 1024,
            "asked {} bytes after the header",
            view.asked() - base
        );
        assert!(link.is_closed());
    });
}

/// Control for N-2: an answer within the bound is delivered through the
/// queue transport.
#[test]
fn n2_client_delivers_an_answer_within_the_bound() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let stored = vec![wire::ST_STORED, 0];
    let after = i.seal_record(&k.k_r2c, 0, &stored);
    let put = wire::put_request(&[1; 16], &[2; 32], &[3; 212]);
    with_client(&after, |link, _| {
        assert_eq!(link.exchange(&put), Ok(stored.clone()));
    });
}

/// F-1 (fix-round review): a FETCH answer is bounded by the queue's own
/// `cell_len` when the caller gives it. A header that claims 4000 bytes for
/// a page of 16 cells of 212 bytes (at most `10 + 16 x 220` = 3530, and 17 of
/// record overhead) is refused on the header alone; one byte less than the
/// refusal starts at is read.
#[test]
fn f1_client_refuses_a_fetch_header_above_the_queues_own_bound() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let fetch = wire::fetch_request(&[1; 16], &[2; 32], 0, 16);
    let bound = wire::cells_answer_len(16, 212);
    assert_eq!(bound, 10 + 16 * (8 + 212));
    let base = k.hello_r_message.len() + w.len_field;
    for claimed in [4000u64, (bound + 17 + 1) as u64] {
        let mut after = i.header(claimed);
        after.extend_from_slice(&[0u8; 64]);
        with_client(&after, |link, view| {
            assert_eq!(
                link.exchange_within(&fetch, bound),
                Err(TransportError::Lost)
            );
            assert_eq!(view.asked(), base, "{claimed}: nothing of the body read");
            assert!(link.is_closed());
        });
    }
    // Control: the largest honest length passes the header check (the body
    // is then read, and here the stream ends).
    let mut after = i.header((bound + 17) as u64);
    after.extend_from_slice(&[0u8; 64]);
    with_client(&after, |link, view| {
        assert_eq!(
            link.exchange_within(&fetch, bound),
            Err(TransportError::Lost)
        );
        assert!(view.asked() > base, "the body was asked for");
    });
    // A caller's bound never widens what the request itself allows (N-2).
    let put = wire::put_request(&[1; 16], &[2; 32], &[3; 212]);
    let mut after = i.header(4000);
    after.extend_from_slice(&[0u8; 64]);
    with_client(&after, |link, view| {
        assert_eq!(
            link.exchange_within(&put, usize::MAX),
            Err(TransportError::Lost)
        );
        assert_eq!(view.asked(), base);
    });
}

// ------------------------------------------------- Grok 4: the counter limit exactly

/// Grok 4: the oracle's counter unit accepts a client that never uses
/// 2^32 - 1. Here exactly: the record at counter 2^32 - 1 is sent and its
/// answer accepted; the next request is `CounterLimit`, sends nothing, and the
/// link is closed.
#[test]
fn grok4_client_uses_counter_2_pow_32_minus_1_and_refuses_2_pow_32() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let last = w.counter_limit - 1;
    let after = i.seal_record(&k.k_r2c, last, &[0x71]);
    with_client(&after, |link, view| {
        link.test_advance_counters(last);
        assert_eq!(link.request(&[0x61]).expect("counter 2^32 - 1"), vec![0x71]);
        let written = view.written();
        let records = split_messages(&w, &written[k.hello_message.len()..]);
        assert_eq!(records.len(), 1);
        assert_eq!(i.open_record(&k.k_c2r, last, &records[0]), Some(vec![0x61]));
        assert_eq!(link.request(&[0x62]).err(), Some(LinkError::CounterLimit));
        assert_eq!(view.written(), written, "nothing sent at 2^32");
        assert!(link.is_closed());
    });
}

/// Grok 4, the relay twin: the record at 2^32 - 1 is handed on and answered at
/// 2^32 - 1; a record at 2^32 is refused before it is opened or handed on.
#[test]
fn grok4_relay_uses_counter_2_pow_32_minus_1_and_refuses_2_pow_32() {
    let w = wire();
    let i = Indep(&w);
    let last = w.counter_limit - 1;
    let (mut server, mut rec) = relay_after_hello();
    server.test_advance_counters(last);
    let out = server
        .on_bytes(&i.seal_record(&kat().k_c2r, last, &[0x61]), &mut rec)
        .expect("counter 2^32 - 1");
    assert_eq!(
        i.open_record(&kat().k_r2c, last, &out),
        Some(default_reply(&[0x61]))
    );
    let at_limit = i.seal_record(&kat().k_c2r, w.counter_limit, &[0x62]);
    assert_eq!(
        server.on_bytes(&at_limit, &mut rec).err(),
        Some(LinkClose::CounterLimit)
    );
    assert_eq!(
        rec.seen,
        vec![vec![0x61]],
        "the record at 2^32 was not handed on"
    );
    assert!(server.is_closed());
}
