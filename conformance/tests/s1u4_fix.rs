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
