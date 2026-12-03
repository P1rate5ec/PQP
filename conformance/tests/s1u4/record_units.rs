//! S1-U4 units of the records (draft 5.3; rows L-03, L-04): order, loss,
//! replay, truncation, tampering, the stream message limit and the counter
//! limit, at the relay and at the client. AI-written by the oracle session, no
//! human review.

use cairn_mailbox::{LinkError, SecureLink};
use cairn_relay::{LinkClose, LinkServer};

use crate::support::*;

// ------------------------------------------------------------------ the relay side

fn relay_after_hello() -> (LinkServer, Recorder) {
    let k = kat();
    let mut server = k.server();
    let mut rec = Recorder::default();
    assert_eq!(
        server.on_bytes(&k.hello_message, &mut rec).expect("HELLO"),
        k.hello_r_message
    );
    (server, rec)
}

/// After a close, a valid record is refused and handed to nobody.
fn relay_stays_closed(server: &mut LinkServer, rec: &mut Recorder, what: &str) {
    let k = kat();
    let before = rec.seen.len();
    for m in [&k.c2r[0].1, &k.c2r[1].1] {
        assert!(server.on_bytes(m, rec).is_err(), "{what}: closed");
    }
    assert_eq!(
        rec.seen.len(),
        before,
        "{what}: acted on nothing after the close"
    );
    assert!(server.is_closed(), "{what}");
}

/// Record 1 before record 0: L-03, nothing handed to the relay.
pub fn s1u4_relay_l03_reordered_record() {
    let k = kat();
    let (mut server, mut rec) = relay_after_hello();
    assert_eq!(
        server.on_bytes(&k.c2r[1].1, &mut rec).err(),
        Some(LinkClose::L03)
    );
    assert!(rec.seen.is_empty());
    relay_stays_closed(&mut server, &mut rec, "reordered");
}

/// Record 0, then record 2 (record 1 dropped): L-03 at record 2.
pub fn s1u4_relay_l03_dropped_record() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (mut server, mut rec) = relay_after_hello();
    server.on_bytes(&k.c2r[0].1, &mut rec).expect("record 0");
    let skipped = i.seal_record(&k.k_c2r, 2, &k.c2r[1].0);
    assert_eq!(
        server.on_bytes(&skipped, &mut rec).err(),
        Some(LinkClose::L03)
    );
    assert_eq!(rec.seen, vec![k.c2r[0].0.clone()]);
    relay_stays_closed(&mut server, &mut rec, "dropped");
}

/// Record 0 twice: the second is L-03 and is not handed on again.
pub fn s1u4_relay_l03_replayed_record() {
    let k = kat();
    let (mut server, mut rec) = relay_after_hello();
    server.on_bytes(&k.c2r[0].1, &mut rec).expect("record 0");
    assert_eq!(
        server.on_bytes(&k.c2r[0].1, &mut rec).err(),
        Some(LinkClose::L03)
    );
    assert_eq!(rec.seen.len(), 1, "a replayed request is not handed on");
    relay_stays_closed(&mut server, &mut rec, "replayed");
}

/// A record cut short (its length field matching), or shorter than a tag: L-03.
/// A message whose body has not all arrived is waited for and acted on not at all.
pub fn s1u4_relay_l03_truncated_record() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let body = &k.c2r[0].1[w.len_field..];
    for cut in [1, w.tag_len, body.len() - 1] {
        let (mut server, mut rec) = relay_after_hello();
        let short = i.message(&body[..body.len() - cut]);
        assert_eq!(
            server.on_bytes(&short, &mut rec).err(),
            Some(LinkClose::L03),
            "cut {cut}"
        );
        assert!(rec.seen.is_empty(), "cut {cut}");
    }
    let (mut server, mut rec) = relay_after_hello();
    let partial = &k.c2r[0].1[..k.c2r[0].1.len() - 1];
    assert_eq!(
        server.on_bytes(partial, &mut rec).expect("waits"),
        Vec::<u8>::new()
    );
    assert!(
        rec.seen.is_empty(),
        "nothing acted on before the whole record"
    );
}

/// A flipped bit in each field of a record (length, msg, ciphertext, tag), a
/// record of another kind, an empty message: L-03, nothing handed on.
pub fn s1u4_relay_l03_flipped_record_and_wrong_kind() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let m = &k.c2r[0].1;
    let lf = w.len_field;
    assert_eq!(
        stated_len(&w, m) % 2,
        1,
        "premise: an odd length, so bit 0 shortens it"
    );
    let mut cases = vec![("length bit 0".to_string(), flip(m, lf - 1, 0))];
    for bit in 0..8 {
        cases.push((format!("msg bit {bit}"), flip(m, lf, bit)));
    }
    for (at, what) in [
        (lf + 1, "first ciphertext byte"),
        (lf + 1 + (m.len() - lf - 1) / 2, "middle byte"),
        (m.len() - w.tag_len, "first tag byte"),
        (m.len() - 1, "last tag byte"),
    ] {
        cases.push((what.to_string(), flip(m, at, 2)));
    }
    for kind in [w.msg_hello, w.msg_hello_r, w.msg_key_request, w.msg_key] {
        cases.push((
            format!("kind {kind:#04x}"),
            i.seal_record_kind(kind, &k.k_c2r, 0, &k.c2r[0].0),
        ));
    }
    cases.push(("empty".to_string(), i.header(0)));
    for (what, message) in cases {
        let (mut server, mut rec) = relay_after_hello();
        assert_eq!(
            server.on_bytes(&message, &mut rec).err(),
            Some(LinkClose::L03),
            "{what}"
        );
        assert!(rec.seen.is_empty(), "{what}");
        relay_stays_closed(&mut server, &mut rec, &what);
    }
}

/// A stream message over the limit after the handshake: L-04 on its header
/// alone.
pub fn s1u4_relay_l04_oversize_without_reading() {
    let w = wire();
    let i = Indep(&w);
    for len in [w.stream_max as u64 + 1, (1u64 << (8 * w.len_field)) - 1] {
        let (mut server, mut rec) = relay_after_hello();
        assert_eq!(
            server.on_bytes(&i.header(len), &mut rec).err(),
            Some(LinkClose::L04),
            "length {len}"
        );
        relay_stays_closed(&mut server, &mut rec, "oversize");
    }
}

// ------------------------------------------------------------------ the client side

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

/// After a close the client sends nothing more.
fn client_stays_closed(link: &mut SecureLink<'_>, view: &ScriptStream, what: &str) {
    let k = kat();
    let before = view.written();
    assert!(link.request(&k.c2r[1].0).is_err(), "{what}: closed");
    assert_eq!(
        view.written(),
        before,
        "{what}: nothing sent after the close"
    );
    assert!(link.is_closed(), "{what}");
}

/// Response 1 where response 0 belongs: L-03, no response delivered.
pub fn s1u4_client_l03_reordered_record() {
    let k = kat();
    with_client(&k.r2c[1].1, |link, view| {
        assert_eq!(link.request(&k.c2r[0].0).err(), Some(LinkError::L03));
        client_stays_closed(link, view, "reordered");
    });
}

/// Response 0, then response 2 (1 dropped): L-03 at the second request.
pub fn s1u4_client_l03_dropped_record() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let mut after = k.r2c[0].1.clone();
    after.extend(i.seal_record(&k.k_r2c, 2, &k.r2c[1].0));
    with_client(&after, |link, view| {
        assert_eq!(link.request(&k.c2r[0].0).expect("0"), k.r2c[0].0);
        assert_eq!(link.request(&k.c2r[1].0).err(), Some(LinkError::L03));
        client_stays_closed(link, view, "dropped");
    });
}

/// Response 0 again as the answer to request 1: L-03.
pub fn s1u4_client_l03_replayed_record() {
    let k = kat();
    let mut after = k.r2c[0].1.clone();
    after.extend_from_slice(&k.r2c[0].1);
    with_client(&after, |link, view| {
        assert_eq!(link.request(&k.c2r[0].0).expect("0"), k.r2c[0].0);
        assert_eq!(link.request(&k.c2r[1].0).err(), Some(LinkError::L03));
        client_stays_closed(link, view, "replayed");
    });
}

/// A response cut short (length matching) or shorter than a tag: L-03; one
/// whose stream ends inside it: `Stream`. No response is delivered.
pub fn s1u4_client_l03_truncated_record() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let body = &k.r2c[0].1[w.len_field..];
    for cut in [1, w.tag_len, body.len() - 1] {
        with_client(&i.message(&body[..body.len() - cut]), |link, view| {
            assert_eq!(
                link.request(&k.c2r[0].0).err(),
                Some(LinkError::L03),
                "cut {cut}"
            );
            client_stays_closed(link, view, "truncated");
        });
    }
    with_client(&k.r2c[0].1[..k.r2c[0].1.len() - 1], |link, view| {
        assert_eq!(link.request(&k.c2r[0].0).err(), Some(LinkError::Stream));
        client_stays_closed(link, view, "stream ended");
    });
}

/// A flipped bit in each field of a response, a record of another kind, an
/// empty message: L-03.
pub fn s1u4_client_l03_flipped_record_and_wrong_kind() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let m = &k.r2c[0].1;
    let lf = w.len_field;
    assert_eq!(stated_len(&w, m) % 2, 1, "premise: an odd length");
    let mut cases = vec![("length bit 0".to_string(), flip(m, lf - 1, 0))];
    for bit in 0..8 {
        cases.push((format!("msg bit {bit}"), flip(m, lf, bit)));
    }
    for (at, what) in [
        (lf + 1, "first ciphertext byte"),
        (lf + 1 + (m.len() - lf - 1) / 2, "middle byte"),
        (m.len() - w.tag_len, "first tag byte"),
        (m.len() - 1, "last tag byte"),
    ] {
        cases.push((what.to_string(), flip(m, at, 2)));
    }
    for kind in [w.msg_hello_r, w.msg_key, w.msg_hello] {
        cases.push((
            format!("kind {kind:#04x}"),
            i.seal_record_kind(kind, &k.k_r2c, 0, &k.r2c[0].0),
        ));
    }
    cases.push(("empty".to_string(), i.header(0)));
    for (what, message) in cases {
        with_client(&message, |link, view| {
            assert_eq!(
                link.request(&k.c2r[0].0).err(),
                Some(LinkError::L03),
                "{what}"
            );
            client_stays_closed(link, view, &what);
        });
    }
}

/// A response header over the limit: L-04, and the client reads no further.
pub fn s1u4_client_l04_oversize_without_reading() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    for len in [w.stream_max as u64 + 1, (1u64 << (8 * w.len_field)) - 1] {
        let mut after = i.header(len);
        after.extend_from_slice(&k.r2c[0].1);
        with_client(&after, |link, view| {
            assert_eq!(link.request(&k.c2r[0].0).err(), Some(LinkError::L04));
            assert_eq!(
                view.asked(),
                k.hello_r_message.len() + w.len_field,
                "length {len}: closed without reading the body"
            );
            client_stays_closed(link, view, "oversize");
        });
    }
}

// ------------------------------------------------------------------ the limit of 1048576

/// The limit is inclusive both ways: a record body of exactly the limit is
/// accepted by the client and by the relay.
pub fn s1u4_stream_limit_is_inclusive() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let largest = w.stream_max - 1 - w.tag_len;
    let big = pattern(0x5C, largest);
    let response = i.seal_record(&k.k_r2c, 0, &big);
    assert_eq!(stated_len(&w, &response), w.stream_max);
    with_client(&response, |link, _| {
        assert_eq!(link.request(&k.c2r[0].0).expect("largest response"), big);
    });
    let (mut server, mut rec) = relay_after_hello();
    rec.replies.push_back(vec![0x01]);
    server
        .on_bytes(&i.seal_record(&k.k_c2r, 0, &big), &mut rec)
        .expect("largest request");
    assert_eq!(rec.seen, vec![big]);
}

/// The client sends no record over the limit and nothing at all for such a
/// request.
pub fn s1u4_client_sends_no_record_over_the_limit() {
    let w = wire();
    let k = kat();
    let too_big = pattern(0x5D, w.stream_max - w.tag_len);
    with_client(&k.r2c[0].1, |link, view| {
        assert_eq!(link.request(&too_big).err(), Some(LinkError::TooLong));
        assert_eq!(view.written(), k.hello_message, "nothing sent");
    });
}

/// The relay never sends a stream message over the limit, whatever its
/// handler answers.
pub fn s1u4_relay_sends_no_record_over_the_limit() {
    let w = wire();
    let k = kat();
    let (mut server, mut rec) = relay_after_hello();
    rec.replies
        .push_back(pattern(0x5E, w.stream_max - w.tag_len));
    if let Ok(out) = server.on_bytes(&k.c2r[0].1, &mut rec) {
        for m in split_messages(&w, &out) {
            assert!(
                stated_len(&w, &m) <= w.stream_max,
                "an oversize record was sent"
            );
        }
    }
}

// ------------------------------------------------------------------ the counter limit

/// The client never sends or accepts a record at counter 2^32 (draft 5.3:
/// "closes the link before its counter reaches 2^32"); it is usable just
/// below; once it refuses it sends nothing more. Uses the `test-hooks` counter
/// jump; each written record is opened at its expected counter.
pub fn s1u4_client_closes_before_the_counter_limit() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let start = w.counter_limit - 2;
    let mut after = Vec::new();
    for j in 0..3u64 {
        after.extend(i.seal_record(&k.k_r2c, start + j, &[0x70 + j as u8]));
    }
    with_client(&after, |link, view| {
        link.test_advance_counters(start);
        let mut ok = 0;
        let mut refused = None;
        for j in 0..3u8 {
            let before = view.written().len();
            match link.request(&[0x60 + j]) {
                Ok(resp) => {
                    assert!(refused.is_none(), "a request succeeded after a refusal");
                    assert_eq!(resp, vec![0x70 + j]);
                    ok += 1;
                }
                Err(e) => {
                    refused.get_or_insert(e);
                    assert_eq!(
                        view.written().len(),
                        before,
                        "a refused request sends nothing"
                    );
                }
            }
        }
        assert!(ok >= 1, "usable just below the limit");
        assert_eq!(refused, Some(LinkError::CounterLimit));
        let written = view.written();
        let records = split_messages(&w, &written[k.hello_message.len()..]);
        assert_eq!(records.len(), ok);
        for (j, r) in records.iter().enumerate() {
            let counter = start + j as u64;
            assert!(counter < w.counter_limit);
            assert_eq!(
                i.open_record(&k.k_c2r, counter, r),
                Some(vec![0x60 + j as u8]),
                "record {j} at counter {counter}"
            );
        }
        assert!(link.is_closed());
    });
}

/// The relay hands on no record at counter 2^32 and sends none.
pub fn s1u4_relay_closes_before_the_counter_limit() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let start = w.counter_limit - 2;
    let (mut server, mut rec) = relay_after_hello();
    server.test_advance_counters(start);
    let mut handled = 0;
    let mut closed = false;
    for j in 0..3u64 {
        let counter = start + j;
        let r = server.on_bytes(
            &i.seal_record(&k.k_c2r, counter, &[0x60 + j as u8]),
            &mut rec,
        );
        match r {
            Ok(out) => {
                assert!(!closed, "answered after a close");
                assert!(
                    counter < w.counter_limit,
                    "a record at the limit was accepted"
                );
                let reply = default_reply(&[0x60 + j as u8]);
                assert_eq!(i.open_record(&k.k_r2c, counter, &out), Some(reply));
                handled += 1;
            }
            Err(_) => closed = true,
        }
    }
    assert!(handled >= 1, "usable just below the limit");
    assert!(closed, "closed at the limit");
    assert_eq!(rec.seen.len(), handled);
    assert!(
        rec.seen.iter().all(|r| r != &[0x60 + 2u8]),
        "the record at 2^32 was handed on"
    );
}

/// The counter hook only moves counters forward: it cannot be used to reuse a
/// nonce.
pub fn s1u4_counter_hook_never_moves_back() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let jump = 1000u64;
    with_client(&i.seal_record(&k.k_r2c, jump, &[0x71]), |link, view| {
        link.test_advance_counters(jump);
        link.test_advance_counters(0);
        assert_eq!(link.request(&[0x61]).expect("request"), vec![0x71]);
        let written = view.written();
        let r = &written[k.hello_message.len()..];
        assert_eq!(i.open_record(&k.k_c2r, jump, r), Some(vec![0x61]));
    });
    let (mut server, mut rec) = relay_after_hello();
    server.test_advance_counters(jump);
    server.test_advance_counters(0);
    assert_eq!(
        server
            .on_bytes(&i.seal_record(&k.k_c2r, 0, &[0x62]), &mut rec)
            .err(),
        Some(LinkClose::L03),
        "counter 0 after a jump to {jump}"
    );
    assert!(rec.seen.is_empty());
}
