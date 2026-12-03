//! S1-U4 units of the pin, KEY, HELLO and HELLO_R (draft 5.1, 5.2; rows L-01,
//! L-02, L-03, L-04, L-05, Q-11). AI-written by the oracle session, no human
//! review. Where the draft leaves a row open the unit says so and cites
//! `stages/02_build/loop/s1-u4/questions.md`.

use cairn_mailbox::{fetch_relay_key, LinkError, SecureLink};
use cairn_primitives::{xwing, SecretBytes};
use cairn_relay::{LinkClose, RelayKey};

use crate::support::*;

/// Positions of one bit to flip in a field of `size` bytes: first, middle, last.
fn positions(size: usize) -> Vec<(usize, u8)> {
    let mut out = vec![(0, 0), (size / 2, 3), (size - 1, 7)];
    out.dedup_by_key(|p| p.0);
    out
}

/// Another relay's key pair (a test input, not a vector).
fn other_relay() -> (RelayKey, [u8; xwing::PK_LEN]) {
    let key = RelayKey::from_seed(SecretBytes::new(arr(&pattern(0xD6, 32))));
    let (_, ek) = xwing::keygen_derand(&SecretBytes::new(arr(&pattern(0xD6, 32)))).unwrap();
    (key, ek)
}

fn open_over(
    input: Vec<u8>,
    pin: Option<&[u8; 32]>,
    ek: &[u8; xwing::PK_LEN],
) -> (Result<(), LinkError>, ScriptStream) {
    let k = kat();
    let mut s = ScriptStream::new(input);
    let view = s.clone();
    let mut draw = k.script_draw();
    let r = SecureLink::open(&mut s, pin, ek, &mut draw).map(drop);
    (r, view)
}

// ------------------------------------------------------------------ KEY and the pin

/// L-01: KEY whose `relay_ek` does not hash to the pin; nothing more is sent.
pub fn s1u4_l01_key_that_does_not_hash_to_the_pin() {
    let k = kat();
    for at in 0..32 {
        let pin = flip(&k.pin, at, (at % 8) as u8);
        let mut s = ScriptStream::new(k.key_message.clone());
        let r = fetch_relay_key(&mut s, &arr(&pin));
        assert_eq!(r.err(), Some(LinkError::L01), "pin byte {at}");
        assert_eq!(
            s.written(),
            k.key_request_message,
            "only KEY_REQUEST, pin byte {at}"
        );
    }
}

/// L-01: a substituted `relay_ek` (another relay's, or the pinned one with a bit
/// flipped) is refused.
pub fn s1u4_l01_substituted_relay_ek() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (_, other_ek) = other_relay();
    let mut keys = vec![other_ek.to_vec()];
    for (at, bit) in positions(w.ek_len) {
        keys.push(flip(&k.relay_ek, at, bit));
    }
    for (n, ek) in keys.iter().enumerate() {
        let mut s = ScriptStream::new(i.message(&i.key(ek)));
        let r = fetch_relay_key(&mut s, &k.pin);
        assert_eq!(r.err(), Some(LinkError::L01), "substituted key {n}");
        assert_eq!(s.written(), k.key_request_message);
    }
}

/// L-01, second condition: a key that hashes to the pin but that
/// `XWing.Encapsulate` refuses. Either `fetch_relay_key` refuses it, or `open`
/// does, before sending anything.
pub fn s1u4_l01_encapsulate_refuses_the_pinned_key() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let mut bad = k.relay_ek.clone();
    bad[0] = 0xFF;
    bad[1] = 0xFF;
    let bad: [u8; xwing::PK_LEN] = arr(&bad);
    // Precondition, from the crate's own X-Wing (no constant typed here).
    assert!(
        xwing::encaps_derand(&bad, &SecretBytes::new([7; xwing::ENCAPS_SEED_LEN])).is_err(),
        "premise: the modified key fails the encapsulation key check"
    );
    let pin = i.relay_key_hash(&bad);
    let mut s = ScriptStream::new(i.message(&i.key(&bad)));
    match fetch_relay_key(&mut s, &pin) {
        Err(e) => assert_eq!(e, LinkError::L01),
        Ok(ek) => {
            let (r, view) = open_over(k.hello_r_message.clone(), Some(&pin), &ek);
            assert_eq!(r.err(), Some(LinkError::L01), "open refuses it");
            assert!(view.written().is_empty(), "no HELLO");
        }
    }
    assert_eq!(s.written(), k.key_request_message);
    // The same key cached (handed straight to open): L-01, no HELLO.
    let (r, view) = open_over(k.hello_r_message.clone(), Some(&pin), &bad);
    assert_eq!(
        r.err(),
        Some(LinkError::L01),
        "open refuses a cached key that fails Encapsulate"
    );
    assert!(
        view.written().is_empty(),
        "no HELLO for a cached key that fails Encapsulate"
    );
}

/// KEY of the wrong kind or length is L-03 (questions.md Q4); another suite is
/// L-05; a header over the limit is L-04. Nothing more is sent.
pub fn s1u4_key_malformed_or_other_suite() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let body = i.key(&k.relay_ek);
    let (msg_at, _) = w.key.span("msg");
    let (suite_at, _) = w.key.span("suite");
    let mut cases: Vec<(String, Vec<u8>, LinkError)> = Vec::new();
    for bit in 0..8 {
        cases.push((
            format!("msg bit {bit}"),
            i.message(&flip(&body, msg_at, bit)),
            LinkError::L03,
        ));
        cases.push((
            format!("suite bit {bit}"),
            i.message(&flip(&body, suite_at, bit)),
            LinkError::L05,
        ));
    }
    cases.push((
        "one byte short".into(),
        i.message(&body[..body.len() - 1]),
        LinkError::L03,
    ));
    let mut long = body.clone();
    long.push(0);
    cases.push(("one byte long".into(), i.message(&long), LinkError::L03));
    cases.push(("empty".into(), i.header(0), LinkError::L03));
    let mut over = i.header(w.stream_max as u64 + 1);
    over.extend_from_slice(&body);
    cases.push(("over the limit".into(), over, LinkError::L04));
    for (what, input, want) in cases {
        let mut s = ScriptStream::new(input);
        let r = fetch_relay_key(&mut s, &k.pin);
        assert_eq!(r.err(), Some(want), "{what}");
        assert_eq!(s.written(), k.key_request_message, "{what}");
    }
}

/// L-01 at `open`: a cached key that does not hash to the pin sends nothing.
pub fn s1u4_open_refuses_a_cached_key_that_does_not_hash_to_the_pin() {
    let k = kat();
    let (_, other_ek) = other_relay();
    let (r, view) = open_over(k.hello_r_message.clone(), Some(&k.pin), &other_ek);
    assert_eq!(r.err(), Some(LinkError::L01));
    assert!(
        view.written().is_empty(),
        "no HELLO for a key that is not the pin's"
    );
    let pin = flip(&k.pin, 5, 1);
    let (r, view) = open_over(
        k.hello_r_message.clone(),
        Some(&arr(&pin)),
        &k.relay_ek_arr(),
    );
    assert_eq!(r.err(), Some(LinkError::L01));
    assert!(view.written().is_empty());
}

/// Q-11 (S1D-17): with no configured pin nothing is sent, so no CREATE can be;
/// trust on first use is not allowed.
pub fn s1u4_q11_no_pin_sends_nothing() {
    let k = kat();
    let (r, view) = open_over(k.hello_r_message.clone(), None, &k.relay_ek_arr());
    assert_eq!(r.err(), Some(LinkError::Q11));
    assert!(
        view.written().is_empty(),
        "nothing on the stream without a pin"
    );
    assert_eq!(view.asked(), 0, "nothing read either");
}

/// Draft 5.2: "A relay closes the stream after KEY"; a HELLO on that stream is
/// not answered and nothing is decapsulated.
pub fn s1u4_relay_closes_the_key_stream_after_key() {
    let k = kat();
    let mut server = k.server();
    let mut rec = Recorder::default();
    server
        .on_bytes(&k.key_request_message, &mut rec)
        .expect("KEY");
    assert!(server.is_closed());
    assert!(server.on_bytes(&k.hello_message, &mut rec).is_err());
    assert_eq!(server.decapsulations(), 0);
    assert!(rec.seen.is_empty());
}

// ------------------------------------------------------------------ HELLO at the relay

fn relay_on_hello(body: &[u8]) -> (Result<Vec<u8>, LinkClose>, u64, usize) {
    let w = wire();
    let k = kat();
    let mut server = k.server();
    let mut rec = Recorder::default();
    let r = server.on_bytes(&Indep(&w).message(body), &mut rec);
    (r, server.decapsulations(), rec.seen.len())
}

/// A HELLO whose msg byte is flipped is a stream message of the wrong kind or
/// length: L-03 (questions.md Q5), no decapsulation.
pub fn s1u4_l03_hello_msg_flipped() {
    let w = wire();
    let k = kat();
    let (at, _) = w.hello.span("msg");
    for bit in 0..8 {
        let (r, dec, seen) = relay_on_hello(&flip(&k.hello, at, bit));
        assert_eq!(r.err(), Some(LinkClose::L03), "msg bit {bit}");
        assert_eq!((dec, seen), (0, 0), "msg bit {bit}");
    }
}

/// L-05: version or suite not implemented; checked before decapsulating.
pub fn s1u4_l05_hello_version_or_suite_flipped() {
    let w = wire();
    let k = kat();
    for field in ["version", "suite"] {
        let (at, _) = w.hello.span(field);
        for bit in 0..8 {
            let (r, dec, seen) = relay_on_hello(&flip(&k.hello, at, bit));
            assert_eq!(r.err(), Some(LinkClose::L05), "{field} bit {bit}");
            assert_eq!((dec, seen), (0, 0), "{field} bit {bit}");
        }
    }
}

/// L-05, draft 5.2: "The relay checks relay_key_hash against its own key before
/// decapsulating": a pin that is not its own decapsulates nothing.
pub fn s1u4_l05_relay_decapsulates_nothing_for_another_pin() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (at, size) = w.hello.span("relay_key_hash");
    let mut hellos = Vec::new();
    for b in 0..size {
        hellos.push(flip(&k.hello, at + b, (b % 8) as u8));
    }
    let (other, other_ek) = other_relay();
    hellos.push(i.hello(&i.relay_key_hash(&other_ek), &k.epk_c, &k.ct_s));
    for (n, hello) in hellos.iter().enumerate() {
        let (r, dec, seen) = relay_on_hello(hello);
        assert_eq!(r.err(), Some(LinkClose::L05), "hello {n}");
        assert_eq!((dec, seen), (0, 0), "hello {n}");
    }
    // The other relay, given this relay's pin, decapsulates nothing either.
    let mut server = cairn_relay::LinkServer::new(std::sync::Arc::new(other), k.relay_entropy());
    let mut rec = Recorder::default();
    assert_eq!(
        server.on_bytes(&k.hello_message, &mut rec).err(),
        Some(LinkClose::L05)
    );
    assert_eq!(server.decapsulations(), 0);
}

/// A HELLO of the wrong length is L-03, an empty message L-03, a header over the
/// limit L-04 (closed without reading the body); no decapsulation.
pub fn s1u4_hello_wrong_length_or_over_the_limit() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let mut long = k.hello.clone();
    long.push(0);
    for (what, message) in [
        ("short", i.message(&k.hello[..k.hello.len() - 1])),
        ("long", i.message(&long)),
        ("empty", i.header(0)),
    ] {
        let mut server = k.server();
        let mut rec = Recorder::default();
        assert_eq!(
            server.on_bytes(&message, &mut rec).err(),
            Some(LinkClose::L03),
            "{what}"
        );
        assert_eq!(server.decapsulations(), 0, "{what}");
    }
    for len in [w.stream_max as u64 + 1, (1u64 << (8 * w.len_field)) - 1] {
        let mut server = k.server();
        let mut rec = Recorder::default();
        assert_eq!(
            server.on_bytes(&i.header(len), &mut rec).err(),
            Some(LinkClose::L04),
            "header {len} alone: L-04 at once, without waiting for the body"
        );
        assert_eq!(server.decapsulations(), 0);
    }
}

/// A record as the first message (no handshake yet) is L-03.
pub fn s1u4_record_before_hello_is_l03() {
    let k = kat();
    let mut server = k.server();
    let mut rec = Recorder::default();
    assert_eq!(
        server.on_bytes(&k.c2r[0].1, &mut rec).err(),
        Some(LinkClose::L03)
    );
    assert_eq!(server.decapsulations(), 0);
    assert!(rec.seen.is_empty());
}

/// Every field of HELLO with a bit flipped in transit, end to end: the link
/// fails, the client sends no request, the relay acts on nothing. Where the
/// relay can tell (msg, version, suite, relay_key_hash) it closes with its row;
/// where it cannot (epk_c, ct_s) it answers and the client refuses HELLO_R
/// (L-02).
pub fn s1u4_hello_any_field_flipped_in_transit_acts_on_nothing() {
    let w = wire();
    let k = kat();
    for field in w.hello.names() {
        let (at, size) = w.hello.span(&field);
        for (pos, bit) in positions(size) {
            let offset = w.len_field + at + pos;
            let pipe = Pipe::new(&w, k.server());
            pipe.0.borrow_mut().c2s_tamper = Some(Box::new(move |index, m| {
                Some(if index == 0 { flip(&m, offset, bit) } else { m })
            }));
            let mut stream = pipe.clone();
            let mut draw = k.script_draw();
            let r =
                SecureLink::open(&mut stream, Some(&k.pin), &k.relay_ek_arr(), &mut draw).map(drop);
            let what = format!("{field} byte {pos} bit {bit}");
            assert!(r.is_err(), "{what}: the link must fail");
            assert_eq!(
                pipe.c2s(),
                vec![k.hello_message.clone()],
                "{what}: HELLO only"
            );
            assert!(pipe.seen().is_empty(), "{what}: the relay acted on nothing");
            let want_close = match field.as_str() {
                "msg" => Some(LinkClose::L03),
                "version" | "suite" | "relay_key_hash" => Some(LinkClose::L05),
                _ => None,
            };
            if let Some(want) = want_close {
                assert_eq!(pipe.server_close(), Some(want), "{what}");
                assert_eq!(pipe.decapsulations(), 0, "{what}");
                assert_eq!(r.err(), Some(LinkError::Stream), "{what}");
            } else if pipe.server_close().is_none() {
                // The relay could not tell and answered (questions.md Q2: a
                // refused epk_c closes the relay instead, with any row).
                assert_eq!(r.err(), Some(LinkError::L02), "{what}");
                assert_ne!(pipe.s2c()[0], k.hello_r_message, "{what}");
            } else {
                assert_eq!(
                    field, "epk_c",
                    "{what}: only a refused epk_c closes the relay"
                );
                assert_eq!(r.err(), Some(LinkError::Stream), "{what}");
            }
        }
    }
}

// ------------------------------------------------------------------ HELLO_R at the client

fn client_on_hello_r(message: Vec<u8>) -> (Result<(), LinkError>, Vec<u8>) {
    let k = kat();
    let (r, view) = open_over(message, Some(&k.pin), &k.relay_ek_arr());
    (r, view.written())
}

/// L-02: `confirm_r` with any one byte changed; nothing but HELLO is sent.
pub fn s1u4_l02_hello_r_confirm_r_flipped() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (at, size) = w.hello_r.span("confirm_r");
    for b in 0..size {
        let (r, written) = client_on_hello_r(i.message(&flip(&k.hello_r, at + b, (b % 8) as u8)));
        assert_eq!(r.err(), Some(LinkError::L02), "confirm_r byte {b}");
        assert_eq!(written, k.hello_message, "confirm_r byte {b}");
    }
}

/// L-02: `ct_e` with a bit flipped.
pub fn s1u4_l02_hello_r_ct_e_flipped() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (at, size) = w.hello_r.span("ct_e");
    for (pos, bit) in positions(size) {
        let (r, written) = client_on_hello_r(i.message(&flip(&k.hello_r, at + pos, bit)));
        assert_eq!(r.err(), Some(LinkError::L02), "ct_e byte {pos}");
        assert_eq!(written, k.hello_message);
    }
}

/// HELLO_R malformed: msg flipped, wrong length, empty: L-02 (or L-03, the
/// stream-message row; questions.md Q1). Over the limit: L-04, without reading
/// the body.
pub fn s1u4_l02_hello_r_msg_flipped_or_wrong_length() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (at, _) = w.hello_r.span("msg");
    let mut long = k.hello_r.clone();
    long.push(0);
    let mut cases = vec![
        (
            "short".to_string(),
            i.message(&k.hello_r[..k.hello_r.len() - 1]),
        ),
        ("long".to_string(), i.message(&long)),
        ("empty".to_string(), i.header(0)),
    ];
    for bit in 0..8 {
        cases.push((
            format!("msg bit {bit}"),
            i.message(&flip(&k.hello_r, at, bit)),
        ));
    }
    for (what, message) in cases {
        let (r, written) = client_on_hello_r(message);
        assert!(
            matches!(r, Err(LinkError::L02) | Err(LinkError::L03)),
            "{what}: {r:?}"
        );
        assert_eq!(written, k.hello_message, "{what}");
    }
    let mut over = i.header(w.stream_max as u64 + 1);
    over.extend_from_slice(&k.hello_r);
    let (r, view) = open_over(over, Some(&k.pin), &k.relay_ek_arr());
    assert_eq!(r.err(), Some(LinkError::L04));
    assert_eq!(view.asked(), w.len_field, "closed without reading the body");
    assert_eq!(view.written(), k.hello_message);
}

/// L-02, the point of `confirm_r` (draft 5.2, note question C1): a far end
/// without the pinned key's seed cannot make HELLO_R. It encapsulates to
/// `epk_c` correctly but must guess `ss_s`; a HELLO_R of another handshake is
/// refused too.
pub fn s1u4_l02_relay_without_the_pinned_seed() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (other_dk, _) = xwing::keygen_derand(&SecretBytes::new(arr(&pattern(0xD6, 32)))).unwrap();
    let wrong_ss_s = xwing::decaps(&other_dk, &arr(&k.ct_s));
    for (what, ss_s) in [
        (
            "decapsulated with another seed",
            wrong_ss_s.expose().to_vec(),
        ),
        ("zeros", vec![0u8; 32]),
        ("ss_e", k.ss_e.to_vec()),
    ] {
        let forged = i.hello_r_for(&k.hello, &k.relay_ek, &ss_s, &k.ct_e, &k.ss_e);
        let (r, written) = client_on_hello_r(i.message(&forged));
        assert_eq!(r.err(), Some(LinkError::L02), "{what}");
        assert_eq!(written, k.hello_message, "{what}");
    }
    // The honest forge with the right ss_s is the vector (the premise holds).
    assert_eq!(
        i.message(&i.hello_r_for(&k.hello, &k.relay_ek, &k.ss_s, &k.ct_e, &k.ss_e)),
        k.hello_r_message
    );
    // The vector HELLO_R answering a HELLO made from other draws.
    let mut s = ScriptStream::new(k.hello_r_message.clone());
    let view = s.clone();
    let mut draw = ScriptDraw::new(vec![k.draws[0], k.draws[2], k.draws[1]]);
    let r = SecureLink::open(&mut s, Some(&k.pin), &k.relay_ek_arr(), &mut draw).map(drop);
    assert_eq!(r.err(), Some(LinkError::L02));
    assert_eq!(view.written().len(), k.hello_message.len(), "HELLO only");
}

/// No request before `confirm_r` is verified: a client whose HELLO_R fails, or
/// whose stream ends inside HELLO_R, has written HELLO and nothing else; over a
/// real relay the first record arrives after HELLO_R was produced.
pub fn s1u4_no_request_before_confirm_r_is_verified() {
    let w = wire();
    let i = Indep(&w);
    let k = kat();
    let (at, _) = w.hello_r.span("confirm_r");
    let (r, written) = client_on_hello_r(i.message(&flip(&k.hello_r, at, 0)));
    assert_eq!(r.err(), Some(LinkError::L02));
    assert_eq!(written, k.hello_message);
    let cut = k.hello_r_message[..k.hello_r_message.len() - 1].to_vec();
    let (r, written) = client_on_hello_r(cut);
    assert_eq!(r.err(), Some(LinkError::Stream));
    assert_eq!(written, k.hello_message);
    // Over the relay: HELLO, HELLO_R, then the request.
    let pipe = Pipe::new(&w, k.server());
    let mut stream = pipe.clone();
    let mut draw = k.script_draw();
    let mut link =
        SecureLink::open(&mut stream, Some(&k.pin), &k.relay_ek_arr(), &mut draw).expect("open");
    assert_eq!(pipe.c2s().len(), 1, "open sends HELLO only");
    assert_eq!(pipe.s2c(), vec![k.hello_r_message.clone()]);
    link.request(&k.c2r[0].0).expect("request");
    assert_eq!(pipe.c2s()[1], k.c2r[0].1);
    assert_eq!(pipe.seen(), vec![k.c2r[0].0.clone()]);
}

/// Every field of HELLO_R with a bit flipped in transit, end to end: the client
/// closes (L-02; the msg byte L-02 or L-03, questions.md Q1) and sends no
/// request; the relay acts on nothing.
pub fn s1u4_hello_r_any_field_flipped_in_transit_acts_on_nothing() {
    let w = wire();
    let k = kat();
    for field in w.hello_r.names() {
        let (at, size) = w.hello_r.span(&field);
        for (pos, bit) in positions(size) {
            let offset = w.len_field + at + pos;
            let pipe = Pipe::new(&w, k.server());
            pipe.0.borrow_mut().s2c_tamper = Some(Box::new(move |index, m| {
                Some(if index == 0 { flip(&m, offset, bit) } else { m })
            }));
            let mut stream = pipe.clone();
            let mut draw = k.script_draw();
            let r =
                SecureLink::open(&mut stream, Some(&k.pin), &k.relay_ek_arr(), &mut draw).map(drop);
            let what = format!("{field} byte {pos} bit {bit}");
            if field == "msg" {
                assert!(
                    matches!(r, Err(LinkError::L02) | Err(LinkError::L03)),
                    "{what}: {r:?}"
                );
            } else {
                assert_eq!(r.err(), Some(LinkError::L02), "{what}");
            }
            assert_eq!(pipe.c2s().len(), 1, "{what}: HELLO only");
            assert!(pipe.seen().is_empty(), "{what}");
        }
    }
}
