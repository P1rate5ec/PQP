//! S1-U4 heap scans of the link (plan S1-U4; draft internet-slice 5.2, 5.4).
//! A module of `conformance/tests/m2_heap_scan.rs`, the one conformance file
//! allowed its scanning allocator; this file is safe code and is hashed in
//! `stages/02_build/loop/s1-u4/oracle.sha256`. AI-written by the oracle
//! session, no human review.

use super::link_support::{contains, default_reply, flip, kat, wire, Kat, Pipe};
use super::{freed_blocks_holding, NEEDLE_LEN, SCAN_LOCK};
use cairn_mailbox::{LinkError, SecureLink};

/// The first 16 bytes of every handshake secret of the vector handshake, on
/// both sides, and of the two session keys (dropped with the link).
fn needles(k: &Kat) -> Vec<(&'static str, [u8; NEEDLE_LEN])> {
    let n = |b: &[u8]| -> [u8; NEEDLE_LEN] { b[..NEEDLE_LEN].try_into().unwrap() };
    vec![
        ("esk_c, the seed of epk_c (draw 1)", n(&k.esk_c)),
        ("ct_s randomness, draw 2", n(&k.draws[1])),
        ("ct_s randomness, draw 3", n(&k.draws[2])),
        ("ss_s", n(&k.ss_s)),
        ("ss_e", n(&k.ss_e)),
        ("K_link", n(&k.k_link)),
        ("k_conf", n(&k.k_conf)),
        ("k_c2r", n(&k.k_c2r)),
        ("k_r2c", n(&k.k_r2c)),
        ("ct_e randomness, first half", n(&k.ct_e_rand[..32])),
        ("ct_e randomness, second half", n(&k.ct_e_rand[32..])),
    ]
}

/// The vector handshake between a real client and a real relay, two
/// requests, then both ends dropped. With `bad_confirm` the relay's
/// HELLO_R reaches the client with `confirm_r` flipped: L-02 (the client
/// derived every secret first, so it must erase them on the error path too).
fn scenario(k: &Kat, bad_confirm: bool) {
    let w = wire();
    let pipe = Pipe::new(&w, k.server());
    if bad_confirm {
        let (at, _) = w.hello_r.span("confirm_r");
        let offset = w.len_field + at;
        pipe.0.borrow_mut().s2c_tamper = Some(Box::new(move |index, m| {
            Some(if index == 0 { flip(&m, offset, 0) } else { m })
        }));
    }
    let mut stream = pipe.clone();
    let mut draw = k.script_draw();
    match SecureLink::open(&mut stream, Some(&k.pin), &k.relay_ek_arr(), &mut draw) {
        Ok(mut link) => {
            assert!(!bad_confirm, "a flipped confirm_r was accepted");
            link.request(&k.c2r[0].0).expect("request 0");
            link.request(&k.c2r[1].0).expect("request 1");
            drop(link);
        }
        Err(e) => assert!(bad_confirm && e == LinkError::L02, "open failed: {e:?}"),
    }
    assert_eq!(pipe.c2s()[0], k.hello_message, "premise: the vector HELLO");
    assert_eq!(
        pipe.s2c()[0],
        k.hello_r_message,
        "premise: the vector HELLO_R"
    );
    if !bad_confirm {
        assert_eq!(pipe.c2s()[1], k.c2r[0].1, "premise: the vector record");
    }
    drop(draw);
    drop(stream);
    drop(pipe);
}

fn scan(bad_confirm: bool) {
    let k = kat();
    scenario(&k, bad_confirm);
    // Premise: no needle occurs in a public input of the scenario, so a hit
    // is a secret and never a plaintext that happens to hold the same bytes.
    let mut public = vec![k.hello_message.clone(), k.hello_r_message.clone()];
    for (plain, message) in k.c2r.iter().chain(k.r2c.iter()) {
        public.push(plain.clone());
        public.push(message.clone());
        public.push(default_reply(plain));
    }
    for (name, needle) in needles(&k) {
        for bytes in &public {
            assert!(
                !contains(bytes, &needle),
                "premise: {name} occurs in a public input"
            );
        }
    }
    let mut found = Vec::new();
    for (name, needle) in needles(&k) {
        let ((), sizes) = freed_blocks_holding(&needle, || scenario(&k, bad_confirm));
        if !sizes.is_empty() {
            found.push((name, sizes));
        }
    }
    assert!(
        found.is_empty(),
        "freed heap blocks holding a link secret (name, block sizes): {found:?}"
    );
}

/// No heap block freed during a link's handshake, its use, or the drop of
/// either end holds a handshake secret or a session key.
#[test]
fn s1u4_link_handshake_leaves_no_secret_in_a_freed_block() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scan(false);
}

/// The same when the client refuses HELLO_R (L-02) after deriving them.
#[test]
fn s1u4_link_failed_handshake_leaves_no_secret_in_a_freed_block() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scan(true);
}

/// Positive control: with each secret also left in a block that is freed
/// unwiped, the scan finds it.
#[test]
fn s1u4_link_scan_finds_a_leaked_secret() {
    let _serial = SCAN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let k = kat();
    scenario(&k, false);
    for (name, needle) in needles(&k) {
        let ((), sizes) = freed_blocks_holding(&needle, || {
            scenario(&k, false);
            drop(std::hint::black_box(needle.to_vec()));
        });
        assert!(!sizes.is_empty(), "{name}: the planted copy was not found");
    }
}
