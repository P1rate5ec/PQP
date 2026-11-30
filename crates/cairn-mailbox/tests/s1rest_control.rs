//! S1-REST: the mailbox control message, DESCRIPTOR and NONE (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` sections 2.1, 2.2, 2.4).
//! AI-written, no human review. Experimental.
#![forbid(unsafe_code)]

use cairn_mailbox::control::{
    encode, parse, state_digest, Addr, ControlError, ControlMessage, Descriptor, MailboxState,
};
use cairn_primitives::SecretBytes;

fn descriptor(addr: Addr) -> Descriptor {
    Descriptor {
        not_after: 1_000_000,
        suite: 0x01,
        cell_len: 212,
        relay_key_hash: [0x11; 32],
        send_id: [0x22; 16],
        queue_secret: SecretBytes::new([0x33; 32]),
        addr,
    }
}

fn message(state: MailboxState) -> ControlMessage {
    ControlMessage {
        wants_ack: true,
        generation: 7,
        ack_generation: 3,
        ack_digest: [0x44; 8],
        state,
    }
}

#[test]
fn the_lengths_are_the_drafts_totals() {
    // Draft 2.1: NONE 19; DESCRIPTOR 113 (IPv4), 125 (IPv6), 110 + n (name).
    assert_eq!(encode(&message(MailboxState::None)).len(), 19);
    let v4 = message(MailboxState::Descriptor(descriptor(Addr::V4(
        [127, 0, 0, 1],
        9000,
    ))));
    assert_eq!(encode(&v4).len(), 113);
    let v6 = message(MailboxState::Descriptor(descriptor(Addr::V6(
        [1; 16], 9000,
    ))));
    assert_eq!(encode(&v6).len(), 125);
    let name = message(MailboxState::Descriptor(descriptor(Addr::Name(
        b"relay.example".to_vec(),
        443,
    ))));
    assert_eq!(encode(&name).len(), 110 + 13);
}

#[test]
fn the_header_and_fields_are_in_the_drafts_order() {
    let bytes = encode(&message(MailboxState::Descriptor(descriptor(Addr::V4(
        [10, 0, 0, 2],
        0x1234,
    )))));
    assert_eq!(bytes[0], 0x01, "version");
    assert_eq!(bytes[1], 0x01, "kind DESCRIPTOR");
    assert_eq!(bytes[2], 0x01, "flags: wants_ack");
    assert_eq!(&bytes[3..7], &7u32.to_be_bytes(), "generation");
    assert_eq!(&bytes[7..11], &3u32.to_be_bytes(), "ack_generation");
    assert_eq!(&bytes[11..19], &[0x44; 8], "ack_digest");
    assert_eq!(&bytes[19..23], &1_000_000u32.to_be_bytes(), "not_after");
    assert_eq!(bytes[23], 0x01, "suite");
    assert_eq!(&bytes[24..26], &212u16.to_be_bytes(), "cell_len");
    assert_eq!(&bytes[26..58], &[0x11; 32], "relay_key_hash");
    assert_eq!(&bytes[58..74], &[0x22; 16], "send_id");
    assert_eq!(&bytes[74..106], &[0x33; 32], "queue_secret");
    assert_eq!(bytes[106], 0x01, "addr_kind IPv4");
    assert_eq!(&bytes[107..113], &[10, 0, 0, 2, 0x12, 0x34], "addr");
    let none = encode(&message(MailboxState::None));
    assert_eq!(&none[..2], &[0x01, 0x02]);
}

#[test]
fn every_valid_message_round_trips() {
    for addr in [
        Addr::V4([1, 2, 3, 4], 1),
        Addr::V6([9; 16], 65535),
        Addr::Name(b"a-b.c9".to_vec(), 80),
    ] {
        let m = message(MailboxState::Descriptor(descriptor(addr)));
        let bytes = encode(&m);
        let back = parse(&bytes).unwrap();
        assert_eq!(encode(&back), bytes);
        assert!(back.state.same_fields(&m.state));
    }
    let none = message(MailboxState::None);
    assert_eq!(encode(&parse(&encode(&none)).unwrap()), encode(&none));
}

fn d01(bytes: &[u8]) {
    assert_eq!(parse(bytes).err(), Some(ControlError::D01), "{bytes:?}");
}

#[test]
fn the_checks_give_the_drafts_rows_in_order() {
    let good = encode(&message(MailboxState::Descriptor(descriptor(Addr::V4(
        [1, 2, 3, 4],
        5,
    )))));
    // 1. empty.
    d01(&[]);
    // 2. version, whatever the length.
    assert_eq!(parse(&[0x02]).err(), Some(ControlError::D02));
    let mut bad_version = good.clone();
    bad_version[0] = 0x02;
    assert_eq!(parse(&bad_version).err(), Some(ControlError::D02));
    // 3. shorter than 2.
    d01(&[0x01]);
    // 4. kind.
    let mut bad_kind = good.clone();
    bad_kind[1] = 0x03;
    d01(&bad_kind);
    // 5. length, and an unknown addr_kind.
    d01(&good[..good.len() - 1]);
    let mut long = good.clone();
    long.push(0);
    d01(&long);
    let mut bad_addr_kind = good.clone();
    bad_addr_kind[106] = 0x04;
    d01(&bad_addr_kind);
    // 6. a flag bit 1 to 7.
    let mut flag = good.clone();
    flag[2] = 0x02;
    d01(&flag);
    // 7. generation 0; ack_generation 0 with a non-zero digest.
    let mut gen0 = good.clone();
    gen0[3..7].copy_from_slice(&[0; 4]);
    d01(&gen0);
    let mut ack0 = good.clone();
    ack0[7..11].copy_from_slice(&[0; 4]);
    d01(&ack0);
    ack0[11..19].copy_from_slice(&[0; 8]);
    assert!(parse(&ack0).is_ok(), "ack 0 with a zero digest is valid");
    // 8. suite (D-02, before the other checks of step 8), not_after 0,
    // cell_len below 212, port 0.
    let mut suite = good.clone();
    suite[23] = 0x02;
    assert_eq!(parse(&suite).err(), Some(ControlError::D02));
    suite[19..23].copy_from_slice(&[0; 4]);
    assert_eq!(parse(&suite).err(), Some(ControlError::D02), "suite first");
    let mut not_after = good.clone();
    not_after[19..23].copy_from_slice(&[0; 4]);
    d01(&not_after);
    let mut cell_len = good.clone();
    cell_len[24..26].copy_from_slice(&211u16.to_be_bytes());
    d01(&cell_len);
    let mut port = good.clone();
    port[111..113].copy_from_slice(&[0, 0]);
    d01(&port);
    // A flag bit on NONE too.
    let mut none = encode(&message(MailboxState::None));
    none[2] = 0x80;
    d01(&none);
}

#[test]
fn a_bad_name_is_d01() {
    for name in [
        &b""[..],
        b"Relay.example",
        b"relay..example",
        b".relay",
        b"relay.",
        b"-relay.example",
        b"relay-.example",
        b"relay_example",
    ] {
        let mut m = encode(&message(MailboxState::Descriptor(descriptor(Addr::V4(
            [1, 2, 3, 4],
            5,
        )))));
        // Rebuild the addr part by hand so that a bad name can be encoded.
        m.truncate(106);
        m.push(0x03);
        m.push(name.len() as u8);
        m.extend_from_slice(name);
        m.extend_from_slice(&443u16.to_be_bytes());
        d01(&m);
    }
    let long_label = vec![b'a'; 64];
    let mut d = encode(&message(MailboxState::Descriptor(descriptor(Addr::V4(
        [1, 2, 3, 4],
        5,
    )))));
    d.truncate(106);
    d.push(0x03);
    d.push(64);
    d.extend_from_slice(&long_label);
    d.extend_from_slice(&443u16.to_be_bytes());
    d01(&d);
    let ok_label = vec![b'a'; 63];
    let ok = message(MailboxState::Descriptor(descriptor(Addr::Name(
        ok_label, 1,
    ))));
    assert!(parse(&encode(&ok)).is_ok());
}

#[test]
fn the_digest_covers_the_state_not_the_acknowledgement() {
    let a = message(MailboxState::Descriptor(descriptor(Addr::V4(
        [1, 2, 3, 4],
        5,
    ))));
    let mut b = message(MailboxState::Descriptor(descriptor(Addr::V4(
        [1, 2, 3, 4],
        5,
    ))));
    b.wants_ack = false;
    b.ack_generation = 99;
    b.ack_digest = [0; 8];
    assert_eq!(state_digest(7, &a.state), state_digest(7, &b.state));
    // The generation and every field are covered.
    assert_ne!(state_digest(7, &a.state), state_digest(8, &a.state));
    let mut other = descriptor(Addr::V4([1, 2, 3, 4], 5));
    other.queue_secret = SecretBytes::new([0x34; 32]);
    assert_ne!(
        state_digest(7, &a.state),
        state_digest(7, &MailboxState::Descriptor(other))
    );
    assert_ne!(
        state_digest(7, &a.state),
        state_digest(7, &MailboxState::None)
    );
    assert!(!a.state.same_fields(&MailboxState::None));
}
