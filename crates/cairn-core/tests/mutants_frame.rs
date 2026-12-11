//! Tests that kill the mutants `make mutants GROUP=frame` found surviving in
//! frame open and plaintext parse (unit "B", 2026-12-11). AI-written, no human
//! review. Type codes and M-06 lengths are copied from
//! `docs/spec/cairn-wire-v0.3.md` (SHA-256
//! `24c5da1cfc63bf0143a427385de54cbe8d01ad7e75f95f7a19009cc9de11a894`): the
//! §7.1 type table and the M-06 row of §13.

use cairn_core::{FailureId, FrameType, Plain};

#[test]
fn mut_frame_every_type_code_of_the_table_parses() {
    // frame.rs:50 (delete arm 0x03).
    let table = [
        (0x01u8, FrameType::Data),
        (0x02, FrameType::DataRk),
        (0x03, FrameType::Chunk),
        (0x04, FrameType::Ack),
        (0x05, FrameType::Resync),
    ];
    for (code, ty) in table {
        assert_eq!(FrameType::from_code(code), Some(ty));
        assert_eq!(ty.code(), code);
    }
    assert_eq!(FrameType::from_code(0x00), None);
    assert_eq!(FrameType::from_code(0x06), None);
}

#[test]
fn mut_frame_data_rk_of_33_bytes_has_an_empty_body() {
    // frame.rs:286 (`<` to `<=`): "user body, 0 bytes or more".
    let mut b = [0x11u8; 33];
    b[32] = 0;
    match &Plain::parse(FrameType::DataRk, &b) {
        Ok(Plain::DataRk { absorb, body, .. }) => {
            assert!(!*absorb);
            assert!(body.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        Plain::parse(FrameType::DataRk, &b[..32]),
        Err(FailureId::M06)
    );
}

#[test]
fn mut_frame_chunk_shorter_than_38_is_m06() {
    // frame.rs:298 (`<` to `==`, `>`, `<=`).
    let b = [0x22u8; 40];
    assert_eq!(
        Plain::parse(FrameType::Chunk, &b[..37]),
        Err(FailureId::M06)
    );
    assert_eq!(
        Plain::parse(FrameType::Chunk, &b[..10]),
        Err(FailureId::M06)
    );
    for n in [38, 40] {
        match &Plain::parse(FrameType::Chunk, &b[..n]) {
            Ok(Plain::Chunk { chunk }) => assert_eq!(chunk.len(), n),
            other => panic!("{n}: {other:?}"),
        }
    }
}

#[test]
fn mut_frame_resync_flag_is_0_or_1() {
    // frame.rs:314 (second `!=` to `==`).
    let mut b = [0u8; 17];
    b[16] = 1;
    match Plain::parse(FrameType::Resync, &b) {
        Ok(Plain::Resync(f)) => assert!(f.capped),
        other => panic!("{other:?}"),
    }
    b[16] = 2;
    assert_eq!(Plain::parse(FrameType::Resync, &b), Err(FailureId::M06));
}
