#![forbid(unsafe_code)]
//! The S1-U4 units: the link of draft `docs/spec-drafts/v0.4/internet-slice.md`
//! section 5 (plan unit S1-U4, `docs/superpowers/plans/2026-11-28-stage1-internet-slice.md`).
//! AI-written by the oracle session, which does not implement; no human review.
//!
//! Each test is a one-line wrapper so `--exact <name>` selects it
//! (`conformance/README.md`); the bodies are in `s1u4/kat_units.rs` (known answers,
//! the narrow draw, the end-to-end path), `s1u4/handshake_units.rs` (the pin, KEY,
//! HELLO, HELLO_R) and `s1u4/record_units.rs` (records, the limits), the fixtures
//! in `s1u4/support.rs`, and the API target as signatures in `s1u4/api.rs`. Not in
//! `make verify`. Every size, code, label and limit is read from the draft or v0.3
//! through `cairn_conformance::spec`; the known answers are in
//! `crates/cairn-relay/tests/vectors/link_vectors.txt`. The heap scans of the
//! handshake secrets are in `m2_heap_scan.rs` (the one file allowed its allocator).
//! Open points of the draft: `stages/02_build/loop/s1-u4/questions.md`.

#[path = "s1u4/api.rs"]
#[allow(dead_code)]
mod api;
#[path = "s1u4/handshake_units.rs"]
mod handshake_units;
#[path = "s1u4/kat_units.rs"]
mod kat_units;
#[path = "s1u4/record_units.rs"]
mod record_units;
#[path = "s1u4/support.rs"]
mod support;

/// Not a unit: writes `xwing_parts.txt` (the X-Wing parts of the link vectors,
/// from the crate under test) to the path in `CAIRN_XWING_PARTS_OUT`.
#[test]
#[ignore = "vector generator, run by hand (see the vectors' SOURCE.md)"]
fn s1u4_generate_xwing_parts() {
    kat_units::s1u4_generate_xwing_parts()
}

#[test]
fn s1u4_kat_relay_key_and_pin() {
    kat_units::s1u4_kat_relay_key_and_pin()
}

#[test]
fn s1u4_kat_key_request_and_key() {
    kat_units::s1u4_kat_key_request_and_key()
}

#[test]
fn s1u4_kat_client_hello_and_records() {
    kat_units::s1u4_kat_client_hello_and_records()
}

#[test]
fn s1u4_kat_relay_hello_r_and_records() {
    kat_units::s1u4_kat_relay_hello_r_and_records()
}

#[test]
fn s1u4_kat_relay_accepts_input_split_anywhere() {
    kat_units::s1u4_kat_relay_accepts_input_split_anywhere()
}

#[test]
fn s1u4_client_draws_three_times_and_a_refused_draw_sends_nothing() {
    kat_units::s1u4_client_draws_three_times_and_a_refused_draw_sends_nothing()
}

#[test]
fn s1u4_end_to_end_queue_over_the_link_hides_capabilities() {
    kat_units::s1u4_end_to_end_queue_over_the_link_hides_capabilities()
}

#[test]
fn s1u4_l01_key_that_does_not_hash_to_the_pin() {
    handshake_units::s1u4_l01_key_that_does_not_hash_to_the_pin()
}

#[test]
fn s1u4_l01_substituted_relay_ek() {
    handshake_units::s1u4_l01_substituted_relay_ek()
}

#[test]
fn s1u4_l01_encapsulate_refuses_the_pinned_key() {
    handshake_units::s1u4_l01_encapsulate_refuses_the_pinned_key()
}

#[test]
fn s1u4_key_malformed_or_other_suite() {
    handshake_units::s1u4_key_malformed_or_other_suite()
}

#[test]
fn s1u4_open_refuses_a_cached_key_that_does_not_hash_to_the_pin() {
    handshake_units::s1u4_open_refuses_a_cached_key_that_does_not_hash_to_the_pin()
}

#[test]
fn s1u4_q11_no_pin_sends_nothing() {
    handshake_units::s1u4_q11_no_pin_sends_nothing()
}

#[test]
fn s1u4_relay_closes_the_key_stream_after_key() {
    handshake_units::s1u4_relay_closes_the_key_stream_after_key()
}

#[test]
fn s1u4_l03_hello_msg_flipped() {
    handshake_units::s1u4_l03_hello_msg_flipped()
}

#[test]
fn s1u4_l05_hello_version_or_suite_flipped() {
    handshake_units::s1u4_l05_hello_version_or_suite_flipped()
}

#[test]
fn s1u4_l05_relay_decapsulates_nothing_for_another_pin() {
    handshake_units::s1u4_l05_relay_decapsulates_nothing_for_another_pin()
}

#[test]
fn s1u4_hello_wrong_length_or_over_the_limit() {
    handshake_units::s1u4_hello_wrong_length_or_over_the_limit()
}

#[test]
fn s1u4_record_before_hello_is_l03() {
    handshake_units::s1u4_record_before_hello_is_l03()
}

#[test]
fn s1u4_hello_any_field_flipped_in_transit_acts_on_nothing() {
    handshake_units::s1u4_hello_any_field_flipped_in_transit_acts_on_nothing()
}

#[test]
fn s1u4_l02_hello_r_confirm_r_flipped() {
    handshake_units::s1u4_l02_hello_r_confirm_r_flipped()
}

#[test]
fn s1u4_l02_hello_r_ct_e_flipped() {
    handshake_units::s1u4_l02_hello_r_ct_e_flipped()
}

#[test]
fn s1u4_l02_hello_r_msg_flipped_or_wrong_length() {
    handshake_units::s1u4_l02_hello_r_msg_flipped_or_wrong_length()
}

#[test]
fn s1u4_l02_relay_without_the_pinned_seed() {
    handshake_units::s1u4_l02_relay_without_the_pinned_seed()
}

#[test]
fn s1u4_no_request_before_confirm_r_is_verified() {
    handshake_units::s1u4_no_request_before_confirm_r_is_verified()
}

#[test]
fn s1u4_hello_r_any_field_flipped_in_transit_acts_on_nothing() {
    handshake_units::s1u4_hello_r_any_field_flipped_in_transit_acts_on_nothing()
}

#[test]
fn s1u4_relay_l03_reordered_record() {
    record_units::s1u4_relay_l03_reordered_record()
}

#[test]
fn s1u4_relay_l03_dropped_record() {
    record_units::s1u4_relay_l03_dropped_record()
}

#[test]
fn s1u4_relay_l03_replayed_record() {
    record_units::s1u4_relay_l03_replayed_record()
}

#[test]
fn s1u4_relay_l03_truncated_record() {
    record_units::s1u4_relay_l03_truncated_record()
}

#[test]
fn s1u4_relay_l03_flipped_record_and_wrong_kind() {
    record_units::s1u4_relay_l03_flipped_record_and_wrong_kind()
}

#[test]
fn s1u4_relay_l04_oversize_without_reading() {
    record_units::s1u4_relay_l04_oversize_without_reading()
}

#[test]
fn s1u4_client_l03_reordered_record() {
    record_units::s1u4_client_l03_reordered_record()
}

#[test]
fn s1u4_client_l03_dropped_record() {
    record_units::s1u4_client_l03_dropped_record()
}

#[test]
fn s1u4_client_l03_replayed_record() {
    record_units::s1u4_client_l03_replayed_record()
}

#[test]
fn s1u4_client_l03_truncated_record() {
    record_units::s1u4_client_l03_truncated_record()
}

#[test]
fn s1u4_client_l03_flipped_record_and_wrong_kind() {
    record_units::s1u4_client_l03_flipped_record_and_wrong_kind()
}

#[test]
fn s1u4_client_l04_oversize_without_reading() {
    record_units::s1u4_client_l04_oversize_without_reading()
}

#[test]
fn s1u4_stream_limit_is_inclusive() {
    record_units::s1u4_stream_limit_is_inclusive()
}

#[test]
fn s1u4_client_sends_no_record_over_the_limit() {
    record_units::s1u4_client_sends_no_record_over_the_limit()
}

#[test]
fn s1u4_relay_sends_no_record_over_the_limit() {
    record_units::s1u4_relay_sends_no_record_over_the_limit()
}

#[test]
fn s1u4_client_closes_before_the_counter_limit() {
    record_units::s1u4_client_closes_before_the_counter_limit()
}

#[test]
fn s1u4_relay_closes_before_the_counter_limit() {
    record_units::s1u4_relay_closes_before_the_counter_limit()
}

#[test]
fn s1u4_counter_hook_never_moves_back() {
    record_units::s1u4_counter_hook_never_moves_back()
}
