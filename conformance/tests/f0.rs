#![forbid(unsafe_code)]
//! The F0 units (foundation) of the Phase 1 rebuild plan of 2026-11-21,
//! Section 4.1, plus `f0-next-block-drop-is-consumed` (Stage C B2) and the
//! six units of the Stage E review of PR #28 (2026-11-23): 47 units in six
//! groups. Each test is a one-line wrapper so `--exact <name>`
//! selects it (`conformance/README.md`); the bodies are in `f0/*.rs`. Not in `make verify`: the units are red until F0 Stage D.
//!
//! Parked for the owner (see `stages/02_build/loop/f0/progress.md`): the
//! heap-scan test `f0_staged_path_leaves_no_secret` belongs in the protected
//! `tests/m2_heap_scan.rs`; its body is in progress.md.

#[path = "f0/codec.rs"]
mod codec;
#[path = "f0/commit.rs"]
mod commit;
#[path = "f0/halt.rs"]
mod halt;
#[path = "f0/pins.rs"]
mod pins;
#[path = "f0/resync.rs"]
mod resync;
#[path = "f0/scan.rs"]
mod scan;
#[path = "f0/state.rs"]
mod state;
#[path = "f0/support.rs"]
mod support;

#[test]
fn f0_hot_v2_round_trip() {
    codec::f0_hot_v2_round_trip()
}

#[test]
fn f0_cold_v3_round_trip() {
    codec::f0_cold_v3_round_trip()
}

#[test]
fn f0_cold_v2_record_is_s02() {
    codec::f0_cold_v2_record_is_s02()
}

#[test]
fn f0_hot_v2_strict() {
    codec::f0_hot_v2_strict()
}

#[test]
fn f0_cold_v3_strict() {
    codec::f0_cold_v3_strict()
}

#[test]
fn f0_cross_record_checks() {
    codec::f0_cross_record_checks()
}

#[test]
fn f0_v1_record_is_s02() {
    codec::f0_v1_record_is_s02()
}

#[test]
fn f0_hot_prefix_is_m2_layout() {
    codec::f0_hot_prefix_is_m2_layout()
}

#[test]
fn f0_hot_bound_fullest() {
    codec::f0_hot_bound_fullest()
}

#[test]
fn f0_cold_bound_fullest() {
    codec::f0_cold_bound_fullest()
}

#[test]
fn f0_cold_written_only_on_change() {
    codec::f0_cold_written_only_on_change()
}

#[test]
fn f0_establish_full_writes_every_section() {
    codec::f0_establish_full_writes_every_section()
}

#[test]
fn f0_b_init_not_stored() {
    codec::f0_b_init_not_stored()
}

#[test]
fn f0_load_round_trip() {
    codec::f0_load_round_trip()
}

#[test]
fn f0_load_out_of_service_session_is_refused_alone() {
    codec::f0_load_out_of_service_session_is_refused_alone()
}

#[test]
fn f0_decode_state_never_panics() {
    codec::f0_decode_state_never_panics()
}

#[test]
fn f0_no_release_before_commit_send() {
    commit::f0_no_release_before_commit_send()
}

#[test]
fn f0_no_release_before_commit_receive() {
    commit::f0_no_release_before_commit_receive()
}

#[test]
fn f0_ram_equals_store_after_failed_commit() {
    commit::f0_ram_equals_store_after_failed_commit()
}

#[test]
fn f0_read_error_during_commit_is_failed_commit() {
    commit::f0_read_error_during_commit_is_failed_commit()
}

#[test]
fn f0_audit_events_only_after_commit() {
    commit::f0_audit_events_only_after_commit()
}

#[test]
fn f0_power_loss_at_every_mutation() {
    commit::f0_power_loss_at_every_mutation()
}

#[test]
fn f0_legacy_adapters_equivalent() {
    commit::f0_legacy_adapters_equivalent()
}

#[test]
fn f0_epoch0_send_body_limit() {
    commit::f0_epoch0_send_body_limit()
}

#[test]
fn m2_receiver_accepts_data_body_to_frame_limit() {
    commit::m2_receiver_accepts_data_body_to_frame_limit()
}

#[test]
fn f0_next_block_drop_is_consumed() {
    commit::f0_next_block_drop_is_consumed()
}

#[test]
fn f0_halt_by_frame_stored_in_consuming_commit() {
    halt::f0_halt_by_frame_stored_in_consuming_commit()
}

#[test]
fn f0_halt_survives_reboot() {
    halt::f0_halt_survives_reboot()
}

#[test]
fn f0_halt_without_frame_committed_first() {
    halt::f0_halt_without_frame_committed_first()
}

#[test]
fn f0_halting_commit_failure_is_ram_halt() {
    halt::f0_halting_commit_failure_is_ram_halt()
}

#[test]
fn f0_halted_session_contributes_no_tags() {
    halt::f0_halted_session_contributes_no_tags()
}

#[test]
fn f0_lost_session_contributes_no_tags() {
    halt::f0_lost_session_contributes_no_tags()
}

#[test]
fn f0_halted_session_sends_and_accepts_nothing() {
    halt::f0_halted_session_sends_and_accepts_nothing()
}

#[test]
fn f0_pin_epoch_keys() {
    pins::f0_pin_epoch_keys()
}

#[test]
fn f0_pin_step() {
    pins::f0_pin_step()
}

#[test]
fn f0_pin_three_steps() {
    pins::f0_pin_three_steps()
}

#[test]
fn f0_pin_resync_entry() {
    pins::f0_pin_resync_entry()
}

#[test]
fn f0_pin_authenticator() {
    pins::f0_pin_authenticator()
}

#[test]
fn f0_pin_kdf_ok() {
    pins::f0_pin_kdf_ok()
}

#[test]
fn f0_store_touched_only_in_commit_and_node() {
    scan::f0_store_touched_only_in_commit_and_node()
}

#[test]
fn f0_machines_are_pure() {
    scan::f0_machines_are_pure()
}

#[test]
fn f0_halted_never_cleared() {
    scan::f0_halted_never_cleared()
}

#[test]
fn f0_cold_braid_parity() {
    codec::f0_cold_braid_parity()
}

#[test]
fn f0_refused_commit_is_store_error() {
    commit::f0_refused_commit_is_store_error()
}

// `f0_full_session_chunk_ack_not_implemented` is retired (M5-WIRE, lead's
// ruling of 2026-11-30: the session now processes CHUNK and ACK). Named
// replacements: `crates/cairn-core/tests/node_refusals.rs`
// `malformed_chunk_and_ack_frames_deliver_nothing` and
// `crates/cairn-core/tests/m5_wire.rs` `w2_malformed_chunks_and_acks_deliver_nothing`.

#[test]
fn f0_halt_hook_commit_failure_is_ram_halt() {
    halt::f0_halt_hook_commit_failure_is_ram_halt()
}

#[test]
fn f0_resync_entry_never_seals_two_plaintexts() {
    resync::f0_resync_entry_never_seals_two_plaintexts()
}

#[test]
fn f0_failed_resync_commit_is_never_retransmitted() {
    resync::f0_failed_resync_commit_is_never_retransmitted()
}
