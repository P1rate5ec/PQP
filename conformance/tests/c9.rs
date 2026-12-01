#![forbid(unsafe_code)]
//! The C9 units: the persistent outbox of plan unit U6 (`cairn-delivery`),
//! designed in `stages/00_design/output/u6_outbox_design.md` and proposed as
//! ruling R7-C9 there. The outbox is the holder of ruling R7-37: it keeps a
//! message on its own flash region, commits it before the core is asked for a
//! frame (O1), commits the frames before it hands them to the carrier (O2),
//! and after a power loss re-releases those frames byte-identically instead of
//! asking the core again, so the receiver delivers each message once (§7.4
//! line 581, M2 line 613).
//!
//! Each test is a one-line wrapper so `--exact <name>` selects it
//! (`conformance/README.md`); the bodies are in `c9/units.rs`. The M3
//! fixtures (`m3/support.rs`) are reused read-only through `#[path]` for the
//! specification's constants and the epoch-0 key derivations; the file is not
//! changed.
//!
//! Twenty-three units: ten of round 1, eleven of round 2 after the oracle
//! review (`stages/03_verify/output/c9_oracle_review.md`, C9O-1 to C9O-7),
//! and two of the R7-C8 adjustment (2026-11-27: the capability exchange and
//! the per-peer body limit of ruling R7-C8).
//!
//! Does not compile until `crates/cairn-delivery` exists with the API of
//! section 9.1 of the design note, `Node` has the holder methods of section
//! 9.2, and `conformance/Cargo.toml` names the crate (section 9.3). Not in
//! `make verify`; every unit is `pending`.

#[path = "m3/support.rs"]
#[allow(unused_imports)]
mod support;
#[path = "c9/units.rs"]
mod units;

#[test]
fn c9_accept_commits_before_the_core_is_asked() {
    units::c9_accept_commits_before_the_core_is_asked()
}

#[test]
fn c9_power_loss_at_every_write_boundary() {
    units::c9_power_loss_at_every_write_boundary()
}

#[test]
fn c9_no_body_sent_twice_as_two_messages() {
    units::c9_no_body_sent_twice_as_two_messages()
}

#[test]
fn c9_capped_session_keeps_the_body_and_sends_it_after_recovery() {
    units::c9_capped_session_keeps_the_body_and_sends_it_after_recovery()
}

#[test]
fn c9_full_outbox_refuses_and_loses_nothing() {
    units::c9_full_outbox_refuses_and_loses_nothing()
}

#[test]
fn c9_retry_timing_obeys_its_bound() {
    units::c9_retry_timing_obeys_its_bound()
}

#[test]
fn c9_cancelled_and_delivered_entries_are_erased() {
    units::c9_cancelled_and_delivered_entries_are_erased()
}

#[test]
fn c9_reboot_resumes_every_pending_entry_exactly_once() {
    units::c9_reboot_resumes_every_pending_entry_exactly_once()
}

#[test]
fn c9_ended_session_shows_not_sent_and_keeps_the_body() {
    units::c9_ended_session_shows_not_sent_and_keeps_the_body()
}

#[test]
fn c9_a_region_that_is_not_an_outbox_is_refused() {
    units::c9_a_region_that_is_not_an_outbox_is_refused()
}

#[test]
fn c9_sealed_entry_of_an_ended_session_is_not_sent() {
    units::c9_sealed_entry_of_an_ended_session_is_not_sent()
}

#[test]
fn c9_unavailable_session_keeps_a_sealed_entry() {
    units::c9_unavailable_session_keeps_a_sealed_entry()
}

#[test]
fn c9_unreadable_entry_is_kept_and_loads_later() {
    units::c9_unreadable_entry_is_kept_and_loads_later()
}

#[test]
fn c9_wrong_state_calls_change_nothing() {
    units::c9_wrong_state_calls_change_nothing()
}

#[test]
fn c9_each_peer_gets_one_offer_per_pump() {
    units::c9_each_peer_gets_one_offer_per_pump()
}

#[test]
fn c9_a_failed_rng_refuses_and_writes_nothing() {
    units::c9_a_failed_rng_refuses_and_writes_nothing()
}

#[test]
fn c9_the_node_lends_no_entropy_source() {
    units::c9_the_node_lends_no_entropy_source()
}

#[test]
fn c9_power_loss_inside_cancel_not_sent_and_first_open() {
    units::c9_power_loss_inside_cancel_not_sent_and_first_open()
}

#[test]
fn c9_a_refused_seal_backs_off_and_keeps_the_core_resync() {
    units::c9_a_refused_seal_backs_off_and_keeps_the_core_resync()
}

#[test]
fn c9_a_not_sent_body_expires() {
    units::c9_a_not_sent_body_expires()
}

#[test]
fn c9_boot_resync_first_order_delivers_at_most_once() {
    units::c9_boot_resync_first_order_delivers_at_most_once()
}

#[test]
fn c9_a_body_queued_before_the_exchange_waits_and_is_sent_once() {
    units::c9_a_body_queued_before_the_exchange_waits_and_is_sent_once()
}

#[test]
fn c9_a_body_over_the_peer_limit_is_refused_and_blocks_nothing() {
    units::c9_a_body_over_the_peer_limit_is_refused_and_blocks_nothing()
}
