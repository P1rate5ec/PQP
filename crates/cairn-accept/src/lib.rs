#![forbid(unsafe_code)]
//! Conversation driver, invariant checker and scenario generator for the
//! Cairn node (host only). See `README.md`.

pub mod checker;
pub mod driver;
pub mod mailbox;
pub mod scenario;

pub use checker::{
    check, heldout_seeds, last_merged_report, unread_cases, unread_outcome,
    violation_line_is_printed, Event, UnreadCase, UnreadClass, Violation,
};
pub use driver::{
    pairing_mode, pq_missed, pq_slow_allowed, run, run_carrier, run_faulted, run_mailbox_faulted,
    run_strict, run_with, stays_connected, summarize_waits, Carrier, Drain, DrainFault, LinkFault,
    MailboxFault, Mode, NotDelivered, Outcome, Stats, WaitSummary, PQ_TAIL_ROUNDS, PROBE_BOUND_MS,
};
pub use mailbox::{HeldCell, RelayChaos};
pub use scenario::{
    demo, generate, generate_capped, generate_lost_boot_resync, generate_pq, Cell, Scenario, Step,
    DEMO_WAIT_MS, PQ_LONG_SENDS,
};
