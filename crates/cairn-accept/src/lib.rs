#![forbid(unsafe_code)]
//! Conversation driver, invariant checker and scenario generator for the
//! Cairn node (host only). See `README.md`.

pub mod checker;
pub mod driver;
pub mod mailbox;
pub mod scenario;

pub use checker::{
    check, heldout_seeds, last_merged_report, unread_outcome, unread_outcome_unlisted,
    violation_line_is_printed, Event, UnreadCase, UnreadClass, Violation,
};
pub use driver::{
    pairing_mode, run, run_carrier, run_faulted, run_mailbox_faulted, run_strict, run_with,
    stays_connected, summarize_waits, Carrier, Drain, DrainFault, LinkFault, MailboxFault, Mode,
    Outcome, Stats, WaitSummary, PROBE_BOUND_MS,
};
pub use mailbox::{HeldCell, RelayChaos};
pub use scenario::{generate, generate_capped, generate_lost_boot_resync, Cell, Scenario, Step};
