//! The acceptance cell `internet-tcp` (review finding N-3): the conversations
//! of `internet-basic`, two paired nodes and one relay, with the relay behind
//! the link on 127.0.0.1 TCP and every client transport a pinned link. The
//! invariants are `internet-basic`'s, and the link is transparent, so each
//! conversation's events equal the in-process cell's for its seed. No
//! capability is in the clear: the run scans every byte the relay's sockets
//! read and wrote for each queue's `recv_cap` and `send_cap`, and a find is a
//! violation. AI-written, no human review. Experimental.
#![forbid(unsafe_code)]

use cairn_accept::{generate, run_carrier, Carrier, Cell};

const CELL: Cell = Cell {
    loss_pct: 0,
    bursty: false,
};

/// How many seeds the unit runs; `accept --cell internet-tcp` runs more.
const SEEDS: u64 = 6;

#[test]
fn the_tcp_cell_has_no_violation_and_matches_the_in_process_cell() {
    for seed in 1..=SEEDS {
        let scenario = generate(seed, CELL);
        let tcp = run_carrier(&scenario, false, Carrier::MailboxTcp);
        assert_eq!(tcp.violations, vec![], "seed {seed}");
        assert!(tcp.stats.sent > 0 && tcp.stats.delivered > 0, "seed {seed}");
        assert!(
            tcp.wire_scanned > 0,
            "seed {seed}: the relay's sockets carried the conversation"
        );
        let local = run_carrier(&scenario, false, Carrier::Mailbox);
        assert_eq!(
            tcp.events, local.events,
            "seed {seed}: the link is transparent"
        );
        assert_eq!(tcp.held, local.held, "seed {seed}");
        assert_eq!(local.wire_scanned, 0, "seed {seed}: no socket in process");
    }
}
