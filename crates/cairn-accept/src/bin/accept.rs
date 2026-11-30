#![forbid(unsafe_code)]
//! `accept --conversations N --base-seed S --loss {0,20,40} --model {independent,bursty}`
//! Runs N seeded conversations; exits 0 only with zero violations and, when a
//! conversation was long enough for a ratchet step, at least one step. Every
//! conversation either delivers or is a violation (ruling R7-C7 removed the
//! `overtaken` class).
//!
//! U11-STRICT: a message that reached the peer and was never read is a
//! violation (`ArrivedUnread`). A lossy cell exits 0 when clean; 3 when its
//! only violations are never-read cases and every one is on the known list
//! (`known_unread.txt`, compiled in), which is never a pass; 1 for anything
//! else (`cairn_accept::unread_outcome`). 2 is a usage error. The mailbox
//! cell exits 0 or 1 as before.
//!
//! `accept --cell capped --conversations N --base-seed S` runs
//! `generate_capped` for each seed: a conversation that never reaches the
//! send cap is a violation of the cell, and 0 conversations is a usage error.
//! It exits as a lossy cell, but against an empty known list
//! (`cairn_accept::unread_outcome_unlisted`): a never-read case there is
//! always `NEW`.
//!
//! `accept --suite {smoke,accept}` runs the six cells of the Makefile target
//! of that name in one process: exit 1 if any cell is 1, `last_merged.txt` is
//! faulty or the run's silent loss rises over its last merged figure, else 3
//! if any is 3, else 0.
//!
//! `accept --suite heldout` (U11-EXIT-PREP, the exit gate's held-out seeds)
//! runs the cells of `accept` from the six base seeds of `heldout_seeds.txt`
//! (compiled in), with no known list and no last merged figure: exit 0 when
//! every cell is clean, else 1. A never-read case is always `NEW` there.

use std::time::Instant;

use cairn_accept::mailbox::HeldClass;
use cairn_accept::{
    generate, generate_capped, heldout_seeds, last_merged_report, run, run_carrier, unread_outcome,
    unread_outcome_unlisted, violation_line_is_printed, Carrier, Cell, UnreadCase, Violation,
};

/// The known never-read cases (U11-STRICT), one per line.
const KNOWN_UNREAD: &str = include_str!("../../known_unread.txt");

/// The last merged figure of each suite (U11-BASELINE), one line per suite;
/// changed only at a merge.
const LAST_MERGED: &str = include_str!("../../last_merged.txt");

/// The held-out base seeds of the exit gate (U11-EXIT-PREP), one per cell.
const HELDOUT: &str = include_str!("../../heldout_seeds.txt");

/// The cells `internet-basic` (the mailbox carrier, plan unit S1-U1) and
/// `capped`: no loss.
const NO_LOSS: Cell = Cell {
    loss_pct: 0,
    bursty: false,
};

/// What a cell runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `generate(seed, cell)` over the `cairn-sim` channel.
    Lossy,
    /// `--cell capped`: `generate_capped(seed)` over the `cairn-sim` channel
    /// (no loss); every conversation must reach the send cap.
    Capped,
    /// `--cell internet-basic`: the conversations run over a relay.
    Mailbox,
}

struct Args {
    conversations: u64,
    base_seed: u64,
    cell: Cell,
    kind: Kind,
    /// A lossy cell's never-read cases are matched against the known list;
    /// `false` (the held-out suite) matches them against an empty list.
    listed: bool,
}

/// The lossy cells of a suite: conversations, base seed, loss, bursty; then
/// the conversations and base seed of the cell `capped` and of the cell
/// `internet-basic`. As the Makefile's targets `accept-smoke` and `accept`
/// listed them, with the capped cell added.
type Suite = ([(u64, u64, u32, bool); 4], (u64, u64), (u64, u64));

const SMOKE: Suite = (
    [
        (200, 1000, 20, false),
        (200, 2000, 20, true),
        (200, 3000, 40, false),
        (200, 4000, 40, true),
    ],
    (2, 1),
    (50, 1),
);
const ACCEPT: Suite = (
    [
        (2000, 10000, 20, false),
        (2000, 20000, 20, true),
        (2000, 30000, 40, false),
        (2000, 40000, 40, true),
    ],
    (8, 1),
    (200, 1),
);

// A suite never runs the capped cell with no conversations: it would read as
// a pass, as `--cell capped --conversations 0` would (a usage error). A
// constant that held 0 there fails the build.
const _: () = assert!(SMOKE.1 .0 > 0 && ACCEPT.1 .0 > 0);

/// The suite `heldout`: the cells and conversations of `accept`, each from
/// its held-out base seed.
fn heldout_suite() -> Result<Suite, String> {
    let [a, b, c, d, capped, mailbox] = heldout_seeds(HELDOUT)?;
    let mut suite = ACCEPT;
    for (cell, seed) in suite.0.iter_mut().zip([a, b, c, d]) {
        cell.1 = seed;
    }
    suite.1 .1 = capped;
    suite.2 .1 = mailbox;
    Ok(suite)
}

enum Command {
    Cell(Args),
    Suite(&'static str, Suite),
    /// A suite that cannot be built: its data file is faulty (exit 1).
    Fault(String),
}

/// `--suite NAME` alone, or one cell. `None` on anything unknown, repeated or
/// without its value.
fn parse_command(args: &[String]) -> Option<Command> {
    if args.first().map(String::as_str) == Some("--suite") {
        return match args {
            [_, name] if name == "smoke" => Some(Command::Suite("smoke", SMOKE)),
            [_, name] if name == "accept" => Some(Command::Suite("accept", ACCEPT)),
            [_, name] if name == "heldout" => Some(match heldout_suite() {
                Ok(suite) => Command::Suite("heldout", suite),
                Err(fault) => Command::Fault(fault),
            }),
            _ => None,
        };
    }
    parse(args).map(Command::Cell)
}

/// `None` on anything unknown, repeated or without its value. `--cell
/// internet-basic` and `--cell capped` replace `--loss` and `--model`, which
/// they do not take.
fn parse(args: &[String]) -> Option<Args> {
    let mut values: [Option<&str>; 5] = [None; 5];
    let mut rest = args.iter();
    while let Some(key) = rest.next() {
        let at = [
            "--conversations",
            "--base-seed",
            "--loss",
            "--model",
            "--cell",
        ]
        .iter()
        .position(|known| known == key)?;
        if values[at].replace(rest.next()?).is_some() {
            return None;
        }
    }
    let [conversations, base_seed, loss, model, cell] = values;
    if let Some(cell) = cell {
        let kind = match cell {
            "internet-basic" => Kind::Mailbox,
            "capped" => Kind::Capped,
            _ => return None,
        };
        let conversations: u64 = conversations?.parse().ok()?;
        // The capped cell exists to exercise the send cap: a run of no
        // conversations would read as a pass, so it is a usage error.
        let empty = kind == Kind::Capped && conversations == 0;
        return (loss.is_none() && model.is_none() && !empty).then_some(Args {
            conversations,
            base_seed: base_seed?.parse().ok()?,
            cell: NO_LOSS,
            kind,
            listed: true,
        });
    }
    let loss_pct: u32 = loss?.parse().ok()?;
    let bursty = match model? {
        "independent" => false,
        "bursty" => true,
        _ => return None,
    };
    matches!(loss_pct, 0 | 20 | 40).then_some(Args {
        conversations: conversations?.parse().ok()?,
        base_seed: base_seed?.parse().ok()?,
        cell: Cell { loss_pct, bursty },
        kind: Kind::Lossy,
        listed: true,
    })
}

/// What one cell came to: its exit code and its never-read totals.
struct CellResult {
    code: i32,
    unread_messages: u64,
    unread_conversations: u64,
}

/// After the OPEN OWNER RULING line of a run that exits 1: the open ruling on
/// the silent loss (exit 3) is not why the run is 1; a line above is. For a
/// rise that line is itself about the silent loss: it grew over the last
/// merged figure, which is a regression.
const NOT_THE_OPEN_RULING: &str = "NOT THE OPEN RULING: exit 1 has another cause; see the VIOLATION, NEW, KNOWN CASE NOT SEEN, KNOWN LIST ERROR, LAST MERGED FILE ERROR or RISE OVER THE LAST MERGED FIGURE lines above";

fn open_ruling(messages: u64, conversations: u64) -> String {
    format!("OPEN OWNER RULING: silent loss, {messages} messages in {conversations} conversations")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = parse_command(&args) else {
        eprintln!("usage: accept --conversations N --base-seed S --loss {{0,20,40}} --model {{independent,bursty}}");
        eprintln!("   or: accept --conversations N --base-seed S --cell {{internet-basic,capped}}");
        eprintln!("   or: accept --suite {{smoke,accept,heldout}}");
        std::process::exit(2);
    };
    match command {
        Command::Fault(fault) => {
            println!("{fault}");
            std::process::exit(1);
        }
        Command::Cell(args) => {
            let result = run_cell(&args, &mut |line| println!("{line}"));
            if result.unread_conversations > 0 {
                println!(
                    "{}",
                    open_ruling(result.unread_messages, result.unread_conversations)
                );
                if result.code == 1 {
                    println!("{NOT_THE_OPEN_RULING}");
                }
            }
            std::process::exit(result.code);
        }
        Command::Suite(name, (lossy, capped, mailbox)) => {
            let listed = name != "heldout";
            let mut cells: Vec<Args> = lossy
                .iter()
                .map(|&(conversations, base_seed, loss_pct, bursty)| Args {
                    conversations,
                    base_seed,
                    cell: Cell { loss_pct, bursty },
                    kind: Kind::Lossy,
                    listed,
                })
                .collect();
            for ((conversations, base_seed), kind) in
                [(capped, Kind::Capped), (mailbox, Kind::Mailbox)]
            {
                cells.push(Args {
                    conversations,
                    base_seed,
                    cell: NO_LOSS,
                    kind,
                    listed,
                });
            }
            let (mut any_one, mut any_three) = (false, false);
            let (mut messages, mut conversations) = (0u64, 0u64);
            for (result, lines) in run_cells(&cells) {
                for line in &lines {
                    println!("{line}");
                }
                any_one |= result.code == 1;
                any_three |= result.code == 3;
                messages += result.unread_messages;
                conversations += result.unread_conversations;
            }
            let mut code = if any_one {
                1
            } else if any_three {
                3
            } else {
                0
            };
            // The last merged figure beside this run (U11-BASELINE): a rise
            // over it and a faulty file are `Err`, printed, and the run is 1;
            // a lower figure is printed and changes nothing. No run writes
            // the file. The held-out suite has no figure: any violation is 1.
            let report = if listed {
                last_merged_report(name, messages, conversations, LAST_MERGED)
            } else {
                Ok(vec![
                    "HELD-OUT: no known list and no last merged figure; any violation, a never-read case included, exits 1".to_string(),
                ])
            };
            match report {
                Ok(lines) => {
                    for line in &lines {
                        println!("{line}");
                    }
                }
                Err(lines) => {
                    for line in &lines {
                        println!("{line}");
                    }
                    code = 1;
                }
            }
            println!("accept suite {name}: exit {code}");
            if conversations > 0 {
                println!("{}", open_ruling(messages, conversations));
                if code == 1 {
                    println!("{NOT_THE_OPEN_RULING}");
                }
            }
            std::process::exit(code);
        }
    }
}

/// The stack of a cell's thread: room for the node's largest frames.
const CELL_STACK: usize = 64 * 1024 * 1024;

/// Runs the cells of a suite on one thread each and returns each cell's
/// result and lines, in the cells' order. The runs share no mutable state.
/// A cell whose thread cannot be started runs on this thread. A cell that
/// panics does not stop the others: every cell is joined, the lines of each
/// cell that finished are printed in the cells' order, each cell that
/// panicked is named on stderr with its output lost, and then the first panic
/// is raised again, so the suite never exits 0, 1 or 3 by this path. A stack
/// overflow aborts the whole process at once and cannot be handled here.
fn run_cells(cells: &[Args]) -> Vec<(CellResult, Vec<String>)> {
    let run_one = |args: &Args| {
        let mut lines = Vec::new();
        let result = run_cell(args, &mut |line| lines.push(line));
        (result, lines)
    };
    let runs: Vec<std::thread::Result<(CellResult, Vec<String>)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = cells
            .iter()
            .map(|args| {
                std::thread::Builder::new()
                    .name(format!("cell {}", cell_name(args)))
                    .stack_size(CELL_STACK)
                    .spawn_scoped(scope, move || run_one(args))
                    .map_err(|_| args)
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| match handle {
                Ok(handle) => handle.join(),
                Err(args) => {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_one(args)))
                }
            })
            .collect()
    });
    let panicked = runs.iter().any(Result::is_err);
    let mut finished = Vec::with_capacity(runs.len());
    let mut first_panic = None;
    for (args, run) in cells.iter().zip(runs) {
        match run {
            Ok(done) => {
                if panicked {
                    for line in &done.1 {
                        println!("{line}");
                    }
                }
                finished.push(done);
            }
            Err(panic) => {
                eprintln!(
                    "accept: cell {} panicked; its output is lost",
                    cell_name(args)
                );
                first_panic.get_or_insert(panic);
            }
        }
    }
    match first_panic {
        Some(panic) => std::panic::resume_unwind(panic),
        None => finished,
    }
}

/// The cell's name as its cell line gives it.
fn cell_name(args: &Args) -> String {
    let Cell { loss_pct, bursty } = args.cell;
    match args.kind {
        Kind::Mailbox => "internet-basic".to_string(),
        Kind::Capped => "capped".to_string(),
        Kind::Lossy => format!(
            "loss={loss_pct}% model={}",
            if bursty { "bursty" } else { "independent" }
        ),
    }
}

/// Runs one cell and gives each of its lines to `emit`, all but the OPEN
/// OWNER RULING line.
fn run_cell(args: &Args, emit: &mut dyn FnMut(String)) -> CellResult {
    // Every line of the cell goes to `emit`, in order.
    macro_rules! out {
        ($($arg:tt)*) => {
            emit(format!($($arg)*))
        };
    }
    let (n, base, cell) = (args.conversations, args.base_seed, args.cell);
    let kind = args.kind;
    let mailbox = kind == Kind::Mailbox;
    let capped = kind == Kind::Capped;
    let Cell { loss_pct, bursty } = cell;
    let (mut sent, mut delivered, mut reboots, mut power, mut refused) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut failing = 0u64;
    // Capped cell: sends refused at the send cap, conversations that reached it.
    let (mut at_cap, mut reached) = (0u64, 0u64);
    // `VIOLATION seed ...` lines printed (`violation_line_is_printed`).
    let mut printed = 0usize;
    let (mut on_link, mut parted, mut k09) = (0u64, 0u64, 0u64);
    let (mut steps, mut stepped, mut long, mut frames) = (0u64, 0u64, 0u64, 0u64);
    // Mailbox carrier: cells held at the end, and in how many conversations.
    let (mut held_reput, mut held_lost, mut held_other, mut held_in) = (0u64, 0u64, 0u64, 0u64);
    let mut held_lost_messages = 0u64;
    let (mut reversed, mut held_back, mut duplicated) = (0u64, 0u64, 0u64);
    // U11: messages that reached the peer and were never delivered.
    let (mut arrived_unread, mut unread_in) = (0u64, 0u64);
    let mut all_stats = Vec::new();
    // U11-STRICT: the never-read cases, and whether any other violation.
    let mut cases: Vec<UnreadCase> = Vec::new();
    let mut other = false;
    let start = Instant::now();
    for i in 0..n {
        let seed = base.wrapping_add(i);
        let scenario = if capped {
            generate_capped(seed)
        } else {
            generate(seed, cell)
        };
        let outcome = if mailbox {
            run_carrier(&scenario, false, Carrier::Mailbox)
        } else {
            run(&scenario, false)
        };
        for violation in &outcome.violations {
            match *violation {
                Violation::ArrivedUnread { from, class, count } => cases.push(UnreadCase {
                    seed,
                    from,
                    class,
                    count,
                }),
                _ => other = true,
            }
        }
        arrived_unread += outcome.stats.arrived_unread as u64;
        unread_in += u64::from(outcome.stats.arrived_unread > 0);
        if !outcome.held.is_empty() {
            held_in += 1;
            let list: Vec<String> = outcome
                .held
                .iter()
                .map(|h| {
                    let how = match h.class {
                        HeldClass::LostAtCommit => {
                            held_lost += 1;
                            if h.is_message {
                                held_lost_messages += 1;
                                "data frame lost at a power cut in its receipt commit"
                            } else {
                                "ACK or RESYNC lost at a power cut in its receipt commit"
                            }
                        }
                        HeldClass::RePutResidue => {
                            held_reput += 1;
                            "accepted frame, copy re-put after a delete"
                        }
                        HeldClass::NeverDeleted => {
                            held_other += 1;
                            "accepted frame, never deleted: VIOLATION"
                        }
                        HeldClass::NotReoffered => {
                            held_other += 1;
                            "never offered again: VIOLATION"
                        }
                        HeldClass::NeverAccepted => {
                            held_other += 1;
                            "never accepted: VIOLATION"
                        }
                    };
                    format!("queue {} seq {} ({how})", h.queue, h.seq)
                })
                .collect();
            out!("HELD seed {seed}: {}", list.join(", "));
        }
        reversed += outcome.relay_chaos.pages_reversed;
        held_back += outcome.relay_chaos.pages_held_back;
        duplicated += outcome.relay_chaos.puts_duplicated;
        all_stats.push(outcome.stats);
        steps += outcome.stats.steps;
        stepped += u64::from(outcome.stats.steps > 0);
        long += u64::from(outcome.stats.long);
        frames += outcome.stats.frames;
        sent += outcome.stats.sent;
        delivered += outcome.stats.delivered;
        reboots += outcome.stats.reboots;
        power += outcome.stats.power_losses;
        refused += outcome.stats.capped + outcome.stats.send_errors + outcome.stats.k09_refused;
        on_link += u64::from(outcome.stats.exchanged_on_link);
        parted += u64::from(!outcome.stats.stayed_connected);
        k09 += outcome.stats.k09_refused;
        at_cap += outcome.stats.capped;
        reached += u64::from(outcome.stats.capped > 0);
        // The capped cell's own check: the cap was reached, as the crate's
        // capped tests tell it (sends refused at the cap).
        let cap_missed = capped && outcome.stats.capped == 0;
        if !outcome.violations.is_empty() || cap_missed {
            failing += 1;
        }
        if !outcome.violations.is_empty() && violation_line_is_printed(printed, &outcome.violations)
        {
            printed += 1;
            if capped {
                out!(
                    "VIOLATION seed {seed} cell capped: {:?}",
                    outcome.violations
                );
            } else {
                out!(
                    "VIOLATION seed {seed} cell loss={loss_pct} bursty={bursty}: {:?}",
                    outcome.violations
                );
            }
        }
        if cap_missed {
            other = true;
            out!("VIOLATION seed {seed}: the send cap was not reached");
        }
    }
    let name = cell_name(args);
    let held_note = if mailbox {
        format!(
            ", {} cells still held at the end in {held_in} conversations: {held_lost_messages} data frames (DATA, DATA_RK or CHUNK: the messages; the sent and delivered counts above are the exact tally) and {} other frames (ACK or RESYNC) lost at a power cut in their receipt's commit (the core said NoTag at the frame's first re-offer after the reboot: state saved, body never released; allowed by spec v0.3 7.4 today), {held_reput} copies of accepted frames re-put after the reader rebooted, {held_other} unexplained (violations). Relay misbehaviour survived: {reversed} FETCH pages reversed (each refused by the client), {held_back} pages served without their lowest cell, {duplicated} PUTs handled twice",
            held_lost + held_reput + held_other,
            held_lost - held_lost_messages,
        )
    } else {
        String::new()
    };
    if capped {
        out!(
            "cell {name}: {n} conversations (seeds {base}..{}), {sent} messages sent, {delivered} delivered, {at_cap} sends refused at the send cap, {reached} conversations reached the cap, {failing} conversations with violations",
            base.wrapping_add(n),
        );
    } else {
        out!(
            "cell {name}: {n} conversations (seeds {base}..{}), {sent} messages sent, {delivered} delivered, {reboots} reboots ({power} injected power losses), {refused} sends refused ({k09} of them K-09), {on_link} conversations completed the exchange over the pairing link, {parted} parted early (exchange by carrier), {failing} conversations with violations{held_note}",
            base.wrapping_add(n),
        );
    }
    if mailbox {
        out!("  arrived unread: not counted on the mailbox carrier");
    } else {
        out!(
            "  arrived unread: {arrived_unread} messages in {unread_in} conversations (send returned Ok, the frame reached the peer, never delivered; a violation)"
        );
    }
    let seconds = start.elapsed().as_secs_f64().max(0.001);
    out!(
        "  ratchet: {steps} steps in {stepped} conversations; {long} conversations were long enough that they must step. Throughput: {:.1} conversations/s, {:.0} messages/s, {:.0} frames/s ({seconds:.1} s)",
        n as f64 / seconds,
        sent as f64 / seconds,
        frames as f64 / seconds,
    );
    let w = cairn_accept::summarize_waits(&all_stats);
    out!(
        "  probe wait: longest {} ms; {} conversations over 60 s; {} at the bound; {} did not reach the probe phase",
        w.longest_ms, w.over_minute, w.at_bound, w.not_reached
    );
    let never = long > 0 && stepped == 0;
    if never {
        if capped {
            out!("VIOLATION cell capped: no conversation stepped");
        } else {
            out!("VIOLATION cell loss={loss_pct} bursty={bursty}: no conversation stepped");
        }
    }
    let code = if mailbox {
        i32::from(failing != 0 || never)
    } else {
        // The capped cell has no known list (fail closed): its cases are
        // matched against an empty list and named `cell=capped`.
        let (code, lines) = if capped {
            unread_outcome_unlisted(&cases, other || never, "capped")
        } else {
            unread_outcome(
                &cases,
                other || never,
                if args.listed { KNOWN_UNREAD } else { "" },
                loss_pct as u8,
                bursty,
                base..base.wrapping_add(n),
            )
        };
        for line in &lines {
            out!("{line}");
        }
        code
    };
    CellResult {
        code,
        unread_messages: arrived_unread,
        unread_conversations: unread_in,
    }
}
