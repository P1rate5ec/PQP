#![forbid(unsafe_code)]
//! `accept_scale --conversations N [--base-seed S] [--jobs J] [--cells LIST]`
//!
//! accept-scale (AI-written, no human review). Runs N conversations in each
//! cell, on J worker threads per cell (default 2), and prints one table:
//! cell, conversations, delivered, every non-delivery by reason
//! (`Stats::not_delivered`, each reason with its spec line), refused sends,
//! conversations with violations, and the CPU seconds the process spent on
//! the cell. Without `--base-seed` the base seed is drawn fresh from
//! `/dev/urandom`; it is printed either way, so a run can be repeated. Cell
//! number k (0-based, in the order below) runs seeds `S + k * 2^40` onwards.
//!
//! Cells (`--cells` takes a comma-separated subset; default all but
//! `capped`): `loss0`, `loss20i`, `loss20b`, `loss40i`, `loss40b` (the
//! `cairn-sim` channel at that loss, independent or bursty),
//! `internet-basic`, `internet-tcp`, `pq`, `capped`.
//!
//! The verdict is the same as `accept`'s for one cell: a conversation fails
//! on any violation (never-read included), a capped conversation that never
//! reaches the cap, a pq conversation long enough for an epoch that completes
//! none even on the lossless tail (PQ-LIVE, `cairn_accept::PQ_TAIL_ROUNDS`);
//! a cell fails when conversations were long enough to step and none did,
//! and the pq cell when more of its long conversations completed no epoch
//! inside their script than `cairn_accept::pq_slow_allowed` lets pass (each
//! is printed as a `SLOW` line). Exit 0 only when no cell has a violation and no non-delivery is
//! unclassified; 1 otherwise; 2 on a usage error. Every violating seed is
//! printed (no print limit).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use cairn_accept::{
    generate, generate_capped, generate_pq, pq_missed, pq_slow_allowed, run, run_carrier, Carrier,
    Cell, NotDelivered,
};

/// The worker threads' stack, as `accept`'s cell threads: room for the
/// node's largest frames.
const STACK: usize = 64 * 1024 * 1024;
/// Seeds a worker takes at a time.
const CHUNK: u64 = 32;
/// The distance between the seed ranges of two cells.
const CELL_STRIDE: u64 = 1 << 40;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Lossy(Cell),
    Mailbox,
    MailboxTcp,
    Pq,
    Capped,
}

const CELLS: [(&str, Kind); 9] = [
    (
        "loss0",
        Kind::Lossy(Cell {
            loss_pct: 0,
            bursty: false,
        }),
    ),
    (
        "loss20i",
        Kind::Lossy(Cell {
            loss_pct: 20,
            bursty: false,
        }),
    ),
    (
        "loss20b",
        Kind::Lossy(Cell {
            loss_pct: 20,
            bursty: true,
        }),
    ),
    (
        "loss40i",
        Kind::Lossy(Cell {
            loss_pct: 40,
            bursty: false,
        }),
    ),
    (
        "loss40b",
        Kind::Lossy(Cell {
            loss_pct: 40,
            bursty: true,
        }),
    ),
    ("internet-basic", Kind::Mailbox),
    ("internet-tcp", Kind::MailboxTcp),
    ("pq", Kind::Pq),
    ("capped", Kind::Capped),
];

/// What one or more conversations of a cell came to. Sums only, so the
/// workers' tallies merge in any order to the same figures.
#[derive(Default)]
struct Tally {
    conversations: u64,
    sent: u64,
    delivered: u64,
    nd: NotDelivered,
    k09: u64,
    at_cap: u64,
    send_errors: u64,
    failing: u64,
    long: u64,
    stepped: u64,
    pq_epochs: u64,
    /// PQ-LIVE: conversations long enough for a rekey epoch; those of them
    /// with none inside the script; the longest lossless tail, in rounds.
    pq_long: u64,
    pq_slow: u64,
    pq_tail_max: u64,
    /// (seed, what) of every conversation with a violation.
    lines: Vec<(u64, String)>,
    /// PQ-LIVE: (seed, tail rounds, epochs) of every slow conversation.
    slow: Vec<(u64, u64, u64)>,
}

impl Tally {
    fn merge(&mut self, other: Tally) {
        self.conversations += other.conversations;
        self.sent += other.sent;
        self.delivered += other.delivered;
        self.nd.add(&other.nd);
        self.k09 += other.k09;
        self.at_cap += other.at_cap;
        self.send_errors += other.send_errors;
        self.failing += other.failing;
        self.long += other.long;
        self.stepped += other.stepped;
        self.pq_epochs += other.pq_epochs;
        self.pq_long += other.pq_long;
        self.pq_slow += other.pq_slow;
        self.pq_tail_max = self.pq_tail_max.max(other.pq_tail_max);
        self.lines.extend(other.lines);
        self.slow.extend(other.slow);
    }

    fn one(&mut self, kind: Kind, seed: u64) {
        let scenario = match kind {
            Kind::Lossy(cell) => generate(seed, cell),
            Kind::Mailbox | Kind::MailboxTcp => generate(
                seed,
                Cell {
                    loss_pct: 0,
                    bursty: false,
                },
            ),
            Kind::Pq => generate_pq(seed),
            Kind::Capped => generate_capped(seed),
        };
        let outcome = match kind {
            Kind::Mailbox => run_carrier(&scenario, false, Carrier::Mailbox),
            Kind::MailboxTcp => run_carrier(&scenario, false, Carrier::MailboxTcp),
            _ => run(&scenario, false),
        };
        let s = outcome.stats;
        self.conversations += 1;
        self.sent += s.sent;
        self.delivered += s.delivered;
        self.nd.add(&s.not_delivered);
        self.k09 += s.k09_refused;
        self.at_cap += s.capped;
        self.send_errors += s.send_errors;
        self.long += u64::from(s.long);
        self.stepped += u64::from(s.steps > 0);
        self.pq_epochs += s.pq_epochs;
        if kind == Kind::Pq {
            self.pq_long += u64::from(s.pq_long);
            self.pq_slow += u64::from(s.pq_slow);
            self.pq_tail_max = self.pq_tail_max.max(s.pq_tail_rounds);
            if s.pq_slow {
                self.slow.push((seed, s.pq_tail_rounds, s.pq_epochs));
            }
        }
        let cap_missed = kind == Kind::Capped && s.capped == 0;
        let pq_miss = kind == Kind::Pq && pq_missed(&s);
        if !outcome.violations.is_empty() || cap_missed || pq_miss {
            self.failing += 1;
            let mut what = format!("{:?}", outcome.violations);
            if cap_missed {
                what.push_str(" + the send cap was not reached");
            }
            if pq_miss {
                what.push_str(&format!(
                    " + long enough for a PQ epoch, none completed after {} lossless tail rounds",
                    s.pq_tail_rounds
                ));
            }
            self.lines.push((seed, what));
        }
    }
}

/// The process's CPU time (user + system, every thread, reaped ones
/// included), in seconds, from `/proc/self/stat` at 100 ticks a second
/// (`getconf CLK_TCK` on the hosts this runs on). `None` off Linux.
fn cpu_seconds() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // Fields after the command name, which is in parentheses.
    let rest = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // utime and stime are fields 14 and 15 of the whole line: 11 and 12 here.
    let utime: f64 = fields.get(11)?.parse().ok()?;
    let stime: f64 = fields.get(12)?.parse().ok()?;
    Some((utime + stime) / 100.0)
}

fn fresh_seed() -> Option<u64> {
    use std::io::Read;
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut bytes)
        .ok()?;
    // Below 2^62, so every cell's range stays clear of a wrap.
    Some(u64::from_le_bytes(bytes) >> 2)
}

struct Args {
    n: u64,
    base: Option<u64>,
    jobs: u64,
    cells: Vec<(&'static str, Kind)>,
    /// Index of each chosen cell in `CELLS`, for its seed range.
    index: Vec<u64>,
}

fn parse(args: &[String]) -> Option<Args> {
    let mut values: [Option<&str>; 4] = [None; 4];
    let mut rest = args.iter();
    while let Some(key) = rest.next() {
        let at = ["--conversations", "--base-seed", "--jobs", "--cells"]
            .iter()
            .position(|known| known == key)?;
        if values[at].replace(rest.next()?).is_some() {
            return None;
        }
    }
    let [n, base, jobs, cells] = values;
    let n: u64 = n?.parse().ok()?;
    let base = match base {
        Some(text) => Some(text.parse().ok()?),
        None => None,
    };
    let jobs: u64 = jobs.map_or(Some(2), |j| j.parse().ok())?;
    let mut chosen = Vec::new();
    let mut index = Vec::new();
    match cells {
        None => {
            for (i, cell) in CELLS.iter().enumerate() {
                if cell.0 != "capped" {
                    chosen.push(*cell);
                    index.push(i as u64);
                }
            }
        }
        Some(list) => {
            for name in list.split(',') {
                let i = CELLS.iter().position(|(known, _)| *known == name)?;
                if index.contains(&(i as u64)) {
                    return None;
                }
                chosen.push(CELLS[i]);
                index.push(i as u64);
            }
        }
    }
    (n > 0 && jobs > 0 && !chosen.is_empty()).then_some(Args {
        n,
        base,
        jobs,
        cells: chosen,
        index,
    })
}

fn run_cell(kind: Kind, first: u64, n: u64, jobs: u64) -> Tally {
    let next = AtomicU64::new(0);
    let total = Mutex::new(Tally::default());
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            let (next, total) = (&next, &total);
            std::thread::Builder::new()
                .stack_size(STACK)
                .spawn_scoped(scope, move || {
                    let mut mine = Tally::default();
                    loop {
                        let at = next.fetch_add(CHUNK, Ordering::Relaxed);
                        if at >= n {
                            break;
                        }
                        for i in at..(at + CHUNK).min(n) {
                            mine.one(kind, first.wrapping_add(i));
                        }
                    }
                    if let Ok(mut total) = total.lock() {
                        total.merge(mine);
                    }
                })
                .expect("accept_scale: a worker thread could not start");
        }
    });
    let mut tally = total.into_inner().unwrap_or_default();
    tally.lines.sort();
    tally
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(args) = parse(&args) else {
        eprintln!("usage: accept_scale --conversations N [--base-seed S] [--jobs J] [--cells loss0,loss20i,loss20b,loss40i,loss40b,internet-basic,internet-tcp,pq,capped]");
        std::process::exit(2);
    };
    let (base, how) = match args.base {
        Some(base) => (base, "given"),
        None => match fresh_seed() {
            Some(base) => (base, "fresh from /dev/urandom"),
            None => {
                eprintln!("accept_scale: /dev/urandom unreadable; pass --base-seed");
                std::process::exit(2);
            }
        },
    };
    println!(
        "accept-scale: {} conversations per cell, base seed {base} ({how}), {} jobs; cell k runs seeds base + k*2^40 onwards. AI-written harness, no human review.",
        args.n, args.jobs
    );
    println!("Reasons: carrier = lost on the carrier, no frame reached the peer (spec v0.3 7.6 claim (1)); cut = handed over in a call cut by a power loss at its receipt commit (7.4 step 7); not-serving = handed only to a peer node down or not serving the session (7.4 step 3); unread = reached the serving peer, never read (U11 violation); unclassified = no reason found (fails the run).");
    println!(
        "{:<15} {:>10} {:>10} {:>10} | {:>9} {:>8} {:>11} {:>7} {:>12} | {:>8} {:>8} {:>8} | {:>10} {:>10} {:>9}",
        "cell", "convs", "sent", "delivered", "carrier", "cut", "not-serving", "unread", "unclassified",
        "K-09", "at-cap", "send-err", "violating", "CPU s", "conv/CPUs"
    );
    let mut code = 0;
    let mut tail = Vec::new();
    for ((name, kind), k) in args.cells.iter().zip(&args.index) {
        let first = base.wrapping_add(k.wrapping_mul(CELL_STRIDE));
        let cpu0 = cpu_seconds();
        let wall = Instant::now();
        let mut t = run_cell(*kind, first, args.n, args.jobs);
        let wall = wall.elapsed().as_secs_f64();
        let cpu = match (cpu0, cpu_seconds()) {
            (Some(a), Some(b)) => b - a,
            _ => f64::NAN,
        };
        let never = t.long > 0 && t.stepped == 0;
        let slow_allowed = pq_slow_allowed(t.pq_long);
        let slow_over = t.pq_slow > slow_allowed;
        let bad = t.failing > 0 || never || slow_over || t.nd.unclassified > 0;
        if bad {
            code = 1;
        }
        println!(
            "{:<15} {:>10} {:>10} {:>10} | {:>9} {:>8} {:>11} {:>7} {:>12} | {:>8} {:>8} {:>8} | {:>10} {:>10.1} {:>9.2}",
            name,
            t.conversations,
            t.sent,
            t.delivered,
            t.nd.lost_on_carrier,
            t.nd.cut_at_receipt,
            t.nd.peer_not_serving,
            t.nd.arrived_unread,
            t.nd.unclassified,
            t.k09,
            t.at_cap,
            t.send_errors,
            t.failing,
            cpu,
            t.conversations as f64 / cpu.max(0.001),
        );
        tail.push(format!(
            "  {name}: seeds {first}..{}, wall {wall:.1} s, {} long, {} stepped, {} pq epochs; sent - delivered = {}, sorted {}{}",
            first.wrapping_add(args.n),
            t.long,
            t.stepped,
            t.pq_epochs,
            t.sent - t.delivered,
            t.nd.total(),
            if never { "; VIOLATION: long conversations and none stepped" } else { "" },
        ));
        if *kind == Kind::Pq {
            tail.push(format!(
                "  {name}: {} conversations long enough for a rekey epoch; {} of them slow (no epoch inside the script; at most {slow_allowed} may be), longest lossless tail {} rounds{}",
                t.pq_long,
                t.pq_slow,
                t.pq_tail_max,
                if slow_over { "; VIOLATION: too many slow conversations" } else { "" },
            ));
        }
        for (seed, what) in &t.lines {
            tail.push(format!("  VIOLATION cell {name} seed {seed}: {what}"));
        }
        t.slow.sort_unstable();
        for (seed, rounds, epochs) in &t.slow {
            tail.push(format!(
                "  SLOW cell {name} seed {seed}: no rekey epoch inside the script; {epochs} after {rounds} lossless tail rounds"
            ));
        }
    }
    for line in &tail {
        println!("{line}");
    }
    println!("accept-scale: exit {code}");
    std::process::exit(code);
}
