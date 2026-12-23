#![forbid(unsafe_code)]
//! A short simulated conversation between two Cairn devices over a lossy
//! channel, with one power loss on each side. Exits 0 only if no invariant is
//! violated. Each device is provisioned by a test phone and the two pair over
//! an in-memory pairing link first. The conversation is long enough for the
//! classical ratchet (spec section 9) to step once in each direction; the demo
//! fails if it does not. There is no Braid, no radio and no real phone app.
//! Each power loss is followed by five idle minutes, so a rebooted side's
//! post-boot statement (resent every 60 s while owed) can be acknowledged
//! and its sends reopen (D-BOOT; see `cairn_accept::demo`).

use cairn_accept::{demo, run};

fn main() {
    let scenario = demo();
    let outcome = run(&scenario, true);
    println!("Cairn demo: 75 messages each way, 20% frame loss, one power loss on each side, each followed by five idle minutes.");
    println!("(I = the device that scanned, R = the one that displayed; a test phone stands in for the phone app.)\n");
    for line in &outcome.log {
        println!("{line}");
    }
    let s = outcome.stats;
    println!(
        "\nsummary: {} sent, {} delivered, {} frames on the air, {} reboots ({} from injected power loss), {} sends refused, {} ratchet steps, {} violations",
        s.sent,
        s.delivered,
        s.frames,
        s.reboots,
        s.power_losses,
        s.capped + s.send_errors,
        s.steps,
        outcome.violations.len()
    );
    for v in &outcome.violations {
        println!("VIOLATION: {v:?}");
    }
    if s.steps < 2 {
        println!("VIOLATION: fewer than two ratchet steps");
    }
    std::process::exit(i32::from(!outcome.violations.is_empty() || s.steps < 2));
}
