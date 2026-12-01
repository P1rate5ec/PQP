//! Plan unit U4 (`docs/superpowers/plans/2026-11-25-p-eq-qp.md`; assessment
//! finding F2): a capped sender is driven by `Node::tick` alone. Specification
//! §7.6 "Send cap" (a capped sender "sends one fresh RESYNC under rule (e),
//! and then retransmits its most recent RESYNC byte-identically at the
//! carrier's pacing until it is no longer capped"), "Reply rule (f)" and
//! "What this gives" claim (3); ruling R7-C7; decisions.md 2026-11-23 M3
//! item 3 (the pacing is `NodeConfig::capped_resync_gap_ms`).
//!
//! Every state here is reached by real traffic through `Node`: I sends until
//! `send` returns `Capped` while every frame of R is lost, so I never hears an
//! acknowledgement; R misses I's last frames. Recovery then runs on `tick`
//! and the carrier only: no application send is made until the cap is
//! released.
#![forbid(unsafe_code)]

mod node_support;

use cairn_core::node::{Output, Status};
use cairn_core::CoreError;
use node_support::*;

/// RESYNC frame type (§7.1 table of types: 0x05).
const RESYNC: u8 = 0x05;
/// `NodeConfig::new`'s `capped_resync_gap_ms` (the node tests do not change it).
const CAP_GAP_MS: u64 = 60_000;
/// How often the tests call `tick`.
const TICK_MS: u64 = 1_000;
const I: usize = 0;
const R: usize = 1;

/// Two nodes and a link per direction that the test controls.
struct Net {
    nodes: [Option<N>; 2],
    now: u64,
    up: [bool; 2],
    /// Drop the next `n` frames each side outputs, link up or not.
    drop_next: [usize; 2],
    /// Every frame each side output, with the time.
    sent: [Vec<(u64, Vec<u8>)>; 2],
    delivered: [Vec<Vec<u8>>; 2],
    shown: [Vec<(u64, Status)>; 2],
    boots: u128,
    /// The time each node's monotonic timer started; with `restart`, a
    /// reboot starts it again at 0, as on a device.
    base: [u64; 2],
    restart: bool,
}

impl Net {
    fn new() -> Self {
        let (i, r) = pair();
        Self {
            nodes: [Some(i), Some(r)],
            now: 0,
            up: [true, true],
            drop_next: [0, 0],
            sent: [Vec::new(), Vec::new()],
            delivered: [Vec::new(), Vec::new()],
            shown: [Vec::new(), Vec::new()],
            boots: 10_000,
            base: [0, 0],
            restart: false,
        }
    }

    fn node(&mut self, side: usize) -> &mut N {
        self.nodes[side].as_mut().expect("node powered")
    }

    fn peer_of(side: usize) -> [u8; 32] {
        fp(if side == I { 2 } else { 1 })
    }

    /// Route `outputs` of `side`, and whatever the frames cause, until quiet.
    fn route(&mut self, side: usize, outputs: Vec<Output>) {
        let mut queue = vec![(side, outputs)];
        while let Some((from, outputs)) = queue.pop() {
            for output in outputs {
                match output {
                    Output::Carrier { peer, frame } => {
                        assert_eq!(peer, Self::peer_of(from));
                        self.sent[from].push((self.now, frame.clone()));
                        if self.drop_next[from] > 0 {
                            self.drop_next[from] -= 1;
                            continue;
                        }
                        if !self.up[from] {
                            continue;
                        }
                        let to = 1 - from;
                        let out = self.node(to).on_carrier(&frame);
                        queue.push((to, out));
                    }
                    Output::Deliver { peer, body } => {
                        assert_eq!(peer, Self::peer_of(from));
                        self.delivered[from].push(body);
                    }
                    Output::Status { status, .. } => self.shown[from].push((self.now, status)),
                    other => panic!("unexpected output {other:?}"),
                }
            }
        }
    }

    fn send(&mut self, side: usize, body: &[u8]) -> Result<(), CoreError> {
        let peer = Self::peer_of(side);
        let out = self.node(side).send(&peer, body)?;
        self.route(side, out);
        Ok(())
    }

    /// Advance the clock to `t` and tick both nodes, I first.
    fn tick_to(&mut self, t: u64) {
        self.now = t;
        for side in [I, R] {
            let local = t - self.base[side];
            let out = self.node(side).tick(local);
            self.route(side, out);
        }
    }

    /// Tick every `TICK_MS` until `done` holds or `limit` ms passed; the
    /// time it held, if it did.
    fn tick_until(&mut self, limit: u64, done: impl Fn(&mut Self) -> bool) -> Option<u64> {
        let end = self.now + limit;
        while self.now < end {
            self.tick_to(self.now + TICK_MS);
            if done(self) {
                return Some(self.now);
            }
        }
        None
    }

    /// Power loss on `side`: RAM gone, the medium booted again.
    fn reboot(&mut self, side: usize) {
        self.boots += 1;
        let node = self.nodes[side].take().expect("node powered");
        let (node, out) = boot(node.into_medium().reboot(), self.boots);
        if self.restart {
            self.base[side] = self.now;
        }
        self.nodes[side] = Some(node);
        self.route(side, out);
    }

    fn capped(&mut self) -> bool {
        view(self.node(I), fp(2)).capped
    }

    fn released(&self) -> usize {
        let shown = self.shown[I].iter();
        shown.filter(|(_, s)| *s == Status::CapReleased).count()
    }

    fn writes(&mut self, side: usize) -> u64 {
        self.node(side).medium().mutations()
    }
}

fn body(n: u32) -> Vec<u8> {
    format!("I#{n:05}").into_bytes()
}

/// I sends until `Capped` while R's frames are all lost; R receives all of
/// I's frames but the last `missed`. Returns the number of bodies I sent.
/// The link is then up again in both directions.
fn cap_i(net: &mut Net, missed: usize) -> u32 {
    net.up = [false, false];
    let mut n = 0u32;
    loop {
        match net.send(I, &body(n)) {
            Ok(()) => n += 1,
            Err(CoreError::Capped) => break,
            Err(error) => panic!("send {n}: {error:?}"),
        }
    }
    assert!(net.capped(), "I is capped");
    // R hears I's frames in order, all but the last `missed`. Its own frames
    // (rule (c), (g) RESYNCs) are lost: R's link stays down for this.
    let frames: Vec<Vec<u8>> = net.sent[I].iter().map(|(_, f)| f.clone()).collect();
    let keep = frames.len().saturating_sub(missed);
    for frame in &frames[..keep] {
        let out = net.node(R).on_carrier(frame);
        net.route(R, out);
    }
    net.up = [true, true];
    n
}

/// After the release: `count` new messages from I, each delivered once.
fn sends_after_release(net: &mut Net, first: u32, count: u32) {
    // D-BOOT (owner's ruling 2026-11-30): after a reboot I's sends are refused (K-09)
    // until R has acknowledged I's boot statement, which the ticks carry once the cap
    // is released (a statement resend every 60 s); no send is made before that.
    if net.node(I).max_user_body(&fp(2)).is_none() {
        let open = net.tick_until(20 * CAP_GAP_MS, |n| {
            n.node(I).max_user_body(&fp(2)).is_some()
        });
        assert!(open.is_some(), "the gate reopened by tick alone");
    }
    for n in first..first + count {
        net.send(I, &body(n)).expect("I sends after the release");
    }
}

/// No body delivered twice, every body delivered was sent, and every body
/// sent after the release (`from..to`) was delivered.
fn delivered_once(net: &Net, sent: u32, from: u32) {
    let got = &net.delivered[R];
    let mut seen = std::collections::BTreeSet::new();
    for b in got {
        assert!(seen.insert(b.clone()), "delivered twice: {b:?}");
        let n: u32 = std::str::from_utf8(&b[2..]).unwrap().parse().unwrap();
        assert!(n < sent, "never sent: {b:?}");
    }
    for n in from..sent {
        assert!(
            seen.contains(&body(n)),
            "message {n} after the release lost"
        );
    }
}

/// Every frame I output from `since` on, while it was capped, is a RESYNC.
fn only_resyncs_since(net: &Net, since: usize) -> usize {
    let frames = &net.sent[I][since..];
    for (t, frame) in frames {
        assert_eq!(
            frame[0], RESYNC,
            "I sent type {:#x} while capped at {t}",
            frame[0]
        );
    }
    frames.len()
}

// ---------------------------------------------------------------- tests

/// F2, claim (3): with the last frames lost to R and nothing heard from R,
/// I's capped announcement and R's reply run on `tick` and the carrier only.
/// The cap is released within one capped gap of the link coming back,
/// `CapReleased` is shown once, and I's later messages are delivered once.
#[test]
fn a_capped_sender_whose_peer_missed_frames_recovers_by_tick_alone() {
    let mut net = Net::new();
    let sent = cap_i(&mut net, 40);
    let mark = net.sent[I].len();
    let start = net.now;
    let at = net.tick_until(10 * CAP_GAP_MS, |n| !n.capped());
    let at = at.expect("released by tick alone");
    assert!(at - start <= CAP_GAP_MS, "released after {} ms", at - start);
    assert_eq!(net.released(), 1);
    only_resyncs_since(&net, mark);
    sends_after_release(&mut net, sent, 50);
    delivered_once(&net, sent + 50, sent);
}

/// U4 "lost first RESYNC": the rule (e) announcement is lost; the next
/// byte-identical copy, one capped gap later, releases the cap.
#[test]
fn a_lost_capped_announcement_is_retransmitted_by_tick() {
    let mut net = Net::new();
    let sent = cap_i(&mut net, 3);
    let mark = net.sent[I].len();
    net.drop_next[I] = 1;
    let start = net.now;
    let at = net.tick_until(10 * CAP_GAP_MS, |n| !n.capped());
    let at = at.expect("released by tick alone");
    assert!(
        at - start <= 2 * CAP_GAP_MS,
        "released after {} ms",
        at - start
    );
    let copies = only_resyncs_since(&net, mark);
    assert_eq!(copies, 2, "the announcement and one copy");
    assert_eq!(
        net.sent[I][mark].1,
        net.sent[I][mark + 1].1,
        "byte-identical"
    );
    assert_eq!(net.released(), 1);
    sends_after_release(&mut net, sent, 40);
    delivered_once(&net, sent + 40, sent);
}

/// U4 "lost retransmission": the announcement and the next two copies are
/// lost; I keeps retransmitting, one copy per capped gap, and the fourth
/// frame releases it.
#[test]
fn lost_retransmissions_are_retried_at_the_capped_pace() {
    let mut net = Net::new();
    let sent = cap_i(&mut net, 1);
    let mark = net.sent[I].len();
    net.drop_next[I] = 3;
    let start = net.now;
    let at = net.tick_until(10 * CAP_GAP_MS, |n| !n.capped());
    let at = at.expect("released by tick alone");
    assert!(
        at - start <= 4 * CAP_GAP_MS,
        "released after {} ms",
        at - start
    );
    let frames = &net.sent[I][mark..];
    assert_eq!(frames.len(), 4);
    for pair in frames.windows(2) {
        assert_eq!(pair[0].1, pair[1].1, "byte-identical");
        assert!(pair[1].0 - pair[0].0 >= CAP_GAP_MS, "faster than the pace");
    }
    assert_eq!(net.released(), 1);
    sends_after_release(&mut net, sent, 40);
    delivered_once(&net, sent + 40, sent);
}

/// The reply is lost: R's limiter (§7.6 rule (f): one reply per 60 seconds,
/// doubling) and I's pace still meet, and the stated bound holds. With the
/// first k replies lost the release comes by the spec's (k+1)-th reply time
/// (0, 60, 180, 420, 900 seconds, line 606) plus one capped gap.
#[test]
fn lost_replies_delay_release_only_within_the_limiter_schedule() {
    // §7.6 line 606: replies at 0, 60, 180, 420, 900 and 1,860 seconds.
    const REPLY_AT_S: [u64; 6] = [0, 60, 180, 420, 900, 1_860];
    for (lost, reply_at_s) in REPLY_AT_S.into_iter().enumerate().take(5) {
        let mut net = Net::new();
        let sent = cap_i(&mut net, 2);
        net.drop_next[R] = lost;
        let start = net.now;
        let bound = reply_at_s * 1_000 + 2 * CAP_GAP_MS;
        let at = net.tick_until(4 * 3_600_000, |n| !n.capped());
        let at = at.unwrap_or_else(|| panic!("{lost} lost replies: never released"));
        assert!(
            at - start <= bound,
            "{lost} lost replies: released after {} ms, bound {bound}",
            at - start
        );
        assert_eq!(net.released(), 1);
        sends_after_release(&mut net, sent, 10);
        delivered_once(&net, sent + 10, sent);
    }
}

/// U4 "reboot while capped": I loses power after its announcement was lost,
/// boots capped and is released by `tick` alone; also after many reboots, so
/// the headroom of fresh RESYNCs (blocks up to A + 255) is spent and the boot
/// can only retransmit.
#[test]
fn a_sender_rebooted_while_capped_recovers_by_tick_alone() {
    for (reboots, restart) in [(1usize, false), (20, false), (1, true), (20, true)] {
        let mut net = Net::new();
        net.restart = restart;
        let sent = cap_i(&mut net, 5);
        net.up[I] = false;
        for _ in 0..reboots {
            net.tick_to(net.now + CAP_GAP_MS);
            net.reboot(I);
            assert!(net.capped(), "capped after the boot");
            assert_eq!(net.send(I, b"refused"), Err(CoreError::Capped));
        }
        let mark = net.sent[I].len();
        net.up[I] = true;
        let start = net.now;
        let at = net.tick_until(10 * CAP_GAP_MS, |n| !n.capped());
        let at = at.unwrap_or_else(|| panic!("{reboots} reboots: never released"));
        assert!(
            at - start <= CAP_GAP_MS,
            "{reboots} reboots: {} ms",
            at - start
        );
        only_resyncs_since(&net, mark);
        sends_after_release(&mut net, sent, 20);
        delivered_once(&net, sent + 20, sent);
    }
}

/// The peer reboots while I is capped: R's limiter restarts (line 606) and
/// R still answers I's next copy.
#[test]
fn the_peer_rebooting_while_the_sender_is_capped_does_not_stall_it() {
    let mut net = Net::new();
    let sent = cap_i(&mut net, 4);
    net.drop_next[R] = 1;
    net.tick_until(2 * CAP_GAP_MS, |n| !n.sent[R].is_empty());
    assert!(net.capped(), "the reply was lost");
    net.reboot(R);
    let start = net.now;
    let at = net.tick_until(10 * CAP_GAP_MS, |n| !n.capped());
    let at = at.expect("released by tick alone");
    assert!(
        at - start <= 2 * CAP_GAP_MS,
        "released after {} ms",
        at - start
    );
    sends_after_release(&mut net, sent, 20);
    delivered_once(&net, sent + 20, sent);
}

/// No busy traffic: a capped sender whose peer never answers sends one frame
/// per capped gap and writes nothing for the copies; between gaps it sends
/// nothing. Two idle sessions that are not capped send and write nothing.
#[test]
fn a_capped_sender_with_nothing_due_is_quiet() {
    let mut net = Net::new();
    cap_i(&mut net, 0);
    net.up = [false, false];
    // The announcement is fresh (one commit); let it go first.
    net.tick_until(2 * CAP_GAP_MS, |n| {
        !n.sent[I].is_empty() && n.sent[I].last().unwrap().0 > 0
    });
    let mark = net.sent[I].len();
    let writes = net.writes(I);
    let start = net.now;
    let hour = 3_600_000;
    net.tick_until(hour, |_| false);
    let copies = only_resyncs_since(&net, mark);
    assert!(
        copies as u64 <= hour / CAP_GAP_MS + 1,
        "{copies} copies in an hour"
    );
    assert!(copies >= 1, "a capped sender must keep retransmitting");
    for (t, frame) in &net.sent[I][mark..] {
        assert_eq!(*frame, net.sent[I][mark - 1].1, "not byte-identical at {t}");
        assert!(*t >= start);
    }
    assert_eq!(net.writes(I), writes, "a byte-identical copy wrote");
    assert!(net.capped());

    // Released, then idle: nothing at all.
    net.up = [true, true];
    net.tick_until(10 * CAP_GAP_MS, |n| !n.capped())
        .expect("released");
    // M5-WIRE: the thousands of user frames made the C1a rekey due (draft
    // §8 DUE, 200 user-body frames); its epoch runs and ends first.
    net.tick_until(3_600_000, |_| false);
    let marks = [net.sent[I].len(), net.sent[R].len()];
    let writes = [net.writes(I), net.writes(R)];
    net.tick_until(hour, |_| false);
    assert_eq!(
        [net.sent[I].len(), net.sent[R].len()],
        marks,
        "idle traffic"
    );
    assert_eq!([net.writes(I), net.writes(R)], writes, "idle writes");
}

/// A capped sender never sends new data while capped: every send is refused
/// with nothing written, every frame it outputs until the release is a
/// RESYNC, and R delivers nothing new in that time.
#[test]
fn a_capped_sender_never_sends_data_while_capped() {
    let mut net = Net::new();
    cap_i(&mut net, 10);
    let mark = net.sent[I].len();
    let got = net.delivered[R].len();
    net.drop_next[I] = 2;
    loop {
        let writes = net.writes(I);
        assert_eq!(net.send(I, b"while capped"), Err(CoreError::Capped));
        assert_eq!(net.writes(I), writes, "a capped send wrote");
        if !net.capped() {
            break;
        }
        assert!(net.now < 10 * CAP_GAP_MS, "never released");
        net.tick_to(net.now + TICK_MS);
        if !net.capped() {
            break;
        }
    }
    only_resyncs_since(&net, mark);
    assert_eq!(
        net.delivered[R].len(),
        got,
        "R delivered while I was capped"
    );
    assert!(!net.delivered[R].iter().any(|b| b == b"while capped"));
}

/// Both sides capped: each sent until `Capped` and heard nothing. With the
/// link back, ticks alone release both ("two capped parties stop once each
/// reply has raised the other's A", line 606), the exchange then stops, and
/// both deliver each other's later messages once.
#[test]
fn two_capped_parties_release_each_other_by_tick_alone() {
    let mut net = Net::new();
    net.up = [false, false];
    for side in [I, R] {
        let mut n = 0u32;
        while net.send(side, &body(n)).is_ok() {
            n += 1;
        }
        assert!(view(net.node(side), Net::peer_of(side)).capped);
    }
    net.up = [true, true];
    let both = |n: &mut Net| !view(n.node(I), fp(2)).capped && !view(n.node(R), fp(1)).capped;
    let start = net.now;
    let at = net
        .tick_until(10 * CAP_GAP_MS, both)
        .expect("both released");
    assert!(
        at - start <= 2 * CAP_GAP_MS,
        "released after {} ms",
        at - start
    );
    // M5-WIRE: the user frames made the C1a rekey due (draft §8 DUE); its
    // epoch runs and ends first.
    net.tick_until(3_600_000, |_| false);
    let marks = [net.sent[I].len(), net.sent[R].len()];
    net.tick_until(3_600_000, |_| false);
    assert_eq!(
        [net.sent[I].len(), net.sent[R].len()],
        marks,
        "they kept talking"
    );
    let got = [net.delivered[I].len(), net.delivered[R].len()];
    for n in 0..20u32 {
        net.send(I, &body(90_000 + n)).unwrap();
        net.send(R, &body(90_000 + n)).unwrap();
    }
    assert_eq!(net.delivered[R].len(), got[1] + 20);
    assert_eq!(net.delivered[I].len(), got[0] + 20);
}

/// A timer that went back (a reset without a reboot) restarts the capped
/// interval: it never blocks the retransmission longer than one gap
/// (`gap_passed`; §7.6: the timer is rate only).
#[test]
fn a_timer_that_went_back_does_not_hold_the_retransmission() {
    let mut net = Net::new();
    let sent = cap_i(&mut net, 2);
    net.up[I] = false;
    net.tick_to(10 * CAP_GAP_MS);
    assert!(net.capped());
    // I's monotonic timer reads 0 from here on; its last frame was at 600 s.
    net.base[I] = net.now;
    net.up[I] = true;
    let start = net.now;
    let at = net.tick_until(20 * CAP_GAP_MS, |n| !n.capped());
    let at = at.expect("released by tick alone");
    assert!(at - start <= CAP_GAP_MS, "released after {} ms", at - start);
    sends_after_release(&mut net, sent, 10);
    delivered_once(&net, sent + 10, sent);
}

/// Rule (e) "on becoming capped" is also met by a receipt: a capped sender
/// that has not announced yet and accepts a frame from the peer announces in
/// that call, and the peer's reply releases it with no tick at all. R heard
/// none of I's frames here, so it sent nothing and its message is one I's
/// window recognises (a message of a block R announced in a lost RESYNC is
/// not, §7.6 claim (1)).
#[test]
fn a_receipt_carries_the_capped_announcement() {
    let mut net = Net::new();
    let sent = cap_i(&mut net, usize::MAX);
    let mark = net.sent[I].len();
    net.send(R, b"R#00001").expect("R is not capped");
    assert!(!net.capped(), "released without a tick");
    assert_eq!(net.released(), 1);
    assert!(net.delivered[I].iter().any(|b| b == b"R#00001"));
    let frames = &net.sent[I][mark..];
    assert!(!frames.is_empty() && frames.iter().all(|(_, f)| f[0] == RESYNC));
    sends_after_release(&mut net, sent, 10);
    delivered_once(&net, sent + 10, sent);
}
