//! Seeded scenarios.

use cairn_sim::{LossModel, BURSTY_20, BURSTY_40};
use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// One step of a conversation. `side` is 0 (I) or 1 (R).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The application sends a body of `len` bytes (at least 8).
    Send { side: u8, len: usize },
    /// Arm power loss on `side` at its `after`-th next medium mutation.
    PowerLoss { side: u8, after: u64, torn: bool },
    /// A one-way outage: every frame `lost_from` sends is lost from here
    /// until a send of the other side is refused at the send cap (spec 7.6);
    /// from that refusal on both directions carry frames again. Only
    /// [`generate_capped`] plans one.
    Outage { lost_from: u8 },
    /// `side` reboots from its kept medium: a clean power cycle. It counts in
    /// `Stats::reboots` and never in `Stats::power_losses`, and it does not
    /// consume or drop a fault a [`Step::PowerLoss`] armed: that fault stays
    /// armed for the store operation it was planned for: it is re-armed at its
    /// planned mutation index, and if the boot's own writes passed that index
    /// it strikes at the next write. If it has not struck when the
    /// steps end, the drain reboots that node and counts that power loss, as
    /// for any medium still armed.
    /// With `lose_boot_resync`, the RESYNC frame the boot itself releases,
    /// its boot RESYNC (spec 7.6 rule (a)), is lost before the channel, as an
    /// outage loses a frame. A boot that releases no RESYNC drops nothing:
    /// no later frame is lost for this step. Only
    /// [`generate_lost_boot_resync`] plans one.
    Reboot { side: u8, lose_boot_resync: bool },
    /// `ms` milliseconds pass with no send: both nodes are ticked and the
    /// channels pumped once a second (the drain's pace), so timer-driven
    /// frames (a statement resend, a RESYNC repeat) can go out and be
    /// answered. Nothing is sent by the application.
    Wait { ms: u64 },
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub seed: u64,
    pub loss: LossModel,
    pub duplicate_ppm: u32,
    pub steps: Vec<Step>,
}

/// A cell of the acceptance matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    /// 0, 20 or 40.
    pub loss_pct: u32,
    pub bursty: bool,
}

impl Cell {
    #[must_use]
    pub fn loss_model(self) -> LossModel {
        match (self.loss_pct, self.bursty) {
            (20, true) => BURSTY_20,
            (40, true) => BURSTY_40,
            (pct, _) => LossModel::Independent {
                loss_ppm: pct * 10_000,
            },
        }
    }
}

/// The idle time after each power loss in [`demo`]: five minutes.
pub const DEMO_WAIT_MS: u64 = 5 * 60_000;

/// The conversation of `make demo` (`src/bin/demo.rs`): 75 messages each
/// way at 20% independent frame loss, seed 11, a torn power loss on I at
/// its fourth message and a clean one on R at its seventh. Long enough for
/// the classical ratchet (spec section 9) to step in each direction.
///
/// Each power loss is followed by [`DEMO_WAIT_MS`] with no send. Since
/// D-BOOT (draft v0.4 §7.8.5 "After a boot") a rebooted side refuses sends
/// (K-09) until the peer acknowledges its post-boot statement, and a lost
/// statement is resent on the timer (60 s while the boot is owed). The
/// messages are 400 ms apart, so without the pause a lost statement left
/// both sides refusing for the rest of the conversation.
#[must_use]
pub fn demo() -> Scenario {
    let mut steps = Vec::new();
    for n in 0..150u8 {
        let side = n % 2;
        if n == 6 {
            steps.push(Step::PowerLoss {
                side: 0,
                after: 2,
                torn: true,
            });
        }
        if n == 13 {
            steps.push(Step::PowerLoss {
                side: 1,
                after: 1,
                torn: false,
            });
        }
        steps.push(Step::Send {
            side,
            len: 8 + usize::from(n % 80),
        });
        if n == 6 || n == 13 {
            steps.push(Step::Wait { ms: DEMO_WAIT_MS });
        }
    }
    Scenario {
        seed: 11,
        loss: LossModel::Independent { loss_ppm: 200_000 },
        duplicate_ppm: 0,
        steps,
    }
}

/// A conversation of 20 to 120 messages, with one to four seeded power losses
/// on either node.
#[must_use]
pub fn generate(seed: u64, cell: Cell) -> Scenario {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x5343_454E_4152_494F);
    let messages = 20 + (rng.next_u64() % 101) as usize;
    let losses = 1 + (rng.next_u64() % 4) as usize;
    let mut at: Vec<usize> = (0..losses)
        .map(|_| (rng.next_u64() % messages as u64) as usize)
        .collect();
    at.sort_unstable();
    let mut steps = Vec::new();
    for m in 0..messages {
        for _ in at.iter().filter(|&&i| i == m) {
            steps.push(Step::PowerLoss {
                side: (rng.next_u64() & 1) as u8,
                after: rng.next_u64() % 10,
                torn: rng.next_u64() & 1 == 1,
            });
        }
        steps.push(Step::Send {
            side: (rng.next_u64() & 1) as u8,
            len: 8 + (rng.next_u64() % 90) as usize,
        });
    }
    Scenario {
        seed,
        loss: cell.loss_model(),
        duplicate_ppm: 20_000,
        steps,
    }
}

/// Sends I plans during the outage of [`generate_capped`]. The cap (spec
/// 7.6) refuses a user frame in block 240 beyond the largest block R has
/// acknowledged; with nothing heard from R that is 240 blocks of 32 entries
/// (7,680), so 8,000 reach it with room to spare. The sends left once the cap
/// is reached are refused until it is released, then go on as usual.
pub const CAPPED_SENDS: usize = 8_000;

/// `count` sends, each from a seeded side with a seeded length.
fn two_way(rng: &mut ChaCha8Rng, steps: &mut Vec<Step>, count: usize) {
    for _ in 0..count {
        steps.push(Step::Send {
            side: (rng.next_u64() & 1) as u8,
            len: 8 + (rng.next_u64() % 90) as usize,
        });
    }
}

/// A conversation in which I reaches the send cap and recovers (U11). No
/// loss, no power loss. A short two-way prelude; then a one-way outage that
/// loses every frame R sends ([`Step::Outage`]) while I sends
/// [`CAPPED_SENDS`] messages, so I never hears an acknowledgement and its
/// sends are refused at the cap; the outage ends at the first refusal; then a
/// two-way tail and the drain. R plans no send during the outage, so every
/// message accepted from either side has its frames carried.
#[must_use]
pub fn generate_capped(seed: u64) -> Scenario {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x4341_5050_4544_0000);
    let mut steps = Vec::new();
    let prelude = 4 + (rng.next_u64() % 9) as usize;
    two_way(&mut rng, &mut steps, prelude);
    steps.push(Step::Outage { lost_from: 1 });
    for _ in 0..CAPPED_SENDS {
        steps.push(Step::Send {
            side: 0,
            len: 8 + (rng.next_u64() % 90) as usize,
        });
    }
    let tail = 10 + (rng.next_u64() % 21) as usize;
    two_way(&mut rng, &mut steps, tail);
    Scenario {
        seed,
        loss: LossModel::Independent { loss_ppm: 0 },
        duplicate_ppm: 20_000,
        steps,
    }
}

/// The fewest messages R sends in [`generate_lost_boot_resync`] once I can no
/// longer read it. R's messages stay below one block of 32 entries, so R
/// reaches no block start (where a RESYNC of its own could heal I) during
/// them.
pub const LOST_RESYNC_SENDS: usize = 20;

/// A conversation in which a lost boot RESYNC leaves I unable to read R
/// (U11, frozen spec 7.6; `stages/03_verify/output/u11_resync_stall_trace.md`,
/// section 7). No channel loss, no duplicates, no power loss.
///
/// 1. A two-way prelude, the sides alternating, I first: I reads R's
///    current block b.
/// 2. R reboots twice, with no step of R's between ([`Step::Reboot`]). A
///    reboot moves the sender to its leased block, one past its current one.
///    The first reboot moves R to b + 1, still in I's look-ahead (blocks b
///    and b + 1); its boot RESYNC at b + 1 is delivered and does not move
///    I's b (only a RESYNC beyond b + 1 does). The second reboot moves R to
///    b + 2, and its boot RESYNC, the one frame that would move I there, is
///    lost. From here every frame R sends finds no tag at I.
/// 3. R sends [`LOST_RESYNC_SENDS`] to 24 messages: each `send` returns Ok,
///    each frame reaches I, and I reads none.
/// 4. A short two-way tail, then the ordinary drain. R hears I throughout,
///    so R's rule (b) never fires. In seeds 1 to 3 the dead direction ends in
///    the drain when both sides step to epoch 1 (I, the turn holder of
///    epoch 0, proposes after 32 message frames); no RESYNC of I's is sealed.
///
/// Its own random stream, so no other generator's output changes.
#[must_use]
pub fn generate_lost_boot_resync(seed: u64) -> Scenario {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x4C4F_5354_5253_594E);
    let mut steps = Vec::new();
    let prelude = 4 + 2 * (rng.next_u64() % 4) as usize;
    for m in 0..prelude {
        steps.push(Step::Send {
            side: (m & 1) as u8,
            len: 8 + (rng.next_u64() % 90) as usize,
        });
    }
    steps.push(Step::Reboot {
        side: 1,
        lose_boot_resync: false,
    });
    steps.push(Step::Reboot {
        side: 1,
        lose_boot_resync: true,
    });
    let burst = LOST_RESYNC_SENDS + (rng.next_u64() % 5) as usize;
    for _ in 0..burst {
        steps.push(Step::Send {
            side: 1,
            len: 8 + (rng.next_u64() % 90) as usize,
        });
    }
    let tail = 4 + (rng.next_u64() % 5) as usize;
    two_way(&mut rng, &mut steps, tail);
    Scenario {
        seed,
        loss: LossModel::Independent { loss_ppm: 0 },
        duplicate_ppm: 0,
        steps,
    }
}

/// M5-WIRE: the user messages each side sends before a `pq` conversation
/// counts as long enough to complete a C1a rekey epoch: 200 user-body frames
/// make it due (draft `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §8 DUE) and 200
/// more refill a spent allowance (T11), on both sides (the ek sender sends
/// EK, the ek receiver CT).
pub const PQ_LONG_SENDS: u64 = 400;

/// M5-WIRE: a conversation of 1,000 messages from seeded sides with one or
/// two seeded power losses, at 20% independent loss: long enough that both
/// sides usually pass [`PQ_LONG_SENDS`]. Its own random stream.
#[must_use]
pub fn generate_pq(seed: u64) -> Scenario {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x5051_4550_4F43_4800);
    let messages = 1_000usize;
    let losses = 1 + (rng.next_u64() % 2) as usize;
    let at: Vec<usize> = (0..losses)
        .map(|_| (rng.next_u64() % messages as u64) as usize)
        .collect();
    let mut steps = Vec::new();
    for m in 0..messages {
        for _ in at.iter().filter(|&&i| i == m) {
            steps.push(Step::PowerLoss {
                side: (rng.next_u64() & 1) as u8,
                after: rng.next_u64() % 10,
                torn: rng.next_u64() & 1 == 1,
            });
        }
        steps.push(Step::Send {
            side: (rng.next_u64() & 1) as u8,
            len: 8 + (rng.next_u64() % 90) as usize,
        });
    }
    Scenario {
        seed,
        loss: LossModel::Independent { loss_ppm: 200_000 },
        duplicate_ppm: 20_000,
        steps,
    }
}
