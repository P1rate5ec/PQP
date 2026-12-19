//! Flash wear of a message workload (IMPOSSIBLE.md, "Hot-record flash wear").
//! Two nodes, each with its store on a simulated NOR part of 4 KB erase
//! blocks, pair and exchange user messages with no loss. For each node the
//! test counts the frames it sent and received and reads, from the part, the
//! bytes programmed and the blocks erased after the pairing was complete. It
//! prints one `WEAR` line per node; `scripts/flash_wear.py` (`make wear`)
//! turns the lines into years of life. This test asserts only that the
//! workload ran: the 5-year judgment is the script's, outside `make verify`.
//! AI-written, no human review. Not hardware: a simulated part.

mod common;

use cairn_core::node::{InboxConfig, InstallStatus, Node, NodeConfig, Output};
use cairn_core::{Fingerprint, FullSeed, Role, MESHTASTIC};
use cairn_flash::{FlashMedium, Geometry};
use cairn_primitives::{x25519, Entropy, PrimError, SecretBytes};
use common::SimNor;

/// Erase block of the part the wear target names (IMPOSSIBLE.md: "W25Q128JV
/// Rev F (100K erase cycles, 4 KB sectors)").
const ERASE_SIZE: u32 = 4096;
/// Key-ring sectors of this run. No firmware layout fixes it yet; the script
/// prints it with the result.
const RING_SECTORS: u16 = 4;
/// User messages each node sends.
const MESSAGES_EACH: u32 = 300;

/// The draws of `cairn-core`'s node tests: a counter spread over the output.
struct SeqEntropy {
    next: u128,
}

impl Entropy for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        self.next += 1;
        let mut state = self.next;
        for chunk in out.chunks_mut(16) {
            chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
            state = state.wrapping_mul(0x9E37).wrapping_add(1);
        }
        Ok(())
    }
}

type N = Node<FlashMedium<SimNor>, SeqEntropy>;

fn fp(n: u8) -> Fingerprint {
    let mut out = [0x44; 32];
    out[0] = n;
    out
}

/// Fixed test bytes, not specification values (as `cairn-core`'s node tests).
fn seed(role: Role) -> FullSeed {
    let x0 = SecretBytes::new([0x6b; 32]);
    FullSeed {
        role,
        s0: SecretBytes::new([0x5a; 32]),
        th: [0x11; 32],
        fp_i: fp(1),
        fp_r: fp(2),
        x0_public: x25519::public_key(&x0),
        x0_secret: (role == Role::R).then_some(x0),
        b_init: SecretBytes::new([0x7c; 32]),
    }
}

/// A record slot holds the largest hot record of specification §8 ("Record
/// size bound", the figure `InboxConfig::default` computes) plus the 73 bytes
/// of record frame and envelope and this medium's 4-byte length.
fn geometry() -> Geometry {
    let slot_bytes = InboxConfig::default().record_plaintext_bytes + 73 + 4;
    Geometry {
        erase_size: ERASE_SIZE,
        ring_sectors: RING_SECTORS,
        // The global record and the hot and cold record of session 0.
        record_ids: 3,
        blocks_per_record_slot: slot_bytes.div_ceil(ERASE_SIZE) as u16,
    }
}

fn boot(start: u128) -> N {
    let geometry = geometry();
    let nor = SimNor::new(geometry.blocks_needed(), geometry.erase_size);
    let medium = FlashMedium::new(nor, geometry).expect("geometry fits");
    N::boot(
        medium,
        SeqEntropy { next: start },
        NodeConfig::new(MESHTASTIC),
    )
    .expect("boot")
    .0
}

fn frames(outputs: &[Output]) -> Vec<Vec<u8>> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Carrier { frame, .. } => Some(frame.clone()),
            _ => None,
        })
        .collect()
}

fn delivered(outputs: &[Output]) -> usize {
    outputs
        .iter()
        .filter(|output| matches!(output, Output::Deliver { .. }))
        .count()
}

/// Frames a node sent and received, and bodies delivered to it.
#[derive(Default, Clone, Copy)]
struct Count {
    sent: u64,
    received: u64,
    delivered: u64,
}

struct Pair {
    i: N,
    r: N,
    count_i: Count,
    count_r: Count,
}

impl Pair {
    /// Carries `out` (released by I when `from_i`) and every reply to the
    /// other node until nothing is left.
    fn carry(&mut self, from_i: bool, out: Vec<Output>) {
        let mut queue: Vec<(bool, Vec<u8>)> =
            frames(&out).into_iter().map(|f| (from_i, f)).collect();
        while !queue.is_empty() {
            let (to_r, frame) = queue.remove(0);
            let (from, to, node) = if to_r {
                (&mut self.count_i, &mut self.count_r, &mut self.r)
            } else {
                (&mut self.count_r, &mut self.count_i, &mut self.i)
            };
            from.sent += 1;
            to.received += 1;
            let out = node.on_carrier(&frame);
            to.delivered += delivered(&out) as u64;
            queue.extend(frames(&out).into_iter().map(|f| (!to_r, f)));
        }
    }

    fn tick(&mut self, now_ms: u64) {
        let out = self.i.tick(now_ms);
        self.carry(true, out);
        let out = self.r.tick(now_ms);
        self.carry(false, out);
    }
}

/// Bytes programmed, erases, and the erase count of the most erased block.
fn wear(node: &N, programs_from: usize, erases_from: usize) -> (u64, u64, u32, u64) {
    let nor = node.medium().flash();
    let programmed: u64 = nor.programs()[programs_from..]
        .iter()
        .map(|(_, data)| data.len() as u64)
        .sum();
    let erases = &nor.erases()[erases_from..];
    let mut per_block = vec![0u64; geometry().blocks_needed() as usize];
    for block in erases {
        per_block[*block as usize] += 1;
    }
    let (hottest, most) = per_block
        .iter()
        .enumerate()
        .max_by_key(|(_, n)| **n)
        .map(|(block, n)| (block as u32, *n))
        .expect("the layout has blocks");
    (programmed, erases.len() as u64, hottest, most)
}

#[test]
fn wear_of_a_lossless_conversation() {
    let mut pair = Pair {
        i: boot(1),
        r: boot(1_000),
        count_i: Count::default(),
        count_r: Count::default(),
    };
    let hello = pair
        .i
        .install_session(seed(Role::I), InstallStatus::Paired)
        .expect("install I");
    pair.r
        .install_session(seed(Role::R), InstallStatus::Pending)
        .expect("install R");
    pair.carry(true, hello);
    let mut now_ms = 0u64;
    for _ in 0..8 {
        pair.tick(now_ms);
        now_ms += 60_000;
    }
    assert!(
        pair.i.max_user_body(&fp(2)).is_some() && pair.r.max_user_body(&fp(1)).is_some(),
        "the capability exchange opened the gate at both ends"
    );

    // The measurement starts here: pairing and the exchange are not counted.
    let start = |node: &N| {
        let nor = node.medium().flash();
        (nor.programs().len(), nor.erases().len())
    };
    let (start_i, start_r) = (start(&pair.i), start(&pair.r));
    pair.count_i = Count::default();
    pair.count_r = Count::default();

    // Bursts of one to three messages, the direction turning after each
    // burst, a tick of both nodes every 60 s of simulated time between bursts.
    let body = [0x42u8; 40];
    let (mut sent_i, mut sent_r, mut burst, mut i_turn) = (0u32, 0u32, 0u32, true);
    while sent_i < MESSAGES_EACH || sent_r < MESSAGES_EACH {
        burst = burst % 3 + 1;
        for _ in 0..burst {
            if i_turn && sent_i < MESSAGES_EACH {
                let out = pair.i.send(&fp(2), &body).expect("I sends");
                pair.carry(true, out);
                sent_i += 1;
            } else if !i_turn && sent_r < MESSAGES_EACH {
                let out = pair.r.send(&fp(1), &body).expect("R sends");
                pair.carry(false, out);
                sent_r += 1;
            }
        }
        i_turn = !i_turn;
        now_ms += 60_000;
        pair.tick(now_ms);
    }
    assert_eq!(pair.count_i.delivered, u64::from(MESSAGES_EACH));
    assert_eq!(pair.count_r.delivered, u64::from(MESSAGES_EACH));

    let geometry = geometry();
    for (name, node, count, (programs_from, erases_from)) in [
        ("I", &pair.i, pair.count_i, start_i),
        ("R", &pair.r, pair.count_r, start_r),
    ] {
        let (programmed, erases, hottest, most) = wear(node, programs_from, erases_from);
        let frames = count.sent + count.received;
        assert!(frames >= 2 * u64::from(MESSAGES_EACH));
        assert!(programmed > 0 && erases > 0 && most > 0);
        println!(
            "WEAR node={name} frames={frames} sent={} received={} programmed_bytes={programmed} \
             erases={erases} hottest_block={hottest} hottest_block_erases={most} \
             erase_size={} ring_sectors={} blocks_per_record_slot={} blocks={}",
            count.sent,
            count.received,
            geometry.erase_size,
            geometry.ring_sectors,
            geometry.blocks_per_record_slot,
            geometry.blocks_needed(),
        );
    }
}
