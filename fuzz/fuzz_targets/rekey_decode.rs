//! Fuzz target: the C1a rekey machine on what an outsider controls (unit "B",
//! 2026-12-11; AI-written, no human review): the stored cold record (a medium
//! an attacker may have altered) and the CHUNK and ACK plaintexts of accepted
//! frames. Input: u16 record length, the record, then events (one tag byte;
//! CHUNK and ACK take a u8 length and that many bytes).
//! Properties: no panic; every state the machine moves to encodes to a record
//! that decodes back to the same record (commit before release needs the
//! committed bytes to reload); the epoch never goes back.
#![no_main]

use cairn_core::rekey::{params_for, Event, Rekey};
use cairn_core::{Role, MESHTASTIC};
use cairn_primitives::{CheckedEntropy, Entropy, PrimError, SecretBytes};
use libfuzzer_sys::fuzz_target;

/// splitmix64: distinct draws, so the repeated-draw check never refuses.
struct Mix(u64);
impl Entropy for Mix {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        for b in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            b.copy_from_slice(&z.to_le_bytes()[..b.len()]);
        }
        Ok(())
    }
}

fn reloads(st: &Rekey) {
    let bytes = st.encode();
    let back = Rekey::decode(&bytes).expect("an encoded state decodes");
    assert_eq!(back.encode(), bytes, "decode(encode(s)) re-encodes differently");
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let len = usize::from(u16::from_be_bytes([data[0], data[1]])).min(data.len() - 2);
    let (record, mut events) = data[2..].split_at(len);
    let mut st = match Rekey::decode(record) {
        Ok(st) => {
            reloads(&st);
            st
        }
        Err(_) => {
            let role = if data[2] & 1 == 0 { Role::I } else { Role::R };
            Rekey::init(role, SecretBytes::new([data[2]; 32])).expect("init")
        }
    };
    let p = params_for(&MESHTASTIC);
    let mut rng = CheckedEntropy::new(Mix(u64::from(data[0])));
    while let Some((&tag, tail)) = events.split_first() {
        events = tail;
        let ev = match tag % 7 {
            0 => Event::Due,
            1 => Event::Slot,
            2 => Event::Refill,
            5 => Event::Propose,
            6 => Event::PeerAbsorb,
            k => {
                let Some((&n, tail)) = events.split_first() else { return };
                let n = usize::from(n).min(tail.len());
                let (body, tail) = tail.split_at(n);
                events = tail;
                if k == 3 {
                    Event::Chunk(body)
                } else {
                    Event::Ack(body)
                }
            }
        };
        let with_rng = tag & 0x80 == 0;
        let step = if with_rng {
            st.on_event(&p, ev, Some(&mut rng))
        } else {
            st.on_event::<Mix>(&p, ev, None)
        };
        if let Ok(step) = step {
            assert!(step.next.epoch() >= st.epoch(), "epoch went back");
            reloads(&step.next);
            st = step.next;
        }
    }
});
