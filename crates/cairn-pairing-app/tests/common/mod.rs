//! Shared test helpers: a deterministic random source that logs every draw, and a
//! byte-window search.
#![allow(dead_code)]

use cairn_pairing_app::{AppError, RandomSource};
use cairn_primitives::hash::sha256;

/// Deterministic: draw `n` is SHA-256(seed || n) repeated. Logs every draw in order,
/// so a test knows which bytes became which secret.
pub struct LogRng {
    pub seed: u64,
    pub draws: Vec<Vec<u8>>,
}

impl LogRng {
    pub fn new(seed: u64) -> Self {
        LogRng {
            seed,
            draws: Vec::new(),
        }
    }
}

impl RandomSource for LogRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), AppError> {
        let n = self.draws.len() as u64;
        for (i, chunk) in out.chunks_mut(32).enumerate() {
            let block = sha256(&[
                &self.seed.to_be_bytes(),
                &n.to_be_bytes(),
                &(i as u64).to_be_bytes(),
            ]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.draws.push(out.to_vec());
        Ok(())
    }
}

/// A source that returns the same byte everywhere (a stuck RNG).
pub struct StuckRng;

impl RandomSource for StuckRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), AppError> {
        out.fill(0);
        Ok(())
    }
}

/// Window length for the leak search: 8 bytes of a 32-byte random secret are 64 bits,
/// so an accidental match in a dump of a few hundred kilobytes is negligible.
pub const WINDOW: usize = 8;

/// The first offset in `hay` where any `WINDOW`-byte window of `secret` appears.
pub fn find_window(hay: &[u8], secret: &[u8]) -> Option<(usize, usize)> {
    if secret.len() < WINDOW || hay.len() < WINDOW {
        return None;
    }
    let windows: std::collections::HashMap<&[u8], usize> = secret
        .windows(WINDOW)
        .enumerate()
        .map(|(i, w)| (w, i))
        .collect();
    hay.windows(WINDOW)
        .enumerate()
        .find_map(|(at, w)| windows.get(w).map(|&s| (at, s)))
}

pub const PASS: &[u8] = b"correct horse battery staple";
pub const NOW: u64 = 1_800_000_000;
pub const NOT_AFTER: u64 = 1_900_000_000;
