#![no_std]
#![forbid(unsafe_code)]
//! Offline bitcoin over the Cairn mesh, Stage B0 of
//! `docs/superpowers/plans/2026-11-30-offline-bitcoin.md`.
//!
//! **AI-written, unreviewed, regtest only.** Nothing here has been reviewed
//! by a human; it holds no key, spends nothing and makes no security claim.
//! Bitcoin's signatures are not post-quantum and this crate does not change
//! that. Mainnet chain parameters are not in this crate.
//!
//! - [`codec`]: the btc application messages (type 0x03 draft,
//!   `docs/spec-drafts/v0.4/btc-app.md`), strict and versioned.
//! - [`tx`]: transaction parsing, txid, weight, and the offer check.
//! - [`chain`]: headers by proof of work, a bounded regtest header chain,
//!   merkle branches.
//! - [`ladder`]: the payee's status ladder, driven only by checked evidence.

extern crate alloc;

pub mod chain;
pub mod codec;
pub mod hash;
pub mod ladder;
pub mod sig;
pub mod tx;
