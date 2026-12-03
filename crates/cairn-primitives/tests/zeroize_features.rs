//! Cross-family reviews (Kimi item 1, Grok section 3): the pinned hash and MAC
//! crates wipe their working state when dropped. `sha3` and `sha2` 0.11/0.12
//! do so only with their `zeroize` feature (and `hmac` 0.13's pads are `sha2`
//! cores), so these compile-time checks fail without it. AI-written, no human
//! review. They show the feature is on, not that every copy is wiped: values
//! the libraries return by value, stack copies, and `x-wing`'s own SHAKE state
//! (the `shake` crate, whose feature `x-wing` 0.1.1 does not enable) are not
//! covered. See the README's "What this does not claim".
#![forbid(unsafe_code)]

fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}

#[test]
fn sha3_256_state_is_wiped_on_drop() {
    wiped_on_drop::<sha3::Sha3_256>();
}

#[test]
fn sha256_state_under_hmac_and_hkdf_is_wiped_on_drop() {
    wiped_on_drop::<sha2::Sha256>();
}
