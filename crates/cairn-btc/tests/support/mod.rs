//! Shared test helpers. AI-written; no human review.
#![allow(dead_code)]

pub const BIP143: &str = include_str!("../vectors/bip143_signed.txt");
pub const GENESIS: &str = include_str!("../vectors/regtest_genesis.txt");
pub const BLOCKS: &str = include_str!("../vectors/core_blocks.txt");

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().expect("32 bytes")
}

/// The value of `<prefix> <field> <value>` in a vector file.
pub fn field(file: &str, prefix: &str, field: &str) -> String {
    let want = format!("{prefix} {field} ");
    file.lines()
        .find_map(|l| l.strip_prefix(want.as_str()).map(str::to_owned))
        .unwrap_or_else(|| panic!("no field {prefix} {field}"))
}

/// A P2WPKH script for a 20-byte tag.
pub fn p2wpkh(tag: u8) -> [u8; 22] {
    let mut s = [tag; 22];
    s[0] = 0x00;
    s[1] = 0x14;
    s
}
