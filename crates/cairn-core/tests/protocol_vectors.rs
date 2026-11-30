//! U11-EXIT-PREP: the crate against the spec §16 protocol vectors of
//! `conformance/protocol-vectors/`, which a Python program computed without
//! this crate (hashlib, hmac, and `cryptography` for AES-256-GCM-SIV and
//! X25519; see the README there). AI-written, no human review.
//!
//! Each kind is checked through the crate's own public functions: `combine`,
//! `cert::{identity_fingerprint, device_fingerprint}`, `SendChain`,
//! `seal_frame`, `open_frame` with `source_fits` and `Plain::parse`,
//! `resync_entry`, and `ratchet::{step, epoch_keys}` with `x25519::dh`. A key
//! the crate never shows (an entry's key and nonce) is checked through the
//! frame it seals.
#![forbid(unsafe_code)]

use std::path::PathBuf;

use cairn_core::cert::{device_fingerprint, identity_fingerprint};
use cairn_core::{
    combine, epoch_keys, open_frame, resync_entry, seal_frame, source_fits, step, Component, Entry,
    FrameType, Plain, ResyncFields, SendChain,
};
use cairn_primitives::{hkdf_expand_sha256, hkdf_extract_sha256, x25519, SecretBytes};
use serde_json::Value;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/protocol-vectors")
}

/// The vectors of one file, after checking its header.
fn load(file: &str, section: &str, kind: &str) -> Vec<Value> {
    let path = dir().join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let doc: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(doc["spec"], "cairn-wire-v0.3", "{file}");
    assert_eq!(doc["section"], section, "{file}");
    assert_eq!(doc["kind"], kind, "{file}");
    let vectors = doc["vectors"].as_array().expect("vectors").clone();
    assert!(!vectors.is_empty(), "{file}: no vectors");
    vectors
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    hex(v).try_into().expect("length")
}

fn int(v: &Value) -> u64 {
    v.as_u64().expect("integer")
}

fn secret(v: &Value) -> SecretBytes<32> {
    SecretBytes::new(arr(v))
}

fn entry(v: &Value, resync: bool) -> Entry {
    let mut raw = [0u8; 48];
    raw[..32].copy_from_slice(&hex(&v["key"]));
    raw[32..44].copy_from_slice(&hex(&v["nonce"]));
    raw[44..].copy_from_slice(&hex(&v["tag"]));
    Entry::from_bytes(&raw, resync)
}

/// A component as the file gives it: name, ss, ct, pk.
type Part = (String, Vec<u8>, Vec<u8>, Vec<u8>);

fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn s4_combine() {
    for v in load("s4_combine.json", "§4", "combine") {
        let (i, o) = (&v["inputs"], &v["expected"]["outputs"]);
        let parts: Vec<Part> = i["components"]
            .as_array()
            .expect("components")
            .iter()
            .map(|c| {
                let name = String::from_utf8(hex(&c["name"])).expect("ASCII name");
                (name, hex(&c["ss"]), hex(&c["ct"]), hex(&c["pk"]))
            })
            .collect();
        let components: Vec<Component<'_>> = parts
            .iter()
            .map(|(name, ss, ct, pk)| Component { name, ss, ct, pk })
            .collect();
        let label = i["label"].as_str().expect("label");
        let out = combine(
            label,
            u8::try_from(int(&i["suite"])).expect("suite"),
            &arr(&i["fp_i"]),
            &arr(&i["fp_r"]),
            &arr(&i["th"]),
            &hex(&i["ctx"]),
            &components,
        )
        .expect("combine");
        assert_eq!(hexs(out.expose()), o["out"], "{}", v["id"]);
        // The vector's own IKM and PRK lead to its output (§4.2).
        let prk = hkdf_extract_sha256(&[0u8; 32], &hex(&o["ikm"]));
        assert_eq!(hexs(prk.expose()), o["prk"], "{}", v["id"]);
        let mut again = [0u8; 32];
        hkdf_expand_sha256(&prk, label.as_bytes(), &mut again).expect("expand");
        assert_eq!(hexs(&again), o["out"], "{}", v["id"]);
    }
}

#[test]
fn s5_fingerprint() {
    for v in load("s5_fingerprint.json", "§5", "fingerprint") {
        let (i, fp) = (&v["inputs"], &v["expected"]["outputs"]["fp"]);
        let got = if i.get("card").is_some() {
            device_fingerprint(&hex(&i["card"]))
        } else {
            identity_fingerprint(&hex(&i["identity"]))
        };
        assert_eq!(hexs(&got), *fp, "{}", v["id"]);
    }
}

/// `SendChain` walked to entry (j, i): the block keys it holds on the way
/// and the entry itself, shown through the frame it seals.
#[test]
fn s7_message_entry() {
    for v in load("s7_message_entry.json", "§7", "message_entry") {
        let (i, o) = (&v["inputs"], &v["expected"]["outputs"]);
        let (j, index) = (int(&i["j"]) as u32, int(&i["i"]) as u8);
        let mut chain = SendChain::new(0, secret(&i["chain_key"]));
        if j == 0 {
            assert_eq!(hex(&i["chain_key"]), hex(&o["bk_j"]), "{}", v["id"]);
        }
        let got = loop {
            let (e, _) = chain.next_entry().expect("entry");
            let (_, block, at) = chain.position();
            // After an entry of block b the chain holds BK_(b+1).
            if block + 1 == j {
                assert!(chain.holds_block_key(&arr(&o["bk_j"])), "{}", v["id"]);
            }
            if block == j && at == index + 1 {
                assert!(chain.holds_block_key(&arr(&o["bk_next"])), "{}", v["id"]);
                break e;
            }
        };
        let want = entry(&o["entry"], false);
        assert_eq!(got.tag(), want.tag(), "{}", v["id"]);
        let plain = || Plain::Data {
            body: b"entry check".to_vec(),
        };
        assert_eq!(
            seal_frame(got, &plain()).expect("seal"),
            seal_frame(want, &plain()).expect("seal"),
            "{}",
            v["id"]
        );
    }
}

fn frame_type(code: u64) -> FrameType {
    FrameType::from_code(u8::try_from(code).expect("type")).expect("known type")
}

#[test]
fn s7_frame_seal() {
    for v in load("s7_frame_seal.json", "§7", "frame_seal") {
        let i = &v["inputs"];
        let plain = Plain::parse(frame_type(int(&i["type"])), &hex(&i["plaintext"]))
            .expect("valid plaintext");
        let frame = seal_frame(entry(&i["entry"], false), &plain).expect("seal");
        assert_eq!(
            hexs(&frame),
            v["expected"]["outputs"]["frame"],
            "{}",
            v["id"]
        );
    }
}

/// §7.4 steps 1 to 6 as the crate runs them: open, then the key source, then
/// the plaintext.
#[test]
fn s7_frame_open() {
    for v in load("s7_frame_open.json", "§7", "frame_open") {
        let i = &v["inputs"];
        let held: Vec<Entry> = i["held"]
            .as_array()
            .expect("held")
            .iter()
            .map(|e| entry(e, int(&e["resync"]) == 1))
            .collect();
        let refs: Vec<&Entry> = held.iter().collect();
        let result = open_frame(&refs, &hex(&i["frame"])).and_then(|(at, ty, plain)| {
            source_fits(held[at].is_resync(), ty)?;
            Plain::parse(ty, &plain)?;
            Ok((at, ty, plain))
        });
        let want = &v["expected"];
        match result {
            Ok((at, ty, plain)) => {
                assert_eq!(want["result"], "ok", "{}", v["id"]);
                let o = &want["outputs"];
                assert_eq!(u64::from(ty.code()), int(&o["type"]), "{}", v["id"]);
                assert_eq!(hexs(&plain), o["plaintext"], "{}", v["id"]);
                assert_eq!(at as u64, int(&o["consumed"]), "{}", v["id"]);
            }
            Err(id) => {
                assert_eq!(want["result"], "reject", "{}", v["id"]);
                assert_eq!(want["failure_id"], id.as_str(), "{}", v["id"]);
            }
        }
    }
}

#[test]
fn s7_resync() {
    for v in load("s7_resync.json", "§7", "resync") {
        let (i, o) = (&v["inputs"], &v["expected"]["outputs"]);
        let block = int(&i["j"]) as u32;
        let got = resync_entry(&secret(&i["rsk"]), block);
        let want = entry(&o["entry"], true);
        assert_eq!(got.tag(), want.tag(), "{}", v["id"]);
        let fields = ResyncFields {
            epoch: int(&i["epoch"]) as u32,
            block,
            ack_epoch: int(&i["ack_epoch"]) as u32,
            ack_block: int(&i["ack_block"]) as u32,
            capped: int(&i["flags"]) == 1,
        };
        let frame = seal_frame(got, &Plain::Resync(fields)).expect("seal");
        assert_eq!(hexs(&frame), o["frame"], "{}", v["id"]);
        let again = seal_frame(want, &Plain::Resync(fields)).expect("seal");
        assert_eq!(frame, again, "{}", v["id"]);
    }
}

#[test]
fn s9_ratchet_step() {
    for v in load("s9_ratchet_step.json", "§9", "ratchet_step") {
        let (i, want) = (&v["inputs"], &v["expected"]);
        let x_next = secret(&i["x_next"]);
        let pub_c: [u8; 32] = arr(&i["X_c"]);
        let dh = x25519::dh(&x_next, &pub_c);
        if want["result"] == "reject" {
            assert_eq!(want["failure_id"], "R-03", "{}", v["id"]);
            assert!(dh.is_err(), "{}: an all-zero dh was accepted", v["id"]);
            continue;
        }
        let o = &want["outputs"];
        let dh = dh.expect("dh");
        assert_eq!(hexs(dh.expose()), o["dh"], "{}", v["id"]);
        // The receiver's side gives the same secret.
        let theirs = x25519::dh(&secret(&i["x_c"]), &arr(&i["X_next"])).expect("dh");
        assert_eq!(theirs.expose(), dh.expose(), "{}", v["id"]);
        assert_eq!(
            x25519::public_key(&x_next),
            arr(&i["X_next"]),
            "{}",
            v["id"]
        );
        let k_pq = (int(&i["absorb"]) == 1).then(|| secret(&i["k_pq"]));
        let absorbed = k_pq.as_ref().map(|k| (k, int(&i["e_abs"])));
        let s_next = step(
            secret(&i["rk_c"]),
            &dh,
            &arr(&i["X_next"]),
            &pub_c,
            absorbed,
            &arr(&i["fp_i"]),
            &arr(&i["fp_r"]),
            &arr(&i["th"]),
            int(&i["c"]) as u32 + 1,
        )
        .expect("step");
        assert_eq!(hexs(s_next.expose()), o["s_next"], "{}", v["id"]);
        let keys = epoch_keys(s_next).expect("keys");
        for (name, key) in [
            ("rk", &keys.rk),
            ("ck_i2r", &keys.ck_i2r),
            ("ck_r2i", &keys.ck_r2i),
            ("rsk_i2r", &keys.rsk_i2r),
            ("rsk_r2i", &keys.rsk_r2i),
        ] {
            assert_eq!(hexs(key.expose()), o[name], "{} {name}", v["id"]);
        }
    }
}
