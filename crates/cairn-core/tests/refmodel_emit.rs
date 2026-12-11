//! Emitter for the reference-model differential test (`scripts/refmodel_diff.py`).
//! AI-written (2026-12-11), no human review, no security claim.
//!
//! Reads JSON-lines inputs from the file named by `REFMODEL_IN`, runs each
//! through the Rust code, and writes one JSON line of outputs per input to the
//! file named by `REFMODEL_OUT`. Ignored by default: it does nothing useful
//! without the input file, which the Python script writes. Run through
//! `python3.11 scripts/refmodel_diff.py`.
//!
//! Object bytes are not passed in: both sides derive them as
//! `stream(seed, n)` = the first n bytes of
//! `SHA-256(u64be(seed) || u32be(0)) || SHA-256(u64be(seed) || u32be(1)) || ...`.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};

use cairn_chunk::{ChunkError, Chunker, Reassembler};
use cairn_core::chain::SendChain;
use cairn_core::{open_frame, resync_entry, seal_frame, Entry, FailureId, FrameType, Plain};
use cairn_core::{ResyncFields, FAST_LINK, MESHCORE, MESHTASTIC, RETICULUM};
use cairn_primitives::hash::sha256;
use cairn_primitives::SecretBytes;
use serde_json::{json, Value};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn stream(seed: u64, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut ctr: u32 = 0;
    while out.len() < n {
        out.extend_from_slice(&sha256(&[&seed.to_be_bytes(), &ctr.to_be_bytes()]));
        ctr += 1;
    }
    out.truncate(n);
    out
}

fn key32(seed: u64, label: &[u8]) -> [u8; 32] {
    sha256(&[label, &seed.to_be_bytes()])
}

fn u(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("field {k}"))
}

fn chunk_err(e: ChunkError) -> &'static str {
    match e {
        ChunkError::ObjectEmpty => "ObjectEmpty",
        ChunkError::ObjectTooLarge => "ObjectTooLarge",
        ChunkError::PayloadLenOutOfRange => "PayloadLenOutOfRange",
        ChunkError::BadHeader => "BadHeader",
        ChunkError::InconsistentHeader => "InconsistentHeader",
        ChunkError::BufferFull => "BufferFull",
        ChunkError::Internal => "Internal",
    }
}

fn push_result(r: Result<Option<(u16, Vec<u8>)>, ChunkError>) -> Value {
    match r {
        Ok(None) => json!({"r": "none"}),
        Ok(Some((id, obj))) => {
            json!({"r": "done", "id": id, "sha": hex(&sha256(&[&obj])), "len": obj.len()})
        }
        Err(e) => json!({"r": chunk_err(e)}),
    }
}

/// A fresh reassembler fed one chunk: header rows C-01..C-04 of the generic
/// reassembler, plus completion when k = 1.
fn run_hdr(v: &Value) -> Value {
    let mut chunk = unhex(v["h"].as_str().expect("h"));
    chunk.extend_from_slice(&stream(u(v, "s"), u(v, "pl") as usize));
    let mut ra = Reassembler::new(2);
    push_result(ra.push(&chunk))
}

/// Chunker: k, digests of the data and parity chunks, and two reassembly runs:
/// `full` (k distinct indices, must complete) and `short` (pushes covering
/// k - 1 distinct indices, must never complete).
fn run_chunker(v: &Value) -> Value {
    let obj = stream(u(v, "s"), u(v, "len") as usize);
    let mut ch = match Chunker::new(u(v, "id") as u16, &obj, u(v, "pl") as usize) {
        Ok(c) => c,
        Err(e) => return json!({"err": chunk_err(e)}),
    };
    let k = ch.k();
    let mut out = json!({"k": k});
    let mut data = Vec::new();
    for i in 0..k {
        data.extend_from_slice(&ch.chunk_at(i).expect("data chunk"));
    }
    out["data"] = json!(hex(&sha256(&[&data])));
    if v["parity"].as_bool().unwrap_or(false) {
        let mut par = Vec::new();
        for i in k..255 {
            par.extend_from_slice(&ch.chunk_at(i).expect("parity chunk"));
        }
        out["parity"] = json!(hex(&sha256(&[&par])));
    }
    for name in ["full", "short"] {
        let mut ra = Reassembler::new(2);
        let mut results = Vec::new();
        for idx in v[name].as_array().expect(name) {
            let c = ch
                .chunk_at(idx.as_u64().expect("idx") as u8)
                .expect("chunk");
            results.push(push_result(ra.push(&c)));
        }
        out[name] = json!(results);
    }
    out
}

/// A stream of pushes and discards on one reassembler.
fn run_stream(v: &Value) -> Value {
    let mut ra = Reassembler::new(u(v, "max") as usize);
    let mut results = Vec::new();
    for op in v["ops"].as_array().expect("ops") {
        if let Some(id) = op.get("discard") {
            results.push(json!({"r": ra.discard(id.as_u64().expect("id") as u16)}));
        } else {
            let c = unhex(op["push"].as_str().expect("push"));
            results.push(push_result(ra.push(&c)));
        }
    }
    json!({"ops": results})
}

fn failure(e: FailureId) -> String {
    format!("{e:?}")
}

/// §7.4 steps 1 and 2 with no candidate entries: M-01, M-02, else M-03.
fn run_frame(v: &Value) -> Value {
    let frame = unhex(v["f"].as_str().expect("f"));
    match open_frame(&[], &frame) {
        Ok(_) => json!({"r": "ok"}),
        Err(e) => json!({"r": failure(e)}),
    }
}

fn run_plain(v: &Value) -> Value {
    let ty = FrameType::from_code(u(v, "t") as u8).expect("type 1..5");
    let pt = unhex(v["p"].as_str().expect("p"));
    match Plain::parse(ty, &pt) {
        Err(e) => json!({"r": failure(e)}),
        Ok(plain) => {
            let enc = hex(&plain.encode());
            let fields = match &plain {
                Plain::Data { body } => json!({"body": hex(body)}),
                Plain::DataRk {
                    ratchet_pk,
                    absorb,
                    body,
                } => {
                    json!({"ratchet_pk": hex(ratchet_pk), "absorb": u8::from(*absorb), "body": hex(body)})
                }
                Plain::Chunk { chunk } => json!({"chunk": hex(chunk)}),
                Plain::Ack { object_id } => json!({"object_id": object_id}),
                Plain::Resync(f) => json!({"epoch": f.epoch, "block": f.block,
                    "ack_epoch": f.ack_epoch, "ack_block": f.ack_block, "flags": u8::from(f.capped)}),
            };
            json!({"r": "ok", "enc": enc, "fields": fields})
        }
    }
}

/// §7.2: tags of the first n entries of a sending chain, and the frame sealed
/// under the last one compared with the frame sealed under the model's bytes
/// for that entry (equal frames mean equal key and nonce).
fn run_chain(v: &Value) -> Value {
    let ck = key32(u(v, "s"), b"refmodel-ck");
    let mut chain = SendChain::new(0, SecretBytes::new(ck));
    let n = u(v, "n") as usize;
    let body = b"refmodel".to_vec();
    let mut tags = Vec::with_capacity(n);
    let mut last = None;
    for _ in 0..n {
        let (e, _) = chain.next_entry().expect("entry");
        tags.push(hex(&e.tag()));
        last = Some(e);
    }
    let mut out = json!({"tags": tags});
    if let Some(m) = v.get("model_entry") {
        let bytes: [u8; 48] = unhex(m.as_str().expect("hex")).try_into().expect("48");
        let mine =
            seal_frame(last.expect("n >= 1"), &Plain::Data { body: body.clone() }).expect("seal");
        let theirs =
            seal_frame(Entry::from_bytes(&bytes, false), &Plain::Data { body }).expect("seal");
        out["same_seal"] = json!(mine == theirs);
    }
    out
}

/// §7.6 resync_entry(j): tag, and the seal comparison as for the chain.
fn run_resync(v: &Value) -> Value {
    let rsk = SecretBytes::new(key32(u(v, "s"), b"refmodel-rsk"));
    let j = u(v, "j") as u32;
    let e = resync_entry(&rsk, j);
    let mut out = json!({"tag": hex(&e.tag())});
    if let Some(m) = v.get("model_entry") {
        let bytes: [u8; 48] = unhex(m.as_str().expect("hex")).try_into().expect("48");
        let f = Plain::Resync(ResyncFields {
            epoch: 1,
            block: j,
            ack_epoch: 0,
            ack_block: 0,
            capped: false,
        });
        let mine = seal_frame(e, &f).expect("seal");
        let theirs = seal_frame(Entry::from_bytes(&bytes, true), &f).expect("seal");
        out["same_seal"] = json!(mine == theirs);
    }
    out
}

fn run_profiles() -> Value {
    let rows: Vec<Value> = [MESHTASTIC, MESHCORE, RETICULUM, FAST_LINK]
        .iter()
        .map(|p| {
            let c1a = cairn_core::rekey::params_for(p);
            json!({"name": p.name, "max_frame": p.max_frame, "P": p.chunk_payload,
                "a20": [p.allowance_20.0, p.allowance_20.1],
                "a40": [p.allowance_40.0, p.allowance_40.1],
                "c1a20": [c1a.allowance_sender, c1a.allowance_receiver]})
        })
        .collect();
    json!({"profiles": rows})
}

#[test]
#[ignore = "driven by scripts/refmodel_diff.py"]
fn refmodel_emit() {
    let (Ok(inp), Ok(outp)) = (std::env::var("REFMODEL_IN"), std::env::var("REFMODEL_OUT")) else {
        return;
    };
    let reader = BufReader::new(File::open(inp).expect("input"));
    let mut w = BufWriter::new(File::create(outp).expect("output"));
    for line in reader.lines() {
        let v: Value = serde_json::from_str(&line.expect("line")).expect("json");
        let out = match v["kind"].as_str().expect("kind") {
            "hdr" => run_hdr(&v),
            "chunker" => run_chunker(&v),
            "stream" => run_stream(&v),
            "frame" => run_frame(&v),
            "plain" => run_plain(&v),
            "chain" => run_chain(&v),
            "resync" => run_resync(&v),
            "profiles" => run_profiles(),
            other => panic!("kind {other}"),
        };
        writeln!(w, "{out}").expect("write");
    }
}
