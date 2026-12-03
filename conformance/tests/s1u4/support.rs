//! Fixtures of the S1-U4 units (plan unit S1-U4, draft
//! `docs/spec-drafts/v0.4/internet-slice.md` section 5). AI-written by the
//! S1-U4 oracle session, no human review.
//!
//! Every size, message code, version, suite, label and limit the units use is
//! read here from the draft's frame tables and derivation block (through
//! `cairn_conformance::spec`) or from v0.3; none is typed. The known answers are
//! in `crates/cairn-relay/tests/vectors/link_vectors.txt`. `Indep` is a second
//! reading of the draft written here over `cairn-primitives` (SHA-256, HKDF,
//! HMAC, AES-256-GCM-SIV): it checks the vector file and forges the records and
//! HELLO_R messages the units need, so no unit depends on the crate under test
//! to build its inputs. The X-Wing parts come from the crate under test
//! (`cairn-primitives`), labelled so in the vectors' `SOURCE.md`.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use cairn_conformance::spec::Spec;
use cairn_mailbox::layer::Draw32;
use cairn_mailbox::{ByteStream, StreamError};
use cairn_primitives::{
    aead, hash, hkdf_expand_sha256, hkdf_extract_sha256, hmac_sha256, Entropy, PrimError,
    SecretBytes,
};
use cairn_relay::{LinkClose, LinkServer, RelayError, RequestHandler};

const SLICE_DRAFT: &str = include_str!("../../../docs/spec-drafts/v0.4/internet-slice.md");
pub const VECTORS: &str =
    include_str!("../../../crates/cairn-relay/tests/vectors/link_vectors.txt");
pub const XWING_PARTS: &str =
    include_str!("../../../crates/cairn-relay/tests/vectors/xwing_parts.txt");

pub fn draft() -> Spec<'static> {
    Spec::parse(SLICE_DRAFT)
}

pub fn draft_text() -> &'static str {
    SLICE_DRAFT
}

// ------------------------------------------------------------------ byte helpers

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

/// Fixed low-entropy filler bytes for test inputs; the generators' pattern.
pub fn pattern(seed: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| seed.wrapping_add((7 * i) as u8)).collect()
}

/// Filler with its own step: two fillers of different odd steps share no
/// 16-byte window, so a heap needle cannot occur in another test input by
/// accident (`pattern` above is the step-7 filler, kept for inputs that are not
/// needles).
pub fn filler(seed: u8, step: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(step)))
        .collect()
}

pub fn arr<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes, got {}", bytes.len()))
}

pub fn flip(bytes: &[u8], at: usize, bit: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] ^= 1 << bit;
    out
}

/// True if `needle` occurs anywhere in `haystack`.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ------------------------------------------------------------------ the draft's text

/// One frame table of draft 5.2 or 5.3: (field, bytes if a number, description).
pub struct Frame {
    pub title: String,
    pub fields: Vec<(String, Option<usize>, String)>,
}

impl Frame {
    pub fn read(heading: &str) -> Frame {
        let rows = draft().table_after(&format!("Frame: {heading}"));
        Frame {
            title: heading.to_string(),
            fields: rows
                .iter()
                .map(|r| {
                    (
                        r.cells[0].clone(),
                        r.cells[1].trim().parse().ok(),
                        r.cells.get(2).cloned().unwrap_or_default(),
                    )
                })
                .collect(),
        }
    }
    fn field(&self, name: &str) -> &(String, Option<usize>, String) {
        self.fields
            .iter()
            .find(|f| f.0 == name)
            .unwrap_or_else(|| panic!("frame {}: no field {name}", self.title))
    }
    pub fn size(&self, name: &str) -> usize {
        self.field(name)
            .1
            .unwrap_or_else(|| panic!("frame {}: field {name} has no fixed size", self.title))
    }
    pub fn desc(&self, name: &str) -> &str {
        &self.field(name).2
    }
    /// A `0xNN` value at the start of a Description cell.
    pub fn byte(&self, name: &str) -> u8 {
        let d = self.desc(name).trim();
        let hex = d
            .strip_prefix("0x")
            .unwrap_or_else(|| panic!("frame {} field {name}: {d:?}", self.title));
        u8::from_str_radix(&hex[..2], 16).expect("hex byte")
    }
    pub fn total(&self) -> usize {
        self.fields.iter().map(|f| f.1.expect("fixed field")).sum()
    }
    /// (offset, size) of a field: the sum of the fixed fields before it.
    pub fn span(&self, name: &str) -> (usize, usize) {
        let mut at = 0;
        for f in &self.fields {
            let size = f.1.expect("fixed field");
            if f.0 == name {
                return (at, size);
            }
            at += size;
        }
        panic!("frame {}: no field {name}", self.title)
    }
    pub fn names(&self) -> Vec<String> {
        self.fields.iter().map(|f| f.0.clone()).collect()
    }
}

/// "Total: N" under a frame heading.
fn stated_total(heading: &str) -> usize {
    let lines: Vec<&str> = SLICE_DRAFT.lines().collect();
    let at = lines
        .iter()
        .position(|l| *l == format!("#### Frame: {heading}"))
        .unwrap_or_else(|| panic!("no heading Frame: {heading}"));
    for line in &lines[at + 1..] {
        if let Some(n) = line.strip_prefix("Total: ") {
            return n.trim().parse().expect("Total number");
        }
        assert!(!line.starts_with('#'), "no Total under Frame: {heading}");
    }
    panic!("no Total under Frame: {heading}")
}

/// The one line of the draft containing `fragment`.
fn line_with(fragment: &str) -> &'static str {
    let hits: Vec<&str> = SLICE_DRAFT
        .lines()
        .filter(|l| l.contains(fragment))
        .collect();
    assert_eq!(hits.len(), 1, "draft: one line with {fragment:?}");
    hits[0]
}

/// The double-quoted strings of a line, in order.
fn quoted(line: &str) -> Vec<String> {
    line.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

fn digits_after(text: &str, prefix: &str) -> u64 {
    let at = text
        .find(prefix)
        .unwrap_or_else(|| panic!("draft: {prefix:?} not found"))
        + prefix.len();
    let digits: String = text[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().expect("number")
}

pub const H_KEY_REQUEST: &str = "KEY_REQUEST (client to relay, before the handshake)";
pub const H_KEY: &str = "KEY (relay to client)";
pub const H_HELLO: &str = "HELLO (client to relay)";
pub const H_HELLO_R: &str = "HELLO_R (relay to client)";
pub const H_STREAM: &str = "link stream message";
pub const H_RECORD: &str = "link record";

/// The wire facts of draft 5.1 to 5.3, read from its text.
pub struct Wire {
    pub key_request: Frame,
    pub key: Frame,
    pub hello: Frame,
    pub hello_r: Frame,
    pub stream: Frame,
    pub record: Frame,
    pub msg_key_request: u8,
    pub msg_key: u8,
    pub msg_hello: u8,
    pub msg_hello_r: u8,
    pub msg_record: u8,
    pub version: u8,
    pub suite: u8,
    pub ek_len: usize,
    pub ct_len: usize,
    pub len_field: usize,
    /// The largest stream message body (draft 5.3, "1 to N").
    pub stream_max: usize,
    /// A party closes the link before its counter reaches this (draft 5.3).
    pub counter_limit: u64,
    /// Nonce = zero bytes of this length, then the counter in this many bytes.
    pub nonce_zero_len: usize,
    pub nonce_counter_len: usize,
    pub tag_len: usize,
    pub label_relay_key: String,
    pub label_transcript: String,
    pub label_root: String,
    pub label_c2r: String,
    pub label_r2c: String,
    pub label_confirm: String,
    pub label_confirm_r: String,
    pub name_relay: String,
    pub name_eph: String,
    pub combine_suite: u8,
    pub combine_ctx: Vec<u8>,
    pub key_len: usize,
}

pub fn wire() -> Wire {
    let key_request = Frame::read(H_KEY_REQUEST);
    let key = Frame::read(H_KEY);
    let hello = Frame::read(H_HELLO);
    let hello_r = Frame::read(H_HELLO_R);
    let stream = Frame::read(H_STREAM);
    let record = Frame::read(H_RECORD);
    for (frame, heading) in [
        (&key_request, H_KEY_REQUEST),
        (&key, H_KEY),
        (&hello, H_HELLO),
        (&hello_r, H_HELLO_R),
    ] {
        assert_eq!(frame.total(), stated_total(heading), "Total of {heading}");
    }
    assert_eq!(key_request.byte("version"), hello.byte("version"));
    assert_eq!(key.byte("suite"), hello.byte("suite"));
    assert_eq!(key.size("relay_ek"), hello.size("epk_c"));
    assert_eq!(hello.size("ct_s"), hello_r.size("ct_e"));
    let stream_max = digits_after(stream.desc("length"), "1 to ") as usize;
    let relay_key = quoted(line_with("`relay_key_hash = SHA-256(\""));
    let transcript = quoted(line_with("th_link  = SHA-256(\""));
    let root_line = line_with("K_link   = Combine(\"");
    let names = quoted(line_with("[(\"xwing-"));
    let c2r = line_with("k_c2r    = Expand(K_link, \"");
    let r2c = line_with("k_r2c    = Expand(K_link, \"");
    let conf = line_with("k_conf   = Expand(K_link, \"");
    let confirm_r = quoted(line_with("confirm_r = HMAC(k_conf, \""));
    let ctx_at = root_line.find("ctx = u8(0x").expect("ctx") + "ctx = u8(0x".len();
    let suite_at = root_line.find("\", 0x").expect("suite") + "\", 0x".len();
    let key_len = digits_after(c2r, "\", ") as usize;
    assert_eq!(key_len, digits_after(r2c, "\", ") as usize);
    assert_eq!(key_len, digits_after(conf, "\", ") as usize);
    let nonce_line = line_with("`nonce = u");
    let nonce_zero_bits = digits_after(nonce_line, "`nonce = u") as usize;
    let nonce_counter_bits = digits_after(nonce_line, "(0) || u") as usize;
    let aad_line = line_with("`AAD = u8(0x");
    let aad_msg = u8::from_str_radix(
        &aad_line[aad_line.find("`AAD = u8(0x").unwrap() + "`AAD = u8(0x".len()..][..2],
        16,
    )
    .unwrap();
    assert_eq!(
        aad_msg,
        record.byte("msg"),
        "draft 5.3: AAD byte is the record msg"
    );
    assert!(
        aad_line.contains("|| u32(length)`"),
        "draft 5.3: AAD ends with u32(length)"
    );
    let v03 = Spec::frozen();
    let siv = v03.suite_sizes("AES-256-GCM-SIV key, nonce, tag");
    assert_eq!(siv.len(), 3);
    assert_eq!(siv[0], key_len, "link keys are AEAD keys");
    assert_eq!(
        (nonce_zero_bits + nonce_counter_bits) / 8,
        siv[1],
        "nonce size"
    );
    Wire {
        msg_key_request: key_request.byte("msg"),
        msg_key: key.byte("msg"),
        msg_hello: hello.byte("msg"),
        msg_hello_r: hello_r.byte("msg"),
        msg_record: record.byte("msg"),
        version: key_request.byte("version"),
        suite: key.byte("suite"),
        ek_len: key.size("relay_ek"),
        ct_len: hello.size("ct_s"),
        len_field: stream.size("length"),
        stream_max,
        counter_limit: 1u64
            << digits_after(
                line_with("closes the link before its counter reaches 2^"),
                "reaches 2^",
            ),
        nonce_zero_len: nonce_zero_bits / 8,
        nonce_counter_len: nonce_counter_bits / 8,
        tag_len: siv[2],
        label_relay_key: relay_key[0].clone(),
        label_transcript: transcript[0].clone(),
        label_root: quoted(root_line)[0].clone(),
        label_c2r: quoted(c2r)[0].clone(),
        label_r2c: quoted(r2c)[0].clone(),
        label_confirm: quoted(conf)[0].clone(),
        label_confirm_r: confirm_r[0].clone(),
        name_relay: names[0].clone(),
        name_eph: names[1].clone(),
        combine_suite: u8::from_str_radix(&root_line[suite_at..suite_at + 2], 16).unwrap(),
        combine_ctx: vec![u8::from_str_radix(&root_line[ctx_at..ctx_at + 2], 16).unwrap()],
        key_len,
        key_request,
        key,
        hello,
        hello_r,
        stream,
        record,
    }
}

// ------------------------------------------------------------------ the vector file

pub struct Vectors {
    pub header: HashMap<String, String>,
    pub sections: HashMap<String, HashMap<String, String>>,
}

impl Vectors {
    pub fn parse(text: &str) -> Vectors {
        let mut header = HashMap::new();
        let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
        let mut current: Option<String> = None;
        for line in text.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(title) = line.strip_prefix('[') {
                let title = title.strip_suffix(']').expect("section title").to_string();
                assert!(!sections.contains_key(&title), "section {title} twice");
                sections.insert(title.clone(), HashMap::new());
                current = Some(title);
                continue;
            }
            let (k, v) = line.split_once(" = ").expect("key = value");
            let map = match &current {
                Some(t) => sections.get_mut(t).unwrap(),
                None => &mut header,
            };
            assert!(
                map.insert(k.to_string(), v.to_string()).is_none(),
                "{k} twice"
            );
        }
        Vectors { header, sections }
    }
    pub fn text(&self, section: &str, key: &str) -> &str {
        self.sections
            .iter()
            .find(|(t, _)| t.as_str() == section || t.starts_with(&format!("{section} ")))
            .unwrap_or_else(|| panic!("no section {section}"))
            .1
            .get(key)
            .unwrap_or_else(|| panic!("section {section}: no {key}"))
    }
    pub fn bytes(&self, section: &str, key: &str) -> Vec<u8> {
        unhex(self.text(section, key))
    }
}

/// The known answers of one handshake and four records, as plain bytes.
pub struct Kat {
    pub relay_seed: [u8; 32],
    pub relay_ek: Vec<u8>,
    pub draws: [[u8; 32]; 3],
    pub esk_c: [u8; 32],
    pub epk_c: Vec<u8>,
    pub ct_s_rand: Vec<u8>,
    pub ct_s: Vec<u8>,
    pub ss_s: [u8; 32],
    pub ct_e_rand: Vec<u8>,
    pub ct_e: Vec<u8>,
    pub ss_e: [u8; 32],
    pub pin: [u8; 32],
    pub key_request_message: Vec<u8>,
    pub key_message: Vec<u8>,
    pub hello: Vec<u8>,
    pub hello_message: Vec<u8>,
    pub th_link: [u8; 32],
    pub combine_ikm: Vec<u8>,
    pub k_link: [u8; 32],
    pub k_c2r: [u8; 32],
    pub k_r2c: [u8; 32],
    pub k_conf: [u8; 32],
    pub confirm_r: [u8; 32],
    pub hello_r: Vec<u8>,
    pub hello_r_message: Vec<u8>,
    /// (plaintext, stream message) of c2r 0, c2r 1.
    pub c2r: Vec<(Vec<u8>, Vec<u8>)>,
    /// (plaintext, stream message) of r2c 0, r2c 1.
    pub r2c: Vec<(Vec<u8>, Vec<u8>)>,
}

pub fn kat() -> Kat {
    let v = Vectors::parse(VECTORS);
    let x = |k: &str| v.bytes("xwing", k);
    let h = |k: &str| v.bytes("handshake", k);
    let rec = |dir: &str, n: u32| {
        let s = format!("record {dir} {n}");
        (v.bytes(&s, "plaintext"), v.bytes(&s, "message"))
    };
    Kat {
        relay_seed: arr(&x("relay_seed")),
        relay_ek: x("relay_ek"),
        draws: [arr(&x("draw_1")), arr(&x("draw_2")), arr(&x("draw_3"))],
        esk_c: arr(&x("esk_c")),
        epk_c: x("epk_c"),
        ct_s_rand: x("ct_s_rand"),
        ct_s: x("ct_s"),
        ss_s: arr(&x("ss_s")),
        ct_e_rand: x("ct_e_rand"),
        ct_e: x("ct_e"),
        ss_e: arr(&x("ss_e")),
        pin: arr(&h("pin")),
        key_request_message: h("key_request_message"),
        key_message: h("relay_ek_frame_message"),
        hello: h("hello"),
        hello_message: h("hello_message"),
        th_link: arr(&h("th_link")),
        combine_ikm: h("combine_ikm"),
        k_link: arr(&h("k_link")),
        k_c2r: arr(&h("k_c2r")),
        k_r2c: arr(&h("k_r2c")),
        k_conf: arr(&h("k_conf")),
        confirm_r: arr(&h("confirm_r")),
        hello_r: h("hello_r"),
        hello_r_message: h("hello_r_message"),
        c2r: vec![rec("c2r", 0), rec("c2r", 1)],
        r2c: vec![rec("r2c", 0), rec("r2c", 1)],
    }
}

impl Kat {
    pub fn relay_ek_arr(&self) -> [u8; cairn_primitives::xwing::PK_LEN] {
        arr(&self.relay_ek)
    }
    pub fn script_draw(&self) -> ScriptDraw {
        ScriptDraw::new(self.draws.to_vec())
    }
    pub fn relay_entropy(&self) -> Box<FixedEntropy> {
        Box::new(FixedEntropy::new(self.ct_e_rand.clone()))
    }
    pub fn relay_key(&self) -> std::sync::Arc<cairn_relay::RelayKey> {
        std::sync::Arc::new(cairn_relay::RelayKey::from_seed(SecretBytes::new(
            self.relay_seed,
        )))
    }
    pub fn server(&self) -> LinkServer {
        LinkServer::new(self.relay_key(), self.relay_entropy())
    }
}

// ------------------------------------------------------------------ the independent reading

/// A second construction of draft 5.1 to 5.3 over `cairn-primitives`.
pub struct Indep<'w>(pub &'w Wire);

impl Indep<'_> {
    pub fn lp(x: &[u8]) -> Vec<u8> {
        let mut out = (x.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(x);
        out
    }
    pub fn relay_key_hash(&self, ek: &[u8]) -> [u8; 32] {
        hash::sha256(&[self.0.label_relay_key.as_bytes(), &Self::lp(ek)])
    }
    pub fn message(&self, body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u64).to_be_bytes()[8 - self.0.len_field..].to_vec();
        out.extend_from_slice(body);
        out
    }
    /// A stream message header stating `len` (any value, also an invalid one).
    pub fn header(&self, len: u64) -> Vec<u8> {
        len.to_be_bytes()[8 - self.0.len_field..].to_vec()
    }
    pub fn key_request(&self) -> Vec<u8> {
        vec![self.0.msg_key_request, self.0.version]
    }
    pub fn key(&self, ek: &[u8]) -> Vec<u8> {
        let mut out = vec![self.0.msg_key, self.0.suite];
        out.extend_from_slice(ek);
        out
    }
    pub fn hello(&self, pin: &[u8; 32], epk_c: &[u8], ct_s: &[u8]) -> Vec<u8> {
        let mut out = vec![self.0.msg_hello, self.0.version, self.0.suite];
        out.extend_from_slice(pin);
        out.extend_from_slice(epk_c);
        out.extend_from_slice(ct_s);
        out
    }
    pub fn th_link(&self, hello: &[u8], ct_e: &[u8]) -> [u8; 32] {
        hash::sha256(&[
            self.0.label_transcript.as_bytes(),
            &Self::lp(hello),
            &Self::lp(ct_e),
        ])
    }
    /// v0.3 §4.2 with the draft's arguments; returns (IKM, K_link).
    pub fn k_link(
        &self,
        pin: &[u8; 32],
        epk_c: &[u8],
        th: &[u8; 32],
        relay: (&[u8], &[u8], &[u8]),
        eph: (&[u8], &[u8], &[u8]),
    ) -> (Vec<u8>, [u8; 32]) {
        let label = self.0.label_root.as_bytes();
        let mut ikm = Self::lp(label);
        ikm.push(self.0.combine_suite);
        ikm.extend(Self::lp(pin));
        ikm.extend(Self::lp(&hash::sha256(&[epk_c])));
        ikm.extend(Self::lp(th));
        ikm.extend(Self::lp(&self.0.combine_ctx));
        ikm.push(2);
        for (name, (ss, ct, pk)) in [(&self.0.name_relay, relay), (&self.0.name_eph, eph)] {
            ikm.extend(Self::lp(name.as_bytes()));
            ikm.extend(Self::lp(ss));
            ikm.extend(Self::lp(ct));
            ikm.extend(Self::lp(pk));
        }
        let prk = hkdf_extract_sha256(&[0u8; 32], &ikm);
        let mut out = [0u8; 32];
        hkdf_expand_sha256(&prk, label, &mut out).unwrap();
        (ikm, out)
    }
    pub fn expand(&self, k: &[u8; 32], label: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hkdf_expand_sha256(&SecretBytes::new(*k), label.as_bytes(), &mut out).unwrap();
        out
    }
    pub fn confirm_r(&self, k_conf: &[u8; 32], th: &[u8; 32]) -> [u8; 32] {
        let mut m = self.0.label_confirm_r.as_bytes().to_vec();
        m.extend_from_slice(th);
        hmac_sha256(k_conf, &m).unwrap()
    }
    pub fn hello_r(&self, ct_e: &[u8], confirm_r: &[u8; 32]) -> Vec<u8> {
        let mut out = vec![self.0.msg_hello_r];
        out.extend_from_slice(ct_e);
        out.extend_from_slice(confirm_r);
        out
    }
    /// HELLO_R as a relay that holds `ss_s` (right or wrong) would make it.
    #[allow(clippy::too_many_arguments)]
    pub fn hello_r_for(
        &self,
        hello: &[u8],
        relay_ek: &[u8],
        ss_s: &[u8],
        ct_e: &[u8],
        ss_e: &[u8],
    ) -> Vec<u8> {
        let (pin_at, pin_len) = self.0.hello.span("relay_key_hash");
        let (epk_at, epk_len) = self.0.hello.span("epk_c");
        let (cts_at, cts_len) = self.0.hello.span("ct_s");
        let pin: [u8; 32] = arr(&hello[pin_at..pin_at + pin_len]);
        let epk_c = &hello[epk_at..epk_at + epk_len];
        let ct_s = &hello[cts_at..cts_at + cts_len];
        let th = self.th_link(hello, ct_e);
        let (_, k_link) = self.k_link(
            &pin,
            epk_c,
            &th,
            (ss_s, ct_s, relay_ek),
            (ss_e, ct_e, epk_c),
        );
        let k_conf = self.expand(&k_link, &self.0.label_confirm);
        self.hello_r(ct_e, &self.confirm_r(&k_conf, &th))
    }
    pub fn nonce(&self, counter: u64) -> [u8; 12] {
        let mut n = vec![0u8; self.0.nonce_zero_len];
        n.extend_from_slice(&counter.to_be_bytes()[8 - self.0.nonce_counter_len..]);
        arr(&n)
    }
    /// A record stream message sealed under `key` at `counter`.
    pub fn seal_record(&self, key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Vec<u8> {
        self.seal_record_kind(self.0.msg_record, key, counter, plaintext)
    }
    /// The same with another first byte in the body (the AAD keeps the draft's).
    pub fn seal_record_kind(
        &self,
        msg: u8,
        key: &[u8; 32],
        counter: u64,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let length = 1 + plaintext.len() + self.0.tag_len;
        let mut aad = vec![self.0.msg_record];
        aad.extend(self.header(length as u64));
        let sealed = aead::try_seal(
            &SecretBytes::new(*key),
            &self.nonce(counter),
            &aad,
            plaintext,
        )
        .unwrap();
        let mut body = vec![msg];
        body.extend(sealed);
        self.message(&body)
    }
    /// Opens a record stream message at `counter`; None if it does not open.
    pub fn open_record(&self, key: &[u8; 32], counter: u64, message: &[u8]) -> Option<Vec<u8>> {
        let lf = self.0.len_field;
        if message.len() < lf + 1 || message[lf] != self.0.msg_record {
            return None;
        }
        let mut aad = vec![self.0.msg_record];
        aad.extend_from_slice(&message[..lf]);
        aead::open(
            &SecretBytes::new(*key),
            &self.nonce(counter),
            &aad,
            &message[lf + 1..],
        )
        .ok()
    }
}

/// Splits a byte string into stream messages (header + body each).
pub fn split_messages(w: &Wire, bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        assert!(at + w.len_field <= bytes.len(), "a cut header");
        let len = bytes[at..at + w.len_field]
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        assert!(at + w.len_field + len <= bytes.len(), "a cut message");
        out.push(bytes[at..at + w.len_field + len].to_vec());
        at += w.len_field + len;
    }
    out
}

/// The body length a stream message header states.
pub fn stated_len(w: &Wire, message: &[u8]) -> usize {
    message[..w.len_field]
        .iter()
        .fold(0usize, |a, b| (a << 8) | usize::from(*b))
}

// ------------------------------------------------------------------ test doubles

/// The node's narrow draw, scripted. Wipes what it holds when dropped.
pub struct ScriptDraw {
    pub draws: Vec<[u8; 32]>,
    pub taken: usize,
    /// Refuse the draw with this index (0-based) and every later one.
    pub refuse_from: Option<usize>,
}

impl ScriptDraw {
    pub fn new(draws: Vec<[u8; 32]>) -> ScriptDraw {
        ScriptDraw {
            draws,
            taken: 0,
            refuse_from: None,
        }
    }
}

impl Draw32 for ScriptDraw {
    fn draw32(&mut self) -> Option<SecretBytes<32>> {
        if self.refuse_from.is_some_and(|r| self.taken >= r) || self.taken >= self.draws.len() {
            return None;
        }
        let out = SecretBytes::new(self.draws[self.taken]);
        self.taken += 1;
        Some(out)
    }
}

impl Drop for ScriptDraw {
    fn drop(&mut self) {
        for d in &mut self.draws {
            d.fill(0);
        }
        std::hint::black_box(&self.draws);
    }
}

/// The relay's own source, scripted: hands out `bytes` in order, then fails.
/// Wipes what it holds when dropped.
pub struct FixedEntropy {
    pub bytes: Vec<u8>,
    pub at: usize,
    pub fail: bool,
}

impl FixedEntropy {
    pub fn new(bytes: Vec<u8>) -> FixedEntropy {
        FixedEntropy {
            bytes,
            at: 0,
            fail: false,
        }
    }
    pub fn failing() -> FixedEntropy {
        FixedEntropy {
            bytes: Vec::new(),
            at: 0,
            fail: true,
        }
    }
}

impl Entropy for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), PrimError> {
        if self.fail || self.at + out.len() > self.bytes.len() {
            return Err(PrimError::Entropy);
        }
        out.copy_from_slice(&self.bytes[self.at..self.at + out.len()]);
        self.at += out.len();
        Ok(())
    }
}

impl Drop for FixedEntropy {
    fn drop(&mut self) {
        self.bytes.fill(0);
        std::hint::black_box(&self.bytes);
    }
}

/// A relay stand-in: records every request it is given and answers with the
/// next scripted reply, or with `0xA5` followed by the request reversed.
#[derive(Default)]
pub struct Recorder {
    pub seen: Vec<Vec<u8>>,
    pub replies: VecDeque<Vec<u8>>,
}

pub fn default_reply(request: &[u8]) -> Vec<u8> {
    let mut out = vec![0xA5];
    out.extend(request.iter().rev());
    out
}

impl RequestHandler for Recorder {
    fn handle_request(&mut self, request: &[u8]) -> Result<Vec<u8>, RelayError> {
        self.seen.push(request.to_vec());
        Ok(self
            .replies
            .pop_front()
            .unwrap_or_else(|| default_reply(request)))
    }
}

/// A byte stream that serves fixed bytes to the client and records what the
/// client wrote and how many bytes it asked to read.
#[derive(Default)]
pub struct ScriptInner {
    pub input: Vec<u8>,
    pub pos: usize,
    pub written: Vec<u8>,
    pub asked: usize,
}

#[derive(Clone, Default)]
pub struct ScriptStream(pub Rc<RefCell<ScriptInner>>);

impl ScriptStream {
    pub fn new(input: Vec<u8>) -> ScriptStream {
        ScriptStream(Rc::new(RefCell::new(ScriptInner {
            input,
            ..ScriptInner::default()
        })))
    }
    pub fn written(&self) -> Vec<u8> {
        self.0.borrow().written.clone()
    }
    /// Total bytes the client asked to read (successful or not).
    pub fn asked(&self) -> usize {
        self.0.borrow().asked
    }
    pub fn push_input(&self, more: &[u8]) {
        self.0.borrow_mut().input.extend_from_slice(more);
    }
}

impl ByteStream for ScriptStream {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        self.0.borrow_mut().written.extend_from_slice(bytes);
        Ok(())
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError> {
        let mut s = self.0.borrow_mut();
        s.asked += out.len();
        if s.pos + out.len() > s.input.len() {
            s.pos = s.input.len();
            return Err(StreamError::Closed);
        }
        let at = s.pos;
        out.copy_from_slice(&s.input[at..at + out.len()]);
        s.pos += out.len();
        Ok(())
    }
}

/// A stream message tamper: given the message index in its direction and the
/// whole message, returns what is delivered instead (None: dropped).
pub type Tamper = Box<dyn FnMut(usize, Vec<u8>) -> Option<Vec<u8>>>;

/// A byte stream from a real client to a real `LinkServer` in this process,
/// with an optional tamper in each direction. The server's requests go to a
/// `Recorder`.
pub struct PipeInner {
    pub server: LinkServer,
    pub handler: Recorder,
    pub len_field: usize,
    pub c2s_buf: Vec<u8>,
    /// Every whole message the client wrote, before any tamper.
    pub c2s: Vec<Vec<u8>>,
    /// Every whole message the server produced, before any tamper.
    pub s2c: Vec<Vec<u8>>,
    pub to_client: Vec<u8>,
    pub client_pos: usize,
    pub server_close: Option<LinkClose>,
    pub c2s_tamper: Option<Tamper>,
    pub s2c_tamper: Option<Tamper>,
}

#[derive(Clone)]
pub struct Pipe(pub Rc<RefCell<PipeInner>>);

impl Pipe {
    pub fn new(w: &Wire, server: LinkServer) -> Pipe {
        Pipe(Rc::new(RefCell::new(PipeInner {
            server,
            handler: Recorder::default(),
            len_field: w.len_field,
            c2s_buf: Vec::new(),
            c2s: Vec::new(),
            s2c: Vec::new(),
            to_client: Vec::new(),
            client_pos: 0,
            server_close: None,
            c2s_tamper: None,
            s2c_tamper: None,
        })))
    }
    pub fn c2s(&self) -> Vec<Vec<u8>> {
        self.0.borrow().c2s.clone()
    }
    pub fn s2c(&self) -> Vec<Vec<u8>> {
        self.0.borrow().s2c.clone()
    }
    pub fn seen(&self) -> Vec<Vec<u8>> {
        self.0.borrow().handler.seen.clone()
    }
    pub fn server_close(&self) -> Option<LinkClose> {
        self.0.borrow().server_close
    }
    pub fn decapsulations(&self) -> u64 {
        self.0.borrow().server.decapsulations()
    }
}

fn whole_messages(buf: &mut Vec<u8>, len_field: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        if buf.len() < len_field {
            return out;
        }
        let len = buf[..len_field]
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        if buf.len() < len_field + len {
            return out;
        }
        out.push(buf.drain(..len_field + len).collect());
    }
}

impl ByteStream for Pipe {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        let mut p = self.0.borrow_mut();
        if p.server_close.is_some() {
            return Err(StreamError::Closed);
        }
        p.c2s_buf.extend_from_slice(bytes);
        let lf = p.len_field;
        let mut buf = std::mem::take(&mut p.c2s_buf);
        let messages = whole_messages(&mut buf, lf);
        p.c2s_buf = buf;
        for m in messages {
            let index = p.c2s.len();
            p.c2s.push(m.clone());
            let delivered = match p.c2s_tamper.as_mut() {
                Some(t) => t(index, m),
                None => Some(m),
            };
            let Some(delivered) = delivered else { continue };
            if p.server_close.is_some() {
                continue;
            }
            let inner = &mut *p;
            match inner.server.on_bytes(&delivered, &mut inner.handler) {
                Ok(mut out) => {
                    for reply in whole_messages(&mut out, lf) {
                        let index = inner.s2c.len();
                        inner.s2c.push(reply.clone());
                        let delivered = match inner.s2c_tamper.as_mut() {
                            Some(t) => t(index, reply),
                            None => Some(reply),
                        };
                        if let Some(d) = delivered {
                            inner.to_client.extend(d);
                        }
                    }
                    assert!(out.is_empty(), "the server produced a cut message");
                }
                Err(close) => inner.server_close = Some(close),
            }
        }
        Ok(())
    }
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), StreamError> {
        let mut p = self.0.borrow_mut();
        if p.client_pos + out.len() > p.to_client.len() {
            p.client_pos = p.to_client.len();
            return Err(StreamError::Closed);
        }
        let at = p.client_pos;
        out.copy_from_slice(&p.to_client[at..at + out.len()]);
        p.client_pos += out.len();
        Ok(())
    }
}
