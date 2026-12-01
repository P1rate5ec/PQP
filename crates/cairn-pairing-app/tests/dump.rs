//! Item 4, the dump test (roadmap Phase 4 gate, second half): two nodes are provisioned by
//! two apps through cairn-core's own controller API, pair in optical mode with the app as
//! each node's phone, exchange messages over the cairn-sim channel, and then everything a
//! node holds is dumped. No 8-byte window of either identity's private key material (the
//! two seeds, the Ed25519 expanded scalar, the ML-DSA-65 expanded secret parts) or of any
//! revocation preimage may appear in it.
//!
//! What "everything a node holds" means here: the node's whole raw medium
//! (`MemMedium::dump`, every slot, ciphertext included), the store decrypted (a store
//! booted on that medium: secret settings, session table, every session's hot and cold
//! plaintext), and every byte that ever crossed into or out of the node
//! (controller messages, pairing-link bytes, carrier frames, delivered bodies). The node
//! has no RAM dump hook and this crate forbids `unsafe`, so RAM is covered by the input
//! argument: a node's RAM is a function of its inputs and its own RNG, so a secret that
//! never entered the node cannot be in its RAM. A heap scan of the node's RAM (as in
//! `conformance-pairing/`) is a harden-later item.
#![forbid(unsafe_code)]

mod common;

use std::collections::VecDeque;

use cairn_core::cert::{CARD_LEN, IDENTITY_PK_LEN};
use cairn_core::controller::{ControllerMsg, PairResult};
use cairn_core::node::{Node, NodeConfig, Output};
use cairn_core::{Fingerprint, Role, MESHTASTIC};
use cairn_pairing_app::{phone, OpticalSecret, Vault};
use cairn_primitives::{CheckedEntropy, Entropy, PrimError};
use cairn_sim::{Channel, ChannelConfig, LossModel};
use cairn_store::mem::MemMedium;
use cairn_store::Store;
use common::*;
use ed25519_dalek::SigningKey;
use ml_dsa::{ExpandedSigningKey, MlDsa65};

/// Deterministic node entropy (as cairn-core's `wiring_support::SeqEntropy`).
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

type N = Node<MemMedium, SeqEntropy>;

/// One device: a node, the app that is its phone, and every byte the node saw or said.
struct Side {
    node: N,
    app: Vault,
    rng: LogRng,
    seen: Vec<u8>,
    results: Vec<PairResult>,
}

impl Side {
    fn fp(&self) -> Fingerprint {
        self.node.fingerprint().expect("provisioned")
    }

    fn feed(&mut self, outputs: &[Output]) {
        for o in outputs {
            match o {
                Output::Carrier { frame, .. } => self.seen.extend_from_slice(frame),
                Output::Deliver { body, .. } | Output::Received { body, .. } => {
                    self.seen.extend_from_slice(body);
                }
                Output::PairingLink(b) | Output::Controller(b) => self.seen.extend_from_slice(b),
                Output::Status { .. } => {}
            }
        }
    }

    fn controller(&mut self, msg: &[u8]) -> Vec<Output> {
        self.seen.extend_from_slice(msg);
        let out = self.node.on_controller(msg);
        self.feed(&out);
        out
    }

    fn link(&mut self, bytes: &[u8]) -> Vec<Output> {
        self.seen.extend_from_slice(bytes);
        let out = self.node.on_pairing_link(bytes);
        self.feed(&out);
        out
    }

    fn carrier(&mut self, frame: &[u8]) -> Vec<Output> {
        self.seen.extend_from_slice(frame);
        let out = self.node.on_carrier(frame);
        self.feed(&out);
        out
    }
}

/// Boot a node on a blank medium and provision it from a fresh app: KEY_REPORT out of
/// the node, the app's CERT_INSTALL into it.
fn device(app_seed: u64, node_start: u128) -> Side {
    let medium = MemMedium::new(8, 32);
    let (node, _) = N::boot(
        medium,
        SeqEntropy { next: node_start },
        NodeConfig::new(MESHTASTIC),
    )
    .expect("boot");
    let mut rng = LogRng::new(app_seed);
    let app = Vault::create(&mut rng).expect("identity");
    let mut side = Side {
        node,
        app,
        rng,
        seen: Vec::new(),
        results: Vec::new(),
    };
    let report = side.node.key_report().expect("key report");
    side.feed(&report);
    let msgs: Vec<Vec<u8>> = report
        .iter()
        .filter_map(|o| match o {
            Output::Controller(m) => Some(m.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(msgs.len(), 1, "one KEY_REPORT");
    let install = side
        .app
        .on_key_report(&msgs[0], NOW, NOT_AFTER, &mut side.rng)
        .expect("the app answers KEY_REPORT");
    let out = side.controller(&install);
    assert!(
        !out.iter().any(|o| matches!(o, Output::Status { .. })),
        "CERT_INSTALL accepted"
    );
    let cert = side.node.certificate().expect("installed").to_vec();
    assert_eq!(cert[CARD_LEN + 32..CARD_LEN + 32 + 1952].len(), 1952);
    assert_eq!(side.app.nodes()[0].fingerprint, side.fp());
    side
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    I,
    R,
}

/// The phone's answer to one node output: a PEER_CERT gets the app's verdict.
fn phone_answers(side: &mut Side, outputs: &[Output]) -> Vec<Vec<u8>> {
    let mut answers = Vec::new();
    for o in outputs {
        if let Output::Controller(m) = o {
            match ControllerMsg::parse_from_node(m) {
                Ok(ControllerMsg::PeerCert(_)) => answers.push(phone::peer_verdict(m, NOW, false)),
                Ok(ControllerMsg::Result(r)) => side.results.push(r),
                Ok(_) => {}
                Err(e) => panic!("node sent a bad controller message: {e:?}"),
            }
        }
    }
    answers
}

/// R's phone shows the optical secret, I's phone scans it; both send PAIR_START and the
/// pairing runs over an in-memory pairing link until nothing moves.
fn pair(i: &mut Side, r: &mut Side) {
    i.node.set_pairing_role(Role::I);
    r.node.set_pairing_role(Role::R);
    let shown = OpticalSecret::generate(&mut r.rng).expect("os");
    let qr = shown.to_qr_bytes();
    let scanned = OpticalSecret::from_qr_bytes(&qr[..]).expect("scan");
    let start_r = phone::pair_start(shown, &mut r.rng).expect("R start");
    let start_i = phone::pair_start(scanned, &mut i.rng).expect("I start");
    enum Ev {
        Link(Who, Vec<u8>),
        Ctl(Who, Vec<u8>),
    }
    let mut queue = VecDeque::from([
        Ev::Ctl(Who::R, start_r.to_vec()),
        Ev::Ctl(Who::I, start_i.to_vec()),
    ]);
    while let Some(ev) = queue.pop_front() {
        let (to, out) = match ev {
            Ev::Link(to, b) => (to, if to == Who::I { i.link(&b) } else { r.link(&b) }),
            Ev::Ctl(to, m) => (
                to,
                if to == Who::I {
                    i.controller(&m)
                } else {
                    r.controller(&m)
                },
            ),
        };
        let me = if to == Who::I { &mut *i } else { &mut *r };
        for a in phone_answers(me, &out) {
            queue.push_back(Ev::Ctl(to, a));
        }
        let other = if to == Who::I { Who::R } else { Who::I };
        for o in out {
            if let Output::PairingLink(b) = o {
                queue.push_back(Ev::Link(other, b));
            }
        }
    }
}

fn lossless(seed: u64) -> Channel {
    Channel::new(ChannelConfig {
        loss: LossModel::Independent { loss_ppm: 0 },
        seed,
        max_reorder: 0,
        duplicate_ppm: 0,
        radio: None,
    })
}

/// Carry carrier frames both ways over two simulated channels until none is left.
/// Returns the bodies delivered to each side.
fn pump(
    a: &mut Side,
    b: &mut Side,
    first: Vec<Output>,
    from_a: bool,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut ab, mut ba) = (lossless(1), lossless(2));
    let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
    let push = |chan: &mut Channel, outs: &[Output]| {
        for o in outs {
            if let Output::Carrier { frame, .. } = o {
                chan.send(frame.clone());
            }
        }
    };
    if from_a {
        push(&mut ab, &first);
    } else {
        push(&mut ba, &first);
    }
    loop {
        let mut moved = false;
        while let Some(f) = ab.deliver() {
            moved = true;
            let out = b.carrier(&f);
            got_b.extend(out.iter().filter_map(|o| match o {
                Output::Deliver { body, .. } => Some(body.clone()),
                _ => None,
            }));
            push(&mut ba, &out);
        }
        while let Some(f) = ba.deliver() {
            moved = true;
            let out = a.carrier(&f);
            got_a.extend(out.iter().filter_map(|o| match o {
                Output::Deliver { body, .. } => Some(body.clone()),
                _ => None,
            }));
            push(&mut ab, &out);
        }
        if !moved {
            break;
        }
    }
    assert_eq!(ab.oversize() + ba.oversize(), 0);
    (got_a, got_b)
}

/// The capability statements both ways (cairn-core's exchange gate), by ticks at 0.
fn complete_exchange(a: &mut Side, b: &mut Side) {
    for _ in 0..4 {
        let out = a.node.tick(0);
        a.feed(&out);
        let moved_a = out.iter().any(|o| matches!(o, Output::Carrier { .. }));
        pump(a, b, out, true);
        let out = b.node.tick(0);
        b.feed(&out);
        let moved_b = out.iter().any(|o| matches!(o, Output::Carrier { .. }));
        pump(a, b, out, false);
        if !moved_a && !moved_b {
            break;
        }
    }
}

fn send(a: &mut Side, b: &mut Side, body: &[u8]) {
    let to = b.fp();
    let out = a.node.send(&to, body).expect("send");
    a.feed(&out);
    let (_, got_b) = pump(a, b, out, true);
    assert_eq!(got_b, vec![body.to_vec()], "delivered once");
}

/// Every secret of the app behind `side`, by name: the identity seeds come from the
/// app's first two draws, the preimages from its provisioning draw.
#[allow(deprecated)] // `to_expanded` is the only encoding of the expanded ML-DSA-65 key.
fn secrets(side: &Side) -> Vec<(String, Vec<u8>)> {
    let ed_seed: [u8; 32] = side.rng.draws[0].clone().try_into().unwrap();
    let xi: [u8; 32] = side.rng.draws[1].clone().try_into().unwrap();
    let ed = SigningKey::from_bytes(&ed_seed);
    let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&xi.into());
    let expanded = mldsa.to_expanded();
    let expanded = expanded.as_slice();
    // FIPS 204 skEncode: rho (32) || K (32) || tr (64) || s1 || s2 || t0. rho and tr are
    // public (rho is in the public key, tr is its hash), so they are not searched.
    let k = expanded[32..64].to_vec();
    let s_and_t0 = expanded[128..].to_vec();
    // The identity public key is in every certificate: a sanity check that the
    // dump holds what the search would find.
    assert_eq!(side.app.identity_public_key().len(), IDENTITY_PK_LEN);
    vec![
        ("ed25519 seed".into(), ed_seed.to_vec()),
        ("ed25519 scalar".into(), ed.to_scalar_bytes().to_vec()),
        ("ml-dsa-65 seed".into(), xi.to_vec()),
        ("ml-dsa-65 K".into(), k),
        ("ml-dsa-65 s1 s2 t0".into(), s_and_t0),
        ("revocation preimage".into(), side.rng.draws[2].clone()),
    ]
}

#[test]
fn no_identity_key_or_revocation_preimage_is_in_a_node_dump() {
    let mut i = device(101, 10_000);
    let mut r = device(102, 20_000);
    pair(&mut i, &mut r);
    assert_eq!(i.results, vec![PairResult::Paired]);
    assert_eq!(r.results, vec![PairResult::Pending, PairResult::Paired]);
    complete_exchange(&mut i, &mut r);
    for n in 0..5 {
        send(&mut i, &mut r, format!("i to r {n}").as_bytes());
        send(&mut r, &mut i, format!("r to i {n}").as_bytes());
    }

    let all_secrets: Vec<(String, Vec<u8>)> = secrets(&i)
        .into_iter()
        .map(|(n, s)| (format!("I's {n}"), s))
        .chain(
            secrets(&r)
                .into_iter()
                .map(|(n, s)| (format!("R's {n}"), s)),
        )
        .collect();
    let public = [
        i.app.identity_public_key().to_vec(),
        r.app.identity_public_key().to_vec(),
    ];

    for (name, side) in [("I", i), ("R", r)] {
        let Side { node, seen, .. } = side;
        let medium = node.into_medium();
        let raw = medium.dump();
        let plain = decrypted_store(medium.reboot());
        for (what, hay) in [
            ("raw medium", &raw),
            ("decrypted store", &plain),
            ("link traffic", &seen),
        ] {
            assert!(
                hay.len() > 6655,
                "{name} {what}: holds at least a certificate"
            );
            for (secret_name, secret) in &all_secrets {
                assert_eq!(
                    find_window(hay, secret),
                    None,
                    "{name} {what} holds a window of {secret_name}"
                );
            }
        }
        // Positive control: the search finds identity public key bytes where they must
        // be: the node's own certificate in its decrypted store (it keeps only the
        // peer's card, which holds the peer's identity fingerprint, not its keys), and
        // both certificates in the link traffic.
        let own = if name == "I" { &public[0] } else { &public[1] };
        assert!(
            find_window(&plain, &own[2..34]).is_some(),
            "{name} decrypted store: the search finds the node's own identity key"
        );
        assert!(
            public
                .iter()
                .all(|p| find_window(&seen, &p[2..34]).is_some()),
            "{name} link traffic: the search finds both identity keys"
        );
    }
}

/// Every plaintext the node's store holds: boot a store on the medium (as the node does
/// at power-up) and read the secret settings (the node's X-Wing seed and certificate),
/// the session table and the hot and cold plaintexts of every session.
fn decrypted_store(medium: MemMedium) -> Vec<u8> {
    let mut rng = CheckedEntropy::new(SeqEntropy { next: 900_000 });
    let (store, _) = Store::boot(medium, &mut rng).expect("the store boots");
    let mut out = store.secret_settings().expose().to_vec();
    let table = store.table();
    out.extend_from_slice(&table.settings);
    let mut sessions = 0;
    for (s, entry) in table.entries.iter().enumerate() {
        if let Some((peer, _)) = entry {
            out.extend_from_slice(peer);
            let (hot, cold) = store
                .load_session(u8::try_from(s).unwrap())
                .expect("the session loads");
            out.extend_from_slice(&hot);
            out.extend_from_slice(&cold);
            sessions += 1;
        }
    }
    assert_eq!(sessions, 1, "one paired session");
    out
}

#[test]
fn the_window_search_finds_a_planted_secret() {
    let secret: Vec<u8> = (0u8..32).map(|b| b.wrapping_mul(37) ^ 0x5A).collect();
    let mut hay = vec![0xEE; 4096];
    hay[1000..1000 + WINDOW].copy_from_slice(&secret[20..20 + WINDOW]);
    assert_eq!(find_window(&hay, &secret), Some((1000, 20)));
    hay[1000] ^= 1;
    assert_eq!(find_window(&hay, &secret), None);
}
