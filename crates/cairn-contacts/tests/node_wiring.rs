//! P2-SESSION: the contacts layer wired into the node (draft
//! `docs/spec-drafts/v0.4/contacts.md` §17.4 "Established", §17.13 "the session derived
//! from `root`", the §7.1 and §7.8.1 changes). AI-written, no human review.
//!
//! Proposed rulings (not adopted by the owner): P2S-1, the session channel of types 0x03
//! and 0x04 (`NodeConfig::contacts`, off by default); P2S-3, a §7 session derived from an
//! Established `(peer, role, th, root)` as v0.3 §6.3 derives one from RK0, with `x_0` from
//! `root` under the new label `cairn/v1/contact/x0`, I saved Paired and R Pending; no
//! session for the early root of an introduction (IntroducerCanRead).
#![allow(clippy::needless_range_loop)]

mod common;

use cairn_contacts::node::{ContactNode, Event, WireError};
use cairn_contacts::session::{session_seed, LABEL_CONTACT_X0};
use cairn_contacts::*;
use cairn_core::labels::{LABEL_SESSION_BRAID_INIT, LABEL_SESSION_CLASSICAL_ROOT};
use cairn_core::node::{InstallStatus, Node, NodeConfig, Output};
use cairn_core::{FullSeed, Profile, MESHTASTIC, RETICULUM};
use cairn_primitives::{hkdf_expand_sha256, x25519};
use cairn_store::mem::MemMedium;
use cairn_store::SessionStatus;
use common::*;

type CN = ContactNode<MemMedium, TestRng>;

fn contact_node(dev: &Dev, tag: u64, profile: Profile) -> CN {
    let mut config = NodeConfig::new(profile);
    config.contacts = true;
    let node = Node::boot(MemMedium::new(4, 16), TestRng::new(9000 + tag), config)
        .unwrap()
        .0;
    ContactNode::new(node, &dev.cert, &SecretBytes::new(dev.seed), NOW).unwrap()
}

/// Every node of a test mesh. A node output addressed to a peer goes to that peer; a
/// contact frame (`Event::Carrier`) goes to every other node, as on a broadcast carrier.
struct Mesh {
    fps: Vec<Fingerprint>,
    nodes: Vec<CN>,
    /// Everything each node reported other than frames: (node index, event).
    seen: Vec<(usize, Event)>,
    now_ms: u64,
}

impl Mesh {
    fn new(devs: &[&Dev]) -> Mesh {
        Mesh::with_profile(devs, MESHTASTIC)
    }

    fn with_profile(devs: &[&Dev], profile: Profile) -> Mesh {
        Mesh {
            fps: devs.iter().map(|d| d.fp).collect(),
            nodes: devs
                .iter()
                .enumerate()
                .map(|(i, d)| contact_node(d, i as u64, profile))
                .collect(),
            seen: Vec::new(),
            now_ms: 0,
        }
    }

    /// Carries the frames in `events` (from node `from`) and everything they call for.
    fn carry(&mut self, from: usize, events: Vec<Event>) {
        let mut queue: Vec<(usize, Event)> = events.into_iter().map(|e| (from, e)).collect();
        let mut steps = 0;
        while !queue.is_empty() {
            steps += 1;
            assert!(steps < 10_000, "the mesh settles");
            let (src, event) = queue.remove(0);
            match event {
                Event::Node(Output::Carrier { peer, frame }) => {
                    if let Some(to) = self.fps.iter().position(|f| *f == peer) {
                        let out = self.nodes[to].on_carrier(&frame);
                        queue.extend(out.into_iter().map(|e| (to, e)));
                    }
                }
                Event::Carrier(frame) => {
                    for to in 0..self.nodes.len() {
                        if to != src {
                            let out = self.nodes[to].on_carrier(&frame);
                            queue.extend(out.into_iter().map(|e| (to, e)));
                        }
                    }
                }
                other => self.seen.push((src, other)),
            }
        }
    }

    /// Ticks every node a few times, 60 s apart, carrying what they send (the capability
    /// statements and the hello).
    fn settle(&mut self) {
        for _ in 0..4 {
            self.now_ms += 60_000;
            for i in 0..self.nodes.len() {
                let out = self.nodes[i].tick(self.now_ms);
                self.carry(i, out);
            }
        }
    }

    fn take_seen(&mut self) -> Vec<(usize, Event)> {
        core::mem::take(&mut self.seen)
    }

    /// Sends a user message from `a` to `b` and returns what `b` delivered.
    fn user_message(&mut self, a: usize, b: usize, body: &[u8]) -> Vec<Vec<u8>> {
        let peer = self.fps[b];
        let out = self.nodes[a].node_mut().send(&peer, body).unwrap();
        self.carry(a, out.into_iter().map(Event::Node).collect());
        let from = self.fps[a];
        self.take_seen()
            .into_iter()
            .filter_map(|(at, e)| match e {
                Event::Node(Output::Deliver { peer, body }) if at == b && peer == from => {
                    Some(body)
                }
                _ => None,
            })
            .collect()
    }

    fn status(&self, at: usize, peer: usize) -> Option<SessionStatus> {
        let fp = self.fps[peer];
        self.nodes[at]
            .node()
            .sessions()
            .into_iter()
            .find(|row| row.peer == fp)
            .map(|row| row.status)
    }
}

fn established(seen: &[(usize, Event)], at: usize) -> Vec<(Fingerprint, Mark)> {
    seen.iter()
        .filter_map(|(i, e)| match e {
            Event::Established { peer, mark } if *i == at => Some((*peer, *mark)),
            _ => None,
        })
        .collect()
}

/// A paired session between `a` and `b` made as a completed pairing ends
/// (`Node::install_session`), with the peers' cards registered as Paired (§17.4.1).
fn pair(mesh: &mut Mesh, devs: &[&Dev], a: usize, b: usize, run: u8) {
    let (fp_i, fp_r) = (devs[a].fp, devs[b].fp);
    let seed = |role: Role| {
        let x0 = SecretBytes::new([0x30 + run; 32]);
        FullSeed {
            role,
            s0: SecretBytes::new([0x10 + run; 32]),
            th: [run; 32],
            fp_i,
            fp_r,
            x0_public: x25519::public_key(&x0),
            x0_secret: (role == Role::R).then_some(x0),
            b_init: SecretBytes::new([0x50 + run; 32]),
        }
    };
    let hello = mesh.nodes[a]
        .node_mut()
        .install_session(seed(Role::I), InstallStatus::Paired)
        .unwrap();
    mesh.nodes[b]
        .node_mut()
        .install_session(seed(Role::R), InstallStatus::Pending)
        .unwrap();
    assert_eq!(mesh.nodes[a].register_paired(&devs[b].card), Ok(fp_r));
    assert_eq!(mesh.nodes[b].register_paired(&devs[a].card), Ok(fp_i));
    mesh.carry(a, hello.into_iter().map(Event::Node).collect());
}

/// P2S-3: the session seed from an Established `(peer, role, th, root)`, checked against
/// the labels: `S_0` and `B_init` as v0.3 §6.3 derives them from RK0, `x_0` under the new
/// label, held by R only.
#[test]
fn session_seed_follows_the_pairing_derivation() {
    let own = [0x01; 32];
    let peer = [0x02; 32];
    for role in [Role::I, Role::R] {
        let est = Established {
            peer,
            role,
            mark: Mark::ColdAuthenticated,
            th: [0x77; 32],
            root: SecretBytes::new([0x99; 32]),
        };
        let seed = session_seed(&own, &est).unwrap();
        let expand = |label: &str| {
            let mut out = [0u8; 32];
            hkdf_expand_sha256(&SecretBytes::new([0x99; 32]), label.as_bytes(), &mut out).unwrap();
            out
        };
        assert_eq!(seed.role, role);
        assert_eq!(seed.th, [0x77; 32]);
        let (fp_i, fp_r) = match role {
            Role::I => (own, peer),
            Role::R => (peer, own),
        };
        assert_eq!((seed.fp_i, seed.fp_r), (fp_i, fp_r));
        assert_eq!(seed.s0.expose(), &expand(LABEL_SESSION_CLASSICAL_ROOT));
        assert_eq!(seed.b_init.expose(), &expand(LABEL_SESSION_BRAID_INIT));
        let x0 = SecretBytes::new(expand(LABEL_CONTACT_X0));
        assert_eq!(seed.x0_public, x25519::public_key(&x0));
        assert_eq!(
            seed.x0_secret.as_ref().map(|s| *s.expose()),
            (role == Role::R).then_some(*x0.expose())
        );
    }
    assert!(
        !cairn_core::all_labels()
            .iter()
            .any(|l| l.starts_with(LABEL_CONTACT_X0) || LABEL_CONTACT_X0.starts_with(l)),
        "the new label is free in the v0.3 registry"
    );
}

/// §17.8 through two nodes: COLD_FIRST, COLD_REPLY, COLD_CONFIRM on the carrier; Ann
/// saves the session Paired on the reply and Ben Pending on the confirmation, Ann's hello
/// promotes it, and user messages then pass both ways.
#[test]
fn cold_contact_through_the_nodes_gives_a_working_session() {
    let (ann, ben) = (Dev::new(1), Dev::new(2));
    let devs = [&ann, &ben];
    let mut mesh = Mesh::new(&devs);
    let ek = mesh.nodes[1].begin_medium_term_key().unwrap();
    let mtk = ben.mtk_object(1, NOW - DAY, NOW + 6 * DAY, &ek);
    assert_eq!(mesh.nodes[1].install_medium_term_key(&mtk), Ok(1));
    let first = mesh.nodes[0]
        .cold_first(&ben.card, &mtk, b"hello from Ann")
        .unwrap();
    mesh.carry(0, vec![Event::Carrier(first)]);
    let seen = mesh.take_seen();
    assert!(seen.iter().any(|(i, e)| *i == 1
        && matches!(e, Event::ColdFirst { peer, content } if *peer == ann.fp && content == b"hello from Ann")));
    assert_eq!(mesh.status(1, 0), None, "no session before the handshake");
    let reply = mesh.nodes[1].cold_reply(&ann.fp, b"hi Ann").unwrap();
    mesh.carry(1, vec![Event::Carrier(reply)]);
    let seen = mesh.take_seen();
    assert!(seen.iter().any(|(i, e)| *i == 0
        && matches!(e, Event::ColdReply { peer, content } if *peer == ben.fp && content == b"hi Ann")));
    assert_eq!(
        established(&seen, 0),
        vec![(ben.fp, Mark::ColdAuthenticated)]
    );
    assert_eq!(
        established(&seen, 1),
        vec![(ann.fp, Mark::ColdAuthenticated)]
    );
    assert_eq!(mesh.status(0, 1), Some(SessionStatus::Paired));
    assert_eq!(
        mesh.status(1, 0),
        Some(SessionStatus::Paired),
        "promoted by the hello"
    );
    let th_a = mesh.nodes[0].node().session_th(&ben.fp).unwrap();
    assert_eq!(Some(th_a), mesh.nodes[1].node().session_th(&ann.fp));
    mesh.settle();
    assert_eq!(mesh.user_message(0, 1, b"first"), vec![b"first".to_vec()]);
    assert_eq!(mesh.user_message(1, 0, b"second"), vec![b"second".to_vec()]);
}

/// §17.7 through three nodes: Alice introduces Bob and Carol over her paired sessions
/// (type 0x03 on the session channel); the early root installs no session; the cards
/// and INTRO_H1 to H3 complete it, and Bob and Carol exchange user messages.
#[test]
fn introduction_through_the_nodes_gives_a_working_session() {
    let (alice, bob, carol) = (Dev::new(11), Dev::new(12), Dev::new(13));
    let devs = [&alice, &bob, &carol];
    let mut mesh = Mesh::new(&devs);
    pair(&mut mesh, &devs, 0, 1, 1);
    pair(&mut mesh, &devs, 0, 2, 2);
    mesh.settle();
    let _ = mesh.take_seen();
    let out = mesh.nodes[0].introduce(&bob.fp, &carol.fp).unwrap();
    mesh.carry(0, out);
    let seen = mesh.take_seen();
    let introduced: Vec<_> = seen
        .iter()
        .filter_map(|(i, e)| match e {
            Event::Introduced { peer, introducer } => Some((*i, *peer, *introducer)),
            _ => None,
        })
        .collect();
    assert_eq!(
        introduced,
        vec![(1, carol.fp, alice.fp), (2, bob.fp, alice.fp)],
        "each side holds the other, introducer can read"
    );
    assert_eq!(mesh.status(1, 2), None, "no session on the early root");
    assert_eq!(mesh.status(2, 1), None);
    // Each side obtains the other's card by any route; I sends INTRO_H1.
    let mut frames = Vec::new();
    for (at, card) in [(1, &carol.card), (2, &bob.card)] {
        let peer = if at == 1 { carol.fp } else { bob.fp };
        if let Some(h1) = mesh.nodes[at].on_intro_card(&peer, card).unwrap() {
            frames.push((at, h1));
        }
    }
    assert_eq!(frames.len(), 1, "only I starts");
    for (at, h1) in frames {
        mesh.carry(at, vec![Event::Carrier(h1)]);
    }
    let seen = mesh.take_seen();
    assert_eq!(
        established(&seen, 1),
        vec![(
            carol.fp,
            Mark::IntroducedBy {
                introducer: alice.fp
            }
        )]
    );
    assert_eq!(
        established(&seen, 2),
        vec![(
            bob.fp,
            Mark::IntroducedBy {
                introducer: alice.fp
            }
        )]
    );
    assert_eq!(mesh.status(1, 2), Some(SessionStatus::Paired));
    assert_eq!(mesh.status(2, 1), Some(SessionStatus::Paired));
    mesh.settle();
    assert_eq!(
        mesh.user_message(1, 2, b"hi Carol"),
        vec![b"hi Carol".to_vec()]
    );
    assert_eq!(mesh.user_message(2, 1, b"hi Bob"), vec![b"hi Bob".to_vec()]);
    assert!(
        mesh.nodes[0].node().session_th(&bob.fp).is_some(),
        "Alice's own sessions untouched"
    );
}

/// §17.9 through three paired nodes: the admin's distribution and every member's own go
/// over the session channel (type 0x04); GROUP frames on the carrier reach the others.
/// A three-member distribution (187 bytes) is above a Meshtastic session's body limit,
/// and §11 chunking of the session channel is not wired, so this runs on the Reticulum
/// profile; on Meshtastic `create_group` reports `NotSent` (`BodyTooLong`).
#[test]
fn a_group_through_the_nodes() {
    let (alice, bob, carol) = (Dev::new(21), Dev::new(22), Dev::new(23));
    let devs = [&alice, &bob, &carol];
    let mut mesh = Mesh::with_profile(&devs, RETICULUM);
    pair(&mut mesh, &devs, 0, 1, 1);
    pair(&mut mesh, &devs, 0, 2, 2);
    pair(&mut mesh, &devs, 1, 2, 3);
    mesh.settle();
    let _ = mesh.take_seen();
    let (id, out) = mesh.nodes[0]
        .create_group(&[alice.fp, bob.fp, carol.fp])
        .unwrap();
    mesh.carry(0, out);
    let keys = mesh.take_seen();
    assert!(
        !keys
            .iter()
            .any(|(_, e)| matches!(e, Event::NotSent { .. } | Event::Refused(_))),
        "every distribution sent and taken"
    );
    for (from, text) in [
        (0usize, b"from the admin".as_slice()),
        (1, b"from Bob"),
        (2, b"from Carol"),
    ] {
        let frame = mesh.nodes[from].send_group(&id, text).unwrap();
        mesh.carry(from, vec![Event::Carrier(frame)]);
        let got: Vec<usize> = mesh
            .take_seen()
            .into_iter()
            .filter_map(|(i, e)| match e {
                Event::GroupMessage {
                    group,
                    sender,
                    content,
                } if group == id && sender == mesh.fps[from] && content == text => Some(i),
                _ => None,
            })
            .collect();
        let mut want: Vec<usize> = (0..3).filter(|i| *i != from).collect();
        want.sort();
        assert_eq!(got, want, "sender {from}");
    }
}

/// §17.5: a REVOKE for a contact removes its entry and its session; the frame is
/// refused (RV-01) when malformed and changes nothing.
#[test]
fn revocation_deletes_the_session() {
    let (ann, ben) = (Dev::new(31), Dev::new(32));
    let devs = [&ann, &ben];
    let mut mesh = Mesh::new(&devs);
    pair(&mut mesh, &devs, 0, 1, 1);
    let bad = mesh.nodes[0].on_carrier(&[T_REVOKE; 10]);
    assert!(matches!(
        bad.as_slice(),
        [Event::Refused(ContactError::RevokeMalformed)]
    ));
    assert_eq!(mesh.status(0, 1), Some(SessionStatus::Paired));
    let revoke = revocation_frame(&ben.preimage).unwrap();
    let out = mesh.nodes[0].on_carrier(&revoke);
    assert!(out
        .iter()
        .any(|e| matches!(e, Event::Revocation(RevocationOutcome::Removed(fp)) if *fp == ben.fp)));
    assert_eq!(mesh.status(0, 1), None, "the session went with the contact");
    assert_eq!(mesh.nodes[0].contacts().contact(&ben.fp), None);
}

/// §17.4.1 "Registering a paired peer" through the node: only a peer the node holds a
/// session with; refusals change nothing.
#[test]
fn register_paired_needs_a_session() {
    let (ann, ben) = (Dev::new(41), Dev::new(42));
    let mut cn = contact_node(&ann, 0, MESHTASTIC);
    assert_eq!(cn.register_paired(&ben.card), Err(WireError::NoSession));
    assert_eq!(cn.contacts().contact(&ben.fp), None);
    assert_eq!(
        cn.register_paired(&ben.card[..10]),
        Err(WireError::Contact(ContactError::Malformed))
    );
}
