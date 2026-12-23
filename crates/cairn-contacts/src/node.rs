//! P2-SESSION: the contacts layer wired into the node (draft §17, its §7.1 and §7.8.1
//! changes). AI-written, no human review; nothing here is reviewed or claimed secure.
//!
//! [`ContactNode`] holds a [`Node`] booted with `NodeConfig::contacts` and the node's §17
//! state. It routes:
//! - carrier frames of types 0x21 to 0x28 to §17 before any tag lookup (the §7.1 change),
//!   every other frame to the node;
//! - application messages 0x03 and 0x04, which the node's sessions take for it
//!   (`Node::take_contact_messages`, proposed ruling P2S-1), to §17.7.1 and §17.9.2;
//! - every Established of a completed handshake to `Node::install_session`, with the
//!   seed of [`crate::session::session_seed`] (proposed ruling P2S-3): role I saved
//!   Paired, its hello released, role R saved Pending until I's first frame promotes it,
//!   as a pairing saves them (v0.3 §6.4). I's confirmation frame (COLD_CONFIRM, INTRO_H3)
//!   is output only after its session was saved; if the save fails it is withheld.
//! - No session is made from the early root of an introduction (mark IntroducerCanRead):
//!   the introducer can compute it (draft §17.7.2); proposed ruling P2S-3, fail closed.
//!
//! Every §17 draw comes from the node's checked source through its narrow draw
//! (`Node::holder_draw32`); the source itself is never lent out. Bodies of
//! types 0x03 and 0x04 hold secrets (a seed, a chain key) and are wiped after use.

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_core::caps::{APP_GROUP_KEY, APP_INTRODUCTION};
use cairn_core::node::{InstallStatus, Node, Output};
use cairn_core::CoreError;
use cairn_primitives::{Entropy, SecretBytes};
use cairn_store::Medium;
use zeroize::{Zeroize, Zeroizing};

use crate::session::session_seed;
use crate::{
    ColdReply, ContactError, Contacts, Draw, Established, Fingerprint, Group, GroupEvent,
    IntroStep, Mark, RevocationOutcome, Role, GROUP_ID_LEN, T_COLD_CONFIRM, T_COLD_FIRST,
    T_COLD_REPLY, T_GROUP, T_INTRO_H1, T_INTRO_H2, T_INTRO_H3, T_REVOKE, XWING_EK_LEN,
};

/// Offset of the group id in a sender key distribution (§17.9.2: app_type, version).
const DIST_ID_AT: usize = 2;

/// What a [`ContactNode`] call asks the platform to do or show.
#[derive(Debug)]
pub enum Event {
    /// An output of the node, unchanged.
    Node(Output),
    /// A contact frame (0x21 to 0x28) for the carrier, addressed to nobody.
    Carrier(Vec<u8>),
    /// §17.8.2 step 7: an accepted first message, sender unverified (ColdUnverified).
    ColdFirst { peer: Fingerprint, content: Vec<u8> },
    /// §17.8.3: the content of an accepted COLD_REPLY.
    ColdReply { peer: Fingerprint, content: Vec<u8> },
    /// A handshake completed and the contact's session was saved.
    Established { peer: Fingerprint, mark: Mark },
    /// §17.7.1: `peer` introduced by `introducer` (mark IntroducerCanRead); no session.
    Introduced {
        peer: Fingerprint,
        introducer: Fingerprint,
    },
    /// A handshake completed but its session could not be saved (`error`); for I the
    /// confirmation frame was withheld.
    SessionNotSaved { peer: Fingerprint, error: CoreError },
    /// §17.5: the outcome of an accepted REVOKE; the sessions of removed contacts are
    /// deleted (their deletion outputs follow as `Node` events).
    Revocation(RevocationOutcome),
    /// §17.9.2: a sender key distribution accepted from `from`.
    GroupKey {
        group: [u8; GROUP_ID_LEN],
        from: Fingerprint,
        event: GroupEvent,
    },
    /// §17.9.3: a GROUP frame opened.
    GroupMessage {
        group: [u8; GROUP_ID_LEN],
        sender: Fingerprint,
        content: Vec<u8>,
    },
    /// A message of the session channel this layer had to send was refused by the node.
    NotSent { peer: Fingerprint, error: CoreError },
    /// A contact frame or message refused by its §17.10 row; nothing changed (R9).
    Refused(ContactError),
}

/// Why a call of [`ContactNode`] was refused; nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A §17.10 row.
    Contact(ContactError),
    /// The node refused (a send on the session channel, a store error).
    Core(CoreError),
    /// `register_paired`: the node holds no session with the card's device.
    NoSession,
    /// No group with this id.
    NoGroup,
}

impl From<ContactError> for WireError {
    fn from(e: ContactError) -> Self {
        WireError::Contact(e)
    }
}

/// The node's narrow 32-byte draw (`Node::holder_draw32`, the draw the internet-slice
/// draft §1.3 gives the mailbox layer) as the randomness of §17: randomness enters the
/// node only through its one checked source (threat T7), and the source itself is never
/// lent out (unit C9O-3). A refused draw clears the node's `rng_ok` (§6.5); while it is
/// clear every operation that draws is CT-12.
struct NodeDraw<'a, M: Medium, E: Entropy>(&'a mut Node<M, E>);

impl<M: Medium, E: Entropy> Draw for NodeDraw<'_, M, E> {
    fn draw(&mut self, out: &mut [u8]) -> Result<(), ContactError> {
        let mut block = Zeroizing::new([0u8; 32]);
        for chunk in out.chunks_mut(32) {
            if self.0.holder_draw32(&mut block).is_err() {
                return Err(ContactError::Entropy);
            }
            chunk.copy_from_slice(block.get(..chunk.len()).ok_or(ContactError::Entropy)?);
        }
        Ok(())
    }
}

/// A node and its §17 state. Each group is boxed so its own chain key never moves when
/// the list grows (review C-M2).
#[allow(clippy::vec_box)]
pub struct ContactNode<M: Medium, E: Entropy> {
    node: Node<M, E>,
    contacts: Box<Contacts>,
    groups: Vec<Box<Group>>,
}

impl<M: Medium, E: Entropy> ContactNode<M, E> {
    /// Wraps `node` (booted with `NodeConfig::contacts`) with §17 state started from the
    /// node's own certificate and X-Wing static seed (§17.4.1).
    ///
    /// # Errors
    /// The §17.10 row of the first failing check of `Contacts::new`.
    pub fn new(
        node: Node<M, E>,
        own_cert: &[u8],
        static_seed: &SecretBytes<32>,
        now: u64,
    ) -> Result<Self, ContactError> {
        Ok(ContactNode {
            node,
            contacts: Box::new(Contacts::new(own_cert, static_seed, now)?),
            groups: Vec::new(),
        })
    }

    #[must_use]
    pub fn node(&self) -> &Node<M, E> {
        &self.node
    }

    pub fn node_mut(&mut self) -> &mut Node<M, E> {
        &mut self.node
    }

    #[must_use]
    pub fn contacts(&self) -> &Contacts {
        &self.contacts
    }

    /// §17.3: the platform's time.
    pub fn advance_time(&mut self, now: u64) {
        self.contacts.advance_time(now);
    }

    /// `Node::tick`, its outputs as events.
    pub fn tick(&mut self, monotonic_ms: u64) -> Vec<Event> {
        let out = self.node.tick(monotonic_ms);
        out.into_iter().map(Event::Node).collect()
    }

    /// §17.4.1 "Registering a paired peer", for a device the node holds a session with
    /// (the pairing's peer card, handed over by the platform).
    ///
    /// # Errors
    /// `NoSession` when the node holds no session with the card's device (checked after
    /// CT-01); otherwise the rows of `Contacts::add_paired`.
    pub fn register_paired(&mut self, card: &[u8]) -> Result<Fingerprint, WireError> {
        let fp = cairn_core::cert::parse_radio_card(card)
            .map_err(|_| ContactError::Malformed)?
            .fingerprint();
        if !self.node.sessions().iter().any(|row| row.peer == fp) {
            return Err(WireError::NoSession);
        }
        Ok(self.contacts.add_paired(card)?)
    }

    /// §17.6 step 1: a fresh pending medium-term key; its encapsulation key goes to the
    /// phone to be signed.
    ///
    /// # Errors
    /// CT-11, CT-12.
    pub fn begin_medium_term_key(&mut self) -> Result<[u8; XWING_EK_LEN], WireError> {
        Ok(self
            .contacts
            .begin_medium_term_key(&mut NodeDraw(&mut self.node))?)
    }

    /// §17.6 step 2.
    ///
    /// # Errors
    /// As `Contacts::install_medium_term_key`.
    pub fn install_medium_term_key(&mut self, object: &[u8]) -> Result<u32, WireError> {
        Ok(self.contacts.install_medium_term_key(object)?)
    }

    /// §17.8.1: a COLD_FIRST for the carrier.
    ///
    /// # Errors
    /// As `Contacts::cold_first`.
    pub fn cold_first(
        &mut self,
        peer_card: &[u8],
        peer_mtk: &[u8],
        content: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        Ok(self
            .contacts
            .cold_first(peer_card, peer_mtk, content, &mut NodeDraw(&mut self.node))?)
    }

    /// §17.8.3: a COLD_REPLY for the carrier.
    ///
    /// # Errors
    /// As `Contacts::cold_reply`.
    pub fn cold_reply(&mut self, peer: &Fingerprint, content: &[u8]) -> Result<Vec<u8>, WireError> {
        Ok(self
            .contacts
            .cold_reply(peer, content, &mut NodeDraw(&mut self.node))?)
    }

    /// §17.7.1, introducer: introduces `a` and `b` over the paired sessions, `a` first.
    /// If the second send is refused the first is already out: `a` then holds an entry
    /// that waits for a card that `b` cannot match (stated, harden later).
    ///
    /// # Errors
    /// As `Contacts::introduce`; a refused send as `Core`.
    pub fn introduce(&mut self, a: &Fingerprint, b: &Fingerprint) -> Result<Vec<Event>, WireError> {
        let (to_a, to_b) = self
            .contacts
            .introduce(a, b, &mut NodeDraw(&mut self.node))?;
        let (to_a, to_b) = (Zeroizing::new(to_a), Zeroizing::new(to_b));
        let mut events = Vec::new();
        for (peer, body) in [(a, &to_a), (b, &to_b)] {
            let out = self
                .node
                .send_contact(peer, body.as_slice())
                .map_err(WireError::Core)?;
            events.extend(out.into_iter().map(Event::Node));
        }
        Ok(events)
    }

    /// §17.7.3: the card of an introduced peer; INTRO_H1 for the carrier when this side
    /// is I.
    ///
    /// # Errors
    /// As `Contacts::on_intro_card`.
    pub fn on_intro_card(
        &mut self,
        peer: &Fingerprint,
        card: &[u8],
    ) -> Result<Option<Vec<u8>>, WireError> {
        Ok(self
            .contacts
            .on_intro_card(peer, card, &mut NodeDraw(&mut self.node))?)
    }

    /// §17.9: creates a group with this node as admin and sends its distribution to every
    /// other member over their sessions. Returns the group id and the node's outputs.
    ///
    /// # Errors
    /// As `Group::create`.
    pub fn create_group(
        &mut self,
        members: &[Fingerprint],
    ) -> Result<([u8; GROUP_ID_LEN], Vec<Event>), WireError> {
        let own = self.contacts.fingerprint();
        let group = Group::create(&own, members, &mut NodeDraw(&mut self.node))?;
        let id = group.id();
        self.groups.push(Box::new(group));
        let mut events = Vec::new();
        self.distribute(self.groups.len() - 1, &mut events);
        Ok((id, events))
    }

    /// §17.9.3: a GROUP frame for the carrier.
    ///
    /// # Errors
    /// `NoGroup`; as `Group::seal`.
    pub fn send_group(
        &mut self,
        group: &[u8; GROUP_ID_LEN],
        content: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        let g = self
            .groups
            .iter_mut()
            .find(|g| g.id() == *group)
            .ok_or(WireError::NoGroup)?;
        Ok(g.seal(content)?)
    }

    /// §17.9.2 "Removal", admin only: re-keys and distributes to every remaining member.
    ///
    /// # Errors
    /// `NoGroup`; as `Group::remove_member`.
    pub fn remove_member(
        &mut self,
        group: &[u8; GROUP_ID_LEN],
        member: &Fingerprint,
    ) -> Result<Vec<Event>, WireError> {
        let at = self
            .groups
            .iter()
            .position(|g| g.id() == *group)
            .ok_or(WireError::NoGroup)?;
        let g = self.groups.get_mut(at).ok_or(WireError::NoGroup)?;
        g.remove_member(member, &mut NodeDraw(&mut self.node))?;
        let mut events = Vec::new();
        self.distribute(at, &mut events);
        Ok(events)
    }

    /// One carrier frame: types 0x21 to 0x28 go to §17 before any tag lookup (the §7.1
    /// change); every other frame goes to the node, and the contacts messages its
    /// sessions took are then acted on.
    pub fn on_carrier(&mut self, frame: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        match frame.first().copied() {
            Some(T_COLD_FIRST) => match self.contacts.on_cold_first(frame) {
                Ok(first) => events.push(Event::ColdFirst {
                    peer: first.peer,
                    content: first.content,
                }),
                Err(e) => events.push(Event::Refused(e)),
            },
            Some(T_COLD_REPLY) => match self.contacts.on_cold_reply(frame) {
                Ok(reply) => self.on_reply(reply, &mut events),
                Err(e) => events.push(Event::Refused(e)),
            },
            Some(T_COLD_CONFIRM) => match self.contacts.on_cold_confirm(frame) {
                Ok(est) => self.establish(est, None, &mut events),
                Err(e) => events.push(Event::Refused(e)),
            },
            Some(T_INTRO_H1 | T_INTRO_H2 | T_INTRO_H3) => {
                match self
                    .contacts
                    .on_intro_frame(frame, &mut NodeDraw(&mut self.node))
                {
                    Ok(IntroStep::Reply(h2)) => events.push(Event::Carrier(h2)),
                    Ok(IntroStep::Done { established, reply }) => {
                        self.establish(established, reply, &mut events);
                    }
                    Err(e) => events.push(Event::Refused(e)),
                }
            }
            Some(T_REVOKE) => match self.contacts.on_revocation(frame) {
                Ok(outcome) => self.on_revoked(outcome, &mut events),
                Err(e) => events.push(Event::Refused(e)),
            },
            Some(T_GROUP) => {
                let opened = self
                    .groups
                    .iter_mut()
                    .find_map(|g| g.open(frame).ok().map(|(sender, c)| (g.id(), sender, c)));
                events.push(match opened {
                    Some((group, sender, content)) => Event::GroupMessage {
                        group,
                        sender,
                        content,
                    },
                    None => Event::Refused(ContactError::GroupNoMatch),
                });
            }
            _ => {
                let out = self.node.on_carrier(frame);
                events.extend(out.into_iter().map(Event::Node));
                self.take_messages(&mut events);
            }
        }
        events
    }

    /// §17.8.3 at Ann: save the session, then output COLD_CONFIRM; the reply content is
    /// authenticated and shown either way.
    fn on_reply(&mut self, reply: ColdReply, events: &mut Vec<Event>) {
        let ColdReply {
            established,
            content,
            confirm,
        } = reply;
        let peer = established.peer;
        self.establish(established, Some(confirm), events);
        events.push(Event::ColdReply { peer, content });
    }

    /// Saves the session of a completed handshake (P2S-3) and outputs `confirm` after it.
    fn establish(&mut self, est: Established, confirm: Option<Vec<u8>>, events: &mut Vec<Event>) {
        let (peer, mark) = (est.peer, est.mark);
        let status = match est.role {
            Role::I => InstallStatus::Paired,
            Role::R => InstallStatus::Pending,
        };
        let saved = session_seed(&self.contacts.fingerprint(), &est)
            .map_err(|_| CoreError::Reject(cairn_core::FailureId::P12))
            .and_then(|seed| self.node.install_session(seed, status));
        drop(est);
        match saved {
            Ok(out) => {
                events.push(Event::Established { peer, mark });
                // The confirmation before the hello, so that R has saved its session when
                // the hello arrives.
                if let Some(frame) = confirm {
                    events.push(Event::Carrier(frame));
                }
                events.extend(out.into_iter().map(Event::Node));
            }
            Err(error) => events.push(Event::SessionNotSaved { peer, error }),
        }
    }

    /// §17.5 steps 3 and 5: the sessions of every removed contact go too.
    fn on_revoked(&mut self, outcome: RevocationOutcome, events: &mut Vec<Event>) {
        let gone: Vec<Fingerprint> = match &outcome {
            RevocationOutcome::OwnDevice => {
                self.groups.clear();
                self.node.sessions().iter().map(|row| row.peer).collect()
            }
            RevocationOutcome::Removed(fp) => alloc::vec![*fp],
            RevocationOutcome::RemovedSeveral(fps) => fps.clone(),
            RevocationOutcome::AlreadyRecorded | RevocationOutcome::Recorded => Vec::new(),
        };
        events.push(Event::Revocation(outcome));
        for fp in gone {
            // A peer can hold two rows while a replacement is in progress; each call
            // deletes one (decisions of 2026-11-22).
            for _ in 0..2 {
                match self.node.delete_session(&fp) {
                    Ok(out) => events.extend(out.into_iter().map(Event::Node)),
                    Err(_) => break,
                }
            }
        }
    }

    /// The contacts messages the node's sessions took (P2S-1), each wiped after use.
    fn take_messages(&mut self, events: &mut Vec<Event>) {
        for message in self.node.take_contact_messages() {
            let from = message.peer;
            let body = Zeroizing::new(message.content);
            match body.first().copied() {
                Some(APP_INTRODUCTION) => match self.contacts.on_introduction(&from, &body) {
                    Ok(est) => events.push(Event::Introduced {
                        peer: est.peer,
                        introducer: from,
                    }),
                    Err(e) => events.push(Event::Refused(e)),
                },
                Some(APP_GROUP_KEY) => self.on_distribution(&from, &body, events),
                _ => events.push(Event::Refused(ContactError::Malformed)),
            }
        }
    }

    /// §17.9.2 receipt; a join or a re-key sends this member's own distribution.
    fn on_distribution(&mut self, from: &Fingerprint, body: &[u8], events: &mut Vec<Event>) {
        let id: Option<[u8; GROUP_ID_LEN]> = body
            .get(DIST_ID_AT..DIST_ID_AT + GROUP_ID_LEN)
            .and_then(|s| s.try_into().ok());
        let Some(id) = id else {
            events.push(Event::Refused(ContactError::GroupMalformed));
            return;
        };
        let at = self.groups.iter().position(|g| g.id() == id);
        let result = match at {
            Some(at) => match self.groups.get_mut(at) {
                Some(g) => g
                    .on_distribution(from, body, &mut NodeDraw(&mut self.node))
                    .map(|event| (at, event, event == GroupEvent::Rekeyed)),
                None => Err(ContactError::GroupMalformed),
            },
            None => {
                // Join (§17.9.2): only from a contact in the table, so a device this
                // node never accepted cannot enrol it in a group.
                if self.contacts.contact(from).is_none_or(|v| {
                    matches!(
                        v.mark,
                        Mark::ColdUnverified | Mark::IntroducerCanRead { .. }
                    )
                }) {
                    Err(ContactError::GroupNotMember)
                } else {
                    let own = self.contacts.fingerprint();
                    Group::join(&own, from, body, &mut NodeDraw(&mut self.node)).map(|g| {
                        self.groups.push(Box::new(g));
                        // A join reports the distribution it took; the own one is sent.
                        (self.groups.len() - 1, GroupEvent::SenderKey, true)
                    })
                }
            }
        };
        match result {
            Ok((at, event, send_own)) => {
                events.push(Event::GroupKey {
                    group: id,
                    from: *from,
                    event,
                });
                if send_own {
                    self.distribute(at, events);
                }
            }
            Err(e) => events.push(Event::Refused(e)),
        }
    }

    /// Sends group `at`'s own distribution to every other current member.
    fn distribute(&mut self, at: usize, events: &mut Vec<Event>) {
        let Some(g) = self.groups.get(at) else {
            return;
        };
        let own = self.contacts.fingerprint();
        let mut bodies = Vec::new();
        for m in g.members() {
            if m == own {
                continue;
            }
            if let Ok(body) = g.distribution_for(&m) {
                bodies.push((m, Zeroizing::new(body)));
            }
        }
        for (peer, mut body) in bodies {
            match self.node.send_contact(&peer, body.as_slice()) {
                Ok(out) => events.extend(out.into_iter().map(Event::Node)),
                Err(error) => events.push(Event::NotSent { peer, error }),
            }
            body.zeroize();
        }
    }
}
