//! A small sender-key group (draft §17.9), one member's view.
//!
//! Every refused call changes nothing: each operation computes its result first and
//! changes the state only at the end, after every check and every entropy draw.

use alloc::boxed::Box;
use alloc::vec::Vec;
use cairn_primitives::hash::sha256;
use cairn_primitives::{aead, Entropy, SecretBytes};
use zeroize::Zeroizing;

use crate::kdf::{group_next, group_position};
use crate::{
    ct_eq, ContactError, Fingerprint, GroupEvent, APP_GROUP_KEY, FP_LEN, GROUP_DIST_FIXED,
    GROUP_ID_LEN, GROUP_MAX_CANDIDATES, GROUP_MAX_MEMBERS, GROUP_MIN_MEMBERS, GROUP_OVERHEAD,
    GROUP_WINDOW, T_GROUP, VERSION,
};

/// Offsets of the sender key distribution (§17.9.2).
const OFF_ID: usize = 2;
const OFF_EPOCH: usize = OFF_ID + GROUP_ID_LEN;
const OFF_N: usize = OFF_EPOCH + 4;
const OFF_MEMBERS: usize = OFF_N + 1;
/// Smallest valid distribution: two members (§17.9.2 step 1, "below 155").
const DIST_MIN: usize = GROUP_DIST_FIXED + GROUP_MIN_MEMBERS * FP_LEN;
const _: () = assert!(DIST_MIN == 155);
/// GROUP frame header: type and tag (§17.9.3).
const GROUP_HEAD: usize = 1 + 4;

/// A chain key and the position it is at.
struct Chain {
    ck: SecretBytes<32>,
    next: u32,
}

/// Another member's receiving chain of the current epoch, with the hash of the
/// distribution that installed it (to tell a duplicate from a conflict).
struct Peer {
    fp: Fingerprint,
    chain: Chain,
    body_hash: [u8; 32],
}

// Review C-M2: the boxed receiving chains are deliberate (see `peers`).
#[allow(clippy::vec_box)]
/// One member's state of one group: id, epoch, members, admin, its own sending chain and
/// the other members' receiving chains of the current epoch.
pub struct Group {
    own: Fingerprint,
    id: [u8; GROUP_ID_LEN],
    epoch: u32,
    /// Strictly ascending.
    members: Vec<Fingerprint>,
    admin: Fingerprint,
    own_chain: Chain,
    /// In member (ascending) order. Boxed (review C-M2): `insert` and growth move only
    /// pointers, so no chain key is left in the buffer's spare capacity or a freed block.
    peers: Vec<Box<Peer>>,
}

/// A parsed distribution; the chain key is wiped on drop.
struct Dist {
    id: [u8; GROUP_ID_LEN],
    epoch: u32,
    members: Vec<Fingerprint>,
    ck: SecretBytes<32>,
    start: u32,
    /// The admin the sender names (proposed ruling P2S-2, review C-M1).
    admin: Fingerprint,
    body_hash: [u8; 32],
}

fn draw_chain(rng: &mut impl Entropy) -> Result<SecretBytes<32>, ContactError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rng.fill(raw.as_mut_slice())
        .map_err(|_| ContactError::Entropy)?;
    Ok(SecretBytes::new(*raw))
}

fn contains(members: &[Fingerprint], fp: &Fingerprint) -> bool {
    members.iter().any(|m| ct_eq(m, fp))
}

fn strictly_ascending(members: &[Fingerprint]) -> bool {
    members.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

/// §17.9.2 step 1 (GR-01): lengths, types, `n` and epoch 0.
fn parse_dist(body: &[u8]) -> Result<Dist, ContactError> {
    let bad = ContactError::GroupMalformed;
    let len = body.len();
    if len < DIST_MIN {
        return Err(bad);
    }
    let var = len - GROUP_DIST_FIXED;
    if !var.is_multiple_of(FP_LEN) {
        return Err(bad);
    }
    let count = var / FP_LEN;
    let head = body.first_chunk::<OFF_MEMBERS>().ok_or(bad)?;
    let [app, version, ..] = *head;
    if app != APP_GROUP_KEY || version != VERSION {
        return Err(bad);
    }
    let n = usize::from(head[OFF_N]);
    if n != count {
        return Err(bad);
    }
    let id: [u8; GROUP_ID_LEN] = head
        .get(OFF_ID..OFF_EPOCH)
        .and_then(|s| s.try_into().ok())
        .ok_or(bad)?;
    let epoch_bytes: [u8; 4] = head
        .get(OFF_EPOCH..OFF_N)
        .and_then(|s| s.try_into().ok())
        .ok_or(bad)?;
    let epoch = u32::from_be_bytes(epoch_bytes);
    if epoch == 0 {
        return Err(bad);
    }
    let members_end = OFF_MEMBERS + n * FP_LEN;
    let members: Vec<Fingerprint> = body
        .get(OFF_MEMBERS..members_end)
        .ok_or(bad)?
        .as_chunks::<FP_LEN>()
        .0
        .to_vec();
    if members.len() != n {
        return Err(bad);
    }
    let tail = body.get(members_end..).ok_or(bad)?;
    let (ck, rest) = tail.split_first_chunk::<32>().ok_or(bad)?;
    let (start, rest) = rest.split_first_chunk::<4>().ok_or(bad)?;
    let admin: Fingerprint = *rest.first_chunk::<FP_LEN>().ok_or(bad)?;
    Ok(Dist {
        id,
        epoch,
        members,
        ck: SecretBytes::new(*ck),
        start: u32::from_be_bytes(*start),
        admin,
        body_hash: sha256(&[body]),
    })
}

/// §17.9.2 steps 3 and 4: member count and order (GR-03), then `from` and `own` listed and
/// distinct (GR-02).
fn check_members(d: &Dist, own: &Fingerprint, from: &Fingerprint) -> Result<(), ContactError> {
    if !(GROUP_MIN_MEMBERS..=GROUP_MAX_MEMBERS).contains(&d.members.len())
        || !strictly_ascending(&d.members)
    {
        return Err(ContactError::GroupBadMembers);
    }
    if !contains(&d.members, from) || !contains(&d.members, own) || ct_eq(from, own) {
        return Err(ContactError::GroupNotMember);
    }
    Ok(())
}

fn aad(tag: &[u8; 4], id: &[u8; GROUP_ID_LEN], epoch: u32, sender: &Fingerprint) -> Vec<u8> {
    let mut a = Vec::with_capacity(1 + 4 + GROUP_ID_LEN + 4 + FP_LEN);
    a.push(T_GROUP);
    a.extend_from_slice(tag);
    a.extend_from_slice(id);
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(sender);
    a
}

impl Group {
    /// Creates a group with `own` as admin, epoch 1, a fresh group id and own chain
    /// (§17.9). `members` includes `own`, in any order.
    ///
    /// # Errors
    /// GR-03 (count or duplicates), GR-02 (`own` missing), CT-12.
    pub fn create(
        own: &Fingerprint,
        members: &[Fingerprint],
        rng: &mut impl Entropy,
    ) -> Result<Group, ContactError> {
        if !(GROUP_MIN_MEMBERS..=GROUP_MAX_MEMBERS).contains(&members.len()) {
            return Err(ContactError::GroupBadMembers);
        }
        let mut sorted = members.to_vec();
        sorted.sort_unstable();
        if !strictly_ascending(&sorted) {
            return Err(ContactError::GroupBadMembers);
        }
        if !contains(&sorted, own) {
            return Err(ContactError::GroupNotMember);
        }
        let mut id = [0u8; GROUP_ID_LEN];
        rng.fill(&mut id).map_err(|_| ContactError::Entropy)?;
        let ck = draw_chain(rng)?;
        Ok(Group {
            own: *own,
            id,
            epoch: 1,
            members: sorted,
            admin: *own,
            own_chain: Chain { ck, next: 0 },
            peers: Vec::new(),
        })
    }

    /// Joins from the first distribution received, from any member; the admin is the one
    /// the distribution names (§17.9.2 "Join", proposed ruling P2S-2, review C-M1: before,
    /// `from` was taken as the admin, so a member's redistribution that arrived first made
    /// that member the admin here).
    ///
    /// # Errors
    /// GR-01, GR-03 (also when the named admin is not a member), GR-02 (also when the named
    /// admin is the receiver), CT-12.
    pub fn join(
        own: &Fingerprint,
        from: &Fingerprint,
        body: &[u8],
        rng: &mut impl Entropy,
    ) -> Result<Group, ContactError> {
        let d = parse_dist(body)?;
        check_members(&d, own, from)?;
        // Proposed ruling P2S-2: the named admin is another member. In `on_distribution`
        // the same follows from the admin check there (the group's admin is a member).
        if !contains(&d.members, &d.admin) {
            return Err(ContactError::GroupBadMembers);
        }
        if ct_eq(&d.admin, own) {
            return Err(ContactError::GroupNotMember);
        }
        let ck = draw_chain(rng)?;
        Ok(Group {
            own: *own,
            id: d.id,
            epoch: d.epoch,
            members: d.members,
            admin: d.admin,
            own_chain: Chain { ck, next: 0 },
            peers: alloc::vec![Box::new(Peer {
                fp: *from,
                chain: Chain {
                    ck: d.ck,
                    next: d.start,
                },
                body_hash: d.body_hash,
            })],
        })
    }

    #[must_use]
    pub fn id(&self) -> [u8; GROUP_ID_LEN] {
        self.id
    }

    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Current members, ascending.
    #[must_use]
    pub fn members(&self) -> Vec<Fingerprint> {
        self.members.clone()
    }

    #[must_use]
    pub fn admin(&self) -> Fingerprint {
        self.admin
    }

    /// This member's sender key distribution for `member` (§17.9.2).
    ///
    /// # Errors
    /// GR-02 when `member` is not another current member.
    pub fn distribution_for(&self, member: &Fingerprint) -> Result<Vec<u8>, ContactError> {
        if !contains(&self.members, member) || ct_eq(member, &self.own) {
            return Err(ContactError::GroupNotMember);
        }
        let n = u8::try_from(self.members.len()).map_err(|_| ContactError::GroupBadMembers)?;
        let mut out = Vec::with_capacity(GROUP_DIST_FIXED + FP_LEN * self.members.len());
        out.push(APP_GROUP_KEY);
        out.push(VERSION);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.push(n);
        for m in &self.members {
            out.extend_from_slice(m);
        }
        out.extend_from_slice(self.own_chain.ck.expose());
        out.extend_from_slice(&self.own_chain.next.to_be_bytes());
        out.extend_from_slice(&self.admin);
        Ok(out)
    }

    /// A received distribution from the pairwise session with `from` (§17.9.2).
    ///
    /// # Errors
    /// GR-01, GR-11, GR-03, GR-02, GR-04, GR-05, GR-06, CT-12.
    pub fn on_distribution(
        &mut self,
        from: &Fingerprint,
        body: &[u8],
        rng: &mut impl Entropy,
    ) -> Result<GroupEvent, ContactError> {
        let d = parse_dist(body)?;
        if !ct_eq(&d.id, &self.id) {
            return Err(ContactError::GroupWrongGroup);
        }
        check_members(&d, &self.own, from)?;
        if d.epoch < self.epoch {
            return Err(ContactError::GroupStaleEpoch);
        }
        if !d.members.iter().all(|m| contains(&self.members, m)) {
            return Err(ContactError::GroupBadMembers);
        }
        // Proposed ruling P2S-2 (review C-M1): the admin never changes.
        if !ct_eq(&d.admin, &self.admin) {
            return Err(ContactError::GroupConflict);
        }
        if d.epoch > self.epoch {
            if !ct_eq(from, &self.admin) {
                return Err(ContactError::GroupEpochAhead);
            }
            let ck = draw_chain(rng)?;
            self.epoch = d.epoch;
            self.members = d.members;
            self.own_chain = Chain { ck, next: 0 };
            self.peers = alloc::vec![Box::new(Peer {
                fp: *from,
                chain: Chain {
                    ck: d.ck,
                    next: d.start,
                },
                body_hash: d.body_hash,
            })];
            return Ok(GroupEvent::Rekeyed);
        }
        if d.members.len() != self.members.len()
            || !d
                .members
                .iter()
                .zip(&self.members)
                .all(|(a, b)| ct_eq(a, b))
        {
            return Err(ContactError::GroupConflict);
        }
        if let Some(p) = self.peers.iter().find(|p| ct_eq(&p.fp, from)) {
            return if ct_eq(&p.body_hash, &d.body_hash) {
                Ok(GroupEvent::Duplicate)
            } else {
                Err(ContactError::GroupConflict)
            };
        }
        let peer = Box::new(Peer {
            fp: *from,
            chain: Chain {
                ck: d.ck,
                next: d.start,
            },
            body_hash: d.body_hash,
        });
        let at = self.peers.partition_point(|p| p.fp < *from);
        self.peers.insert(at, peer);
        Ok(GroupEvent::SenderKey)
    }

    /// Admin only: removes `member` and re-keys (§17.9.2, "Removal").
    ///
    /// # Errors
    /// GR-07, GR-02, GR-03, CT-12.
    pub fn remove_member(
        &mut self,
        member: &Fingerprint,
        rng: &mut impl Entropy,
    ) -> Result<(), ContactError> {
        if !ct_eq(&self.own, &self.admin) {
            return Err(ContactError::GroupNotAdmin);
        }
        if ct_eq(member, &self.admin) || !contains(&self.members, member) {
            return Err(ContactError::GroupNotMember);
        }
        if self.members.len() <= GROUP_MIN_MEMBERS {
            return Err(ContactError::GroupBadMembers);
        }
        let epoch = self
            .epoch
            .checked_add(1)
            .ok_or(ContactError::GroupBadMembers)?;
        let ck = draw_chain(rng)?;
        self.members.retain(|m| !ct_eq(m, member));
        self.epoch = epoch;
        self.own_chain = Chain { ck, next: 0 };
        self.peers.clear();
        Ok(())
    }

    /// Seals `content` at this member's next position (§17.9.3): a GROUP frame.
    ///
    /// # Errors
    /// GR-01 (empty content), GR-09.
    pub fn seal(&mut self, content: &[u8]) -> Result<Vec<u8>, ContactError> {
        if content.is_empty() {
            return Err(ContactError::GroupMalformed);
        }
        let pos = self.own_chain.next;
        if pos == u32::MAX {
            return Err(ContactError::GroupExhausted);
        }
        let (mk, nonce, tag) = group_position(&self.own_chain.ck)?;
        let next_ck = group_next(&self.own_chain.ck)?;
        let sealed = aead::try_seal(
            &mk,
            &nonce,
            &aad(&tag, &self.id, self.epoch, &self.own),
            content,
        )
        .map_err(|_| ContactError::GroupMalformed)?;
        let mut frame = Vec::with_capacity(GROUP_HEAD + sealed.len());
        frame.push(T_GROUP);
        frame.extend_from_slice(&tag);
        frame.extend_from_slice(&sealed);
        // ck_n is erased (dropped and wiped) as position n is used.
        self.own_chain = Chain {
            ck: next_ck,
            next: pos + 1,
        };
        Ok(frame)
    }

    /// Opens a GROUP frame (§17.9.3): the sender and the content.
    ///
    /// # Errors
    /// GR-01, GR-08.
    pub fn open(&mut self, frame: &[u8]) -> Result<(Fingerprint, Vec<u8>), ContactError> {
        if frame.len() < GROUP_OVERHEAD + 1 {
            return Err(ContactError::GroupMalformed);
        }
        let (head, sealed) = frame
            .split_first_chunk::<GROUP_HEAD>()
            .ok_or(ContactError::GroupMalformed)?;
        let [ty, t0, t1, t2, t3] = *head;
        if ty != T_GROUP {
            return Err(ContactError::GroupMalformed);
        }
        let tag = [t0, t1, t2, t3];
        // Candidates: (peer index, position, mk, nonce, ck of the position after).
        let mut candidates: Vec<(usize, u32, SecretBytes<32>, [u8; 12], SecretBytes<32>)> =
            Vec::new();
        'peers: for (i, peer) in self.peers.iter().enumerate() {
            let mut ck = SecretBytes::new(*peer.chain.ck.expose());
            for step in 0..GROUP_WINDOW {
                let Some(pos) = peer.chain.next.checked_add(step) else {
                    break;
                };
                if pos == u32::MAX {
                    break;
                }
                let (mk, nonce, t) = group_position(&ck)?;
                let next_ck = group_next(&ck)?;
                if ct_eq(&t, &tag) {
                    candidates.push((i, pos, mk, nonce, SecretBytes::new(*next_ck.expose())));
                    if candidates.len() == GROUP_MAX_CANDIDATES {
                        break 'peers;
                    }
                }
                ck = next_ck;
            }
        }
        // By reference (review C-M2): moving a candidate out would leave its keys in the
        // buffer, which is freed without a wipe; dropped in place, each is wiped.
        for (i, pos, mk, nonce, next_ck) in &candidates {
            let Some(peer) = self.peers.get_mut(*i) else {
                continue;
            };
            let a = aad(&tag, &self.id, self.epoch, &peer.fp);
            if let Ok(content) = aead::open(mk, nonce, &a, sealed) {
                peer.chain = Chain {
                    ck: SecretBytes::new(*next_ck.expose()),
                    next: pos + 1,
                };
                return Ok((peer.fp, content));
            }
        }
        Err(ContactError::GroupNoMatch)
    }
}
