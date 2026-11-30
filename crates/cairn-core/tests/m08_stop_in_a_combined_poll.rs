//! RED: a store that stops during a tick whose poll also released a RESYNC is
//! not shown (spec §13 M-08: "Do not transmit; show error"; the CTO's ruling
//! of 2026-11-30 to treat the swallowed stop as a defect until a test says
//! otherwise). `Session::poll` returns `Ok` with the RESYNC and drops the
//! statement's commit error.
//!
//! The scenario: I's hello RESYNC is refused at install with nothing written,
//! so the first tick's poll releases the hello and then I's statement; the
//! power is cut at a mutation inside the statement's commit.
#![forbid(unsafe_code)]

mod node_support;
#[cfg(feature = "pairing")]
mod wiring_support;

use std::cell::Cell;
use std::rc::Rc;

use cairn_core::node::{InstallStatus, Node, Output, Status};
use cairn_core::Role;
use cairn_store::mem::MemMedium;
use cairn_store::{Medium, MediumError, RecordSlot, SlotAddr, KEY_SLOT_LEN};
use node_support::{config, fp, frames, medium, seed, statuses, SeqEntropy};

/// The RESYNC frame type (§7.1).
const RESYNC: u8 = 0x05;

/// `MemMedium` that refuses key-slot programs after `skip` of them: a commit
/// then fails with nothing written and the store still running (1.4a). As in
/// `m7_review.rs`.
struct Flaky {
    inner: MemMedium,
    skip: Rc<Cell<Option<u32>>>,
}

impl Flaky {
    fn refused(&self) -> bool {
        match self.skip.get() {
            None => false,
            Some(0) => true,
            Some(n) => {
                self.skip.set(Some(n - 1));
                false
            }
        }
    }
}

impl Medium for Flaky {
    fn key_slots(&self) -> Result<Vec<(SlotAddr, [u8; KEY_SLOT_LEN])>, MediumError> {
        self.inner.key_slots()
    }
    fn write_key_slot(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if self.refused() {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner.write_key_slot(bytes, not_in)
    }
    fn write_key_slot_avoiding(
        &mut self,
        bytes: &[u8; KEY_SLOT_LEN],
        not_in: Option<SlotAddr>,
        prefer_not: Option<SlotAddr>,
    ) -> Result<SlotAddr, MediumError> {
        if self.refused() {
            return Err(MediumError::NoErasedLocation);
        }
        self.inner
            .write_key_slot_avoiding(bytes, not_in, prefer_not)
    }
    fn destroy_key_slot(&mut self, at: SlotAddr) -> Result<(), MediumError> {
        self.inner.destroy_key_slot(at)
    }
    fn record_ids(&self) -> Result<Vec<u16>, MediumError> {
        self.inner.record_ids()
    }
    fn read_record(&self, id: u16, slot: RecordSlot) -> Result<Option<Vec<u8>>, MediumError> {
        self.inner.read_record(id, slot)
    }
    fn write_record(&mut self, id: u16, slot: RecordSlot, b: &[u8]) -> Result<(), MediumError> {
        self.inner.write_record(id, slot, b)
    }
    fn destroy_record(&mut self, id: u16, slot: RecordSlot) -> Result<(), MediumError> {
        self.inner.destroy_record(id, slot)
    }
}

type FN = Node<Flaky, SeqEntropy>;

/// I with a Paired session whose hello was refused with nothing written: the
/// hello is still due, and so is I's first statement.
fn owing_both() -> FN {
    let skip = Rc::new(Cell::new(None));
    let flaky = Flaky {
        inner: medium(),
        skip: skip.clone(),
    };
    let mut node = FN::boot(flaky, SeqEntropy { next: 1 }, config()).unwrap().0;
    // Creation programs the hot slot and the table's; the hello's is next.
    skip.set(Some(2));
    let out = node
        .install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    assert!(frames(&out).is_empty(), "premise: the hello was refused");
    skip.set(None);
    node
}

fn store_errors(out: &[Output]) -> usize {
    statuses(out)
        .iter()
        .filter(|(peer, status)| *peer == Some(fp(2)) && *status == Status::StoreError)
        .count()
}

/// The mutations of the whole tick when nothing fails.
fn mutations_of_the_tick() -> u64 {
    let mut node = owing_both();
    let before = node.medium().inner.mutations();
    let out = node.tick(1_000);
    let sent = frames(&out);
    assert_eq!(sent.len(), 2, "premise: the RESYNC, then the statement");
    assert_eq!(sent[0][0], RESYNC, "premise");
    assert_eq!(store_errors(&out), 0, "premise: a clean tick shows nothing");
    node.medium().inner.mutations() - before
}

/// Every cut that leaves the tick with the RESYNC alone stopped the store in
/// the statement's commit. That tick releases the RESYNC and shows
/// `StoreError` once. On later ticks no new data frame leaves, and a send is
/// refused.
///
/// Fails today: the tick releases the RESYNC and shows nothing.
#[test]
fn a_stop_in_the_statements_commit_is_shown_by_that_tick() {
    let total = mutations_of_the_tick();
    let mut cases = 0;
    for n in 0..total {
        for torn in [false, true] {
            let what = format!("mutation {n}, torn {torn}");
            let mut node = owing_both();
            let at = node.medium().inner.mutations() + n;
            node.medium_mut().inner.fail_at(at, torn);
            let out = node.tick(1_000);
            let sent = frames(&out);
            if sent.len() != 1 {
                continue; // the cut was not in the statement's commit
            }
            cases += 1;
            assert_eq!(sent[0][0], RESYNC, "{what}: the committed RESYNC leaves");
            assert_eq!(
                store_errors(&out),
                1,
                "{what}: the stop is shown by the tick that stopped the store: {:?}",
                statuses(&out)
            );
            for now in [2_000, 100_000] {
                let later = node.tick(now);
                assert!(
                    frames(&later).iter().all(|frame| frame[0] == RESYNC),
                    "{what}: no data frame from a stopped store"
                );
            }
            assert!(
                node.send(&fp(2), b"after the stop").is_err(),
                "{what}: a send on a stopped store is refused"
            );
        }
    }
    assert!(
        cases > 0,
        "premise: some cut falls in the statement's commit"
    );
}

// ------------------------------------------- the promotion retried by a tick

/// R holds a Pending session whose promotion's table commit was refused with
/// nothing written when I's first frame was accepted (shown then). The next
/// call that retries it is `tick` (node/carrier.rs, `poll_row`).
fn promotion_owed() -> (FN, Rc<Cell<Option<u32>>>) {
    let skip = Rc::new(Cell::new(None));
    let flaky = Flaky {
        inner: medium(),
        skip: skip.clone(),
    };
    let mut r = FN::boot(flaky, SeqEntropy { next: 1_000 }, config())
        .unwrap()
        .0;
    let (mut i, _) = node_support::boot(medium(), 1);
    i.install_session(seed(Role::I, 1, 2), InstallStatus::Paired)
        .unwrap();
    r.install_session(seed(Role::R, 1, 2), InstallStatus::Pending)
        .unwrap();
    let first = frames(&i.tick(0));
    assert_eq!(first.len(), 1, "premise: I's statement");
    // The receipt's commit goes through; the table's is refused.
    skip.set(Some(1));
    let out = r.on_carrier(&first[0]);
    let shown = statuses(&out);
    assert!(
        shown.contains(&(Some(fp(1)), Status::StoreError)),
        "premise: {out:?}"
    );
    assert!(
        !shown.contains(&(Some(fp(1)), Status::Paired)),
        "premise: {out:?}"
    );
    (r, skip)
}

/// The power is cut at the first mutation of the tick's retry of the table
/// commit, so that tick stops the store. It shows `StoreError`.
///
/// Fails today: `poll_row` returns on `finish_promotion(..).is_err()` and
/// shows nothing.
#[test]
fn a_stop_in_the_promotion_a_tick_retries_is_shown_by_that_tick() {
    for torn in [false, true] {
        let (mut r, skip) = promotion_owed();
        skip.set(None);
        let at = r.medium().inner.mutations();
        r.medium_mut().inner.fail_at(at, torn);
        let out = r.tick(1_000);
        assert!(frames(&out).is_empty(), "torn {torn}: {out:?}");
        assert!(
            !statuses(&out).contains(&(Some(fp(1)), Status::Paired)),
            "torn {torn}: premise, the retry failed: {out:?}"
        );
        let shown = statuses(&out);
        // Premise of "stopped": nothing is refused any more, and still no
        // later tick promotes.
        let later = r.tick(2_000);
        assert!(
            !statuses(&later).contains(&(Some(fp(1)), Status::Paired)),
            "torn {torn}: premise, the store stopped: {later:?}"
        );
        assert!(
            shown.contains(&(Some(fp(1)), Status::StoreError)),
            "torn {torn}: the stop is shown by the tick that stopped the store: {shown:?}"
        );
    }
}

// Not pinned, an open question: a retry in a tick that is again REFUSED with
// nothing written is silent today. It was already shown by the call that
// accepted the frame, and "shown once" is what the refusal tests elsewhere pin,
// so no test here asks for a second `StoreError`.
//

// ------------------------------------- the superseding promotion, in a tick

/// The same arm with a superseding promotion (`Store::supersede`,
/// node/rows.rs): a re-pairing leaves a new Pending row beside the Paired one
/// of the same peer. The set-up and its helpers are those of
/// `inb_discard_owed_list.rs` (`o6l_state`), with the inbox off.
#[cfg(feature = "pairing")]
mod superseding {
    use super::Flaky;

    use super::wiring_support::*;
    use cairn_core::cert::{device_fingerprint, CARD_LEN};
    use cairn_core::controller::{ControllerMsg, Mode};
    use cairn_core::node::{InstallStatus, Node, NodeConfig, Output, Status};
    use cairn_core::{Fingerprint, FullSeed, Role};
    use cairn_primitives::SecretBytes;
    use cairn_sim::phone::Phone;
    use cairn_store::SessionStatus;
    use std::cell::Cell;
    use std::rc::Rc;

    type ON = Node<Flaky, SeqEntropy>;

    fn flaky_medium() -> (Flaky, Rc<Cell<Option<u32>>>) {
        let skip = Rc::new(Cell::new(None));
        (
            Flaky {
                inner: medium(),
                skip: skip.clone(),
            },
            skip,
        )
    }

    fn status_pairs(outputs: &[Output]) -> Vec<(Option<Fingerprint>, Status)> {
        outputs
            .iter()
            .filter_map(|output| match output {
                Output::Status { peer, status } => Some((*peer, *status)),
                _ => None,
            })
            .collect()
    }

    /// A pairing-link chunk for R that is neither flight 1 nor flight 3: I's
    /// hello, a §12 fast link record (as `wiring_replace.rs`).
    fn is_hello_to_r(to: Who, bytes: &[u8]) -> bool {
        to == Who::R && !is_flight(bytes, 30993, 0x11) && !is_flight3(bytes)
    }

    /// A seed for a session with a made-up peer, installed only to occupy row 0
    /// (as `wiring_replace.rs`).
    fn filler_seed(me: Fingerprint) -> FullSeed {
        FullSeed {
            role: Role::I,
            s0: SecretBytes::new([0x31; 32]),
            th: [0x11; 32],
            fp_i: me,
            fp_r: [0x77; 32],
            x0_public: [0x09; 32],
            x0_secret: None,
            b_init: SecretBytes::new([0x32; 32]),
        }
    }

    /// A node over a `Flaky` medium and its phone (as `wiring_support::Side`).
    struct OSide {
        node: ON,
        phone: Phone,
        log: Vec<Output>,
        sas: Option<u32>,
        replace: bool,
        skip: Rc<Cell<Option<u32>>>,
    }

    impl OSide {
        fn fp(&self) -> Fingerprint {
            self.node.fingerprint().expect("provisioned")
        }
    }

    /// Boot over a blank `Flaky` medium and provision from a phone seeded
    /// `phone_seed` (as `wiring_support::provisioned`).
    fn provisioned_once(phone_seed: u64, start: u128, config: NodeConfig) -> OSide {
        let (medium, skip) = flaky_medium();
        let mut node = ON::boot(medium, SeqEntropy { next: start }, config)
            .expect("boot")
            .0;
        let mut phone = Phone::from_seed(phone_seed);
        let report = node.key_report().expect("key report");
        let msgs = controller_msgs(&report);
        assert_eq!(msgs.len(), 1, "one KEY_REPORT");
        let install = phone
            .on_key_report(&msgs[0], ISSUED_AT, NOT_AFTER)
            .expect("phone answers KEY_REPORT");
        let out = node.on_controller(&install);
        assert!(
            statuses(&out).is_empty(),
            "CERT_INSTALL accepted: {:?}",
            statuses(&out)
        );
        let cert = node.certificate().expect("installed").to_vec();
        assert_eq!(
            node.fingerprint(),
            Some(device_fingerprint(&cert[..CARD_LEN]))
        );
        OSide {
            node,
            phone,
            log: report,
            sas: None,
            replace: false,
            skip,
        }
    }

    enum Ev {
        Link(Who, Vec<u8>),
        Ctl(Who, Vec<u8>),
    }

    fn oside<'a>(who: Who, i: &'a mut OSide, r: &'a mut OSide) -> &'a mut OSide {
        match who {
            Who::I => i,
            Who::R => r,
        }
    }

    /// As `wiring_support::route`.
    fn oroute(
        from: Who,
        outputs: Vec<Output>,
        me: &mut OSide,
        queue: &mut std::collections::VecDeque<Ev>,
    ) {
        let other = match from {
            Who::I => Who::R,
            Who::R => Who::I,
        };
        for o in &outputs {
            match o {
                Output::PairingLink(b) => queue.push_back(Ev::Link(other, b.clone())),
                Output::Controller(m) => match ControllerMsg::parse_from_node(m) {
                    Ok(ControllerMsg::PeerCert(cert)) => {
                        let verdict = me.phone.peer_verdict(&cert[..], NOW, me.replace);
                        queue.push_back(Ev::Ctl(from, verdict));
                    }
                    Ok(ControllerMsg::SasShow(v)) => me.sas = Some(v),
                    Ok(_) => {}
                    Err(e) => panic!("node sent a bad controller message: {e:?}"),
                },
                _ => {}
            }
        }
        me.log.extend(outputs);
    }

    /// As `wiring_support::pair` in optical mode, over `Flaky` nodes. `hook` sees
    /// every pairing-link chunk; return false to drop it.
    fn opair(i: &mut OSide, r: &mut OSide, hook: &mut dyn FnMut(Who, &[u8]) -> bool) {
        i.node.set_pairing_role(Role::I);
        r.node.set_pairing_role(Role::R);
        i.sas = None;
        r.sas = None;
        let mut queue = std::collections::VecDeque::new();
        let (start_r, _) = r.phone.pair_start(Mode::Optical.byte(), &OS);
        let (start_i, _) = i.phone.pair_start(Mode::Optical.byte(), &OS);
        queue.push_back(Ev::Ctl(Who::R, start_r));
        queue.push_back(Ev::Ctl(Who::I, start_i));
        while let Some(ev) = queue.pop_front() {
            match ev {
                Ev::Link(to, bytes) => {
                    if hook(to, &bytes) {
                        let me = oside(to, i, r);
                        let out = me.node.on_pairing_link(&bytes);
                        oroute(to, out, me, &mut queue);
                    }
                }
                Ev::Ctl(to, bytes) => {
                    let me = oside(to, i, r);
                    let out = me.node.on_controller(&bytes);
                    oroute(to, out, me, &mut queue);
                }
            }
        }
    }

    fn orows(node: &ON) -> Vec<(Fingerprint, SessionStatus)> {
        node.sessions()
            .into_iter()
            .map(|row| (row.peer, row.status))
            .collect()
    }

    /// D holds Paired A and a Pending B for P; B's promotion was refused with
    /// nothing written when P's hello was accepted (shown then).
    fn owed_superseding() -> (OSide, Fingerprint) {
        let mut d = provisioned_once(111, 700_000, config());
        let mut p = provisioned_once(112, 710_000, config());
        let (d_fp, p_fp) = (d.fp(), p.fp());
        let filler = filler_seed(d_fp).fp_r;
        d.node
            .install_session(filler_seed(d_fp), InstallStatus::Paired)
            .expect("filler at row 0");
        opair(&mut p, &mut d, &mut |_, _| true);
        d.node.delete_session(&filler).expect("delete the filler");
        p.replace = true;
        d.replace = true;
        let mut hello = Vec::new();
        opair(&mut p, &mut d, &mut |to, bytes| {
            if is_hello_to_r(to, bytes) {
                hello.push(bytes.to_vec());
                return false;
            }
            true
        });
        assert_eq!(hello.len(), 1, "premise: the new I's hello withheld");
        assert_eq!(
            orows(&d.node),
            vec![
                (p_fp, SessionStatus::Pending),
                (p_fp, SessionStatus::Paired)
            ],
            "premise: Pending B beside Paired A"
        );
        d.skip.set(Some(1));
        let promoted = d.node.on_carrier(&hello[0][2..]);
        d.skip.set(None);
        assert!(
            status_pairs(&promoted).contains(&(Some(p_fp), Status::StoreError)),
            "premise: the table commit was refused: {promoted:?}"
        );
        (d, p_fp)
    }

    /// The control: with no cut the same tick retries the promotion and it
    /// succeeds, so the tick's first mutation is that commit's.
    #[test]
    fn control_without_a_cut_the_tick_promotes() {
        let (mut d, p_fp) = owed_superseding();
        let shown = status_pairs(&d.node.tick(1_000));
        assert!(shown.contains(&(Some(p_fp), Status::Paired)), "{shown:?}");
        assert!(
            !shown.contains(&(Some(p_fp), Status::StoreError)),
            "{shown:?}"
        );
        assert_eq!(orows(&d.node), vec![(p_fp, SessionStatus::Paired)]);
    }

    /// The power is cut at the first mutation of the tick's retry, so that
    /// tick stops the store. It shows `StoreError` for the peer.
    ///
    /// Fails today: `poll_row` returns and shows nothing.
    #[test]
    fn a_stop_in_the_superseding_promotion_a_tick_retries_is_shown() {
        for torn in [false, true] {
            let (mut d, p_fp) = owed_superseding();
            let at = d.node.medium().inner.mutations();
            d.node.medium_mut().inner.fail_at(at, torn);
            let shown = status_pairs(&d.node.tick(1_000));
            // Premise of "stopped": nothing is refused any more, and a
            // deletion that would commit fails.
            assert!(
                d.node.delete_session(&p_fp).is_err(),
                "torn {torn}: premise, the store stopped"
            );
            assert!(
                shown.contains(&(Some(p_fp), Status::StoreError)),
                "torn {torn}: the stop is shown by the tick that stopped the store: {shown:?}"
            );
        }
    }
}
