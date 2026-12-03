//! The S1-U1a units: one disposition per frame (draft
//! `docs/spec-drafts/v0.4/internet-slice.md` §1.3; plan unit S1-U1a; review
//! finding S1D-4 and check (a) of `stages/03_verify/output/s1_draft_review.md`).
//!
//! Every frame goes to a `Twin` (`support.rs`): the new call on one node,
//! `on_carrier` on its identical twin, outputs and stored bytes compared after
//! every frame. A disposition other than `Accepted` must leave every stored
//! byte as it was (`Offer::expect`). The progress file
//! (`stages/02_build/loop/s1a/progress.md`) lists the decisions this oracle
//! pins where the plan and the draft leave a row open.

use cairn_core::node::Status;
use cairn_core::CapsFailure;

use crate::api::{self, Disposition};
use crate::support::{
    capability, carriers, deliveries, draft_dispositions, has_status, open_i, some_x, Offer, Twin,
    PROFILE,
};

use Disposition::{Accepted, Kept, NoTag, NotCommitted};

// ------------------------------------------------------------ names

/// Unit `s1a-four-dispositions` (draft §1.3 table). The API has exactly the
/// four values of the draft's table, under its names, in its order.
pub fn s1a_four_dispositions() {
    let names: Vec<String> = api::ALL.iter().map(|d| api::name(*d).to_string()).collect();
    assert_eq!(names, draft_dispositions(), "the four values of draft §1.3");
    for d in api::ALL {
        assert_eq!(format!("{d:?}"), api::name(d), "Debug names the value");
    }
}

// ------------------------------------------------------------ accepted

/// Unit `s1a-accepted-data` (draft §1.3 `Accepted`; v0.3 §7.4 step 7). A
/// statement and then a user message in DATA, each `Accepted`; the message
/// is delivered once; each offered again finds no tag.
pub fn s1a_accepted_data() {
    let mut t = Twin::i();
    let stmt = t.statement(0, 1, 0);
    let got = t.expect(&stmt, Accepted, "the peer's statement");
    assert!(got.changed, "a statement's receipt commit writes");
    assert_eq!(got.delivered, 0, "a statement is never delivered");
    let msg = t.user(1, b"hello over the slice");
    let got = t.expect(&msg, Accepted, "a user message");
    assert_eq!(
        deliveries(&got.out),
        vec![b"hello over the slice".to_vec()],
        "the content is delivered once"
    );
    t.consumed(&stmt, "the statement");
    let again = t.expect(&msg, NoTag, "the user message offered again");
    assert_eq!(again.delivered, 0, "never delivered twice");
}

/// Unit `s1a-accepted-data-rk` (draft §1.3 `Accepted`; §9.2 R in Wait gets
/// I's proposal with absorb 0). A DATA_RK proposal to a Pending R, empty
/// body: `Accepted`, the session is promoted, nothing halts; offered again
/// it finds no tag.
pub fn s1a_accepted_data_rk() {
    let mut t = Twin::r();
    let frame = t.data_rk(0, some_x(0x51), 0, &[]);
    let got = t.expect(&frame, Accepted, "a DATA_RK proposal");
    assert!(got.changed, "its receipt commit writes");
    assert!(
        !has_status(&got.out, Status::RePairInPerson),
        "a proposal in Wait does not halt: {:?}",
        got.out
    );
    t.consumed(&frame, "the DATA_RK");
}

/// Unit `s1a-accepted-resync-and-reopen` (draft §1.3 `Accepted`, both cases;
/// v0.3 §7.4 step 7 "Exception"). A fresh RESYNC is `Accepted` and commits; a
/// byte-identical copy reopens the kept entry, commits nothing and is
/// `Accepted` too.
pub fn s1a_accepted_resync_and_reopen() {
    let mut t = Twin::i();
    let frame = t.resync(1, 0, false);
    let got = t.expect(&frame, Accepted, "a fresh RESYNC");
    assert!(got.changed, "a fresh RESYNC's receipt commit writes");
    let again = t.expect(&frame, Accepted, "the byte-identical RESYNC");
    assert!(
        !again.changed && !again.mutated,
        "the reopened kept entry commits nothing"
    );
    assert_eq!(again.delivered, 0, "a RESYNC delivers nothing");
}

/// Unit `s1a-pending-promoted` (draft §1.3 `Accepted`; v0.3 §6.4, §7.4 step
/// 7, Q-5). The first frame a Pending R accepts promotes it: `Accepted`,
/// shown `Paired`, the table says Paired.
pub fn s1a_pending_promoted() {
    let mut t = Twin::r();
    let frame = t.statement(0, 1, 0);
    let got = t.expect(&frame, Accepted, "a frame for a Pending R");
    assert!(
        has_status(&got.out, Status::Paired),
        "the promotion is shown: {:?}",
        got.out
    );
    let peer = t.peer();
    let row = t
        .a()
        .sessions()
        .into_iter()
        .find(|row| row.peer == peer)
        .expect("R's row");
    assert_eq!(
        format!("{:?}", row.status),
        "Paired",
        "the table commit of the promotion"
    );
    t.consumed(&frame, "the promoting frame");
}

// ------------------------------------------------------------ before any trial

/// Unit `s1a-no-tag-rows` (draft §1.3 `NoTag`: M-01, M-02, M-03). A frame
/// shorter than the overhead, an unknown type, a tag no entry holds, and a
/// frame longer than the own max_frame under a tag no session holds (silent,
/// M-03): each `NoTag`, nothing written.
pub fn s1a_no_tag_rows() {
    let mut t = open_i();
    let k = &t.k;
    let held = t.user(1, b"a held entry");
    let short = held[..k.overhead - 1].to_vec();
    let mut unknown = held.clone();
    unknown[0] = k.unknown_frame;
    let unheld = t.unheld();
    let mut long_unheld = unheld.clone();
    long_unheld.resize(PROFILE.max_frame + 1, 0x33);
    let empty: Vec<u8> = Vec::new();
    for (what, frame) in [
        ("M-01: an empty frame", empty),
        ("M-01: one byte shorter than the overhead", short),
        ("M-02: an unknown frame type", unknown),
        ("M-03: a tag no entry holds", unheld),
        ("M-03: longer than max_frame, tag not held", long_unheld),
    ] {
        let got = t.expect(&frame, NoTag, what);
        assert!(!got.mutated, "{what}: nothing written");
        assert!(got.out.is_empty(), "{what}: silent: {:?}", got.out);
    }
    t.expect(&held, Accepted, "the held entry is still there");
}

/// Unit `s1a-m04-kept` (draft §1.3 `Kept`: M-04). A frame under a held tag
/// whose AEAD fails: `Kept`, nothing written; the frame as sealed is then
/// still `Accepted` (the entry was kept).
pub fn s1a_m04_kept() {
    let mut t = open_i();
    let good = t.user(2, b"kept entry");
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let got = t.expect(&bad, Kept, "M-04: the AEAD fails");
    assert!(!got.mutated, "M-04 writes nothing");
    let got = t.expect(&bad, Kept, "M-04 again");
    assert!(got.out.is_empty(), "M-04 is silent");
    let got = t.expect(&good, Accepted, "the frame as sealed");
    assert_eq!(got.delivered, 1, "and is delivered");
}

/// Unit `s1a-k04-kept` (draft §1.3 `Kept`: K-04; capabilities draft §7.8.5).
/// A frame longer than the own max_frame under a held tag: `Kept`, nothing
/// written, shown once; a second copy is `Kept` and silent; the entry then
/// still takes a frame of the right length.
pub fn s1a_k04_kept() {
    let mut t = open_i();
    let good = t.user(3, b"after the long one");
    let mut long = good.clone();
    long.resize(PROFILE.max_frame + 1, 0x5c);
    let got = t.expect(&long, Kept, "K-04");
    assert!(!got.mutated, "K-04 writes nothing");
    assert!(
        has_status(&got.out, capability(CapsFailure::K04)),
        "K-04 is shown: {:?}",
        got.out
    );
    let got = t.expect(&long, Kept, "K-04 again");
    assert!(got.out.is_empty(), "shown once: {:?}", got.out);
    t.expect(&good, Accepted, "the entry is kept");
}

/// Unit `s1a-chunk-and-ack` (draft §1.3 `Accepted`; C1a draft
/// `docs/spec-drafts/v0.4/pq-rekey-c1a.md` §10: "A rejected event (B-01,
/// C-01 to C-08, ShowError) changes no byte of the record; the frame's entry
/// was already consumed by the frame layer"). Since M5-WIRE the node routes
/// CHUNK and ACK to the C1a rekey (decisions.md 2026-11-30, item 10). The
/// CHUNK here fails its header (C-04: "object_len = 0, > 16384, or > k x
/// payload | Drop | Entry erased", v0.3 §13), the 2-byte ACK is B-01 ("ACK
/// not 34 bytes or of kind EK | Drop; entry consumed; state unchanged"). Each
/// is authentic and refused by the rekey: an erasing refusal like
/// `s1a-erasing-m-rows-accepted`, so `Accepted`, its entry erased and
/// committed, nothing output, the session not halted; offered again it finds
/// no tag, and a user message under its entry finds no tag either. (Before
/// M5-WIRE the node ignored CHUNK and ACK: `NoTag`, entry kept; coordinator's
/// ruling of 2026-12-02 under the standing grant of 2026-11-22.) The
/// neighbouring entries still accept.
pub fn s1a_chunk_and_ack() {
    let mut t = open_i();
    let k = &t.k;
    let chunk = t.raw(0, 4, k.chunk, &vec![0x21; k.chunk_min]);
    let ack = t.raw(0, 5, k.ack, &[0x00, 0x01]);
    for (what, i, frame) in [("a CHUNK (C-04)", 4u8, chunk), ("an ACK (B-01)", 5u8, ack)] {
        let got = t.expect(&frame, Accepted, what);
        assert!(got.changed, "{what}: the entry is erased and committed");
        assert_eq!(got.delivered, 0, "{what}: nothing delivered");
        assert!(
            got.out.is_empty(),
            "{what}: no delivery, control, status or held body: {:?}",
            got.out
        );
        not_halted(&mut t, what);
        let again = t.expect(&frame, NoTag, &format!("{what}, offered again"));
        assert!(!again.mutated, "{what}: offered again, nothing written");
        let user = t.user(i, b"under the erased entry");
        let got = t.expect(
            &user,
            NoTag,
            &format!("{what}: a user message under its entry"),
        );
        assert!(
            !got.mutated && got.delivered == 0,
            "{what}: its entry is erased"
        );
    }
    let before = t.user(3, b"entry 3 kept");
    let got = t.expect(&before, Accepted, "the entry before the CHUNK is kept");
    assert_eq!(got.delivered, 1, "entry 3 delivers once");
    let after = t.user(6, b"entry 6 kept");
    let got = t.expect(&after, Accepted, "the entry after the ACK is kept");
    assert_eq!(got.delivered, 1, "entry 6 delivers once");
}

/// The node's one session is not halted (a refused CHUNK or ACK is a drop,
/// not a halting row of the C1a draft §10).
fn not_halted(t: &mut Twin, what: &str) {
    let rows = t.a().sessions();
    assert_eq!(rows.len(), 1, "{what}: premise: one session");
    assert_ne!(
        rows[0].status,
        cairn_store::SessionStatus::Halted,
        "{what}: the session is not halted"
    );
}

// ------------------------------------------------------------ erasing refusals

/// Unit `s1a-erasing-m-rows-accepted` (draft §1.3 `Accepted`: M-05, M-06,
/// M-07). Each is authentic, erases its entry and commits: `Accepted`,
/// nothing delivered; offered again it finds no tag.
pub fn s1a_erasing_m_rows_accepted() {
    let t0 = Twin::i();
    let k = &t0.k;
    let m05 = t0.raw(0, 6, k.resync, &vec![0u8; k.resync_plain]);
    let m06_empty = t0.data(0, 7, &[]);
    let m06_user = t0.data(0, 8, &k.user(&[]));
    let m07 = crate::m3s::resync_under(
        t0.peer_dir(),
        5,
        cairn_core::ResyncFields {
            epoch: 3,
            ..crate::m3s::fields(5, 0, false)
        },
    );
    drop(t0);
    for (what, frame, open) in [
        ("M-05: a RESYNC type under a message entry", m05, false),
        ("M-06: an empty DATA body", m06_empty, false),
        ("M-06: a user message with empty content", m06_user, true),
        ("M-07: a RESYNC for an epoch that is not live", m07, false),
    ] {
        let mut t = if open { open_i() } else { Twin::i() };
        let got = t.expect(&frame, Accepted, what);
        assert!(got.changed, "{what}: the entry is erased and committed");
        assert_eq!(got.delivered, 0, "{what}: nothing delivered");
        t.consumed(&frame, what);
    }
}

/// Unit `s1a-k-rows-on-receive` (draft §1.3 `Accepted` for the K-rows that
/// erase and for the statements step 2 acts on; capabilities draft §7.8.6).
/// K-01, K-02, K-03, K-05, K-07 and K-09 drop an authentic body, erase its
/// entry and commit; K-06 and K-08 are accepted statements. Each is
/// `Accepted`, shown as its row, delivers nothing; offered again it finds no
/// tag.
pub fn s1a_k_rows_on_receive() {
    let probe = Twin::i();
    let k = &probe.k;
    let full = k.statement(3, 0);
    let mut short = full.clone();
    short.pop();
    let mut unknown = full.clone();
    unknown[0] = k.unknown_app;
    let long_body = k.user(&vec![0x42; k.own_max_body()]);
    assert_eq!(long_body.len(), k.own_max_body() + 1);
    let cases: Vec<(&str, bool, Vec<u8>, CapsFailure)> = vec![
        (
            "K-01: a statement one byte short",
            true,
            short,
            CapsFailure::K01,
        ),
        (
            "K-02: a statement version not implemented",
            true,
            k.statement_with(k.version.wrapping_add(1), 3, 0),
            CapsFailure::K02,
        ),
        (
            "K-03: a generation below the accepted one",
            true,
            k.statement(1, 0),
            CapsFailure::K03,
        ),
        (
            "K-05: a body longer than the own max_body",
            true,
            long_body,
            CapsFailure::K05,
        ),
        (
            "K-06: ack_generation above the own generation",
            true,
            k.statement(3, 7),
            CapsFailure::K06,
        ),
        (
            "K-07: an application type the draft does not list",
            true,
            unknown,
            CapsFailure::K07,
        ),
        (
            "K-08: an acknowledgement of the largest generation",
            true,
            k.statement(3, k.field_max("ack_generation")),
            CapsFailure::K08,
        ),
        (
            "K-09: a user message before any statement",
            false,
            k.user(b"too early"),
            CapsFailure::K09,
        ),
    ];
    drop(probe);
    for (what, gen2_first, body, row) in cases {
        let mut t = Twin::i();
        if gen2_first {
            let first = t.statement(0, 2, 0);
            t.expect(&first, Accepted, "the peer's statement, generation 2");
        }
        let frame = t.data(0, 1, &body);
        let got = t.expect(&frame, Accepted, what);
        assert!(got.changed, "{what}: its receipt commit writes");
        assert!(
            has_status(&got.out, capability(row)),
            "{what}: shown as {row:?}: {:?}",
            got.out
        );
        assert_eq!(got.delivered, 0, "{what}: nothing delivered");
        t.consumed(&frame, what);
    }
}

/// Unit `s1a-halting-frame-accepted` (draft §1.3 `Accepted`; §9.2 R-01, I in
/// Turn at c = 0 gets a proposal under c; R7-26 (i)). The receipt commit
/// stores Halted: `Accepted`, shown RePairInPerson; a later frame under
/// another held entry finds no tag (a halted session holds none).
pub fn s1a_halting_frame_accepted() {
    let mut t = Twin::i();
    let frame = t.data_rk(0, some_x(0x01), 0, &[]);
    let got = t.expect(&frame, Accepted, "a halting DATA_RK");
    assert!(
        has_status(&got.out, Status::RePairInPerson),
        "the halt is shown: {:?}",
        got.out
    );
    let later = t.statement(1, 1, 0);
    let got = t.expect(&later, NoTag, "a frame for the halted session");
    assert!(!got.mutated, "a halted session writes nothing");
    t.consumed(&frame, "the halting frame");
}

// ------------------------------------------------------------ check (a)

/// Unit `s1a-emission-failure-is-accepted` (check (a) case 1: `emit`, a
/// failed emission commit shown through `node/rows.rs` as StoreError). A
/// capped RESYNC owes a reply (§7.6 rule (f)). I has sealed a message since
/// its last RESYNC, so the reply is a fresh RESYNC with a commit of its own
/// (not the byte-identical retransmission, which commits nothing). That
/// commit is refused after the receipt commit returned: `Accepted`,
/// StoreError shown, no reply released.
pub fn s1a_emission_failure_is_accepted() {
    let mut t = Twin::i();
    let stmt = t.statement(0, 1, 1);
    t.expect(&stmt, Accepted, "the peer's statement, acknowledging I's");
    let sent = t.send(b"sealed since the last RESYNC", "a send");
    assert_eq!(carriers(&sent), 1, "premise: the message went out");
    let frame = t.resync(1, 0, true);
    let hot = t.k.hot_id;
    t.arm(|g| g.refuse_key_writes(hot, 1));
    let got = t.expect(
        &frame,
        Accepted,
        "a capped RESYNC whose reply cannot commit",
    );
    assert!(got.changed, "the receipt commit wrote");
    assert!(
        has_status(&got.out, Status::StoreError),
        "the failed emission is shown: {:?}",
        got.out
    );
    assert_eq!(carriers(&got.out), 0, "no reply released before its commit");
    assert!(
        t.a().medium().refused > 0,
        "premise: the emission's key write was refused"
    );
}

/// Unit `s1a-promotion-commit-failure-is-accepted` (check (a) case 2:
/// `node/carrier.rs` `accepted`, `finish_promotion`). A Pending R accepts a
/// frame; the table commit of the promotion is refused: `Accepted`,
/// StoreError shown.
pub fn s1a_promotion_commit_failure_is_accepted() {
    let mut t = Twin::r();
    let frame = t.statement(0, 1, 0);
    let global = t.k.global_id;
    t.arm(|g| g.refuse_key_writes(global, 0));
    let got = t.expect(&frame, Accepted, "a promotion whose table commit fails");
    assert!(got.changed, "the receipt commit wrote");
    assert!(
        has_status(&got.out, Status::StoreError),
        "the failed table commit is shown: {:?}",
        got.out
    );
    assert!(
        t.a().medium().refused > 0,
        "premise: the table's key write was refused"
    );
    t.arm(|g| g.lift());
    t.consumed(&frame, "the promoting frame");
}

/// Unit `s1a-halt-mirror-failure-is-accepted` (check (a) case 3:
/// `node/carrier.rs` `report_halt`, the table mirror). The halting frame's
/// receipt commit returned; the mirror into the table is refused:
/// `Accepted`, RePairInPerson and StoreError shown.
pub fn s1a_halt_mirror_failure_is_accepted() {
    let mut t = Twin::i();
    let frame = t.data_rk(0, some_x(0x01), 0, &[]);
    let global = t.k.global_id;
    t.arm(|g| g.refuse_key_writes(global, 0));
    let got = t.expect(&frame, Accepted, "a halt whose table mirror fails");
    assert!(got.changed, "the receipt commit wrote");
    assert!(
        has_status(&got.out, Status::RePairInPerson) && has_status(&got.out, Status::StoreError),
        "the halt and the failed mirror are shown: {:?}",
        got.out
    );
    assert!(
        t.a().medium().refused > 0,
        "premise: the mirror's key write was refused"
    );
}

// ------------------------------------------------------------ not committed

/// Unit `s1a-refused-receipt-commit` (draft §1.3 `NotCommitted`: a refused
/// commit, 1.4a). The receipt commit is refused with nothing written:
/// `NotCommitted`, StoreError shown, every stored byte as before, nothing
/// delivered; once the refusal is lifted the same frame is `Accepted` and
/// delivered once.
pub fn s1a_refused_receipt_commit() {
    let mut t = open_i();
    let frame = t.user(1, b"refused, then taken");
    let hot = t.k.hot_id;
    t.arm(|g| g.refuse_key_writes(hot, 0));
    let got = t.expect(&frame, NotCommitted, "a refused receipt commit");
    assert!(!got.changed, "nothing stored changed");
    assert_eq!(got.delivered, 0, "nothing delivered");
    assert!(
        has_status(&got.out, Status::StoreError),
        "shown: {:?}",
        got.out
    );
    t.arm(|g| g.lift());
    let got = t.expect(&frame, Accepted, "the same frame after the refusal");
    assert_eq!(got.delivered, 1, "delivered once");
}

/// Unit `s1a-failed-receipt-commit` (draft §1.3 `NotCommitted`: M-09). Power
/// fails at the receipt commit's first mutation: `NotCommitted`, StoreError
/// shown, every stored byte as before, nothing delivered.
pub fn s1a_failed_receipt_commit() {
    let mut t = open_i();
    let frame = t.user(1, b"lost to power");
    let at = t.mutations();
    t.arm(|g| g.inner.fail_at(at, false));
    let got = t.expect(&frame, NotCommitted, "M-09");
    assert!(!got.changed, "nothing stored changed");
    assert_eq!(got.delivered, 0, "nothing delivered");
    assert!(
        has_status(&got.out, Status::StoreError),
        "shown: {:?}",
        got.out
    );
    t.reboot("after M-09");
    let got = t.expect(&frame, Accepted, "the same frame after the reboot");
    assert_eq!(got.delivered, 1, "delivered once");
}

/// Unit `s1a-stopped-store` (draft §1.3 `NotCommitted`: a stopped store,
/// commit not tried). After an M-09 the store is stopped: an acceptable
/// frame is `NotCommitted` and changes nothing; an M-03 frame is still
/// `NoTag` and an M-04 frame `Kept`. After a reboot the frame is `Accepted`.
pub fn s1a_stopped_store() {
    let mut t = open_i();
    let first = t.user(1, b"stops the store");
    let second = t.user(2, b"meets a stopped store");
    let mut bad = t.user(3, b"m-04");
    let last = bad.len() - 1;
    bad[last] ^= 0x80;
    let unheld = t.unheld();
    let at = t.mutations();
    t.arm(|g| g.inner.fail_at(at, false));
    t.expect(&first, NotCommitted, "M-09 stops the store");
    let got = t.expect(&second, NotCommitted, "a frame at a stopped store");
    assert_eq!(got.delivered, 0, "nothing delivered");
    t.expect(&unheld, NoTag, "M-03 at a stopped store");
    t.expect(&bad, Kept, "M-04 at a stopped store");
    t.reboot("after the stop");
    let got = t.expect(&second, Accepted, "the second frame after the reboot");
    assert_eq!(got.delivered, 1, "delivered once");
}

// ------------------------------------------------------------ power loss

/// A committing frame and the twin it is offered to.
type Setup = fn() -> (Twin, Vec<u8>);

/// Power loss at every store mutation of one receive, plain and torn
/// (draft §1.3, plan S1-U1a "a power loss at every store mutation"; v0.3 §8).
///
/// For a cut at mutation `n` of the `total` the uncut call makes (`n ==
/// total` means power is lost just after the call returned):
/// - offered again after the reboot, the frame's entry is consumed (it writes
///   and delivers nothing) whenever the call returned `Accepted`;
/// - it is not consumed when the call returned `NoTag` or `Kept`;
/// - after a call that ran to its end (`n == total`) the disposition is
///   `Accepted` and the entry is consumed: exactly when `Accepted`;
/// - a cut at the first mutation, not torn, writes nothing: `NotCommitted`,
///   and the frame is still acceptable after the reboot;
/// - a cut inside the call (power lost mid-call, so the call would not have
///   returned on a device): the frame is delivered at most once in total,
///   whatever the call reported. Decision for the controller 2.
fn sweep(what: &str, setup: Setup) {
    let (mut t, frame) = setup();
    let start = t.mutations();
    let uncut = t.offer(&frame, what);
    let total = t.mutations() - start;
    assert!(total > 0, "{what}: premise: the frame commits");
    uncut.expect(Accepted, what);
    let mut cases = 0;
    let mut seen = Vec::new();
    for n in 0..=total {
        for torn in [false, true] {
            if torn && n == total {
                continue;
            }
            cases += 1;
            let case = format!("{what}: power lost at mutation {n} of {total}, torn {torn}");
            let (mut t, frame) = setup();
            let at = t.mutations() + n;
            t.arm(|g| g.inner.fail_at(at, torn));
            let first: Offer = t.offer(&frame, &case);
            t.reboot(&case);
            let again = t.offer(&frame, &format!("{case}, offered again after the reboot"));
            let consumed = !again.changed && !again.mutated && again.delivered == 0;
            seen.push(format!(
                "{n}{}:{}{}",
                if torn { "t" } else { "" },
                first.disposition.map_or("?", api::name),
                if consumed { "+consumed" } else { "" }
            ));
            assert!(
                first.delivered + again.delivered <= 1,
                "{case}: delivered at most once in total"
            );
            if n == total {
                assert!(consumed, "{case}: a completed receipt is durable");
                first.expect(Accepted, &case);
            }
            if n == 0 && !torn {
                assert!(!first.changed, "{case}: nothing written");
                first.expect(NotCommitted, &case);
                assert!(
                    !consumed,
                    "{case}: the frame is still acceptable after the reboot"
                );
            }
            match first.disposition {
                Some(Accepted) => {
                    assert!(consumed, "{case}: Accepted, so consumed after the reboot")
                }
                Some(NoTag | Kept) => {
                    panic!("{case}: an acceptable frame is neither NoTag nor Kept")
                }
                Some(NotCommitted) | None => {}
            }
            if let Some(d) = again.disposition {
                if consumed {
                    assert_ne!(d, NotCommitted, "{case}: offered again: {d:?}");
                } else {
                    assert_eq!(
                        d, Accepted,
                        "{case}: not consumed, so accepted when offered again"
                    );
                }
            }
        }
    }
    assert_eq!(cases, 2 * total as usize + 1, "{what}: every cut was run");
    // A record for the reader of the test log: each cut, the disposition the
    // call returned, and whether the entry was consumed after the reboot.
    println!("{what}: {total} mutations; {}", seen.join(" "));
}

fn data_setup() -> (Twin, Vec<u8>) {
    let t = open_i();
    let frame = t.user(1, b"one delivery at most");
    (t, frame)
}

fn promotion_setup() -> (Twin, Vec<u8>) {
    let t = Twin::r();
    let frame = t.statement(0, 1, 0);
    (t, frame)
}

fn data_rk_setup() -> (Twin, Vec<u8>) {
    let t = Twin::r();
    let frame = t.data_rk(0, some_x(0x51), 0, &[]);
    (t, frame)
}

fn resync_setup() -> (Twin, Vec<u8>) {
    let t = Twin::i();
    let frame = t.resync(1, 0, false);
    (t, frame)
}

fn halt_setup() -> (Twin, Vec<u8>) {
    let t = Twin::i();
    let frame = t.data_rk(0, some_x(0x01), 0, &[]);
    (t, frame)
}

fn m06_setup() -> (Twin, Vec<u8>) {
    let t = Twin::i();
    let frame = t.data(0, 7, &[]);
    (t, frame)
}

fn k07_setup() -> (Twin, Vec<u8>) {
    let t = Twin::i();
    let mut body = t.k.statement(1, 0);
    body[0] = t.k.unknown_app;
    let frame = t.data(0, 1, &body);
    (t, frame)
}

fn m05_setup() -> (Twin, Vec<u8>) {
    let t = Twin::i();
    let frame = t.raw(0, 6, t.k.resync, &vec![0u8; t.k.resync_plain]);
    (t, frame)
}

/// Unit `s1a-power-loss-data`: the sweep for a delivered user message.
pub fn s1a_power_loss_data() {
    sweep("a user message", data_setup);
}

/// Unit `s1a-power-loss-promotion`: a Pending R's first frame (receipt, then
/// the table commit of the promotion).
pub fn s1a_power_loss_promotion() {
    sweep("a promoting statement", promotion_setup);
}

/// Unit `s1a-power-loss-data-rk`: a DATA_RK proposal to a Pending R.
pub fn s1a_power_loss_data_rk() {
    sweep("a DATA_RK proposal", data_rk_setup);
}

/// Unit `s1a-power-loss-resync`: a fresh RESYNC, not capped (offered again
/// it reopens its kept entry and writes nothing when consumed).
pub fn s1a_power_loss_resync() {
    sweep("a fresh RESYNC", resync_setup);
}

/// Unit `s1a-power-loss-halt`: a halting DATA_RK (receipt, then the mirror).
pub fn s1a_power_loss_halt() {
    sweep("a halting DATA_RK", halt_setup);
}

/// Unit `s1a-power-loss-erasing`: M-05, M-06 and K-07, each erasing its entry.
pub fn s1a_power_loss_erasing() {
    sweep("M-05", m05_setup);
    sweep("M-06", m06_setup);
    sweep("K-07", k07_setup);
}

// ------------------------------------------------------------ whole-call rules

/// Unit `s1a-no-tag-and-kept-change-nothing` (draft §1.3: "Nothing
/// committed"). After a session has some history, every NoTag and Kept frame
/// of the units above leaves every stored byte as it was, and the frames
/// accepted afterwards are those that were acceptable before. Since M5-WIRE
/// the authentic CHUNK is an erasing refusal (`s1a_chunk_and_ack`), offered
/// before the snapshot; offered again, and a user message under its erased
/// entry, are NoTag frames like the others.
pub fn s1a_no_tag_and_kept_change_nothing() {
    let mut t = open_i();
    let msg = t.user(1, b"history");
    t.expect(&msg, Accepted, "history");
    let k = &t.k;
    let mut m04 = t.user(2, b"m-04");
    let last = m04.len() - 1;
    m04[last] ^= 0x04;
    let mut k04 = t.user(3, b"k-04");
    k04.resize(PROFILE.max_frame + 1, 0);
    let mut unknown = t.user(4, b"m-02");
    unknown[0] = k.unknown_frame;
    let chunk = t.raw(0, 5, k.chunk, &vec![0x21; k.chunk_min]);
    let m01 = msg[..k.overhead - 1].to_vec();
    // Since M5-WIRE an authentic CHUNK the rekey refuses (C-04) is an
    // erasing refusal (see `s1a_chunk_and_ack`): `Accepted`, its entry erased.
    // Offered again below it has no tag and changes nothing.
    let got = t.expect(&chunk, Accepted, "CHUNK (C-04)");
    assert!(got.changed, "CHUNK: its entry is erased and committed");
    assert!(got.out.is_empty(), "CHUNK: nothing output: {:?}", got.out);
    not_halted(&mut t, "CHUNK");
    let frames = [
        (msg.clone(), NoTag, "a consumed frame"),
        (m01, NoTag, "M-01"),
        (unknown, NoTag, "M-02"),
        (t.unheld(), NoTag, "M-03"),
        (chunk, NoTag, "CHUNK, its entry erased"),
        (
            t.user(5, b"under the CHUNK's entry"),
            NoTag,
            "a user message under the CHUNK's erased entry",
        ),
        (m04, Kept, "M-04"),
        (k04, Kept, "K-04"),
    ];
    let before = t.dump();
    for (frame, want, what) in frames {
        let got = t.expect(&frame, want, what);
        assert!(!got.mutated, "{what}: no mutation");
    }
    assert!(t.dump() == before, "every stored byte as it was");
    for i in 2..=4 {
        let frame = t.user(i, b"still acceptable");
        t.expect(
            &frame,
            Accepted,
            "an entry the refused frames named is kept",
        );
    }
}

/// Unit `s1a-one-disposition-per-frame` (draft §1.3 "Exactly one disposition
/// per frame"). A script of frames of every kind: each call returns one
/// disposition, the one the script names, and the log holds exactly one per
/// frame offered.
pub fn s1a_one_disposition_per_frame() {
    let mut t = Twin::i();
    let k = &t.k;
    let stmt = t.statement(0, 1, 0);
    let msg = t.user(1, b"one");
    let resync = t.resync(1, 0, false);
    let m06 = t.data(0, 2, &[]);
    let mut m04 = t.user(3, b"m-04");
    let last = m04.len() - 1;
    m04[last] ^= 0x10;
    let short = msg[..k.overhead - 1].to_vec();
    let script: Vec<(Vec<u8>, Disposition)> = vec![
        (short, NoTag),
        (stmt.clone(), Accepted),
        (msg.clone(), Accepted),
        (msg, NoTag),
        (m04, Kept),
        (resync.clone(), Accepted),
        (resync, Accepted),
        (m06.clone(), Accepted),
        (m06, NoTag),
        (stmt, NoTag),
    ];
    let start = t.log.len();
    for (n, (frame, want)) in script.iter().enumerate() {
        t.expect(frame, *want, &format!("script frame {n}"));
    }
    let log = &t.log[start..];
    assert_eq!(log.len(), script.len(), "one disposition per frame");
    for (n, d) in log.iter().enumerate() {
        if let Some(d) = d {
            assert!(api::ALL.contains(d), "frame {n}: one of the four");
        }
    }
}

/// A small seeded generator for the fuzz unit (not a vector).
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Unit `s1a-fuzz-no-panic` (R9: no panic on any input; draft §1.3). A seeded
/// loop of malformed frames: random bytes of every length up to max_frame + 4,
/// and frames sealed under held and used entries with one byte flipped, cut,
/// lengthened or retyped. Each returns a disposition, its outputs equal
/// `on_carrier`'s, and only a frame the test sealed unmodified may be
/// `Accepted`; every other frame changes no stored byte.
pub fn s1a_fuzz_no_panic() {
    let mut t = open_i();
    let mut rng = XorShift(0x5eed_51a1_0000_0001);
    let mut honest: Vec<Vec<u8>> = Vec::new();
    let mut next_entry = 1u8;
    for n in 0..1_500 {
        let pick = rng.below(16);
        let frame = if pick == 0 && next_entry < 24 {
            let frame = t.user(next_entry, &[n as u8; 9]);
            next_entry += 1;
            honest.push(frame.clone());
            frame
        } else if pick < 6 {
            let len = rng.below(PROFILE.max_frame + 5);
            (0..len).map(|_| rng.next() as u8).collect()
        } else {
            let i = rng.below(32) as u8;
            let mut frame = t.user(i, &[0x77; 12]);
            match rng.below(4) {
                0 => {
                    let at = rng.below(frame.len());
                    frame[at] ^= 1 << rng.below(8);
                }
                1 => frame.truncate(rng.below(frame.len())),
                2 => frame.extend((0..1 + rng.below(8)).map(|_| rng.next() as u8)),
                _ => {
                    // Another type code, or a code with its low bit flipped:
                    // never the DATA code the frame was sealed under.
                    let others: Vec<u8> =
                        t.k.codes
                            .iter()
                            .copied()
                            .filter(|c| *c != t.k.data)
                            .collect();
                    let code = others[rng.below(others.len())] ^ (rng.below(2) as u8);
                    frame[0] = if code == t.k.data { code ^ 1 } else { code };
                }
            }
            frame
        };
        let what = format!("fuzz frame {n}");
        let got = t.offer(&frame, &what);
        let sealed = honest.contains(&frame);
        match got.disposition {
            Some(Accepted) => assert!(sealed, "{what}: only an unmodified frame is Accepted"),
            Some(_) | None => {
                if !sealed {
                    assert!(!got.changed, "{what}: a refused frame changes nothing");
                }
            }
        }
        if !sealed {
            assert!(!got.changed, "{what}: a malformed frame changes nothing");
        }
    }
    assert!(honest.len() > 5, "premise: some honest frames were offered");
}
