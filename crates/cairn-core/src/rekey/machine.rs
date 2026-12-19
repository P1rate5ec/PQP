//! Draft §7 (routing before verification) and §8 (transitions T1 to T12).
//! AI-written (M5 build, 2026-11-30), no human review.
//!
//! Every function reads `st` and builds the next state from a copy; `st` is
//! never changed. A rejection returns `Err(Reject(_))` before any copy. Every
//! halt goes through [`halt`] (M5-F13).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use cairn_chunk::{Chunker, Reassembler, CHUNK_HEADER_LEN, MAX_K, MAX_OBJECT_LEN};
use cairn_primitives::{mlkem768, CheckedEntropy, Entropy, SecretBytes};
use zeroize::Zeroize;

use super::{
    kdf, object_id, AbsorbedKey, Body, Effect, Event, Fail, Kind, Params, Phase, Queued, Ram,
    Rekey, RekeyError, Step, CT_LEN, CT_OBJECT_LEN, EK_LEN, EK_OBJECT_LEN, MAC_LEN, SEED_LEN,
};

/// Chunk payload bounds of v0.3 §11 (the `cairn-chunk` header rules).
const MIN_PAYLOAD: usize = 32;
const MAX_PAYLOAD: usize = 249;
/// v0.3 §11 item 1: `max_objects = 2`.
const MAX_OBJECTS: usize = 2;

fn reject(id: Fail) -> Result<Step, RekeyError> {
    Err(RekeyError::Reject(id))
}

fn step(next: Rekey, effects: Vec<Effect>) -> Result<Step, RekeyError> {
    Ok(Step {
        next,
        effects,
        absorbed: None,
    })
}

/// The state unchanged, with these effects.
fn same(st: &Rekey, effects: Vec<Effect>) -> Result<Step, RekeyError> {
    step(st.dup(), effects)
}

/// Draft §10 "Halt": records the first id, erases A, the queue, conf and the
/// body, drops the reassembler, and is committed before anything else.
fn halt(st: &Rekey, id: Fail) -> Result<Step, RekeyError> {
    let next = Rekey {
        role: st.role,
        epoch: st.epoch,
        phase: Phase::Halted(id),
        auth: kdf::Auth::zero(),
        queue: None,
        conf: None,
        allowance_used: 0,
        emit_index: 0,
        body: Body::Empty,
        ram: Ram::default(),
    };
    step(next, vec![Effect::Halt(id)])
}

/// A copy of `st` moved to `phase` at `epoch`, with no body, no emission
/// position and an empty reassembler; the caller sets what the row stores.
fn moved(st: &Rekey, phase: Phase, epoch: u64) -> Rekey {
    let mut next = st.dup();
    next.phase = phase;
    next.epoch = epoch;
    next.body = Body::Empty;
    next.allowance_used = 0;
    next.emit_index = 0;
    next.ram = Ram::default();
    next
}

pub(super) fn on_event<E: Entropy>(
    st: &Rekey,
    p: &Params,
    ev: Event<'_>,
    rng: Option<&mut CheckedEntropy<E>>,
) -> Result<Step, RekeyError> {
    if let Phase::Halted(id) = st.phase {
        // T12.
        return Err(RekeyError::Halted(id));
    }
    match ev {
        Event::Due => on_due(st, p, rng),
        Event::Slot => on_slot(st, p, rng),
        Event::Refill => on_refill(st, p),
        Event::Chunk(c) => on_chunk(st, c),
        Event::Ack(a) => on_ack(st, a),
        Event::Propose => on_propose(st),
        Event::PeerAbsorb => on_peer_absorb(st),
        Event::Overdue { periods, seen } => on_overdue(st, periods, seen),
    }
}

/// Draws `N` bytes; `None` when there is no source or the check refuses.
fn draw<E: Entropy, const N: usize>(rng: Option<&mut CheckedEntropy<E>>) -> Option<SecretBytes<N>> {
    let rng = rng?;
    let mut raw = [0u8; N];
    let ok = rng.fill(&mut raw).is_ok();
    let out = ok.then(|| SecretBytes::new(raw));
    raw.zeroize();
    out
}

fn payload_for(p: &Params, object_len: usize) -> Result<usize, RekeyError> {
    // v0.3 §11: min(P, max(32, object_len)); P = payload for both objects.
    let payload = p.payload.min(object_len.max(MIN_PAYLOAD));
    if (MIN_PAYLOAD..=MAX_PAYLOAD).contains(&payload) {
        Ok(payload)
    } else {
        Err(RekeyError::Internal)
    }
}

fn chunk_of(p: &Params, id: u16, object: &[u8], index: u8) -> Result<Vec<u8>, RekeyError> {
    let payload = payload_for(p, object.len())?;
    Chunker::new(id, object, payload)
        .and_then(|mut c| c.chunk_at(index))
        .map_err(|_| RekeyError::Internal)
}

/// `ek ‖ MAC_ek(e)` from the seed and `A(e)`; the same bytes after any reboot.
fn ek_object(
    seed: &SecretBytes<SEED_LEN>,
    auth: &kdf::Auth,
    epoch: u64,
) -> Result<Box<[u8; EK_OBJECT_LEN]>, RekeyError> {
    let (dk, ek) = mlkem768::keygen_derand(seed).map_err(|_| RekeyError::Internal)?;
    drop(dk);
    let mac = kdf::mac_ek(auth, epoch, &ek)?;
    let mut obj = Box::new([0u8; EK_OBJECT_LEN]);
    obj[..EK_LEN].copy_from_slice(&ek);
    obj[EK_LEN..].copy_from_slice(&mac);
    Ok(obj)
}

// ---- T1 ---------------------------------------------------------------------

fn on_due<E: Entropy>(
    st: &Rekey,
    _p: &Params,
    rng: Option<&mut CheckedEntropy<E>>,
) -> Result<Step, RekeyError> {
    if st.phase != Phase::Idle {
        return same(st, vec![]);
    }
    if st.epoch == u64::MAX {
        return halt(st, Fail::B05);
    }
    if st.queue.is_some() {
        // Capacity one: DUE stays pending.
        return same(st, vec![]);
    }
    let Some(seed) = draw::<E, SEED_LEN>(rng) else {
        return same(st, vec![Effect::ShowError]);
    };
    let obj = ek_object(&seed, &st.auth, st.epoch)?;
    let mut next = moved(st, Phase::EkSending, st.epoch);
    next.body = Body::Seed(seed);
    next.ram.ek_object = Some(obj);
    step(next, vec![])
}

// ---- T2, T6, T6b ------------------------------------------------------------

fn on_slot<E: Entropy>(
    st: &Rekey,
    p: &Params,
    rng: Option<&mut CheckedEntropy<E>>,
) -> Result<Step, RekeyError> {
    match st.phase {
        Phase::EkSending if st.allowance_used < p.allowance_sender => emit(st, p),
        Phase::CtSending if st.allowance_used < p.allowance_receiver => emit(st, p),
        Phase::EkReceived => encapsulate(st, p, rng),
        _ => same(st, vec![]),
    }
}

/// T2 and T6b: the chunk at emit_index; data, then parity, then index 0 again.
fn emit(st: &Rekey, p: &Params) -> Result<Step, RekeyError> {
    let mut next = st.dup();
    let chunk = match &st.body {
        Body::Seed(seed) => {
            let obj = match next.ram.ek_object.take() {
                Some(obj) => obj,
                None => ek_object(seed, &st.auth, st.epoch)?,
            };
            let c = chunk_of(p, object_id(st.epoch, Kind::Ek), &obj[..], st.emit_index)?;
            next.ram.ek_object = Some(obj);
            c
        }
        Body::CtObject(obj) => chunk_of(p, object_id(st.epoch, Kind::Ct), &obj[..], st.emit_index)?,
        _ => return Err(RekeyError::Internal),
    };
    next.emit_index = if st.emit_index >= 254 {
        0
    } else {
        st.emit_index + 1
    };
    next.allowance_used = st.allowance_used.saturating_add(1);
    step(next, vec![Effect::SendChunk(chunk)])
}

/// T6: encapsulate to the stored ek at SLOT, then send CT chunk 0.
fn encapsulate<E: Entropy>(
    st: &Rekey,
    p: &Params,
    rng: Option<&mut CheckedEntropy<E>>,
) -> Result<Step, RekeyError> {
    if st.queue.is_some() {
        // Capacity one: no draw, no allowance used.
        return same(st, vec![]);
    }
    let Body::Ek(ek) = &st.body else {
        return Err(RekeyError::Internal);
    };
    let Some(m) = draw::<E, 32>(rng) else {
        return same(st, vec![Effect::ShowError]);
    };
    // The ek passed the §7.2 check at T5; `encaps_derand` checks it again.
    let Ok((ct, ss)) = mlkem768::encaps_derand(ek, &m) else {
        return halt(st, Fail::B03);
    };
    drop(m);
    let e = st.epoch;
    let (k_pq, k_auth) = kdf::derive(&ss, e, &ek[..], &ct)?;
    drop(ss);
    let a_next = kdf::update(&st.auth, e, &k_auth)?;
    drop(k_auth);
    let mac = kdf::mac_ct(&a_next, e, &ct)?;
    let mut obj = Box::new([0u8; CT_OBJECT_LEN]);
    obj[..CT_LEN].copy_from_slice(&ct);
    obj[CT_LEN..].copy_from_slice(&mac);
    let chunk0 = chunk_of(p, object_id(e, Kind::Ct), &obj[..], 0)?;
    let mut next = moved(st, Phase::CtSending, e);
    next.auth = a_next;
    next.queue = Some(Queued {
        epoch: e,
        confirmed: false,
        key: k_pq,
    });
    next.body = Body::CtObject(obj);
    next.allowance_used = 1;
    next.emit_index = 1;
    step(
        next,
        vec![
            Effect::KeyQueued {
                epoch: e,
                confirmed: false,
            },
            Effect::SendChunk(chunk0),
        ],
    )
}

// ---- T13 --------------------------------------------------------------------

/// T13: one `HealingStalled` when a multiple of `STALL_PERIODS` lies in
/// `(seen, periods]`; the state is unchanged either way.
fn on_overdue(st: &Rekey, periods: u16, seen: u16) -> Result<Step, RekeyError> {
    let mark = |n: u16| n / super::STALL_PERIODS;
    if mark(periods) > mark(seen) {
        same(st, vec![Effect::HealingStalled])
    } else {
        same(st, vec![])
    }
}

// ---- T11 --------------------------------------------------------------------

fn on_refill(st: &Rekey, p: &Params) -> Result<Step, RekeyError> {
    let allowance = match st.phase {
        Phase::EkSending => p.allowance_sender,
        Phase::CtSending => p.allowance_receiver,
        _ => return same(st, vec![]),
    };
    if st.allowance_used < allowance {
        return same(st, vec![]);
    }
    let mut next = st.dup();
    next.allowance_used = 0;
    step(next, vec![])
}

// ---- §7 CHUNK routing, T3, T4, T5 ----------------------------------------------

struct Header {
    id: u16,
    k: u8,
    index: u8,
    object_len: u16,
    payload_len: usize,
}

fn header(c: &[u8]) -> Result<Header, Fail> {
    if c.len() < CHUNK_HEADER_LEN + MIN_PAYLOAD || c.len() - CHUNK_HEADER_LEN > MAX_PAYLOAD {
        return Err(Fail::C01);
    }
    let (k, index) = (c[2], c[3]);
    if k == 0 || k > MAX_K {
        return Err(Fail::C02);
    }
    if index == u8::MAX {
        return Err(Fail::C03);
    }
    let object_len = u16::from_be_bytes([c[4], c[5]]);
    let payload_len = c.len() - CHUNK_HEADER_LEN;
    let len = usize::from(object_len);
    if len == 0 || len > MAX_OBJECT_LEN || len > usize::from(k) * payload_len {
        return Err(Fail::C04);
    }
    Ok(Header {
        id: u16::from_be_bytes([c[0], c[1]]),
        k,
        index,
        object_len,
        payload_len,
    })
}

/// C-06: kind 0 or 1, the kind's length, and k = ceil(object_len / payload).
fn kind_of(h: &Header) -> Result<Kind, Fail> {
    let (kind, want) = match h.id & 3 {
        0 => (Kind::Ek, EK_OBJECT_LEN),
        1 => (Kind::Ct, CT_OBJECT_LEN),
        _ => return Err(Fail::C06),
    };
    let len = usize::from(h.object_len);
    if len != want || usize::from(h.k) != len.div_ceil(h.payload_len) {
        return Err(Fail::C06);
    }
    Ok(kind)
}

/// The epoch the 14-bit field names: e, e - 1 (when e > 1), or neither.
#[derive(PartialEq, Eq)]
enum Of {
    Current,
    Previous,
    Neither,
}

fn epoch_of(st: &Rekey, id: u16) -> Of {
    let field = u64::from(id >> 2);
    if field == st.epoch & 0x3FFF {
        Of::Current
    } else if st.epoch > 1 && field == (st.epoch - 1) & 0x3FFF {
        Of::Previous
    } else {
        Of::Neither
    }
}

fn on_chunk(st: &Rekey, c: &[u8]) -> Result<Step, RekeyError> {
    let h = match header(c) {
        Ok(h) => h,
        Err(id) => return reject(id),
    };
    let kind = match kind_of(&h) {
        Ok(k) => k,
        Err(id) => return reject(id),
    };
    // The one classifier, from the persisted state only (§7).
    match (st.phase, kind, epoch_of(st, h.id)) {
        (Phase::EkSending | Phase::CtReceiving, Kind::Ct, Of::Current)
        | (Phase::AwaitEk, Kind::Ek, Of::Current) => push(st, &h, c),
        (Phase::AwaitEk, Kind::Ct, Of::Previous) => match st.conf {
            Some(conf) => same(st, vec![Effect::SendAck(ack(st.epoch - 1, &conf))]),
            None => reject(Fail::B01),
        },
        (Phase::EkReceived | Phase::CtSending, Kind::Ek, Of::Current)
        | (Phase::EkReceived, Kind::Ct, Of::Previous) => same(st, vec![Effect::LateNoEffect]),
        _ => reject(Fail::B01),
    }
}

fn ack(epoch: u64, conf: &[u8; MAC_LEN]) -> Vec<u8> {
    let mut a = Vec::with_capacity(super::ACK_LEN);
    a.extend_from_slice(&object_id(epoch, Kind::Ct).to_be_bytes());
    a.extend_from_slice(conf);
    a
}

/// A chunk classified C or C*: C-05, C-07 and C-08 at the reassembler, then
/// T3 on the first accepted CT chunk, T4 or T5 on completion.
fn push(st: &Rekey, h: &Header, c: &[u8]) -> Result<Step, RekeyError> {
    let mut held = 0usize;
    let mut others: Vec<u16> = Vec::new();
    for old in &st.ram.chunks {
        let Ok(oh) = header(old) else {
            return Err(RekeyError::Internal);
        };
        if oh.id != h.id {
            if !others.contains(&oh.id) {
                others.push(oh.id);
            }
            continue;
        }
        if oh.k != h.k || oh.object_len != h.object_len || oh.payload_len != h.payload_len {
            return reject(Fail::C05);
        }
        if oh.index == h.index {
            // C-08: accepted without effect.
            return same(st, vec![Effect::LateNoEffect]);
        }
        held += 1;
    }
    if held == 0 && others.len() >= MAX_OBJECTS {
        return reject(Fail::C07);
    }
    let mut effects = Vec::new();
    let mut base = st.dup();
    if st.phase == Phase::EkSending {
        // T3: the first accepted CT chunk, of any index, stops EK emission.
        base.phase = Phase::CtReceiving;
        base.ram.ek_object = None;
        effects.push(Effect::StopEmitting);
    }
    if held + 1 < usize::from(h.k) {
        base.ram.chunks.push(c.to_vec());
        return step(base, effects);
    }
    // C*: rebuild from exactly k distinct chunks.
    let mut r = Reassembler::new(MAX_OBJECTS);
    let mut object = None;
    for old in st.ram.chunks.iter().map(Vec::as_slice).chain([c]) {
        if old.get(..2) == Some(&h.id.to_be_bytes()[..]) {
            if let Ok(Some((_, obj))) = r.push(old) {
                object = Some(obj);
            }
        }
    }
    let Some(object) = object else {
        return Err(RekeyError::Internal);
    };
    match st.phase {
        Phase::AwaitEk => on_ek_complete(st, &object),
        _ => on_ct_complete(st, &base, effects, &object),
    }
}

/// T5: B-05, then MAC_ek under A(e) (B-02), then the FIPS 203 §7.2 check (B-03).
fn on_ek_complete(st: &Rekey, object: &[u8]) -> Result<Step, RekeyError> {
    if st.epoch == u64::MAX {
        return halt(st, Fail::B05);
    }
    let (ek, tag) = object.split_at(EK_LEN);
    if !kdf::verify_ek(&st.auth, st.epoch, ek, tag) {
        return halt(st, Fail::B02);
    }
    let Ok(ek) = <[u8; EK_LEN]>::try_from(ek) else {
        return Err(RekeyError::Internal);
    };
    if mlkem768::check_ek(&ek).is_err() {
        return halt(st, Fail::B03);
    }
    let mut next = moved(st, Phase::EkReceived, st.epoch);
    next.body = Body::Ek(Box::new(ek));
    next.conf = None;
    step(next, vec![])
}

/// T4: B-05, R-05, then Decaps and MAC_ct under the UPDATED authenticator (B-04).
fn on_ct_complete(
    st: &Rekey,
    base: &Rekey,
    mut effects: Vec<Effect>,
    object: &[u8],
) -> Result<Step, RekeyError> {
    let e = st.epoch;
    let Some(e_next) = e.checked_add(1) else {
        return halt(st, Fail::B05);
    };
    if st.queue.is_some() {
        return halt(st, Fail::R05);
    }
    let Body::Seed(seed) = &st.body else {
        return Err(RekeyError::Internal);
    };
    let (ct, tag) = object.split_at(CT_LEN);
    let Ok(ct_arr) = <[u8; CT_LEN]>::try_from(ct) else {
        return Err(RekeyError::Internal);
    };
    let (dk, ek) = mlkem768::keygen_derand(seed).map_err(|_| RekeyError::Internal)?;
    let ss = mlkem768::decaps(&dk, &ct_arr);
    drop(dk);
    let (k_pq, k_auth) = kdf::derive(&ss, e, &ek, ct)?;
    drop(ss);
    let a_next = kdf::update(&st.auth, e, &k_auth)?;
    drop(k_auth);
    if !kdf::verify_ct(&a_next, e, ct, tag) {
        // The temporaries A(e+1) and K_pq are dropped (wiped) here.
        return halt(st, Fail::B04);
    }
    let conf = kdf::conf(&a_next, e, ct)?;
    let mut next = moved(base, Phase::AwaitEk, e_next);
    next.auth = a_next;
    next.queue = Some(Queued {
        epoch: e,
        confirmed: true,
        key: k_pq,
    });
    next.conf = Some(conf);
    effects.push(Effect::KeyQueued {
        epoch: e,
        confirmed: true,
    });
    effects.push(Effect::EpochAdvanced { epoch: e_next });
    effects.push(Effect::SendAck(ack(e, &conf)));
    step(next, effects)
}

// ---- §7 ACK routing, T7 -------------------------------------------------------

fn on_ack(st: &Rekey, a: &[u8]) -> Result<Step, RekeyError> {
    if a.len() != super::ACK_LEN {
        return reject(Fail::B01);
    }
    let id = u16::from_be_bytes([a[0], a[1]]);
    if st.phase != Phase::CtSending || id != object_id(st.epoch, Kind::Ct) {
        // Including kind EK, and a duplicate CONF after completion or a reboot:
        // dropped, never verified.
        return reject(Fail::B01);
    }
    let Body::CtObject(obj) = &st.body else {
        return Err(RekeyError::Internal);
    };
    let e = st.epoch;
    // The stored A is A(e+1).
    if !kdf::verify_conf(&st.auth, e, &obj[..CT_LEN], &a[2..]) {
        return halt(st, Fail::B06);
    }
    let Some(e_next) = e.checked_add(1) else {
        return halt(st, Fail::B05);
    };
    let mut next = moved(st, Phase::Idle, e_next);
    if let Some(q) = next.queue.as_mut() {
        q.confirmed = true;
    }
    step(
        next,
        vec![
            Effect::StopEmitting,
            Effect::Confirmed { epoch: e },
            Effect::EpochAdvanced { epoch: e_next },
        ],
    )
}

// ---- T8, T9, T10 --------------------------------------------------------------

/// T10: pop a confirmed key for a proposal with absorb = 0x01; otherwise nothing.
fn on_propose(st: &Rekey) -> Result<Step, RekeyError> {
    match &st.queue {
        Some(q) if q.confirmed => {
            let mut next = st.dup();
            let q = next.queue.take();
            Ok(Step {
                next,
                effects: vec![],
                absorbed: q.map(|q| AbsorbedKey {
                    epoch: q.epoch,
                    key: q.key,
                }),
            })
        }
        _ => same(st, vec![]),
    }
}

/// T8 in CtSending (ABS(e)), T9 elsewhere; an empty queue halts R-02.
fn on_peer_absorb(st: &Rekey) -> Result<Step, RekeyError> {
    if st.queue.is_none() {
        return halt(st, Fail::R02);
    }
    let (mut next, effects) = if st.phase == Phase::CtSending {
        let Some(e_next) = st.epoch.checked_add(1) else {
            return halt(st, Fail::B05);
        };
        (
            moved(st, Phase::Idle, e_next),
            vec![
                Effect::StopEmitting,
                Effect::EpochAdvanced { epoch: e_next },
            ],
        )
    } else {
        (st.dup(), vec![])
    };
    let q = next.queue.take();
    Ok(Step {
        next,
        effects,
        absorbed: q.map(|q| AbsorbedKey {
            epoch: q.epoch,
            key: q.key,
        }),
    })
}
