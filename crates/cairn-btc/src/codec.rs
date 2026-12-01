//! The btc application messages (draft `docs/spec-drafts/v0.4/btc-app.md`
//! section 2): `version | kind | network | id | fields`, big-endian, strict.

use alloc::string::String;
use alloc::vec::Vec;

use crate::tx::TxOut;

/// Message format version.
pub const VERSION: u8 = 0x01;
/// `MAX_MONEY{21'000'000 * COIN}` with `COIN{100'000'000}`, copied from
/// Bitcoin Core `src/consensus/amount.h` (source and SHA-256 in the README).
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
/// Longest label of a PayRequest, bytes.
pub const MAX_LABEL: usize = 32;
/// Most headers in one ProofReply or Headers message.
pub const MAX_HEADERS: usize = 16;
/// Most merkle branch levels in one ProofReply.
pub const MAX_BRANCH: usize = 20;
/// Transaction cap for Bitcoin regtest, bytes.
pub const BTC_TX_CAP: usize = 4_000;
/// Transaction cap for Liquid regtest, bytes.
pub const LIQUID_TX_CAP: usize = 16_000;
/// Most spent outputs a PayOffer carries (one per input of its transaction).
pub const MAX_SPENT: usize = 64;
/// A block header's length (Bitcoin), bytes.
pub const HEADER_LEN: usize = 80;

/// The networks this build accepts. No other value decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// Bitcoin regtest (byte 0x01).
    Regtest,
    /// Liquid (Elements) regtest (byte 0x02).
    LiquidRegtest,
}

impl Network {
    /// The wire byte.
    pub fn byte(self) -> u8 {
        match self {
            Network::Regtest => 0x01,
            Network::LiquidRegtest => 0x02,
        }
    }

    /// The network for a wire byte, if this build accepts it.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Network::Regtest),
            0x02 => Some(Network::LiquidRegtest),
            _ => None,
        }
    }

    /// The transaction cap on this network.
    pub fn tx_cap(self) -> usize {
        match self {
            Network::Regtest => BTC_TX_CAP,
            Network::LiquidRegtest => LIQUID_TX_CAP,
        }
    }
}

/// PayAck outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckOutcome {
    Accepted,
    Underpaid,
    WrongScript,
    FeerateTooLow,
    Expired,
    Malformed,
    Busy,
}

/// RelayReport outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayOutcome {
    Accepted,
    AlreadyKnown,
    Conflict,
    RefusedInvalid,
    RefusedFeerate,
    RefusedRateLimited,
    RefusedNetwork,
}

/// What a ProofRequest asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofTarget {
    /// Inclusion of this transaction.
    Txid([u8; 32]),
    /// The funding of this outpoint (the transaction that created it).
    Outpoint { txid: [u8; 32], vout: u32 },
}

/// ProofReply outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofOutcome {
    Included,
    Pending,
    Unknown,
    Conflict,
}

/// A payee's request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayRequest {
    /// P2WPKH output script, `0x00 0x14` then 20 bytes.
    pub script: [u8; 22],
    /// Satoshis, 1 to [`MAX_MONEY`].
    pub amount: u64,
    /// Minimum feerate, sat/kvB.
    pub min_feerate: u32,
    /// Expiry on the payee's clock.
    pub expiry: u32,
    /// UTF-8, at most [`MAX_LABEL`] bytes.
    pub label: String,
}

/// A proof reply (draft section 2.2, kind 0x07).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofReply {
    pub outcome: ProofOutcome,
    pub start_height: u32,
    pub headers: Vec<[u8; HEADER_LEN]>,
    pub block_height: u32,
    pub branch: Vec<[u8; 32]>,
    pub position: u32,
    pub tx: Vec<u8>,
}

/// A message body, by kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    PayRequest(PayRequest),
    /// `spent`: the outputs the transaction's inputs spend, in input order,
    /// as the payer states them; the payee checks every signature against
    /// them, and a funding proof must match them.
    PayOffer {
        tx: Vec<u8>,
        spent: Vec<TxOut>,
    },
    PayAck {
        outcome: AckOutcome,
    },
    RelayRequest {
        tx: Vec<u8>,
    },
    RelayReport {
        txid: [u8; 32],
        outcome: RelayOutcome,
        mempool_min_feerate: u32,
        tip_height: u32,
        tip_hash: [u8; 32],
    },
    ProofRequest {
        target: ProofTarget,
        best_height: u32,
        best_hash: [u8; 32],
    },
    ProofReply(ProofReply),
    Headers {
        start_height: u32,
        headers: Vec<[u8; HEADER_LEN]>,
    },
}

/// One btc application message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub network: Network,
    pub id: u64,
    pub body: Body,
}

/// Why a message was refused. Nothing of a refused message is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// Shorter than its fields.
    Truncated,
    /// Bytes after the last field.
    Trailing,
    /// Version not [`VERSION`].
    Version,
    /// Unknown kind.
    Kind,
    /// A network this build does not accept.
    Network,
    /// A field, length or count out of its range.
    Range,
    /// A label that is not UTF-8.
    Utf8,
    /// ProofReply fields that contradict its outcome.
    Inconsistent,
}

impl AckOutcome {
    const ALL: [AckOutcome; 7] = [
        AckOutcome::Accepted,
        AckOutcome::Underpaid,
        AckOutcome::WrongScript,
        AckOutcome::FeerateTooLow,
        AckOutcome::Expired,
        AckOutcome::Malformed,
        AckOutcome::Busy,
    ];
}

impl RelayOutcome {
    const ALL: [RelayOutcome; 7] = [
        RelayOutcome::Accepted,
        RelayOutcome::AlreadyKnown,
        RelayOutcome::Conflict,
        RelayOutcome::RefusedInvalid,
        RelayOutcome::RefusedFeerate,
        RelayOutcome::RefusedRateLimited,
        RelayOutcome::RefusedNetwork,
    ];
}

impl ProofOutcome {
    fn byte(self) -> u8 {
        match self {
            ProofOutcome::Included => 0x01,
            ProofOutcome::Pending => 0x02,
            ProofOutcome::Unknown => 0x03,
            ProofOutcome::Conflict => 0x04,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(ProofOutcome::Included),
            0x02 => Some(ProofOutcome::Pending),
            0x03 => Some(ProofOutcome::Unknown),
            0x04 => Some(ProofOutcome::Conflict),
            _ => None,
        }
    }
}

fn index_of<T: PartialEq + Copy>(all: &[T], v: T) -> u8 {
    // Every enum value is in its table; the position fits a byte.
    all.iter().position(|x| *x == v).unwrap_or(0) as u8
}

fn is_p2wpkh(script: &[u8; 22]) -> bool {
    script[0] == 0x00 && script[1] == 0x14
}

fn check_request(r: &PayRequest) -> Result<(), CodecError> {
    if !is_p2wpkh(&r.script) || r.amount == 0 || r.amount > MAX_MONEY || r.label.len() > MAX_LABEL {
        return Err(CodecError::Range);
    }
    Ok(())
}

fn check_tx(network: Network, tx: &[u8], may_be_empty: bool) -> Result<(), CodecError> {
    if tx.len() > network.tx_cap() || (tx.is_empty() && !may_be_empty) {
        return Err(CodecError::Range);
    }
    Ok(())
}

/// Spent output scripts are 22 bytes (P2WPKH) or 34 (P2WSH, P2TR).
fn check_spent(spent: &[TxOut]) -> Result<(), CodecError> {
    if spent.is_empty() || spent.len() > MAX_SPENT {
        return Err(CodecError::Range);
    }
    for o in spent {
        if o.value > MAX_MONEY || !matches!(o.script_pubkey.len(), 22 | 34) {
            return Err(CodecError::Range);
        }
    }
    Ok(())
}

fn check_reply(network: Network, r: &ProofReply) -> Result<(), CodecError> {
    if r.headers.len() > MAX_HEADERS || r.branch.len() > MAX_BRANCH {
        return Err(CodecError::Range);
    }
    // position < 2^branch_len (branch_len <= 20, so the shift cannot overflow).
    if u64::from(r.position) >= 1u64 << r.branch.len() {
        return Err(CodecError::Range);
    }
    check_tx(network, &r.tx, true)?;
    let no_headers = r.headers.is_empty();
    if no_headers && r.start_height != 0 {
        return Err(CodecError::Inconsistent);
    }
    let consistent = match r.outcome {
        ProofOutcome::Included => !r.tx.is_empty() && r.block_height >= 1,
        ProofOutcome::Pending | ProofOutcome::Unknown => {
            no_headers
                && r.block_height == 0
                && r.branch.is_empty()
                && r.position == 0
                && r.tx.is_empty()
        }
        ProofOutcome::Conflict => {
            !r.tx.is_empty() && (r.block_height >= 1 || (r.branch.is_empty() && no_headers))
        }
    };
    if consistent {
        Ok(())
    } else {
        Err(CodecError::Inconsistent)
    }
}

impl Body {
    fn kind(&self) -> u8 {
        match self {
            Body::PayRequest(_) => 0x01,
            Body::PayOffer { .. } => 0x02,
            Body::PayAck { .. } => 0x03,
            Body::RelayRequest { .. } => 0x04,
            Body::RelayReport { .. } => 0x05,
            Body::ProofRequest { .. } => 0x06,
            Body::ProofReply(_) => 0x07,
            Body::Headers { .. } => 0x08,
        }
    }
}

fn put_tx(out: &mut Vec<u8>, tx: &[u8]) {
    // Callers checked tx.len() <= cap < 2^16.
    out.extend_from_slice(&(tx.len() as u16).to_be_bytes());
    out.extend_from_slice(tx);
}

impl Message {
    /// Encode. Refuses a message whose fields are out of range.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut out = Vec::new();
        out.push(VERSION);
        out.push(self.body.kind());
        out.push(self.network.byte());
        out.extend_from_slice(&self.id.to_be_bytes());
        match &self.body {
            Body::PayRequest(r) => {
                check_request(r)?;
                out.push(22);
                out.extend_from_slice(&r.script);
                out.extend_from_slice(&r.amount.to_be_bytes());
                out.extend_from_slice(&r.min_feerate.to_be_bytes());
                out.extend_from_slice(&r.expiry.to_be_bytes());
                out.push(r.label.len() as u8);
                out.extend_from_slice(r.label.as_bytes());
            }
            Body::PayOffer { tx, spent } => {
                check_tx(self.network, tx, false)?;
                check_spent(spent)?;
                put_tx(&mut out, tx);
                out.push(spent.len() as u8);
                for o in spent {
                    out.extend_from_slice(&o.value.to_be_bytes());
                    out.push(o.script_pubkey.len() as u8);
                    out.extend_from_slice(&o.script_pubkey);
                }
            }
            Body::RelayRequest { tx } => {
                check_tx(self.network, tx, false)?;
                put_tx(&mut out, tx);
            }
            Body::PayAck { outcome } => out.push(index_of(&AckOutcome::ALL, *outcome)),
            Body::RelayReport {
                txid,
                outcome,
                mempool_min_feerate,
                tip_height,
                tip_hash,
            } => {
                out.extend_from_slice(txid);
                out.push(index_of(&RelayOutcome::ALL, *outcome));
                out.extend_from_slice(&mempool_min_feerate.to_be_bytes());
                out.extend_from_slice(&tip_height.to_be_bytes());
                out.extend_from_slice(tip_hash);
            }
            Body::ProofRequest {
                target,
                best_height,
                best_hash,
            } => {
                let (tag, txid, vout) = match target {
                    ProofTarget::Txid(t) => (0x01, t, 0),
                    ProofTarget::Outpoint { txid, vout } => (0x02, txid, *vout),
                };
                out.push(tag);
                out.extend_from_slice(txid);
                out.extend_from_slice(&vout.to_be_bytes());
                out.extend_from_slice(&best_height.to_be_bytes());
                out.extend_from_slice(best_hash);
            }
            Body::ProofReply(r) => {
                check_reply(self.network, r)?;
                out.push(r.outcome.byte());
                out.push(r.headers.len() as u8);
                out.extend_from_slice(&r.start_height.to_be_bytes());
                for h in &r.headers {
                    out.extend_from_slice(h);
                }
                out.extend_from_slice(&r.block_height.to_be_bytes());
                out.push(r.branch.len() as u8);
                for b in &r.branch {
                    out.extend_from_slice(b);
                }
                out.extend_from_slice(&r.position.to_be_bytes());
                put_tx(&mut out, &r.tx);
            }
            Body::Headers {
                start_height,
                headers,
            } => {
                if headers.is_empty() || headers.len() > MAX_HEADERS {
                    return Err(CodecError::Range);
                }
                out.extend_from_slice(&start_height.to_be_bytes());
                out.push(headers.len() as u8);
                for h in headers {
                    out.extend_from_slice(h);
                }
            }
        }
        Ok(out)
    }

    /// Decode, strictly: the whole input is one message or an error.
    pub fn decode(bytes: &[u8]) -> Result<Message, CodecError> {
        let mut r = Reader { b: bytes };
        if r.u8()? != VERSION {
            return Err(CodecError::Version);
        }
        let kind = r.u8()?;
        if !(0x01..=0x08).contains(&kind) {
            return Err(CodecError::Kind);
        }
        let network = Network::from_byte(r.u8()?).ok_or(CodecError::Network)?;
        let id = r.u64()?;
        let body = match kind {
            0x01 => {
                if usize::from(r.u8()?) != 22 {
                    return Err(CodecError::Range);
                }
                let script: [u8; 22] = r.array()?;
                let amount = r.u64()?;
                let min_feerate = r.u32()?;
                let expiry = r.u32()?;
                let n = usize::from(r.u8()?);
                if n > MAX_LABEL {
                    return Err(CodecError::Range);
                }
                let label = core::str::from_utf8(r.take(n)?)
                    .map_err(|_| CodecError::Utf8)?
                    .into();
                let req = PayRequest {
                    script,
                    amount,
                    min_feerate,
                    expiry,
                    label,
                };
                check_request(&req)?;
                Body::PayRequest(req)
            }
            0x02 | 0x04 => {
                let tx = r.tx(network)?;
                if tx.is_empty() {
                    return Err(CodecError::Range);
                }
                if kind == 0x02 {
                    let n = usize::from(r.u8()?);
                    if n == 0 || n > MAX_SPENT {
                        return Err(CodecError::Range);
                    }
                    let mut spent = Vec::new();
                    for _ in 0..n {
                        let value = r.u64()?;
                        let len = usize::from(r.u8()?);
                        if value > MAX_MONEY || !matches!(len, 22 | 34) {
                            return Err(CodecError::Range);
                        }
                        spent.push(TxOut {
                            value,
                            script_pubkey: r.take(len)?.to_vec(),
                        });
                    }
                    Body::PayOffer { tx, spent }
                } else {
                    Body::RelayRequest { tx }
                }
            }
            0x03 => {
                let o = *AckOutcome::ALL
                    .get(usize::from(r.u8()?))
                    .ok_or(CodecError::Range)?;
                Body::PayAck { outcome: o }
            }
            0x05 => {
                let txid = r.array()?;
                let o = *RelayOutcome::ALL
                    .get(usize::from(r.u8()?))
                    .ok_or(CodecError::Range)?;
                Body::RelayReport {
                    txid,
                    outcome: o,
                    mempool_min_feerate: r.u32()?,
                    tip_height: r.u32()?,
                    tip_hash: r.array()?,
                }
            }
            0x06 => {
                let tag = r.u8()?;
                let txid = r.array()?;
                let vout = r.u32()?;
                let target = match (tag, vout) {
                    (0x01, 0) => ProofTarget::Txid(txid),
                    (0x02, vout) => ProofTarget::Outpoint { txid, vout },
                    _ => return Err(CodecError::Range),
                };
                Body::ProofRequest {
                    target,
                    best_height: r.u32()?,
                    best_hash: r.array()?,
                }
            }
            0x07 => {
                let outcome = ProofOutcome::from_byte(r.u8()?).ok_or(CodecError::Range)?;
                let h = usize::from(r.u8()?);
                if h > MAX_HEADERS {
                    return Err(CodecError::Range);
                }
                let start_height = r.u32()?;
                let mut headers = Vec::new();
                for _ in 0..h {
                    headers.push(r.array()?);
                }
                let block_height = r.u32()?;
                let b = usize::from(r.u8()?);
                if b > MAX_BRANCH {
                    return Err(CodecError::Range);
                }
                let mut branch = Vec::new();
                for _ in 0..b {
                    branch.push(r.array()?);
                }
                let position = r.u32()?;
                let tx = r.tx(network)?;
                let reply = ProofReply {
                    outcome,
                    start_height,
                    headers,
                    block_height,
                    branch,
                    position,
                    tx,
                };
                check_reply(network, &reply)?;
                Body::ProofReply(reply)
            }
            _ => {
                let start_height = r.u32()?;
                let n = usize::from(r.u8()?);
                if n == 0 || n > MAX_HEADERS {
                    return Err(CodecError::Range);
                }
                let mut headers = Vec::new();
                for _ in 0..n {
                    headers.push(r.array()?);
                }
                Body::Headers {
                    start_height,
                    headers,
                }
            }
        };
        if !r.b.is_empty() {
            return Err(CodecError::Trailing);
        }
        Ok(Message { network, id, body })
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.b.len() < n {
            return Err(CodecError::Truncated);
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A u16 length, checked against the network's cap before reading, then
    /// the bytes.
    fn tx(&mut self, network: Network) -> Result<Vec<u8>, CodecError> {
        let n = usize::from(self.u16()?);
        if n > network.tx_cap() {
            return Err(CodecError::Range);
        }
        Ok(self.take(n)?.to_vec())
    }
}
