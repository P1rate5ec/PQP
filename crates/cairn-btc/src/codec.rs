//! The btc application messages (draft `docs/spec-drafts/v0.4/btc-app.md`
//! section 2): `version | kind | network | id | fields`, big-endian, strict.

use alloc::string::String;
use alloc::vec::Vec;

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
    PayOffer {
        tx: Vec<u8>,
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

impl Message {
    /// Encode. Refuses a message whose fields are out of range.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        Err(CodecError::Range)
    }

    /// Decode, strictly.
    pub fn decode(_bytes: &[u8]) -> Result<Message, CodecError> {
        Err(CodecError::Truncated)
    }
}
