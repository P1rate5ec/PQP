use core::fmt;

/// Why the registry client refused. Every variant is a refusal: no lookup result
/// accompanies an error, and no variant carries key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The configuration is unusable (for example fewer than two confirming sources).
    InvalidConfig,
    /// Two checkpoints with the same count and different heads were seen: a split
    /// view. Active until [`crate::Client::forget_source`] drops a source it involves;
    /// until then the client refuses everything.
    Conflict,
    /// Fewer distinct sources than the configured minimum report the local checkpoint.
    NotConfirmed,
    /// A source reports more entries than the local log holds; sync, then retry.
    Stale,
    /// A log entry's index is not the next index of the local log.
    OutOfOrder,
    /// A log entry the contract would have refused (version 0, or a signature of 0
    /// or more than [`crate::MAX_SIGNATURE_BYTES`] bytes): the source serving it lies.
    MalformedEntry,
    /// A report is older than the log heads the client still holds, so it could not be
    /// checked for a split view. It confirms nothing.
    TooOld,
    /// A configured bound (sources, watched identities, kept entries) would be exceeded.
    CapacityExceeded,
    /// The identity public key frame is malformed.
    InvalidIdentityKey,
    /// The identity is not in the client's watch list, so its entries were not kept.
    NotWatched,
    /// Two valid entries for one version of this identity carry different bundle
    /// hashes. Producing them needs the identity's signing keys.
    IdentityConflict,
    /// No valid entry exists for this identity.
    NotRegistered,
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RegistryError::InvalidConfig => "invalid registry client configuration",
            RegistryError::Conflict => "checkpoint conflict (split view); refusing",
            RegistryError::NotConfirmed => "checkpoint not confirmed by enough sources",
            RegistryError::Stale => "a source is ahead of the local log",
            RegistryError::OutOfOrder => "log entry out of order",
            RegistryError::MalformedEntry => "log entry the contract would refuse",
            RegistryError::TooOld => "report older than the log heads held",
            RegistryError::CapacityExceeded => "configured capacity exceeded",
            RegistryError::InvalidIdentityKey => "malformed identity public key",
            RegistryError::NotWatched => "identity not watched by this client",
            RegistryError::IdentityConflict => "conflicting valid entries for identity",
            RegistryError::NotRegistered => "identity has no valid entry",
        })
    }
}

impl core::error::Error for RegistryError {}
