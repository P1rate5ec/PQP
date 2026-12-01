//! RED skeleton: the API of the pairing app, every call refused. Filled in by the next commit.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppError {
    Rng,
    WeakPassphrase,
    Malformed,
    Unlock,
    KeyReport,
    Expiry,
    Sign,
    SelfCheck,
    UnknownNode,
}

pub trait RandomSource {
    /// # Errors
    /// When the source fails.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), AppError>;
}

pub mod vault {
    use super::{AppError, RandomSource};
    pub const KDF_PLACEHOLDER: u8 = 0;
    pub const KDF_IS_MEMORY_HARD: bool = true;
    pub const SEALED_HEADER_LEN: usize = 0;
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct NodeRecord {
        pub fingerprint: [u8; 32],
        pub issued_at: u64,
        pub not_after: u64,
    }
    pub struct Vault;
    impl zeroize::ZeroizeOnDrop for Vault {}
    impl Vault {
        pub fn create(_: &mut impl RandomSource) -> Result<Vault, AppError> {
            Err(AppError::Rng)
        }
        pub fn open(_: &[u8], _: &[u8]) -> Result<Vault, AppError> {
            Err(AppError::Unlock)
        }
        pub fn seal(&self, _: &[u8], _: &mut impl RandomSource) -> Result<Vec<u8>, AppError> {
            Err(AppError::Unlock)
        }
        pub fn identity_public_key(&self) -> &[u8] {
            &[]
        }
        pub fn fingerprint(&self) -> [u8; 32] {
            [0; 32]
        }
        pub fn nodes(&self) -> &[NodeRecord] {
            &[]
        }
        pub fn on_key_report(
            &mut self,
            _: &[u8],
            _: u64,
            _: u64,
            _: &mut impl RandomSource,
        ) -> Result<Vec<u8>, AppError> {
            Err(AppError::KeyReport)
        }
        pub fn revocation_frame(&self, _: &[u8; 32]) -> Result<Vec<u8>, AppError> {
            Err(AppError::UnknownNode)
        }
    }
}

pub mod optical {
    use super::{AppError, RandomSource};
    pub const QR_LEN: usize = 0;
    pub const CODE_SYMBOLS: usize = 0;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum OpticalError {
        Length,
        Version,
        Purpose,
        ZeroSecret,
        Character,
        Padding,
        Checksum,
    }
    pub struct OpticalSecret;
    impl zeroize::ZeroizeOnDrop for OpticalSecret {}
    impl OpticalSecret {
        pub fn generate(_: &mut impl RandomSource) -> Result<Self, AppError> {
            Err(AppError::Rng)
        }
        pub fn from_qr_bytes(_: &[u8]) -> Result<Self, OpticalError> {
            Err(OpticalError::Length)
        }
        pub fn from_code(_: &str) -> Result<Self, OpticalError> {
            Err(OpticalError::Length)
        }
        pub fn to_qr_bytes(&self) -> Vec<u8> {
            Vec::new()
        }
        pub fn to_code(&self) -> String {
            String::new()
        }
    }
}

pub mod phone {
    use super::{AppError, OpticalSecret, RandomSource};
    pub fn pair_start(_: OpticalSecret, _: &mut impl RandomSource) -> Result<Vec<u8>, AppError> {
        Err(AppError::Rng)
    }
    pub fn peer_verdict(_: &[u8], _: u64, _: bool) -> Vec<u8> {
        Vec::new()
    }
}

pub use optical::{OpticalError, OpticalSecret};
pub use vault::{NodeRecord, Vault};
