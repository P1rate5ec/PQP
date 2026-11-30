//! One macro that stamps out the ML-KEM wrapper for a parameter set, so the
//! 768 and 1024 modules cannot drift apart.

macro_rules! define_mlkem {
    ($set:ident, $params:ident, $label:literal) => {
        use crate::{Entropy, PrimError, SecretBytes};
        use ml_kem::{
            array::typenum::Unsigned, kem::Kem, Decapsulate, KeyExport, KeySizeUser, TryKeyInit,
        };
        use zeroize::Zeroize;

        type Params = ml_kem::$set::$params;
        type Dk = ml_kem::$set::DecapsulationKey;
        type Ek = ml_kem::$set::EncapsulationKey;

        /// Encapsulation (public) key length in bytes, from the ml-kem crate's
        /// type-level size for this parameter set.
        pub const PK_LEN: usize = <<Ek as KeySizeUser>::KeySize as Unsigned>::USIZE;
        /// Ciphertext length in bytes, from the ml-kem crate's type-level size.
        pub const CT_LEN: usize = <<Params as Kem>::CiphertextSize as Unsigned>::USIZE;
        /// Shared secret length in bytes.
        pub const SS_LEN: usize = <<Params as Kem>::SharedKeySize as Unsigned>::USIZE;

        /// Seed length FIPS 203 draws for key generation: `d || z`, from the
        /// ml-kem crate's `Seed` type.
        pub const KEYGEN_SEED_LEN: usize = core::mem::size_of::<ml_kem::Seed>();
        /// Randomness length FIPS 203 draws for encapsulation: `m`, from the
        /// ml-kem crate's `B32` type.
        pub const ENCAPS_SEED_LEN: usize = core::mem::size_of::<ml_kem::B32>();

        /// A decapsulation (secret) key. The underlying key wipes itself on drop.
        pub struct DecapsKey(Dk);

        impl core::fmt::Debug for DecapsKey {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("DecapsKey(..)")
            }
        }

        impl DecapsKey {
            /// Loads a decapsulation key from the expanded FIPS 203 encoding
            /// (the form NIST's ACVP vectors use). Key generation here stores a
            /// seed instead; this exists for interoperability and for the
            /// decapsulation known-answer tests.
            ///
            /// # Errors
            /// [`PrimError::InvalidLength`] when `bytes` is not the expanded key
            /// length; [`PrimError::InvalidSecretKey`] when the embedded
            /// encapsulation key or its hash fails the FIPS 203 checks.
            #[doc(hidden)]
            #[allow(deprecated)]
            pub fn from_expanded_bytes(bytes: &[u8]) -> Result<Self, PrimError> {
                let expanded = ml_kem::$set::ExpandedDecapsulationKey::try_from(bytes)
                    .map_err(|_| PrimError::InvalidLength)?;
                Dk::from_expanded(&expanded)
                    .map(DecapsKey)
                    .map_err(|_| PrimError::InvalidSecretKey)
            }
        }

        #[doc = concat!("Generates an ", $label, " key pair from the seed `d || z`, without drawing any randomness.")]
        ///
        /// # Errors
        /// None today; the `Result` keeps the interface the same as the other
        /// key generators.
        pub fn keygen_derand(
            seed: &SecretBytes<KEYGEN_SEED_LEN>,
        ) -> Result<(DecapsKey, [u8; PK_LEN]), PrimError> {
            let dk = Dk::from_seed((*seed.expose()).into());
            let pk: [u8; PK_LEN] = dk.encapsulation_key().to_bytes().into();
            Ok((DecapsKey(dk), pk))
        }

        #[doc = concat!("Generates an ", $label, " key pair from 64 bytes drawn from `e` (`d || z`).")]
        ///
        /// # Errors
        /// [`PrimError::Entropy`] when `e` fails.
        pub fn keygen(e: &mut impl Entropy) -> Result<(DecapsKey, [u8; PK_LEN]), PrimError> {
            let mut raw = [0u8; KEYGEN_SEED_LEN];
            if let Err(err) = e.fill(&mut raw) {
                raw.zeroize();
                return Err(err);
            }
            let seed = SecretBytes::new(raw);
            raw.zeroize();
            keygen_derand(&seed)
        }

        /// Encapsulates to `pk` with the 32 bytes `m` and no other randomness.
        ///
        /// # Errors
        /// [`PrimError::InvalidPublicKey`] when `pk` fails the FIPS 203
        /// encapsulation key check (a coefficient is out of range).
        pub fn encaps_derand(
            pk: &[u8; PK_LEN],
            m: &SecretBytes<ENCAPS_SEED_LEN>,
        ) -> Result<([u8; CT_LEN], SecretBytes<32>), PrimError> {
            let ek = check_pk(pk)?;
            Ok(encaps_to(&ek, m))
        }

        /// The FIPS 203 §7.2 encapsulation-key check alone: the type check is
        /// the array length, the modulus check is the one `encaps` runs. No
        /// encapsulation, no entropy.
        ///
        /// # Errors
        /// [`PrimError::InvalidPublicKey`] when a coefficient is out of range.
        pub fn check_ek(pk: &[u8; PK_LEN]) -> Result<(), PrimError> {
            check_pk(pk).map(|_| ())
        }

        /// The FIPS 203 encapsulation-key check, done before any entropy is drawn.
        fn check_pk(pk: &[u8; PK_LEN]) -> Result<Ek, PrimError> {
            <Ek as TryKeyInit>::new(&(*pk).into()).map_err(|_| PrimError::InvalidPublicKey)
        }

        fn encaps_to(ek: &Ek, m: &SecretBytes<ENCAPS_SEED_LEN>) -> ([u8; CT_LEN], SecretBytes<32>) {
            let (ct, mut ss) = ek.encapsulate_deterministic(&(*m.expose()).into());
            let secret = SecretBytes::new(ss.into());
            ss.zeroize();
            (ct.into(), secret)
        }

        /// Encapsulates a fresh shared secret to `pk`, drawing 32 bytes from `e`.
        ///
        /// # Errors
        /// [`PrimError::InvalidPublicKey`] when `pk` fails the FIPS 203
        /// encapsulation key check (a coefficient is out of range);
        /// [`PrimError::Entropy`] when `e` fails.
        pub fn encaps(
            pk: &[u8; PK_LEN],
            e: &mut impl Entropy,
        ) -> Result<([u8; CT_LEN], SecretBytes<32>), PrimError> {
            let ek = check_pk(pk)?;
            let mut raw = [0u8; ENCAPS_SEED_LEN];
            if let Err(err) = e.fill(&mut raw) {
                raw.zeroize();
                return Err(err);
            }
            let m = SecretBytes::new(raw);
            raw.zeroize();
            Ok(encaps_to(&ek, &m))
        }

        /// Decapsulates `ct`. A modified ciphertext yields a different secret,
        /// not an error (FIPS 203 implicit rejection).
        #[must_use]
        pub fn decaps(sk: &DecapsKey, ct: &[u8; CT_LEN]) -> SecretBytes<32> {
            let mut ss = sk.0.decapsulate(&(*ct).into());
            let secret = SecretBytes::new(ss.into());
            ss.zeroize();
            secret
        }
    };
}

pub(crate) use define_mlkem;
