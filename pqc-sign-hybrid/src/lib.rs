//! ECDSA P-384 half of the hybrid ML-DSA + ECDSA P-384 signatures (ADR-044).
//!
//! Kept in its own crate, outside the workspace, because `p384` 0.14 and the
//! `crypto-bigint` 0.7 it uses (the first line free of RUSTSEC-2026-0387)
//! require Rust 1.87. `pqc-scan` links it only with `--features hybrid-signing`,
//! so the default build keeps the workspace MSRV of 1.85.
//!
//! The ML-DSA half stays in `pqc-scan` (`fips204`); this crate only provides
//! the classical half. Composition (concatenation, AND verification) is done by
//! the caller, as ANSSI-PG-083 section 2.2 describes it.

#![forbid(unsafe_code)]

use getrandom::rand_core::TryRng as _;
use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::Digest as _;

// sha2 is re-exported by p384 through its digest dependency chain only with
// features; use p384's own re-export of the digest trait instead.

/// Size of a P-384 scalar, in bytes.
pub const SECRET_LEN: usize = 48;
/// Size of a compressed SEC1 P-384 public key, in bytes.
pub const PUBLIC_LEN: usize = 49;
/// Size of a fixed-width ECDSA P-384 signature (r || s), in bytes.
pub const SIGNATURE_LEN: usize = 96;

/// Domain separation prefix hashed before the message. The FIPS 204 context
/// string `pqc-scan/v1` has no ECDSA equivalent, so it is bound here.
const DOMAIN: &[u8] = b"pqc-scan/v1/ecdsa-p384";

/// An ECDSA P-384 private key.
pub struct EcdsaKey(SigningKey);

fn prehash(message: &[u8]) -> [u8; 48] {
    let mut hasher = sha2::Sha384::new();
    hasher.update(DOMAIN);
    hasher.update(
        u64::try_from(message.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(message);
    hasher.finalize().into()
}

impl EcdsaKey {
    /// Fresh key from the operating system's random source.
    ///
    /// # Errors
    ///
    /// Returns a message when the random source fails.
    pub fn generate() -> Result<Self, String> {
        // Draw scalars until one is in [1, n-1]; rejection is negligible.
        for _ in 0..128 {
            let mut bytes = [0u8; SECRET_LEN];
            getrandom::SysRng
                .try_fill_bytes(&mut bytes)
                .map_err(|e| format!("no randomness from the operating system: {e}"))?;
            if let Ok(key) = SigningKey::from_slice(&bytes) {
                bytes.fill(0);
                return Ok(Self(key));
            }
        }
        Err("ECDSA P-384 key generation failed".to_owned())
    }

    /// Key from its 48-byte scalar.
    ///
    /// # Errors
    ///
    /// Returns a message when the scalar is not a valid P-384 private key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        SigningKey::from_slice(bytes)
            .map(Self)
            .map_err(|_| "invalid ECDSA P-384 private scalar".to_owned())
    }

    /// The 48-byte scalar.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Compressed SEC1 public key.
    #[must_use]
    pub fn public_bytes(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec()
    }

    /// Deterministic (RFC 6979) ECDSA P-384 signature over the domain-separated
    /// SHA-384 digest of `message`.
    ///
    /// # Errors
    ///
    /// Returns a message when signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let signature: Signature = self
            .0
            .sign_prehash(&prehash(message))
            .map_err(|e| format!("ECDSA P-384 signing failed: {e}"))?;
        Ok(signature.to_bytes().to_vec())
    }
}

/// Verify a fixed-width ECDSA P-384 signature. False on any malformed input,
#[must_use]
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_sec1_bytes(public) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_prehash(&prehash(message), &signature).is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{verify, EcdsaKey};

    #[test]
    fn round_trip_and_tamper_detection() {
        let key = EcdsaKey::generate().unwrap();
        let again = EcdsaKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(again.public_bytes(), key.public_bytes());
        let signature = key.sign(b"manifest").unwrap();
        assert!(verify(&key.public_bytes(), b"manifest", &signature));
        assert!(!verify(&key.public_bytes(), b"manifesu", &signature));
        let other = EcdsaKey::generate().unwrap();
        assert!(!verify(&other.public_bytes(), b"manifest", &signature));
        assert!(!verify(
            &key.public_bytes(),
            b"manifest",
            signature.get(..90).unwrap_or(&[])
        ));
    }
}
