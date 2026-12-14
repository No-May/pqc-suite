//! ML-DSA signatures for evidence bundles and release artefacts (ADR-041).
//!
//! FIPS 204 through the `fips204` crate, and SLH-DSA (FIPS 205, SHA2 parameter
//! sets) through `fips205` (ADR-043). Pure ML-DSA (not HashML-DSA), hedged
//! signing (FIPS 204 section 3.4, fresh randomness from the OS), with the
//! context string `pqc-scan/v1` so a signature made for this tool cannot be
//! replayed as a signature of the same bytes for another protocol.
//!
//! Key and signature files are line-oriented text, documented in
//! docs/SIGNING.md. The private key is the 32-byte FIPS 204 seed (xi), the
//! form RFC 9881 recommends for storage; the expanded key is recomputed.

use crate::evidence::{hex, sha256_hex};
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use rand_core::{OsRng, RngCore as _};

/// FIPS 204 context string bound into every signature.
pub(crate) const CONTEXT: &[u8] = b"pqc-scan/v1";

const PRIVATE_HEADER: &str = "pqc-scan-private-key v1";
const PUBLIC_HEADER: &str = "pqc-scan-public-key v1";
const SIGNATURE_HEADER: &str = "pqc-scan-signature v1";

/// Parameter sets offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algorithm {
    /// NIST security category 3. Default.
    MlDsa65,
    /// Category 5, the only ML-DSA parameter set CNSA 2.0 names.
    MlDsa87,
    /// SLH-DSA-SHA2-128s: category 1, smallest "s" signature (FIPS 205).
    SlhDsaSha2_128s,
    /// SLH-DSA-SHA2-192s: category 3, in the BSI-recommended 192/256 range.
    SlhDsaSha2_192s,
    /// SLH-DSA-SHA2-256s: category 5.
    SlhDsaSha2_256s,
}

impl Algorithm {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "ml-dsa-65" => Some(Self::MlDsa65),
            "ml-dsa-87" => Some(Self::MlDsa87),
            "slh-dsa-sha2-128s" => Some(Self::SlhDsaSha2_128s),
            "slh-dsa-sha2-192s" => Some(Self::SlhDsaSha2_192s),
            "slh-dsa-sha2-256s" => Some(Self::SlhDsaSha2_256s),
            _ => None,
        }
    }
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            Self::SlhDsaSha2_192s => "slh-dsa-sha2-192s",
            Self::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
        }
    }
}

/// A private key: parameter set and its secret material.
///
/// ML-DSA: the 32-byte FIPS 204 seed xi. SLH-DSA: SK.seed || SK.prf || PK.seed,
/// three n-byte values (n = 16, 24, 32), the three inputs of
/// SLH-DSA.KeyGen_internal, from which the stored private key
/// (SK.seed || SK.prf || PK.seed || PK.root) is recomputed.
pub(crate) struct PrivateKey {
    pub(crate) algorithm: Algorithm,
    secret: Vec<u8>,
}

/// Length of the secret material of `algorithm`, in bytes.
fn secret_len(algorithm: Algorithm) -> usize {
    match algorithm {
        Algorithm::MlDsa65 | Algorithm::MlDsa87 => 32,
        Algorithm::SlhDsaSha2_128s => 48,
        Algorithm::SlhDsaSha2_192s => 72,
        Algorithm::SlhDsaSha2_256s => 96,
    }
}

/// Run `$body` with `$m` bound to the `fips205` module of an SLH-DSA parameter
/// set, or evaluate `$fallback` for an ML-DSA one.
macro_rules! with_slh {
    ($algorithm:expr, $m:ident => $body:expr, $fallback:expr) => {
        match $algorithm {
            Algorithm::SlhDsaSha2_128s => {
                use fips205::slh_dsa_sha2_128s as $m;
                $body
            }
            Algorithm::SlhDsaSha2_192s => {
                use fips205::slh_dsa_sha2_192s as $m;
                $body
            }
            Algorithm::SlhDsaSha2_256s => {
                use fips205::slh_dsa_sha2_256s as $m;
                $body
            }
            Algorithm::MlDsa65 | Algorithm::MlDsa87 => $fallback,
        }
    };
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(slice) = bytes.get(..N) {
        out.copy_from_slice(slice);
    }
    out
}

/// Encoded public key (and private key) derived from SLH-DSA secret material.
fn slh_keys(algorithm: Algorithm, secret: &[u8]) -> (Vec<u8>, Vec<u8>) {
    with_slh!(
        algorithm,
        m => {
            let n = m::N;
            let (pk, sk) = m::KG::keygen_from_seed(
                &array::<{ m::N }>(secret.get(..n).unwrap_or_default()),
                &array::<{ m::N }>(secret.get(n..2 * n).unwrap_or_default()),
                &array::<{ m::N }>(secret.get(2 * n..3 * n).unwrap_or_default()),
            );
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        },
        (Vec::new(), Vec::new())
    )
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // Best effort: the seed is the whole secret.
        self.secret.fill(0);
        std::hint::black_box(&self.secret);
    }
}

/// A public key: parameter set and encoded key (FIPS 204 or FIPS 205).
pub(crate) struct PublicKey {
    pub(crate) algorithm: Algorithm,
    pub(crate) bytes: Vec<u8>,
}

impl PublicKey {
    /// First 16 hex digits of SHA-256 over the encoded key.
    pub(crate) fn key_id(&self) -> String {
        sha256_hex(&self.bytes).chars().take(16).collect()
    }
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let pair = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
    }
    Some(out)
}

fn fields(text: &str, header: &str) -> Result<Vec<(String, String)>, String> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    if lines.next() != Some(header) {
        return Err(format!("expected a file starting with \"{header}\""));
    }
    Ok(lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect())
}

fn field<'a>(fields: &'a [(String, String)], name: &str) -> Result<&'a str, String> {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| format!("missing field: {name}"))
}

fn algorithm_field(fields: &[(String, String)]) -> Result<Algorithm, String> {
    let value = field(fields, "algorithm")?;
    Algorithm::parse(value).ok_or_else(|| format!("unsupported algorithm: {value}"))
}

/// Derive the public key from a seed (FIPS 204 ML-DSA.KeyGen_internal).
fn public_from_seed(algorithm: Algorithm, seed: &[u8; 32]) -> Vec<u8> {
    match algorithm {
        Algorithm::MlDsa65 => fips204::ml_dsa_65::KG::keygen_from_seed(seed)
            .0
            .into_bytes()
            .to_vec(),
        Algorithm::MlDsa87 => fips204::ml_dsa_87::KG::keygen_from_seed(seed)
            .0
            .into_bytes()
            .to_vec(),
        // SLH-DSA is handled by slh_keys before this point.
        _ => Vec::new(),
    }
}

impl PrivateKey {
    /// Fresh key from the operating system's random source.
    pub(crate) fn generate(algorithm: Algorithm) -> Result<Self, String> {
        let mut secret = vec![0u8; secret_len(algorithm)];
        OsRng
            .try_fill_bytes(&mut secret)
            .map_err(|e| format!("no randomness from the operating system: {e}"))?;
        Ok(Self { algorithm, secret })
    }

    pub(crate) fn public(&self) -> PublicKey {
        PublicKey {
            algorithm: self.algorithm,
            bytes: self.public_bytes(),
        }
    }

    fn public_bytes(&self) -> Vec<u8> {
        match self.algorithm {
            Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                public_from_seed(self.algorithm, &array::<32>(&self.secret))
            }
            _ => slh_keys(self.algorithm, &self.secret).0,
        }
    }

    pub(crate) fn encode(&self) -> String {
        format!(
            "{PRIVATE_HEADER}\n# SECRET. Anyone holding this file can sign as you.\nalgorithm: {}\nkey-id: {}\nseed: {}\n",
            self.algorithm.as_str(),
            self.public().key_id(),
            hex(&self.secret)
        )
    }

    pub(crate) fn decode(text: &str) -> Result<Self, String> {
        let fields = fields(text, PRIVATE_HEADER)?;
        let algorithm = algorithm_field(&fields)?;
        let raw = unhex(field(&fields, "seed")?).ok_or("seed is not hexadecimal")?;
        let expected = secret_len(algorithm);
        if raw.len() != expected {
            return Err(format!(
                "seed must be {expected} bytes for {}",
                algorithm.as_str()
            ));
        }
        let key = Self {
            algorithm,
            secret: raw,
        };
        if let Ok(id) = field(&fields, "key-id") {
            if id != key.public().key_id() {
                return Err("key-id does not match the seed: the file is corrupted".to_owned());
            }
        }
        Ok(key)
    }

    /// Hedged ML-DSA signature of `message` with [`CONTEXT`].
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        if !matches!(self.algorithm, Algorithm::MlDsa65 | Algorithm::MlDsa87) {
            let secret = &self.secret;
            return with_slh!(
                self.algorithm,
                m => {
                    let n = m::N;
                    let sk = m::KG::keygen_from_seed(
                        &array::<{ m::N }>(secret.get(..n).unwrap_or_default()),
                        &array::<{ m::N }>(secret.get(n..2 * n).unwrap_or_default()),
                        &array::<{ m::N }>(secret.get(2 * n..3 * n).unwrap_or_default()),
                    )
                    .1;
                    // hedged = true: fresh randomness, as for ML-DSA.
                    sk.try_sign(message, CONTEXT, true)
                        .map(|s| s.to_vec())
                        .map_err(|e| format!("signing failed: {e}"))
                },
                Err("not an SLH-DSA parameter set".to_owned())
            );
        }
        let seed = array::<32>(&self.secret);
        let signature = match self.algorithm {
            Algorithm::MlDsa65 => fips204::ml_dsa_65::KG::keygen_from_seed(&seed)
                .1
                .try_sign(message, CONTEXT)
                .map(|s| s.to_vec()),
            Algorithm::MlDsa87 => fips204::ml_dsa_87::KG::keygen_from_seed(&seed)
                .1
                .try_sign(message, CONTEXT)
                .map(|s| s.to_vec()),
            // SLH-DSA returned above.
            _ => Err("not an ML-DSA parameter set"),
        };
        signature.map_err(|e| format!("signing failed: {e}"))
    }
}

impl PublicKey {
    pub(crate) fn encode(&self) -> String {
        format!(
            "{PUBLIC_HEADER}\nalgorithm: {}\nkey-id: {}\npublic-key: {}\n",
            self.algorithm.as_str(),
            self.key_id(),
            hex(&self.bytes)
        )
    }

    pub(crate) fn decode(text: &str) -> Result<Self, String> {
        let fields = fields(text, PUBLIC_HEADER)?;
        let algorithm = algorithm_field(&fields)?;
        let bytes = unhex(field(&fields, "public-key")?).ok_or("public-key is not hexadecimal")?;
        let key = Self { algorithm, bytes };
        key.check_length()?;
        if field(&fields, "key-id")? != key.key_id() {
            return Err("key-id does not match the public key".to_owned());
        }
        Ok(key)
    }

    fn check_length(&self) -> Result<(), String> {
        let expected = match self.algorithm {
            Algorithm::MlDsa65 => fips204::ml_dsa_65::PK_LEN,
            Algorithm::MlDsa87 => fips204::ml_dsa_87::PK_LEN,
            Algorithm::SlhDsaSha2_128s => fips205::slh_dsa_sha2_128s::PK_LEN,
            Algorithm::SlhDsaSha2_192s => fips205::slh_dsa_sha2_192s::PK_LEN,
            Algorithm::SlhDsaSha2_256s => fips205::slh_dsa_sha2_256s::PK_LEN,
        };
        if self.bytes.len() == expected {
            Ok(())
        } else {
            Err(format!(
                "public key must be {expected} bytes for {}",
                self.algorithm.as_str()
            ))
        }
    }

    /// ML-DSA.Verify or SLH-DSA.Verify with [`CONTEXT`]. False on any
    /// malformed input.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if !matches!(self.algorithm, Algorithm::MlDsa65 | Algorithm::MlDsa87) {
            let bytes = &self.bytes;
            return with_slh!(
                self.algorithm,
                m => {
                    let (Ok(pk), Ok(sig)) = (
                        <[u8; m::PK_LEN]>::try_from(bytes.as_slice()),
                        <[u8; m::SIG_LEN]>::try_from(signature),
                    ) else {
                        return false;
                    };
                    m::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(message, &sig, CONTEXT))
                },
                false
            );
        }
        match self.algorithm {
            Algorithm::MlDsa65 => {
                use fips204::ml_dsa_65::{PublicKey, PK_LEN, SIG_LEN};
                let (Ok(pk), Ok(sig)) = (
                    <[u8; PK_LEN]>::try_from(self.bytes.as_slice()),
                    <[u8; SIG_LEN]>::try_from(signature),
                ) else {
                    return false;
                };
                PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(message, &sig, CONTEXT))
            }
            Algorithm::MlDsa87 => {
                use fips204::ml_dsa_87::{PublicKey, PK_LEN, SIG_LEN};
                let (Ok(pk), Ok(sig)) = (
                    <[u8; PK_LEN]>::try_from(self.bytes.as_slice()),
                    <[u8; SIG_LEN]>::try_from(signature),
                ) else {
                    return false;
                };
                PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(message, &sig, CONTEXT))
            }
            // SLH-DSA returned above.
            _ => false,
        }
    }
}

/// Text of a detached signature file.
pub(crate) fn encode_signature(public: &PublicKey, message: &[u8], signature: &[u8]) -> String {
    format!(
        "{SIGNATURE_HEADER}\nalgorithm: {}\nkey-id: {}\ncontext: {}\nsigned-sha256: {}\nsignature: {}\n",
        public.algorithm.as_str(),
        public.key_id(),
        String::from_utf8_lossy(CONTEXT),
        sha256_hex(message),
        hex(signature)
    )
}

/// Check a detached signature file against `message`.
pub(crate) fn verify_signature(
    public: &PublicKey,
    message: &[u8],
    text: &str,
) -> Result<(), String> {
    let fields = fields(text, SIGNATURE_HEADER)?;
    if algorithm_field(&fields)? != public.algorithm {
        return Err("signature made with another parameter set".to_owned());
    }
    if field(&fields, "key-id")? != public.key_id() {
        return Err("signature made with another key".to_owned());
    }
    if field(&fields, "context")?.as_bytes() != CONTEXT {
        return Err("signature made for another context".to_owned());
    }
    let signature = unhex(field(&fields, "signature")?).ok_or("signature is not hexadecimal")?;
    if public.verify(message, &signature) {
        Ok(())
    } else {
        Err("INVALID signature".to_owned())
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::{Algorithm, PrivateKey, PublicKey};
    use crate::evidence::sha256_hex;
    use fips204::traits::{KeyGen as _, SerDes as _};

    /// NIST ACVP keyGen vectors: the implementation maps each seed to the
    /// exact public and private key FIPS 204 specifies.
    #[test]
    fn acvp_keygen_vectors_match() {
        let table = include_str!("../../../tests/vectors/acvp-ml-dsa-keygen.tsv");
        let mut checked = 0;
        for line in table
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let cols: Vec<&str> = line.split('\t').collect();
            let seed: [u8; 32] = super::unhex(cols[3]).unwrap().try_into().unwrap();
            let (pk, sk) = match cols[0] {
                "ML-DSA-65" => {
                    let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&seed);
                    (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
                }
                "ML-DSA-87" => {
                    let (pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&seed);
                    (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
                }
                other => panic!("unexpected parameter set {other}"),
            };
            assert_eq!(sha256_hex(&pk), cols[4], "pk, tcId {}", cols[2]);
            assert_eq!(sha256_hex(&sk), cols[5], "sk, tcId {}", cols[2]);
            checked += 1;
        }
        assert_eq!(checked, 10);
    }

    #[test]
    fn sign_verify_round_trip_and_tamper_detection() {
        for algorithm in [
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
            Algorithm::SlhDsaSha2_128s,
            Algorithm::SlhDsaSha2_192s,
            Algorithm::SlhDsaSha2_256s,
        ] {
            let key = PrivateKey::generate(algorithm).unwrap();
            let reread = PrivateKey::decode(&key.encode()).unwrap();
            let public = PublicKey::decode(&reread.public().encode()).unwrap();
            let message = b"manifest bytes";
            let signature = reread.sign(message).unwrap();
            let text = super::encode_signature(&public, message, &signature);
            assert!(super::verify_signature(&public, message, &text).is_ok());
            assert!(super::verify_signature(&public, b"manifest bytez", &text).is_err());
            let other = PrivateKey::generate(algorithm).unwrap().public();
            assert!(super::verify_signature(&other, message, &text).is_err());
        }
    }

    #[test]
    fn a_corrupted_key_file_is_refused() {
        let key = PrivateKey::generate(Algorithm::MlDsa65).unwrap();
        let text = key.encode().replace("ml-dsa-65", "ml-dsa-87");
        assert!(PrivateKey::decode(&text).is_err());
    }

    /// NIST ACVP SLH-DSA keyGen vectors: each triple of seeds maps to the
    /// exact public and private key FIPS 205 specifies, through the key file
    /// decoder of this tool.
    #[test]
    fn acvp_slh_dsa_keygen_vectors_match() {
        let table = include_str!("../../../tests/vectors/acvp-slh-dsa-keygen.tsv");
        let mut checked = 0;
        for line in table
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let cols: Vec<&str> = line.split('\t').collect();
            let algorithm = Algorithm::parse(&cols[0].to_lowercase()).unwrap();
            let mut secret = super::unhex(cols[3]).unwrap();
            secret.extend(super::unhex(cols[4]).unwrap());
            secret.extend(super::unhex(cols[5]).unwrap());
            let key = PrivateKey { algorithm, secret };
            let reread = PrivateKey::decode(&key.encode()).unwrap();
            let (pk, sk) = super::slh_keys(algorithm, &reread.secret);
            assert_eq!(sha256_hex(&pk), cols[6], "pk, tcId {}", cols[2]);
            assert_eq!(sha256_hex(&sk), cols[7], "sk, tcId {}", cols[2]);
            assert_eq!(sha256_hex(&reread.public().bytes), cols[6]);
            checked += 1;
        }
        assert_eq!(checked, 12);
    }
}
