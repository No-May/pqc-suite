//! Hybrid ML-DSA + ECDSA P-384 keys and signatures, file format v2 (ADR-044).
//!
//! Compiled only with `--features hybrid-signing` (Rust 1.87+). The hybrid
//! signature is the concatenation of an ML-DSA signature and an ECDSA P-384
//! signature over the same message, and it is valid if and only if both are
//! valid, the composition ANSSI-PG-083 v3.00 section 2.2 describes for
//! signatures: "Une signature du mécanisme hybride est obtenue par
//! concaténation d'une signature du mécanisme classique et d'une signature du
//! mécanisme post-quantique. On considère la signature hybride valide si, et
//! seulement si, la signature classique et la signature post-quantique sont
//! toutes les deux valides."
//!
//! To prevent stripping or mix-and-match, each half signs a message bound to
//! both public keys and to the combiner identifier:
//! M' = "pqc-scan-hybrid-v2" || alg || len(pk_pq) || pk_pq || pk_classical || M.

use crate::evidence::{hex, sha256_hex};
use crate::sign::{unhex, Algorithm, PrivateKey, PublicKey};

const PRIVATE_HEADER: &str = "pqc-scan-private-key v2";
const PUBLIC_HEADER: &str = "pqc-scan-public-key v2";
const SIGNATURE_HEADER: &str = "pqc-scan-signature v2";
const COMBINER: &str = "concat-and";

/// Hybrid parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HybridAlgorithm {
    /// ML-DSA-65 + ECDSA P-384.
    MlDsa65P384,
    /// ML-DSA-87 + ECDSA P-384.
    MlDsa87P384,
}

impl HybridAlgorithm {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "ml-dsa-65+ecdsa-p384" => Some(Self::MlDsa65P384),
            "ml-dsa-87+ecdsa-p384" => Some(Self::MlDsa87P384),
            _ => None,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65P384 => "ml-dsa-65+ecdsa-p384",
            Self::MlDsa87P384 => "ml-dsa-87+ecdsa-p384",
        }
    }

    const fn mldsa(self) -> Algorithm {
        match self {
            Self::MlDsa65P384 => Algorithm::MlDsa65,
            Self::MlDsa87P384 => Algorithm::MlDsa87,
        }
    }
}

/// A hybrid private key.
pub(crate) struct HybridPrivateKey {
    algorithm: HybridAlgorithm,
    mldsa: PrivateKey,
    ecdsa: pqc_sign_hybrid::EcdsaKey,
}

/// A hybrid public key.
pub(crate) struct HybridPublicKey {
    algorithm: HybridAlgorithm,
    mldsa: PublicKey,
    ecdsa: Vec<u8>,
}

impl HybridPublicKey {
    pub(crate) fn key_id(&self) -> String {
        let mut both = self.mldsa.bytes.clone();
        both.extend_from_slice(&self.ecdsa);
        sha256_hex(&both).chars().take(16).collect()
    }

    /// The bound message M'.
    fn bound(&self, message: &[u8]) -> Vec<u8> {
        let mut out = b"pqc-scan-hybrid-v2".to_vec();
        out.extend_from_slice(self.algorithm.as_str().as_bytes());
        out.extend_from_slice(
            &u32::try_from(self.mldsa.bytes.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.mldsa.bytes);
        out.extend_from_slice(&self.ecdsa);
        out.extend_from_slice(message);
        out
    }
}

fn field_lines<'a>(text: &'a str, header: &str) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    if lines.next() != Some(header) {
        return Err(format!("expected a file starting with \"{header}\""));
    }
    Ok(lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect())
}

fn get<'a>(fields: &[(&'a str, &'a str)], name: &str) -> Result<&'a str, String> {
    fields
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| *v)
        .ok_or_else(|| format!("missing field: {name}"))
}

fn algorithm_of(fields: &[(&str, &str)]) -> Result<HybridAlgorithm, String> {
    let value = get(fields, "algorithm")?;
    HybridAlgorithm::parse(value).ok_or_else(|| format!("unsupported hybrid algorithm: {value}"))
}

/// True when `text` is a v2 (hybrid) file.
pub(crate) fn is_v2(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .is_some_and(|l| l.ends_with(" v2"))
}

impl HybridPrivateKey {
    pub(crate) fn generate(algorithm: HybridAlgorithm) -> Result<Self, String> {
        Ok(Self {
            algorithm,
            mldsa: PrivateKey::generate(algorithm.mldsa())?,
            ecdsa: pqc_sign_hybrid::EcdsaKey::generate()?,
        })
    }

    pub(crate) fn public(&self) -> HybridPublicKey {
        HybridPublicKey {
            algorithm: self.algorithm,
            mldsa: self.mldsa.public(),
            ecdsa: self.ecdsa.public_bytes(),
        }
    }

    pub(crate) fn encode(&self) -> String {
        let mldsa = self.mldsa.encode();
        let seed = mldsa
            .lines()
            .find_map(|l| l.strip_prefix("seed: "))
            .unwrap_or_default()
            .to_owned();
        format!(
            "{PRIVATE_HEADER}\n# SECRET. Anyone holding this file can sign as you.\nalgorithm: {}\nkey-id: {}\nmldsa-seed: {}\necdsa-p384-scalar: {}\n",
            self.algorithm.as_str(),
            self.public().key_id(),
            seed,
            hex(&self.ecdsa.to_bytes())
        )
    }

    pub(crate) fn decode(text: &str) -> Result<Self, String> {
        let fields = field_lines(text, PRIVATE_HEADER)?;
        let algorithm = algorithm_of(&fields)?;
        // Reuse the v1 decoder for the ML-DSA seed, so both share its checks.
        let mldsa = PrivateKey::decode(&format!(
            "pqc-scan-private-key v1\nalgorithm: {}\nseed: {}\n",
            algorithm.mldsa().as_str(),
            get(&fields, "mldsa-seed")?
        ))?;
        let scalar = unhex(get(&fields, "ecdsa-p384-scalar")?)
            .ok_or("ecdsa-p384-scalar is not hexadecimal")?;
        let key = Self {
            algorithm,
            mldsa,
            ecdsa: pqc_sign_hybrid::EcdsaKey::from_bytes(&scalar)?,
        };
        if let Some((_, id)) = fields.iter().find(|(k, _)| *k == "key-id") {
            if *id != key.public().key_id() {
                return Err(
                    "key-id does not match the key material: the file is corrupted".to_owned(),
                );
            }
        }
        Ok(key)
    }

    /// Both halves over the bound message.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let bound = self.public().bound(message);
        Ok((self.mldsa.sign(&bound)?, self.ecdsa.sign(&bound)?))
    }
}

impl HybridPublicKey {
    pub(crate) fn encode(&self) -> String {
        format!(
            "{PUBLIC_HEADER}\nalgorithm: {}\nkey-id: {}\nmldsa-public-key: {}\necdsa-p384-public-key: {}\n",
            self.algorithm.as_str(),
            self.key_id(),
            hex(&self.mldsa.bytes),
            hex(&self.ecdsa)
        )
    }

    pub(crate) fn decode(text: &str) -> Result<Self, String> {
        let fields = field_lines(text, PUBLIC_HEADER)?;
        let algorithm = algorithm_of(&fields)?;
        let mldsa = PublicKey::decode(&format!(
            "pqc-scan-public-key v1\nalgorithm: {}\nkey-id: {}\npublic-key: {}\n",
            algorithm.mldsa().as_str(),
            {
                let bytes = unhex(get(&fields, "mldsa-public-key")?)
                    .ok_or("mldsa-public-key is not hexadecimal")?;
                sha256_hex(&bytes).chars().take(16).collect::<String>()
            },
            get(&fields, "mldsa-public-key")?
        ))?;
        let ecdsa = unhex(get(&fields, "ecdsa-p384-public-key")?)
            .ok_or("ecdsa-p384-public-key is not hexadecimal")?;
        if ecdsa.len() != pqc_sign_hybrid::PUBLIC_LEN {
            return Err("ecdsa-p384-public-key must be a 49-byte compressed point".to_owned());
        }
        let key = Self {
            algorithm,
            mldsa,
            ecdsa,
        };
        if get(&fields, "key-id")? != key.key_id() {
            return Err("key-id does not match the public keys".to_owned());
        }
        Ok(key)
    }

    /// AND verification: both halves must verify over the bound message.
    pub(crate) fn verify(&self, message: &[u8], mldsa_sig: &[u8], ecdsa_sig: &[u8]) -> bool {
        let bound = self.bound(message);
        let pq = self.mldsa.verify(&bound, mldsa_sig);
        let classical = pqc_sign_hybrid::verify(&self.ecdsa, &bound, ecdsa_sig);
        pq && classical
    }
}

/// Text of a hybrid detached signature.
pub(crate) fn encode_signature(
    public: &HybridPublicKey,
    message: &[u8],
    signatures: &(Vec<u8>, Vec<u8>),
) -> String {
    format!(
        "{SIGNATURE_HEADER}\nalgorithm: {}\nkey-id: {}\ncombiner: {COMBINER}\ncontext: {}\nsigned-sha256: {}\nmldsa-signature: {}\necdsa-p384-signature: {}\n",
        public.algorithm.as_str(),
        public.key_id(),
        String::from_utf8_lossy(crate::sign::CONTEXT),
        sha256_hex(message),
        hex(&signatures.0),
        hex(&signatures.1)
    )
}

/// Check a hybrid detached signature.
pub(crate) fn verify_signature(
    public: &HybridPublicKey,
    message: &[u8],
    text: &str,
) -> Result<(), String> {
    let fields = field_lines(text, SIGNATURE_HEADER)?;
    if algorithm_of(&fields)? != public.algorithm {
        return Err("signature made with another algorithm".to_owned());
    }
    if get(&fields, "key-id")? != public.key_id() {
        return Err("signature made with another key".to_owned());
    }
    if get(&fields, "combiner")? != COMBINER {
        return Err("unknown combiner".to_owned());
    }
    let pq = unhex(get(&fields, "mldsa-signature")?).ok_or("mldsa-signature is not hexadecimal")?;
    let classical = unhex(get(&fields, "ecdsa-p384-signature")?)
        .ok_or("ecdsa-p384-signature is not hexadecimal")?;
    if public.verify(message, &pq, &classical) {
        Ok(())
    } else {
        Err("INVALID hybrid signature (both halves must verify)".to_owned())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{HybridAlgorithm, HybridPrivateKey, HybridPublicKey};

    #[test]
    fn hybrid_round_trip_and_each_half_is_required() {
        for algorithm in [HybridAlgorithm::MlDsa65P384, HybridAlgorithm::MlDsa87P384] {
            let key = HybridPrivateKey::generate(algorithm).unwrap();
            let key = HybridPrivateKey::decode(&key.encode()).unwrap();
            let public = HybridPublicKey::decode(&key.public().encode()).unwrap();
            let (pq, classical) = key.sign(b"manifest").unwrap();
            let text =
                super::encode_signature(&public, b"manifest", &(pq.clone(), classical.clone()));
            assert!(super::verify_signature(&public, b"manifest", &text).is_ok());
            assert!(super::verify_signature(&public, b"manifesu", &text).is_err());

            // A broken classical half fails the whole signature.
            let mut bad = classical.clone();
            if let Some(last) = bad.last_mut() {
                *last ^= 1;
            }
            assert!(!public.verify(b"manifest", &pq, &bad));
            let mut bad_pq = pq.clone();
            if let Some(last) = bad_pq.last_mut() {
                *last ^= 1;
            }
            assert!(!public.verify(b"manifest", &bad_pq, &classical));

            // Stripping: halves made by another key pair do not transfer.
            let other = HybridPrivateKey::generate(algorithm).unwrap();
            let (other_pq, _) = other.sign(b"manifest").unwrap();
            assert!(!public.verify(b"manifest", &other_pq, &classical));
        }
    }
}
