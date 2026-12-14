//! Terraform: key material declared in infrastructure code.
//!
//! Reads `.tf` files and reports the key specifications a resource states
//! literally. Two resource types are covered, each against its provider's
//! documentation (read 2026-12-14):
//!
//! - `aws_kms_key` (hashicorp/aws): `customer_master_key_spec` or `key_spec`,
//!   valid values `RSA_2048`, `RSA_3072`, `RSA_4096`, `ECC_NIST_P256`,
//!   `ECC_NIST_P384`, `ECC_NIST_P521`, `ECC_SECG_P256K1`, `ML_DSA_44/65/87`,
//!   `ECC_NIST_EDWARDS25519`, plus symmetric, HMAC and SM2 specs this registry
//!   has no row for; and `key_usage`, which decides between signature, key
//!   agreement and encryption.
//! - `tls_private_key` (hashicorp/tls): `algorithm` (`RSA`, `ECDSA`,
//!   `ED25519`), `rsa_bits`, `ecdsa_curve` (`P224` ... `P521`).
//!
//! Only literal values count. An attribute set from a variable or an
//! interpolation is not a value this file states, and an attribute left to its
//! provider default is not written either: neither produces a size. ADR-037.

use crate::rating::{provisional_rating, sanitise};
use crate::walk::collect_files;
use pqc_core::algorithm::AlgorithmRegistry;
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, FindingId, KeyStrength, Location, Remediation};
use pqc_rules::StaticRegistry;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

/// Extensions this detector claims.
pub(crate) const EXTENSIONS: &[&str] = &["tf"];

const ID_PREFIX: &str = "TF";

/// One top-level `resource` block with its literal attributes.
#[derive(Debug, Default)]
struct Block {
    kind: String,
    line: usize,
    attributes: BTreeMap<String, String>,
}

/// Strip a line comment, ignoring comment markers inside a string.
fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut previous = ' ';
    for (index, character) in line.char_indices() {
        match character {
            '"' if previous != '\\' => in_string = !in_string,
            '#' if !in_string => return line.get(..index).unwrap_or(line),
            '/' if !in_string && previous == '/' => {
                return line.get(..index.saturating_sub(1)).unwrap_or(line)
            }
            _ => {}
        }
        previous = character;
    }
    line
}

/// A literal value: a plain quoted string without interpolation, or a number.
fn literal(value: &str) -> Option<String> {
    let value = value.trim();
    if let Some(inner) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        if inner.contains("${") || inner.contains('"') {
            return None;
        }
        return Some(inner.to_owned());
    }
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(value.to_owned());
    }
    None
}

/// Top-level resource blocks of a file. Nested blocks are skipped: none of
/// the attributes read here lives in one.
fn blocks(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut depth: usize = 0;
    let mut current: Option<Block> = None;
    for (number, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if depth == 0 {
            if let Some(rest) = line.strip_prefix("resource ") {
                let kind = rest.split('"').nth(1).unwrap_or_default().to_owned();
                current = Some(Block {
                    kind,
                    line: number,
                    attributes: BTreeMap::new(),
                });
            }
        } else if depth == 1 {
            if let (Some(block), Some((key, value))) = (current.as_mut(), line.split_once('=')) {
                if let Some(value) = literal(value) {
                    block.attributes.insert(key.trim().to_owned(), value);
                }
            }
        }
        let mut in_string = false;
        let mut previous = ' ';
        for character in line.chars() {
            match character {
                '"' if previous != '\\' => in_string = !in_string,
                '{' if !in_string => depth += 1,
                '}' if !in_string => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        out.extend(current.take());
                    }
                }
                _ => {}
            }
            previous = character;
        }
    }
    out
}

fn bits(value: u32) -> KeyStrength {
    NonZeroU32::new(value).map_or(KeyStrength::Unknown, KeyStrength::Bits)
}

fn curve(name: &str, size: u32) -> KeyStrength {
    NonZeroU32::new(size).map_or(KeyStrength::Unknown, |bits| KeyStrength::NamedCurve {
        name: name.to_owned(),
        bits,
    })
}

/// Registry row, strength and caveat a block states, if any.
fn observe(block: &Block) -> Option<(&'static str, KeyStrength, Option<&'static str>)> {
    let attribute = |key: &str| block.attributes.get(key).map(String::as_str);
    match block.kind.as_str() {
        "aws_kms_key" => {
            let spec = attribute("key_spec").or_else(|| attribute("customer_master_key_spec"))?;
            let usage = attribute("key_usage");
            let rsa = |size: u32| match usage {
                Some("SIGN_VERIFY") => Some(("RSA-SIGNATURE", bits(size), None)),
                Some("ENCRYPT_DECRYPT") => Some(("RSA-KEY-TRANSPORT", bits(size), None)),
                // No literal usage: the provider default (ENCRYPT_DECRYPT) is
                // not written in the file, so the row is not chosen.
                _ => None,
            };
            let ecc = |name: &str, size: u32| match usage {
                Some("SIGN_VERIFY") => Some(("ECDSA", curve(name, size), None)),
                Some("KEY_AGREEMENT") => Some(("ECDH", curve(name, size), None)),
                _ => None,
            };
            match spec {
                "RSA_2048" => rsa(2048),
                "RSA_3072" => rsa(3072),
                "RSA_4096" => rsa(4096),
                "ECC_NIST_P256" => ecc("P-256", 256),
                "ECC_NIST_P384" => ecc("P-384", 384),
                "ECC_NIST_P521" => ecc("P-521", 521),
                "ECC_SECG_P256K1" => ecc("secp256k1", 256),
                "ECC_NIST_EDWARDS25519" => Some(("ED25519", KeyStrength::Unknown, None)),
                "ML_DSA_44" => Some(("ML-DSA-44", KeyStrength::Unknown, None)),
                "ML_DSA_65" => Some(("ML-DSA-65", KeyStrength::Unknown, None)),
                "ML_DSA_87" => Some(("ML-DSA-87", KeyStrength::Unknown, None)),
                _ => None,
            }
        }
        "tls_private_key" => match attribute("algorithm")? {
            "RSA" => Some((
                "RSA-SIGNATURE",
                attribute("rsa_bits")
                    .and_then(|value| value.parse::<u32>().ok())
                    .map_or(KeyStrength::Unknown, bits),
                Some("tls_private_key does not state whether the key signs or transports keys"),
            )),
            "ECDSA" => Some((
                "ECDSA",
                match attribute("ecdsa_curve") {
                    Some("P224") => curve("P-224", 224),
                    Some("P256") => curve("P-256", 256),
                    Some("P384") => curve("P-384", 384),
                    Some("P521") => curve("P-521", 521),
                    _ => KeyStrength::Unknown,
                },
                None,
            )),
            "ED25519" => Some(("ED25519", KeyStrength::Unknown, None)),
            _ => None,
        },
        _ => None,
    }
}

/// Key specifications in Terraform files.
pub struct TerraformDetector {
    registry: StaticRegistry,
}

impl TerraformDetector {
    /// A detector over the compiled-in registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: StaticRegistry::new(),
        }
    }
}

impl Default for TerraformDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoDetector for TerraformDetector {
    fn kind(&self) -> DetectorKind {
        DetectorKind::Configuration
    }

    fn supports(&self, target: &Path) -> bool {
        target
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("tf"))
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, CoreError> {
        let files = collect_files(request, EXTENSIONS)?;
        let mut findings = Vec::new();
        for (index, path) in files.iter().enumerate() {
            if !crate::within_size_limit(path) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            let display = if request.anonymize {
                PathBuf::from(format!("file-{ID_PREFIX}-{index:04}"))
            } else {
                path.clone()
            };
            for block in blocks(&text) {
                let Some((id, strength, caveat)) = observe(&block) else {
                    continue;
                };
                let Some(algorithm) = self.registry.resolve(id) else {
                    continue;
                };
                let (severity, score) = provisional_rating(algorithm, &strength);
                let line = u32::try_from(block.line + 1).ok().and_then(NonZeroU32::new);
                findings.push(Finding {
                    id: FindingId::new(format!(
                        "{ID_PREFIX}-{}-{}-{}",
                        algorithm.id,
                        sanitise(&display.display().to_string()),
                        block.line + 1
                    )),
                    detector: DetectorKind::Configuration,
                    algorithm: algorithm.id.clone(),
                    strength,
                    location: Location {
                        path: display.clone(),
                        line,
                        column: None,
                    },
                    severity,
                    score,
                    evidence: if request.anonymize {
                        None
                    } else {
                        Some(format!("resource \"{}\"", block.kind))
                    },
                    remediation: algorithm
                        .replacement
                        .as_ref()
                        .map(|replacement| Remediation {
                            target: replacement.target.clone(),
                            command: None,
                            caveat: caveat.map(str::to_owned),
                        }),
                });
            }
        }
        findings.sort_by(|left, right| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| left.location.cmp(&right.location))
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::{blocks, observe};
    use pqc_core::finding::KeyStrength;

    fn first(text: &str) -> Option<(&'static str, KeyStrength)> {
        blocks(text)
            .first()
            .and_then(observe)
            .map(|(id, strength, _)| (id, strength))
    }

    #[test]
    fn a_kms_signing_key_is_an_rsa_signature_with_its_size() {
        let found = first("resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_3072\"\n  key_usage = \"SIGN_VERIFY\"\n  policy = jsonencode({ a = { b = 1 } })\n}\n");
        assert_eq!(
            found.map(|f| (f.0, f.1.bits().map(|b| b.get()))),
            Some(("RSA-SIGNATURE", Some(3072)))
        );
    }

    #[test]
    fn a_kms_rsa_key_without_a_literal_usage_is_not_guessed() {
        assert_eq!(
            first("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n}\n"),
            None
        );
        assert_eq!(first("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n  key_usage = var.usage\n}\n"), None);
    }

    #[test]
    fn an_interpolated_value_is_not_a_literal() {
        assert_eq!(
            first("resource \"tls_private_key\" \"k\" {\n  algorithm = \"${var.alg}\"\n}\n"),
            None
        );
    }

    #[test]
    fn a_tls_key_states_its_curve_and_ml_dsa_is_recognised() {
        let found = first("resource \"tls_private_key\" \"k\" {\n  algorithm   = \"ECDSA\" # comment\n  ecdsa_curve = \"P384\"\n}\n");
        assert_eq!(
            found.map(|f| (f.0, f.1.named_curve().map(str::to_owned))),
            Some(("ECDSA", Some("P-384".to_owned())))
        );
        let found = first("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"ML_DSA_65\"\n  key_usage = \"SIGN_VERIFY\"\n}\n");
        assert_eq!(found.map(|f| f.0), Some("ML-DSA-65"));
    }

    #[test]
    fn a_commented_attribute_is_ignored() {
        assert_eq!(
            first("resource \"tls_private_key\" \"k\" {\n  # algorithm = \"RSA\"\n}\n"),
            None
        );
    }
}
