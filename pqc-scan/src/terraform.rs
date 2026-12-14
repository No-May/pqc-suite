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
    /// Attributes written with a value that is not a literal (variable,
    /// interpolation): present in the file, so a provider default must not be
    /// applied in their place.
    unresolved: std::collections::BTreeSet<String>,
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
                    unresolved: std::collections::BTreeSet::new(),
                });
            }
        } else if depth == 1 {
            if let (Some(block), Some((key, value))) = (current.as_mut(), line.split_once('=')) {
                if let Some(value) = literal(value) {
                    block.attributes.insert(key.trim().to_owned(), value);
                } else {
                    block.unresolved.insert(key.trim().to_owned());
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

/// What a block states about a key, before it becomes a finding.
struct Observation {
    id: &'static str,
    strength: KeyStrength,
    /// Rows the same key may denote when its usage is not declared.
    alternatives: &'static [&'static str],
    /// Documented provider default applied, in words.
    assumption: Option<&'static str>,
    caveat: Option<&'static str>,
}

impl Observation {
    const fn plain(id: &'static str, strength: KeyStrength) -> Self {
        Self {
            id,
            strength,
            alternatives: &[],
            assumption: None,
            caveat: None,
        }
    }
}

const KMS_DEFAULT_USAGE: &str = "key_usage is not written; the aws provider documents ENCRYPT_DECRYPT as its default (registry.terraform.io, hashicorp/aws, aws_kms_key, read 2026-12-14)";
const KMS_DEFAULT_CAVEAT: &str =
    "key_usage not declared: provider default ENCRYPT_DECRYPT applied (interpretation)";
const USAGE_UNDECLARED: &str = "key usage not declared: the verdict covers every candidate usage, or is undetermined if they differ";

/// Registry row, strength and caveat a block states, if any.
fn observe(block: &Block) -> Option<Observation> {
    let attribute = |key: &str| block.attributes.get(key).map(String::as_str);
    match block.kind.as_str() {
        "aws_kms_key" => {
            let spec = attribute("key_spec").or_else(|| attribute("customer_master_key_spec"))?;
            let usage = attribute("key_usage");
            if usage.is_none() && block.unresolved.contains("key_usage") {
                // Written, but not as a literal: the default does not apply.
                return None;
            }
            let rsa = |size: u32| match usage {
                Some("SIGN_VERIFY") => Some(Observation::plain("RSA-SIGNATURE", bits(size))),
                Some("ENCRYPT_DECRYPT") => {
                    Some(Observation::plain("RSA-KEY-TRANSPORT", bits(size)))
                }
                // Absent usage only: a literal value this table does not know
                // (a variable, GENERATE_VERIFY_MAC) stays unreported.
                None => Some(Observation {
                    assumption: Some(KMS_DEFAULT_USAGE),
                    caveat: Some(KMS_DEFAULT_CAVEAT),
                    ..Observation::plain("RSA-KEY-TRANSPORT", bits(size))
                }),
                _ => None,
            };
            // AWS KMS documents ECC key specs for signing or for deriving
            // shared secrets, never for encryption: the provider default
            // cannot apply, so the usage is simply undeclared.
            let ecc = |name: &str, size: u32| match usage {
                Some("SIGN_VERIFY") => Some(Observation::plain("ECDSA", curve(name, size))),
                Some("KEY_AGREEMENT") => Some(Observation::plain("ECDH", curve(name, size))),
                None => Some(Observation {
                    alternatives: &["ECDH"],
                    caveat: Some(USAGE_UNDECLARED),
                    ..Observation::plain("ECDSA", curve(name, size))
                }),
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
                "ECC_NIST_EDWARDS25519" => {
                    Some(Observation::plain("ED25519", KeyStrength::Unknown))
                }
                "ML_DSA_44" => Some(Observation::plain("ML-DSA-44", KeyStrength::Unknown)),
                "ML_DSA_65" => Some(Observation::plain("ML-DSA-65", KeyStrength::Unknown)),
                "ML_DSA_87" => Some(Observation::plain("ML-DSA-87", KeyStrength::Unknown)),
                _ => None,
            }
        }
        "tls_private_key" => match attribute("algorithm")? {
            "RSA" => Some(Observation {
                alternatives: &["RSA-KEY-TRANSPORT"],
                caveat: Some(USAGE_UNDECLARED),
                ..Observation::plain(
                    "RSA-SIGNATURE",
                    attribute("rsa_bits")
                        .and_then(|value| value.parse::<u32>().ok())
                        .map_or(KeyStrength::Unknown, bits),
                )
            }),
            "ECDSA" => Some(Observation::plain(
                "ECDSA",
                match attribute("ecdsa_curve") {
                    Some("P224") => curve("P-224", 224),
                    Some("P256") => curve("P-256", 256),
                    Some("P384") => curve("P-384", 384),
                    Some("P521") => curve("P-521", 521),
                    _ => KeyStrength::Unknown,
                },
            )),
            "ED25519" => Some(Observation::plain("ED25519", KeyStrength::Unknown)),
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
                let Some(observed) = observe(&block) else {
                    continue;
                };
                let Observation {
                    id,
                    strength,
                    alternatives,
                    assumption,
                    caveat,
                } = observed;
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
                    alternatives: alternatives
                        .iter()
                        .filter_map(|other| self.registry.resolve(other))
                        .map(|other| other.id.clone())
                        .collect(),
                    assumption: assumption.map(str::to_owned),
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
#[allow(clippy::expect_used)]
mod tests {
    use super::{blocks, observe};
    use pqc_core::finding::KeyStrength;

    fn first(text: &str) -> Option<(&'static str, KeyStrength)> {
        blocks(text)
            .first()
            .and_then(observe)
            .map(|found| (found.id, found.strength))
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
    fn a_kms_rsa_key_without_a_usage_takes_the_documented_default_as_an_assumption() {
        let parsed = blocks("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n}\n");
        let found = parsed.first().and_then(observe).expect("observed");
        assert_eq!(found.id, "RSA-KEY-TRANSPORT");
        assert!(found
            .assumption
            .is_some_and(|text| text.contains("ENCRYPT_DECRYPT")));
        let parsed =
            blocks("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"ECC_NIST_P256\"\n}\n");
        let ecc = parsed.first().and_then(observe).expect("observed");
        assert_eq!(ecc.alternatives, ["ECDH"]);
        assert!(ecc.assumption.is_none());
    }

    #[test]
    fn a_non_literal_usage_is_not_replaced_by_the_default() {
        assert_eq!(
            first("resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n  key_usage = var.usage\n}\n"),
            None
        );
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
