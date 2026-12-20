//! Terraform: key material declared in infrastructure code.
//!
//! Reads `.tf` files and reports the key specifications a resource states
//! literally. Four resource types are covered, each against its provider's
//! documentation (ADR-037, ADR-049):
//! - `azurerm_key_vault_key` (hashicorp/azurerm): `key_type` (`RSA`,
//!   `RSA-HSM`, `EC`, `EC-HSM`), `key_size`, `curve` (`P-256`, `P-384`,
//!   `P-521`, `P-256K`) and `key_opts`.
//! - `google_kms_crypto_key` (hashicorp/google): `purpose` and
//!   `version_template { algorithm = "..." }`.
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
    /// List attributes whose elements are all literal strings (e.g. `key_opts`).
    list_attributes: BTreeMap<String, Vec<String>>,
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

/// Parse comma-separated literal string elements from a list slice.
/// Returns `None` if any non-empty element is not a literal string.
fn parse_list_items(slice: &str, out: &mut Vec<String>) -> bool {
    for raw_item in slice.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        match literal(item) {
            Some(value) => out.push(value),
            None => return false,
        }
    }
    true
}

/// Top-level resource blocks of a file, including literal list attributes at
/// depth 1 and named nested blocks at depth 2 (e.g. `version_template`).
fn blocks(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut depth: usize = 0;
    let mut current: Option<Block> = None;
    let mut nested_block: Option<String> = None;
    let mut pending_list: Option<(String, Vec<String>, bool)> = None;

    for (number, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if depth == 0 {
            if let Some(rest) = line.strip_prefix("resource ") {
                let kind = rest.split('"').nth(1).unwrap_or_default().to_owned();
                current = Some(Block {
                    kind,
                    line: number,
                    attributes: BTreeMap::new(),
                    list_attributes: BTreeMap::new(),
                    unresolved: std::collections::BTreeSet::new(),
                });
            }
        } else if depth == 1 {
            if let Some((key, mut items, mut all_literal)) = pending_list.take() {
                if let Some((before_close, _)) = line.split_once(']') {
                    all_literal &= parse_list_items(before_close, &mut items);
                    if let Some(block) = current.as_mut() {
                        if all_literal {
                            block.list_attributes.insert(key, items);
                        } else {
                            block.unresolved.insert(key);
                        }
                    }
                } else {
                    all_literal &= parse_list_items(line, &mut items);
                    pending_list = Some((key, items, all_literal));
                }
            } else if let Some((key, value)) = line.split_once('=') {
                if !key.contains('{') && !key.contains('}') {
                    let key = key.trim().to_owned();
                    let val = value.trim();
                    if let Some(after_open) = val.strip_prefix('[') {
                        if let Some((inside, _)) = after_open.split_once(']') {
                            let mut items = Vec::new();
                            let ok = parse_list_items(inside, &mut items);
                            if let Some(block) = current.as_mut() {
                                if ok {
                                    block.list_attributes.insert(key, items);
                                } else {
                                    block.unresolved.insert(key);
                                }
                            }
                        } else {
                            let mut items = Vec::new();
                            let ok = parse_list_items(after_open, &mut items);
                            pending_list = Some((key, items, ok));
                        }
                    } else if let Some(block) = current.as_mut() {
                        if let Some(value) = literal(val) {
                            block.attributes.insert(key, value);
                        } else {
                            block.unresolved.insert(key);
                        }
                    }
                }
            } else if let Some(before_brace) = line.strip_suffix('{') {
                let name = before_brace.trim();
                if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    nested_block = Some(name.to_owned());
                }
            }
        } else if depth == 2 {
            if let (Some(prefix), Some((key, value))) =
                (nested_block.as_deref(), line.split_once('='))
            {
                if !key.contains('{') && !key.contains('}') {
                    let full_key = format!("{prefix}.{}", key.trim());
                    if let Some(block) = current.as_mut() {
                        if let Some(value) = literal(value) {
                            block.attributes.insert(full_key, value);
                        } else {
                            block.unresolved.insert(full_key);
                        }
                    }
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
                    if depth < 2 {
                        nested_block = None;
                    }
                    if depth == 0 {
                        pending_list = None;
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
const AZURE_MIXED_USAGE: &str = "key_opts declares both signing and encryption/wrapping: the verdict covers both candidate usages, or is undetermined if they differ";
const GCP_SYMMETRIC_ASSUMPTION: &str = "GOOGLE_SYMMETRIC_ENCRYPTION is documented by Google Cloud KMS as AES-256-GCM (cloud.google.com/kms/docs/algorithms)";
const GCP_SYMMETRIC_CAVEAT: &str = "GOOGLE_SYMMETRIC_ENCRYPTION mapped to AES-256-GCM per Google Cloud KMS documentation (interpretation)";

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
        "azurerm_key_vault_key" => observe_azure_key_vault_key(block),
        "google_kms_crypto_key" => observe_gcp_kms_crypto_key(block),
        _ => None,
    }
}

/// Azure Key Vault key (`azurerm_key_vault_key`, ADR-049).
///
/// Reads `key_type` (`RSA`, `RSA-HSM`, `EC`, `EC-HSM`), optional `key_size`
/// and `curve` (`P-256`, `P-384`, `P-521`, `P-256K`), and `key_opts` to
/// determine key usage without inferring omitted sizes or curves.
fn observe_azure_key_vault_key(block: &Block) -> Option<Observation> {
    let attribute = |key: &str| block.attributes.get(key).map(String::as_str);
    let key_type = attribute("key_type")?;
    let opts = block.list_attributes.get("key_opts");
    let has_sign =
        opts.is_some_and(|list| list.iter().any(|o| matches!(o.as_str(), "sign" | "verify")));
    let has_enc = opts.is_some_and(|list| {
        list.iter()
            .any(|o| matches!(o.as_str(), "encrypt" | "decrypt" | "wrapKey" | "unwrapKey"))
    });
    match key_type {
        "RSA" | "RSA-HSM" => {
            let strength = attribute("key_size")
                .and_then(|v| v.parse::<u32>().ok())
                .map_or(KeyStrength::Unknown, bits);
            match (has_sign, has_enc) {
                (true, false) => Some(Observation::plain("RSA-SIGNATURE", strength)),
                (false, true) => Some(Observation::plain("RSA-KEY-TRANSPORT", strength)),
                (true, true) => Some(Observation {
                    alternatives: &["RSA-KEY-TRANSPORT"],
                    caveat: Some(AZURE_MIXED_USAGE),
                    ..Observation::plain("RSA-SIGNATURE", strength)
                }),
                (false, false) => Some(Observation {
                    alternatives: &["RSA-KEY-TRANSPORT"],
                    caveat: Some(USAGE_UNDECLARED),
                    ..Observation::plain("RSA-SIGNATURE", strength)
                }),
            }
        }
        "EC" | "EC-HSM" => {
            let strength = match attribute("curve") {
                Some("P-256") => curve("P-256", 256),
                Some("P-384") => curve("P-384", 384),
                Some("P-521") => curve("P-521", 521),
                Some("P-256K") => curve("secp256k1", 256),
                _ => KeyStrength::Unknown,
            };
            if has_sign && !has_enc {
                Some(Observation::plain("ECDSA", strength))
            } else {
                Some(Observation {
                    alternatives: &["ECDH"],
                    caveat: Some(USAGE_UNDECLARED),
                    ..Observation::plain("ECDSA", strength)
                })
            }
        }
        _ => None,
    }
}

/// GCP Cloud KMS key (`google_kms_crypto_key`, ADR-049).
///
/// Reads `purpose` and `version_template.algorithm`. Never infers an algorithm
/// when `version_template.algorithm` is omitted or non-literal.
fn observe_gcp_kms_crypto_key(block: &Block) -> Option<Observation> {
    let attribute = |key: &str| block.attributes.get(key).map(String::as_str);
    let purpose = attribute("purpose");
    if purpose == Some("MAC") {
        return None;
    }
    let algorithm = attribute("version_template.algorithm")?;
    match algorithm {
        "RSA_SIGN_PSS_2048_SHA256" | "RSA_SIGN_PKCS1_2048_SHA256" | "RSA_SIGN_RAW_PKCS1_2048" => {
            Some(Observation::plain("RSA-SIGNATURE", bits(2048)))
        }
        "RSA_SIGN_PSS_3072_SHA256" | "RSA_SIGN_PKCS1_3072_SHA256" | "RSA_SIGN_RAW_PKCS1_3072" => {
            Some(Observation::plain("RSA-SIGNATURE", bits(3072)))
        }
        "RSA_SIGN_PSS_4096_SHA256"
        | "RSA_SIGN_PSS_4096_SHA512"
        | "RSA_SIGN_PKCS1_4096_SHA256"
        | "RSA_SIGN_PKCS1_4096_SHA512"
        | "RSA_SIGN_RAW_PKCS1_4096" => Some(Observation::plain("RSA-SIGNATURE", bits(4096))),
        "RSA_DECRYPT_OAEP_2048_SHA256" | "RSA_DECRYPT_OAEP_2048_SHA1" => {
            Some(Observation::plain("RSA-KEY-TRANSPORT", bits(2048)))
        }
        "RSA_DECRYPT_OAEP_3072_SHA256" | "RSA_DECRYPT_OAEP_3072_SHA1" => {
            Some(Observation::plain("RSA-KEY-TRANSPORT", bits(3072)))
        }
        "RSA_DECRYPT_OAEP_4096_SHA256"
        | "RSA_DECRYPT_OAEP_4096_SHA512"
        | "RSA_DECRYPT_OAEP_4096_SHA1" => Some(Observation::plain("RSA-KEY-TRANSPORT", bits(4096))),
        "EC_SIGN_P256_SHA256" => Some(Observation::plain("ECDSA", curve("P-256", 256))),
        "EC_SIGN_P384_SHA384" => Some(Observation::plain("ECDSA", curve("P-384", 384))),
        "EC_SIGN_SECP256K1_SHA256" => Some(Observation::plain("ECDSA", curve("secp256k1", 256))),
        "EC_SIGN_ED25519" => Some(Observation::plain("ED25519", KeyStrength::Unknown)),
        "GOOGLE_SYMMETRIC_ENCRYPTION" => Some(Observation {
            assumption: Some(GCP_SYMMETRIC_ASSUMPTION),
            caveat: Some(GCP_SYMMETRIC_CAVEAT),
            ..Observation::plain("AES-256-GCM", bits(256))
        }),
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
