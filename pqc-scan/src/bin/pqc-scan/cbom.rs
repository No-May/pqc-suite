//! CycloneDX 1.6 Cryptography Bill of Materials.
//!
//! The other formats answer « what did you find, and where ». This one answers
//! a different question, and it is the one an ecosystem asks: « what
//! cryptography does this system contain ». A CBOM is an inventory of assets,
//! not a list of occurrences, so a primitive found at forty call sites is one
//! component here, not forty.
//!
//! # Why 1.6 and not 1.7
//!
//! 1.7 exists and is the edition aligned on ECMA-424. Its `algorithmProperties`
//! refers `algorithmFamily` and `ellipticCurve` to a *separate* schema file
//! (`cryptography-defs.schema.json`). A validator that does not resolve that
//! external reference either fails or - worse - passes without checking. 1.6 is
//! self-contained, so a document this tool emits validates the same way
//! everywhere. The day that stops being the trade-off, the version bump is one
//! constant.
//!
//! # What this document deliberately omits
//!
//! `algorithmProperties` has twelve optional fields. This writer emits two, and
//! the reason is the rule the whole project runs on: a field is emitted when a
//! dated document states its value, and omitted otherwise.
//!
//! - `classicalSecurityLevel` and `parameterSetIdentifier` need a key length.
//!   The scan reads one from certificates and not from source, so the value
//!   would be present for half an inventory and absent for the other half, with
//!   nothing saying which.
//! - `nistQuantumSecurityLevel` is emitted only where a FIPS states the
//!   category. Writing `0` for RSA would read as a measurement; it is an
//!   inference about a scheme the NIST categories were not built to rank.
//! - `mode` and `padding` are carried by the transformation string in Java and
//!   by nothing at all elsewhere. Emitting them for one language would make the
//!   document describe the scanner rather than the system.
//! - `executionEnvironment`, `implementationPlatform` and `certificationLevel`
//!   are properties of a deployment. A source scanner does not observe them.
//!
//! The schema requires none of these. `assetType` is the only required field of
//! `cryptoProperties`, and `additionalProperties: false` applies throughout -
//! so an unknown key is a hard rejection while an absent one is not.

use crate::json::Json;
use crate::report::{declaration_only_count, priority_counts};
use pqc_core::algorithm::AlgorithmId;
use pqc_core::baseline::BaselineStatus;
use pqc_core::compliance::{Evaluation, Verdict};
use pqc_core::context::{MOSCA_FORMULA, PRIORITY_MATRIX};
use pqc_core::error::CoreError;
use pqc_core::finding::Finding;
use pqc_core::report::{ReportFormat, ReportGenerator, ReportInput};
use std::collections::BTreeMap;

/// Schema this writer targets.
pub(crate) const SPEC_VERSION: &str = "1.6";
pub(crate) const SCHEMA_URL: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";

/// CycloneDX `primitive` for each registry identifier.
///
/// The vocabulary belongs to the format, not to the domain: `pqc-core` models
/// five primitive families because that is what a migration decision turns on,
/// and CycloneDX enumerates fifteen because that is what an inventory
/// distinguishes. The mapping therefore lives here rather than in the registry.
///
/// It is not derivable from `Primitive` alone. `KeyExchange` covers ECDH, which
/// is `key-agree`; ML-KEM, which is `kem`; and RSA key transport, which is
/// `pke`. Three different CycloneDX values behind one family.
///
/// Values are the 1.6 enumeration, verbatim. A row absent from this table emits
/// no `primitive` rather than a guess, and `every_registry_row_has_a_primitive`
/// fails the build before that can happen silently.
const PRIMITIVES: [(&str, &str); 37] = [
    ("RSA-KEY-TRANSPORT", "pke"),
    ("RSA-SIGNATURE", "signature"),
    ("ECDSA", "signature"),
    ("ED25519", "signature"),
    ("ED448", "signature"),
    ("ECDH", "key-agree"),
    ("DSA", "signature"),
    ("DH", "key-agree"),
    ("SHA-1", "hash"),
    ("SHA-256", "hash"),
    ("SHA-384", "hash"),
    ("SHA-512", "hash"),
    ("SHA3-256", "hash"),
    // AEAD constructions are `ae`, not `block-cipher`: the official 1.6 example
    // pairs "primitive": "ae" with "mode": "gcm" for exactly this case.
    ("AES-128-GCM", "ae"),
    ("AES-256-GCM", "ae"),
    ("ML-KEM-768", "kem"),
    ("ML-DSA-65", "signature"),
    ("SLH-DSA", "signature"),
    ("MD5", "hash"),
    ("DES", "block-cipher"),
    ("3DES", "block-cipher"),
    ("RC4", "stream-cipher"),
    ("ML-KEM-512", "kem"),
    ("ML-KEM-1024", "kem"),
    ("ML-DSA-44", "signature"),
    ("ML-DSA-87", "signature"),
    ("FN-DSA", "signature"),
    ("HQC", "kem"),
    ("FRODOKEM", "kem"),
    ("CLASSIC-MCELIECE", "kem"),
    ("LMS", "signature"),
    ("XMSS", "signature"),
    // Hybrid TLS 1.3 groups (RFC 10024): a key exchange that yields a shared
    // secret, modelled as a KEM like the ML-KEM component it carries.
    ("X25519MLKEM768", "kem"),
    ("SECP256R1MLKEM768", "kem"),
    ("SECP384R1MLKEM1024", "kem"),
    // Hybrid SSH key exchanges (OpenSSH 9.9): same modelling as the TLS groups.
    ("MLKEM768X25519-SHA256", "kem"),
    ("SNTRUP761X25519-SHA512", "kem"),
];

/// Protocol versions the registry carries (ADR-038), as CycloneDX 1.6
/// `protocolProperties`: the registry identifier, the protocol type from
/// the schema enumeration and the version string. A protocol version is not an
/// algorithm, so it is emitted with `assetType: protocol` and no
/// `algorithmProperties`.
const PROTOCOLS: [(&str, &str, &str); 8] = [
    ("SSL-2.0", "other", "2.0"),
    ("SSL-3.0", "other", "3.0"),
    ("TLS-1.0", "tls", "1.0"),
    ("TLS-1.1", "tls", "1.1"),
    ("TLS-1.2", "tls", "1.2"),
    ("TLS-1.3", "tls", "1.3"),
    ("SSH-1", "ssh", "1"),
    ("SSH-2", "ssh", "2"),
];

pub(crate) fn primitive_of(id: &str) -> Option<&'static str> {
    lookup(&PRIMITIVES, id)
}

pub(crate) fn nist_category_of(id: &str) -> Option<u64> {
    NIST_CATEGORIES
        .iter()
        .find(|(known, _)| *known == id)
        .map(|(_, category)| *category)
}

pub(crate) fn protocol_of(id: &str) -> Option<(&'static str, &'static str)> {
    PROTOCOLS
        .iter()
        .find(|(known, _, _)| *known == id)
        .map(|(_, kind, version)| (*kind, *version))
}

/// NIST PQC security category, where a standard states it.
///
/// FIPS 203 places ML-KEM-512, -768 and -1024 in categories 1, 3 and 5, and
/// FIPS 204 places ML-DSA-44, -65 and -87 in categories 2, 3 and 5. SLH-DSA is
/// absent because the category depends on the parameter set, which no call
/// site in this scanner names.
const NIST_CATEGORIES: [(&str, u64); 6] = [
    ("ML-KEM-512", 1),
    ("ML-KEM-768", 3),
    ("ML-KEM-1024", 5),
    ("ML-DSA-44", 2),
    ("ML-DSA-65", 3),
    ("ML-DSA-87", 5),
];

/// CycloneDX 1.6 CBOM.
pub(crate) struct CbomReport;

impl ReportGenerator for CbomReport {
    fn format(&self) -> ReportFormat {
        ReportFormat::Cbom
    }

    fn render(&self, input: &ReportInput<'_>) -> Result<String, CoreError> {
        let assets = inventory(input);

        let mut out = Json::new();
        out.begin_object();

        out.key("$schema");
        out.string(SCHEMA_URL);
        out.key("bomFormat");
        out.string("CycloneDX");
        out.key("specVersion");
        out.string(SPEC_VERSION);
        out.key("version");
        out.number(1);

        // `serialNumber` is omitted rather than filled. Its pattern demands a
        // UUID, the project carries no random source - a scanner that opens
        // /dev/urandom to label a report is a scanner that does something the
        // user did not ask for - and a fixed one would claim that two unrelated
        // scans are the same document.
        out.key("metadata");
        out.begin_object();
        // The profile and the reference date every dated verdict was computed
        // at, so a CBOM can be read back and reproduced (ADR-029).
        let diff = input.progress.and_then(|p| p.baseline.as_ref());
        if input.assessment.is_some() || input.context.is_some() || diff.is_some() {
            out.key("properties");
            out.begin_array();
            if let Some(assessment) = input.assessment {
                write_property(&mut out, "pqc-scan:profile", &input.profile.to_string());
                if let Some(as_of) = assessment.as_of() {
                    write_property(&mut out, "pqc-scan:as-of", &as_of.to_string());
                }
            }
            // The declared context behind any declared-context verdict and
            // the z the Mosca results used (ADR-030).
            if let Some(context) = input.context {
                write_property(&mut out, "pqc-scan:context-file", &context.file);
                if let Some(horizon) = &context.horizon {
                    write_property(
                        &mut out,
                        "pqc-scan:crqc-horizon-years",
                        &horizon.years.to_string(),
                    );
                    write_property(&mut out, "pqc-scan:crqc-horizon-source", &horizon.source);
                }
                for (name, count) in priority_counts(context, input.findings) {
                    write_property(
                        &mut out,
                        &format!("pqc-scan:priority:{name}"),
                        &count.to_string(),
                    );
                }
                write_property(&mut out, "pqc-scan:mosca-formula", MOSCA_FORMULA);
                write_property(&mut out, "pqc-scan:priority-matrix", PRIORITY_MATRIX);
            }
            // Baseline counts (ADR-033).
            if let Some(diff) = diff {
                write_property(&mut out, "pqc-scan:baseline-file", &diff.file);
                write_property(
                    &mut out,
                    "pqc-scan:baseline-new",
                    &diff.count(BaselineStatus::New).to_string(),
                );
                write_property(
                    &mut out,
                    "pqc-scan:baseline-unchanged",
                    &diff.count(BaselineStatus::Unchanged).to_string(),
                );
                write_property(
                    &mut out,
                    "pqc-scan:baseline-fixed",
                    &diff.fixed.len().to_string(),
                );
            }
            if let Some(assessment) = input.assessment {
                let declared = declaration_only_count(input, assessment);
                if declared > 0 {
                    write_property(
                        &mut out,
                        "pqc-scan:declaration-only-undetermined",
                        &declared.to_string(),
                    );
                    write_property(
                        &mut out,
                        "pqc-scan:declaration-only-note",
                        Evaluation::DECLARATION_MARKER,
                    );
                }
            }
            out.end_array();
        }
        out.key("tools");
        out.begin_object();
        out.key("components");
        out.begin_array();
        out.begin_object();
        out.key("type");
        out.string("application");
        out.key("name");
        out.string("pqc-scan");
        out.key("version");
        out.string(env!("CARGO_PKG_VERSION"));
        out.end_object();
        out.end_array();
        out.end_object();
        out.end_object();

        out.key("components");
        out.begin_array();
        for asset in &assets {
            write_component(&mut out, asset);
        }
        for component in input.components {
            write_library(&mut out, component);
        }
        out.end_array();

        out.end_object();
        Ok(out.finish())
    }
}

/// One cryptographic asset, as the document will carry it.
struct Asset {
    id: String,
    sites: usize,
    verdict: Option<Verdict>,
    /// Verdicts and citations of every site, in finding order.
    evaluations: Vec<Evaluation>,
    oid: Option<String>,
}

/// Distinct primitives observed, ordered, with their occurrence count.
///
/// Ordered by identifier rather than by count: a BOM is compared between two
/// runs, and a document whose component order follows the data reorders itself
/// on any change.
fn inventory(input: &ReportInput<'_>) -> Vec<Asset> {
    let mut seen: BTreeMap<String, Asset> = BTreeMap::new();

    for finding in input.findings {
        let id = finding.algorithm.as_str().to_owned();
        let verdict = input
            .assessment
            .and_then(|assessment| assessment.verdict(&finding.id));

        let evaluation = input
            .assessment
            .and_then(|assessment| assessment.evaluation(&finding.id))
            .cloned();
        let asset = seen.entry(id.clone()).or_insert_with(|| Asset {
            oid: oid_for(finding),
            id,
            sites: 0,
            verdict,
            evaluations: Vec::new(),
        });
        asset.sites += 1;
        if let Some(evaluation) = evaluation {
            asset.evaluations.push(evaluation);
        }
    }

    seen.into_values().collect()
}

/// Object identifier of the primitive, when the registry carries one.
///
/// Derived in `pqc-rules` from the alias list, which already holds the OIDs -
/// that is how a certificate resolves to a row.
fn oid_for(finding: &Finding) -> Option<String> {
    use pqc_core::algorithm::AlgorithmRegistry as _;
    let registry = pqc_rules::StaticRegistry::new();
    let entry = registry.get(&AlgorithmId::new(finding.algorithm.as_str()))?;

    entry.oid.map(str::to_owned)
}

fn write_component(out: &mut Json, asset: &Asset) {
    out.begin_object();

    out.key("type");
    out.string("cryptographic-asset");
    out.key("bom-ref");
    let protocol = protocol_of(&asset.id);
    out.string(&format!(
        "crypto/{}/{}",
        if protocol.is_some() {
            "protocol"
        } else {
            "algorithm"
        },
        asset.id
    ));
    out.key("name");
    out.string(&asset.id);

    out.key("description");
    out.string(&describe(asset));

    out.key("cryptoProperties");
    out.begin_object();
    out.key("assetType");
    if let Some((kind, version)) = protocol {
        out.string("protocol");
        out.key("protocolProperties");
        out.begin_object();
        out.key("type");
        out.string(kind);
        out.key("version");
        out.string(version);
        out.end_object();
    } else {
        out.string("algorithm");
    }

    if let Some(primitive) = lookup(&PRIMITIVES, &asset.id).filter(|_| protocol.is_none()) {
        out.key("algorithmProperties");
        out.begin_object();
        out.key("primitive");
        out.string(primitive);
        if let Some(category) = NIST_CATEGORIES
            .iter()
            .find(|(id, _)| *id == asset.id)
            .map(|(_, category)| *category)
        {
            out.key("nistQuantumSecurityLevel");
            out.number(category);
        }
        out.end_object();
    }

    if let Some(oid) = &asset.oid {
        out.key("oid");
        out.string(oid);
    }

    out.end_object();

    // CycloneDX models no compliance judgement. `properties` is the schema's
    // own extension point (name/value pairs), so the verdict and everything an
    // expert needs to check it travel there without breaking validation.
    let distinct = distinct_evaluations(asset);
    if !distinct.is_empty() {
        out.key("properties");
        out.begin_array();
        if distinct.len() > 1 {
            // Sizes differ between sites: one verdict for the asset would be a
            // claim no site supports. Each distinct verdict is listed.
            write_property(out, "pqc-scan:verdict", "varies");
        }
        for (index, evaluation) in distinct.iter().enumerate() {
            let prefix = if distinct.len() > 1 {
                format!("pqc-scan:verdict-{}", index + 1)
            } else {
                "pqc-scan:verdict".to_owned()
            };
            write_property(out, &prefix, evaluation.verdict.as_str());
            if distinct.len() > 1 {
                let sites = asset
                    .evaluations
                    .iter()
                    .filter(|other| same_evaluation(other, evaluation))
                    .count();
                write_property(out, &format!("{prefix}:sites"), &sites.to_string());
            }
            write_property(out, &format!("{prefix}:basis"), evaluation.basis.as_str());
            if let Some(deadline) = evaluation.deadline {
                write_property(out, &format!("{prefix}:deadline"), &deadline.to_string());
            }
            write_property(out, &format!("{prefix}:rationale"), &evaluation.rationale);
            write_property(out, &format!("{prefix}:reference"), &evaluation.reference);
        }
        out.end_array();
    }
    out.end_object();
}

/// A library named by a dependency file, as a CycloneDX `library` component.
///
/// `version` is the string the file names, verbatim; `purl` is written only
/// when that string is a plain version. Readiness facts travel in
/// `properties`, each with its source, like the verdicts (ADR-035).
fn write_library(out: &mut Json, component: &pqc_core::component::Component) {
    out.begin_object();
    out.key("type");
    out.string("library");
    out.key("bom-ref");
    out.string(&format!("pkg/{}", component.id));
    out.key("name");
    out.string(&component.name);
    if let Some(version) = &component.version {
        out.key("version");
        out.string(version);
    }
    if let Some(purl) = crate::components::purl(component) {
        out.key("purl");
        out.string(&purl);
    }
    out.key("description");
    out.string(&format!(
        "{} named by {}",
        component.category, component.source_format
    ));
    out.key("properties");
    out.begin_array();
    write_property(out, "pqc-scan:ecosystem", &component.ecosystem);
    write_property(out, "pqc-scan:source-file", &component.location.to_string());
    write_property(
        out,
        "pqc-scan:library-table",
        pqc_rules::libraries::TABLE_VERSION,
    );
    for (index, fact) in component.readiness.iter().enumerate() {
        let prefix = format!("pqc-scan:readiness-{}", index + 1);
        if let Some(sentence) = crate::components::sentence(component, index) {
            write_property(out, &prefix, &sentence);
        }
        write_property(out, &format!("{prefix}:status"), fact.status.as_str());
        if let Some(condition) = &fact.condition {
            write_property(out, &format!("{prefix}:condition"), condition);
        }
        write_property(out, &format!("{prefix}:source"), &fact.source);
        write_property(out, &format!("{prefix}:retrieved"), &fact.retrieved);
    }
    out.end_array();
    out.end_object();
}

fn same_evaluation(left: &Evaluation, right: &Evaluation) -> bool {
    left.verdict == right.verdict
        && left.reference == right.reference
        && left.rationale == right.rationale
        && left.basis == right.basis
        && left.deadline == right.deadline
}

/// Distinct verdicts of an asset, worst first.
fn distinct_evaluations(asset: &Asset) -> Vec<&Evaluation> {
    let mut distinct: Vec<&Evaluation> = Vec::new();
    for evaluation in &asset.evaluations {
        if !distinct
            .iter()
            .any(|held| same_evaluation(held, evaluation))
        {
            distinct.push(evaluation);
        }
    }
    distinct.sort_by_key(|evaluation| evaluation.verdict);
    distinct
}

fn write_property(out: &mut Json, name: &str, value: &str) {
    out.begin_object();
    out.key("name");
    out.string(name);
    out.key("value");
    out.string(value);
    out.end_object();
}

/// Human-readable line carrying what the schema has no field for.
///
/// The verdict is the reason this project exists and CycloneDX 1.6 models no
/// compliance judgement. Putting it in `description` keeps it in the document
/// without inventing a field that `additionalProperties: false` would reject.
fn describe(asset: &Asset) -> String {
    let sites = if asset.sites == 1 {
        "1 site".to_owned()
    } else {
        format!("{} sites", asset.sites)
    };
    let distinct = distinct_evaluations(asset);
    if distinct.len() > 1 {
        let listed: Vec<&str> = distinct.iter().map(|e| e.verdict.as_str()).collect();
        return format!("{sites}; verdicts vary by site: {}", listed.join(", "));
    }
    match asset.verdict {
        Some(verdict) => format!("{sites}; {verdict} under the applied profile"),
        None => format!("{sites}; not evaluated"),
    }
}

fn lookup(table: &[(&'static str, &'static str)], id: &str) -> Option<&'static str> {
    table
        .iter()
        .find(|(candidate, _)| *candidate == id)
        .map(|(_, value)| *value)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::{lookup, protocol_of, NIST_CATEGORIES, PRIMITIVES, PROTOCOLS, SPEC_VERSION};

    /// The 1.6 enumeration, verbatim from `bom-1.6.schema.json`.
    const CYCLONEDX_PRIMITIVES: [&str; 15] = [
        "drbg",
        "mac",
        "block-cipher",
        "stream-cipher",
        "signature",
        "hash",
        "pke",
        "xof",
        "kdf",
        "key-agree",
        "kem",
        "ae",
        "combiner",
        "other",
        "unknown",
    ];

    #[test]
    fn every_primitive_is_a_value_the_schema_accepts() {
        // `additionalProperties: false` makes an unknown key a hard rejection,
        // and an out-of-enumeration value is the same class of error. A typo
        // here would produce a document every validator refuses.
        for (id, primitive) in PRIMITIVES {
            assert!(
                CYCLONEDX_PRIMITIVES.contains(&primitive),
                "{id} maps to {primitive}, which CycloneDX 1.6 does not define"
            );
        }
    }

    #[test]
    fn every_registry_row_has_a_primitive() {
        // The guard against a silent gap: adding a row to the registry without
        // its CycloneDX mapping would emit a component with no `primitive`, and
        // the document would be valid - therefore nothing would say so.
        let registry = pqc_rules::StaticRegistry::new();
        for identifier in registry.identifiers() {
            let id = identifier.as_str();
            assert!(
                lookup(&PRIMITIVES, id).is_some() || protocol_of(id).is_some(),
                "registry row {id} has no CycloneDX primitive"
            );
        }
    }

    #[test]
    fn a_protocol_version_is_not_listed_as_an_algorithm() {
        // The two tables are disjoint: a row is an algorithm or a protocol.
        for (id, _, _) in PROTOCOLS {
            assert!(lookup(&PRIMITIVES, id).is_none(), "{id} is in both tables");
        }
        assert_eq!(protocol_of("TLS-1.3"), Some(("tls", "1.3")));
    }

    #[test]
    fn nist_categories_stay_within_the_schema_range() {
        // `minimum: 0`, `maximum: 6` in the schema.
        for (id, category) in NIST_CATEGORIES {
            assert!(category <= 6, "{id} declares category {category}");
        }
    }

    #[test]
    fn the_targeted_version_is_the_self_contained_one() {
        // 1.7 refers two fields to an external schema file. The module header
        // explains why that matters; this pins the decision.
        assert_eq!(SPEC_VERSION, "1.6");
    }
}
