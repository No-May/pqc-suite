//! Terraform: literal key specifications only.

#![allow(unused_crate_dependencies)]
#![allow(clippy::expect_used)]

use pqc_core::compliance::ComplianceProfile;
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_scan::TerraformDetector;
use std::path::PathBuf;

fn scan(root: &str) -> Vec<pqc_core::finding::Finding> {
    let request = ScanRequest {
        root: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(root),
        profile: ComplianceProfile::Anssi2026,
        excluded: Vec::new(),
        anonymize: false,
    };
    TerraformDetector::new().scan(&request).expect("scan")
}

#[test]
fn the_sample_yields_exactly_the_literal_key_specifications() {
    let findings = scan("tests/terraform");
    let mut seen: Vec<(String, String)> = findings
        .iter()
        .map(|finding| (finding.algorithm.to_string(), finding.strength.to_string()))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("ECDH".to_owned(), "P-384 (384 bits)".to_owned()),
            ("ECDSA".to_owned(), "P-256 (256 bits)".to_owned()),
            ("ECDSA".to_owned(), "P-256 (256 bits)".to_owned()),
            ("ML-DSA-65".to_owned(), "unknown".to_owned()),
            ("RSA-KEY-TRANSPORT".to_owned(), "4096 bits".to_owned()),
            ("RSA-SIGNATURE".to_owned(), "2048 bits".to_owned()),
            ("RSA-SIGNATURE".to_owned(), "4096 bits".to_owned()),
        ]
    );
    assert!(findings
        .iter()
        .all(|finding| finding.detector == DetectorKind::Configuration));
}

#[test]
fn a_tree_without_terraform_yields_nothing() {
    assert!(scan("tests/dependencies").is_empty());
}

fn explain(
    profile: &ComplianceProfile,
    finding: &pqc_core::finding::Finding,
    as_of: &str,
) -> pqc_core::compliance::Evaluation {
    use pqc_core::compliance::{ComplianceRuleSet as _, ReferenceDate};
    let date = ReferenceDate::parse(as_of).expect("date");
    pqc_rules::StaticProfile::for_profile(profile)
        .expect("built-in profile")
        .with_as_of(date)
        .explain(finding)
        .expect("explain")
}

fn at_line(line: u32) -> pqc_core::finding::Finding {
    scan("tests/terraform")
        .into_iter()
        .find(|finding| {
            finding
                .location
                .line
                .is_some_and(|found| found.get() == line)
        })
        .expect("finding at line")
}

#[test]
fn a_default_usage_is_an_interpretation_with_its_assumption() {
    use pqc_core::compliance::Basis;
    let finding = at_line(18);
    assert_eq!(finding.algorithm.as_str(), "RSA-KEY-TRANSPORT");
    for profile in [ComplianceProfile::Anssi2026, ComplianceProfile::Bsi2026] {
        let evaluation = explain(&profile, &finding, "2026-12-14");
        assert_eq!(evaluation.basis, Basis::Interpretation, "{profile}");
        assert!(
            evaluation.rationale.contains("ENCRYPT_DECRYPT"),
            "{profile}"
        );
    }
    let caveat = finding
        .remediation
        .and_then(|r| r.caveat)
        .unwrap_or_default();
    assert!(caveat.contains("provider default"), "{caveat}");
}

#[test]
fn an_undeclared_usage_gives_the_shared_verdict_or_undetermined() {
    use pqc_core::compliance::Verdict;
    // tls_private_key RSA 4096, usage not declared.
    let finding = at_line(38);
    assert_eq!(finding.alternatives.len(), 1);
    // ANSSI reads both candidates the same way: the shared verdict is stated.
    let anssi = explain(&ComplianceProfile::Anssi2026, &finding, "2026-12-14");
    assert_eq!(anssi.verdict, Verdict::RecommendationNotMet);
    // BSI dates key agreement (end of 2031) and signatures (end of 2035)
    // differently: in 2033 the candidates differ, so nothing is guessed.
    let bsi = explain(&ComplianceProfile::Bsi2026, &finding, "2033-01-01");
    assert_eq!(bsi.verdict, Verdict::Undetermined);
    assert!(bsi.rationale.contains("RSA-SIGNATURE"), "{}", bsi.rationale);
    assert!(
        bsi.rationale.contains("RSA-KEY-TRANSPORT"),
        "{}",
        bsi.rationale
    );
    // Before either deadline the two agree again.
    let early = explain(&ComplianceProfile::Bsi2026, &finding, "2026-12-14");
    assert_ne!(early.verdict, Verdict::Undetermined, "{}", early.rationale);
}

#[test]
fn azure_key_vault_and_gcp_cloud_kms_report_literal_specifications_only() {
    use pqc_core::compliance::Basis;

    let findings = scan("tests/terraform-cloud");
    let mut seen: Vec<(String, String)> = findings
        .iter()
        .map(|f| (f.algorithm.to_string(), f.strength.to_string()))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("AES-256-GCM".to_owned(), "256 bits".to_owned()),
            ("ECDSA".to_owned(), "P-256 (256 bits)".to_owned()),
            ("ECDSA".to_owned(), "P-384 (384 bits)".to_owned()),
            ("ECDSA".to_owned(), "unknown".to_owned()),
            ("RSA-KEY-TRANSPORT".to_owned(), "2048 bits".to_owned()),
            ("RSA-KEY-TRANSPORT".to_owned(), "3072 bits".to_owned()),
            ("RSA-SIGNATURE".to_owned(), "2048 bits".to_owned()),
            ("RSA-SIGNATURE".to_owned(), "3072 bits".to_owned()),
            ("RSA-SIGNATURE".to_owned(), "4096 bits".to_owned()),
        ]
    );

    // Azure mixed key_opts (["sign", "encrypt"]) carries RSA-KEY-TRANSPORT as alternative.
    let mixed = findings
        .iter()
        .find(|f| f.algorithm.as_str() == "RSA-SIGNATURE" && f.strength.to_string() == "4096 bits")
        .expect("mixed RSA 4096");
    assert_eq!(mixed.alternatives.len(), 1);
    assert_eq!(
        mixed
            .alternatives
            .first()
            .map(pqc_core::algorithm::AlgorithmId::as_str),
        Some("RSA-KEY-TRANSPORT")
    );

    // Azure EC without curve/key_opts infers no curve and carries ECDH alternative.
    let ec_min = findings
        .iter()
        .find(|f| f.algorithm.as_str() == "ECDSA" && !f.strength.is_known())
        .expect("minimal EC");
    assert_eq!(ec_min.alternatives.len(), 1);
    assert_eq!(
        ec_min
            .alternatives
            .first()
            .map(pqc_core::algorithm::AlgorithmId::as_str),
        Some("ECDH")
    );

    // GCP GOOGLE_SYMMETRIC_ENCRYPTION carries an explicit assumption -> Basis::Interpretation.
    let sym = findings
        .iter()
        .find(|f| f.algorithm.as_str() == "AES-256-GCM")
        .expect("gcp symmetric");
    assert!(sym.assumption.is_some());
    let eval = explain(&ComplianceProfile::Anssi2026, sym, "2026-12-20");
    assert_eq!(eval.basis, Basis::Interpretation);
}
