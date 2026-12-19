//! Configuration files: only what a file writes.

#![allow(unused_crate_dependencies)]
#![allow(clippy::expect_used)]

use pqc_core::compliance::ComplianceProfile;
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_scan::ConfigDetector;
use std::path::PathBuf;

fn scan(root: &str) -> Vec<pqc_core::finding::Finding> {
    let request = ScanRequest {
        root: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(root),
        profile: ComplianceProfile::Anssi2026,
        excluded: Vec::new(),
        anonymize: false,
    };
    ConfigDetector::new().scan(&request).expect("scan")
}

/// (algorithm, strength, line) of the findings of one fixture, sorted.
fn named(root: &str) -> Vec<(String, String, u32)> {
    let mut seen: Vec<(String, String, u32)> = scan(root)
        .iter()
        .map(|finding| {
            (
                finding.algorithm.to_string(),
                finding.strength.to_string(),
                finding.location.line.map_or(0, std::num::NonZeroU32::get),
            )
        })
        .collect();
    seen.sort();
    seen
}

fn row(id: &str, strength: &str, line: u32) -> (String, String, u32) {
    (id.to_owned(), strength.to_owned(), line)
}

#[test]
fn nginx_reports_the_versions_groups_and_ciphers_it_writes() {
    assert_eq!(
        named("tests/config/nginx"),
        vec![
            row("3DES", "unknown", 6),
            row("ECDH", "Curve25519 (255 bits)", 5),
            row("ECDH", "P-384 (384 bits)", 5),
            row("RC4", "unknown", 6),
            row("SECP256R1MLKEM768", "unknown", 7),
            row("TLS-1.0", "unknown", 4),
            row("TLS-1.2", "unknown", 4),
            row("TLS-1.3", "unknown", 4),
            row("X25519MLKEM768", "unknown", 5),
        ]
    );
}

#[test]
fn nginx_names_nothing_for_a_variable_a_comment_auto_or_a_negation() {
    // Everything after line 7 of the fixture is a variable, `auto` or a negation,
    // and the commented `SSLv3` is on line 8.
    let findings = named("tests/config/nginx");
    assert!(findings.iter().all(|(_, _, line)| *line <= 7));
    assert!(findings.iter().all(|(id, _, _)| id != "SSL-3.0"));
}

#[test]
fn apache_reports_the_explicit_version_and_ignores_all_and_removals() {
    assert_eq!(
        named("tests/config/apache"),
        vec![
            row("ECDH", "P-521 (521 bits)", 4),
            row("RSA-KEY-TRANSPORT", "unknown", 3),
            row("TLS-1.2", "unknown", 2),
        ]
    );
}

#[test]
fn sshd_reports_listed_algorithms_and_not_removals_wildcards_or_macs() {
    assert_eq!(
        named("tests/config/ssh"),
        vec![
            row("3DES", "unknown", 4),
            row("DH", "2048 bits", 2),
            row("ECDH", "Curve25519 (255 bits)", 2),
            row("ECDSA", "P-256 (256 bits)", 3),
            row("ED25519", "unknown", 3),
            row("MLKEM768X25519-SHA256", "unknown", 2),
            row("RSA-SIGNATURE", "unknown", 3),
            row("SNTRUP761X25519-SHA512", "unknown", 2),
            row("SSH-1", "unknown", 5),
            row("SSH-2", "unknown", 5),
        ]
    );
}

#[test]
fn openssl_cnf_reports_the_floor_the_groups_and_the_digest() {
    assert_eq!(
        named("tests/config/openssl"),
        vec![
            row("ECDH", "Curve25519 (255 bits)", 12),
            row("SHA-1", "unknown", 15),
            row("TLS-1.0", "unknown", 10),
            row("X25519MLKEM768", "unknown", 12),
        ]
    );
}

#[test]
fn kubernetes_yaml_reports_its_keys_and_skips_templates() {
    assert_eq!(
        named("tests/config/k8s"),
        vec![
            row("ECDH", "Curve25519 (255 bits)", 10),
            row("ECDH", "P-256 (256 bits)", 6),
            row("RC4", "unknown", 7),
            row("SECP384R1MLKEM1024", "unknown", 10),
            row("TLS-1.0", "unknown", 4),
            row("TLS-1.2", "unknown", 6),
            row("TLS-1.3", "unknown", 6),
            row("TLS-1.3", "unknown", 9),
            row("X25519MLKEM768", "unknown", 7),
        ]
    );
}

#[test]
fn every_finding_is_a_configuration_finding_with_its_line_as_evidence() {
    for root in ["nginx", "apache", "ssh", "openssl", "k8s"] {
        for finding in scan(&format!("tests/config/{root}")) {
            assert_eq!(finding.detector, DetectorKind::Configuration);
            assert!(finding.evidence.is_some());
            assert!(finding.location.line.is_some());
        }
    }
}

#[test]
fn a_tree_without_configuration_files_yields_nothing() {
    assert!(scan("tests/terraform").is_empty());
}

#[test]
fn verdicts_come_from_the_texts_that_cover_each_version() {
    use pqc_core::compliance::{ComplianceRuleSet as _, ReferenceDate, Verdict};
    let date = ReferenceDate::parse("2026-12-14").expect("date");
    let verdict = |profile: &ComplianceProfile, id: &str| {
        let finding = scan("tests/config/nginx")
            .into_iter()
            .find(|finding| finding.algorithm.as_str() == id)
            .expect("finding");
        pqc_rules::StaticProfile::for_profile(profile)
            .expect("built-in profile")
            .with_as_of(date)
            .evaluate(&finding)
            .expect("verdict")
    };
    assert_eq!(
        verdict(&ComplianceProfile::Anssi2026, "TLS-1.0"),
        Verdict::NonCompliant
    );
    assert_eq!(
        verdict(&ComplianceProfile::Bsi2026, "TLS-1.0"),
        Verdict::RecommendationNotMet
    );
    assert_eq!(
        verdict(&ComplianceProfile::Bsi2026, "TLS-1.2"),
        Verdict::Transitional
    );
    assert_eq!(
        verdict(&ComplianceProfile::Cnsa2, "TLS-1.2"),
        Verdict::NotApplicable
    );
}

#[test]
fn cert_manager_certificates_report_explicit_private_key_and_never_infer_defaults() {
    let findings = scan("tests/config/cert-manager");
    let mut seen: Vec<(String, String)> = findings
        .iter()
        .map(|f| (f.algorithm.to_string(), f.strength.to_string()))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("ECDSA".to_owned(), "P-384 (384 bits)".to_owned()),
            ("ED25519".to_owned(), "unknown".to_owned()),
            ("RSA-SIGNATURE".to_owned(), "2048 bits".to_owned()),
        ]
    );
    let rsa = findings
        .iter()
        .find(|f| f.algorithm.as_str() == "RSA-SIGNATURE")
        .expect("rsa cert");
    assert_eq!(rsa.alternatives.len(), 1);
    assert_eq!(
        rsa.alternatives
            .first()
            .map(pqc_core::algorithm::AlgorithmId::as_str),
        Some("RSA-KEY-TRANSPORT")
    );
}

#[test]
fn kubernetes_ingress_annotations_report_explicit_tls_versions_and_ciphers_only() {
    let findings = scan("tests/config/ingress");
    let mut seen: Vec<String> = findings.iter().map(|f| f.algorithm.to_string()).collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            "RC4".to_owned(),
            "TLS-1.1".to_owned(),
            "TLS-1.2".to_owned(),
            "TLS-1.2".to_owned(),
            "TLS-1.3".to_owned(),
            "TLS-1.3".to_owned(),
        ]
    );
}
