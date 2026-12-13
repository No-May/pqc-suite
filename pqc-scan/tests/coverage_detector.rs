//! Coverage added after a realistic probe: legacy primitives, library idioms,
//! JWT algorithms, post-quantum adoption and key sizes stated in code.
//!
//! Kept apart from `tests/fixtures` so that the sample output in the README,
//! which scans that directory, does not move with every row added here.
#![allow(clippy::expect_used, unused_crate_dependencies)]

use pqc_core::compliance::ComplianceProfile;
use pqc_core::detector::{CryptoDetector, ScanRequest};
use pqc_core::finding::{Finding, KeyStrength, Severity};
use pqc_scan::SourceDetector;
use std::path::{Path, PathBuf};

fn coverage() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/coverage")
}

fn scan(detector: &SourceDetector) -> Vec<Finding> {
    detector
        .scan(&ScanRequest {
            root: coverage(),
            profile: ComplianceProfile::Anssi2026,
            excluded: Vec::new(),
            anonymize: false,
        })
        .expect("coverage directory should be scannable")
}

/// (algorithm, line, bits) for every finding, in source order.
fn summary(findings: &[Finding]) -> Vec<(String, u32, Option<u32>)> {
    let mut rows: Vec<_> = findings
        .iter()
        .map(|finding| {
            (
                finding.algorithm.as_str().to_owned(),
                finding.location.line.map_or(0, |line| line.get()),
                finding.strength.bits().map(|bits| bits.get()),
            )
        })
        .collect();
    rows.sort_by_key(|row| row.1);
    rows
}

fn row(id: &str, line: u32, bits: Option<u32>) -> (String, u32, Option<u32>) {
    (id.to_owned(), line, bits)
}

#[test]
fn python_idioms_are_reported_literally() {
    let found = summary(&scan(&SourceDetector::python()));
    assert_eq!(
        found,
        vec![
            row("MD5", 8, None),
            row("RSA-KEY-TRANSPORT", 9, Some(1024)),
            // key_size=bits is a variable: no size is invented.
            row("RSA-KEY-TRANSPORT", 10, None),
            row("ECDH", 11, None),
            row("RSA-KEY-TRANSPORT", 12, Some(3072)),
            row("3DES", 13, None),
            row("RSA-SIGNATURE", 14, None),
            // HS256 (HMAC) is not in the registry, algorithm=alg is a variable.
            row("ML-KEM-768", 17, None),
            row("ML-DSA-87", 18, None),
        ]
    );
}

#[test]
fn javascript_idioms_are_reported_literally() {
    let found = summary(&scan(&SourceDetector::javascript()));
    assert_eq!(
        found,
        vec![
            row("RSA-KEY-TRANSPORT", 3, Some(2048)),
            row("RSA-KEY-TRANSPORT", 4, None),
            row("MD5", 5, None),
            row("RSA-SIGNATURE", 6, None),
            row("AES-128-GCM", 7, None),
            row("3DES", 8, None),
            row("RC4", 9, None),
            row("ECDSA", 10, None),
        ]
    );
}

#[test]
fn go_idioms_are_reported_literally() {
    let found = summary(&scan(&SourceDetector::go()));
    assert_eq!(
        found,
        vec![
            row("MD5", 12, None),
            row("3DES", 13, None),
            row("RSA-KEY-TRANSPORT", 14, Some(1024)),
            row("RSA-KEY-TRANSPORT", 15, None),
            row("ML-KEM-1024", 16, None),
        ]
    );
}

#[test]
fn post_quantum_adoption_is_informational() {
    for finding in scan(&SourceDetector::python())
        .iter()
        .chain(scan(&SourceDetector::go()).iter())
    {
        if finding.algorithm.as_str().starts_with("ML-") {
            assert_eq!(finding.severity, Severity::Informational);
            assert!(finding.remediation.is_none());
        }
    }
}

#[test]
fn a_small_modulus_scores_above_a_large_one() {
    let findings = scan(&SourceDetector::python());
    let score = |bits: u32| {
        findings
            .iter()
            .find(|finding| finding.strength.bits().map(|b| b.get()) == Some(bits))
            .map(|finding| finding.score.value())
            .expect("finding with that size")
    };
    assert!(score(1024) > score(3072));
    assert!(findings
        .iter()
        .all(|finding| !matches!(finding.strength, KeyStrength::NamedCurve { .. })));
}
