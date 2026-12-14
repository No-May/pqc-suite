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
            ("ML-DSA-65".to_owned(), "unknown".to_owned()),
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
