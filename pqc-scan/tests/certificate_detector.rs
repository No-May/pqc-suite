//! End-to-end scan of the certificate fixtures.
//!
//! The fixtures are real certificates generated with OpenSSL, not hand-written
//! byte strings: a decoder that only ever sees input shaped by the same person
//! who wrote it proves very little.
#![allow(clippy::expect_used, unused_crate_dependencies)]

use pqc_core::compliance::ComplianceProfile;
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::finding::{Finding, Severity};
use pqc_scan::CertificateDetector;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn certificates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/certificates")
}

fn request(root: PathBuf, anonymize: bool) -> ScanRequest {
    ScanRequest {
        root,
        profile: ComplianceProfile::Anssi2026,
        excluded: Vec::new(),
        anonymize,
    }
}

fn scan(root: PathBuf, anonymize: bool) -> Vec<Finding> {
    CertificateDetector::new()
        .scan(&request(root, anonymize))
        .expect("fixtures should be scannable")
}

fn algorithms(findings: &[Finding]) -> BTreeSet<String> {
    findings
        .iter()
        .map(|finding| finding.algorithm.as_str().to_owned())
        .collect()
}

#[test]
fn reads_both_the_signature_and_the_public_key() {
    let findings = scan(certificates().join("rsa-sha256.pem"), false);
    let found = algorithms(&findings);

    // sha256WithRSAEncryption names two primitives, and the subject key names a
    // third. A detector reporting only the signature would miss the key that
    // has to be rotated.
    assert!(
        found.contains("RSA-SIGNATURE"),
        "signature missing: {found:?}"
    );
    assert!(found.contains("SHA-256"), "digest missing: {found:?}");
    assert!(
        found.contains("RSA-KEY-TRANSPORT"),
        "public key missing: {found:?}"
    );
}

#[test]
fn a_sha1_signature_is_reported_as_such() {
    // The reason this detector splits the composite OID: on a certificate,
    // SHA-1 is a present-day finding, not a quantum one.
    let findings = scan(certificates().join("rsa-sha1.pem"), false);
    let sha1 = findings
        .iter()
        .find(|finding| finding.algorithm.as_str() == "SHA-1")
        .expect("SHA-1 should be reported");
    assert_eq!(sha1.severity, Severity::High);
}

#[test]
fn an_elliptic_curve_certificate_names_ecdsa_and_ecdh() {
    let findings = scan(certificates().join("ecdsa-p256.pem"), false);
    let found = algorithms(&findings);
    assert!(found.contains("ECDSA"), "signature missing: {found:?}");
    // id-ecPublicKey does not say whether the key signs or agrees; the registry
    // files it under key exchange, see the modelling note in ARCHITECTURE.md.
    assert!(found.contains("ECDH"), "public key missing: {found:?}");
}

#[test]
fn the_der_form_gives_the_same_result_as_the_pem_form() {
    // The two fixtures are the same certificate in two encodings. The decoder
    // chooses by content, not by extension, so this must hold.
    let pem = algorithms(&scan(certificates().join("ecdsa-p256.pem"), false));
    let der = algorithms(&scan(certificates().join("ecdsa-p256.der"), false));
    assert_eq!(pem, der);
}

#[test]
fn a_chain_is_read_whole() {
    let chain = scan(certificates().join("chain.pem"), false);
    let found = algorithms(&chain);
    assert!(found.contains("RSA-KEY-TRANSPORT"));
    assert!(found.contains("ECDSA"));
}

#[test]
fn no_finding_ever_carries_an_excerpt() {
    // A .pem file holds the private key next to the certificate as often as
    // not. This detector must never copy bytes out of one.
    for finding in scan(certificates(), false) {
        assert!(
            finding.evidence.is_none(),
            "a certificate finding carried an excerpt"
        );
    }
}

#[test]
fn findings_have_no_line_or_column() {
    for finding in scan(certificates(), false) {
        assert!(finding.location.line.is_none());
        assert!(finding.location.column.is_none());
    }
}

#[test]
fn a_junk_file_in_a_directory_is_skipped() {
    // broken.pem is not a certificate. One bad entry must not void an
    // inventory: the walk keeps going.
    let findings = scan(certificates(), false);
    assert!(!findings.is_empty());
    for finding in &findings {
        let path = finding.location.path.display().to_string();
        assert!(!path.ends_with("broken.pem"), "junk produced a finding");
    }
}

#[test]
fn a_junk_file_named_as_the_target_is_an_error() {
    // Asking for that one file is a different question from walking a tree.
    let error = CertificateDetector::new()
        .scan(&request(certificates().join("broken.pem"), false))
        .expect_err("a non-certificate target should fail");
    assert_eq!(error.code(), 1101);
}

#[test]
fn every_finding_comes_from_the_certificate_detector() {
    for finding in scan(certificates(), false) {
        assert_eq!(finding.detector, DetectorKind::Certificate);
    }
}

#[test]
fn identifiers_are_unique_within_a_scan() {
    let findings = scan(certificates(), false);
    let ids: BTreeSet<&str> = findings.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(
        ids.len(),
        findings.len(),
        "two findings share an identifier"
    );
}

#[test]
fn a_scan_is_reproducible() {
    assert_eq!(scan(certificates(), false), scan(certificates(), false));
}

#[test]
fn anonymise_replaces_the_file_names() {
    for finding in scan(certificates(), true) {
        let rendered = finding.location.path.display().to_string();
        assert!(
            !rendered.contains("rsa-sha1"),
            "a file name survived anonymisation: {rendered}"
        );
    }
}
