//! End-to-end scan of the language fixtures.
//!
//! `expect` is allowed here: a test signals failure by panicking, and a missing
//! fixture is a broken test rather than a case to handle.
//!
//! `unused_crate_dependencies` is allowed because the lint is evaluated per
//! target: an integration test binary links the whole crate but names only the
//! part of the dependency graph it uses directly.
#![allow(clippy::expect_used, unused_crate_dependencies)]

use pqc_core::compliance::ComplianceProfile;
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::finding::{Finding, Severity};
use pqc_scan::SourceDetector;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn request(root: PathBuf, anonymize: bool) -> ScanRequest {
    ScanRequest {
        root,
        profile: ComplianceProfile::Anssi2026,
        excluded: Vec::new(),
        anonymize,
    }
}

fn scan(anonymize: bool) -> Vec<Finding> {
    SourceDetector::python()
        .scan(&request(fixtures(), anonymize))
        .expect("fixtures directory should be scannable")
}

fn algorithms(findings: &[Finding]) -> BTreeSet<String> {
    findings
        .iter()
        .map(|finding| finding.algorithm.as_str().to_owned())
        .collect()
}

#[test]
fn finds_every_expected_primitive() {
    let findings = scan(false);
    let found = algorithms(&findings);

    for expected in [
        "SHA-1",
        "SHA-256",
        "RSA-KEY-TRANSPORT",
        "RSA-SIGNATURE",
        "ECDH",
        "DSA",
        "DH",
    ] {
        assert!(found.contains(expected), "{expected} was not detected");
    }
}

#[test]
fn reports_nothing_for_a_file_without_cryptography() {
    let findings = SourceDetector::python()
        .scan(&request(fixtures().join("no_crypto.py"), false))
        .expect("single file should be scannable");
    assert!(
        findings.is_empty(),
        "identifiers that merely look like crypto were reported: {findings:?}"
    );
}

#[test]
fn does_not_invent_an_aes_variant() {
    // AES is absent from the API table on purpose: the key length is a runtime
    // argument. Reporting either variant would be an invention.
    let found = algorithms(&scan(false));
    assert!(!found.iter().any(|id| id.starts_with("AES")));
}

#[test]
fn sha1_is_high_and_sha256_is_informational() {
    let findings = scan(false);

    let sha1 = findings
        .iter()
        .find(|finding| finding.algorithm.as_str() == "SHA-1")
        .expect("SHA-1 should be detected");
    let sha256 = findings
        .iter()
        .find(|finding| finding.algorithm.as_str() == "SHA-256")
        .expect("SHA-256 should be detected");

    assert_eq!(sha1.severity, Severity::High);
    assert_eq!(sha256.severity, Severity::Informational);
}

#[test]
fn an_ambiguous_generation_site_carries_a_caveat() {
    let findings = scan(false);
    let caveats: Vec<&str> = findings
        .iter()
        .filter_map(|finding| finding.remediation.as_ref())
        .filter_map(|remediation| remediation.caveat.as_deref())
        .collect();

    assert!(
        caveats.iter().any(|caveat| caveat.contains("usage")),
        "key generation should state that the usage is undetermined"
    );
}

#[test]
fn a_broken_asymmetric_primitive_is_migrated_by_hybridation() {
    // ANSSI-PG-083 sections 2.2.2 and 2.2.3: ML-KEM and ML-DSA alone do not
    // satisfy RegleSecuAsym. Recommending either of them bare would be
    // recommending a non compliant configuration.
    let findings = scan(false);
    let rsa = findings
        .iter()
        .find(|finding| finding.algorithm.as_str() == "RSA-KEY-TRANSPORT")
        .expect("RSA should be detected");
    let remediation = rsa.remediation.as_ref().expect("RSA needs a remediation");

    assert!(
        remediation.target.is_hybrid(),
        "a bare target was recommended"
    );
    assert_eq!(remediation.target.post_quantum().as_str(), "ML-KEM-768");
    assert_eq!(
        remediation.target.classical().map(|id| id.as_str()),
        Some("ECDH")
    );
}

#[test]
fn a_hash_migrates_without_hybridation() {
    // The rule only holds for asymmetric primitives. SHA-3 replaces SHA-1 alone.
    let findings = scan(false);
    let sha1 = findings
        .iter()
        .find(|finding| finding.algorithm.as_str() == "SHA-1")
        .expect("SHA-1 should be detected");
    let remediation = sha1
        .remediation
        .as_ref()
        .expect("SHA-1 needs a remediation");
    assert!(!remediation.target.is_hybrid());
    assert_eq!(remediation.target.post_quantum().as_str(), "SHA3-256");
}

#[test]
fn a_compliant_primitive_gets_no_remediation() {
    let findings = scan(false);
    let sha256 = findings
        .iter()
        .find(|finding| finding.algorithm.as_str() == "SHA-256")
        .expect("SHA-256 should be detected");
    assert!(sha256.remediation.is_none());
}

#[test]
fn findings_are_ordered_by_descending_score() {
    let findings = scan(false);
    let scores: Vec<u8> = findings
        .iter()
        .map(|finding| finding.score.value())
        .collect();
    let mut sorted = scores.clone();
    sorted.sort_unstable_by(|left, right| right.cmp(left));
    assert_eq!(scores, sorted);
}

#[test]
fn identifiers_are_unique_within_a_scan() {
    let findings = scan(false);
    let ids: BTreeSet<&str> = findings.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(
        ids.len(),
        findings.len(),
        "two findings share an identifier"
    );
}

#[test]
fn a_scan_is_reproducible() {
    let first = scan(false);
    let second = scan(false);
    assert_eq!(first, second, "two runs produced different reports");
}

#[test]
fn every_finding_comes_from_the_static_detector() {
    for finding in scan(false) {
        assert_eq!(finding.detector, DetectorKind::StaticSource);
    }
}

#[test]
fn anonymise_removes_paths_and_excerpts() {
    let findings = scan(true);
    assert!(!findings.is_empty(), "nothing to anonymise");

    for finding in &findings {
        assert!(
            finding.evidence.is_none(),
            "an excerpt survived anonymisation"
        );
        let rendered = finding.location.path.display().to_string();
        assert!(
            !rendered.contains("legacy_crypto"),
            "a file name survived anonymisation: {rendered}"
        );
    }
}

#[test]
fn an_excluded_path_is_skipped() {
    let mut skip_everything = request(fixtures(), false);
    skip_everything.excluded = vec![fixtures()];
    let findings = SourceDetector::python()
        .scan(&skip_everything)
        .expect("scannable");
    assert!(findings.is_empty());
}

#[test]
fn a_missing_root_is_an_error() {
    let missing = request(fixtures().join("does-not-exist"), false);
    let error = SourceDetector::python()
        .scan(&missing)
        .expect_err("a missing root should fail");
    assert_eq!(error.code(), 1001);
}

// --- JavaScript and TypeScript --------------------------------------------

fn javascript() -> Vec<Finding> {
    SourceDetector::javascript()
        .scan(&request(fixtures(), false))
        .expect("fixtures directory should be scannable")
}

#[test]
fn javascript_finds_every_expected_primitive() {
    let found = algorithms(&javascript());

    for expected in ["SHA-1", "SHA-256", "ECDH", "DH", "RSA-KEY-TRANSPORT"] {
        assert!(found.contains(expected), "{expected} was not detected");
    }
}

#[test]
fn javascript_reads_the_digest_from_the_literal_argument() {
    let findings = javascript();
    let sha1 = findings
        .iter()
        .filter(|finding| finding.algorithm.as_str() == "SHA-1")
        .count();

    // createHash('sha1') and subtle.digest('SHA-1'). The two remaining SHA-1
    // sites are a variable argument and a computed property; both resolve to
    // nothing on purpose.
    assert_eq!(sha1, 2, "unexpected SHA-1 count: {findings:#?}");
}

#[test]
fn javascript_reports_nothing_for_lookalikes() {
    let findings = SourceDetector::javascript()
        .scan(&request(fixtures().join("no_crypto.js"), false))
        .expect("fixture should be scannable");
    assert!(
        findings.is_empty(),
        "identifiers that merely look like crypto were reported: {findings:?}"
    );
}

#[test]
fn javascript_does_not_read_a_python_file() {
    // The two detectors share an engine; only the extension list separates
    // them. A leak here would double-count every finding in a mixed repository.
    for finding in javascript() {
        let path = finding.location.path.display().to_string();
        assert!(!path.ends_with(".py"), "a Python file was scanned: {path}");
    }
}

#[test]
fn typescript_reports_nothing_for_lookalikes() {
    let findings = SourceDetector::typescript()
        .scan(&request(fixtures().join("no_crypto.ts"), false))
        .expect("fixture should be scannable");
    assert!(
        findings.is_empty(),
        "identifiers that merely look like crypto were reported: {findings:?}"
    );
}

#[test]
fn typescript_reads_calls_through_type_annotations() {
    // Without this test, swapping the TSX grammar for a broken one, or
    // removing TypeScript from `lang::ALL`, would leave the suite green: the
    // only other TypeScript test checks for an absence of findings.
    let findings = SourceDetector::typescript()
        .scan(&request(fixtures().join("legacy_crypto.ts"), false))
        .expect("fixture should be scannable");
    let found = algorithms(&findings);

    assert!(found.contains("SHA-1"), "annotated call missed: {found:?}");
    assert!(
        found.contains("ECDH"),
        "annotated return type missed: {found:?}"
    );
    assert!(
        found.contains("SHA-256"),
        "generic function missed: {found:?}"
    );

    for finding in &findings {
        assert!(
            finding.id.as_str().starts_with("TS-"),
            "a TypeScript finding did not carry the TS prefix: {}",
            finding.id
        );
    }
}

#[test]
fn identifier_prefixes_separate_the_languages() {
    let python_ids: Vec<String> = scan(false)
        .iter()
        .map(|f| f.id.as_str().to_owned())
        .collect();
    let javascript_ids: Vec<String> = javascript()
        .iter()
        .map(|f| f.id.as_str().to_owned())
        .collect();

    assert!(python_ids.iter().all(|id| id.starts_with("PY-")));
    assert!(javascript_ids.iter().all(|id| id.starts_with("JS-")));
}

// --- Go and Rust -----------------------------------------------------------

fn go() -> Vec<Finding> {
    SourceDetector::go()
        .scan(&request(fixtures(), false))
        .expect("fixtures directory should be scannable")
}

fn rust() -> Vec<Finding> {
    SourceDetector::rust()
        .scan(&request(fixtures(), false))
        .expect("fixtures directory should be scannable")
}

#[test]
fn go_finds_every_expected_primitive() {
    let found = algorithms(&go());

    for expected in [
        "SHA-1",
        "SHA-256",
        "RSA-KEY-TRANSPORT",
        "RSA-SIGNATURE",
        "ECDSA",
        "ED25519",
        "ECDH",
    ] {
        assert!(
            found.contains(expected),
            "{expected} was not detected in Go"
        );
    }
}

#[test]
fn go_reports_nothing_for_a_lookalike_method() {
    // A local type with a `New` method named `sha1` is not the standard
    // library. Matching on the bare method name would flag it.
    let findings = SourceDetector::go()
        .scan(&request(fixtures().join("no_crypto.go"), false))
        .expect("single file should be scannable");
    assert!(
        findings.is_empty(),
        "identifiers that merely look like crypto were reported: {findings:?}"
    );
}

#[test]
fn go_does_not_read_a_rust_file() {
    // The five detectors share one engine; only the extension list separates
    // them. A grammar applied to the wrong language produces noise, not silence.
    let findings = SourceDetector::go()
        .scan(&request(fixtures().join("legacy_crypto.rs"), false))
        .expect("single file should be scannable");
    assert!(findings.is_empty(), "Go read a Rust file: {findings:?}");
}

#[test]
fn rust_finds_every_expected_primitive() {
    let found = algorithms(&rust());

    for expected in [
        "SHA-1",
        "SHA-256",
        "SHA3-256",
        "RSA-KEY-TRANSPORT",
        "ED25519",
        "ECDH",
        "AES-256-GCM",
    ] {
        assert!(
            found.contains(expected),
            "{expected} was not detected in Rust"
        );
    }
}

#[test]
fn rust_reports_nothing_for_a_lookalike_type() {
    let findings = SourceDetector::rust()
        .scan(&request(fixtures().join("no_crypto.rs"), false))
        .expect("single file should be scannable");
    assert!(
        findings.is_empty(),
        "identifiers that merely look like crypto were reported: {findings:?}"
    );
}

#[test]
fn a_turbofish_call_resolves_to_nothing_rather_than_to_a_guess() {
    // `Oaep::new::<Sha256>()` parses to a `generic_function`, which carries no
    // plain path. Under-reporting is the intended failure: a truncated callee
    // would attach a primitive to a call the file does not make.
    let sites = rust()
        .iter()
        .filter(|finding| finding.algorithm.as_str() == "RSA-SIGNATURE")
        .count();
    assert_eq!(sites, 0, "a turbofish call resolved to a primitive");
}

#[test]
fn a_digest_named_by_constant_resolves_to_nothing() {
    // `ring::digest::digest(&SHA256, ..)` names its algorithm through a
    // constant, not a literal. Reporting a value the file does not contain
    // would be an invention.
    let findings = SourceDetector::rust()
        .scan(&request(fixtures().join("legacy_crypto.rs"), false))
        .expect("single file should be scannable");
    let ring_line = findings
        .iter()
        .any(|finding| finding.location.line.is_some_and(|line| line.get() == 26));
    assert!(!ring_line, "a constant argument resolved to a primitive");
}

// --- Java ------------------------------------------------------------------

fn java() -> Vec<Finding> {
    SourceDetector::java()
        .scan(&request(fixtures(), false))
        .expect("fixtures directory should be scannable")
}

#[test]
fn java_finds_every_expected_primitive() {
    let found = algorithms(&java());

    for expected in [
        "SHA-1",
        "SHA-256",
        "RSA-SIGNATURE",
        "RSA-KEY-TRANSPORT",
        "ECDH",
        "ECDSA",
    ] {
        assert!(
            found.contains(expected),
            "{expected} was not detected in Java, found {found:?}"
        );
    }
}

#[test]
fn java_reports_nothing_for_a_lookalike_field() {
    let findings = SourceDetector::java()
        .scan(&request(fixtures().join("no_crypto.java"), false))
        .expect("single file should be scannable");
    assert!(
        findings.is_empty(),
        "identifiers that merely look like the JCA were reported: {findings:?}"
    );
}

#[test]
fn an_aes_transformation_resolves_to_nothing_rather_than_to_a_key_length() {
    // `Cipher.getInstance("AES/GCM/NoPadding")` names no key length: it lives in
    // the SecretKey passed to init(). AES-128 and AES-256 fall on opposite sides
    // of the Grover margin, so reporting either would be an invention.
    let found = algorithms(&java());

    assert!(
        !found.contains("AES-128-GCM") && !found.contains("AES-256-GCM"),
        "a bare AES transformation was given a key length: {found:?}"
    );
}

#[test]
fn a_transformation_still_resolves_its_first_segment() {
    // The counterpart of the test above: "RSA/ECB/OAEPPadding" does name a
    // primitive, and dropping the whole string would lose it.
    let found = algorithms(&java());
    assert!(
        found.contains("RSA-KEY-TRANSPORT"),
        "the RSA transformation was not resolved: {found:?}"
    );
}

#[test]
fn a_java_algorithm_named_by_variable_resolves_to_nothing() {
    // `MessageDigest.getInstance(name)` is the shape configuration-driven Java
    // takes, and it is the surface this detector cannot read. The limit is
    // documented rather than guessed around.
    let findings = java();
    let from_variable = findings
        .iter()
        .filter(|finding| finding.location.line == std::num::NonZeroU32::new(45))
        .count();
    assert_eq!(from_variable, 0, "a variable argument produced a finding");
}
