//! `pqc-scan evidence`: bundle content and byte-for-byte reproducibility.
#![allow(unused_crate_dependencies)]
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    missing_docs
)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn bundle(out: &Path, extra: &[&str]) {
    let status = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .arg("evidence")
        .arg("--out")
        .arg(out)
        .args(["--as-of", "2026-12-14"])
        .args(extra)
        .arg(fixtures())
        .status()
        .expect("pqc-scan runs");
    // Fixtures carry broken primitives: exit 1 is the CI contract, not a failure.
    assert!(matches!(status.code(), Some(0 | 1)), "status {status:?}");
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-evidence-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn same_inputs_and_as_of_give_a_byte_identical_bundle() {
    let (first, second) = (temp("a"), temp("b"));
    bundle(&first, &[]);
    bundle(&second, &[]);
    for name in [
        "manifest.json",
        "report.json",
        "report.sarif",
        "report.html",
        "cbom.cdx.json",
    ] {
        let left = std::fs::read(first.join(name)).expect(name);
        let right = std::fs::read(second.join(name)).expect(name);
        assert_eq!(left, right, "{name} differs between two identical runs");
    }
}

#[test]
fn the_manifest_pins_what_an_auditor_needs() {
    let out = temp("m");
    bundle(&out, &[]);
    let text = std::fs::read_to_string(out.join("manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(manifest["schema"], "pqc-scan-evidence/1");
    assert_eq!(manifest["scan"]["asOf"], "2026-12-14");
    assert_eq!(manifest["tool"]["binarySha256"].as_str().unwrap().len(), 64);
    assert_eq!(manifest["tool"]["rulesSha256"].as_str().unwrap().len(), 64);

    // Every report listed with the hash of the bytes actually written.
    for output in manifest["outputs"].as_array().unwrap() {
        let name = output["file"].as_str().unwrap();
        let bytes = std::fs::read(out.join(name)).unwrap();
        let digest = sha256_hex(&bytes);
        assert_eq!(output["sha256"], digest.as_str(), "{name}");
    }

    // Every input file hashed, and the bundle never hashes itself.
    let files = manifest["inputs"]["files"].as_array().unwrap();
    assert!(files.iter().any(|f| f["path"] == "legacy_crypto.rs"));
    let legacy = std::fs::read(fixtures().join("legacy_crypto.rs")).unwrap();
    let entry = files
        .iter()
        .find(|f| f["path"] == "legacy_crypto.rs")
        .unwrap();
    assert_eq!(entry["sha256"], sha256_hex(&legacy).as_str());

    // Mapping: four profiles per finding, phrased as relevance.
    let mapping = &manifest["regulatoryMapping"];
    assert!(mapping["disclaimer"]
        .as_str()
        .unwrap()
        .starts_with("Relevant to, not compliance"));
    let first = &mapping["findings"][0]["relevantTo"];
    assert_eq!(first.as_array().unwrap().len(), 4);
    assert!(mapping["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["clause"] == "Article 21(2), point (h)"));
}

#[test]
fn file_hashes_can_be_omitted_and_anonymize_omits_them() {
    for (name, flag) in [("none", "--file-hashes=none"), ("anon", "--anonymize")] {
        let out = temp(name);
        bundle(&out, &[flag]);
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest["inputs"]["fileHashes"], "omitted");
        assert!(manifest["inputs"]["files"].as_array().unwrap().is_empty());
    }
}

#[test]
fn a_missing_out_is_a_usage_error() {
    let status = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .args(["evidence"])
        .arg(fixtures())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
}

/// Independent SHA-256 through the system tool would be platform-dependent;
/// the expected value of the empty-input and "abc" cases is checked in the
/// unit tests, so the binary's own algorithm is trusted here only through
/// the cross-check with a second run of the manifest writer.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The bundle honours pqc.toml exactly like a plain run (ADR-034, ADR-040):
/// a declared hybrid site is exempt by default, blocking under
/// --strict-declarations, and the manifest records the context applied.
#[test]
fn evidence_honours_the_declared_context_and_strict_declarations() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/context/hybrid-only");
    let evidence = |out: &Path, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
            .arg("evidence")
            .arg("--out")
            .arg(out)
            .args(["--as-of", "2026-12-14", "--file-hashes", "none"])
            .args(extra)
            .arg(&root)
            .status()
            .expect("pqc-scan runs")
            .code()
    };
    let (lenient_dir, strict_dir) = (temp("ctx-lenient"), temp("ctx-strict"));
    assert_eq!(evidence(&lenient_dir, &[]), Some(0));
    assert_eq!(evidence(&strict_dir, &["--strict-declarations"]), Some(1));

    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(lenient_dir.join("manifest.json")).expect("manifest"),
    )
    .expect("JSON");
    let text = manifest.to_string();
    assert!(text.contains("pqc.toml"), "{text}");
    assert!(text.contains("\"strictDeclarations\":\"no\""), "{text}");
    let report = std::fs::read_to_string(lenient_dir.join("report.json")).expect("report");
    let report: serde_json::Value = serde_json::from_str(&report).expect("JSON");
    assert_eq!(report["declarationOnlyUndetermined"]["count"], 1);
    let _ = std::fs::remove_dir_all(&lenient_dir);
    let _ = std::fs::remove_dir_all(&strict_dir);
}

/// The bundle runs every detector a plain scan runs: Terraform keys,
/// configuration files and the library inventory all reach the reports
/// (ADR-035, ADR-037, ADR-039, ADR-040).
#[test]
fn evidence_carries_terraform_config_findings_and_the_library_inventory() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let root = temp("detectors-root");
    std::fs::create_dir_all(&root).expect("root");
    std::fs::copy(tests.join("terraform/main.tf"), root.join("main.tf")).expect("main.tf");
    std::fs::copy(
        tests.join("config/nginx/nginx.conf"),
        root.join("nginx.conf"),
    )
    .expect("nginx.conf");
    std::fs::copy(
        tests.join("dependencies/Cargo.lock"),
        root.join("Cargo.lock"),
    )
    .expect("Cargo.lock");
    let out = temp("detectors-out");
    let status = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .arg("evidence")
        .arg("--out")
        .arg(&out)
        .args([
            "--as-of",
            "2026-12-14",
            "--file-hashes",
            "none",
            "--no-context",
        ])
        .arg(&root)
        .status()
        .expect("pqc-scan runs");
    assert!(matches!(status.code(), Some(0 | 1)), "status {status:?}");

    let report: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(out.join("report.json")).expect("report.json"),
    )
    .expect("JSON");
    let paths: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["path"].as_str().map(str::to_owned))
        .collect();
    assert!(paths.iter().any(|p| p.ends_with("main.tf")), "{paths:?}");
    assert!(paths.iter().any(|p| p.ends_with("nginx.conf")), "{paths:?}");
    assert!(
        !report["components"]["items"]
            .as_array()
            .expect("library inventory in the bundle")
            .is_empty(),
        "{}",
        report["components"]
    );
    let cbom = std::fs::read_to_string(out.join("cbom.cdx.json")).expect("cbom");
    assert!(
        cbom.contains("\"library\""),
        "the CBOM carries library components"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn evidence_captures_cloud_iac_and_profile_remediations() {
    let root = temp("cloud-iac-root");
    let out = temp("cloud-iac-evidence");
    std::fs::create_dir_all(&root).expect("create root");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/terraform-cloud/main.tf"),
        root.join("main.tf"),
    )
    .expect("copy tf");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/config/cert-manager/certificates.yaml"),
        root.join("certificates.yaml"),
    )
    .expect("copy cert-manager");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/config/ingress/ingress.yaml"),
        root.join("ingress.yaml"),
    )
    .expect("copy ingress");

    let status = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .args([
            "evidence",
            "--out",
            out.to_str().expect("out"),
            "--profile",
            "cnsa-2.0",
            "--as-of",
            "2026-12-20",
            root.to_str().expect("root"),
        ])
        .output()
        .expect("run evidence");
    assert!(
        status.status.code() == Some(0) || status.status.code() == Some(1),
        "unexpected exit: {:?}",
        status
    );

    let json = std::fs::read_to_string(out.join("report.json")).expect("report.json");
    assert!(
        json.contains("azurerm_key_vault_key"),
        "missing azure finding"
    );
    assert!(
        json.contains("google_kms_crypto_key"),
        "missing gcp finding"
    );
    assert!(
        json.contains("cert-manager Certificate privateKey"),
        "missing cert-manager finding"
    );
    assert!(
        json.contains("ELBSecurityPolicy-TLS13-1-2-2021-06"),
        "missing ALB ingress finding"
    );
    assert!(
        json.contains("\"verdictRemediation\""),
        "missing verdictRemediation in json"
    );
    assert!(
        json.contains("Migrate to ML-DSA-87"),
        "missing CNSA 2.0 ML-DSA-87 remediation"
    );
    assert!(
        json.contains("Migrate to ML-KEM-1024"),
        "missing CNSA 2.0 ML-KEM-1024 remediation"
    );

    let sarif = std::fs::read_to_string(out.join("report.sarif")).expect("report.sarif");
    assert!(
        sarif.contains("\"verdictRemediation\""),
        "missing verdictRemediation in sarif"
    );

    let html = std::fs::read_to_string(out.join("report.html")).expect("report.html");
    assert!(
        html.contains("cnsa-2.0:"),
        "missing profile remediation in html"
    );
    assert!(
        html.contains("Migrate to ML-DSA-87"),
        "missing ML-DSA-87 in html"
    );

    // Also verify text and csv CLI outputs surface profile remediation.
    let text_out = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .args([
            "--profile",
            "anssi-2026",
            "--as-of",
            "2026-12-20",
            root.to_str().expect("root"),
        ])
        .output()
        .expect("run text");
    let text_str = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        text_str.contains("profile remediation (anssi-2026):"),
        "{text_str}"
    );
    assert!(
        text_str.contains("remediation source: ANSSI-"),
        "{text_str}"
    );

    let csv_out = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .args([
            "--format",
            "csv",
            "--profile",
            "cnsa-2.0",
            "--as-of",
            "2026-12-20",
            root.to_str().expect("root"),
        ])
        .output()
        .expect("run csv");
    let csv_str = String::from_utf8_lossy(&csv_out.stdout);
    assert!(csv_str.contains("verdict_remediation,verdict_remediation_reference"));
    assert!(csv_str.contains("Migrate to ML-DSA-87"));

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&out);
}

/// Both `--format html` and `evidence` (`report.html`) emit the same
/// self-contained interactive HTML report with strict CSP, filter attributes,
/// collapsible library inventory, and print-ready PDF rules (ADR-046).
#[test]
fn evidence_html_matches_standalone_format_and_is_interactive_and_printable() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let root = temp("interactive-html-root");
    std::fs::create_dir_all(&root).expect("root");
    std::fs::copy(tests.join("terraform/main.tf"), root.join("main.tf")).expect("main.tf");
    std::fs::copy(
        tests.join("dependencies/Cargo.lock"),
        root.join("Cargo.lock"),
    )
    .expect("Cargo.lock");

    let standalone = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .args(["--format", "html", "--as-of", "2026-12-20", "--no-context"])
        .arg(&root)
        .output()
        .expect("pqc-scan --format html runs");
    assert!(
        matches!(standalone.status.code(), Some(0 | 1)),
        "status {:?}",
        standalone.status
    );
    let standalone_html = String::from_utf8(standalone.stdout).expect("utf-8 html");

    let out = temp("interactive-html-out");
    let ev_status = Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .arg("evidence")
        .arg("--out")
        .arg(&out)
        .args([
            "--as-of",
            "2026-12-20",
            "--file-hashes",
            "none",
            "--no-context",
        ])
        .arg(&root)
        .status()
        .expect("pqc-scan evidence runs");
    assert!(
        matches!(ev_status.code(), Some(0 | 1)),
        "status {ev_status:?}"
    );

    let bundle_html = std::fs::read_to_string(out.join("report.html")).expect("report.html");
    assert_eq!(
        standalone_html, bundle_html,
        "--format html and evidence report.html must be byte-identical"
    );

    assert!(bundle_html.contains("Content-Security-Policy"));
    assert!(bundle_html.contains("default-src 'none'"));
    assert!(bundle_html.contains("id=\"pqc-toolbar\""));
    assert!(bundle_html.contains("id=\"pqc-print-btn\""));
    assert!(bundle_html.contains("Imprimer / PDF"));
    assert!(bundle_html.contains("@media print"));
    assert!(bundle_html.contains("@page"));
    assert!(bundle_html.contains("data-verdict=\""));
    assert!(bundle_html.contains("data-quantum=\""));
    assert!(bundle_html.contains("id=\"pqc-components\""));
    assert_eq!(bundle_html.matches("<script>").count(), 1);
    assert_eq!(bundle_html.matches("</script>").count(), 1);
    for forbidden in ["<script src=", "<link", "@import", "<img "] {
        assert!(!bundle_html.contains(forbidden), "unexpected {forbidden}");
    }

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&out);
}
