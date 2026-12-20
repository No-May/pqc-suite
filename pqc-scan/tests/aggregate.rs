//! Integration tests for `pqc-scan aggregate` (ADR-047).
#![allow(unused_crate_dependencies)]
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    missing_docs
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pqc-scan")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-aggregate-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_pqc(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("pqc-scan runs")
}

fn create_repo_alpha(root: &Path) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    // Legacy RSA + MD5 in Rust source
    std::fs::write(
        root.join("src/crypto.rs"),
        "fn f(rng: &mut Rng) {\n    let _ = RsaPrivateKey::new(rng, 2048);\n    let _ = Sha1::new();\n}\n",
    )
    .unwrap();
    // Cargo.lock with shared library (openssl) + alpha-only library (ring)
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.64\"\n\n[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\n",
    )
    .unwrap();
    // Context file assigning P1 priority (internet + long confidentiality + Mosca exposed)
    std::fs::write(
        root.join("pqc.toml"),
        "version = 1\n\n[risk]\ncrqc_horizon_years = 10\ncrqc_horizon_source = \"test\"\n\n[[component]]\nname = \"alpha-auth\"\npaths = [\"src/**\"]\nconfidentiality_years = 15\nmigration_years = 3\nexposure = \"internet\"\nsensitivity = \"secret\"\nsensitivity_level = \"restricted\"\n",
    )
    .unwrap();
}

fn create_repo_beta(root: &Path) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    // Legacy SHA-1 + ECDSA in Rust source
    std::fs::write(
        root.join("src/sign.rs"),
        "fn g(rng: &mut Rng) {\n    let _ = ed25519_dalek::SigningKey::generate(rng);\n    let _ = EphemeralSecret::random(rng);\n}\n",
    )
    .unwrap();
    // Cargo.lock with shared library (openssl 0.10.64) + beta-only library (rustls)
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.64\"\n\n[[package]]\nname = \"rustls\"\nversion = \"0.23.19\"\n",
    )
    .unwrap();
}

fn generate_json_report(repo: &Path, out_file: &Path, extra: &[&str]) {
    let mut cmd = Command::new(bin());
    cmd.args(["--format", "json", "--as-of", "2026-12-14"]);
    cmd.args(extra);
    cmd.arg(repo);
    let output = cmd.output().expect("scan json runs");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "scan json failed: status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::write(out_file, &output.stdout).expect("write report.json");
}

fn generate_evidence_bundle(repo: &Path, out_dir: &Path, extra: &[&str]) {
    let mut cmd = Command::new(bin());
    cmd.arg("evidence")
        .arg("--out")
        .arg(out_dir)
        .args(["--as-of", "2026-12-14"]);
    cmd.args(extra);
    cmd.arg(repo);
    let output = cmd.output().expect("evidence runs");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "evidence failed: status={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn aggregates_json_and_evidence_in_all_formats() {
    let work = temp_dir("all-formats");
    let alpha = work.join("repo-alpha");
    let beta = work.join("repo-beta");
    create_repo_alpha(&alpha);
    create_repo_beta(&beta);

    let alpha_report = work.join("alpha-report.json");
    let beta_evidence = work.join("beta-evidence");
    generate_json_report(&alpha, &alpha_report, &[]);
    generate_evidence_bundle(&beta, &beta_evidence, &[]);

    let a_str = alpha_report.to_str().unwrap();
    let b_str = beta_evidence.to_str().unwrap();

    // 1. JSON format
    let json_out = run_pqc(&["aggregate", "--format", "json", a_str, b_str]);
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_text = String::from_utf8(json_out.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(doc["schema"], "pqc-scan-aggregate/1");
    assert_eq!(doc["summary"]["repositories"], 2);
    assert!(doc["summary"]["findings"].as_u64().unwrap() >= 3);
    assert!(doc["warnings"].as_array().unwrap().is_empty());

    let sources = doc["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0]["source"], "repo-alpha");
    assert_eq!(sources[0]["inputKind"], "json-report");
    assert_eq!(sources[1]["source"], "repo-beta");
    assert_eq!(sources[1]["inputKind"], "evidence-bundle");
    assert_eq!(sources[1]["rulesSha256"].as_str().unwrap().len(), 64);
    assert!(sources[1]["fileCount"].as_u64().unwrap() >= 2);

    // Every finding is attributed to a source
    let findings = doc["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["source"] == "repo-alpha"));
    assert!(findings.iter().any(|f| f["source"] == "repo-beta"));

    // P1 priority from repo-alpha's pqc.toml is consolidated
    assert!(doc["summary"]["priorities"]["P1"].as_u64().unwrap() >= 1);
    assert!(!doc["topFindings"].as_array().unwrap().is_empty());

    // Consolidated library inventory deduplicates openssl 0.10.64 across both repos
    let libs = doc["libraries"].as_array().unwrap();
    let openssl = libs
        .iter()
        .find(|l| l["name"] == "openssl" && l["version"] == "0.10.64")
        .expect("openssl deduplicated");
    assert_eq!(
        openssl["sources"],
        serde_json::json!(["repo-alpha", "repo-beta"])
    );

    // 2. Text format
    let text_out = run_pqc(&["aggregate", a_str, b_str]);
    assert_eq!(text_out.status.code(), Some(0));
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("pqc-scan aggregate: 2 repositories"));
    assert!(text.contains("repo-alpha"));
    assert!(text.contains("repo-beta"));
    assert!(text.contains("consolidated cryptographic libraries"));

    // 3. HTML format
    let html_out = run_pqc(&["aggregate", "--format", "html", a_str, b_str]);
    assert_eq!(html_out.status.code(), Some(0));
    let html = String::from_utf8(html_out.stdout).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("@media print"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script"));
    assert!(html.contains("repo-alpha"));
    assert!(html.contains("repo-beta"));
    assert!(html.contains("Consolidated cryptographic libraries"));

    // 4. CSV format
    let csv_out = run_pqc(&["aggregate", "--format", "csv", a_str, b_str]);
    assert_eq!(csv_out.status.code(), Some(0));
    let csv = String::from_utf8(csv_out.stdout).unwrap();
    assert!(csv.starts_with("\u{feff}source,id,detector,algorithm,"));
    assert!(csv.contains("\r\nrepo-alpha,"));
    assert!(csv.contains("\r\nrepo-beta,"));

    // 5. CBOM format
    let cbom_out = run_pqc(&["aggregate", "--format", "cbom", a_str, b_str]);
    assert_eq!(cbom_out.status.code(), Some(0));
    let cbom_doc: serde_json::Value =
        serde_json::from_slice(&cbom_out.stdout).expect("valid cbom json");
    assert_eq!(cbom_doc["bomFormat"], "CycloneDX");
    assert_eq!(cbom_doc["specVersion"], "1.6");
    let components = cbom_doc["components"].as_array().unwrap();
    assert!(components
        .iter()
        .any(|c| c["type"] == "cryptographic-asset"));
    let cbom_openssl = components
        .iter()
        .find(|c| c["type"] == "library" && c["name"] == "openssl")
        .expect("openssl in cbom");
    let props = cbom_openssl["properties"].as_array().unwrap();
    assert!(props
        .iter()
        .any(|p| p["name"] == "pqc-scan:sources" && p["value"] == "repo-alpha, repo-beta"));

    // 6. --out writes identical bytes
    let out_file = work.join("consolidated.json");
    let file_out = run_pqc(&[
        "aggregate",
        "--format",
        "json",
        "--out",
        out_file.to_str().unwrap(),
        a_str,
        b_str,
    ]);
    assert_eq!(file_out.status.code(), Some(0));
    assert!(file_out.stdout.is_empty());
    let written = std::fs::read_to_string(&out_file).unwrap();
    assert_eq!(written, json_text);
}

#[test]
fn computes_previous_delta_for_new_and_resolved_findings() {
    let work = temp_dir("delta");
    let alpha = work.join("repo-alpha");
    let beta = work.join("repo-beta");
    create_repo_alpha(&alpha);
    create_repo_beta(&beta);

    let alpha_report = work.join("alpha.json");
    let beta_report = work.join("beta.json");
    generate_json_report(&alpha, &alpha_report, &[]);
    generate_json_report(&beta, &beta_report, &[]);

    let prev_path = work.join("prev-aggregate.json");
    let first = run_pqc(&[
        "aggregate",
        "--format",
        "json",
        "--out",
        prev_path.to_str().unwrap(),
        alpha_report.to_str().unwrap(),
        beta_report.to_str().unwrap(),
    ]);
    assert_eq!(first.status.code(), Some(0));

    // Mutate repo-alpha: drop MD5, add DES -> 1 resolved, 1 new
    std::fs::write(
        alpha.join("src/crypto.rs"),
        "fn f(rng: &mut Rng) {\n    let _ = RsaPrivateKey::new(rng, 2048);\n    let _ = Sha256::new();\n    let _ = Aes256Gcm::new(key.into());\n}\n",
    )
    .unwrap();
    generate_json_report(&alpha, &alpha_report, &[]);

    let second = run_pqc(&[
        "aggregate",
        "--format",
        "json",
        "--previous",
        prev_path.to_str().unwrap(),
        alpha_report.to_str().unwrap(),
        beta_report.to_str().unwrap(),
    ]);
    assert_eq!(second.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    let delta = &doc["delta"];
    assert!(delta["newFindings"].as_u64().unwrap() >= 1);
    assert!(delta["resolvedFindings"].as_u64().unwrap() >= 1);
    let prev_total = delta["previousTotal"].as_i64().unwrap();
    let curr_total = delta["currentTotal"].as_i64().unwrap();
    assert_eq!(
        delta["totalDelta"].as_i64().unwrap(),
        curr_total - prev_total
    );

    let alpha_delta = delta["bySource"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["source"] == "repo-alpha")
        .expect("repo-alpha in bySource");
    assert!(alpha_delta["new"].as_u64().unwrap() >= 1);
    assert!(alpha_delta["resolved"].as_u64().unwrap() >= 1);

    let beta_delta = delta["bySource"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["source"] == "repo-beta")
        .expect("repo-beta in bySource");
    assert_eq!(beta_delta["new"], 0);
    assert_eq!(beta_delta["resolved"], 0);

    // Text and HTML also render delta cleanly
    let text = run_pqc(&[
        "aggregate",
        "--previous",
        prev_path.to_str().unwrap(),
        alpha_report.to_str().unwrap(),
        beta_report.to_str().unwrap(),
    ]);
    assert_eq!(text.status.code(), Some(0));
    assert!(String::from_utf8(text.stdout)
        .unwrap()
        .contains("delta vs "));

    let html = run_pqc(&[
        "aggregate",
        "--format",
        "html",
        "--previous",
        prev_path.to_str().unwrap(),
        alpha_report.to_str().unwrap(),
        beta_report.to_str().unwrap(),
    ]);
    assert_eq!(html.status.code(), Some(0));
    assert!(String::from_utf8(html.stdout)
        .unwrap()
        .contains("Trend vs previous aggregate"));
}

#[test]
fn warns_on_mixed_profiles_and_as_of_dates_and_disambiguates_duplicates() {
    let work = temp_dir("mixed");
    let first_dir = work.join("one").join("shared-name");
    let second_dir = work.join("two").join("shared-name");
    create_repo_alpha(&first_dir);
    create_repo_beta(&second_dir);

    let r1 = work.join("r1.json");
    let r2 = work.join("r2.json");
    generate_json_report(&first_dir, &r1, &["--profile", "anssi-2026"]);
    let out2 = Command::new(bin())
        .args([
            "--format",
            "json",
            "--profile",
            "nist-fips-203",
            "--as-of",
            "2026-06-01",
        ])
        .arg(&second_dir)
        .output()
        .expect("scan 2");
    assert!(matches!(out2.status.code(), Some(0 | 1)));
    std::fs::write(&r2, &out2.stdout).unwrap();

    let agg = run_pqc(&[
        "aggregate",
        "--format",
        "json",
        r1.to_str().unwrap(),
        r2.to_str().unwrap(),
    ]);
    assert_eq!(agg.status.code(), Some(0));
    let stderr = String::from_utf8(agg.stderr).unwrap();
    assert!(stderr.contains("mixed compliance profiles"));
    assert!(stderr.contains("mixed --as-of reference dates"));

    let doc: serde_json::Value = serde_json::from_slice(&agg.stdout).unwrap();
    assert_eq!(doc["warnings"].as_array().unwrap().len(), 2);
    assert_eq!(doc["sources"][0]["source"], "shared-name#1");
    assert_eq!(doc["sources"][0]["profile"], "anssi-2026");
    assert_eq!(doc["sources"][1]["source"], "shared-name#2");
    assert_eq!(doc["sources"][1]["profile"], "nist-fips-203");
}

#[test]
fn rejects_invalid_inputs_with_exit_code_2() {
    let work = temp_dir("errors");
    let bad_json = work.join("bad.json");
    std::fs::write(&bad_json, "{ not valid json").unwrap();

    let wrong_tool = work.join("other.json");
    std::fs::write(&wrong_tool, r#"{"tool":"other-scanner","findings":[]}"#).unwrap();

    let empty_dir = work.join("empty-evidence");
    std::fs::create_dir_all(&empty_dir).unwrap();

    // No inputs
    assert_eq!(run_pqc(&["aggregate"]).status.code(), Some(2));
    // Non-existent input
    assert_eq!(
        run_pqc(&["aggregate", work.join("missing.json").to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    // Malformed JSON
    assert_eq!(
        run_pqc(&["aggregate", bad_json.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    // Wrong tool JSON
    assert_eq!(
        run_pqc(&["aggregate", wrong_tool.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    // Directory missing report.json
    assert_eq!(
        run_pqc(&["aggregate", empty_dir.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    // Invalid format
    assert_eq!(
        run_pqc(&["aggregate", "--format", "xml", bad_json.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    // Invalid --previous
    let valid_repo = work.join("valid-repo");
    create_repo_beta(&valid_repo);
    let valid_report = work.join("valid.json");
    generate_json_report(&valid_repo, &valid_report, &[]);
    assert_eq!(
        run_pqc(&[
            "aggregate",
            "--previous",
            wrong_tool.to_str().unwrap(),
            valid_report.to_str().unwrap()
        ])
        .status
        .code(),
        Some(2)
    );
    // --help exits 0
    let help = run_pqc(&["aggregate", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8(help.stdout)
        .unwrap()
        .contains("pqc-scan aggregate"));
}

#[test]
fn aggregation_is_byte_identical_across_replays() {
    let work = temp_dir("determinism");
    let alpha = work.join("repo-alpha");
    let beta = work.join("repo-beta");
    create_repo_alpha(&alpha);
    create_repo_beta(&beta);

    let a_report = work.join("alpha.json");
    let b_evidence = work.join("beta-evidence");
    generate_json_report(&alpha, &a_report, &[]);
    generate_evidence_bundle(&beta, &b_evidence, &[]);

    let a = a_report.to_str().unwrap();
    let b = b_evidence.to_str().unwrap();
    for fmt in ["text", "json", "html", "csv", "cbom"] {
        let first = run_pqc(&["aggregate", "--format", fmt, a, b]);
        let second = run_pqc(&["aggregate", "--format", fmt, a, b]);
        assert_eq!(first.status.code(), Some(0));
        assert_eq!(second.status.code(), Some(0));
        assert_eq!(
            first.stdout, second.stdout,
            "format {fmt} is not deterministic"
        );
    }
}

#[test]
fn ingests_verdict_remediation_and_probe_reports_and_neutralizes_csv_formulas() {
    use pqc_scan::probe::ssh::wrap_ssh_packet;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::thread;

    let work = temp_dir("compat-remediation-and-probe");
    let alpha = work.join("repo-alpha");
    create_repo_alpha(&alpha);

    // 1. Static report with profile-specific verdictRemediation (ADR-049 / #14)
    let static_json = work.join("static.json");
    generate_json_report(&alpha, &static_json, &["--profile", "anssi-2026"]);
    let static_text = std::fs::read_to_string(&static_json).unwrap();
    assert!(
        static_text.contains("verdictRemediation"),
        "expected static report to carry verdictRemediation from ADR-049"
    );

    // 2. Live loopback SSH probe JSON report (ADR-048 / #16)
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.9\r\n");
            let mut payload = Vec::new();
            payload.push(20); // SSH_MSG_KEXINIT
            payload.extend_from_slice(&[0u8; 16]);
            for list in [
                "mlkem768x25519-sha256",
                "ssh-ed25519",
                "aes256-gcm@openssh.com",
                "aes256-gcm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha2-256",
                "none",
                "none",
                "",
                "",
            ] {
                let bytes = list.as_bytes();
                payload.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
                payload.extend_from_slice(bytes);
            }
            payload.push(0);
            payload.extend_from_slice(&0u32.to_be_bytes());
            let _ = stream.write_all(&wrap_ssh_packet(&payload));
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
            let mut drain = [0u8; 256];
            while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
        }
    });

    let target = format!("ssh://127.0.0.1:{port}");
    let probe_out = run_pqc(&[
        "probe",
        "--protocol",
        "ssh",
        "--format",
        "json",
        "--profile",
        "anssi-2026",
        "--as-of",
        "2026-06-01",
        &target,
    ]);
    server.join().unwrap();
    assert!(
        matches!(probe_out.status.code(), Some(0 | 1)),
        "probe failed: {}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probe_json = work.join("probe.json");
    std::fs::write(&probe_json, &probe_out.stdout).unwrap();

    // 3. Synthetic report with a formula-like path to verify CSV neutralization
    let formula_json = work.join("formula.json");
    std::fs::write(
        &formula_json,
        r#"{
  "tool": "pqc-scan",
  "version": "0.2.0",
  "profile": "anssi-2026",
  "root": "=HYPERLINK(\"https://evil.example\",\"x\")",
  "compliance": { "profile": "anssi-2026", "asOf": "2026-06-01" },
  "findings": [
    {
      "id": "F-1",
      "detector": "static",
      "algorithm": "RSA",
      "severity": "high",
      "score": 80,
      "path": "=CMD|' /C calc'!A0",
      "verdict": "non-compliant"
    }
  ]
}"#,
    )
    .unwrap();

    let s_arg = static_json.to_str().unwrap();
    let p_arg = probe_json.to_str().unwrap();
    let f_arg = formula_json.to_str().unwrap();

    // JSON aggregation must ingest all three cleanly
    let agg_json = run_pqc(&["aggregate", "--format", "json", s_arg, p_arg, f_arg]);
    assert_eq!(
        agg_json.status.code(),
        Some(0),
        "aggregate json failed: {}",
        String::from_utf8_lossy(&agg_json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&agg_json.stdout).unwrap();
    assert_eq!(parsed["sources"].as_array().unwrap().len(), 3);
    assert!(parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["detector"] == "runtime"));

    // CSV aggregation must neutralize formula introducers
    let agg_csv = run_pqc(&["aggregate", "--format", "csv", f_arg]);
    assert_eq!(agg_csv.status.code(), Some(0));
    let csv_text = String::from_utf8(agg_csv.stdout).unwrap();
    assert!(
        csv_text.contains("'=CMD|' /C calc'!A0"),
        "expected formula path to be neutralized with apostrophe in CSV: {csv_text}"
    );

    // HTML & CBOM must succeed cleanly on mixed static + probe inputs
    for fmt in ["text", "html", "cbom"] {
        let out = run_pqc(&["aggregate", "--format", fmt, s_arg, p_arg]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "aggregate {fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
