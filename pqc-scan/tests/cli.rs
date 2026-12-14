//! End-to-end runs of the `pqc-scan` binary.
//!
//! The JSON assertions go through `serde_json`. The writer in the binary is
//! hand-written, so checking its output with a string comparison would only
//! prove it matches itself; parsing it with an independent implementation is
//! what makes "valid JSON" a claim rather than an intention.
//! `indexing_slicing` is allowed here: `serde_json::Value` indexing returns
//! `Value::Null` for a missing key instead of panicking, so `document["tool"]`
//! is an assertion on a value, not an unchecked access.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unused_crate_dependencies
)]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// A fixture the detectors find nothing in.
fn no_crypto() -> String {
    fixtures()
        .join("no_crypto.py")
        .to_str()
        .expect("UTF-8")
        .to_owned()
}

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
        .args(arguments)
        .output()
        .expect("the binary should run")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("output should be UTF-8")
}

fn scan_json(extra: &[&str]) -> Value {
    let root = fixtures();
    let root = root.to_str().expect("fixture path should be UTF-8");
    let mut arguments = vec!["--format", "json", root];
    arguments.extend_from_slice(extra);
    let output = run(&arguments);
    serde_json::from_str(&stdout(&output)).expect("output should be valid JSON")
}

fn scan_cbom(extra: &[&str]) -> Value {
    let root = fixtures();
    let root = root.to_str().expect("fixture path should be UTF-8");
    let mut arguments = vec!["--format", "cbom", root];
    arguments.extend_from_slice(extra);
    let output = run(&arguments);
    serde_json::from_str(&stdout(&output)).expect("output should be valid JSON")
}

fn scan_sarif(extra: &[&str]) -> Value {
    let root = fixtures();
    let root = root.to_str().expect("fixture path should be UTF-8");
    let mut arguments = vec!["--format", "sarif", root];
    arguments.extend_from_slice(extra);
    let output = run(&arguments);
    serde_json::from_str(&stdout(&output)).expect("output should be valid JSON")
}

#[test]
fn the_sarif_output_is_ingestable() {
    // What a platform checks first: the envelope, one run, and a ruleId on
    // every result that matches a declared rule. A SARIF file that fails any of
    // these is rejected wholesale, and the operator sees no annotations at all
    // rather than a partial report.
    let document = scan_sarif(&[]);
    assert_eq!(document["version"], "2.1.0");

    let runs = document["runs"].as_array().expect("an array of runs");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(run["tool"]["driver"]["name"], "pqc-scan");

    let declared: Vec<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("an array of rules")
        .iter()
        .filter_map(|rule| rule["id"].as_str())
        .collect();
    assert!(!declared.is_empty(), "the fixtures produce findings");

    let results = run["results"].as_array().expect("an array of results");
    assert!(!results.is_empty());
    for result in results {
        let id = result["ruleId"].as_str().expect("a rule id");
        assert!(declared.contains(&id), "{id} is used but not declared");

        let level = result["level"].as_str().expect("a level");
        assert!(
            ["error", "warning", "note", "none"].contains(&level),
            "{level} is not a SARIF level"
        );

        let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("an artifact uri");
        assert!(
            !uri.contains('\\'),
            "a backslash reached a SARIF uri: {uri}"
        );
        assert!(
            !uri.starts_with('/') && !uri.contains(':'),
            "the uri is not relative to the scanned root: {uri}"
        );
    }
}

#[test]
fn sarif_carries_the_verdict_of_the_selected_profile() {
    let anssi = scan_sarif(&["--profile", "anssi-2026"]);
    let nist = scan_sarif(&["--profile", "nist-fips-203"]);

    let levels = |document: &Value| -> Vec<String> {
        document["runs"][0]["results"]
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|result| result["level"].as_str().map(str::to_owned))
            .collect()
    };

    // The two frames disagree, so the levels a platform annotates with must
    // differ too. Identical output would mean the verdict never reached SARIF.
    assert_ne!(levels(&anssi), levels(&nist));
}

#[test]
fn the_bsi_profile_is_selectable_and_judges_on_its_own_tables() {
    let anssi = scan_sarif(&["--profile", "anssi-2026"]);
    let bsi = scan_sarif(&["--profile", "bsi-tr-02102-1"]);

    let levels = |document: &Value| -> Vec<String> {
        document["runs"][0]["results"]
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|result| result["level"].as_str().map(str::to_owned))
            .collect()
    };

    // Same files, same findings, a third frame: the count is unchanged and the
    // levels come from the BSI table, not from the default profile.
    assert_eq!(levels(&anssi).len(), levels(&bsi).len());
    assert_ne!(levels(&anssi), levels(&bsi));
}

#[test]
fn the_cnsa_profile_is_selectable_and_judges_on_its_own_table() {
    let anssi = scan_sarif(&["--profile", "anssi-2026"]);
    let cnsa = scan_sarif(&["--profile", "cnsa-2.0"]);

    let levels = |document: &Value| -> Vec<String> {
        document["runs"][0]["results"]
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|result| result["level"].as_str().map(str::to_owned))
            .collect()
    };

    assert_eq!(levels(&anssi).len(), levels(&cnsa).len());
    assert_ne!(levels(&anssi), levels(&cnsa));
}

#[test]
fn anonymize_reaches_the_sarif_output_too() {
    // A report shared with a third party must not carry paths or excerpts,
    // whatever the format it was rendered in.
    let document = scan_sarif(&["--anonymize"]);
    for result in document["runs"][0]["results"].as_array().expect("an array") {
        let location = &result["locations"][0]["physicalLocation"];
        let uri = location["artifactLocation"]["uri"]
            .as_str()
            .expect("an artifact uri");
        assert!(
            !uri.contains(".py") && !uri.contains(".ts") && !uri.contains(".js"),
            "a real file name survived anonymisation: {uri}"
        );
        assert!(
            location["region"]["snippet"].is_null(),
            "an excerpt survived anonymisation"
        );
    }
}

#[test]
fn the_json_output_parses_and_carries_its_provenance() {
    let document = scan_json(&[]);
    assert_eq!(document["tool"], "pqc-scan");
    assert_eq!(document["profile"], "anssi-2026");
    assert!(document["findings"]
        .as_array()
        .is_some_and(|f| !f.is_empty()));
}

#[test]
fn the_summary_matches_the_findings_it_summarises() {
    let document = scan_json(&[]);
    let findings = document["findings"].as_array().expect("an array");
    assert_eq!(
        document["summary"]["total"].as_u64(),
        u64::try_from(findings.len()).ok()
    );

    let high = findings
        .iter()
        .filter(|finding| finding["severity"] == "high")
        .count();
    assert_eq!(
        document["summary"]["high"].as_u64(),
        u64::try_from(high).ok()
    );
}

#[test]
fn findings_come_out_ordered_by_descending_score() {
    let document = scan_json(&[]);
    let scores: Vec<u64> = document["findings"]
        .as_array()
        .expect("an array")
        .iter()
        .filter_map(|finding| finding["score"].as_u64())
        .collect();
    let mut sorted = scores.clone();
    sorted.sort_unstable_by(|left, right| right.cmp(left));
    assert_eq!(scores, sorted, "the merged output was not re-sorted");
}

#[test]
fn every_language_reaches_the_same_report() {
    // The binary runs all detectors over one path; a report holding only PY-
    // identifiers would mean the JavaScript pass was dropped on merge.
    let document = scan_json(&[]);
    let prefixes: Vec<String> = document["findings"]
        .as_array()
        .expect("an array")
        .iter()
        .filter_map(|finding| finding["id"].as_str())
        .filter_map(|id| id.split('-').next().map(str::to_owned))
        .collect();
    assert!(prefixes.iter().any(|prefix| prefix == "PY"));
    assert!(prefixes.iter().any(|prefix| prefix == "JS"));
}

#[test]
fn anonymize_removes_paths_and_excerpts_from_the_document() {
    let document = scan_json(&["--anonymize"]);
    assert_eq!(document["root"], "<anonymized>");
    for finding in document["findings"].as_array().expect("an array") {
        assert!(finding["evidence"].is_null(), "an excerpt survived");
        let path = finding["path"].as_str().unwrap_or_default();
        assert!(
            !path.contains("legacy_crypto"),
            "a file name survived: {path}"
        );
    }
}

#[test]
fn min_severity_filters_the_report() {
    let everything = scan_json(&[]);
    let high_only = scan_json(&["--min-severity", "high"]);

    let total = |document: &Value| document["summary"]["total"].as_u64().unwrap_or_default();
    assert!(total(&high_only) < total(&everything));
    assert_eq!(high_only["summary"]["informational"].as_u64(), Some(0));
}

#[test]
fn findings_at_the_threshold_fail_the_run() {
    let root = fixtures();
    let root = root.to_str().expect("UTF-8");

    let failing = run(&["--fail-on", "high", root]);
    assert_eq!(failing.status.code(), Some(1));

    // Nothing in the fixtures is Critical, so the severity threshold alone
    // would let this pass. It fails on the verdict instead: the fixtures carry
    // primitives anssi-2026 declares non compliant, and the exit code is the
    // contract that carries that statement to a pipeline.
    let on_the_verdict = run(&["--fail-on", "critical", root]);
    assert_eq!(on_the_verdict.status.code(), Some(1));

    // A tree the profile clears exits 0: the gate reports a verdict, it does
    // not simply always fail.
    let clean = run(&["--fail-on", "critical", &no_crypto()]);
    assert_eq!(clean.status.code(), Some(0));
}

#[test]
fn a_usage_error_and_a_scan_error_are_told_apart() {
    let usage = run(&["--recursive", "."]);
    assert_eq!(usage.status.code(), Some(2));

    let missing = run(&["./does-not-exist"]);
    assert_eq!(missing.status.code(), Some(3));
    let message = String::from_utf8(missing.stderr).expect("UTF-8");
    assert!(
        message.contains("PQC-1001"),
        "unexpected message: {message}"
    );
}

#[test]
fn an_exclusion_that_matches_nothing_is_refused() {
    // The failure this guards against is silent: the directory the operator
    // meant to keep out of a shared report was scanned, and nothing said so.
    let root = fixtures().to_str().expect("UTF-8").to_owned();
    let missing = fixtures().join("il-ny-a-rien-ici");
    let output = run(&["--exclude", missing.to_str().expect("UTF-8"), &root]);

    assert_eq!(output.status.code(), Some(2), "usage error expected");
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("--exclude"), "{message}");
}

#[test]
fn a_relative_exclusion_applies_under_an_absolute_root() {
    // Component-wise prefix matching never made `certificates` a prefix of
    // `<abs>/certificates`, so this form used to be accepted and inert.
    // scan_json already passes the fixtures root as the scanned path.
    let full = scan_json(&[]);
    let filtered = scan_json(&["--exclude", "certificates"]);

    let count = |document: &Value| {
        document["findings"]
            .as_array()
            .map_or(0, std::vec::Vec::len)
    };
    assert!(count(&filtered) < count(&full), "the exclusion did nothing");
    let paths = filtered["findings"].to_string();
    assert!(!paths.contains("certificates"), "{paths}");
}

#[test]
fn help_lists_the_exit_codes() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("EXIT STATUS"));
    assert!(text.contains("--anonymize"));
}

#[test]
fn the_text_output_ends_with_a_summary_line() {
    let root = fixtures();
    let output = run(&[root.to_str().expect("UTF-8")]);
    let text = stdout(&output);
    let mut lines = text.lines().rev();
    // Three trailing lines, in this order: what was found, how it stands
    // against the profile, and what the walk did not open. The coverage line
    // comes last because it qualifies the two above it - a clean verdict over
    // a tree the tool cannot parse is not a clean run.
    let coverage = lines.next().unwrap_or_default();
    let verdicts = lines.next().unwrap_or_default();
    let counts = lines.next().unwrap_or_default();
    assert!(counts.contains("findings:"), "unexpected line: {counts}");
    assert!(
        verdicts.starts_with("anssi-2026:"),
        "unexpected verdict line: {verdicts}"
    );
    assert!(
        coverage.starts_with("coverage:"),
        "unexpected last line: {coverage}"
    );
    assert!(
        coverage.contains("not analysed"),
        "the coverage line must name the gap: {coverage}"
    );
}

#[test]
fn certificates_reach_the_same_report_as_source_files() {
    // The binary runs the certificate detector alongside the language ones; a
    // report without CERT- identifiers would mean that pass was dropped.
    let document = scan_json(&[]);
    let detectors: Vec<&str> = document["findings"]
        .as_array()
        .expect("an array")
        .iter()
        .filter_map(|finding| finding["detector"].as_str())
        .collect();
    assert!(detectors.contains(&"static-source"));
    assert!(detectors.contains(&"certificate"));
}

#[test]
fn a_certificate_finding_has_no_line_and_no_excerpt() {
    let document = scan_json(&[]);
    for finding in document["findings"].as_array().expect("an array") {
        if finding["detector"] == "certificate" {
            assert!(finding["line"].is_null(), "a certificate carried a line");
            assert!(
                finding["evidence"].is_null(),
                "a certificate carried an excerpt"
            );
        }
    }
}

#[test]
fn the_report_never_recommends_a_bare_post_quantum_mechanism() {
    // The most important point of this report for an ANSSI reader: a
    // remediation on a broken asymmetric primitive must be a hybridation, never
    // a bare replacement.
    let document = scan_json(&[]);
    for finding in document["findings"].as_array().expect("an array") {
        let remediation = &finding["remediation"];
        if remediation.is_null() {
            continue;
        }
        let post_quantum = remediation["post_quantum"].as_str().unwrap_or_default();
        if post_quantum.starts_with("ML-") {
            assert_eq!(
                remediation["form"], "hybrid",
                "{post_quantum} was recommended on its own: {remediation}"
            );
            assert!(
                remediation["classical"].is_string(),
                "hybrid form without a classical half: {remediation}"
            );
        }
    }
}

#[test]
fn the_cbom_output_is_shaped_as_cyclonedx_1_6_expects() {
    // The document was validated against the official `bom-1.6.schema.json`
    // during development. This test cannot repeat that: a JSON Schema validator
    // is a dependency this workspace does not carry, and vendoring the 262 KB
    // schema to run it offline would cost more than it proves. What it does
    // instead is pin the shape the schema constrains, so a change that would
    // break validation fails here first.
    let document = scan_cbom(&[]);

    assert_eq!(document["bomFormat"], "CycloneDX");
    assert_eq!(document["specVersion"], "1.6");
    assert_eq!(document["version"], 1);

    let components = document["components"]
        .as_array()
        .expect("components should be an array");
    assert!(!components.is_empty(), "the fixtures contain cryptography");

    // The 1.6 enumeration. An out-of-enumeration value is rejected by every
    // validator exactly like an unknown key would be.
    const PRIMITIVES: [&str; 15] = [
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

    for component in components {
        assert_eq!(component["type"], "cryptographic-asset");
        assert!(component["name"].is_string(), "{component}");

        let properties = &component["cryptoProperties"];
        assert_eq!(properties["assetType"], "algorithm");

        // `additionalProperties: false` applies to cryptoProperties: a key
        // outside this set makes the whole document invalid.
        for key in properties
            .as_object()
            .expect("cryptoProperties should be an object")
            .keys()
        {
            assert!(
                ["assetType", "algorithmProperties", "oid"].contains(&key.as_str()),
                "unexpected key {key} under cryptoProperties"
            );
        }

        if let Some(primitive) = properties["algorithmProperties"]["primitive"].as_str() {
            assert!(
                PRIMITIVES.contains(&primitive),
                "{primitive} is not a CycloneDX 1.6 primitive"
            );
        }
    }
}

#[test]
fn the_cbom_counts_assets_not_occurrences() {
    // A BOM is an inventory. The same primitive at forty call sites is one
    // component, and the text report is what carries the forty locations.
    let document = scan_cbom(&[]);
    let components = document["components"]
        .as_array()
        .expect("components should be an array");

    let mut names: Vec<&str> = components
        .iter()
        .filter_map(|component| component["name"].as_str())
        .collect();
    let total = names.len();
    names.sort_unstable();
    names.dedup();

    assert_eq!(names.len(), total, "a primitive appears twice: {names:?}");
}

#[test]
fn a_cbom_oid_is_a_bare_dotted_number_and_never_a_signature_suite() {
    // The first version derived the OID from the first numeric alias of a row.
    // That gave ECDSA the OID of ecdsa-with-SHA256 and RSA-SIGNATURE the OID of
    // sha1WithRSAEncryption. The schema types the field as a plain string, so
    // its validation could not have caught it; this test does.
    let document = scan_cbom(&[]);
    let components = document["components"].as_array().expect("an array");

    let mut with_oid = 0;
    for component in components {
        let name = component["name"].as_str().expect("a name");
        let oid = component["cryptoProperties"]["oid"].as_str();

        if ["ECDSA", "ECDH", "RSA-SIGNATURE"].contains(&name) {
            assert_eq!(oid, None, "{name} covers several OIDs and must carry none");
        }
        if let Some(oid) = oid {
            with_oid += 1;
            assert!(
                oid.split('.').count() >= 3
                    && oid
                        .split('.')
                        .all(|arc| !arc.is_empty() && arc.chars().all(|c| c.is_ascii_digit())),
                "{name} carries {oid}, which is not a dotted OID"
            );
        }
    }
    assert!(
        with_oid > 0,
        "no component carried an OID: nothing was checked"
    );
}

#[test]
fn the_cbom_carries_the_verdict_citation_basis_deadline_and_reference_date() {
    let document = scan_cbom(&["--profile", "anssi-2026", "--as-of", "2026-12-13"]);

    let metadata: Vec<(&str, &str)> = document["metadata"]["properties"]
        .as_array()
        .expect("metadata properties")
        .iter()
        .map(|p| {
            (
                p["name"].as_str().expect("name"),
                p["value"].as_str().expect("value"),
            )
        })
        .collect();
    assert!(metadata.contains(&("pqc-scan:profile", "anssi-2026")));
    assert!(metadata.contains(&("pqc-scan:as-of", "2026-12-13")));

    let properties = |name: &str| -> Vec<(String, String)> {
        document["components"]
            .as_array()
            .expect("components")
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("component {name}"))["properties"]
            .as_array()
            .expect("component properties")
            .iter()
            .map(|p| {
                (
                    p["name"].as_str().expect("name").to_owned(),
                    p["value"].as_str().expect("value").to_owned(),
                )
            })
            .collect()
    };
    let value = |props: &[(String, String)], key: &str| -> Option<String> {
        props.iter().find(|(n, _)| n == key).map(|(_, v)| v.clone())
    };

    // SHA-1: named non-conformant, literal, cited.
    let sha1 = properties("SHA-1");
    assert_eq!(
        value(&sha1, "pqc-scan:verdict").as_deref(),
        Some("non-compliant")
    );
    assert_eq!(
        value(&sha1, "pqc-scan:verdict:basis").as_deref(),
        Some("literal")
    );
    assert!(value(&sha1, "pqc-scan:verdict:reference")
        .expect("a citation")
        .starts_with("ANSSI-PG-083 v3.00 (2026-03-20)"));
    assert!(value(&sha1, "pqc-scan:verdict:rationale").is_some());

    // Ed25519: an interpretation, and the CBOM says so.
    let ed = properties("ED25519");
    assert_eq!(
        value(&ed, "pqc-scan:verdict:basis").as_deref(),
        Some("interpretation")
    );

    // A dated acceptance carries its deadline.
    let document = scan_cbom(&["--profile", "nist-fips-203", "--as-of", "2026-12-13"]);
    let deadlines: Vec<String> = document["components"]
        .as_array()
        .expect("components")
        .iter()
        .flat_map(|c| c["properties"].as_array().cloned().unwrap_or_default())
        .filter(|p| p["name"].as_str().is_some_and(|n| n.ends_with(":deadline")))
        .filter_map(|p| p["value"].as_str().map(str::to_owned))
        .collect();
    assert!(deadlines.iter().any(|d| d == "2035-12-31"), "{deadlines:?}");
}

#[test]
fn a_custom_profile_writes_no_verdict_property_in_the_cbom() {
    // No evaluation surface: the document must not claim a verdict.
    let document = scan_cbom(&["--profile", "custom:acme"]);
    assert!(document["metadata"]["properties"].is_null());
    for component in document["components"].as_array().expect("components") {
        assert!(component["properties"].is_null(), "{}", component["name"]);
    }
}

#[test]
fn sarif_carries_the_library_inventory_in_the_run_property_bag() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dependencies");
    let output = run(&["--format", "sarif", root.to_str().expect("UTF-8")]);
    let document: Value = serde_json::from_str(&stdout(&output)).expect("valid SARIF");
    let items = document["runs"][0]["properties"]["pqc-scan:components"]["items"]
        .as_array()
        .expect("the inventory is an array");
    assert!(!items.is_empty());
    // A library is not a result: it carries no level, no rule, no verdict.
    let results = document["runs"][0]["results"].as_array().expect("results");
    assert!(results
        .iter()
        .all(|result| result["ruleId"] != "cryptography"));
    // A tree without libraries adds no property bag.
    let fixtures = fixtures();
    let output = run(&["--format", "sarif", fixtures.to_str().expect("UTF-8")]);
    let plain: Value = serde_json::from_str(&stdout(&output)).expect("valid SARIF");
    assert!(plain["runs"][0]["properties"].is_null());
}
