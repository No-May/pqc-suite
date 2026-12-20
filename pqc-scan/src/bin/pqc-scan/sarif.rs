//! SARIF 2.1.0 rendering.
//!
//! SARIF is what a code hosting platform ingests: GitHub code scanning, GitLab,
//! and most IDEs read it directly. It is the format that makes `pqc-scan`
//! usable inside somebody else's pipeline rather than only at a terminal.
//!
//! Written against OASIS SARIF 2.1.0 (2020-03-20). The subset produced here is
//! deliberately small - a driver, its rules, and one result per finding. Every
//! optional field that is present carries information the scan actually
//! established; none is filled to look complete.
//!
//! # Two things worth knowing before reading the code
//!
//! **`level` comes from the verdict, not from the severity.** The severity is a
//! triage bucket this tool computes; the verdict is what the cited publication
//! says. A consumer acting on `level` is acting on the reference frame, which
//! is the honest thing for it to act on. When no profile could be applied the
//! mapping falls back to the severity, and `properties.levelSource` says which
//! of the two was used - a reader must not have to guess.
//!
//! **`partialFingerprints` carries the finding identifier.** `FindingId` is
//! derived from the location and the observed primitive, never from a counter,
//! precisely so that a report compared to the previous one can tell "still
//! present" from "new". That is exactly what SARIF fingerprints are for, so the
//! identifier is published rather than recomputed by the consumer.

use crate::json::Json;
use crate::report::{
    declaration_only_count, write_baseline_summary, write_context_summary, write_finding_context,
};
use pqc_core::compliance::{Assessment, Verdict};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, KeyStrength, Severity};
use pqc_core::report::{ReportFormat, ReportGenerator, ReportInput};
use std::collections::BTreeMap;
use std::path::Path;

const SARIF_VERSION: &str = "2.1.0";
const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const TOOL_NAME: &str = "pqc-scan";

/// Highest `rank` SARIF accepts. The scale is 0.0 to 100.0 and [`RiskScore`]
/// is already 0 to 100, so the two coincide without a conversion.
///
/// [`RiskScore`]: pqc_core::finding::RiskScore
const RANK_MAX: u8 = 100;

/// SARIF 2.1.0 output.
pub(crate) struct SarifReport;

impl ReportGenerator for SarifReport {
    fn format(&self) -> ReportFormat {
        ReportFormat::Sarif
    }

    fn render(&self, input: &ReportInput<'_>) -> Result<String, CoreError> {
        let rules = rules_in_report(input);

        let mut json = Json::new();
        json.begin_object();

        json.key("$schema");
        json.string(SARIF_SCHEMA);
        json.key("version");
        json.string(SARIF_VERSION);

        json.key("runs");
        json.begin_array();
        json.begin_object();

        json.key("tool");
        write_tool(&mut json, &rules);

        json.key("results");
        json.begin_array();
        for finding in input.findings {
            write_result(&mut json, finding, input);
        }
        json.end_array();

        // Run-level property bag, the place the standard reserves for
        // tool-specific data: the library inventory (ADR-035: a library carries
        // no verdict and is not a result), the context file (ADR-030), the
        // baseline comparison and the declaration-only count (ADR-034). Only
        // written when one of them is present.
        let diff = input.progress.and_then(|p| p.baseline.as_ref());
        let declared = input
            .assessment
            .map_or(0, |a| declaration_only_count(input, a));
        if !input.components.is_empty() || input.context.is_some() || diff.is_some() || declared > 0
        {
            json.key("properties");
            json.begin_object();
            if !input.components.is_empty() {
                json.key("pqc-scan:components");
                crate::components::write_json(&mut json, input.components);
            }
            if let Some(context) = input.context {
                json.key("context");
                write_context_summary(&mut json, context, input.findings);
            }
            if let Some(diff) = diff {
                json.key("baseline");
                write_baseline_summary(&mut json, diff);
            }
            if declared > 0 {
                json.key("declarationOnlyUndetermined");
                json.number(u64::try_from(declared).unwrap_or(u64::MAX));
                json.key("declarationOnlyFailsRun");
                json.boolean(input.strict_declarations);
            }
            json.end_object();
        }

        json.end_object();
        json.end_array();

        json.end_object();
        Ok(json.finish())
    }
}

/// One rule per primitive observed, in a stable order.
///
/// SARIF wants the rule set of the run, not the rule set of the tool: listing
/// every primitive the registry knows would describe capabilities this run did
/// not exercise. The map is keyed by identifier, so a primitive found fifteen
/// times contributes one rule.
fn rules_in_report<'a>(input: &ReportInput<'a>) -> BTreeMap<&'a str, RuleDescription<'a>> {
    let mut rules = BTreeMap::new();
    for finding in input.findings {
        let verdict = input
            .assessment
            .and_then(|assessment| assessment.verdict(&finding.id));
        rules
            .entry(finding.algorithm.as_str())
            .or_insert(RuleDescription {
                algorithm: finding.algorithm.as_str(),
                verdict,
            });
    }
    rules
}

/// What a rule says about one primitive under this run's profile.
struct RuleDescription<'a> {
    algorithm: &'a str,
    verdict: Option<Verdict>,
}

fn write_tool(json: &mut Json, rules: &BTreeMap<&str, RuleDescription<'_>>) {
    json.begin_object();
    json.key("driver");
    json.begin_object();

    json.key("name");
    json.string(TOOL_NAME);
    json.key("version");
    json.string(env!("CARGO_PKG_VERSION"));
    // No informationUri: it would be a network address in a tool that makes a
    // point of never resolving one. A consumer that wants the project finds it
    // through the artefact it already has.

    json.key("rules");
    json.begin_array();
    for rule in rules.values() {
        json.begin_object();
        json.key("id");
        json.string(rule.algorithm);
        json.key("name");
        json.string(rule.algorithm);

        json.key("shortDescription");
        json.begin_object();
        json.key("text");
        json.string(&format!(
            "{} was found in the scanned tree.",
            rule.algorithm
        ));
        json.end_object();

        json.key("fullDescription");
        json.begin_object();
        json.key("text");
        json.string(&describe(rule));
        json.end_object();

        json.end_object();
    }
    json.end_array();

    json.end_object();
    json.end_object();
}

/// Prose a human reads in the platform's rule panel.
///
/// States what the profile concluded, and states plainly when no profile could
/// be applied. "The profile said nothing" and "no profile was evaluated" are
/// different sentences because they are different situations.
fn describe(rule: &RuleDescription<'_>) -> String {
    let Some(verdict) = rule.verdict else {
        return format!(
            "{}: no compliance profile was evaluated for this run, so no verdict is stated.",
            rule.algorithm
        );
    };
    let explanation = match verdict {
        Verdict::NonCompliant => "breaches a rule of the profile",
        Verdict::Undetermined => {
            "is covered by a rule of the profile that this scan lacks the input to apply"
        }
        Verdict::RecommendationNotMet => {
            "satisfies every rule of the profile and misses a recommendation"
        }
        Verdict::Transitional => {
            "is accepted by the profile until a dated deadline, evaluated at the scan's reference date"
        }
        Verdict::NotApplicable => "is not covered by the profile",
        Verdict::Compliant => "satisfies the profile",
        // `Verdict` is non_exhaustive, so a wildcard is mandatory. It must not
        // read as a clean bill of health: an unmapped verdict is a gap in this
        // renderer, and the text says so rather than inventing a conclusion.
        // `every_verdict_is_mapped_explicitly` fails when a variant is added.
        _ => "reached a verdict this version of the reporter does not describe",
    };
    format!("{} {explanation}.", rule.algorithm)
}

fn write_result(json: &mut Json, finding: &Finding, input: &ReportInput<'_>) {
    let verdict = input
        .assessment
        .and_then(|assessment| assessment.verdict(&finding.id));

    json.begin_object();

    json.key("ruleId");
    json.string(finding.algorithm.as_str());

    json.key("level");
    json.string(level_for(verdict, finding.severity));

    json.key("rank");
    json.number(u64::from(rank_of(finding)));

    json.key("message");
    json.begin_object();
    json.key("text");
    json.string(&message(finding, verdict, input));
    json.end_object();

    json.key("locations");
    json.begin_array();
    json.begin_object();
    json.key("physicalLocation");
    write_physical_location(json, finding, input);
    json.end_object();
    json.end_array();

    // Stable across runs by construction. See the module documentation.
    json.key("partialFingerprints");
    json.begin_object();
    json.key("pqcScanFindingId/v1");
    json.string(finding.id.as_str());
    // Line-move-robust fingerprint (ADR-032).
    if let Some(fingerprint) = input.progress.and_then(|p| p.fingerprints.get(&finding.id)) {
        json.key("pqcScanFingerprint/v1");
        json.string(fingerprint);
    }
    json.end_object();
    // SARIF 2.1.0 section 3.27.24: result.baselineState.
    if let Some(status) = input
        .progress
        .and_then(|p| p.baseline.as_ref())
        .and_then(|diff| diff.status.get(&finding.id))
    {
        json.key("baselineState");
        json.string(status.as_str());
    }

    json.key("properties");
    json.begin_object();
    json.key("detector");
    json.string(finding.detector.as_str());
    json.key("keyBits");
    match finding.strength.bits() {
        Some(bits) => json.number(u64::from(bits.get())),
        None => json.null(),
    }
    json.key("curve");
    json.optional_string(match &finding.strength {
        KeyStrength::NamedCurve { name, .. } => Some(name.as_str()),
        _ => None,
    });
    json.key("severity");
    json.string(finding.severity.as_str());
    json.key("profile");
    json.string(&input.profile.to_string());
    json.key("verdict");
    json.optional_string(verdict.map(Verdict::as_str));
    let evaluation = input
        .assessment
        .and_then(|assessment| assessment.evaluation(&finding.id));
    json.key("verdictReference");
    json.optional_string(evaluation.map(|e| e.reference.as_str()));
    json.key("verdictRationale");
    json.optional_string(evaluation.map(|e| e.rationale.as_str()));
    json.key("verdictBasis");
    json.optional_string(evaluation.map(|e| e.basis.as_str()));
    json.key("verdictDeadline");
    json.optional_string(
        evaluation
            .and_then(|e| e.deadline)
            .map(|d| d.to_string())
            .as_deref(),
    );
    if let Some(remediation) = evaluation.and_then(|e| e.remediation.as_ref()) {
        json.key("verdictRemediation");
        json.begin_object();
        json.key("recommendation");
        json.string(&remediation.recommendation);
        json.key("reference");
        json.string(&remediation.reference);
        json.end_object();
    }
    json.key("asOf");
    json.optional_string(
        input
            .assessment
            .and_then(Assessment::as_of)
            .map(|d| d.to_string())
            .as_deref(),
    );
    // Which of the two scales produced `level`. Without it a reader cannot tell
    // a verdict-driven error from a severity-driven one.
    json.key("levelSource");
    json.string(if verdict.is_some() {
        "verdict"
    } else {
        "severity"
    });
    if let Some(context) = input.context {
        write_finding_context(json, finding, context);
    }
    json.end_object();

    json.end_object();
}

/// SARIF level for a finding.
///
/// The verdict wins when there is one: it is what a cited publication says,
/// where the severity is this tool's own triage. `Undetermined` maps to
/// `warning` rather than `error` on purpose - it fails the run's exit code, but
/// claiming `error` would assert a defect the scan did not establish.
fn level_for(verdict: Option<Verdict>, severity: Severity) -> &'static str {
    match verdict {
        Some(Verdict::NonCompliant) => "error",
        Some(Verdict::Undetermined) => "warning",
        Some(Verdict::RecommendationNotMet | Verdict::Transitional) => "note",
        Some(Verdict::NotApplicable | Verdict::Compliant) => "none",
        // An unmapped verdict surfaces as a warning: silence would hide it and
        // `error` would assert something this build cannot state.
        Some(_) => "warning",
        None => match severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
            Severity::Informational => "none",
            _ => "warning",
        },
    }
}

/// SARIF rank, on the same 0 to 100 scale as the risk score.
fn rank_of(finding: &Finding) -> u8 {
    finding.score.value().min(RANK_MAX)
}

fn message(finding: &Finding, verdict: Option<Verdict>, input: &ReportInput<'_>) -> String {
    let observed = if finding.strength.is_known() {
        // Brackets, not parentheses: a named curve already renders as
        // "P-256 (256 bits)", and nesting parentheses reads as a typo.
        format!("{} [{}]", finding.algorithm, finding.strength)
    } else {
        finding.algorithm.to_string()
    };
    let mut text = match verdict {
        Some(verdict) => format!(
            "{observed} detected. {} under {}.",
            verdict.as_str(),
            input.profile
        ),
        None => format!("{observed} detected. No profile was evaluated."),
    };
    if let Some(remediation) = &finding.remediation {
        // Phrased against the observed primitive: hybridising ECDH is an
        // addition, not a replacement, and the message says so. The target
        // itself always renders in full, so a message can never say "migrate to
        // ML-KEM-768" where the guide requires a pair.
        let instruction = remediation.target.instruction(&finding.algorithm);
        let mut instruction = instruction.chars();
        if let Some(first) = instruction.next() {
            text.push(' ');
            text.extend(first.to_uppercase());
            text.push_str(instruction.as_str());
            text.push('.');
        }
        if let Some(caveat) = &remediation.caveat {
            text.push_str(&format!(" Caveat: {caveat}."));
        }
    }
    text
}

fn write_physical_location(json: &mut Json, finding: &Finding, input: &ReportInput<'_>) {
    json.begin_object();

    json.key("artifactLocation");
    json.begin_object();
    json.key("uri");
    json.string(&uri_for(&finding.location.path, input));
    json.end_object();

    // A region is emitted only when the detector produced coordinates. A
    // certificate has none, and a region defaulted to line 1 would point a
    // reviewer at the first line of a binary file.
    if let Some(line) = finding.location.line {
        json.key("region");
        json.begin_object();
        json.key("startLine");
        json.number(u64::from(line.get()));
        if let Some(column) = finding.location.column {
            json.key("startColumn");
            json.number(u64::from(column.get()));
        }
        if let Some(evidence) = &finding.evidence {
            json.key("snippet");
            json.begin_object();
            json.key("text");
            json.string(evidence);
            json.end_object();
        }
        json.end_object();
    }

    json.end_object();
}

/// Path as a SARIF URI reference: relative to the scanned root, forward slashes.
///
/// Two reasons this is not `path.display()`. SARIF requires a URI reference,
/// and a Windows path carries backslashes, which a consumer reads as escape
/// characters rather than separators. And a platform matches results to files
/// by a path relative to the checkout root, so an absolute path silently
/// matches nothing - the report renders, and every annotation lands nowhere.
///
/// Under `--anonymize` the path is already an index label carrying no
/// separator; it passes through unchanged, which is what keeps the report
/// transmissible to a third party.
fn uri_for(path: &Path, input: &ReportInput<'_>) -> String {
    let text = path.to_string_lossy();
    let root = input.scanned_root;
    let relative = text
        .strip_prefix(root)
        .map_or(text.as_ref(), |rest| rest.trim_start_matches(['/', '\\']));
    relative.replace('\\', "/")
}

#[cfg(test)]
// `serde_json::Value` indexing returns `Value::Null` for a missing key rather
// than panicking, so `document["runs"][0]` is an assertion on a value, not an
// unchecked access. Same reasoning as `tests/cli.rs`.
#[allow(clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::{level_for, uri_for, SarifReport};
    use pqc_core::algorithm::{AlgorithmId, MigrationTarget};
    use pqc_core::compliance::{
        Assessment, ComplianceProfile, ComplianceRuleSet, ProfileId, Verdict,
    };
    use pqc_core::detector::DetectorKind;
    use pqc_core::finding::{
        Finding, FindingId, KeyStrength, Location, Remediation, RiskScore, Severity,
    };
    use pqc_core::report::{ReportGenerator, ReportInput};
    use pqc_rules::StaticProfile;
    use serde_json::Value;
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};

    fn finding(algorithm: &str, path: &str, line: Option<u32>) -> Finding {
        Finding {
            id: FindingId::new(format!("PY-{algorithm}-0001")),
            detector: DetectorKind::StaticSource,
            alternatives: Vec::new(),
            assumption: None,
            algorithm: AlgorithmId::new(algorithm),
            strength: KeyStrength::Unknown,
            location: Location {
                path: PathBuf::from(path),
                line: line.and_then(NonZeroU32::new),
                column: NonZeroU32::new(12),
            },
            severity: Severity::High,
            score: RiskScore::new(70).expect("in range"),
            evidence: Some("hashlib.sha1(x)".to_owned()),
            remediation: Some(Remediation {
                target: MigrationTarget::Direct(AlgorithmId::new("SHA3-256")),
                command: None,
                caveat: None,
            }),
        }
    }

    fn assess(findings: &[Finding], profile: &ComplianceProfile) -> Assessment {
        let rules = StaticProfile::for_profile(profile).expect("built-in profile");
        let mut assessment = Assessment::new(profile.clone());
        for finding in findings {
            assessment.record(
                finding.id.clone(),
                rules
                    .evaluate(finding)
                    .expect("a built-in table never conflicts"),
            );
        }
        assessment
    }

    fn render(findings: &[Finding], root: &str) -> Value {
        let profile = ComplianceProfile::Anssi2026;
        let assessment = assess(findings, &profile);
        let document = SarifReport
            .render(&ReportInput {
                findings,
                profile: &profile,
                assessment: Some(&assessment),
                coverage: None,
                components: &[],
                scanned_root: root,
                context: None,
                progress: None,
                strict_declarations: false,
            })
            .expect("sarif rendering cannot fail");
        // Parsed by an independent implementation, not by the writer that
        // produced it: a writer validating its own output proves nothing.
        serde_json::from_str(&document).expect("valid JSON")
    }

    #[test]
    fn the_envelope_declares_its_version_and_schema() {
        let document = render(&[finding("SHA-1", "/srv/app/a.py", Some(18))], "/srv/app");
        assert_eq!(document["version"], "2.1.0");
        assert!(document["$schema"].is_string());
        assert_eq!(document["runs"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn an_empty_scan_still_produces_a_valid_run() {
        // A platform ingesting an empty report must clear the annotations of
        // the previous run. A truncated document would leave them standing.
        let document = render(&[], "/srv/app");
        let run = &document["runs"][0];
        assert_eq!(run["results"].as_array().map(Vec::len), Some(0));
        assert_eq!(run["tool"]["driver"]["name"], "pqc-scan");
        assert_eq!(
            run["tool"]["driver"]["rules"].as_array().map(Vec::len),
            Some(0)
        );
    }

    #[test]
    fn a_primitive_found_twice_declares_one_rule() {
        let findings = [
            finding("SHA-1", "/srv/app/a.py", Some(1)),
            finding("SHA-1", "/srv/app/b.py", Some(2)),
        ];
        let document = render(&findings, "/srv/app");
        let run = &document["runs"][0];
        assert_eq!(run["results"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            run["tool"]["driver"]["rules"].as_array().map(Vec::len),
            Some(1)
        );
    }

    #[test]
    fn every_result_names_a_declared_rule() {
        // A ruleId with no matching rule is the most common way a SARIF file is
        // rejected by a consumer.
        let findings = [
            finding("SHA-1", "/srv/app/a.py", Some(1)),
            finding("RSA-KEY-TRANSPORT", "/srv/app/b.py", Some(2)),
        ];
        let document = render(&findings, "/srv/app");
        let run = &document["runs"][0];
        let declared: Vec<&str> = run["tool"]["driver"]["rules"]
            .as_array()
            .expect("an array")
            .iter()
            .filter_map(|rule| rule["id"].as_str())
            .collect();
        for result in run["results"].as_array().expect("an array") {
            let id = result["ruleId"].as_str().expect("a rule id");
            assert!(declared.contains(&id), "{id} is not declared");
        }
    }

    #[test]
    fn the_level_follows_the_verdict_and_says_so() {
        let document = render(&[finding("SHA-1", "/srv/app/a.py", Some(18))], "/srv/app");
        let result = &document["runs"][0]["results"][0];
        assert_eq!(result["level"], "error");
        assert_eq!(result["properties"]["verdict"], "non-compliant");
        assert_eq!(result["properties"]["levelSource"], "verdict");
    }

    #[test]
    fn without_a_profile_the_level_falls_back_to_the_severity() {
        let findings = [finding("SHA-1", "/srv/app/a.py", Some(18))];
        let profile = ComplianceProfile::Custom(ProfileId::new("acme-2027"));
        let document = SarifReport
            .render(&ReportInput {
                findings: &findings,
                profile: &profile,
                assessment: None,
                coverage: None,
                components: &[],
                scanned_root: "/srv/app",
                context: None,
                progress: None,
                strict_declarations: false,
            })
            .expect("sarif rendering cannot fail");
        let document: Value = serde_json::from_str(&document).expect("valid JSON");
        let result = &document["runs"][0]["results"][0];
        assert_eq!(result["level"], "error");
        assert!(result["properties"]["verdict"].is_null());
        assert_eq!(result["properties"]["levelSource"], "severity");
    }

    #[test]
    fn an_undetermined_verdict_is_a_warning_not_an_error() {
        // It fails the run's exit code, but SARIF `error` would assert a defect
        // the scan did not establish.
        assert_eq!(
            level_for(Some(Verdict::Undetermined), Severity::High),
            "warning"
        );
        assert_eq!(
            level_for(Some(Verdict::NonCompliant), Severity::Low),
            "error"
        );
        assert_eq!(level_for(Some(Verdict::Compliant), Severity::High), "none");
    }

    #[test]
    fn the_finding_identifier_is_published_as_a_fingerprint() {
        let document = render(&[finding("SHA-1", "/srv/app/a.py", Some(18))], "/srv/app");
        let result = &document["runs"][0]["results"][0];
        assert_eq!(
            result["partialFingerprints"]["pqcScanFindingId/v1"],
            "PY-SHA-1-0001"
        );
    }

    #[test]
    fn the_location_is_relative_to_the_scanned_root() {
        let document = render(
            &[finding("SHA-1", "/srv/app/src/a.py", Some(18))],
            "/srv/app",
        );
        let location = &document["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], "src/a.py");
        assert_eq!(location["region"]["startLine"], 18);
        assert_eq!(location["region"]["startColumn"], 12);
        assert_eq!(location["region"]["snippet"]["text"], "hashlib.sha1(x)");
    }

    #[test]
    fn a_windows_path_becomes_a_uri_reference() {
        // SARIF wants a URI reference; a consumer reads a backslash as an
        // escape character, not as a separator.
        let profile = ComplianceProfile::Anssi2026;
        let assessment = Assessment::new(profile.clone());
        let input = ReportInput {
            findings: &[],
            profile: &profile,
            assessment: Some(&assessment),
            coverage: None,
            components: &[],
            scanned_root: r"C:\srv\app",
            context: None,
            progress: None,
            strict_declarations: false,
        };
        assert_eq!(
            uri_for(Path::new(r"C:\srv\app\src\a.py"), &input),
            "src/a.py"
        );
    }

    #[test]
    fn a_finding_without_coordinates_carries_no_region() {
        // A certificate has no line. A region defaulted to line 1 would point a
        // reviewer at the first line of a DER blob.
        let mut certificate = finding("RSA-SIGNATURE", "/srv/app/tls.pem", None);
        certificate.detector = DetectorKind::Certificate;
        certificate.location.column = None;
        certificate.evidence = None;
        let document = render(&[certificate], "/srv/app");
        let location = &document["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], "tls.pem");
        assert!(location["region"].is_null());
    }

    #[test]
    fn the_message_carries_the_hybridation_in_full() {
        let mut hybrid = finding("RSA-KEY-TRANSPORT", "/srv/app/a.py", Some(4));
        hybrid.remediation = Some(Remediation {
            target: MigrationTarget::Hybrid {
                post_quantum: AlgorithmId::new("ML-KEM-768"),
                classical: AlgorithmId::new("ECDH"),
            },
            command: None,
            caveat: None,
        });
        let document = render(&[hybrid], "/srv/app");
        let text = document["runs"][0]["results"][0]["message"]["text"]
            .as_str()
            .expect("a message");
        assert!(
            text.contains("ML-KEM-768 hybridised with ECDH"),
            "unexpected message: {text}"
        );
        assert!(
            !text.contains("Migrate to ML-KEM-768."),
            "the message dropped the classical half: {text}"
        );
    }

    #[test]
    fn every_verdict_is_mapped_explicitly() {
        // `Verdict` and `Severity` are non_exhaustive, so `level_for` and
        // `describe` carry a wildcard arm that no current variant reaches. This
        // test is the tripwire: when it fails, a variant was added upstream and
        // both functions need an explicit arm before the number is raised.
        assert_eq!(
            Verdict::ALL.len(),
            6,
            "a verdict was added, map it in level_for and describe"
        );
        assert_eq!(
            Severity::ALL.len(),
            5,
            "a severity was added, map it in level_for"
        );
    }

    #[test]
    fn the_rank_carries_the_score() {
        let document = render(&[finding("SHA-1", "/srv/app/a.py", Some(18))], "/srv/app");
        assert_eq!(document["runs"][0]["results"][0]["rank"], 70);
    }
}
