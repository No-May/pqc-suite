//! The two output formats the command line produces.
//!
//! Both implement [`ReportGenerator`], so neither touches the filesystem:
//! writing is `main`'s decision. See `docs/SECURITY.md`.
//!
//! SARIF, HTML and the ANSSI XML are not here. They belong to
//! `pqc-compliance`, which does not exist yet; when it does, these two move
//! there with it.

use crate::json::Json;
use pqc_core::algorithm::AlgorithmId;
use pqc_core::compliance::{Assessment, Verdict};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, KeyStrength, Severity};
use pqc_core::report::{ReportFormat, ReportGenerator, ReportInput};
use std::fmt::Write as _;

/// Name reported in the JSON document, so a consumer can tell which tool wrote
/// it apart from which version of the schema it is reading.
const TOOL_NAME: &str = "pqc-scan";

/// Machine-readable output.
pub(crate) struct JsonReport;

impl ReportGenerator for JsonReport {
    fn format(&self) -> ReportFormat {
        ReportFormat::Json
    }

    fn render(&self, input: &ReportInput<'_>) -> Result<String, CoreError> {
        let mut json = Json::new();
        json.begin_object();

        json.key("tool");
        json.string(TOOL_NAME);
        json.key("version");
        json.string(env!("CARGO_PKG_VERSION"));
        json.key("profile");
        json.string(&input.profile.to_string());
        json.key("root");
        json.string(input.scanned_root);

        json.key("findings");
        json.begin_array();
        for finding in input.findings {
            write_finding(&mut json, finding, input.assessment);
        }
        json.end_array();

        json.key("summary");
        write_summary(&mut json, input.findings);

        json.key("compliance");
        write_compliance(&mut json, input.assessment);

        json.key("components");
        crate::components::write_json(&mut json, input.components);

        json.end_object();
        Ok(json.finish())
    }
}

fn write_finding(json: &mut Json, finding: &Finding, assessment: Option<&Assessment>) {
    json.begin_object();

    json.key("id");
    json.string(finding.id.as_str());
    json.key("detector");
    json.string(finding.detector.as_str());
    json.key("algorithm");
    json.string(finding.algorithm.as_str());

    // Null rather than a zero or an empty object when nothing was observed:
    // « the artefact states no size » and « the size is zero » are not the
    // same statement, and a dated rule about to consume this must tell them
    // apart.
    json.key("strength");
    match &finding.strength {
        KeyStrength::Unknown => json.null(),
        KeyStrength::Bits(bits) => {
            json.begin_object();
            json.key("bits");
            json.number(u64::from(bits.get()));
            json.key("curve");
            json.null();
            json.end_object();
        }
        KeyStrength::NamedCurve { name, bits } => {
            json.begin_object();
            json.key("bits");
            json.number(u64::from(bits.get()));
            json.key("curve");
            json.string(name);
            json.end_object();
        }
        // KeyStrength is non_exhaustive; a shape this writer does not know
        // must not be rendered as « nothing observed ».
        _ => json.string("unrecognised"),
    }
    json.key("severity");
    json.string(finding.severity.as_str());
    json.key("score");
    json.number(u64::from(finding.score.value()));

    json.key("path");
    json.string(&finding.location.path.display().to_string());
    json.key("line");
    match finding.location.line {
        Some(line) => json.number(u64::from(line.get())),
        None => json.null(),
    }
    json.key("column");
    match finding.location.column {
        Some(column) => json.number(u64::from(column.get())),
        None => json.null(),
    }

    // Null rather than "not-applicable" when no profile could be applied: a
    // consumer must be able to tell « the profile cleared nothing about this »
    // from « no profile was evaluated at all ».
    json.key("verdict");
    json.optional_string(
        assessment
            .and_then(|held| held.verdict(&finding.id))
            .map(Verdict::as_str),
    );
    // The clause behind the verdict: an expert checks the citation, not the tool.
    let evaluation = assessment.and_then(|held| held.evaluation(&finding.id));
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

    json.key("evidence");
    json.optional_string(finding.evidence.as_deref());

    json.key("remediation");
    match &finding.remediation {
        None => json.null(),
        Some(remediation) => {
            json.begin_object();
            // `form` first, and no flat `target` key: a consumer that read only
            // the post-quantum half would recommend a configuration ANSSI
            // declares non-conformant. Naming the fields this way makes such a
            // reader fail loudly rather than silently.
            json.key("form");
            json.string(if remediation.target.is_hybrid() {
                "hybrid"
            } else {
                "direct"
            });
            json.key("post_quantum");
            json.string(remediation.target.post_quantum().as_str());
            json.key("classical");
            json.optional_string(remediation.target.classical().map(AlgorithmId::as_str));
            json.key("command");
            json.optional_string(remediation.command.as_deref());
            json.key("caveat");
            json.optional_string(remediation.caveat.as_deref());
            json.end_object();
        }
    }

    json.end_object();
}

fn write_summary(json: &mut Json, findings: &[Finding]) {
    json.begin_object();
    json.key("total");
    json.number(as_u64(findings.len()));
    for severity in Severity::ALL {
        json.key(severity.as_str());
        json.number(as_u64(count(findings, severity)));
    }
    json.end_object();
}

/// Verdict counts, or `null` when this build carries no surface for the profile.
fn write_compliance(json: &mut Json, assessment: Option<&Assessment>) {
    let Some(assessment) = assessment else {
        json.null();
        return;
    };
    json.begin_object();
    json.key("profile");
    json.string(&assessment.profile().to_string());
    json.key("asOf");
    json.optional_string(assessment.as_of().map(|d| d.to_string()).as_deref());
    json.key("worst");
    json.optional_string(assessment.worst().map(Verdict::as_str));
    for verdict in Verdict::ALL {
        json.key(verdict.as_str());
        json.number(as_u64(assessment.count(verdict)));
    }
    json.end_object();
}

/// Human-readable output.
pub(crate) struct TextReport;

impl ReportGenerator for TextReport {
    fn format(&self) -> ReportFormat {
        // Text is not a `ReportFormat` variant: the enum is the set of formats
        // a report can be archived as, and a terminal rendering is not one of
        // them. `ExecutiveSummary` is the closest published format, and saying
        // so here is less misleading than adding a variant nobody can request.
        ReportFormat::ExecutiveSummary
    }

    fn render(&self, input: &ReportInput<'_>) -> Result<String, CoreError> {
        let mut out = String::new();

        for finding in input.findings {
            // write! to a String cannot fail; the Result is discarded rather
            // than unwrapped, which the workspace lints forbid.
            let strength = if finding.strength.is_known() {
                format!(" [{}]", finding.strength)
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "{}: {}: {}{strength} (score {})",
                finding.location,
                finding.severity,
                finding.algorithm,
                finding.score.value()
            );
            if let Some(verdict) = input.assessment.and_then(|held| held.verdict(&finding.id)) {
                let _ = writeln!(out, "  {}: {verdict}", input.profile);
                if let Some(e) = input
                    .assessment
                    .and_then(|held| held.evaluation(&finding.id))
                {
                    let deadline = e
                        .deadline
                        .map(|d| format!(", deadline {d}"))
                        .unwrap_or_default();
                    let _ = writeln!(out, "  [{}{deadline}] {}", e.basis, e.rationale);
                    if !e.reference.is_empty() {
                        let _ = writeln!(out, "  source: {}", e.reference);
                    }
                }
            }
            if let Some(evidence) = &finding.evidence {
                let _ = writeln!(out, "  {evidence}");
            }
            if let Some(remediation) = &finding.remediation {
                let _ = writeln!(
                    out,
                    "  {}",
                    remediation.target.instruction(&finding.algorithm)
                );
                if let Some(caveat) = &remediation.caveat {
                    let _ = writeln!(out, "  caveat: {caveat}");
                }
            }
        }

        crate::components::write_text(&mut out, input.components);
        let _ = writeln!(out, "{}", summary_line(input.findings));
        if let Some(assessment) = input.assessment {
            let _ = writeln!(out, "{}", compliance_line(assessment));
        }
        if let Some(coverage) = input.coverage {
            let _ = writeln!(out, "{}", coverage_line(coverage));
        }
        Ok(out)
    }
}

/// One line stating what was found, and nothing when nothing was.
/// One line stating what the walk opened and what it walked past.
///
/// Printed after the verdicts on purpose: it qualifies everything above it. A
/// clean run over a tree the tool cannot read is not a clean run, and the CI
/// log is where that is easiest to miss.
///
/// Only the three largest gaps are named. A repository has a long tail of
/// extensions, and a line listing forty of them stops being read.
fn coverage_line(coverage: &pqc_core::coverage::Coverage) -> String {
    if coverage.saw_nothing() {
        return "coverage: the walk found no file at all".to_owned();
    }
    let mut line = format!(
        "coverage: {} file(s) opened, {} not analysed",
        coverage.claimed(),
        coverage.unclaimed()
    );
    let largest: Vec<String> = coverage
        .by_extension()
        .into_iter()
        .take(3)
        .map(|(extension, count)| format!("{count} {extension}"))
        .collect();
    if !largest.is_empty() {
        line.push_str(&format!(" ({})", largest.join(", ")));
    }
    if coverage.oversize() > 0 {
        line.push_str(&format!(
            ", {} over the {} MiB limit",
            coverage.oversize(),
            pqc_scan::MAX_FILE_BYTES / (1024 * 1024)
        ));
    }
    if coverage.unreadable() > 0 {
        line.push_str(&format!(", {} unreadable", coverage.unreadable()));
    }
    line
}

/// One line stating how the scan stands against the profile.
///
/// Printed only when a profile could be applied. A run whose profile has no
/// built-in surface prints nothing here rather than a reassuring zero.
fn compliance_line(assessment: &Assessment) -> String {
    if assessment.is_empty() {
        return format!("{}: nothing to evaluate", assessment.profile());
    }
    let counted = Verdict::ALL
        .iter()
        .map(|verdict| format!("{} {verdict}", assessment.count(*verdict)))
        .collect::<Vec<_>>()
        .join(", ");
    match assessment.as_of() {
        Some(as_of) => format!("{}: {counted} (as of {as_of})", assessment.profile()),
        None => format!("{}: {counted}", assessment.profile()),
    }
}

fn summary_line(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "no findings".to_owned();
    }

    let counts: Vec<String> = Severity::ALL
        .into_iter()
        .filter_map(|severity| {
            let total = count(findings, severity);
            (total > 0).then(|| format!("{total} {severity}"))
        })
        .collect();

    let noun = if findings.len() == 1 {
        "finding"
    } else {
        "findings"
    };
    format!("{} {noun}: {}", findings.len(), counts.join(", "))
}

/// `usize` widened for the JSON writer.
///
/// `try_from` rather than `as`: the workspace denies lossy casts, and a count
/// that saturated would be a bug worth seeing rather than a wrapped number.
fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn count(findings: &[Finding], severity: Severity) -> usize {
    findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{JsonReport, TextReport};
    use pqc_core::algorithm::{AlgorithmId, MigrationTarget};
    use pqc_core::compliance::{Assessment, ComplianceProfile, ComplianceRuleSet, ProfileId};
    use pqc_core::detector::DetectorKind;
    use pqc_core::finding::{
        Finding, FindingId, KeyStrength, Location, Remediation, RiskScore, Severity,
    };
    use pqc_core::report::{ReportGenerator, ReportInput};
    use pqc_rules::StaticProfile;
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    fn finding(evidence: Option<&str>) -> Finding {
        Finding {
            id: FindingId::new("PY-SHA-1-app.py-1"),
            detector: DetectorKind::StaticSource,
            alternatives: Vec::new(),
            assumption: None,
            strength: KeyStrength::Unknown,
            algorithm: AlgorithmId::new("SHA-1"),
            location: Location {
                path: PathBuf::from("app.py"),
                line: NonZeroU32::new(18),
                column: NonZeroU32::new(12),
            },
            severity: Severity::High,
            score: RiskScore::new(70).expect("in range"),
            evidence: evidence.map(str::to_owned),
            remediation: Some(Remediation {
                target: MigrationTarget::Direct(AlgorithmId::new("SHA3-256")),
                command: None,
                caveat: None,
            }),
        }
    }

    /// Verdicts under `anssi-2026`, as the binary computes them.
    ///
    /// The helpers render with an assessment rather than without, so the
    /// verdict path is the one under test by default; the two `_unassessed`
    /// tests below cover the other case explicitly.
    fn assess(findings: &[Finding]) -> Assessment {
        let profile = ComplianceProfile::Anssi2026;
        let rules = StaticProfile::for_profile(&profile).expect("built-in profile");
        let mut assessment = Assessment::new(profile);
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

    fn render_json(findings: &[Finding]) -> String {
        let profile = ComplianceProfile::Anssi2026;
        let assessment = assess(findings);
        JsonReport
            .render(&ReportInput {
                findings,
                profile: &profile,
                assessment: Some(&assessment),
                coverage: None,
                components: &[],
                scanned_root: "/srv/app",
            })
            .expect("json rendering cannot fail")
    }

    fn render_json_without_a_profile(findings: &[Finding]) -> String {
        let profile = ComplianceProfile::Custom(ProfileId::new("acme-2027"));
        JsonReport
            .render(&ReportInput {
                findings,
                profile: &profile,
                assessment: None,
                coverage: None,
                components: &[],
                scanned_root: "/srv/app",
            })
            .expect("json rendering cannot fail")
    }

    fn render_text(findings: &[Finding]) -> String {
        let profile = ComplianceProfile::Anssi2026;
        let assessment = assess(findings);
        TextReport
            .render(&ReportInput {
                findings,
                profile: &profile,
                assessment: Some(&assessment),
                coverage: None,
                components: &[],
                scanned_root: "/srv/app",
            })
            .expect("text rendering cannot fail")
    }

    #[test]
    fn an_empty_scan_still_produces_a_document() {
        let json = render_json(&[]);
        assert!(json.contains(r#""findings":[]"#));
        assert!(json.contains(r#""total":0"#));
        // The profile line stays: a scan that found nothing has evaluated
        // nothing, and saying so is not the same as declaring conformity.
        assert_eq!(
            render_text(&[]),
            "no findings\nanssi-2026: nothing to evaluate\n"
        );
    }

    #[test]
    fn the_summary_counts_every_bucket() {
        // Absent buckets are still keys: a consumer reading summary.critical
        // must not have to handle a missing field.
        let json = render_json(&[finding(None)]);
        for name in ["critical", "high", "medium", "low", "informational"] {
            assert!(json.contains(&format!(r#""{name}":"#)), "{name} missing");
        }
    }

    #[test]
    fn an_absent_excerpt_is_null_not_an_empty_string() {
        let json = render_json(&[finding(None)]);
        assert!(json.contains(r#""evidence":null"#));
    }

    #[test]
    fn an_excerpt_carrying_a_quote_stays_parseable() {
        let json = render_json(&[finding(Some(r#"hash("sha1")"#))]);
        assert!(json.contains(r#""evidence":"hash(\"sha1\")""#));
    }

    fn hybrid_finding() -> Finding {
        let mut base = finding(None);
        base.remediation = Some(Remediation {
            target: MigrationTarget::Hybrid {
                post_quantum: AlgorithmId::new("ML-KEM-768"),
                classical: AlgorithmId::new("ECDH"),
            },
            command: None,
            caveat: None,
        });
        base
    }

    #[test]
    fn a_hybrid_target_names_its_two_halves_in_json() {
        let json = render_json(&[hybrid_finding()]);
        assert!(json.contains(r#""form":"hybrid""#));
        assert!(json.contains(r#""post_quantum":"ML-KEM-768""#));
        assert!(json.contains(r#""classical":"ECDH""#));
    }

    #[test]
    fn a_direct_target_says_so_and_carries_no_classical_half() {
        let json = render_json(&[finding(None)]);
        assert!(json.contains(r#""form":"direct""#));
        assert!(json.contains(r#""classical":null"#));
    }

    #[test]
    fn the_json_never_carries_a_flat_target_key() {
        // A consumer reading « target » and ignoring the form would recommend
        // ML-KEM alone, which PG-083 declares non compliant. The field does not
        // exist, so such a reader fails instead of being wrong.
        let json = render_json(&[hybrid_finding()]);
        assert!(!json.contains(r#""target":"#), "flat target key: {json}");
    }

    #[test]
    fn text_states_that_a_hybrid_is_a_composition() {
        let text = render_text(&[hybrid_finding()]);
        assert!(
            text.contains("migrate to ML-KEM-768 hybridised with ECDH"),
            "unexpected text: {text}"
        );
    }

    #[test]
    fn text_states_the_location_the_severity_and_the_target() {
        let text = render_text(&[finding(Some("hashlib.sha1(x)"))]);
        assert!(text.starts_with("app.py:18:12: high: SHA-1 (score 70)\n"));
        assert!(text.contains("  hashlib.sha1(x)\n"));
        assert!(text.contains("  migrate to SHA3-256\n"));
        assert!(text.contains("1 finding: 1 high\n"));
    }

    #[test]
    fn the_text_report_states_the_verdict_under_the_profile() {
        let text = render_text(&[finding(None)]);
        assert!(
            text.contains("  anssi-2026: non-compliant\n"),
            "unexpected text: {text}"
        );
        assert!(
            text.ends_with("anssi-2026: 1 non-compliant, 0 undetermined, 0 recommendation-not-met, 0 transitional, 0 not-applicable, 0 compliant\n"),
            "unexpected summary: {text}"
        );
    }

    #[test]
    fn the_json_report_carries_the_verdict_of_each_finding() {
        let json = render_json(&[finding(None)]);
        assert!(json.contains(r#""verdict":"non-compliant""#), "{json}");
        assert!(json.contains(r#""worst":"non-compliant""#), "{json}");
        assert!(json.contains(r#""non-compliant":1"#), "{json}");
    }

    #[test]
    fn a_profile_with_no_built_in_surface_yields_a_null_verdict() {
        // Not "not-applicable": the profile said nothing because none could be
        // applied, and a consumer must be able to tell the two apart.
        let json = render_json_without_a_profile(&[finding(None)]);
        assert!(json.contains(r#""verdict":null"#), "{json}");
        assert!(json.contains(r#""compliance":null"#), "{json}");
    }
}
