//! The two output formats the command line produces.
//!
//! Both implement [`ReportGenerator`], so neither touches the filesystem:
//! writing is `main`'s decision. See `docs/SECURITY.md`.
//!
//! SARIF, HTML and the ANSSI XML are not here. They belong to
//! `pqc-compliance`, which does not exist yet; when it does, these two move
//! there with it.

use crate::json::Json;
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, Severity};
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
            write_finding(&mut json, finding);
        }
        json.end_array();

        json.key("summary");
        write_summary(&mut json, input.findings);

        json.end_object();
        Ok(json.finish())
    }
}

fn write_finding(json: &mut Json, finding: &Finding) {
    json.begin_object();

    json.key("id");
    json.string(finding.id.as_str());
    json.key("detector");
    json.string(finding.detector.as_str());
    json.key("algorithm");
    json.string(finding.algorithm.as_str());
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

    json.key("evidence");
    json.optional_string(finding.evidence.as_deref());

    json.key("remediation");
    match &finding.remediation {
        None => json.null(),
        Some(remediation) => {
            json.begin_object();
            json.key("target");
            json.string(remediation.target.as_str());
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
            let _ = writeln!(
                out,
                "{}: {}: {} (score {})",
                finding.location,
                finding.severity,
                finding.algorithm,
                finding.score.value()
            );
            if let Some(evidence) = &finding.evidence {
                let _ = writeln!(out, "  {evidence}");
            }
            if let Some(remediation) = &finding.remediation {
                let _ = writeln!(out, "  migrate to {}", remediation.target);
                if let Some(caveat) = &remediation.caveat {
                    let _ = writeln!(out, "  caveat: {caveat}");
                }
            }
        }

        let _ = writeln!(out, "{}", summary_line(input.findings));
        Ok(out)
    }
}

/// One line stating what was found, and nothing when nothing was.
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
    use pqc_core::algorithm::AlgorithmId;
    use pqc_core::compliance::ComplianceProfile;
    use pqc_core::detector::DetectorKind;
    use pqc_core::finding::{Finding, FindingId, Location, Remediation, RiskScore, Severity};
    use pqc_core::report::{ReportGenerator, ReportInput};
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    fn finding(evidence: Option<&str>) -> Finding {
        Finding {
            id: FindingId::new("PY-SHA-1-app.py-1"),
            detector: DetectorKind::StaticSource,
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
                target: AlgorithmId::new("SHA3-256"),
                command: None,
                caveat: None,
            }),
        }
    }

    fn render_json(findings: &[Finding]) -> String {
        let profile = ComplianceProfile::Anssi2026;
        JsonReport
            .render(&ReportInput {
                findings,
                profile: &profile,
                scanned_root: "/srv/app",
            })
            .expect("json rendering cannot fail")
    }

    fn render_text(findings: &[Finding]) -> String {
        let profile = ComplianceProfile::Anssi2026;
        TextReport
            .render(&ReportInput {
                findings,
                profile: &profile,
                scanned_root: "/srv/app",
            })
            .expect("text rendering cannot fail")
    }

    #[test]
    fn an_empty_scan_still_produces_a_document() {
        let json = render_json(&[]);
        assert!(json.contains(r#""findings":[]"#));
        assert!(json.contains(r#""total":0"#));
        assert_eq!(render_text(&[]), "no findings\n");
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

    #[test]
    fn text_states_the_location_the_severity_and_the_target() {
        let text = render_text(&[finding(Some("hashlib.sha1(x)"))]);
        assert!(text.starts_with("app.py:18:12: high: SHA-1 (score 70)\n"));
        assert!(text.contains("  hashlib.sha1(x)\n"));
        assert!(text.contains("  migrate to SHA3-256\n"));
        assert!(text.ends_with("1 finding: 1 high\n"));
    }
}
