//! CSV export, one row per finding, for analysis in a spreadsheet.
//!
//! The JSON and the SARIF are read by machines, the HTML by a person. This one
//! is read by a person driving a machine: an analyst who wants a pivot table by
//! primitive, a filter on a directory, a count by verdict. That audience
//! dictates the shape - one flat row per finding, no nesting, and values split
//! into the columns a pivot can group on rather than pre-formatted for reading.
//! `P-256 (256 bits)` is one string a human parses and a spreadsheet cannot;
//! `named_curve` and `key_bits` are two columns it can.
//!
//! # A CSV opened in a spreadsheet is an execution surface
//!
//! Excel and LibreOffice evaluate a cell whose value begins with `=`, `+`, `-`
//! or `@` as a formula, at open time, with no prompt beyond a warning most
//! users click through. A finding carries an excerpt of the scanned source and
//! a path taken from the filesystem, both attacker-supplied the moment somebody
//! scans a repository they did not write. A line of code beginning with `=`
//! therefore becomes a formula in the auditor's spreadsheet, and formulas in
//! that position have been used to reach the shell.
//!
//! This is the same class of defect as unescaped markup in the HTML reporter,
//! in a different medium: the report is not the end of the data's journey, and
//! the next reader executes what we hand it. Every field goes through
//! [`neutralise`], including the ones this project produces itself.
//!
//! # RFC 4180, and two deliberate departures
//!
//! Records are separated by CRLF, as the RFC requires. The document opens with
//! a UTF-8 byte order mark, which the RFC does not mention: without it Excel on
//! Windows reads an accented path as mojibake, and accented paths are the norm
//! for the users this project targets. The cost is a leading `\u{feff}` for a
//! naive parser; the JSON output exists for that reader.

use pqc_core::compliance::{Evaluation, Verdict};
use pqc_core::context::ContextReport;
use pqc_core::error::CoreError;
use pqc_core::finding::Finding;
use pqc_core::report::{ReportFormat, ReportGenerator, ReportInput};

/// Byte order mark, so Excel on Windows decodes UTF-8 rather than guessing.
const BOM: &str = "\u{feff}";

/// Record separator mandated by RFC 4180 section 2.1.
const CRLF: &str = "\r\n";

/// Characters that make a spreadsheet treat a cell as a formula.
///
/// The tab and the carriage return are in the list because Excel accepts them
/// as leading whitespace before a formula introducer, which turns `\t=cmd` into
/// a formula that a guard checking only the first four characters would pass.
const FORMULA_INTRODUCERS: [char; 6] = ['=', '+', '-', '@', '\t', '\r'];

/// The `path` column, with control characters replaced by U+FFFD.
///
/// `Location`'s Display already does this, but it renders `path:line:column` as
/// one string and this format keeps the three in separate columns so a
/// spreadsheet can group on them.
fn path_column(finding: &Finding) -> String {
    finding
        .location
        .path
        .display()
        .to_string()
        .chars()
        .map(|character| {
            if character.is_control() {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect()
}

/// Column order. Also the contract: a consumer keys on these names.
///
/// Named separately from the row writer so that a column added to one and not
/// the other fails a test rather than shifting every value one cell to the
/// left.
const COLUMNS: [&str; 19] = [
    "finding_id",
    "detector",
    "path",
    "line",
    "column",
    "algorithm",
    "key_bits",
    "named_curve",
    "severity",
    "score",
    "verdict",
    "remediation",
    "evidence",
    "verdict_basis",
    "verdict_deadline",
    "verdict_rationale",
    "verdict_reference",
    "verdict_remediation",
    "verdict_remediation_reference",
];

/// Columns appended when a context file was loaded (ADR-030).
const CONTEXT_COLUMNS: [&str; 12] = [
    "context_component",
    "confidentiality_years",
    "migration_years",
    "pq_targeted",
    "exposure",
    "sensitivity",
    "sensitivity_level",
    "hybrid_with",
    "declaration_only",
    "crqc_horizon_years",
    "mosca_exposed",
    "risk_priority",
];

fn context_cells(finding: &Finding, context: &ContextReport) -> impl Iterator<Item = String> {
    let component = context.component(&finding.id);
    let mosca = context.mosca(&finding.id);
    let text = |value: Option<String>| value.unwrap_or_default();
    [
        text(component.map(|c| c.name.clone())),
        text(
            component
                .and_then(|c| c.confidentiality_years)
                .map(|v| v.to_string()),
        ),
        text(
            component
                .and_then(|c| c.migration_years)
                .map(|v| v.to_string()),
        ),
        text(component.and_then(|c| c.pq_targeted).map(|v| v.to_string())),
        text(
            component
                .and_then(|c| c.exposure)
                .map(|v| v.as_str().to_owned()),
        ),
        text(component.and_then(|c| c.sensitivity.clone())),
        text(
            component
                .and_then(|c| c.sensitivity_level)
                .map(|v| v.as_str().to_owned()),
        ),
        text(
            component
                .filter(|_| context.hybrid_declared(&finding.id))
                .and_then(|c| c.hybrid_with.clone()),
        ),
        text(mosca.map(|m| m.z.to_string())),
        text(mosca.map(|m| m.exposed().to_string())),
        text(context.priority(&finding.id).map(|p| p.as_str().to_owned())),
    ]
    .into_iter()
}

/// Written in the `verdict` column when no profile was applied.
///
/// An empty cell would be indistinguishable from a verdict the profile
/// declined to give, and the two are different statements.
const NOT_EVALUATED: &str = "not-evaluated";

/// One row per finding, flat.
pub(crate) struct CsvReport;

impl ReportGenerator for CsvReport {
    fn format(&self) -> ReportFormat {
        ReportFormat::Csv
    }

    fn render(&self, input: &ReportInput<'_>) -> Result<String, CoreError> {
        let mut out = String::from(BOM);
        // Context columns only when a context file was loaded, appended last:
        // without one the file is what it was before ADR-030.
        let diff = input.progress.and_then(|p| p.baseline.as_ref());
        let mut header: Vec<String> = COLUMNS.iter().copied().map(str::to_owned).collect();
        if input.context.is_some() {
            header.extend(CONTEXT_COLUMNS.iter().copied().map(str::to_owned));
        }
        // Baseline columns only with --baseline (ADR-033), after everything else.
        if diff.is_some() {
            header.extend(["fingerprint".to_owned(), "baseline_status".to_owned()]);
        }
        write_record(&mut out, header.into_iter());

        for finding in input.findings {
            let verdict = input
                .assessment
                .and_then(|assessment| assessment.verdict(&finding.id));
            let evaluation = input
                .assessment
                .and_then(|assessment| assessment.evaluation(&finding.id));
            let mut cells: Vec<String> =
                row(finding, verdict).chain(citation(evaluation)).collect();
            if let Some(context) = input.context {
                cells.extend(context_cells(finding, context));
                cells.push(if evaluation.is_some_and(|e| e.declaration_only) {
                    "true".to_owned()
                } else {
                    String::new()
                });
            }
            if let Some(diff) = diff {
                cells.push(
                    input
                        .progress
                        .and_then(|p| p.fingerprints.get(&finding.id))
                        .cloned()
                        .unwrap_or_default(),
                );
                cells.push(
                    diff.status
                        .get(&finding.id)
                        .map(|s| s.as_str().to_owned())
                        .unwrap_or_default(),
                );
            }
            write_record(&mut out, cells.into_iter());
        }

        Ok(out)
    }
}

/// The four citation columns, appended after the original thirteen so that a
/// consumer reading columns by position keeps working.
fn citation(evaluation: Option<&Evaluation>) -> impl Iterator<Item = String> {
    let (basis, deadline, rationale, reference, rem, rem_ref) = evaluation.map_or_else(
        || {
            (
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            )
        },
        |e| {
            let (rem, rem_ref) = e.remediation.as_ref().map_or_else(
                || (String::new(), String::new()),
                |r| (r.recommendation.clone(), r.reference.clone()),
            );
            (
                e.basis.as_str().to_owned(),
                e.deadline.map(|d| d.to_string()).unwrap_or_default(),
                e.rationale.clone(),
                e.reference.clone(),
                rem,
                rem_ref,
            )
        },
    );
    [basis, deadline, rationale, reference, rem, rem_ref].into_iter()
}

/// Values of one row, in [`COLUMNS`] order.
fn row(finding: &Finding, verdict: Option<Verdict>) -> impl Iterator<Item = String> {
    // Accessors rather than a match: KeyStrength is non_exhaustive outside its
    // own crate, and the wildcard arm a match would need is where a new variant
    // would go missing without a compiler error.
    let bits = finding
        .strength
        .bits()
        .map_or_else(String::new, |bits| bits.to_string());
    let curve = finding
        .strength
        .named_curve()
        .unwrap_or_default()
        .to_owned();

    let remediation = finding
        .remediation
        .as_ref()
        .map_or_else(String::new, |fix| {
            fix.target.instruction(&finding.algorithm)
        });

    [
        finding.id.to_string(),
        finding.detector.as_str().to_owned(),
        // The path column is built from the bare `path` rather than from
        // `Location`'s Display, which also appends line and column. Rendering
        // it here means re-applying the control-character substitution that
        // Display carries: a file name can hold an ESC byte, and a CSV opened
        // in a terminal pager acts on it.
        path_column(finding),
        finding
            .location
            .line
            .map_or_else(String::new, |n| n.to_string()),
        finding
            .location
            .column
            .map_or_else(String::new, |n| n.to_string()),
        finding.algorithm.as_str().to_owned(),
        bits,
        curve,
        finding.severity.as_str().to_owned(),
        finding.score.value().to_string(),
        verdict.map_or_else(|| NOT_EVALUATED.to_owned(), |v| v.as_str().to_owned()),
        remediation,
        finding.evidence.clone().unwrap_or_default(),
    ]
    .into_iter()
}

fn write_record(out: &mut String, fields: impl Iterator<Item = String>) {
    let mut first = true;
    for field in fields {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&encode(&neutralise(&field)));
    }
    out.push_str(CRLF);
}

/// Disarm a value that a spreadsheet would evaluate as a formula.
///
/// Prefixing with an apostrophe is the mitigation spreadsheets themselves
/// define: Excel and LibreOffice strip it on display and treat the remainder as
/// text. The value stays legible, which matters - dropping or mangling the
/// excerpt would remove the evidence the row exists to carry.
///
/// Applied to every field, not only to the ones known to hold foreign data. A
/// guard whose correctness depends on which caller uses it is a guard that
/// breaks the day a caller changes, and the numeric columns here are all
/// non-negative values this program formats itself.
fn neutralise(field: &str) -> String {
    match field.chars().next() {
        Some(first) if FORMULA_INTRODUCERS.contains(&first) => format!("'{field}"),
        _ => field.to_owned(),
    }
}

/// Quote and escape one field per RFC 4180 section 2.
///
/// A field is quoted when it contains a delimiter, a quote or a line break, and
/// also when it has leading or trailing whitespace: the RFC leaves that case to
/// the parser, and parsers disagree about trimming it.
fn encode(field: &str) -> String {
    let needs_quotes = field.chars().any(|c| matches!(c, ',' | '"' | '\n' | '\r'))
        || field.starts_with(' ')
        || field.ends_with(' ');

    if !needs_quotes {
        return field.to_owned();
    }
    format!("\"{}\"", field.replace('"', "\"\""))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{encode, neutralise, CsvReport, COLUMNS, NOT_EVALUATED};
    use pqc_core::algorithm::{AlgorithmId, MigrationTarget};
    use pqc_core::compliance::{Assessment, ComplianceProfile, ComplianceRuleSet};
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
            id: FindingId::new("PY-SHA-1-0001"),
            detector: DetectorKind::StaticSource,
            alternatives: Vec::new(),
            assumption: None,
            algorithm: AlgorithmId::new("SHA-1"),
            strength: KeyStrength::Unknown,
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

    fn render(findings: &[Finding]) -> String {
        let profile = ComplianceProfile::Anssi2026;
        let rules = StaticProfile::for_profile(&profile).expect("built-in profile");
        let mut assessment = Assessment::new(profile.clone());
        for finding in findings {
            assessment.record(
                finding.id.clone(),
                rules
                    .evaluate(finding)
                    .expect("a built-in table never conflicts"),
            );
        }
        CsvReport
            .render(&ReportInput {
                findings,
                profile: &profile,
                assessment: Some(&assessment),
                coverage: None,
                components: &[],
                scanned_root: "/srv/app",
                context: None,
                progress: None,
                strict_declarations: false,
            })
            .expect("csv rendering cannot fail")
    }

    /// Data rows, without the BOM and the header.
    fn data_rows(document: &str) -> Vec<String> {
        document
            .trim_start_matches('\u{feff}')
            .split("\r\n")
            .skip(1)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn a_formula_cannot_reach_a_spreadsheet() {
        // The reason this module has a guard at all. Excel evaluates a cell
        // starting with '=' at open time, and the excerpt comes from a file
        // somebody else wrote.
        let hostile = "=cmd|' /c calc'!A1";
        let document = render(&[finding(Some(hostile))]);
        assert!(
            !document.contains(",=cmd"),
            "a formula reached a cell unguarded"
        );
        assert!(
            document.contains("'=cmd"),
            "the excerpt was dropped instead of being disarmed"
        );
    }

    #[test]
    fn every_formula_introducer_is_disarmed() {
        for introducer in ['=', '+', '-', '@', '\t', '\r'] {
            let field = format!("{introducer}payload");
            assert!(
                neutralise(&field).starts_with('\''),
                "{introducer:?} was left armed"
            );
        }
        assert_eq!(neutralise("SHA-1"), "SHA-1");
    }

    #[test]
    fn a_hostile_path_is_disarmed_too() {
        // A directory can be named with a leading '='. The filesystem is no
        // more trustworthy than the file contents.
        let mut crafted = finding(None);
        crafted.location.path = PathBuf::from("=HYPERLINK(\"http://x\")");
        let document = render(&[crafted]);
        assert!(!document.contains(",=HYPERLINK"));
        assert!(document.contains("'=HYPERLINK"));
    }

    #[test]
    fn a_quote_and_a_comma_survive_a_round_trip() {
        assert_eq!(encode("plain"), "plain");
        assert_eq!(encode("a,b"), "\"a,b\"");
        assert_eq!(encode("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(encode("two\nlines"), "\"two\nlines\"");
        assert_eq!(encode(" padded "), "\" padded \"");
    }

    #[test]
    fn an_embedded_comma_does_not_shift_the_columns() {
        // The failure this guards against is silent: one unquoted comma moves
        // every later value one cell left, and the sheet still looks valid.
        let document = render(&[finding(Some("hash(a, b)"))]);
        let row = data_rows(&document).pop().expect("one row");
        assert!(row.contains("\"hash(a, b)\""));
    }

    #[test]
    fn the_header_names_every_column_the_rows_carry() {
        // A column added to the row writer and not to COLUMNS shifts every
        // value silently, which is exactly the bug a spreadsheet hides best.
        let document = render(&[finding(Some("hashlib.sha1(x)"))]);
        let header = document
            .trim_start_matches('\u{feff}')
            .split("\r\n")
            .next()
            .expect("a header");
        assert_eq!(header.split(',').count(), COLUMNS.len());
        for row in data_rows(&document) {
            // No field in this fixture is quoted, so a plain split is exact.
            assert_eq!(row.split(',').count(), COLUMNS.len(), "row: {row}");
        }
    }

    #[test]
    fn the_key_size_is_split_into_columns_a_pivot_can_group_on() {
        let mut curved = finding(None);
        curved.strength = KeyStrength::NamedCurve {
            name: "P-256".to_owned(),
            bits: NonZeroU32::new(256).expect("non zero"),
        };
        let row = data_rows(&render(&[curved])).pop().expect("one row");
        let fields: Vec<&str> = row.split(',').collect();
        assert_eq!(fields.get(6).copied(), Some("256"));
        assert_eq!(fields.get(7).copied(), Some("P-256"));
    }

    #[test]
    fn a_run_without_a_profile_says_so_rather_than_leaving_a_blank() {
        let profile = ComplianceProfile::Anssi2026;
        let document = CsvReport
            .render(&ReportInput {
                findings: &[finding(None)],
                profile: &profile,
                assessment: None,
                coverage: None,
                components: &[],
                scanned_root: "/srv/app",
                context: None,
                progress: None,
                strict_declarations: false,
            })
            .expect("csv rendering cannot fail");
        assert!(document.contains(NOT_EVALUATED));
    }

    #[test]
    fn records_end_with_crlf_and_the_document_opens_with_a_bom() {
        let document = render(&[finding(None)]);
        assert!(document.starts_with('\u{feff}'), "Excel would guess badly");
        assert!(document.ends_with("\r\n"));
        assert_eq!(document.matches("\r\n").count(), 2, "header and one row");
    }

    #[test]
    fn an_empty_scan_still_carries_its_header() {
        // A zero-byte file reads as a failed run. A header alone says the scan
        // ran and found nothing.
        let document = render(&[]);
        assert!(data_rows(&document).is_empty());
        assert!(document.contains("finding_id"));
    }

    #[test]
    fn the_same_scan_renders_the_same_document() {
        let findings = [finding(Some("hashlib.sha1(x)"))];
        assert_eq!(render(&findings), render(&findings));
    }
}
