//! `pqc-scan`: cryptographic inventory of a source tree.
//!
//! Runs every detector over one path and renders the findings. It reads
//! the filesystem and writes to standard output; it opens no socket and creates
//! no file. `--anonymize` is what makes a report shareable with a third party.
//!
//! Exit status is the contract with a CI pipeline, so it is deliberately not
//! "0 when nothing went wrong": a scan that completes and finds a broken
//! primitive has done its job and must still fail the build. See
//! [`cli::usage`].

// The binary links the whole library, which pulls the grammar crates; the lint
// is evaluated per target and only sees the names this file uses directly.
#![allow(unused_crate_dependencies)]

mod cbom;
mod cli;
mod components;
mod csv;
mod html;
mod json;
mod report;
mod sarif;

use cbom::CbomReport;
use cli::{Format, Options, Outcome};
use csv::CsvReport;
use html::HtmlReport;
use pqc_core::compliance::{Assessment, ComplianceRuleSet, ReferenceDate};
use pqc_core::detector::{CryptoDetector, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::Severity;
use pqc_core::report::{ReportGenerator, ReportInput};
use pqc_rules::StaticProfile;
use pqc_scan::{
    measure_coverage, CertificateDetector, ConfigDetector, DependencyReader, SourceDetector,
    TerraformDetector,
};
use report::{JsonReport, TextReport};
use sarif::SarifReport;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

/// Findings were produced at or above `--fail-on`.
const EXIT_FINDINGS: u8 = 1;
/// The invocation could not be understood.
const EXIT_USAGE: u8 = 2;
/// The scan could not run.
const EXIT_SCAN_ERROR: u8 = 3;

fn main() -> ExitCode {
    let options = match cli::parse(std::env::args_os().skip(1)) {
        Ok(Outcome::Run(options)) => *options,
        Ok(Outcome::Help) => {
            emit(&cli::usage());
            return ExitCode::SUCCESS;
        }
        Ok(Outcome::Version) => {
            emit(&format!("pqc-scan {}\n", env!("CARGO_PKG_VERSION")));
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            report_error(&format!("usage: {error}"));
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let excluded = match resolve_exclusions(&options) {
        Ok(paths) => paths,
        Err(message) => {
            report_error(&format!("usage: {message}"));
            return ExitCode::from(EXIT_USAGE);
        }
    };

    match run(&options, excluded) {
        Ok(status) => status,
        Err(error) => {
            // The error carries its own PQC code; repeating the word "error"
            // around it would only pad the line.
            report_error(&error.to_string());
            ExitCode::from(EXIT_SCAN_ERROR)
        }
    }
}

fn run(options: &Options, excluded: Vec<PathBuf>) -> Result<ExitCode, CoreError> {
    let request = ScanRequest {
        root: options.root.clone(),
        profile: options.profile.clone(),
        excluded,
        anonymize: options.anonymize,
    };

    let mut findings = Vec::new();
    for detector in SourceDetector::all() {
        findings.extend(detector.scan(&request)?);
    }
    findings.extend(CertificateDetector::new().scan(&request)?);
    findings.extend(TerraformDetector::new().scan(&request)?);
    findings.extend(ConfigDetector::new().scan(&request)?);
    // Libraries are inventoried apart from findings: they carry no verdict and
    // never change the exit status (ADR-035).
    let components = DependencyReader::new().scan(&request)?;

    findings.retain(|finding| at_or_above(finding.severity, options.min_severity));

    // Each detector sorts its own output; merging them needs the order applied
    // once more over the whole set.
    findings.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.location.cmp(&right.location))
    });

    let scanned_root = if options.anonymize {
        // The root is the one path --anonymize cannot replace with an index:
        // there is only one of it, and it is the argument the user typed.
        "<anonymized>".to_owned()
    } else {
        options.root.display().to_string()
    };

    let as_of = options.as_of.unwrap_or_else(ReferenceDate::today);
    let assessment = assess(&findings, &options.profile, as_of)?;

    // Measured after the detectors have run, and from the same walk rules, so
    // the report can tell "nothing here" from "nobody opened it". A findings
    // list alone renders those two identically.
    let coverage = measure_coverage(&request)?;

    let input = ReportInput {
        findings: &findings,
        profile: &options.profile,
        assessment: assessment.as_ref(),
        coverage: Some(&coverage),
        components: &components,
        scanned_root: &scanned_root,
    };

    let rendered = match options.format {
        Format::Text => TextReport.render(&input)?,
        Format::Json => {
            let mut document = JsonReport.render(&input)?;
            document.push('\n');
            document
        }
        Format::Sarif => {
            let mut document = SarifReport.render(&input)?;
            document.push('\n');
            document
        }
        Format::Csv => CsvReport.render(&input)?,
        Format::Html => HtmlReport.render(&input)?,
        Format::Cbom => {
            let mut document = CbomReport.render(&input)?;
            document.push('\n');
            document
        }
    };
    emit(&rendered);

    let reached = findings
        .iter()
        .any(|finding| at_or_above(finding.severity, options.fail_on));
    // A verdict the profile could not reach fails the run too. Same reasoning
    // as the `no-network` job: a control that did not run must not report
    // success. It is the only way a scan below --fail-on can still exit 1.
    let unresolved = assessment.is_some_and(|held| held.fails_a_gated_run());
    Ok(if reached || unresolved {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}

/// Verdicts for `findings`, or `None` when no built-in profile matches.
///
/// A `Custom` profile lands here: the scan still runs and still reports its
/// inventory, and the report states that no conformity was evaluated. Refusing
/// to scan would be worse, and inventing verdicts far worse than that.
fn assess(
    findings: &[pqc_core::finding::Finding],
    profile: &pqc_core::compliance::ComplianceProfile,
    as_of: ReferenceDate,
) -> Result<Option<Assessment>, CoreError> {
    let Some(rules) = StaticProfile::for_profile(profile) else {
        return Ok(None);
    };
    let rules = rules.with_as_of(as_of);
    let mut assessment = Assessment::new(profile.clone());
    assessment.set_as_of(as_of);
    for finding in findings {
        assessment.record_evaluation(finding.id.clone(), rules.explain(finding)?);
    }
    Ok(Some(assessment))
}

/// Whether `severity` is at least as urgent as `threshold`.
///
/// `Severity` derives `Ord` from its declaration order, which runs from the
/// most urgent to the least. "More urgent" is therefore "less than", and this
/// function exists so that reading order is never mistaken for it at a call
/// site.
fn at_or_above(severity: Severity, threshold: Severity) -> bool {
    severity <= threshold
}

/// Exclusions, resolved against the root, refusing any that designates nothing.
///
/// Exclusion is a confidentiality control, not an ergonomic one: the operator
/// uses it to keep a directory out of a report that will be handed to somebody
/// else. Two ways it used to fail silently, both leaving the directory scanned
/// and its paths in the report:
///
/// - a relative `--exclude vendor` against an absolute root. Matching is a
///   lexical prefix comparison on path components, and `vendor` is never a
///   prefix of `/srv/app/vendor`. It is joined to the root here.
/// - a mistyped `--exclude /etc/ssl/privat`. Nothing matches, and nothing said
///   so. It is now refused.
///
/// Same rule the rest of the project applies to its own guards: a control that
/// cannot fail protects nothing.
fn resolve_exclusions(options: &Options) -> Result<Vec<PathBuf>, String> {
    let mut resolved = Vec::with_capacity(options.excluded.len());

    for excluded in &options.excluded {
        if excluded.exists() {
            resolved.push(excluded.clone());
            continue;
        }

        let under_root = options.root.join(excluded);
        if under_root.exists() {
            resolved.push(under_root);
            continue;
        }

        return Err(format!(
            "--exclude {} : ce chemin n'existe pas, ni tel quel ni sous {}.\n  \
             Une exclusion qui ne correspond a rien laisse le repertoire dans le rapport.",
            excluded.display(),
            options.root.display()
        ));
    }

    Ok(resolved)
}

/// Write to standard output, ignoring a closed pipe.
///
/// `pqc-scan . | head` closes the pipe early. The `println!` macro panics on
/// that, which would turn a normal shell idiom into a crash report.
fn emit(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn report_error(message: &str) {
    let _ = writeln!(std::io::stderr(), "{message}");
}

#[cfg(test)]
mod tests {
    use super::at_or_above;
    use pqc_core::finding::Severity;

    #[test]
    fn a_threshold_includes_itself_and_everything_more_urgent() {
        assert!(at_or_above(Severity::Critical, Severity::High));
        assert!(at_or_above(Severity::High, Severity::High));
        assert!(!at_or_above(Severity::Medium, Severity::High));
    }

    #[test]
    fn the_lowest_threshold_admits_every_bucket() {
        for severity in Severity::ALL {
            assert!(at_or_above(severity, Severity::Informational));
        }
    }
}
