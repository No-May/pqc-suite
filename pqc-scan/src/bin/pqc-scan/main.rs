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

mod cli;
mod json;
mod report;

use cli::{Format, Options, Outcome};
use pqc_core::detector::{CryptoDetector, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::Severity;
use pqc_core::report::{ReportGenerator, ReportInput};
use pqc_scan::{CertificateDetector, SourceDetector};
use report::{JsonReport, TextReport};
use std::io::Write as _;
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

    match run(&options) {
        Ok(status) => status,
        Err(error) => {
            // The error carries its own PQC code; repeating the word "error"
            // around it would only pad the line.
            report_error(&error.to_string());
            ExitCode::from(EXIT_SCAN_ERROR)
        }
    }
}

fn run(options: &Options) -> Result<ExitCode, CoreError> {
    let request = ScanRequest {
        root: options.root.clone(),
        profile: options.profile.clone(),
        excluded: options.excluded.clone(),
        anonymize: options.anonymize,
    };

    let mut findings = Vec::new();
    for detector in SourceDetector::all() {
        findings.extend(detector.scan(&request)?);
    }
    findings.extend(CertificateDetector::new().scan(&request)?);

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

    let input = ReportInput {
        findings: &findings,
        profile: &options.profile,
        scanned_root: &scanned_root,
    };

    let rendered = match options.format {
        Format::Text => TextReport.render(&input)?,
        Format::Json => {
            let mut document = JsonReport.render(&input)?;
            document.push('\n');
            document
        }
    };
    emit(&rendered);

    let reached = findings
        .iter()
        .any(|finding| at_or_above(finding.severity, options.fail_on));
    Ok(if reached {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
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
