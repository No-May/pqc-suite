//! `pqc-scan`: cryptographic inventory of a source tree.
//!
//! Runs every detector over one path and renders the findings. It reads
//! the filesystem and writes to standard output; it opens no socket. The only
//! files it creates are the ones a subcommand is told to write (`evidence --out`,
//! `keygen`, `sign`). `--anonymize` is what makes a report shareable with a third party.
//!
//! Exit status is the contract with a CI pipeline, so it is deliberately not
//! "0 when nothing went wrong": a scan that completes and finds a broken
//! primitive has done its job and must still fail the build. See
//! [`cli::usage`].

// The binary links the whole library, which pulls the grammar crates; the lint
// is evaluated per target and only sees the names this file uses directly.
#![allow(unused_crate_dependencies)]

mod aggregate;
mod banner;
mod baseline;
mod cbom;
mod cli;
mod commands;
mod components;
mod context;
mod csv;
mod evidence;
mod html;
mod html_assets;
#[cfg(feature = "hybrid-signing")]
mod hybrid;
mod json;
mod probe_cmd;
mod report;
mod sarif;
mod sign;

use cbom::CbomReport;
use cli::{Format, Options, Outcome};
use csv::CsvReport;
use html::HtmlReport;
use pqc_core::algorithm::{AlgorithmRegistry as _, QuantumRisk};
use pqc_core::baseline::{BaselineStatus, Progress};
use pqc_core::compliance::Verdict;
use pqc_core::compliance::{Assessment, ComplianceRuleSet, ReferenceDate};
use pqc_core::context::ContextReport;
use pqc_core::detector::{CryptoDetector, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::Severity;
use pqc_core::fingerprint::fingerprints;
use pqc_core::report::{ReportGenerator, ReportInput};
use pqc_rules::{StaticProfile, StaticRegistry};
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
pub(crate) const EXIT_FINDINGS: u8 = 1;
/// The invocation could not be understood.
pub(crate) const EXIT_USAGE: u8 = 2;
/// The scan could not run.
pub(crate) const EXIT_SCAN_ERROR: u8 = 3;

fn main() -> ExitCode {
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(status) = commands::dispatch(&arguments) {
        return status;
    }
    let options = match cli::parse(arguments) {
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

/// Why [`scan`] stopped before producing a result.
pub(crate) enum ScanFailure {
    /// The invocation designates something unusable (baseline, context file):
    /// exit code 2.
    Usage(String),
    /// The scan itself failed: exit code 3.
    Core(CoreError),
}

impl From<CoreError> for ScanFailure {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// One completed scan, before rendering.
///
/// Holds everything a report or a gate needs, including the declared context
/// (`pqc.toml`) and the progress data, so that `pqc-scan evidence` renders and
/// gates exactly like a plain run (ADR-034, ADR-040).
pub(crate) struct Scanned {
    pub(crate) findings: Vec<pqc_core::finding::Finding>,
    pub(crate) assessment: Option<Assessment>,
    pub(crate) coverage: pqc_core::coverage::Coverage,
    pub(crate) scanned_root: String,
    pub(crate) as_of: ReferenceDate,
    pub(crate) declared: Option<ContextReport>,
    pub(crate) progress: Progress,
    /// Cryptographic libraries named by lockfiles and SBOMs (ADR-035).
    pub(crate) components: Vec<pqc_core::component::Component>,
}

impl Scanned {
    pub(crate) fn input<'a>(&'a self, options: &'a Options) -> ReportInput<'a> {
        ReportInput {
            findings: &self.findings,
            profile: &options.profile,
            assessment: self.assessment.as_ref(),
            coverage: Some(&self.coverage),
            scanned_root: &self.scanned_root,
            context: self.declared.as_ref(),
            progress: Some(&self.progress),
            components: &self.components,
            strict_declarations: options.strict_declarations,
        }
    }
}

/// Run every detector and evaluate the findings, without rendering.
pub(crate) fn scan(options: &Options, excluded: Vec<PathBuf>) -> Result<Scanned, ScanFailure> {
    scan_inner(options, excluded, false)
}

fn scan_inner(
    options: &Options,
    excluded: Vec<PathBuf>,
    interactive: bool,
) -> Result<Scanned, ScanFailure> {
    let previous = options
        .baseline
        .as_deref()
        .map(baseline::load)
        .transpose()
        .map_err(ScanFailure::Usage)?;
    let mut declared = load_context(options).map_err(ScanFailure::Usage)?;
    // All usage errors have been ruled out at this point. Evidence bundles
    // call scan() and never print the banner.
    if interactive {
        banner::print(options.no_banner);
    }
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
    if let Some(held) = declared.as_mut() {
        context::assign(held, &findings, &options.root);
    }
    let assessment = assess(&findings, &options.profile, as_of, declared.as_ref())?;

    // Measured after the detectors have run, and from the same walk rules, so
    // the report can tell "nothing here" from "nobody opened it". A findings
    // list alone renders those two identically.
    let coverage = measure_coverage(&request)?;

    let fingerprints = fingerprints(&findings, &options.root);
    let comparison = previous
        .map(|previous| baseline::compare(previous, &findings, &fingerprints, assessment.as_ref()));
    let progress = Progress {
        fingerprints,
        baseline: comparison,
    };

    Ok(Scanned {
        findings,
        assessment,
        coverage,
        scanned_root,
        as_of,
        declared,
        progress,
        components,
    })
}

fn run(options: &Options, excluded: Vec<PathBuf>) -> Result<ExitCode, CoreError> {
    let scanned = match scan_inner(options, excluded, true) {
        Ok(scanned) => scanned,
        Err(ScanFailure::Usage(message)) => {
            report_error(&format!("usage: {message}"));
            return Ok(ExitCode::from(EXIT_USAGE));
        }
        Err(ScanFailure::Core(error)) => return Err(error),
    };
    let input = scanned.input(options);

    let rendered = render_format(options.format, &input)?;
    emit(&rendered);

    Ok(if fails_gate(options, &scanned) {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}

/// Render a report in the requested output format.
pub(crate) fn render_format(format: Format, input: &ReportInput<'_>) -> Result<String, CoreError> {
    match format {
        Format::Text => TextReport.render(input),
        Format::Json => {
            let mut document = JsonReport.render(input)?;
            document.push('\n');
            Ok(document)
        }
        Format::Sarif => {
            let mut document = SarifReport.render(input)?;
            document.push('\n');
            Ok(document)
        }
        Format::Csv => CsvReport.render(input),
        Format::Html => HtmlReport.render(input),
        Format::Cbom => {
            let mut document = CbomReport.render(input)?;
            document.push('\n');
            Ok(document)
        }
    }
}

/// Whether a completed scan fails the run (exit code 1).
///
/// Shared by the plain run and `pqc-scan evidence`, so both apply the same
/// rules: `--fail-on`, the ratchet (ADR-033) and the declaration exemption
/// (ADR-034, `--strict-declarations`).
pub(crate) fn fails_gate(options: &Options, scanned: &Scanned) -> bool {
    let findings = &scanned.findings;
    let assessment = scanned.assessment.as_ref();
    let progress = &scanned.progress;
    if options.fail_on_new {
        // Ratchet (ADR-033): only what this change introduced fails the run.
        let registry = StaticRegistry::new();
        let offending = findings.iter().any(|finding| {
            let new = progress
                .baseline
                .as_ref()
                .is_some_and(|diff| diff.status.get(&finding.id) == Some(&BaselineStatus::New));
            let evaluation = assessment
                .as_ref()
                .and_then(|held| held.evaluation(&finding.id));
            let verdict = evaluation.map(|e| e.verdict);
            // A new declared hybrid is undetermined only because of the
            // declaration: it blocks only under --strict-declarations, even
            // though the classical half is broken by Shor (ADR-034).
            if evaluation.is_some_and(|e| e.declaration_only) && !options.strict_declarations {
                return false;
            }
            let risk = registry
                .resolve(finding.algorithm.as_str())
                .map(|algorithm| algorithm.risk);
            let shor = risk == Some(QuantumRisk::Broken);
            // Grover-weakened primitives are not blocking unless asked
            // (ADR-033): their verdict still blocks when it fails.
            let grover = options.fail_on_new_grover && risk == Some(QuantumRisk::Weakened);
            let failing_verdict =
                matches!(verdict, Some(Verdict::NonCompliant | Verdict::Undetermined));
            if new && shor && !failing_verdict {
                // Said where it happens: the profile does not fail this site,
                // the ratchet does (ADR-033).
                report_error(&format!(
                    "ratchet: new finding {} ({}) is broken by Shor and fails the run although \
                     its verdict is {}: tool convention (ADR-033), not a requirement of {}",
                    finding.id,
                    finding.algorithm.as_str(),
                    verdict.map_or_else(|| "not evaluated".to_owned(), |v| v.to_string()),
                    options.profile
                ));
            }
            new && (shor || grover || failing_verdict)
        });
        return offending;
    }

    let strict = options.strict_declarations;
    // A declaration-only undetermined site is exempt from the severity rule
    // too, unless --strict-declarations (ADR-034). Its severity is still
    // displayed unchanged.
    let reached = findings.iter().any(|finding| {
        let declaration_only = assessment
            .as_ref()
            .and_then(|held| held.evaluation(&finding.id))
            .is_some_and(|e| e.declaration_only);
        at_or_above(finding.severity, options.fail_on) && (strict || !declaration_only)
    });
    // A verdict the profile could not reach fails the run too. Same reasoning
    // as the `no-network` job: a control that did not run must not report
    // success. It is the only way a scan below --fail-on can still exit 1.
    // Undetermined only because of a declaration fails only under
    // --strict-declarations (ADR-034).
    let unresolved = assessment.is_some_and(|held| {
        findings.iter().any(|finding| {
            held.evaluation(&finding.id)
                .is_some_and(|e| e.fails_gated_run(strict))
        })
    });
    reached || unresolved
}

/// Verdicts for `findings`, or `None` when no built-in profile matches.
///
/// A `Custom` profile lands here: the scan still runs and still reports its
/// inventory, and the report states that no conformity was evaluated. Refusing
/// to scan would be worse, and inventing verdicts far worse than that.
pub(crate) fn assess(
    findings: &[pqc_core::finding::Finding],
    profile: &pqc_core::compliance::ComplianceProfile,
    as_of: ReferenceDate,
    declared: Option<&ContextReport>,
) -> Result<Option<Assessment>, CoreError> {
    let Some(rules) = StaticProfile::for_profile(profile) else {
        return Ok(None);
    };
    let rules = rules.with_as_of(as_of);
    let mut assessment = Assessment::new(profile.clone());
    assessment.set_as_of(as_of);
    for finding in findings {
        let component = declared.and_then(|held| held.component(&finding.id));
        let evaluation = match (declared, component) {
            (Some(held), Some(component)) => rules.explain_declared_hybrid(
                finding,
                component.pq_targeted,
                &format!("{} (component {})", held.file, component.name),
                held.hybrid_with(&finding.id),
            )?,
            _ => rules.explain(finding)?,
        };
        assessment.record_evaluation(finding.id.clone(), evaluation);
    }
    Ok(Some(assessment))
}

/// The context file: `--context`, else `pqc.toml` at the scan root unless
/// `--no-context`, else none (ADR-030).
///
/// Refused with `--anonymize`: component globs match real paths, and the
/// declarations themselves (names, sensitivity classes) describe the system.
fn load_context(options: &Options) -> Result<Option<ContextReport>, String> {
    let path = match &options.context {
        Some(path) => path.clone(),
        None if options.no_context => return Ok(None),
        None => {
            let discovered = options.root.join(context::FILE_NAME);
            if !options.root.is_dir() || !discovered.is_file() {
                return Ok(None);
            }
            discovered
        }
    };
    if options.anonymize {
        return Err(format!(
            "{} cannot be used with --anonymize (component globs need real paths); \
             pass --no-context to scan without it",
            path.display()
        ));
    }
    context::load(&path).map(Some)
}

/// Whether `severity` is at least as urgent as `threshold`.
///
/// `Severity` derives `Ord` from its declaration order, which runs from the
/// most urgent to the least. "More urgent" is therefore "less than", and this
/// function exists so that reading order is never mistaken for it at a call
/// site.
pub(crate) fn at_or_above(severity: Severity, threshold: Severity) -> bool {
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
pub(crate) fn resolve_exclusions(options: &Options) -> Result<Vec<PathBuf>, String> {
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
pub(crate) fn emit(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

pub(crate) fn report_error(message: &str) {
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
