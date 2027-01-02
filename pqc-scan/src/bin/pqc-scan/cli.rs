//! Command line parsing.
//!
//! `lexopt` rather than `clap`: the whole surface is eight options and one
//! positional argument. `clap` would bring a derive macro, a colour crate and a
//! terminal-width crate to render a help text this file writes in twenty lines.
//! `lexopt` is one crate with no dependencies of its own, and the parsing loop
//! stays readable - which matters more here than the ergonomics, since a
//! misparsed `--exclude` silently scans a directory the user meant to keep out.

use pqc_core::compliance::{ComplianceProfile, ProfileId, ReferenceDate};
use pqc_core::finding::Severity;
use std::fmt;
use std::path::PathBuf;

/// Body of `--help`, without the severity list.
const USAGE_BODY: &str = "\
pqc-scan - cryptographic inventory of a source tree

USAGE:
    pqc-scan [OPTIONS] <PATH>

OPTIONS:
    -f, --format <{formats}>
                                  Output format (default: text)
    -x, --exclude <PATH>          Exclude a path, repeatable
        --anonymize               Drop source excerpts and replace file names
        --profile <NAME>          anssi-2026, nist-fips-203, bsi-tr-02102-1,
                                  cnsa-2.0, or custom:<id>
                                  (default: anssi-2026)
        --as-of <YYYY-MM-DD>      Date dated clauses are evaluated at
                                  (default: today, recorded in the report)
        --min-severity <NAME>     Report findings at or above this bucket
                                  (default: informational)
        --fail-on <NAME>          Exit 1 when a finding reaches this bucket
                                  (default: high); `new` with --baseline:
                                  exit 1 only for a new finding that is
                                  quantum-vulnerable, non-compliant or
                                  undetermined; `new-including-grover`
                                  also fails on new findings weakened by
                                  Grover. A new Shor-broken finding fails
                                  even when its verdict is transitional:
                                  a tool convention (ADR-033), not a
                                  requirement of the profile
        --baseline <FILE>         Compare with a previous --format json report
                                  (new / unchanged / fixed)
        --context <FILE>          Read declared context from FILE
                                  (default: pqc.toml at the scan root, if any)
        --no-context              Do not read pqc.toml at the scan root
        --strict-declarations     Exit 1 also for undetermined verdicts that
                                  rest only on a declaration (declared hybrids)
        --no-banner               Do not print the MAY-PQC banner to stderr
                                  (also disabled by PQC_NO_BANNER=1)
    -h, --help                    Print this help
    -V, --version                 Print the version
";

/// Tail of `--help`, printed after the severity list.
const USAGE_TAIL: &str = "\
VERDICTS:
    Each finding is evaluated against --profile. A profile this build does
    not carry, such as custom:<id>, produces no verdict at all rather than a
    reassuring one.

    non-compliant             breaches a rule of the profile
    undetermined              the profile has a rule, the scan lacks the input
                              to apply it (a key size, for instance)
    recommendation-not-met    satisfies every rule, misses a recommendation
    transitional              accepted today, until a deadline the source
                              sets (evaluated at --as-of)
    not-applicable            the profile says nothing about this primitive
    compliant                 satisfies the profile

EXIT STATUS:
    0    scan completed, nothing at or above --fail-on and no failing verdict
    1    findings at or above --fail-on, or a non-compliant or undetermined
         verdict under --profile
    2    usage error
    3    scan error

    An undetermined verdict fails the run on purpose: a control that could
    not be applied must not report success.
";

/// Text printed by `--help`.
///
/// The severity and format lists are built from the parser's own tables rather
/// than written out: a hand-written list drifts from the parser the day a
/// bucket or a format is added, and the two would then disagree about what the
/// tool accepts.
pub(crate) fn usage() -> String {
    let subcommands = crate::commands::USAGE;
    let buckets: Vec<&str> = Severity::ALL.into_iter().map(Severity::as_str).collect();
    let body = USAGE_BODY.replace("{formats}", &Format::names().join("|"));
    format!(
        "{body}\nSEVERITY BUCKETS:\n    {}\n\n{subcommands}\n{USAGE_TAIL}",
        buckets.join(", ")
    )
}

/// What the user asked for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) root: PathBuf,
    pub(crate) format: Format,
    pub(crate) excluded: Vec<PathBuf>,
    pub(crate) anonymize: bool,
    pub(crate) profile: ComplianceProfile,
    /// Date dated clauses are evaluated at; today when absent.
    pub(crate) as_of: Option<ReferenceDate>,
    pub(crate) min_severity: Severity,
    pub(crate) fail_on: Severity,
    /// Context file given with `--context` (ADR-030).
    pub(crate) context: Option<PathBuf>,
    /// `--no-context`: do not look for `pqc.toml` at the scan root.
    pub(crate) no_context: bool,
    /// Previous JSON report given with `--baseline` (ADR-033).
    pub(crate) baseline: Option<PathBuf>,
    /// `--fail-on new`: exit 1 only for a new finding (ADR-033).
    pub(crate) fail_on_new: bool,
    /// `--fail-on new-including-grover`: also fail on new Grover-weakened
    /// findings (ADR-033).
    pub(crate) fail_on_new_grover: bool,
    /// `--strict-declarations`: undetermined verdicts that rest only on a
    /// declaration fail the run (ADR-034).
    pub(crate) strict_declarations: bool,
    /// --no-banner: suppress the interactive startup banner.
    pub(crate) no_banner: bool,
}

/// Output format the command line accepts.
///
/// Narrower than [`pqc_core::report::ReportFormat`] on purpose: the other
/// variants are produced by `pqc-compliance`, which does not exist yet, and
/// offering them here would advertise output nobody can obtain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
    /// SARIF 2.1.0, ingested by code hosting platforms and IDEs.
    Sarif,
    /// One flat row per finding, for analysis in a spreadsheet.
    Csv,
    /// Standalone HTML, styled for reading and for printing to PDF.
    Html,
    /// CycloneDX 1.6 Cryptography Bill of Materials.
    Cbom,
}

impl Format {
    /// Accepted names, in the order `--help` lists them.
    ///
    /// Single source for the parser, the error message and the usage text. A
    /// hand-written list in any of the three drifts the day a format is added,
    /// and the tool then rejects an option it documents.
    const ACCEPTED: [(&'static str, Self); 6] = [
        ("text", Self::Text),
        ("json", Self::Json),
        ("sarif", Self::Sarif),
        ("csv", Self::Csv),
        ("html", Self::Html),
        ("cbom", Self::Cbom),
    ];

    fn names() -> Vec<&'static str> {
        Self::ACCEPTED.into_iter().map(|(name, _)| name).collect()
    }
}

/// What `parse` decided.
pub(crate) enum Outcome {
    /// Run a scan.
    Run(Box<Options>),
    /// Print `USAGE` and stop.
    Help,
    /// Print the version and stop.
    Version,
}

/// Anything that makes the invocation unusable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UsageError(String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse an argument list, excluding the program name.
///
/// # Errors
///
/// Returns [`UsageError`] for an unknown flag, a missing value, a value that
/// names no severity or profile, a missing path, or a second path.
pub(crate) fn parse<I>(arguments: I) -> Result<Outcome, UsageError>
where
    I: IntoIterator,
    I::Item: Into<std::ffi::OsString>,
{
    use lexopt::prelude::{Long, Short, Value};

    let mut parser = lexopt::Parser::from_args(arguments);

    let mut root: Option<PathBuf> = None;
    let mut format = Format::Text;
    let mut excluded = Vec::new();
    let mut anonymize = false;
    let mut profile = ComplianceProfile::default();
    let mut as_of = None;
    let mut min_severity = Severity::Informational;
    let mut fail_on = Severity::High;
    let mut context = None;
    let mut no_context = false;
    let mut baseline = None;
    let mut fail_on_new = false;
    let mut fail_on_new_grover = false;
    let mut strict_declarations = false;
    let mut no_banner = false;

    loop {
        let argument = match parser.next() {
            Ok(Some(argument)) => argument,
            Ok(None) => break,
            Err(error) => return Err(UsageError(error.to_string())),
        };

        match argument {
            Short('h') | Long("help") => return Ok(Outcome::Help),
            Short('V') | Long("version") => return Ok(Outcome::Version),
            Short('f') | Long("format") => {
                format = parse_format(&value_of(&mut parser, "--format")?)?;
            }
            Short('x') | Long("exclude") => {
                excluded.push(PathBuf::from(value_of(&mut parser, "--exclude")?));
            }
            Long("anonymize") => anonymize = true,
            Long("profile") => {
                profile = parse_profile(&value_of(&mut parser, "--profile")?);
            }
            Long("as-of") => {
                let value = value_of(&mut parser, "--as-of")?;
                as_of = Some(ReferenceDate::parse(&value).ok_or_else(|| {
                    UsageError(format!(
                        "--as-of expects a date as YYYY-MM-DD, got: {value}"
                    ))
                })?);
            }
            Long("min-severity") => {
                min_severity =
                    parse_severity(&value_of(&mut parser, "--min-severity")?, "--min-severity")?;
            }
            Long("fail-on") => {
                let value = value_of(&mut parser, "--fail-on")?;
                if value == "new" || value == "new-including-grover" {
                    fail_on_new = true;
                    fail_on_new_grover = value == "new-including-grover";
                } else {
                    fail_on = parse_severity(&value, "--fail-on")?;
                    fail_on_new = false;
                }
            }
            Long("context") => {
                context = Some(PathBuf::from(value_of(&mut parser, "--context")?));
            }
            Long("no-context") => no_context = true,
            Long("baseline") => {
                baseline = Some(PathBuf::from(value_of(&mut parser, "--baseline")?));
            }
            Long("strict-declarations") => strict_declarations = true,
            Long("no-banner") => no_banner = true,
            Value(path) if root.is_none() => root = Some(PathBuf::from(path)),
            Value(path) => {
                return Err(UsageError(format!(
                    "only one path can be scanned at a time, got a second one: {}",
                    PathBuf::from(path).display()
                )))
            }
            other => return Err(UsageError(other.unexpected().to_string())),
        }
    }

    let Some(root) = root else {
        return Err(UsageError("no path to scan. See --help.".to_owned()));
    };
    if fail_on_new && baseline.is_none() {
        return Err(UsageError(
            "--fail-on new needs --baseline <previous-report.json>".to_owned(),
        ));
    }
    if context.is_some() && no_context {
        return Err(UsageError(
            "--context and --no-context contradict each other".to_owned(),
        ));
    }

    Ok(Outcome::Run(Box::new(Options {
        root,
        format,
        excluded,
        anonymize,
        profile,
        as_of,
        min_severity,
        fail_on,
        context,
        no_context,
        baseline,
        fail_on_new,
        fail_on_new_grover,
        strict_declarations,
        no_banner,
    })))
}

pub(crate) fn value_of(parser: &mut lexopt::Parser, flag: &str) -> Result<String, UsageError> {
    parser
        .value()
        .map_err(|_| UsageError(format!("{flag} expects a value")))?
        .into_string()
        .map_err(|raw| {
            UsageError(format!(
                "{flag} received a value that is not valid UTF-8: {raw:?}"
            ))
        })
}

pub(crate) fn parse_format(value: &str) -> Result<Format, UsageError> {
    Format::ACCEPTED
        .into_iter()
        .find(|(name, _)| *name == value)
        .map(|(_, format)| format)
        .ok_or_else(|| {
            UsageError(format!(
                "unknown format: {value}. Expected one of {}.",
                Format::names().join(", ")
            ))
        })
}

pub(crate) fn parse_severity(value: &str, flag: &str) -> Result<Severity, UsageError> {
    Severity::parse(value).ok_or_else(|| {
        let accepted: Vec<&str> = Severity::ALL.into_iter().map(Severity::as_str).collect();
        UsageError(format!(
            "unknown severity for {flag}: {value}. Expected one of {}.",
            accepted.join(", ")
        ))
    })
}

/// Profiles are open-ended, so an unknown name is a `Custom` profile rather
/// than an error.
///
/// `custom:` is accepted as an explicit prefix, and stripped, so that
/// `--profile custom:acme` and `--profile acme` name the same profile. The
/// former is what the report prints back.
pub(crate) fn parse_profile(value: &str) -> ComplianceProfile {
    match value {
        "anssi-2026" => ComplianceProfile::Anssi2026,
        "nist-fips-203" => ComplianceProfile::NistFips203,
        "bsi-tr-02102-1" => ComplianceProfile::Bsi2026,
        "cnsa-2.0" => ComplianceProfile::Cnsa2,
        other => {
            let id = other.strip_prefix("custom:").unwrap_or(other);
            ComplianceProfile::Custom(ProfileId::new(id))
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::{parse, ComplianceProfile, Format, Outcome, Severity};
    use std::path::PathBuf;

    fn options(arguments: &[&str]) -> super::Options {
        match parse(arguments).expect("arguments should parse") {
            Outcome::Run(options) => *options,
            _ => panic!("expected a scan"),
        }
    }

    #[test]
    fn a_bare_path_uses_every_default() {
        let parsed = options(&["src"]);
        assert_eq!(parsed.root, PathBuf::from("src"));
        assert_eq!(parsed.format, Format::Text);
        assert_eq!(parsed.profile, ComplianceProfile::Anssi2026);
        assert_eq!(parsed.min_severity, Severity::Informational);
        assert_eq!(parsed.fail_on, Severity::High);
        assert!(!parsed.anonymize);
        assert!(parsed.excluded.is_empty());
    }

    #[test]
    fn exclude_is_repeatable() {
        let parsed = options(&["-x", "vendor", "--exclude", "target", "src"]);
        assert_eq!(
            parsed.excluded,
            vec![PathBuf::from("vendor"), PathBuf::from("target")]
        );
    }

    #[test]
    fn short_and_long_forms_agree() {
        assert_eq!(
            options(&["-f", "json", "src"]),
            options(&["--format=json", "src"])
        );
    }

    #[test]
    fn severity_values_are_case_insensitive() {
        let parsed = options(&["--fail-on", "MEDIUM", "src"]);
        assert_eq!(parsed.fail_on, Severity::Medium);
    }

    #[test]
    fn an_unknown_profile_becomes_a_custom_one() {
        // Organisations under LPM or SecNumCloud carry their own profiles; the
        // command line must not reject a name it has never heard of.
        let parsed = options(&["--profile", "acme-internal", "src"]);
        assert_eq!(parsed.profile.to_string(), "custom:acme-internal");

        let prefixed = options(&["--profile", "custom:acme-internal", "src"]);
        assert_eq!(prefixed.profile, parsed.profile);
    }

    #[test]
    fn a_missing_path_is_rejected() {
        let error = parse(["--format", "json"]).err().expect("should fail");
        assert!(error.to_string().contains("no path"));
    }

    #[test]
    fn a_second_path_is_rejected() {
        // Silently ignoring it would scan one tree and report on another.
        let error = parse(["src", "tests"]).err().expect("should fail");
        assert!(error.to_string().contains("only one path"));
    }

    #[test]
    fn an_unknown_flag_is_rejected() {
        let error = parse(["--recursive", "src"]).err().expect("should fail");
        assert!(error.to_string().contains("--recursive"));
    }

    #[test]
    fn no_banner_is_a_flag_but_remains_a_literal_path_after_separator() {
        assert!(!options(&["src"]).no_banner);
        assert!(options(&["--no-banner", "src"]).no_banner);
        assert!(options(&["src", "--no-banner"]).no_banner);
        let literal = options(&["--", "--no-banner"]);
        assert!(!literal.no_banner);
        assert_eq!(literal.root, PathBuf::from("--no-banner"));
        assert!(super::usage().contains("--no-banner"));
    }

    #[test]
    fn every_accepted_format_parses_and_is_documented() {
        // The usage text and the parser are built from the same table; this
        // checks the substitution actually happened, since a `{formats}`
        // placeholder left in place would still print a plausible help screen.
        let help = super::usage();
        for (name, expected) in Format::ACCEPTED {
            assert_eq!(options(&["--format", name, "src"]).format, expected);
            assert!(help.contains(name), "--help does not mention {name}");
        }
        assert!(!help.contains('{'), "a placeholder survived into --help");
    }

    #[test]
    fn an_unknown_format_lists_the_accepted_values() {
        let error = parse(["--format", "pdf", "src"])
            .err()
            .expect("should fail");
        let message = error.to_string();
        assert!(message.contains("pdf"));
        assert!(message.contains("sarif"));
    }

    #[test]
    fn an_unknown_severity_lists_the_accepted_values() {
        let error = parse(["--fail-on", "urgent", "src"])
            .err()
            .expect("should fail");
        let message = error.to_string();
        assert!(message.contains("urgent"));
        assert!(message.contains("informational"));
    }

    #[test]
    fn help_and_version_short_circuit() {
        assert!(matches!(
            parse(["--help"]).expect("should parse"),
            Outcome::Help
        ));
        assert!(matches!(
            parse(["-V"]).expect("should parse"),
            Outcome::Version
        ));
    }
}
