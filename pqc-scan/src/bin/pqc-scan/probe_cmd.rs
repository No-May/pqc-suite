//! Opt-in pqc-scan probe subcommand (ADR-048).
//!
//! Opens TCP connections only when explicitly invoked by the operator.
//! Evaluates all discovered TLS/SSH protocol versions, key-exchange groups,
//! host keys and leaf certificates through the same profile evaluator and
//! report renderers as static scans.

use crate::cli::{self, Format};
use crate::commands::Failure;
use crate::{assess, at_or_above, emit, render_format, EXIT_FINDINGS};
use pqc_core::compliance::{ComplianceProfile, ReferenceDate};
use pqc_core::finding::Severity;
use pqc_core::report::ReportInput;
use pqc_scan::probe::{
    parse_target, probe_target, ProbeTarget, ProtocolChoice, DEFAULT_TIMEOUT_SECS, MAX_TIMEOUT_SECS,
};
use std::ffi::OsString;
use std::process::ExitCode;
use std::time::Duration;

const PROBE_USAGE: &str = "\
pqc-scan probe - opt-in live TLS/SSH endpoint probe

USAGE:
    pqc-scan probe [OPTIONS] <TARGET>...

TARGETS:
    host:port | tls://host[:port] | ssh://host[:port] | host
    Default ports: 443 (tls), 22 (ssh). Under --protocol auto, port 22 selects
    SSH and any other port selects TLS.

OPTIONS:
        --protocol <auto|tls|ssh>   Protocol to probe (default: auto)
        --timeout <SECS>            Connect/read/write timeout in seconds
                                    (1..=300, default: 5)
        --sni <HOST>                Override TLS SNI hostname
    -f, --format <FORMAT>           Output format: text, json, sarif, csv,
                                    html, cbom (default: text)
        --profile <NAME>            Compliance profile (default: anssi-2026)
        --as-of <YYYY-MM-DD>        Date dated clauses are evaluated at
                                    (default: today)
        --min-severity <NAME>       Report findings at or above this bucket
                                    (default: informational)
        --fail-on <NAME>            Exit 1 at or above this bucket
                                    (default: high)
    -h, --help                      Print this help
";

pub(crate) fn run(arguments: &[OsString]) -> Result<ExitCode, Failure> {
    let mut parser = lexopt::Parser::from_iter(
        std::iter::once(OsString::from("pqc-scan probe")).chain(arguments.iter().cloned()),
    );

    let mut raw_targets: Vec<String> = Vec::new();
    let mut protocol = ProtocolChoice::Auto;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut sni: Option<String> = None;
    let mut format = Format::Text;
    let mut profile = ComplianceProfile::Anssi2026;
    let mut as_of: Option<ReferenceDate> = None;
    let mut min_severity = Severity::Informational;
    let mut fail_on = Severity::High;

    while let Some(arg) = parser
        .next()
        .map_err(|error| Failure::Usage(error.to_string()))?
    {
        use lexopt::Arg::{Long, Short, Value};
        match arg {
            Short('h') | Long("help") => {
                emit(PROBE_USAGE);
                return Ok(ExitCode::SUCCESS);
            }
            Long("protocol") => {
                let value = cli::value_of(&mut parser, "--protocol")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
                protocol = ProtocolChoice::parse(&value).ok_or_else(|| {
                    Failure::Usage(format!(
                        "unknown --protocol: {value}. Expected auto, tls or ssh."
                    ))
                })?;
            }
            Long("timeout") => {
                let value = cli::value_of(&mut parser, "--timeout")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
                let parsed: u64 = value.parse().map_err(|_| {
                    Failure::Usage(format!(
                        "--timeout expects an integer number of seconds, got: {value}"
                    ))
                })?;
                if parsed == 0 || parsed > MAX_TIMEOUT_SECS {
                    return Err(Failure::Usage(format!(
                        "--timeout must be between 1 and {MAX_TIMEOUT_SECS} seconds, got: {parsed}"
                    )));
                }
                timeout_secs = parsed;
            }
            Long("sni") => {
                sni = Some(
                    cli::value_of(&mut parser, "--sni")
                        .map_err(|e| Failure::Usage(e.to_string()))?,
                );
            }
            Short('f') | Long("format") => {
                let value = cli::value_of(&mut parser, "--format")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
                format = cli::parse_format(&value).map_err(|e| Failure::Usage(e.to_string()))?;
            }
            Long("profile") => {
                let value = cli::value_of(&mut parser, "--profile")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
                profile = cli::parse_profile(&value);
            }
            Long("as-of") => {
                let value = cli::value_of(&mut parser, "--as-of")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
                as_of = Some(ReferenceDate::parse(&value).ok_or_else(|| {
                    Failure::Usage(format!(
                        "--as-of expects a date as YYYY-MM-DD, got: {value}"
                    ))
                })?);
            }
            Long("min-severity") => {
                let value = cli::value_of(&mut parser, "--min-severity")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
                min_severity = cli::parse_severity(&value, "--min-severity")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
            }
            Long("fail-on") => {
                let value = cli::value_of(&mut parser, "--fail-on")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
                fail_on = cli::parse_severity(&value, "--fail-on")
                    .map_err(|e| Failure::Usage(e.to_string()))?;
            }
            Value(target) => {
                let text = target
                    .into_string()
                    .map_err(|_| Failure::Usage("target is not valid UTF-8".to_owned()))?;
                raw_targets.push(text);
            }
            other => return Err(Failure::Usage(other.unexpected().to_string())),
        }
    }

    if raw_targets.is_empty() {
        return Err(Failure::Usage(
            "probe expects at least one <TARGET>. See 'pqc-scan probe --help'.".to_owned(),
        ));
    }

    let targets: Vec<ProbeTarget> = raw_targets
        .iter()
        .map(|raw| parse_target(raw, protocol, sni.as_deref()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| Failure::Usage(error.to_string()))?;

    let timeout = Duration::from_secs(timeout_secs);
    let mut findings = Vec::new();
    for target in &targets {
        let probed = probe_target(target, timeout)
            .map_err(|error| Failure::Run(format!("probe {}: {error}", target.display)))?;
        findings.extend(probed);
    }

    findings.retain(|finding| at_or_above(finding.severity, min_severity));
    findings.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.location.cmp(&right.location))
    });

    let as_of = as_of.unwrap_or_else(ReferenceDate::today);
    let assessment = assess(&findings, &profile, as_of, None)
        .map_err(|error| Failure::Run(error.to_string()))?;

    let scanned_root = targets
        .iter()
        .map(|target| target.display.as_str())
        .collect::<Vec<_>>()
        .join(", ");

    let input = ReportInput {
        findings: &findings,
        profile: &profile,
        assessment: assessment.as_ref(),
        coverage: None,
        components: &[],
        scanned_root: &scanned_root,
        context: None,
        strict_declarations: false,
        progress: None,
    };

    let rendered =
        render_format(format, &input).map_err(|error| Failure::Run(error.to_string()))?;
    emit(&rendered);

    let reached = findings
        .iter()
        .any(|finding| at_or_above(finding.severity, fail_on));
    let unresolved = assessment.as_ref().is_some_and(|held| {
        findings.iter().any(|finding| {
            held.evaluation(&finding.id)
                .is_some_and(|e| e.fails_gated_run(false))
        })
    });

    Ok(if reached || unresolved {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}
