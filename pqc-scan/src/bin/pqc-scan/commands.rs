//! Subcommands: `evidence`.
//!
//! A subcommand is recognised only as the first argument, so a directory named
//! `evidence` is still scanned with `pqc-scan ./evidence`.

use crate::cli::{self, Outcome};
use crate::evidence::{self, FileHashes, ManifestInput, Output};
use crate::{emit, report_error, scan, ScanFailure, EXIT_FINDINGS, EXIT_SCAN_ERROR, EXIT_USAGE};
use pqc_core::report::ReportGenerator;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Subcommand section of `--help`.
pub(crate) const USAGE: &str = "\
SUBCOMMANDS:
    pqc-scan evidence --out <DIR> [--file-hashes all|none] [OPTIONS] <PATH>
                                  Write a reproducible evidence bundle: JSON,
                                  SARIF, HTML and CBOM reports plus
                                  manifest.json (tool and binary SHA-256, rules
                                  digest, profile, --as-of, SHA-256 of every
                                  file under PATH, regulatory mapping).
                                  Pass --as-of for a byte-identical replay.
";

/// Run a subcommand when the first argument names one.
pub(crate) fn dispatch(arguments: &[OsString]) -> Option<ExitCode> {
    let first = arguments.first()?.to_str()?;
    let rest = arguments.get(1..).unwrap_or_default();
    let result = match first {
        "evidence" => run_evidence(rest),
        _ => return None,
    };
    Some(match result {
        Ok(code) => code,
        Err(Failure::Usage(message)) => {
            report_error(&format!("usage: {message}"));
            ExitCode::from(EXIT_USAGE)
        }
        Err(Failure::Run(message)) => {
            report_error(&message);
            ExitCode::from(EXIT_SCAN_ERROR)
        }
    })
}

/// Why a subcommand stopped.
pub(crate) enum Failure {
    Usage(String),
    Run(String),
}

/// Remove `flag VALUE` / `flag=VALUE` from `arguments`, returning the value.
pub(crate) fn take_value(
    arguments: &mut Vec<OsString>,
    names: &[&str],
) -> Result<Option<String>, Failure> {
    let mut found = None;
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        let text = argument.to_string_lossy().into_owned();
        if text == "--" {
            break;
        }
        if names.contains(&text.as_str()) {
            arguments.remove(index);
            if index >= arguments.len() {
                return Err(Failure::Usage(format!("{text} expects a value")));
            }
            let value = arguments.remove(index);
            found = Some(value.into_string().map_err(|_| {
                Failure::Usage(format!("{text} received a value that is not valid UTF-8"))
            })?);
            continue;
        }
        if let Some((name, value)) = text.split_once('=') {
            if names.contains(&name) {
                arguments.remove(index);
                found = Some(value.to_owned());
                continue;
            }
        }
        index += 1;
    }
    Ok(found)
}

/// Write a file the user designated on the command line (`--out`, or the
/// `.sig` next to a file they named). The only place a subcommand writes a
/// file; see the matching exception in .semgrep/pqc.yaml.
fn write_requested_output(path: &Path, contents: &[u8]) -> Result<(), Failure> {
    std::fs::write(path, contents)
        .map_err(|error| Failure::Run(format!("cannot write {}: {error}", path.display())))
}

fn run_evidence(arguments: &[OsString]) -> Result<ExitCode, Failure> {
    let mut arguments = arguments.to_vec();
    let out = take_value(&mut arguments, &["--out", "-o"])?
        .ok_or_else(|| Failure::Usage("evidence needs --out <DIR>".to_owned()))?;
    let file_hashes = match take_value(&mut arguments, &["--file-hashes"])?.as_deref() {
        None | Some("all") => FileHashes::All,
        Some("none") => FileHashes::Omit,
        Some(other) => {
            return Err(Failure::Usage(format!(
                "--file-hashes expects all or none, got: {other}"
            )))
        }
    };
    let options = match cli::parse(arguments).map_err(|e| Failure::Usage(e.to_string()))? {
        Outcome::Run(options) => *options,
        Outcome::Help => {
            emit(&cli::usage());
            return Ok(ExitCode::SUCCESS);
        }
        Outcome::Version => {
            emit(&format!("pqc-scan {}\n", env!("CARGO_PKG_VERSION")));
            return Ok(ExitCode::SUCCESS);
        }
    };
    let excluded = crate::resolve_exclusions(&options).map_err(Failure::Usage)?;

    let out = PathBuf::from(out);
    std::fs::create_dir_all(&out)
        .map_err(|error| Failure::Run(format!("cannot create {}: {error}", out.display())))?;

    // Same scan as a plain run: pqc.toml context, --baseline and
    // --strict-declarations apply to the bundle too (ADR-034, ADR-040).
    let scanned = scan(&options, excluded.clone()).map_err(|failure| match failure {
        ScanFailure::Usage(message) => Failure::Usage(message),
        ScanFailure::Core(error) => Failure::Run(error.to_string()),
    })?;
    let context = match scanned.declared.as_ref() {
        Some(held) => {
            let bytes = std::fs::read(&held.file)
                .map_err(|error| Failure::Run(format!("cannot read {}: {error}", held.file)))?;
            Some((held.file.clone(), evidence::sha256_hex(&bytes)))
        }
        None => None,
    };
    let input = scanned.input(&options);
    let render = |name: &'static str, result: Result<String, pqc_core::error::CoreError>| {
        result
            .map(|mut contents| {
                if !contents.ends_with('\n') {
                    contents.push('\n');
                }
                Output { name, contents }
            })
            .map_err(|e| Failure::Run(e.to_string()))
    };
    let outputs = vec![
        render("report.json", crate::report::JsonReport.render(&input))?,
        render("report.sarif", crate::sarif::SarifReport.render(&input))?,
        render("report.html", crate::html::HtmlReport.render(&input))?,
        render("cbom.cdx.json", crate::cbom::CbomReport.render(&input))?,
    ];

    // The bundle must not hash itself when it is written under the root.
    let mut hash_excluded = excluded.clone();
    if let Ok(canonical) = out.canonicalize() {
        hash_excluded.push(canonical);
    }
    hash_excluded.push(out.clone());
    let root = options
        .root
        .canonicalize()
        .unwrap_or_else(|_| options.root.clone());
    let hash_excluded: Vec<PathBuf> = hash_excluded
        .into_iter()
        .map(|p| p.canonicalize().unwrap_or(p))
        .collect();
    let file_hashes = if options.anonymize {
        FileHashes::Omit
    } else {
        file_hashes
    };
    let files =
        evidence::hash_tree(&root, &hash_excluded).map_err(|e| Failure::Run(e.to_string()))?;
    let excluded_text: Vec<String> = if options.anonymize {
        Vec::new()
    } else {
        options
            .excluded
            .iter()
            .map(|p| p.display().to_string())
            .collect()
    };

    let manifest = evidence::render_manifest(&ManifestInput {
        binary_sha256: evidence::binary_sha256(),
        profile: &options.profile,
        as_of: scanned.as_of,
        as_of_explicit: options.as_of.is_some(),
        scanned_root: &scanned.scanned_root,
        anonymized: options.anonymize,
        excluded: &excluded_text,
        files: &files,
        file_hashes,
        findings: &scanned.findings,
        outputs: &outputs,
        context,
        strict_declarations: options.strict_declarations,
    })
    .map_err(|e| Failure::Run(e.to_string()))?;

    for output in &outputs {
        write_requested_output(&out.join(output.name), output.contents.as_bytes())?;
    }
    write_requested_output(&out.join(evidence::MANIFEST), manifest.as_bytes())?;
    emit(&format!(
        "evidence bundle written to {} ({} findings, {} files hashed)\n",
        out.display(),
        scanned.findings.len(),
        if file_hashes == FileHashes::All {
            files.len()
        } else {
            0
        }
    ));

    // One gate for every entry point: --fail-on, ratchet and the declaration
    // exemption (ADR-033, ADR-034).
    Ok(if crate::fails_gate(&options, &scanned) {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}
