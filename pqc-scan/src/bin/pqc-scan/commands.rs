//! Subcommands: `aggregate`, `evidence`, `keygen`, `probe`, `sign`, `verify`.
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
    pqc-scan aggregate <INPUT>... [-f|--format text|json|html|csv|cbom]
                       [--out <PATH>] [--previous <AGGREGATED_JSON>]
                                  Consolidate multiple report.json files and/or
                                  evidence/ bundles into one multi-repo view.
    pqc-scan evidence --out <DIR> [--file-hashes all|none] [OPTIONS] <PATH>
                                  Write a reproducible evidence bundle: JSON,
                                  SARIF, HTML and CBOM reports plus
                                  manifest.json (tool and binary SHA-256, rules
                                  digest, profile, --as-of, SHA-256 of every
                                  file under PATH, regulatory mapping).
                                  Pass --as-of for a byte-identical replay.
    pqc-scan keygen [--algorithm ml-dsa-65|ml-dsa-87] --out <STEM>
                                  Write STEM.key (secret) and STEM.pub
    pqc-scan sign --key <STEM.key> <FILE>...
                                  Write FILE.sig (ML-DSA, FIPS 204)
    pqc-scan verify --pub <STEM.pub> <FILE>...
                                  Check FILE.sig; exit 1 if any is invalid
    pqc-scan probe [OPTIONS] <TARGET>...
                                  Opt-in live TLS/SSH endpoint probe (ADR-048)
";

/// Run a subcommand when the first argument names one.
pub(crate) fn dispatch(arguments: &[OsString]) -> Option<ExitCode> {
    let first = arguments.first()?.to_str()?;
    let rest = arguments.get(1..).unwrap_or_default();
    let result = match first {
        "aggregate" => run_aggregate(rest),
        "evidence" => run_evidence(rest),
        "keygen" => run_keygen(rest),
        "sign" => run_sign(rest),
        "verify" => run_verify(rest),
        "probe" => crate::probe_cmd::run(rest),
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

fn read_text(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path)
        .map_err(|error| Failure::Run(format!("cannot read {}: {error}", path.display())))
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, Failure> {
    std::fs::read(path)
        .map_err(|error| Failure::Run(format!("cannot read {}: {error}", path.display())))
}

fn positional(arguments: Vec<OsString>) -> Result<Vec<PathBuf>, Failure> {
    let mut files = Vec::new();
    for argument in arguments {
        let text = argument.to_string_lossy();
        if text.starts_with('-') && text != "-" && text != "--" {
            return Err(Failure::Usage(format!("unknown option: {text}")));
        }
        if text != "--" {
            files.push(PathBuf::from(argument));
        }
    }
    if files.is_empty() {
        return Err(Failure::Usage("no file given".to_owned()));
    }
    Ok(files)
}

fn sig_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".sig");
    PathBuf::from(name)
}

fn run_keygen(arguments: &[OsString]) -> Result<ExitCode, Failure> {
    use crate::sign::{Algorithm, PrivateKey};
    let mut arguments = arguments.to_vec();
    let requested = take_value(&mut arguments, &["--algorithm"])?;
    #[cfg(feature = "hybrid-signing")]
    if let Some(name) = requested.as_deref() {
        if let Some(hybrid) = crate::hybrid::HybridAlgorithm::parse(name) {
            return keygen_hybrid(&mut arguments, hybrid);
        }
    }
    #[cfg(not(feature = "hybrid-signing"))]
    if requested.as_deref().is_some_and(|name| name.contains('+')) {
        return Err(Failure::Usage(format!(
            "{} needs a build with --features hybrid-signing (Rust 1.87 or later)",
            requested.unwrap_or_default()
        )));
    }
    let algorithm = match requested {
        None => Algorithm::MlDsa65,
        Some(name) => Algorithm::parse(&name).ok_or_else(|| {
            Failure::Usage(format!(
                "unknown algorithm: {name}. Expected ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s, slh-dsa-sha2-192s or slh-dsa-sha2-256s."
            ))
        })?,
    };
    let stem = take_value(&mut arguments, &["--out", "-o"])?
        .ok_or_else(|| Failure::Usage("keygen needs --out <STEM>".to_owned()))?;
    if let Some(extra) = arguments.first() {
        return Err(Failure::Usage(format!(
            "unexpected argument: {}",
            extra.to_string_lossy()
        )));
    }
    let key = PrivateKey::generate(algorithm).map_err(Failure::Run)?;
    let secret = PathBuf::from(format!("{stem}.key"));
    let public = PathBuf::from(format!("{stem}.pub"));
    for path in [&secret, &public] {
        if path.exists() {
            return Err(Failure::Run(format!(
                "{} already exists; refusing to overwrite a key",
                path.display()
            )));
        }
    }
    write_secret(&secret, key.encode().as_bytes())?;
    let public_key = key.public();
    write_requested_output(&public, public_key.encode().as_bytes())?;
    emit(&format!(
        "{} key {} written to {} (secret) and {}\n",
        algorithm.as_str(),
        public_key.key_id(),
        secret.display(),
        public.display()
    ));
    Ok(ExitCode::SUCCESS)
}

/// Create a file readable by its owner only, where the platform allows it.
fn write_secret(path: &Path, contents: &[u8]) -> Result<(), Failure> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| Failure::Run(format!("cannot create {}: {error}", path.display())))?;
    file.write_all(contents)
        .map_err(|error| Failure::Run(format!("cannot write {}: {error}", path.display())))
}

fn run_sign(arguments: &[OsString]) -> Result<ExitCode, Failure> {
    use crate::sign::{encode_signature, PrivateKey};
    let mut arguments = arguments.to_vec();
    let key_path = take_value(&mut arguments, &["--key", "-k"])?
        .ok_or_else(|| Failure::Usage("sign needs --key <FILE>".to_owned()))?;
    let files = positional(arguments)?;
    let key_text = read_text(Path::new(&key_path))?;
    #[cfg(feature = "hybrid-signing")]
    if crate::hybrid::is_v2(&key_text) {
        return sign_hybrid(&key_text, &files);
    }
    #[cfg(not(feature = "hybrid-signing"))]
    if key_text.trim_start().starts_with("pqc-scan-private-key v2") {
        return Err(Failure::Run(
            "hybrid (v2) key: this build has no hybrid-signing feature (needs Rust 1.87 or later)"
                .to_owned(),
        ));
    }
    let key = PrivateKey::decode(&key_text).map_err(Failure::Run)?;
    let public = key.public();
    for file in &files {
        let message = read_bytes(file)?;
        let signature = key.sign(&message).map_err(Failure::Run)?;
        // Self-check before publishing: a fault during signing must not ship.
        if !public.verify(&message, &signature) {
            return Err(Failure::Run(format!(
                "self-verification failed for {}",
                file.display()
            )));
        }
        let target = sig_path(file);
        write_requested_output(
            &target,
            encode_signature(&public, &message, &signature).as_bytes(),
        )?;
        emit(&format!(
            "signed {} -> {}\n",
            file.display(),
            target.display()
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn run_verify(arguments: &[OsString]) -> Result<ExitCode, Failure> {
    use crate::sign::{verify_signature, PublicKey};
    let mut arguments = arguments.to_vec();
    let pub_path = take_value(&mut arguments, &["--pub", "-p"])?
        .ok_or_else(|| Failure::Usage("verify needs --pub <FILE>".to_owned()))?;
    let files = positional(arguments)?;
    let public_text = read_text(Path::new(&pub_path))?;
    #[cfg(feature = "hybrid-signing")]
    if crate::hybrid::is_v2(&public_text) {
        return verify_hybrid(&public_text, &files);
    }
    #[cfg(not(feature = "hybrid-signing"))]
    if public_text
        .trim_start()
        .starts_with("pqc-scan-public-key v2")
    {
        return Err(Failure::Run(
            "hybrid (v2) public key: this build has no hybrid-signing feature (needs Rust 1.87 or later)"
                .to_owned(),
        ));
    }
    let public = PublicKey::decode(&public_text).map_err(Failure::Run)?;
    let mut failed = false;
    for file in &files {
        let message = read_bytes(file)?;
        let signature = read_text(&sig_path(file))?;
        match verify_signature(&public, &message, &signature) {
            Ok(()) => emit(&format!(
                "OK {} ({} key {})\n",
                file.display(),
                public.algorithm.as_str(),
                public.key_id()
            )),
            Err(reason) => {
                failed = true;
                report_error(&format!("FAILED {}: {reason}", file.display()));
            }
        }
    }
    Ok(if failed {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(feature = "hybrid-signing")]
fn keygen_hybrid(
    arguments: &mut Vec<OsString>,
    algorithm: crate::hybrid::HybridAlgorithm,
) -> Result<ExitCode, Failure> {
    let stem = take_value(arguments, &["--out", "-o"])?
        .ok_or_else(|| Failure::Usage("keygen needs --out <STEM>".to_owned()))?;
    if let Some(extra) = arguments.first() {
        return Err(Failure::Usage(format!(
            "unexpected argument: {}",
            extra.to_string_lossy()
        )));
    }
    let key = crate::hybrid::HybridPrivateKey::generate(algorithm).map_err(Failure::Run)?;
    let secret = PathBuf::from(format!("{stem}.key"));
    let public = PathBuf::from(format!("{stem}.pub"));
    for path in [&secret, &public] {
        if path.exists() {
            return Err(Failure::Run(format!(
                "{} already exists; refusing to overwrite a key",
                path.display()
            )));
        }
    }
    write_secret(&secret, key.encode().as_bytes())?;
    let public_key = key.public();
    write_requested_output(&public, public_key.encode().as_bytes())?;
    emit(&format!(
        "{} key {} written to {} (secret) and {}
",
        algorithm.as_str(),
        public_key.key_id(),
        secret.display(),
        public.display()
    ));
    Ok(ExitCode::SUCCESS)
}

#[cfg(feature = "hybrid-signing")]
fn sign_hybrid(key_text: &str, files: &[PathBuf]) -> Result<ExitCode, Failure> {
    use crate::hybrid::{encode_signature, HybridPrivateKey};
    let key = HybridPrivateKey::decode(key_text).map_err(Failure::Run)?;
    let public = key.public();
    for file in files {
        let message = read_bytes(file)?;
        let signatures = key.sign(&message).map_err(Failure::Run)?;
        if !public.verify(&message, &signatures.0, &signatures.1) {
            return Err(Failure::Run(format!(
                "self-verification failed for {}",
                file.display()
            )));
        }
        let target = sig_path(file);
        write_requested_output(
            &target,
            encode_signature(&public, &message, &signatures).as_bytes(),
        )?;
        emit(&format!(
            "signed {} -> {} (hybrid)
",
            file.display(),
            target.display()
        ));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(feature = "hybrid-signing")]
fn verify_hybrid(public_text: &str, files: &[PathBuf]) -> Result<ExitCode, Failure> {
    use crate::hybrid::{verify_signature, HybridPublicKey};
    let public = HybridPublicKey::decode(public_text).map_err(Failure::Run)?;
    let mut failed = false;
    for file in files {
        let message = read_bytes(file)?;
        let signature = read_text(&sig_path(file))?;
        match verify_signature(&public, &message, &signature) {
            Ok(()) => emit(&format!(
                "OK {} (hybrid {} key {})
",
                file.display(),
                "ml-dsa+ecdsa-p384",
                public.key_id()
            )),
            Err(reason) => {
                failed = true;
                report_error(&format!("FAILED {}: {reason}", file.display()));
            }
        }
    }
    Ok(if failed {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}

/// Usage text for `pqc-scan aggregate --help`.
const AGGREGATE_USAGE: &str = "\
pqc-scan aggregate - consolidate reports and evidence bundles across repositories

USAGE:
    pqc-scan aggregate [OPTIONS] <INPUT>...

ARGUMENTS:
    <INPUT>...                    One or more report.json files (from
                                  `pqc-scan --format json`) or evidence/
                                  directories (from `pqc-scan evidence`)

OPTIONS:
    -f, --format <FORMAT>         Output format: text, json, html, csv, cbom
                                  (default: text)
        --out <PATH>              Write output to PATH instead of stdout
        --previous <FILE>         Previous `pqc-scan aggregate --format json`
                                  output to compute new/resolved deltas
    -h, --help                    Print this help
";

fn run_aggregate(rest: &[OsString]) -> Result<ExitCode, Failure> {
    if rest.iter().any(|arg| arg == "-h" || arg == "--help") {
        emit(AGGREGATE_USAGE);
        return Ok(ExitCode::SUCCESS);
    }

    let mut arguments: Vec<OsString> = rest.to_vec();
    let format_raw = take_value(&mut arguments, &["-f", "--format"])?;
    let out_path = take_value(&mut arguments, &["--out"])?;
    let previous_raw = take_value(&mut arguments, &["--previous"])?;

    let format = match format_raw.as_deref() {
        Some(value) => crate::aggregate::AggregateFormat::parse(value).map_err(Failure::Usage)?,
        None => crate::aggregate::AggregateFormat::Text,
    };

    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut after_double_dash = false;
    for arg in arguments {
        let text = arg.to_string_lossy();
        if !after_double_dash && text == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && text.starts_with('-') {
            return Err(Failure::Usage(format!(
                "unknown option `{text}` for aggregate (try `pqc-scan aggregate --help`)"
            )));
        }
        inputs.push(PathBuf::from(arg));
    }

    if inputs.is_empty() {
        return Err(Failure::Usage(
            "aggregate expects at least one <INPUT> (report.json file or evidence/ directory)"
                .to_owned(),
        ));
    }

    let previous = previous_raw.map(PathBuf::from);
    let report =
        crate::aggregate::AggregatedReport::load_and_aggregate(&inputs, previous.as_deref())
            .map_err(Failure::Usage)?;

    for warning in &report.warnings {
        report_error(&format!("warning: {warning}"));
    }

    let rendered = report.render(format);
    if let Some(target) = out_path {
        write_requested_output(Path::new(&target), rendered.as_bytes())?;
    } else {
        emit(&rendered);
    }

    Ok(ExitCode::SUCCESS)
}
