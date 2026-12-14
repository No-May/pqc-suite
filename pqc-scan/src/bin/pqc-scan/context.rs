//! Loading `pqc.toml`, the opt-in context file (ADR-030).
//!
//! The file is read with a strict subset of TOML rather than a TOML crate:
//! the project keeps `serde` and any parser of untrusted input out of the
//! shipped binary (ADR-004, docs/DEPENDENCIES.md). The subset is chosen so that
//! anything it accepts means the same thing to a real TOML parser, and anything
//! outside it is refused with its line number rather than guessed at:
//!
//! - `# comment` lines and trailing comments outside strings;
//! - `[risk]` and `[[component]]` headers, nothing else;
//! - `key = value` with a value that is a basic string ("..."), a decimal
//!   integer, `true`/`false`, or a one-line array of basic strings.
//!
//! Unknown keys, duplicate keys, wrong types and missing required keys are
//! errors (exit 2): a misspelt `pq_targeted` that was silently ignored would
//! leave every verdict as if nothing had been declared.

use pqc_core::algorithm::AlgorithmRegistry as _;
use pqc_core::algorithm::QuantumRisk;
use pqc_core::context::{ComponentContext, ContextReport, CrqcHorizon, Exposure, SensitivityLevel};
use pqc_core::finding::Finding;
use pqc_rules::StaticRegistry;
use std::path::Path;

/// Name of the file discovered at the scan root.
pub(crate) const FILE_NAME: &str = "pqc.toml";

/// Schema version this build reads.
const VERSION: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<String>),
}

impl Value {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Str(_) => "a string",
            Self::Int(_) => "an integer",
            Self::Bool(_) => "a boolean",
            Self::List(_) => "an array of strings",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Top,
    Risk,
    Component,
}

/// Read and validate a context file.
///
/// # Errors
///
/// A message naming the file and line, for the caller to print with exit 2.
pub(crate) fn load(path: &Path) -> Result<ContextReport, String> {
    let label = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|error| format!("{label}: {error}"))?;
    parse(&text, &label)
}

/// Parse the text of a context file; `label` prefixes every error.
pub(crate) fn parse(text: &str, label: &str) -> Result<ContextReport, String> {
    let mut section = Section::Top;
    let mut version: Option<i64> = None;
    let mut risk_seen = false;
    let mut horizon_years: Option<(u32, usize)> = None;
    let mut horizon_source: Option<String> = None;
    let mut components: Vec<(ComponentContext, usize)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for (index, raw) in text.lines().enumerate() {
        let number = index.saturating_add(1);
        let error = |message: String| format!("{label}:{number}: {message}");
        let line = strip_comment(raw).map_err(&error)?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "[risk]" {
            if risk_seen {
                return Err(error("duplicate [risk] table".to_owned()));
            }
            risk_seen = true;
            section = Section::Risk;
            seen.clear();
            continue;
        }
        if line == "[[component]]" {
            components.push((ComponentContext::default(), number));
            section = Section::Component;
            seen.clear();
            continue;
        }
        if line.starts_with('[') {
            return Err(error(format!(
                "unsupported table {line}: only [risk] and [[component]] are allowed"
            )));
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(error(format!("expected key = value, found {line}")));
        };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            return Err(error(format!(
                "unsupported key {key}: bare lowercase keys only"
            )));
        }
        if seen.iter().any(|known| known == key) {
            return Err(error(format!("duplicate key {key}")));
        }
        seen.push(key.to_owned());
        let value = parse_value(value.trim()).map_err(&error)?;

        match section {
            Section::Top => match (key, value) {
                ("version", Value::Int(found)) => version = Some(found),
                ("version", other) => return Err(error(wrong("version", "an integer", &other))),
                _ => return Err(error(format!("unknown top-level key {key}"))),
            },
            Section::Risk => match (key, value) {
                ("crqc_horizon_years", Value::Int(found)) => {
                    let years = u32::try_from(found)
                        .ok()
                        .filter(|years| (1..=100).contains(years))
                        .ok_or_else(|| {
                            error("crqc_horizon_years must be between 1 and 100".to_owned())
                        })?;
                    horizon_years = Some((years, number));
                }
                ("crqc_horizon_source", Value::Str(found)) => {
                    if found.trim().is_empty() {
                        return Err(error("crqc_horizon_source must not be empty".to_owned()));
                    }
                    horizon_source = Some(found);
                }
                ("crqc_horizon_years", other) => {
                    return Err(error(wrong("crqc_horizon_years", "an integer", &other)))
                }
                ("crqc_horizon_source", other) => {
                    return Err(error(wrong("crqc_horizon_source", "a string", &other)))
                }
                _ => return Err(error(format!("unknown key {key} in [risk]"))),
            },
            Section::Component => {
                let Some((component, _)) = components.last_mut() else {
                    return Err(error("key outside a table".to_owned()));
                };
                set_component(component, key, value).map_err(&error)?;
            }
        }
    }

    match version {
        Some(VERSION) => {}
        Some(other) => {
            return Err(format!(
                "{label}: version {other} is not supported (this build reads version {VERSION})"
            ))
        }
        None => return Err(format!("{label}: missing version = {VERSION}")),
    }

    let horizon = match (horizon_years, horizon_source) {
        (Some((years, _)), Some(source)) => Some(CrqcHorizon { years, source }),
        (None, None) => None,
        (Some((_, line)), None) => {
            return Err(format!(
                "{label}:{line}: crqc_horizon_years needs crqc_horizon_source: the report \
                 prints where the horizon comes from"
            ))
        }
        (None, Some(_)) => {
            return Err(format!(
                "{label}: crqc_horizon_source is set but crqc_horizon_years is not"
            ))
        }
    };

    let mut checked = Vec::with_capacity(components.len());
    for (component, line) in components {
        if component.name.is_empty() {
            return Err(format!("{label}:{line}: [[component]] needs a name"));
        }
        if component.paths.is_empty() {
            return Err(format!(
                "{label}:{line}: component {} needs a non-empty paths array",
                component.name
            ));
        }
        if !component.hybrid_paths.is_empty() && component.hybrid_with.is_none() {
            return Err(format!(
                "{label}:{line}: hybrid_paths needs hybrid_with: the report names the \
                 post-quantum counterpart the declaration relies on"
            ));
        }
        if checked
            .iter()
            .any(|known: &ComponentContext| known.name == component.name)
        {
            return Err(format!(
                "{label}:{line}: duplicate component name {}",
                component.name
            ));
        }
        checked.push(component);
    }

    Ok(ContextReport::new(label.to_owned(), horizon, checked))
}

fn set_component(component: &mut ComponentContext, key: &str, value: Value) -> Result<(), String> {
    match (key, value) {
        ("name", Value::Str(found)) if !found.trim().is_empty() => component.name = found,
        ("name", Value::Str(_)) => return Err("name must not be empty".to_owned()),
        ("paths", Value::List(found)) => {
            if let Some(bad) = found
                .iter()
                .find(|glob| glob.is_empty() || glob.starts_with('/'))
            {
                return Err(format!(
                    "paths entry {bad:?} must be a non-empty glob relative to the scan root"
                ));
            }
            component.paths = found;
        }
        ("confidentiality_years", Value::Int(found)) => {
            component.confidentiality_years = Some(years(found, "confidentiality_years")?);
        }
        ("migration_years", Value::Int(found)) => {
            component.migration_years = Some(years(found, "migration_years")?);
        }
        ("pq_targeted", Value::Bool(found)) => component.pq_targeted = Some(found),
        ("exposure", Value::Str(found)) => {
            component.exposure = Some(Exposure::parse(&found).ok_or_else(|| {
                format!("exposure must be internet, internal or none, found {found:?}")
            })?);
        }
        ("sensitivity", Value::Str(found)) if !found.trim().is_empty() => {
            component.sensitivity = Some(found);
        }
        ("sensitivity_level", Value::Str(found)) => {
            component.sensitivity_level =
                Some(SensitivityLevel::parse(&found).ok_or_else(|| {
                    format!(
                        "sensitivity_level must be public, internal, confidential or \
                         restricted, found {found:?}"
                    )
                })?);
        }
        ("hybrid_with", Value::Str(found)) => {
            let canonical = canonical_counterpart(&found).ok_or_else(|| {
                format!(
                    "hybrid_with must name a post-quantum key exchange or signature                      mechanism ANSSI-PG-083 section 2.2 recognises ({}), found {found:?}",
                    PQ_COUNTERPARTS.join(", ")
                )
            })?;
            component.hybrid_with = Some(canonical);
        }
        ("hybrid_paths", Value::List(found)) => {
            if let Some(bad) = found
                .iter()
                .find(|glob| glob.is_empty() || glob.starts_with('/'))
            {
                return Err(format!(
                    "hybrid_paths entry {bad:?} must be a non-empty glob relative to the scan root"
                ));
            }
            component.hybrid_paths = found;
        }
        ("sensitivity", Value::Str(_)) => return Err("sensitivity must not be empty".to_owned()),
        ("name" | "exposure" | "sensitivity", other) => return Err(wrong(key, "a string", &other)),
        ("paths", other) => return Err(wrong(key, "an array of strings", &other)),
        ("confidentiality_years" | "migration_years", other) => {
            return Err(wrong(key, "an integer", &other))
        }
        ("pq_targeted", other) => return Err(wrong(key, "a boolean", &other)),
        _ => return Err(format!("unknown key {key} in [[component]]")),
    }
    Ok(())
}

fn years(found: i64, key: &str) -> Result<u32, String> {
    u32::try_from(found)
        .ok()
        .filter(|years| *years <= 100)
        .ok_or_else(|| format!("{key} must be between 0 and 100"))
}

fn wrong(key: &str, expected: &str, found: &Value) -> String {
    format!("{key} must be {expected}, found {}", found.kind())
}

/// The line without its comment, refusing an unterminated string.
fn strip_comment(line: &str) -> Result<String, String> {
    let mut out = String::with_capacity(line.len());
    let mut in_string = false;
    let mut escaped = false;
    for c in line.chars() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '#' => return Ok(out),
            '"' => {
                in_string = true;
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    if in_string {
        return Err("unterminated string".to_owned());
    }
    Ok(out)
}

fn parse_value(text: &str) -> Result<Value, String> {
    if text == "true" {
        return Ok(Value::Bool(true));
    }
    if text == "false" {
        return Ok(Value::Bool(false));
    }
    if text.starts_with('"') {
        let (string, rest) = parse_string(text)?;
        if !rest.trim().is_empty() {
            return Err(format!("unexpected text after string: {}", rest.trim()));
        }
        return Ok(Value::Str(string));
    }
    if let Some(inner) = text.strip_prefix('[') {
        let Some(inner) = inner.trim_end().strip_suffix(']') else {
            return Err("arrays must open and close on one line".to_owned());
        };
        let mut items = Vec::new();
        let mut rest = inner.trim();
        while !rest.is_empty() {
            if !rest.starts_with('"') {
                return Err("arrays may only hold basic strings".to_owned());
            }
            let (item, after) = parse_string(rest)?;
            items.push(item);
            let after = after.trim_start();
            rest = match after.strip_prefix(',') {
                Some(next) => next.trim_start(),
                None if after.is_empty() => after,
                None => return Err(format!("expected , in array, found {after}")),
            };
        }
        return Ok(Value::List(items));
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        return text
            .parse::<i64>()
            .map(Value::Int)
            .map_err(|_| format!("integer out of range: {text}"));
    }
    Err(format!(
        "unsupported value {text}: strings, integers, booleans and arrays of strings only"
    ))
}

/// A basic string at the start of `text`, and what follows it.
fn parse_string(text: &str) -> Result<(String, &str), String> {
    let mut chars = text.char_indices();
    if !matches!(chars.next(), Some((_, '"'))) {
        return Err("expected a string".to_owned());
    }
    let mut out = String::new();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => {
                let rest = text.get(at.saturating_add(1)..).unwrap_or("");
                return Ok((out, rest));
            }
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                _ => return Err("unsupported escape: only \\\" \\\\ \\n \\t".to_owned()),
            },
            c if c.is_control() => return Err("control character in string".to_owned()),
            c => out.push(c),
        }
    }
    Err("unterminated string".to_owned())
}

/// /// Post-quantum mechanisms ANSSI-PG-083 section 2.2 names as post-quantum
/// (ML-KEM, FrodoKEM, ML-DSA, SLH-DSA, and hash-based stateful signatures).
const PQ_COUNTERPARTS: [&str; 10] = [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "FRODOKEM",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA",
    "LMS",
    "XMSS",
];

/// Canonical identifier of a declared counterpart, by name or alias.
fn canonical_counterpart(text: &str) -> Option<String> {
    let registry = StaticRegistry::new();
    let canonical = registry.resolve(text)?.id.as_str().to_owned();
    PQ_COUNTERPARTS
        .contains(&canonical.as_str())
        .then_some(canonical)
}

/// Whether `path` (`/`-separated, relative) matches `glob`.
///
/// `**` matches any number of whole segments, `*` any run inside one segment,
/// `?` one character. Nothing else is special.
pub(crate) fn glob_matches(glob: &str, path: &str) -> bool {
    let pattern: Vec<&str> = glob.split('/').filter(|s| !s.is_empty()).collect();
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match_segments(&pattern, &segments)
}

fn match_segments(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|skip| {
            path.get(skip..)
                .is_some_and(|tail| match_segments(rest, tail))
        }),
        Some((first, rest)) => match path.split_first() {
            Some((segment, tail)) => {
                match_segment(first.as_bytes(), segment.as_bytes()) && match_segments(rest, tail)
            }
            None => false,
        },
    }
}

fn match_segment(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|skip| {
            text.get(skip..)
                .is_some_and(|tail| match_segment(rest, tail))
        }),
        Some((b'?', rest)) => text
            .split_first()
            .is_some_and(|(_, tail)| match_segment(rest, tail)),
        Some((c, rest)) => text
            .split_first()
            .is_some_and(|(t, tail)| t == c && match_segment(rest, tail)),
    }
}

/// Assign each finding to the first component whose globs match its path
/// relative to `root`.
pub(crate) fn assign(context: &mut ContextReport, findings: &[Finding], root: &Path) {
    let registry = StaticRegistry::new();
    for finding in findings {
        let path = &finding.location.path;
        let relative = path.strip_prefix(root).unwrap_or(path);
        let relative = relative.to_string_lossy().replace('\\', "/");
        let Some(index) = context.components.iter().position(|component| {
            component
                .paths
                .iter()
                .any(|glob| glob_matches(glob, &relative))
        }) else {
            continue;
        };
        let shor = registry
            .resolve(finding.algorithm.as_str())
            .is_some_and(|algorithm| algorithm.risk == QuantumRisk::Broken);
        let hybrid = context.components.get(index).is_some_and(|component| {
            component.hybrid_with.is_some()
                && (component.hybrid_paths.is_empty()
                    || component
                        .hybrid_paths
                        .iter()
                        .any(|glob| glob_matches(glob, &relative)))
        });
        context.assign(finding.id.clone(), index, shor, hybrid);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::{glob_matches, parse};
    use pqc_core::context::Exposure;

    const EXAMPLE: &str = r#"
version = 1 # schema

[risk]
crqc_horizon_years = 15
crqc_horizon_source = "Mosca et Piani, Quantum Threat Timeline Report 2025 (GRI)"

[[component]]
name = "payments"
paths = ["services/payments/**", "lib/*.py",]
confidentiality_years = 10
migration_years = 4
pq_targeted = true
exposure = "internet"
sensitivity = "restricted"
"#;

    #[test]
    fn reads_the_documented_example() {
        let context = parse(EXAMPLE, "pqc.toml").unwrap();
        let horizon = context.horizon.as_ref().unwrap();
        assert_eq!(horizon.years, 15);
        let component = &context.components[0];
        assert_eq!(component.name, "payments");
        assert_eq!(component.paths.len(), 2);
        assert_eq!(component.pq_targeted, Some(true));
        assert_eq!(component.exposure, Some(Exposure::Internet));
        assert_eq!(component.confidentiality_years, Some(10));
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        for (text, needle) in [
            ("version = 1\n[[component]]\nname = \"a\"\npaths = [\"x\"]\npq_target = true\n", ":5: unknown key pq_target"),
            ("version = 1\n[[component]]\nname = \"a\"\npaths = [\"x\"]\npq_targeted = \"yes\"\n", "must be a boolean"),
            ("version = 1\n[risk]\ncrqc_horizon_years = 10\n", ":3: crqc_horizon_years needs crqc_horizon_source"),
            ("version = 2\n", "version 2 is not supported"),
            ("[[component]]\nname = \"a\"\npaths = [\"x\"]\n", "missing version"),
            ("version = 1\n[[component]]\nname = \"a\"\n", ":2: component a needs a non-empty paths array"),
            ("version = 1\n[other]\n", ":2: unsupported table"),
            ("version = 1\nversion = 1\n", ":2: duplicate key"),
            ("version = 1\n[[component]]\nname = \"a\"\npaths = [\"x\"]\nexposure = \"public\"\n", "exposure must be"),
            ("version = 1\n[[component]]\nname = \"a\"\npaths = [\"/abs\"]\n", "relative to the scan root"),
            ("version = 1\n[[component]]\nname = 'a'\n", "unsupported value"),
            ("version = 1\n[[component]]\nname = \"a\npaths = [\"x\"]\n", "unterminated string"),
        ] {
            let error = parse(text, "pqc.toml").unwrap_err();
            assert!(error.contains(needle), "{error} should contain {needle}");
        }
    }

    #[test]
    fn globs_match_whole_segments() {
        assert!(glob_matches(
            "services/payments/**",
            "services/payments/a/b.py"
        ));
        assert!(glob_matches(
            "services/payments/**",
            "services/payments/b.py"
        ));
        assert!(!glob_matches(
            "services/payments/**",
            "services/paymentsx/b.py"
        ));
        assert!(glob_matches("**/*.java", "a/b/C.java"));
        assert!(glob_matches("**/*.java", "C.java"));
        assert!(glob_matches("lib/?.py", "lib/a.py"));
        assert!(!glob_matches("lib/*.py", "lib/sub/a.py"));
    }
}
