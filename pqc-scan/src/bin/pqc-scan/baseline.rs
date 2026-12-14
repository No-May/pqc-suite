//! Reading a previous JSON report for `--baseline` (ADR-033).
//!
//! A small JSON reader rather than `serde_json`: the project keeps any
//! deserialiser of untrusted input out of the shipped binary (ADR-004,
//! docs/DEPENDENCIES.md). It reads standard JSON (RFC 8259) into a tree, with a
//! nesting limit and a size limit, and the caller extracts only the keys a
//! baseline needs.

use pqc_core::baseline::{BaselineDiff, BaselineStatus, FixedFinding, HistoryEntry};
use pqc_core::compliance::{Assessment, Verdict};
use pqc_core::finding::{Finding, FindingId};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Largest baseline accepted, in bytes.
const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Deepest nesting accepted.
const MAX_DEPTH: usize = 64;
/// Points kept in the progress series.
const MAX_HISTORY: usize = 100;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) if *n >= 0.0 && n.fract() == 0.0 && *n < 9.0e15 => {
                format!("{n:.0}").parse().ok()
            }
            _ => None,
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at = self.at.saturating_add(1);
        }
    }

    fn error(&self, message: &str) -> String {
        format!("invalid JSON at byte {}: {message}", self.at)
    }

    fn expect_literal(&mut self, literal: &str, value: Value) -> Result<Value, String> {
        let end = self.at.saturating_add(literal.len());
        if self.bytes.get(self.at..end) == Some(literal.as_bytes()) {
            self.at = end;
            Ok(value)
        } else {
            Err(self.error("unexpected token"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.expect_literal("null", Value::Null),
            Some(b't') => self.expect_literal("true", Value::Bool(true)),
            Some(b'f') => self.expect_literal("false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::Str),
            Some(b'[') => {
                self.at = self.at.saturating_add(1);
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.at = self.at.saturating_add(1);
                    return Ok(Value::Array(items));
                }
                loop {
                    items.push(self.value(depth.saturating_add(1))?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.at = self.at.saturating_add(1),
                        Some(b']') => {
                            self.at = self.at.saturating_add(1);
                            return Ok(Value::Array(items));
                        }
                        _ => return Err(self.error("expected , or ]")),
                    }
                }
            }
            Some(b'{') => {
                self.at = self.at.saturating_add(1);
                let mut members = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.at = self.at.saturating_add(1);
                    return Ok(Value::Object(members));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err(self.error("expected a key"));
                    }
                    let key = self.string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(self.error("expected :"));
                    }
                    self.at = self.at.saturating_add(1);
                    let value = self.value(depth.saturating_add(1))?;
                    members.push((key, value));
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.at = self.at.saturating_add(1),
                        Some(b'}') => {
                            self.at = self.at.saturating_add(1);
                            return Ok(Value::Object(members));
                        }
                        _ => return Err(self.error("expected , or }")),
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.error("unexpected character")),
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.at;
        while matches!(
            self.peek(),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.at = self.at.saturating_add(1);
        }
        let text = std::str::from_utf8(self.bytes.get(start..self.at).unwrap_or_default())
            .map_err(|_| self.error("bad number"))?;
        text.parse::<f64>()
            .map(Value::Number)
            .map_err(|_| self.error("bad number"))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let end = self.at.saturating_add(4);
        let digits = self
            .bytes
            .get(self.at..end)
            .and_then(|slice| std::str::from_utf8(slice).ok())
            .and_then(|text| u32::from_str_radix(text, 16).ok())
            .ok_or_else(|| self.error("bad \\u escape"))?;
        self.at = end;
        Ok(digits)
    }

    fn string(&mut self) -> Result<String, String> {
        self.at = self.at.saturating_add(1);
        let mut out = String::new();
        loop {
            let start = self.at;
            while !matches!(self.peek(), Some(b'"' | b'\\') | None) {
                if self.peek().is_some_and(|byte| byte < 0x20) {
                    return Err(self.error("control character in string"));
                }
                self.at = self.at.saturating_add(1);
            }
            let chunk = std::str::from_utf8(self.bytes.get(start..self.at).unwrap_or_default())
                .map_err(|_| self.error("invalid UTF-8"))?;
            out.push_str(chunk);
            match self.peek() {
                None => return Err(self.error("unterminated string")),
                Some(b'"') => {
                    self.at = self.at.saturating_add(1);
                    return Ok(out);
                }
                Some(_) => {
                    self.at = self.at.saturating_add(1);
                    let escape = self.peek().ok_or_else(|| self.error("bad escape"))?;
                    self.at = self.at.saturating_add(1);
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                let tail = self.bytes.get(self.at..self.at.saturating_add(2));
                                if tail != Some(b"\\u") {
                                    return Err(self.error("lone surrogate"));
                                }
                                self.at = self.at.saturating_add(2);
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(self.error("lone surrogate"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else {
                                first
                            };
                            out.push(
                                char::from_u32(code).ok_or_else(|| self.error("bad code point"))?,
                            );
                        }
                        _ => return Err(self.error("bad escape")),
                    }
                }
            }
        }
    }
}

/// Parse a whole JSON document.
pub(crate) fn parse_json(text: &str) -> Result<Value, String> {
    let mut reader = Reader {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = reader.value(0)?;
    reader.skip_ws();
    if reader.at != text.len() {
        return Err(reader.error("trailing data"));
    }
    Ok(value)
}

/// What a baseline contributes: its fingerprints, its findings and its series.
pub(crate) struct Baseline {
    file: String,
    findings: Vec<FixedFinding>,
    history: Vec<HistoryEntry>,
}

/// Read a previous `--format json` report.
///
/// # Errors
///
/// A message for the caller to print with exit 2: unreadable file, invalid
/// JSON, not a pqc-scan report, or a report without fingerprints.
pub(crate) fn load(path: &Path) -> Result<Baseline, String> {
    let label = path.display().to_string();
    let size = std::fs::metadata(path)
        .map_err(|error| format!("{label}: {error}"))?
        .len();
    if size > MAX_BYTES {
        return Err(format!("{label}: larger than {MAX_BYTES} bytes"));
    }
    let text = std::fs::read_to_string(path).map_err(|error| format!("{label}: {error}"))?;
    let document = parse_json(&text).map_err(|error| format!("{label}: {error}"))?;
    from_document(&document, label)
}

fn from_document(document: &Value, label: String) -> Result<Baseline, String> {
    if document.get("tool").and_then(Value::as_str) != Some("pqc-scan") {
        return Err(format!(
            "{label}: not a pqc-scan JSON report (expected \"tool\": \"pqc-scan\")"
        ));
    }
    let items = document
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{label}: no findings array"))?;
    let mut findings = Vec::with_capacity(items.len());
    for item in items {
        let fingerprint = item
            .get("fingerprint")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!(
                    "{label}: a finding has no fingerprint; the report predates --baseline \
                 support (ADR-032), rescan the baseline commit with this version"
                )
            })?;
        let text = |key: &str| {
            item.get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        findings.push(FixedFinding {
            fingerprint: fingerprint.to_owned(),
            algorithm: text("algorithm"),
            path: text("path"),
            verdict: item
                .get("verdict")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    let mut history: Vec<HistoryEntry> = document
        .get("progress")
        .and_then(|p| p.get("history"))
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| {
            Some(HistoryEntry {
                as_of: entry.get("asOf").and_then(Value::as_str).map(str::to_owned),
                findings: entry.get("findings")?.as_u64()?,
                non_compliant: entry.get("nonCompliant")?.as_u64()?,
            })
        })
        .collect();
    if history.is_empty() {
        // A first baseline carries no series: its own counts are its only point.
        let non_compliant = findings
            .iter()
            .filter(|f| f.verdict.as_deref() == Some(Verdict::NonCompliant.as_str()))
            .count();
        history.push(HistoryEntry {
            as_of: document
                .get("compliance")
                .and_then(|c| c.get("asOf"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            findings: u64::try_from(findings.len()).unwrap_or(u64::MAX),
            non_compliant: u64::try_from(non_compliant).unwrap_or(u64::MAX),
        });
    }
    Ok(Baseline {
        file: label,
        findings,
        history,
    })
}

/// Compare this scan to the baseline.
pub(crate) fn compare(
    baseline: Baseline,
    findings: &[Finding],
    fingerprints: &BTreeMap<FindingId, String>,
    assessment: Option<&Assessment>,
) -> BaselineDiff {
    let before: BTreeSet<&str> = baseline
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    let now: BTreeSet<&str> = fingerprints.values().map(String::as_str).collect();
    let status = findings
        .iter()
        .filter_map(|finding| {
            let fingerprint = fingerprints.get(&finding.id)?;
            let status = if before.contains(fingerprint.as_str()) {
                BaselineStatus::Unchanged
            } else {
                BaselineStatus::New
            };
            Some((finding.id.clone(), status))
        })
        .collect();
    let fixed = baseline
        .findings
        .iter()
        .filter(|f| !now.contains(f.fingerprint.as_str()))
        .cloned()
        .collect();
    let mut history = baseline.history;
    history.push(HistoryEntry {
        as_of: assessment
            .and_then(Assessment::as_of)
            .map(|d| d.to_string()),
        findings: u64::try_from(findings.len()).unwrap_or(u64::MAX),
        non_compliant: assessment.map_or(0, |a| {
            u64::try_from(a.count(Verdict::NonCompliant)).unwrap_or(u64::MAX)
        }),
    });
    let excess = history.len().saturating_sub(MAX_HISTORY);
    history.drain(..excess);
    BaselineDiff {
        file: baseline.file,
        status,
        fixed,
        history,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::{from_document, parse_json, Value};

    #[test]
    fn reads_standard_json() {
        let value =
            parse_json(r#" {"a": [1, -2.5e1, true, null, "x\u00e9\ud83d\ude00\n"], "b": {}} "#)
                .unwrap();
        let items = value.get("a").and_then(Value::as_array).unwrap();
        assert_eq!(items[0].as_u64(), Some(1));
        assert_eq!(items[1], Value::Number(-25.0));
        assert_eq!(items[4].as_str(), Some("x\u{e9}\u{1f600}\n"));
    }

    #[test]
    fn refuses_broken_json() {
        for text in [
            "{",
            "[1,]",
            "{\"a\" 1}",
            "\"\\x\"",
            "[1] 2",
            "\"\\ud800\"",
            "nul",
        ] {
            assert!(parse_json(text).is_err(), "{text}");
        }
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(parse_json(&deep).unwrap_err().contains("nesting"));
    }

    #[test]
    fn a_report_without_fingerprints_is_refused() {
        let old =
            parse_json(r#"{"tool": "pqc-scan", "findings": [{"algorithm": "MD5"}]}"#).unwrap();
        let error = from_document(&old, "old.json".to_owned()).err().unwrap();
        assert!(error.contains("no fingerprint"));
        let other = parse_json(r#"{"tool": "other", "findings": []}"#).unwrap();
        assert!(from_document(&other, "x".to_owned()).is_err());
    }
}
