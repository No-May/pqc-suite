//! Static detector for Python sources.

use crate::api_map::{self, ApiEntry};
use crate::walk::collect_files;
use pqc_core::algorithm::{Algorithm, AlgorithmId, AlgorithmRegistry, AnssiStatus, QuantumRisk};
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, FindingId, Location, Remediation, RiskScore, Severity};
use pqc_rules::StaticRegistry;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

/// Extensions this detector claims.
const EXTENSIONS: &[&str] = &["py", "pyi"];

/// Longest source excerpt kept as evidence.
///
/// Long enough to show the call in context, short enough that a report is not a
/// copy of the scanned codebase.
const EVIDENCE_MAX_CHARS: usize = 160;

/// Static analysis of Python sources.
///
/// Walks the Tree-sitter syntax tree and matches call sites against the API
/// table in [`crate::api_map`]. No regular expression touches the source, and an
/// unmapped call produces nothing rather than a guess.
pub struct PythonDetector {
    registry: StaticRegistry,
}

impl PythonDetector {
    /// Build a detector over the compiled algorithm registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: StaticRegistry::new(),
        }
    }

    fn scan_file(
        &self,
        path: &Path,
        display_path: &Path,
        anonymize: bool,
        occurrences: &mut BTreeMap<String, u32>,
    ) -> Vec<Finding> {
        let Ok(source) = std::fs::read_to_string(path) else {
            // Unreadable or non-UTF-8: skipped by design, see collect_files.
            return Vec::new();
        };

        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .is_err()
        {
            return Vec::new();
        }
        let Some(tree) = parser.parse(&source, None) else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        for (node, entry) in self.matches(tree.root_node(), source.as_bytes()) {
            let Some(algorithm) = self.registry.get(&AlgorithmId::new(entry.algorithm)) else {
                continue;
            };
            findings.push(build_finding(
                node,
                entry,
                algorithm,
                &source,
                display_path,
                anonymize,
                occurrences,
            ));
        }
        findings
    }

    /// Call sites matching the API table, in source order.
    ///
    /// Iterative rather than recursive: the walk runs over files the user did
    /// not write, and a deeply nested expression must not exhaust the stack.
    fn matches<'tree>(
        &self,
        root: Node<'tree>,
        source: &[u8],
    ) -> Vec<(Node<'tree>, &'static ApiEntry)> {
        let mut found = Vec::new();
        let mut stack = vec![root];

        while let Some(node) = stack.pop() {
            if node.kind() == "call" {
                if let Some(entry) = callee_of(node, source).as_deref().and_then(api_map::lookup) {
                    found.push((node, entry));
                }
            }
            for index in (0..node.child_count()).rev() {
                if let Some(child) = node.child(index) {
                    stack.push(child);
                }
            }
        }

        found.sort_by_key(|(node, _)| node.start_byte());
        found
    }
}

impl Default for PythonDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoDetector for PythonDetector {
    fn kind(&self) -> DetectorKind {
        DetectorKind::StaticSource
    }

    fn supports(&self, target: &Path) -> bool {
        target
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| {
                EXTENSIONS
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(extension))
            })
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, CoreError> {
        let files = collect_files(request, EXTENSIONS)?;
        let mut occurrences: BTreeMap<String, u32> = BTreeMap::new();
        let mut findings = Vec::new();

        for (index, path) in files.iter().enumerate() {
            let display_path = if request.anonymize {
                PathBuf::from(format!("file-{index:04}"))
            } else {
                path.clone()
            };
            findings.extend(self.scan_file(
                path,
                &display_path,
                request.anonymize,
                &mut occurrences,
            ));
        }

        findings.sort_by(|left, right| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| left.location.cmp(&right.location))
        });
        Ok(findings)
    }
}

/// Callee as written, `module.name` when the object is a plain identifier.
fn callee_of(call: Node<'_>, source: &[u8]) -> Option<String> {
    let function = call.child_by_field_name("function")?;

    match function.kind() {
        "identifier" => function.utf8_text(source).ok().map(str::to_owned),
        "attribute" => {
            let name = function
                .child_by_field_name("attribute")?
                .utf8_text(source)
                .ok()?;
            let object = function.child_by_field_name("object")?;
            if object.kind() == "identifier" {
                let module = object.utf8_text(source).ok()?;
                Some(format!("{module}.{name}"))
            } else {
                // Chained or subscripted receiver: keep the bare name, which the
                // table only matches when it is unambiguous on its own.
                Some(name.to_owned())
            }
        }
        _ => None,
    }
}

fn build_finding(
    node: Node<'_>,
    entry: &ApiEntry,
    algorithm: &Algorithm,
    source: &str,
    display_path: &Path,
    anonymize: bool,
    occurrences: &mut BTreeMap<String, u32>,
) -> Finding {
    let row = node.start_position().row;
    let column = node.start_position().column;

    let location = Location {
        path: display_path.to_path_buf(),
        line: NonZeroU32::new(u32::try_from(row).unwrap_or(u32::MAX).saturating_add(1)),
        column: NonZeroU32::new(u32::try_from(column).unwrap_or(u32::MAX).saturating_add(1)),
    };

    let occurrence_id = format!("{}|{}", display_path.display(), algorithm.id);
    let occurrence = occurrences
        .entry(occurrence_id)
        .and_modify(|count| *count = count.saturating_add(1))
        .or_insert(1);

    let (severity, score) = provisional_rating(algorithm);

    Finding {
        id: FindingId::new(format!(
            "PY-{}-{}-{occurrence}",
            algorithm.id,
            sanitise(&display_path.display().to_string())
        )),
        detector: DetectorKind::StaticSource,
        algorithm: algorithm.id.clone(),
        location,
        severity,
        score,
        evidence: if anonymize {
            None
        } else {
            excerpt(source, row)
        },
        remediation: algorithm
            .replacement
            .as_ref()
            .map(|replacement| Remediation {
                target: replacement.target.clone(),
                command: None,
                caveat: entry.caveat.map(str::to_owned),
            }),
    }
}

/// Severity and score derived from the primitive alone.
///
/// Provisional by construction: `Severity::Critical` is reserved for findings
/// whose data has a long confidentiality requirement, which a source file does
/// not state. The rule engine refines these against the applicable profile, see
/// ADR-006.
fn provisional_rating(algorithm: &Algorithm) -> (Severity, RiskScore) {
    let (severity, value) = match (algorithm.risk, algorithm.status) {
        (QuantumRisk::Broken, _) => (Severity::High, 70),
        (QuantumRisk::Weakened, AnssiStatus::Forbidden) => (Severity::High, 65),
        (QuantumRisk::Weakened, _) => (Severity::Medium, 40),
        (QuantumRisk::Resistant, AnssiStatus::Deprecated | AnssiStatus::Forbidden) => {
            (Severity::Medium, 35)
        }
        (QuantumRisk::Resistant, _) => (Severity::Informational, 5),
        // `QuantumRisk` et `AnssiStatus` sont non_exhaustive : une variante
        // ajoutee en amont arrive ici. On note Medium plutot que d'ignorer le
        // constat, pour qu'une lacune se voie dans le rapport au lieu de
        // disparaitre.
        _ => (Severity::Medium, 30),
    };
    (severity, RiskScore::new(value).unwrap_or(RiskScore::MAX))
}

/// The source line carrying the call, trimmed and capped.
fn excerpt(source: &str, row: usize) -> Option<String> {
    let line = source.lines().nth(row)?.trim();
    if line.is_empty() {
        return None;
    }
    Some(line.chars().take(EVIDENCE_MAX_CHARS).collect())
}

/// Replace path separators so an identifier stays on one token.
fn sanitise(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '/' | '\\' | ' ' | ':' => '_',
            other => other,
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{excerpt, provisional_rating, sanitise, PythonDetector, EXTENSIONS};
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_core::detector::CryptoDetector;
    use pqc_core::finding::Severity;
    use pqc_rules::StaticRegistry;
    use std::path::Path;

    #[test]
    fn claims_python_extensions_only() {
        let detector = PythonDetector::new();
        assert!(detector.supports(Path::new("app/crypto.py")));
        assert!(detector.supports(Path::new("app/stubs.pyi")));
        assert!(!detector.supports(Path::new("app/main.go")));
        assert!(!detector.supports(Path::new("app/crypto.pyc")));
    }

    #[test]
    fn every_declared_extension_is_supported() {
        let detector = PythonDetector::new();
        for extension in EXTENSIONS {
            let path = format!("sample.{extension}");
            assert!(detector.supports(Path::new(&path)), "{extension} rejected");
        }
    }

    #[test]
    fn a_broken_primitive_rates_high() {
        let registry = StaticRegistry::new();
        let rsa = registry
            .get(&AlgorithmId::new("RSA-KEY-TRANSPORT"))
            .expect("known entry");
        let (severity, score) = provisional_rating(rsa);
        assert_eq!(severity, Severity::High);
        assert_eq!(score.value(), 70);
    }

    #[test]
    fn a_resistant_primitive_rates_informational() {
        let registry = StaticRegistry::new();
        let sha3 = registry
            .get(&AlgorithmId::new("SHA3-256"))
            .expect("known entry");
        let (severity, _) = provisional_rating(sha3);
        assert_eq!(severity, Severity::Informational);
    }

    #[test]
    fn no_provisional_score_falls_back_to_the_maximum() {
        // RiskScore::new returns None above the cap; every rating must stay
        // under it, otherwise a weighting bug would silently read as 100.
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            let (_, score) = provisional_rating(algorithm);
            assert!(score.value() < 100, "{} saturated the scale", algorithm.id);
        }
    }

    #[test]
    fn excerpt_trims_and_caps() {
        let source = "import hashlib\n        hashlib.sha1()\n";
        assert_eq!(excerpt(source, 1).as_deref(), Some("hashlib.sha1()"));
        assert!(excerpt(source, 9).is_none());
    }

    #[test]
    fn sanitise_flattens_separators() {
        assert_eq!(sanitise("a/b c\\d:e"), "a_b_c_d_e");
    }
}
