//! Static detection engine, shared by every language.
//!
//! The engine owns the parts that do not depend on a grammar: walking a tree,
//! resolving a table row against the algorithm registry, rating a finding and
//! building its identifier. Everything grammar-specific lives behind a
//! [`crate::lang::LanguageSpec`].

use crate::lang::{self, ApiEntry, LanguageSpec, Literal, Resolution, Size};
use crate::rating::{provisional_rating, sanitise};
use crate::walk::collect_files;
use pqc_core::algorithm::{Algorithm, AlgorithmId, AlgorithmRegistry};
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, FindingId, KeyStrength, Location, Remediation};
use pqc_rules::StaticRegistry;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

/// Longest source excerpt kept as evidence.
///
/// Long enough to show the call in context, short enough that a report is not a
/// copy of the scanned codebase.
const EVIDENCE_MAX_CHARS: usize = 160;

/// What the findings of one file share.
///
/// Grouped rather than threaded through the call: the display path is not the
/// real path under `--anonymize`, and keeping the two together is what stops a
/// future edit from reporting one while the report claims the other.
struct FileContext<'a> {
    source: &'a str,
    display_path: &'a Path,
    anonymize: bool,
}

/// Static analysis of one language's sources.
///
/// Walks the Tree-sitter syntax tree and matches call sites against the API
/// table of its language. No regular expression touches the source, and a call
/// the table does not cover produces nothing rather than a guess.
pub struct SourceDetector {
    spec: &'static LanguageSpec,
    registry: StaticRegistry,
}

impl SourceDetector {
    /// Detector for Python sources.
    #[must_use]
    pub fn python() -> Self {
        Self::over(&lang::python::PYTHON)
    }

    /// Detector for JavaScript sources.
    #[must_use]
    pub fn javascript() -> Self {
        Self::over(&lang::javascript::JAVASCRIPT)
    }

    /// Detector for TypeScript sources.
    #[must_use]
    pub fn typescript() -> Self {
        Self::over(&lang::javascript::TYPESCRIPT)
    }

    /// Detector for Go sources.
    #[must_use]
    pub fn go() -> Self {
        Self::over(&lang::go::GO)
    }

    /// Detector for Rust sources.
    #[must_use]
    pub fn rust() -> Self {
        Self::over(&lang::rust::RUST)
    }

    /// Detector for Java sources.
    #[must_use]
    pub fn java() -> Self {
        Self::over(&lang::java::JAVA)
    }

    /// One detector per supported language, in a stable order.
    #[must_use]
    pub fn all() -> Vec<Self> {
        lang::ALL.iter().map(|spec| Self::over(spec)).collect()
    }

    /// Name of the language this detector reads.
    #[must_use]
    pub fn language(&self) -> &'static str {
        self.spec.name
    }

    fn over(spec: &'static LanguageSpec) -> Self {
        Self {
            spec,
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
        if !crate::within_size_limit(path) {
            // Counted by the coverage walk, which applies the same predicate;
            // returning nothing here would drop the file without a word.
            return Vec::new();
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            // Unreadable or non-UTF-8: skipped by design, see collect_files.
            return Vec::new();
        };

        let mut parser = Parser::new();
        if parser.set_language(&(self.spec.language)()).is_err() {
            return Vec::new();
        }
        let Some(tree) = parser.parse(&source, None) else {
            return Vec::new();
        };

        let context = FileContext {
            source: &source,
            display_path,
            anonymize,
        };

        let mut findings = Vec::new();
        for (node, entry) in self.matches(tree.root_node(), source.as_bytes()) {
            let Some(algorithm) = self.resolve(entry, node, source.as_bytes()) else {
                continue;
            };
            let strength = self.strength(entry, node, source.as_bytes());
            findings.push(self.build_finding(
                node,
                entry,
                algorithm,
                strength,
                &context,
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
            if let Some(entry) = (self.spec.callee_at)(node, source)
                .as_deref()
                .and_then(|callee| self.spec.lookup(callee))
            {
                found.push((node, entry));
            }
            // Cursor rather than child(i): tree-sitter 0.26 takes a u32 index
            // where child_count() still returns usize, and an index-based walk
            // would need a cast that the next version could invalidate again.
            // Reversed so the stack pops children left to right.
            let mut cursor = node.walk();
            let children: Vec<_> = node.children(&mut cursor).collect();
            stack.extend(children.into_iter().rev());
        }

        found.sort_by_key(|(node, _)| node.start_byte());
        found
    }

    /// Primitive behind a matched call, or `None` when the site does not name
    /// one after all.
    fn resolve(&self, entry: &ApiEntry, node: Node<'_>, source: &[u8]) -> Option<&Algorithm> {
        match entry.algorithm {
            Resolution::Fixed(id) => self.registry.get(&AlgorithmId::new(id)),
            Resolution::Argument { index } => {
                let written = (self.spec.string_argument)(node, index, source)?;
                self.registry.resolve(&written)
            }
            Resolution::Transformation { index } => {
                let written = (self.spec.string_argument)(node, index, source)?;
                // Only the segment before the first separator. A transformation
                // that names no algorithm before it - an empty leading segment -
                // resolves to nothing rather than to the whole string.
                let named = written.split('/').next()?;
                self.registry.resolve(named)
            }
            Resolution::Named { name } => match (self.spec.named_literal)(node, name, source)? {
                Literal::Text(written) => self.registry.resolve(&written),
                Literal::Integer(_) => None,
            },
        }
    }

    /// Key size the call site states as an integer literal, or
    /// `KeyStrength::Unknown`. Never inferred from a default or a variable.
    fn strength(&self, entry: &ApiEntry, node: Node<'_>, source: &[u8]) -> KeyStrength {
        let bits = match entry.strength {
            None => None,
            Some(Size::Positional(index)) => (self.spec.positional_integer)(node, index, source),
            Some(Size::Named(name)) => match (self.spec.named_literal)(node, name, source) {
                Some(Literal::Integer(bits)) => Some(bits),
                _ => None,
            },
        };
        bits.and_then(NonZeroU32::new)
            .map_or(KeyStrength::Unknown, KeyStrength::Bits)
    }

    fn build_finding(
        &self,
        node: Node<'_>,
        entry: &ApiEntry,
        algorithm: &Algorithm,
        strength: KeyStrength,
        context: &FileContext<'_>,
        occurrences: &mut BTreeMap<String, u32>,
    ) -> Finding {
        let display_path = context.display_path;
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

        let (severity, score) = provisional_rating(algorithm, &strength);

        Finding {
            id: FindingId::new(format!(
                "{}-{}-{}-{occurrence}",
                self.spec.id_prefix,
                algorithm.id,
                sanitise(&display_path.display().to_string())
            )),
            detector: DetectorKind::StaticSource,
            alternatives: Vec::new(),
            assumption: None,
            // Read only where the table says the call states it, and only as
            // an integer literal (ADR-018).
            strength,
            algorithm: algorithm.id.clone(),
            location,
            severity,
            score,
            evidence: if context.anonymize {
                None
            } else {
                excerpt(context.source, row)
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
}

impl CryptoDetector for SourceDetector {
    fn kind(&self) -> DetectorKind {
        DetectorKind::StaticSource
    }

    fn supports(&self, target: &Path) -> bool {
        self.spec.claims(target)
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, CoreError> {
        let files = collect_files(request, self.spec.extensions)?;
        let mut occurrences: BTreeMap<String, u32> = BTreeMap::new();
        let mut findings = Vec::new();

        for (index, path) in files.iter().enumerate() {
            let display_path = if request.anonymize {
                // The language prefix is part of the label: each detector
                // numbers its own file list, and a report aggregates several
                // of them. Without it, `file-0000` would designate a Python
                // file, a JavaScript file and a certificate in the same
                // report.
                PathBuf::from(format!("file-{}-{index:04}", self.spec.id_prefix))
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

/// The source line carrying the call, trimmed and capped.
fn excerpt(source: &str, row: usize) -> Option<String> {
    let line = source.lines().nth(row)?.trim();
    if line.is_empty() {
        return None;
    }
    Some(
        line.chars()
            .take(EVIDENCE_MAX_CHARS)
            .map(neutralise_control)
            .collect(),
    )
}

/// Replace a control character with U+FFFD.
///
/// The excerpt comes from a file the operator did not write, and the default
/// report goes to a terminal that interprets CSI and OSC sequences. A crafted
/// line can otherwise repaint the screen over a finding, rewrite the window
/// title, or reach the clipboard through OSC 52 - on a tool whose whole purpose
/// is to be pointed at an unfamiliar repository.
///
/// An excerpt has no legitimate use for a control byte: it is meant to be read,
/// not executed. The substitution happens here rather than in each writer so no
/// output format can be added without it.
fn neutralise_control(character: char) -> char {
    if character.is_control() {
        '\u{fffd}'
    } else {
        character
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use crate::lang::LanguageSpec;
    use tree_sitter::{Node, Parser};

    /// Parse `source` with `spec` and return the first result `extract` yields,
    /// walking the tree in document order.
    ///
    /// Lets a grammar hook be exercised on a two-line snippet instead of a
    /// fixture file.
    ///
    /// A grammar that fails to load yields `None` rather than panicking, which
    /// would turn a negative test green for the wrong reason. The positive
    /// tests in the same modules are what catch that.
    pub(crate) fn first_call<T>(
        spec: &LanguageSpec,
        source: &str,
        extract: impl Fn(Node<'_>, &[u8]) -> Option<T>,
    ) -> Option<T> {
        let mut parser = Parser::new();
        parser.set_language(&(spec.language)()).ok()?;
        let tree = parser.parse(source, None)?;

        let bytes = source.as_bytes();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if let Some(found) = extract(node, bytes) {
                return Some(found);
            }
            // Cursor rather than child(i): tree-sitter 0.26 takes a u32 index
            // where child_count() still returns usize, and an index-based walk
            // would need a cast that the next version could invalidate again.
            // Reversed so the stack pops children left to right.
            let mut cursor = node.walk();
            let children: Vec<_> = node.children(&mut cursor).collect();
            stack.extend(children.into_iter().rev());
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{excerpt, SourceDetector};
    use pqc_core::detector::CryptoDetector;
    use std::path::Path;

    #[test]
    fn each_detector_claims_only_its_own_extensions() {
        let python = SourceDetector::python();
        assert!(python.supports(Path::new("app/crypto.py")));
        assert!(python.supports(Path::new("app/stubs.pyi")));
        assert!(!python.supports(Path::new("app/crypto.pyc")));

        let javascript = SourceDetector::javascript();
        assert!(javascript.supports(Path::new("src/hash.mjs")));
        assert!(!javascript.supports(Path::new("src/hash.ts")));

        assert!(SourceDetector::typescript().supports(Path::new("src/hash.ts")));
    }

    #[test]
    fn every_language_is_reachable_through_all() {
        let names: Vec<&str> = SourceDetector::all()
            .iter()
            .map(SourceDetector::language)
            .collect();
        assert!(names.contains(&"Python"));
        assert!(names.contains(&"JavaScript"));
        assert!(names.contains(&"TypeScript"));
    }

    #[test]
    fn excerpt_trims_and_caps() {
        let source = "import hashlib\n        hashlib.sha1()\n";
        assert_eq!(excerpt(source, 1).as_deref(), Some("hashlib.sha1()"));
        assert!(excerpt(source, 9).is_none());
    }

    #[test]
    fn excerpt_disarms_a_terminal_escape() {
        // The default report goes to a terminal. A scanned file the operator
        // did not write must not be able to move the cursor in it.
        let source = "import hashlib\nhashlib.sha1()  # \u{1b}[31mred\u{1b}[0m\u{7}\n";
        let taken = excerpt(source, 1).expect("line present");
        assert!(!taken.contains('\u{1b}'), "{taken:?}");
        assert!(!taken.chars().any(char::is_control), "{taken:?}");
        assert!(taken.contains("hashlib.sha1()"), "{taken:?}");
    }
}
