//! Language descriptions consumed by the static detector.
//!
//! A language is a [`LanguageSpec`]: the extensions it claims, the Tree-sitter
//! grammar that parses it, two grammar-specific extraction functions, and the
//! table of library calls that denote a primitive. The engine in
//! [`crate::source`] reads that description and knows nothing about any
//! particular grammar; adding a language is adding one spec and its table.
//!
//! # What goes in a table
//!
//! An entry is added only when the call site determines the primitive. Two ways
//! that happens, and they are the two variants of [`Resolution`]: the callee
//! itself names the primitive, or a string literal argument does. An API whose
//! algorithm arrives as a variable produces nothing. `algorithms.AES` is the
//! clearest omission: the key length is a runtime argument, AES-128 and AES-256
//! fall on opposite sides of the Grover margin, and reporting either would be an
//! invention.
//!
//! Callees are matched literally, never by pattern. The engine builds a dotted
//! path from the call site (`crypto.subtle.digest`, `hashlib.sha1`), so an entry
//! is as specific as the source is. A receiver that is not a plain path - the
//! result of a call, an index, a `this` - yields no callee at all rather than a
//! bare method name that would match half a codebase.
//!
//! The field holding that path is named `callee`, not `key`. In this project
//! `key` denotes cryptographic key material and nothing else: a field named
//! `key` carrying string literals is what a secret scanner is built to flag, and
//! gitleaks did flag it.

pub(crate) mod go;
pub(crate) mod java;
pub(crate) mod javascript;
pub(crate) mod python;
pub(crate) mod rust;

use tree_sitter::{Language, Node};

/// How the primitive behind a call is determined.
pub(crate) enum Resolution {
    /// The callee names it. The value is a registry identifier.
    Fixed(&'static str),
    /// A string literal argument names it, at this positional index.
    ///
    /// The value is passed to `AlgorithmRegistry::resolve`, which normalises it
    /// and follows aliases: `"sha1"`, `"SHA-1"` and `"sha_1"` land on the same
    /// entry. A non-literal argument produces nothing.
    Argument { index: usize },
    /// A string literal argument holds a compound transformation, and only its
    /// first `/`-separated segment names the primitive.
    ///
    /// The JCA writes `"RSA/ECB/OAEPPadding"` and `"AES/GCM/NoPadding"`: one
    /// token carrying the algorithm, the mode and the padding. Passing the whole
    /// string to the registry would resolve nothing, and reading past the first
    /// segment would attribute a mode to a primitive the row does not model.
    Transformation { index: usize },
    /// A string literal passed as a named argument names it: a Python keyword
    /// argument (`jwt.encode(..., algorithm="RS256")`) or a property of an
    /// object literal argument in JavaScript (`{ algorithm: 'RS256' }`).
    ///
    /// Same rule as `Argument`: a variable or an interpolated value produces
    /// nothing.
    Named { name: &'static str },
}

/// Where a call site states the key size, when it does.
///
/// Only an integer literal counts. `key_size=bits` is not a size, it is a
/// variable, and reading it as one would fabricate exactly the input a dated
/// threshold consumes (ADR-018).
pub(crate) enum Size {
    /// Integer literal at this positional index (`RSA.generate(2048)`).
    Positional(usize),
    /// Integer literal passed under this name (`key_size=2048`,
    /// `modulusLength: 2048`).
    Named(&'static str),
}

/// A literal read at a named argument.
pub(crate) enum Literal {
    /// String literal, quotes removed.
    Text(String),
    /// Non-negative integer literal that fits in 32 bits.
    Integer(u32),
}

/// Grammar hook for languages without named arguments.
pub(crate) fn no_named_literal(_call: Node<'_>, _name: &str, _source: &[u8]) -> Option<Literal> {
    None
}

/// Grammar hook for languages where no positional size is read yet.
pub(crate) fn no_positional_integer(_call: Node<'_>, _index: usize, _source: &[u8]) -> Option<u32> {
    None
}

/// Parse an integer literal as written in source: decimal digits, with the
/// `_` separators Python, JavaScript, Go and Rust all allow. Anything else - a
/// hexadecimal, a float, a suffix - is not read.
pub(crate) fn parse_integer(text: &str) -> Option<u32> {
    let digits: String = text.chars().filter(|c| *c != '_').collect();
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// One row of a language's cryptographic API surface.
pub(crate) struct ApiEntry {
    /// Dotted path of the callee, as written at the call site.
    pub(crate) callee: &'static str,
    /// Where the primitive comes from.
    pub(crate) algorithm: Resolution,
    /// Why the mapping may be incomplete at this call site.
    ///
    /// Present when the API serves more than one purpose and the site does not
    /// say which. Carried into the finding so the reader sees the doubt instead
    /// of trusting a coin flip.
    pub(crate) caveat: Option<&'static str>,
    /// Where the key size is stated at this call site, if anywhere.
    pub(crate) strength: Option<Size>,
}

/// Everything the engine needs to scan one language.
pub struct LanguageSpec {
    /// Short name, used in reports and in finding identifiers.
    pub(crate) name: &'static str,
    /// Prefix of the finding identifiers this language produces.
    pub(crate) id_prefix: &'static str,
    /// File extensions claimed, lowercase, without the dot.
    pub(crate) extensions: &'static [&'static str],
    /// Grammar. A function rather than a value: `Language` is not `const`.
    pub(crate) language: fn() -> Language,
    /// API surface covered.
    pub(crate) api: &'static [ApiEntry],
    /// Dotted callee path when `node` is a call site in this grammar.
    pub(crate) callee_at: fn(Node<'_>, &[u8]) -> Option<String>,
    /// Content of the nth positional argument when it is a string literal.
    pub(crate) string_argument: fn(Node<'_>, usize, &[u8]) -> Option<String>,
    /// Literal passed under a name: keyword argument or object property.
    pub(crate) named_literal: fn(Node<'_>, &str, &[u8]) -> Option<Literal>,
    /// Integer literal at the nth positional argument.
    pub(crate) positional_integer: fn(Node<'_>, usize, &[u8]) -> Option<u32>,
}

impl LanguageSpec {
    /// Row matching a callee, or `None` when the API is not covered.
    pub(crate) fn lookup(&self, callee: &str) -> Option<&'static ApiEntry> {
        self.api.iter().find(|entry| entry.callee == callee)
    }

    /// Whether this language claims the extension of `path`.
    pub(crate) fn claims(&self, path: &std::path::Path) -> bool {
        path.extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| {
                self.extensions
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(extension))
            })
    }
}

/// Every language the scanner supports.
///
/// Ordered, so a run over all of them produces a stable report.
pub static ALL: &[&LanguageSpec] = &[
    &python::PYTHON,
    &javascript::JAVASCRIPT,
    &javascript::TYPESCRIPT,
    &go::GO,
    &rust::RUST,
    &java::JAVA,
];

#[cfg(test)]
mod tests {
    use super::{Resolution, ALL};
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_rules::StaticRegistry;
    use std::collections::BTreeSet;

    #[test]
    fn every_fixed_mapping_exists_in_the_registry() {
        let registry = StaticRegistry::new();
        for spec in ALL {
            for entry in spec.api {
                if let Resolution::Fixed(id) = entry.algorithm {
                    assert!(
                        registry.get(&AlgorithmId::new(id)).is_some(),
                        "{} / {} maps to an unknown primitive: {id}",
                        spec.name,
                        entry.callee
                    );
                }
            }
        }
    }

    #[test]
    fn callees_are_unique_within_a_language() {
        for spec in ALL {
            let callees: BTreeSet<&str> = spec.api.iter().map(|entry| entry.callee).collect();
            assert_eq!(
                callees.len(),
                spec.api.len(),
                "{} has two rows sharing a callee",
                spec.name
            );
        }
    }

    #[test]
    fn identifier_prefixes_are_unique() {
        let prefixes: BTreeSet<&str> = ALL.iter().map(|spec| spec.id_prefix).collect();
        assert_eq!(prefixes.len(), ALL.len(), "two languages share a prefix");
    }

    #[test]
    fn no_extension_is_claimed_by_two_languages() {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for spec in ALL {
            for extension in spec.extensions {
                assert!(
                    seen.insert(extension),
                    "{extension} is claimed twice, the same file would be scanned by two grammars"
                );
            }
        }
    }
}
