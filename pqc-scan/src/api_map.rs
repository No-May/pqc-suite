//! Which Python API calls denote which cryptographic primitive.
//!
//! This is a second knowledge base, distinct from the algorithm table in
//! `pqc-rules`: that one describes primitives, this one describes the library
//! surface a Python codebase uses to reach them. It is language-specific, so it
//! lives with the Python detector.
//!
//! Two rules govern what goes in here.
//!
//! An entry is added only when the call site determines the primitive. An API
//! whose meaning depends on a runtime value is either left out or marked with a
//! caveat; it is never guessed. `algorithms.AES` is the clearest omission: the
//! key length is a runtime argument, so a static detector cannot tell AES-128
//! from AES-256, and those two land on opposite sides of the Grover margin.
//! Reporting either one would be an invention.
//!
//! Callees are matched literally, never by pattern. A dotted entry matches
//! `module.name(...)`, a bare entry matches `name(...)` as produced by
//! `from module import name`.
//!
//! The field is named `callee` rather than `key`. In this project `key` denotes
//! cryptographic key material and nothing else: a field named `key` holding a
//! string literal is what a secret scanner is built to flag, and gitleaks did
//! flag it.

/// One row of the Python API surface.
pub(crate) struct ApiEntry {
    /// Callee as written at the call site.
    pub(crate) callee: &'static str,
    /// Identifier of the primitive, as known to the registry.
    pub(crate) algorithm: &'static str,
    /// Why the mapping may be incomplete at this call site.
    ///
    /// Present when the API is used for more than one purpose and the site does
    /// not say which. Carried into the finding so the reader sees the doubt
    /// instead of trusting a coin flip.
    pub(crate) caveat: Option<&'static str>,
}

/// Ambiguity shared by the asymmetric key generation entries.
const GENERATION_CAVEAT: &str =
    "key generation does not state the usage; confirm against the padding or the signature call";

/// Python API surface covered by the static detector.
pub(crate) const PYTHON_API: &[ApiEntry] = &[
    // hashlib, standard library.
    ApiEntry {
        callee: "hashlib.sha1",
        algorithm: "SHA-1",
        caveat: None,
    },
    ApiEntry {
        callee: "sha1",
        algorithm: "SHA-1",
        caveat: None,
    },
    ApiEntry {
        callee: "hashlib.sha256",
        algorithm: "SHA-256",
        caveat: None,
    },
    // cryptography, hazmat primitives.
    ApiEntry {
        callee: "hashes.SHA1",
        algorithm: "SHA-1",
        caveat: None,
    },
    ApiEntry {
        callee: "hashes.SHA256",
        algorithm: "SHA-256",
        caveat: None,
    },
    ApiEntry {
        callee: "hashes.SHA3_256",
        algorithm: "SHA3-256",
        caveat: None,
    },
    // OAEP is encryption only, PSS is signature only: both are unambiguous.
    // PKCS1v15 covers both, hence the caveat.
    ApiEntry {
        callee: "padding.OAEP",
        algorithm: "RSA-KEY-TRANSPORT",
        caveat: None,
    },
    ApiEntry {
        callee: "padding.PSS",
        algorithm: "RSA-SIGNATURE",
        caveat: None,
    },
    ApiEntry {
        callee: "padding.PKCS1v15",
        algorithm: "RSA-KEY-TRANSPORT",
        caveat: Some("PKCS1v15 pads both encryption and signature; confirm the calling operation"),
    },
    ApiEntry {
        callee: "rsa.generate_private_key",
        algorithm: "RSA-KEY-TRANSPORT",
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "ec.generate_private_key",
        algorithm: "ECDH",
        caveat: Some(GENERATION_CAVEAT),
    },
    ApiEntry {
        callee: "ec.ECDSA",
        algorithm: "ECDSA",
        caveat: None,
    },
    ApiEntry {
        callee: "ec.ECDH",
        algorithm: "ECDH",
        caveat: None,
    },
    ApiEntry {
        callee: "dsa.generate_private_key",
        algorithm: "DSA",
        caveat: None,
    },
    ApiEntry {
        callee: "dh.generate_parameters",
        algorithm: "DH",
        caveat: None,
    },
];

/// Find the entry matching a callee, or `None` when the API is not covered.
pub(crate) fn lookup(callee: &str) -> Option<&'static ApiEntry> {
    PYTHON_API.iter().find(|entry| entry.callee == callee)
}

#[cfg(test)]
mod tests {
    use super::{lookup, PYTHON_API};
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_rules::StaticRegistry;
    use std::collections::BTreeSet;

    #[test]
    fn every_mapped_algorithm_exists_in_the_registry() {
        let registry = StaticRegistry::new();
        for entry in PYTHON_API {
            assert!(
                registry.get(&AlgorithmId::new(entry.algorithm)).is_some(),
                "{} maps to an unknown primitive: {}",
                entry.callee,
                entry.algorithm
            );
        }
    }

    #[test]
    fn callees_are_unique() {
        let callees: BTreeSet<&str> = PYTHON_API.iter().map(|entry| entry.callee).collect();
        assert_eq!(callees.len(), PYTHON_API.len(), "two rows share a callee");
    }

    #[test]
    fn an_uncovered_api_returns_nothing() {
        assert!(lookup("algorithms.AES").is_none());
        assert!(lookup("json.dumps").is_none());
    }
}
