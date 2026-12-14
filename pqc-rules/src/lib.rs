//! Algorithm knowledge base for the PQC-Suite tools.
//!
//! Implements [`pqc_core::algorithm::AlgorithmRegistry`] over a table compiled
//! into the binary. No file is read, no format is parsed, and the table cannot
//! be altered without rebuilding.
//!
//! That choice is recorded as ADR-009 in `docs/ARCHITECTURE.md`. The short
//! version: this table decides whether a system is declared compliant, so it
//! belongs in the artefact that was audited, not in a file sitting next to it.
//! An organisation needing its own table implements the trait instead - the
//! extension point exists without shipping a parser to everyone.
//!
//! # Example
//!
//! ```
//! use pqc_core::algorithm::AlgorithmRegistry;
//! use pqc_rules::StaticRegistry;
//!
//! let registry = StaticRegistry::new();
//! let observed = registry.resolve("sha256WithRSAEncryption");
//!
//! let entry = observed.expect("known signature suite");
//! assert_eq!(entry.id.as_str(), "RSA-SIGNATURE");
//! assert!(entry.requires_migration());
//! ```

pub mod libraries;
mod profile;
mod registry;
mod table;

pub use profile::StaticProfile;
pub use registry::{normalise, StaticRegistry};

/// Source text of the files that define the rules, embedded at build time.
///
/// `pqc-scan evidence` hashes them into the manifest (`rulesSha256`): two
/// binaries that report the same digest evaluate with the same registry, the
/// same verdict tables and the same profile logic (ADR-040).
#[must_use]
pub fn rule_sources() -> [(&'static str, &'static str); 3] {
    [
        ("registry.rs", include_str!("registry.rs")),
        ("table.rs", include_str!("table.rs")),
        ("profile.rs", include_str!("profile.rs")),
    ]
}

// docs/SECURITY.md commits the project to having no network code. The
// `network` feature exists to make that boundary visible in the manifest; on
// its own it refuses to compile. Enabling it means also enabling
// `allow-network`, which leaves a trace in the diff. `cargo deny` separately
// forbids any HTTP crate, so this guard is a statement of intent, not the only
// protection.
#[cfg(all(feature = "network", not(feature = "allow-network")))]
compile_error!("the `network` feature is off by design; enabling it also requires `allow-network`");
