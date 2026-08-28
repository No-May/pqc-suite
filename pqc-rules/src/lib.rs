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

mod profile;
mod registry;
mod table;

pub use profile::StaticProfile;
pub use registry::{normalise, StaticRegistry};

// docs/SECURITY.md engage le projet sur l'absence de code reseau. La feature
// `network` existe pour rendre cette limite visible dans le manifeste ; seule,
// elle refuse de compiler. L'activer suppose d'activer aussi `allow-network`,
// ce qui laisse une trace dans le diff. `cargo deny` interdit par ailleurs
// toute crate HTTP, donc la garde est une declaration d'intention, pas la seule
// protection.
#[cfg(all(feature = "network", not(feature = "allow-network")))]
compile_error!("the `network` feature is off by design; enabling it also requires `allow-network`");
