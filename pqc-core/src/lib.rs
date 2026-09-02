//! Shared vocabulary for the PQC-Suite tools.
//!
//! This crate holds contracts only: the data model every scanner produces, the
//! traits scanners, rule engines and reporters implement, and the error codes
//! surfaced to the user. It contains no detection logic, no algorithm data and
//! no I/O.
//!
//! That split is what lets `pqc-scan` and `pqc-compliance` evolve separately
//! while agreeing on what a finding is.
//!
//! # Where things live
//!
//! - [`algorithm`] - primitive identity, quantum exposure, ANSSI status,
//!   post-quantum replacement, and the registry lookup trait.
//! - [`detector`] - [`CryptoDetector`], the contract of a scanner.
//! - [`finding`] - [`Finding`] and its supporting types.
//! - [`compliance`] - profiles and the verdict they produce.
//! - [`rule`] - scoring rules and [`RuleEngine`].
//! - [`report`] - [`ReportGenerator`] and the output formats.
//! - [`summary`] - counts derived from findings, for the head of a report.
//! - [`coverage`] - what the walk opened and what it walked past.
//! - [`error`] - [`CoreError`] and the `PQC-xxxx` codes.
//!
//! # Data flow
//!
//! ```text
//! ScanRequest -> CryptoDetector -> Finding -> RuleEngine     -> severity, score
//!                                         -> ComplianceRuleSet -> verdict
//!                                         -> ReportGenerator   -> String
//! ```
//!
//! No stage writes to disk. The caller decides what to do with the rendered
//! report, which keeps the "nothing is written unless asked" guarantee in
//! `docs/SECURITY.md` checkable from the type signatures.

pub mod algorithm;
pub mod compliance;
pub mod coverage;
pub mod detector;
pub mod error;
pub mod finding;
pub mod report;
pub mod rule;
pub mod summary;

pub use algorithm::{Algorithm, AlgorithmId, AlgorithmRegistry, AnssiStatus, QuantumRisk};
pub use compliance::{ComplianceProfile, ComplianceRuleSet, Verdict};
pub use coverage::Coverage;
pub use detector::{CryptoDetector, DetectorKind, ScanRequest};
pub use error::CoreError;
pub use finding::{Finding, FindingId, Location, RiskScore, Severity};
pub use report::{ReportFormat, ReportGenerator};
pub use rule::{Rule, RuleEngine, RuleId};
pub use summary::Summary;

// docs/SECURITY.md engage le projet sur l'absence de code reseau. La feature
// `network` existe pour rendre cette limite visible dans le manifeste ; seule,
// elle refuse de compiler. L'activer suppose d'activer aussi `allow-network`,
// ce qui laisse une trace dans le diff. `cargo deny` interdit par ailleurs
// toute crate HTTP, donc la garde est une declaration d'intention, pas la seule
// protection.
#[cfg(all(feature = "network", not(feature = "allow-network")))]
compile_error!("the `network` feature is off by design; enabling it also requires `allow-network`");
