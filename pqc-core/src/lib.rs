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
//! - [`component`] - libraries named by lockfiles and SBOMs (ADR-035).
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
pub mod baseline;
pub mod compliance;
pub mod component;
pub mod context;
pub mod coverage;
pub mod detector;
pub mod error;
pub mod finding;
pub mod fingerprint;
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

// docs/SECURITY.md commits the project to having no network code. The
// `network` feature exists to make that boundary visible in the manifest; on
// its own it refuses to compile. Enabling it means also enabling
// `allow-network`, which leaves a trace in the diff. `cargo deny` separately
// forbids any HTTP crate, so this guard is a statement of intent, not the only
// protection.
#[cfg(all(feature = "network", not(feature = "allow-network")))]
compile_error!("the `network` feature is off by design; enabling it also requires `allow-network`");
