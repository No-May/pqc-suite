//! Cryptographic inventory scanners.
//!
//! Two detectors, both implementing [`pqc_core::detector::CryptoDetector`].
//!
//! [`SourceDetector`] is static analysis of source files through Tree-sitter,
//! with one instance per supported language - Python, JavaScript and TypeScript
//! today, Go and Rust on the same mechanism later.
//!
//! [`CertificateDetector`] reads X.509 certificates, PEM or DER. It reports the
//! signature algorithm and the subject public key separately: the first is a
//! problem for whoever re-issues the chain, the second for whoever rotates the
//! key. It never puts an excerpt in a report, because a `.pem` file holds
//! private key material as often as not.
//!
//! ```no_run
//! use pqc_core::detector::CryptoDetector;
//! use pqc_scan::SourceDetector;
//!
//! # fn main() -> Result<(), pqc_core::error::CoreError> {
//! # let request = unimplemented!();
//! for detector in SourceDetector::all() {
//!     let findings = detector.scan(&request)?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # What the engine will not do
//!
//! No regular expression touches the source. Detection walks the syntax tree
//! and matches call sites against an explicit table of library APIs; a call the
//! table does not cover produces nothing, never a guess.
//!
//! Three consequences worth stating, because all three are gaps rather than
//! oversights:
//!
//! - `algorithms.AES` and its equivalents are absent from the tables. The key
//!   length is a runtime argument, and AES-128 and AES-256 fall on opposite
//!   sides of the Grover margin. A static detector cannot choose between them.
//! - Asymmetric key generation does not state whether the key signs or
//!   transports. Those entries carry a caveat that reaches the report, rather
//!   than a silent choice.
//! - An API that names its algorithm through a variable rather than a literal
//!   resolves to nothing. `createHash(config.digest)` is invisible here, and a
//!   report that claimed otherwise would be inventing the value.
//!
//! Configuration files are out of scope. TLS suites and key sizes written in a
//! configuration format need a parser for that format, not a pattern applied to
//! text.

mod certificate;
mod lang;
mod rating;
mod source;
mod walk;

// `lexopt` is used by the `pqc-scan` binary, `serde_json` by the tests that
// validate its JSON output. `unused_crate_dependencies` is evaluated per
// target and does not see either use from the library, so both are named here.
use lexopt as _;
use pqc_core::coverage::Coverage;
use pqc_core::detector::ScanRequest;
use pqc_core::error::CoreError;
#[cfg(test)]
use serde_json as _;
use tree_sitter_go as _;
use tree_sitter_rust as _;

pub use certificate::CertificateDetector;
pub use source::SourceDetector;

/// Inventory the tree against the extensions this build can open.
///
/// The counterpart of the detectors: they say what they found, this says what
/// nobody looked at. A report carrying only findings cannot tell "nothing here"
/// from "nobody opened it", and those are the two readings of the same empty
/// table.
///
/// # Errors
///
/// Returns [`CoreError::PathNotFound`] when the root does not exist, and
/// [`CoreError::PermissionDenied`] when it cannot be read. Individual entries
/// that cannot be read are counted, not raised.
pub fn measure_coverage(request: &ScanRequest) -> Result<Coverage, CoreError> {
    walk::inventory(request, &claimed_extensions())
}

/// Every extension this build claims, from the detectors' own declarations.
///
/// Derived rather than written out: a hand-kept list would drift the day a
/// language is added, and the coverage figure would then quietly count files
/// the scanner does open.
fn claimed_extensions() -> Vec<&'static str> {
    let mut extensions: Vec<&'static str> = lang::ALL
        .iter()
        .flat_map(|spec| spec.extensions.iter().copied())
        .chain(certificate::EXTENSIONS.iter().copied())
        .collect();
    extensions.sort_unstable();
    extensions.dedup();
    extensions
}

// docs/SECURITY.md engage le projet sur l'absence de code reseau. La feature
// `network` existe pour rendre cette limite visible dans le manifeste ; seule,
// elle refuse de compiler. L'activer suppose d'activer aussi `allow-network`,
// ce qui laisse une trace dans le diff. `cargo deny` interdit par ailleurs
// toute crate HTTP, donc la garde est une declaration d'intention, pas la seule
// protection.
#[cfg(all(feature = "network", not(feature = "allow-network")))]
compile_error!("the `network` feature is off by design; enabling it also requires `allow-network`");
