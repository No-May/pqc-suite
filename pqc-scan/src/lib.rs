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
//! [`DependencyReader`] reads lockfiles, manifests and SBOMs, and reports the
//! cryptographic libraries they name, version verbatim (ADR-035).
//!
//! Configuration files are out of scope. TLS suites and key sizes written in a
//! configuration format need a parser for that format, not a pattern applied to
//! text.

mod certificate;
mod config;
mod dependency;
mod lang;
pub mod probe;
mod rating;
mod source;
mod terraform;
mod walk;

// `lexopt`, `sha2`, `fips204`, `fips205`, `rand_core` (and `pqc-sign-hybrid`
// with its feature) are used by the `pqc-scan` binary only.
// `unused_crate_dependencies` is evaluated per target and does not see those
// uses from the library, so they are named here. `serde_json` is a normal
// dependency of the library itself (ADR-035) and needs no entry.
use fips204 as _;
use fips205 as _;
use lexopt as _;
use pqc_core::coverage::Coverage;
use pqc_core::detector::ScanRequest;
use pqc_core::error::CoreError;
#[cfg(feature = "hybrid-signing")]
use pqc_sign_hybrid as _;
use rand_core as _;
use sha2 as _;
use tree_sitter_go as _;
use tree_sitter_rust as _;

pub use certificate::CertificateDetector;
pub use config::ConfigDetector;
pub use dependency::DependencyReader;
pub use source::SourceDetector;
pub use terraform::TerraformDetector;

/// Largest file a detector will read into memory.
///
/// The scanner is pointed at trees the operator did not write, and every stage
/// after the read amplifies: the syntax tree, the finding list with its owned
/// strings, then the whole rendered document built in memory before it is
/// written. A 229 MB concatenated certificate bundle - a trust store, an
/// archive - took 910 MB of resident memory on the machine this limit was
/// chosen on, and a 6 MB file of nested parentheses took over a gigabyte.
///
/// 16 MiB is far above any hand-written source file and far below the size at
/// which the amplification hurts. A file past it is counted as skipped rather
/// than dropped in silence: `coverage` names it, which is the whole contract of
/// that line.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Whether `path` is small enough for a detector to read.
///
/// A file whose metadata cannot be read returns `true`: the read that follows
/// will fail on its own and is already handled, and refusing here would report
/// a size limit for what is really a permissions problem.
#[must_use]
pub fn within_size_limit(path: &std::path::Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.len() <= MAX_FILE_BYTES,
        Err(_) => true,
    }
}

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
    walk::inventory(request, &claimed_extensions(), |path| {
        dependency::claims(path) || config::claims(path)
    })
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
        .chain(terraform::EXTENSIONS.iter().copied())
        .chain(config::EXTENSIONS.iter().copied())
        .collect();
    extensions.sort_unstable();
    extensions.dedup();
    extensions
}

// docs/SECURITY.md commits the project to having no network code. The
// `network` feature exists to make that boundary visible in the manifest; on
// its own it refuses to compile. Enabling it means also enabling
// `allow-network`, which leaves a trace in the diff. `cargo deny` separately
// forbids any HTTP crate, so this guard is a statement of intent, not the only
// protection.
#[cfg(all(feature = "network", not(feature = "allow-network")))]
compile_error!("the `network` feature is off by design; enabling it also requires `allow-network`");
