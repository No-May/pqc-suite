//! Software components named by a manifest, a lockfile or an SBOM.
//!
//! A library is not a primitive. `rustls 0.23.27` in a lockfile says which
//! code is linked, not which algorithm a connection negotiates, so a component
//! carries no verdict and never becomes a [`crate::finding::Finding`]. What it
//! carries is what the artefact literally names (ecosystem, name, version) and,
//! when the compiled-in readiness table has a sourced entry for it, a dated
//! fact about the library itself: « this library supports X since version N ».
//! It never says that the scanned application uses post-quantum cryptography.
//! See ADR-035.

use crate::finding::{FindingId, Location};
use std::fmt;

/// How the version a file names compares with the first version a release
/// note announces support in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ReadinessStatus {
    /// The named version is equal to or newer than the first supporting one.
    AtOrAbove,
    /// The named version is older than the first supporting one.
    Below,
    /// No comparison was made: the file names no exact version, or the version
    /// is not a plain dotted number (range, pre-release, variable).
    NotComparable,
}

impl ReadinessStatus {
    /// Canonical lowercase name, as it appears in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AtOrAbove => "at-or-above",
            Self::Below => "below",
            Self::NotComparable => "not-comparable",
        }
    }
}

impl fmt::Display for ReadinessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One sourced fact about a library, compared with the version observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readiness {
    /// Capability the release note announces, e.g. `X25519MLKEM768`.
    pub capability: String,
    /// First version the release note announces it in.
    pub since: String,
    /// Comparison with the version the file names.
    pub status: ReadinessStatus,
    /// What the release note says, condensed without adding to it.
    pub statement: String,
    /// Condition the release note attaches (provider, backend, default off).
    pub condition: Option<String>,
    /// Primary source: release notes or changelog URL.
    pub source: String,
    /// Date the release was published, when the source states it.
    pub published: Option<String>,
    /// Date the source was read for this table.
    pub retrieved: String,
}

/// One cryptographic library named by a dependency file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Identifier stable across runs, derived from the file and the name.
    pub id: FindingId,
    /// Package ecosystem as named by the file format (`cargo`, `npm`, ...).
    pub ecosystem: String,
    /// Package name, verbatim.
    pub name: String,
    /// Version, verbatim, when the file names one.
    pub version: Option<String>,
    /// Format of the file it was read from (`Cargo.lock`, `CycloneDX`, ...).
    pub source_format: String,
    /// What kind of library the compiled-in table says it is.
    pub category: String,
    /// File it was read from. Lockfiles carry no useful line.
    pub location: Location,
    /// Sourced readiness facts, empty when the table has no entry.
    pub readiness: Vec<Readiness>,
}

impl Component {
    /// `name` or `name version`, for one-line renderings.
    #[must_use]
    pub fn label(&self) -> String {
        match &self.version {
            Some(version) => format!("{} {version}", self.name),
            None => self.name.clone(),
        }
    }
}

/// Compare two plain dotted versions, `None` when either is not one.
///
/// A leading `v` is accepted (`v0.36.0`, Go modules). Anything else that is
/// not a digit or a dot - a range, a pre-release tag, a variable - makes the
/// comparison refuse rather than guess: `1.0.0-rc1` is older than `1.0.0`,
/// and a naive numeric read would place it at or above.
#[must_use]
pub fn compare_versions(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let left = parse_version(left)?;
    let right = parse_version(right)?;
    let width = left.len().max(right.len());
    for index in 0..width {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        match a.cmp(&b) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
    }
    Some(std::cmp::Ordering::Equal)
}

fn parse_version(raw: &str) -> Option<Vec<u64>> {
    let raw = raw.trim();
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    if raw.is_empty() {
        return None;
    }
    raw.split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                part.parse::<u64>().ok()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::compare_versions;
    use std::cmp::Ordering;

    #[test]
    fn dotted_versions_compare_numerically() {
        assert_eq!(
            compare_versions("0.23.27", "0.23.22"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_versions("0.23.9", "0.23.22"), Some(Ordering::Less));
        assert_eq!(compare_versions("1.24", "1.24.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("v1.12.0", "1.12.0"), Some(Ordering::Equal));
    }

    #[test]
    fn a_pre_release_or_a_range_is_not_compared() {
        // 1.0.0-rc1 is older than 1.0.0; reading its digits would say otherwise.
        assert_eq!(compare_versions("1.0.0-rc1", "1.0.0"), None);
        assert_eq!(compare_versions(">=46", "47.0.0"), None);
        assert_eq!(compare_versions("${bc.version}", "1.79"), None);
        assert_eq!(compare_versions("", "1.0"), None);
    }
}
