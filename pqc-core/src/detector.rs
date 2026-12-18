//! The contract every scanner implements.

use crate::compliance::ComplianceProfile;
use crate::error::CoreError;
use crate::finding::Finding;
use std::path::{Component, Path, PathBuf};

/// Family of evidence a detector works from.
///
/// Present on every [`Finding`] so a report can state where a result came from:
/// a match in source code and a certificate on disk do not carry the same
/// weight for an auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DetectorKind {
    /// AST analysis of source files.
    StaticSource,
    /// PEM and DER certificate parsing.
    Certificate,
    /// Package manager manifests and lockfiles.
    Dependency,
    /// Inspection of a running process.
    Runtime,
    /// Configuration and infrastructure-as-code files (ADR-037).
    Configuration,
}

impl DetectorKind {
    /// Canonical lowercase name, as it appears in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaticSource => "static-source",
            Self::Certificate => "certificate",
            Self::Dependency => "dependency",
            Self::Runtime => "runtime",
            Self::Configuration => "configuration",
        }
    }
}

impl std::fmt::Display for DetectorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Everything a detector needs to run one scan.
///
/// Deliberately owns its data rather than borrowing: detectors run on separate
/// threads, and a request is cheap enough to clone per worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// Directory or file to scan.
    pub root: PathBuf,
    /// Profile the findings are evaluated against.
    pub profile: ComplianceProfile,
    /// Paths excluded from the walk, as given by `--exclude`.
    pub excluded: Vec<PathBuf>,
    /// Replace file names with an index and drop source excerpts, as given
    /// by `--anonymize`. Nothing is hashed: see ADR-010.
    pub anonymize: bool,
}

impl ScanRequest {
    /// Whether `candidate` falls under an excluded path.
    ///
    /// Prefix comparison on components, not on the string form: `/etc/ssl-old`
    /// must not be excluded by `/etc/ssl`.
    ///
    /// `.` components are dropped from both sides first. Scanning `.` yields
    /// candidates like `./target/debug/x`, whose first component is `.`, so a
    /// plain prefix test never matched `target` and the exclusion silently did
    /// nothing. The failure was invisible until the coverage inventory reported
    /// eight thousand object files as unanalysed.
    #[must_use]
    pub fn is_excluded(&self, candidate: &Path) -> bool {
        let candidate: Vec<Component<'_>> = significant(candidate).collect();
        self.excluded.iter().any(|excluded| {
            let excluded: Vec<Component<'_>> = significant(excluded).collect();
            !excluded.is_empty() && candidate.starts_with(&excluded)
        })
    }
}

/// Path components that carry meaning for a prefix comparison.
///
/// Only `.` is dropped. `..` is kept: a path that climbs out of a directory is
/// not the same location, and treating it as one would let an exclusion cover
/// a sibling tree.
fn significant(path: &Path) -> impl Iterator<Item = Component<'_>> {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
}

/// A source of cryptographic findings.
///
/// Implementations are expected to be pure with respect to the filesystem: they
/// read, they never write. Report output is [`crate::report`]'s job.
pub trait CryptoDetector {
    /// Which family of evidence this detector works from.
    fn kind(&self) -> DetectorKind;

    /// Whether this detector has anything to say about `target`.
    ///
    /// Called per file during the walk, so implementations should decide from
    /// the path alone and not open the file.
    fn supports(&self, target: &Path) -> bool;

    /// Run the scan.
    ///
    /// Returns findings ordered by descending [`crate::finding::RiskScore`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::PathNotFound`] or [`CoreError::PermissionDenied`]
    /// when the root itself is unusable. Per-file failures inside the walk are
    /// logged at debug level and skipped: one unreadable file in a large tree
    /// must not void an entire inventory.
    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, CoreError>;
}

#[cfg(test)]
mod tests {
    use super::ScanRequest;
    use crate::compliance::ComplianceProfile;
    use std::path::{Path, PathBuf};

    fn request(excluded: &[&str]) -> ScanRequest {
        ScanRequest {
            root: PathBuf::from("/srv/app"),
            profile: ComplianceProfile::Anssi2026,
            excluded: excluded.iter().map(PathBuf::from).collect(),
            anonymize: false,
        }
    }

    #[test]
    fn excludes_children_of_an_excluded_directory() {
        let request = request(&["/etc/ssl"]);
        assert!(request.is_excluded(Path::new("/etc/ssl/private/key.pem")));
    }

    #[test]
    fn does_not_exclude_a_sibling_sharing_a_prefix() {
        let request = request(&["/etc/ssl"]);
        assert!(!request.is_excluded(Path::new("/etc/ssl-old/cert.pem")));
    }

    #[test]
    fn empty_exclusion_list_excludes_nothing() {
        let request = request(&[]);
        assert!(!request.is_excluded(Path::new("/etc/ssl/cert.pem")));
    }

    #[test]
    fn a_relative_root_does_not_defeat_an_exclusion() {
        // Scanning `.` yields `./target/debug/x`. A plain prefix test against
        // `target` never matched, so `--exclude target` silently did nothing.
        let request = ScanRequest {
            root: PathBuf::from("."),
            profile: ComplianceProfile::default(),
            excluded: vec![PathBuf::from("target")],
            anonymize: false,
        };
        assert!(request.is_excluded(Path::new("./target/debug/app")));
        assert!(request.is_excluded(Path::new("target/debug/app")));
        assert!(!request.is_excluded(Path::new("./src/main.rs")));
    }

    #[test]
    fn an_exclusion_does_not_cover_a_sibling_with_a_longer_name() {
        let request = ScanRequest {
            root: PathBuf::from("/srv"),
            profile: ComplianceProfile::default(),
            excluded: vec![PathBuf::from("/etc/ssl")],
            anonymize: false,
        };
        assert!(request.is_excluded(Path::new("/etc/ssl/certs/ca.pem")));
        assert!(!request.is_excluded(Path::new("/etc/ssl-old/ca.pem")));
    }

    #[test]
    fn an_empty_exclusion_excludes_nothing() {
        // `--exclude .` reduces to no components at all. Treating that as a
        // prefix of everything would silently scan nothing and report a clean
        // run.
        let request = ScanRequest {
            root: PathBuf::from("."),
            profile: ComplianceProfile::default(),
            excluded: vec![PathBuf::from(".")],
            anonymize: false,
        };
        assert!(!request.is_excluded(Path::new("./src/main.rs")));
    }
}
