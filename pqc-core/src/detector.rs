//! The contract every scanner implements.

use crate::compliance::ComplianceProfile;
use crate::error::CoreError;
use crate::finding::Finding;
use std::path::{Path, PathBuf};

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
    #[must_use]
    pub fn is_excluded(&self, candidate: &Path) -> bool {
        self.excluded
            .iter()
            .any(|excluded| candidate.starts_with(excluded))
    }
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
}
