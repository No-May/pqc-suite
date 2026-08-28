//! Error type shared by every PQC-Suite crate.
//!
//! Each variant carries a stable numeric code. Codes appear in CLI output, in
//! SARIF rule identifiers and in the ANSSI XML reports, so they are part of the
//! public contract: renaming a variant is free, changing its code is not.
//!
//! Ranges are allocated by domain, leaving room to grow inside each:
//!
//! | Range | Domain |
//! |-------|--------|
//! | 1000  | filesystem access |
//! | 1100  | certificate parsing |
//! | 1200  | algorithm registry |
//! | 1300  | compliance profiles |
//! | 1400  | rule engine |
//! | 1500  | report generation |

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

/// Failures surfaced to the user by any PQC-Suite component.
///
/// Marked `#[non_exhaustive]`: downstream crates must keep a catch-all arm so
/// that adding a variant is not a breaking change.
/// # Variantes de contrat
///
/// Five of the eight variants are not constructed anywhere in the workspace
/// today: `UnsupportedLanguage`, `UnknownAlgorithm`, `ProfileConflict`,
/// `RuleSyntax` and `ReportWrite`. They belong to detectors and engines that
/// are specified and not yet written. They are kept because the error codes are
/// a published contract (ADR-003) and renumbering later would break consumers,
/// but nothing in this crate should be read as evidence that they can occur.
#[derive(Debug)]
#[non_exhaustive]
pub enum CoreError {
    /// The scan target does not exist.
    PathNotFound {
        /// Target as given by the caller, before any canonicalisation.
        path: PathBuf,
    },

    /// The process lacks read access to the scan target.
    ///
    /// Individual unreadable files inside a directory walk are logged at debug
    /// level instead; this variant is reserved for the root target.
    PermissionDenied {
        /// Target the process could not read.
        path: PathBuf,
    },

    /// No static parser is registered for this file extension.
    UnsupportedLanguage {
        /// Extension observed, lowercased, without the leading dot.
        extension: String,
    },

    /// A certificate could not be decoded.
    ///
    /// `offset` locates the first byte the parser rejected. Fuzzing the
    /// certificate parsers is part of the test strategy, and a byte offset is
    /// what makes a crash reproducible from a corpus entry.
    MalformedCertificate {
        /// File the certificate was read from.
        path: PathBuf,
        /// Byte offset of the first rejected element.
        offset: usize,
        /// Parser-level explanation, not meant for end users.
        reason: String,
    },

    /// The registry holds no entry for this identifier.
    UnknownAlgorithm {
        /// Identifier as detected, before normalisation.
        identifier: String,
    },

    /// Two requirements of the same profile disagree.
    ProfileConflict {
        /// Profile that failed to load.
        profile: String,
        /// Which requirements disagree, and on what.
        detail: String,
    },

    /// A rule definition could not be read.
    RuleSyntax {
        /// Rule that failed to parse.
        rule_id: String,
        /// What the parser expected.
        detail: String,
    },

    /// A report could not be produced.
    ReportWrite {
        /// Destination the caller asked for.
        path: PathBuf,
        /// Underlying cause, already stripped of scan content.
        reason: String,
    },
}

impl CoreError {
    /// Stable numeric code for this failure.
    ///
    /// Callers format it as `PQC-<code>`; see [`CoreError::code_str`].
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::PathNotFound { .. } => 1001,
            Self::PermissionDenied { .. } => 1002,
            Self::UnsupportedLanguage { .. } => 1003,
            Self::MalformedCertificate { .. } => 1101,
            Self::UnknownAlgorithm { .. } => 1201,
            Self::ProfileConflict { .. } => 1301,
            Self::RuleSyntax { .. } => 1401,
            Self::ReportWrite { .. } => 1501,
        }
    }

    /// Code formatted for display, for example `PQC-1001`.
    #[must_use]
    pub fn code_str(&self) -> String {
        format!("PQC-{}", self.code())
    }

    /// Whether the caller can reasonably continue scanning after this failure.
    ///
    /// An unsupported language is expected on any real codebase and must not
    /// abort a scan; a malformed certificate is worth reporting but the walk
    /// goes on. Everything else stops the current operation.
    #[must_use]
    pub const fn is_recoverable(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedLanguage { .. }
                | Self::MalformedCertificate { .. }
                | Self::UnknownAlgorithm { .. }
        )
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code_str())?;
        match self {
            Self::PathNotFound { path } => {
                write!(f, "scan target not found: {}", path.display())
            }
            Self::PermissionDenied { path } => write!(
                f,
                "permission denied on {}. Run with sufficient privileges or exclude the path with --exclude",
                path.display()
            ),
            Self::UnsupportedLanguage { extension } => write!(
                f,
                "no static parser registered for extension '{extension}'"
            ),
            Self::MalformedCertificate {
                path,
                offset,
                reason,
            } => write!(
                f,
                "malformed certificate in {} at byte {offset}: {reason}",
                path.display()
            ),
            Self::UnknownAlgorithm { identifier } => write!(
                f,
                "algorithm '{identifier}' is absent from the registry. Add it to pqc-rules or report it upstream"
            ),
            Self::ProfileConflict { profile, detail } => {
                write!(f, "compliance profile '{profile}' is inconsistent: {detail}")
            }
            Self::RuleSyntax { rule_id, detail } => {
                write!(f, "rule '{rule_id}' is malformed: {detail}")
            }
            Self::ReportWrite { path, reason } => {
                write!(f, "cannot write report to {}: {reason}", path.display())
            }
        }
    }
}

impl Error for CoreError {}

#[cfg(test)]
mod tests {
    use super::CoreError;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn one_of_each() -> Vec<CoreError> {
        vec![
            CoreError::PathNotFound {
                path: PathBuf::from("/nowhere"),
            },
            CoreError::PermissionDenied {
                path: PathBuf::from("/etc/ssl/private"),
            },
            CoreError::UnsupportedLanguage {
                extension: "cob".to_owned(),
            },
            CoreError::MalformedCertificate {
                path: PathBuf::from("server.pem"),
                offset: 12,
                reason: "unexpected ASN.1 tag".to_owned(),
            },
            CoreError::UnknownAlgorithm {
                identifier: "GOST-R-34.10".to_owned(),
            },
            CoreError::ProfileConflict {
                profile: "anssi-2026".to_owned(),
                detail: "SHA-1 is both mandatory and forbidden".to_owned(),
            },
            CoreError::RuleSyntax {
                rule_id: "R-042".to_owned(),
                detail: "missing 'severity'".to_owned(),
            },
            CoreError::ReportWrite {
                path: PathBuf::from("out.html"),
                reason: "read-only filesystem".to_owned(),
            },
        ]
    }

    #[test]
    fn codes_are_unique() {
        let errors = one_of_each();
        let codes: BTreeSet<u16> = errors.iter().map(CoreError::code).collect();
        assert_eq!(codes.len(), errors.len(), "two variants share a code");
    }

    #[test]
    fn display_starts_with_the_code() {
        for error in one_of_each() {
            let rendered = error.to_string();
            assert!(
                rendered.starts_with(&format!("{}: ", error.code_str())),
                "message does not carry its code: {rendered}"
            );
        }
    }
}
