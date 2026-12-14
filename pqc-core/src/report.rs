//! Report rendering contract.

use crate::baseline::Progress;
use crate::compliance::{Assessment, ComplianceProfile};
use crate::component::Component;
use crate::context::ContextReport;
use crate::coverage::Coverage;
use crate::error::CoreError;
use crate::finding::Finding;

/// Output format of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ReportFormat {
    /// Machine-readable dump of the findings, for pipeline consumption.
    Json,
    /// SARIF 2.1.0, consumed by code hosting platforms and IDEs.
    Sarif,
    /// One flat row per finding, for analysis in a spreadsheet.
    Csv,
    /// Standalone HTML, styled for printing to PDF.
    Html,
    /// CycloneDX 1.6 Cryptography Bill of Materials.
    Cbom,
    /// XML shaped for ANSSI audit submission.
    AnssiXml,
    /// Condensed prose summary for a non-technical reader.
    ExecutiveSummary,
}

impl ReportFormat {
    /// Every format, so a test enumerates them from one place.
    ///
    /// A hand-written list in the test would let a new variant slip through
    /// unchecked, which is the failure the test exists to prevent.
    pub const ALL: [Self; 7] = [
        Self::Json,
        Self::Sarif,
        Self::Csv,
        Self::Html,
        Self::Cbom,
        Self::AnssiXml,
        Self::ExecutiveSummary,
    ];

    /// Extension a file of this format should carry, without the leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json | Self::Cbom => "json",
            Self::Sarif => "sarif",
            Self::Csv => "csv",
            Self::Html | Self::ExecutiveSummary => "html",
            Self::AnssiXml => "xml",
        }
    }
}

/// Everything a renderer needs, gathered by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportInput<'a> {
    /// Findings, already ordered by descending score.
    pub findings: &'a [Finding],
    /// Profile the scan was evaluated against.
    pub profile: &'a ComplianceProfile,
    /// Verdicts reached under `profile`, absent when this build carries no
    /// evaluation surface for it.
    ///
    /// A renderer must not substitute its own default here: « the profile said
    /// nothing » and « no profile could be applied » are different statements,
    /// and only the second one is a gap in the tool rather than in the scanned
    /// system.
    pub assessment: Option<&'a Assessment>,
    /// What the walk opened and what it walked past, when the caller measured
    /// it.
    ///
    /// Absent rather than empty when it was not measured: an empty inventory
    /// and an unmeasured one are different statements, and only the second one
    /// means the report cannot say what the scan missed.
    pub coverage: Option<&'a Coverage>,
    /// Cryptographic libraries named by lockfiles, manifests and SBOMs.
    ///
    /// Kept apart from `findings`: a library is not a primitive and carries
    /// no verdict (ADR-035).
    pub components: &'a [Component],
    /// Root that was scanned, replaced by a placeholder under `--anonymize`.
    ///
    /// The root is the one path an index cannot stand in for: there is only
    /// one of it, and it is the argument the user typed.
    pub scanned_root: &'a str,
    /// Declarations read from `pqc.toml`, absent when none was loaded.
    ///
    /// Absent means every renderer produces exactly what it produced before
    /// the context file existed (ADR-030).
    pub context: Option<&'a ContextReport>,
    /// Fingerprints and, with `--baseline`, the comparison (ADR-032, ADR-033).
    ///
    /// Absent in unit tests of a renderer; the binary always provides it.
    pub progress: Option<&'a Progress>,
    /// Whether `--strict-declarations` was given: declaration-only
    /// undetermined verdicts then count as failing (ADR-034).
    pub strict_declarations: bool,
}

/// Renders findings into one output format.
///
/// Renderers return a `String` and never touch the filesystem. Writing is the
/// caller's decision, which is what keeps the "no disk write unless asked"
/// property in `docs/SECURITY.md` verifiable by reading this trait alone.
pub trait ReportGenerator {
    /// Format this generator produces.
    fn format(&self) -> ReportFormat;

    /// Render the report.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ReportWrite`] when the input cannot be represented
    /// in the target format, for instance a finding carrying a source excerpt
    /// that is not valid XML character data.
    fn render(&self, input: &ReportInput<'_>) -> Result<String, CoreError>;
}

#[cfg(test)]
mod tests {
    use super::ReportFormat;

    #[test]
    fn every_format_has_an_extension() {
        for format in ReportFormat::ALL {
            assert!(
                !format.extension().is_empty(),
                "{format:?} has no extension"
            );
        }
    }

    #[test]
    fn sarif_keeps_its_own_extension() {
        // SARIF is JSON on the wire, but tooling keys off the .sarif suffix.
        assert_eq!(ReportFormat::Sarif.extension(), "sarif");
    }
}
