//! Comparison with a previous report (ADR-033).

use crate::finding::FindingId;
use std::collections::BTreeMap;

/// Where a current finding stands against the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaselineStatus {
    /// Its fingerprint is absent from the baseline.
    New,
    /// Its fingerprint is in the baseline.
    Unchanged,
}

impl BaselineStatus {
    /// Canonical name, as it appears in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Unchanged => "unchanged",
        }
    }
}

/// A baseline finding no longer present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedFinding {
    /// Its fingerprint.
    pub fingerprint: String,
    /// Primitive, as the baseline named it.
    pub algorithm: String,
    /// Path, as the baseline wrote it.
    pub path: String,
    /// Verdict the baseline gave, when it had one.
    pub verdict: Option<String>,
}

/// One point of the progress series.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Reference date of that scan, when its report recorded one.
    pub as_of: Option<String>,
    /// Findings in that scan.
    pub findings: u64,
    /// Non-compliant verdicts in that scan.
    pub non_compliant: u64,
}

/// Baseline comparison, carried to every renderer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BaselineDiff {
    /// File the baseline was read from.
    pub file: String,
    /// Status of each current finding.
    pub status: BTreeMap<FindingId, BaselineStatus>,
    /// Baseline findings absent from this scan.
    pub fixed: Vec<FixedFinding>,
    /// Earlier points, oldest first, then this scan last.
    pub history: Vec<HistoryEntry>,
}

impl BaselineDiff {
    /// Number of current findings with `status`.
    #[must_use]
    pub fn count(&self, status: BaselineStatus) -> usize {
        self.status.values().filter(|held| **held == status).count()
    }
}

/// Fingerprints of this scan and, with `--baseline`, the comparison.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Progress {
    /// Fingerprint of every finding (ADR-032).
    pub fingerprints: BTreeMap<FindingId, String>,
    /// Comparison with the baseline, when one was given.
    pub baseline: Option<BaselineDiff>,
}
