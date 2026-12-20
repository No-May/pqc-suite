//! Counts a report leads with, derived from findings already produced.
//!
//! Separate from the findings themselves because these are answers to
//! questions an auditor asks, not observations a detector made. Kept in one
//! place so the HTML and the text reporter cannot disagree about how many
//! files a scan touched.
//!
//! # Why not a single percentage
//!
//! "71 % non conformes" is a metric whose denominator the reader does not
//! control: it rises when compliant code is added and does not move when a
//! system is migrated. It is reported here as a numerator over its denominator,
//! `32` out of `45`, so a reader can see what it is a share of. A bare
//! percentage is the shape that survives a slide and loses its meaning on the
//! way.
//!
//! # What these counts do not say
//!
//! Nothing about the part of the tree no detector opened. That gap is real and
//! larger than any of these numbers, and it needs input the findings do not
//! carry. Until it is measured, a report states these counts and stays silent
//! about coverage rather than implying the scan saw everything.

use crate::algorithm::AlgorithmId;
use crate::compliance::{Assessment, Verdict};
use crate::finding::Finding;
use std::collections::{BTreeMap, BTreeSet};

/// Aggregates a scan already reduced to findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    files: usize,
    to_replace: BTreeMap<AlgorithmId, usize>,
    evaluated: usize,
    non_compliant: usize,
}

impl Summary {
    /// Derive the counts from a finished scan.
    #[must_use]
    pub fn of(findings: &[Finding], assessment: Option<&Assessment>) -> Self {
        let files = findings
            .iter()
            .map(|finding| &finding.location.path)
            .collect::<BTreeSet<_>>()
            .len();

        let mut to_replace: BTreeMap<AlgorithmId, usize> = BTreeMap::new();
        for finding in findings {
            // A finding with no remediation names nothing to deploy, so it is
            // not a line of the migration plan. Counting it would inflate the
            // work by the primitives the tool has no answer for.
            if finding.remediation.is_some() {
                *to_replace.entry(finding.algorithm.clone()).or_default() += 1;
            }
        }

        let (evaluated, non_compliant) = assessment.map_or((0, 0), |assessment| {
            let non_compliant = assessment.count(Verdict::NonCompliant);
            let evaluated = Verdict::ALL
                .into_iter()
                .map(|verdict| assessment.count(verdict))
                .sum();
            (evaluated, non_compliant)
        });

        Self {
            files,
            to_replace,
            evaluated,
            non_compliant,
        }
    }

    /// Distinct files carrying at least one finding.
    ///
    /// The unit of migration work: forty-five findings spread over six files
    /// are six jobs, not forty-five.
    #[must_use]
    pub const fn files_touched(&self) -> usize {
        self.files
    }

    /// Observations per primitive that has a migration target, worst first.
    ///
    /// Ordered by descending count, then by name so the order is stable across
    /// runs. This is the migration plan and its sizing: "12 RSA, 8 ECDSA".
    #[must_use]
    pub fn to_replace(&self) -> Vec<(&AlgorithmId, usize)> {
        let mut rows: Vec<(&AlgorithmId, usize)> = self
            .to_replace
            .iter()
            .map(|(algorithm, count)| (algorithm, *count))
            .collect();
        rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
        rows
    }

    /// Findings that received a verdict.
    #[must_use]
    pub const fn evaluated(&self) -> usize {
        self.evaluated
    }

    /// Findings whose verdict breaches a rule of the profile.
    #[must_use]
    pub const fn non_compliant(&self) -> usize {
        self.non_compliant
    }

    /// Whether anything was evaluated at all.
    ///
    /// Exists so a caller never divides by zero to render a share, and never
    /// prints "0 %" for a run where no profile applied - which reads as a
    /// clean result rather than as an absent one.
    #[must_use]
    pub const fn has_evaluation(&self) -> bool {
        self.evaluated > 0
    }
}

#[cfg(test)]
mod tests {
    use super::Summary;
    use crate::algorithm::{AlgorithmId, MigrationTarget};
    use crate::compliance::{Assessment, ComplianceProfile, Verdict};
    use crate::detector::DetectorKind;
    use crate::finding::{
        Finding, FindingId, KeyStrength, Location, Remediation, RiskScore, Severity,
    };
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    fn finding(id: &str, path: &str, algorithm: &str, remediated: bool) -> Finding {
        Finding {
            id: FindingId::new(id),
            detector: DetectorKind::StaticSource,
            alternatives: Vec::new(),
            assumption: None,
            algorithm: AlgorithmId::new(algorithm),
            strength: KeyStrength::Unknown,
            location: Location {
                path: PathBuf::from(path),
                line: NonZeroU32::new(1),
                column: None,
            },
            severity: Severity::High,
            score: RiskScore::MAX,
            evidence: None,
            remediation: remediated.then(|| Remediation {
                target: MigrationTarget::Direct(AlgorithmId::new("ML-KEM-768")),
                command: None,
                caveat: None,
            }),
        }
    }

    #[test]
    fn several_findings_in_one_file_are_one_job() {
        // The number an auditor plans against is the file, not the line.
        let findings = [
            finding("A", "app.py", "RSA", true),
            finding("B", "app.py", "SHA-1", true),
            finding("C", "auth.py", "RSA", true),
        ];
        let summary = Summary::of(&findings, None);
        assert_eq!(summary.files_touched(), 2);
    }

    #[test]
    fn the_plan_is_grouped_by_primitive_and_ordered_by_size() {
        let findings = [
            finding("A", "a.py", "RSA", true),
            finding("B", "b.py", "RSA", true),
            finding("C", "c.py", "ECDSA", true),
        ];
        let summary = Summary::of(&findings, None);
        let plan = summary.to_replace();
        assert_eq!(plan.len(), 2);
        assert_eq!(plan.first().map(|row| row.1), Some(2));
        assert_eq!(plan.first().map(|row| row.0.as_str()), Some("RSA"));
        assert_eq!(plan.get(1).map(|row| row.0.as_str()), Some("ECDSA"));
    }

    #[test]
    fn a_primitive_with_no_target_is_not_in_the_plan() {
        // The tool has nothing to propose for it. Listing it as work to size
        // would promise a migration path that does not exist.
        let findings = [
            finding("A", "a.py", "RSA", true),
            finding("B", "b.py", "AES-128", false),
        ];
        let summary = Summary::of(&findings, None);
        let plan = summary.to_replace();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan.first().map(|row| row.0.as_str()), Some("RSA"));
    }

    #[test]
    fn the_order_of_equal_counts_is_stable() {
        // Two reports of an unchanged tree must diff to nothing.
        let findings = [
            finding("A", "a.py", "ZULU", true),
            finding("B", "b.py", "ALPHA", true),
        ];
        let summary = Summary::of(&findings, None);
        let plan = summary.to_replace();
        assert_eq!(plan.first().map(|row| row.0.as_str()), Some("ALPHA"));
        assert_eq!(plan.get(1).map(|row| row.0.as_str()), Some("ZULU"));
    }

    #[test]
    fn the_share_carries_its_denominator() {
        let findings = [
            finding("A", "a.py", "RSA", true),
            finding("B", "b.py", "AES-256", false),
        ];
        let mut assessment = Assessment::new(ComplianceProfile::Anssi2026);
        for (finding, verdict) in findings
            .iter()
            .zip([Verdict::NonCompliant, Verdict::Compliant])
        {
            assessment.record(finding.id.clone(), verdict);
        }

        let summary = Summary::of(&findings, Some(&assessment));
        assert_eq!(summary.non_compliant(), 1);
        assert_eq!(summary.evaluated(), 2);
        assert!(summary.has_evaluation());
    }

    #[test]
    fn a_run_without_a_profile_has_nothing_to_divide() {
        let findings = [finding("A", "a.py", "RSA", true)];
        let summary = Summary::of(&findings, None);
        assert!(!summary.has_evaluation());
        assert_eq!(summary.evaluated(), 0);
        assert_eq!(summary.non_compliant(), 0);
    }

    #[test]
    fn an_empty_scan_counts_zero_everywhere() {
        let summary = Summary::of(&[], None);
        assert_eq!(summary.files_touched(), 0);
        assert!(summary.to_replace().is_empty());
        assert!(!summary.has_evaluation());
    }
}
