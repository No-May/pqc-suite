//! Regulatory profiles and the verdict they produce on a finding.

use crate::algorithm::AlgorithmId;
use crate::error::CoreError;
use crate::finding::{Finding, FindingId};
use std::collections::BTreeMap;
use std::fmt;

/// Identifier of a user-supplied profile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(String);

impl ProfileId {
    /// Wrap a profile identifier.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Borrow the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Reference frame a scan is evaluated against.
///
/// `Custom` exists because organisations under LPM or SecNumCloud obligations
/// routinely carry constraints stricter than the published guidance, and
/// forcing them to patch the built-in profile would put those constraints in
/// the repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ComplianceProfile {
    /// ANSSI post-quantum migration guidance. Default profile.
    #[default]
    Anssi2026,
    /// NIST FIPS 203 and its companion publications, without the ANSSI overlay.
    NistFips203,
    /// BSI technical guideline TR-02102-1, edition 2026-01.
    Bsi2026,
    /// NSA Commercial National Security Algorithm Suite 2.0.
    Cnsa2,
    /// Organisation-specific profile loaded from disk.
    Custom(ProfileId),
}

impl fmt::Display for ComplianceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anssi2026 => f.write_str("anssi-2026"),
            Self::NistFips203 => f.write_str("nist-fips-203"),
            Self::Bsi2026 => f.write_str("bsi-tr-02102-1"),
            Self::Cnsa2 => f.write_str("cnsa-2.0"),
            Self::Custom(id) => write!(f, "custom:{id}"),
        }
    }
}

/// Outcome of evaluating one finding against one profile.
///
/// Declared from the verdict most in need of attention to the least, so that
/// the worst verdict of a scan is the minimum of its verdicts. That ordering
/// places `NotApplicable` above `Compliant`: a primitive the profile says
/// nothing about is a gap in coverage, and an auditor should look at it before
/// looking at one the profile clears.
///
/// The scale distinguishes four ways of not being compliant because the sources
/// do. ANSSI-PG-083 separates rules ("Regle...") from recommendations
/// ("Reco..."), and collapsing the two would make the tool stricter than the
/// document it cites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Verdict {
    /// The observed primitive breaches a rule of the profile.
    NonCompliant,
    /// The profile carries a rule for this primitive, and the scan lacks the
    /// input to apply it.
    ///
    /// The dated ANSSI thresholds on RSA moduli are the case this exists for:
    /// the rule depends on a key size no detector extracts today. Reporting
    /// `Compliant` would be an invention and `NonCompliant` a false positive,
    /// so the gap is named. It counts as a failure for the exit code: a control
    /// that could not run must not report success.
    Undetermined,
    /// The observed primitive satisfies every rule of the profile and misses a
    /// recommendation.
    ///
    /// AES-128 under ANSSI-PG-083 is the reference case: no rule forbids it,
    /// RecoPQTailleCleSym advises at least 192 bits of symmetric key.
    RecommendationNotMet,
    /// The profile has nothing to say about this primitive. Reported as such
    /// rather than as compliant: an auditor needs to see the gap.
    NotApplicable,
    /// The observed primitive satisfies the profile.
    Compliant,
}

impl Verdict {
    /// Every verdict, from the most in need of attention to the least.
    pub const ALL: [Self; 5] = [
        Self::NonCompliant,
        Self::Undetermined,
        Self::RecommendationNotMet,
        Self::NotApplicable,
        Self::Compliant,
    ];

    /// Canonical lowercase name, as it appears in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonCompliant => "non-compliant",
            Self::Undetermined => "undetermined",
            Self::RecommendationNotMet => "recommendation-not-met",
            Self::NotApplicable => "not-applicable",
            Self::Compliant => "compliant",
        }
    }

    /// Whether this verdict must fail a run that is gating on compliance.
    ///
    /// `Undetermined` fails: the profile had something to say and the scan
    /// could not establish it, which is the same class of silence as a security
    /// job that passes without having checked anything.
    ///
    /// `NotApplicable` does not: it means the profile is silent, and failing on
    /// it would make every scan of an uncovered stack red without telling the
    /// operator anything actionable.
    #[must_use]
    pub const fn fails_a_gated_run(self) -> bool {
        matches!(self, Self::NonCompliant | Self::Undetermined)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single requirement inside a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// Primitive the requirement is about.
    pub algorithm: AlgorithmId,
    /// Verdict to emit when this primitive is observed.
    pub verdict: Verdict,
    /// Reference to the clause this comes from, for example
    /// "ANSSI 2026, section 4.2" or "DORA article 25".
    pub reference: String,
}

/// Verdicts a scan produced, one per finding.
///
/// Built by the caller rather than by the rule set: evaluating a finding and
/// deciding what to do with the answer are two responsibilities, and a rule set
/// that accumulated state would be harder to reason about than one that answers
/// a question.
///
/// Absent from a report when the selected profile has no evaluation surface -
/// an organisation-specific profile this build does not carry. A report then
/// states the profile and says nothing about conformity, which is honest;
/// filling the column with `NotApplicable` would not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    profile: ComplianceProfile,
    verdicts: BTreeMap<FindingId, Verdict>,
}

impl Assessment {
    /// Start an empty assessment for `profile`.
    #[must_use]
    pub fn new(profile: ComplianceProfile) -> Self {
        Self {
            profile,
            verdicts: BTreeMap::new(),
        }
    }

    /// Record the verdict reached for one finding.
    pub fn record(&mut self, finding: FindingId, verdict: Verdict) {
        self.verdicts.insert(finding, verdict);
    }

    /// Profile these verdicts were reached under.
    #[must_use]
    pub fn profile(&self) -> &ComplianceProfile {
        &self.profile
    }

    /// Verdict for one finding, absent when it was not evaluated.
    #[must_use]
    pub fn verdict(&self, finding: &FindingId) -> Option<Verdict> {
        self.verdicts.get(finding).copied()
    }

    /// How many findings reached `verdict`.
    #[must_use]
    pub fn count(&self, verdict: Verdict) -> usize {
        self.verdicts
            .values()
            .filter(|held| **held == verdict)
            .count()
    }

    /// Verdict most in need of attention, absent when nothing was evaluated.
    #[must_use]
    pub fn worst(&self) -> Option<Verdict> {
        self.verdicts.values().copied().min()
    }

    /// Whether any verdict must fail a run gating on compliance.
    #[must_use]
    pub fn fails_a_gated_run(&self) -> bool {
        self.verdicts
            .values()
            .any(|verdict| verdict.fails_a_gated_run())
    }

    /// Whether nothing was evaluated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.verdicts.is_empty()
    }
}

/// Evaluation surface of a loaded profile.
///
/// Implemented by `pqc-compliance`. Kept separate from
/// [`crate::rule::RuleEngine`] on purpose: the rule engine decides how bad a
/// finding is, a profile decides whether it breaches a specific regulation.
/// The same finding can score high and still be compliant under a profile that
/// grants a transition period.
pub trait ComplianceRuleSet {
    /// Profile this set implements.
    fn profile(&self) -> &ComplianceProfile;

    /// Evaluate one finding.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ProfileConflict`] when two requirements cover the
    /// same primitive with contradictory verdicts. Detecting this at evaluation
    /// time rather than at load time is deliberate: a conflict that no scan
    /// ever reaches should not prevent the tool from running.
    fn evaluate(&self, finding: &Finding) -> Result<Verdict, CoreError>;

    /// Requirements this profile carries, in declaration order.
    fn requirements(&self) -> &[Requirement];
}

#[cfg(test)]
mod tests {
    use super::{ComplianceProfile, ProfileId, Verdict};
    use std::collections::BTreeSet;

    #[test]
    fn the_worst_verdict_of_a_scan_is_the_minimum() {
        let scan = [
            Verdict::Compliant,
            Verdict::NonCompliant,
            Verdict::NotApplicable,
        ];
        assert_eq!(scan.into_iter().min(), Some(Verdict::NonCompliant));
    }

    #[test]
    fn an_uncovered_primitive_outranks_a_cleared_one() {
        // An auditor reads the gaps before the clean rows.
        assert!(Verdict::NotApplicable < Verdict::Compliant);
    }

    #[test]
    fn verdict_names_are_unique() {
        let names: BTreeSet<&str> = Verdict::ALL.iter().map(|v| v.as_str()).collect();
        assert_eq!(names.len(), Verdict::ALL.len());
    }

    #[test]
    fn a_control_that_could_not_run_fails_the_gate() {
        assert!(Verdict::Undetermined.fails_a_gated_run());
        assert!(Verdict::NonCompliant.fails_a_gated_run());
        assert!(!Verdict::RecommendationNotMet.fails_a_gated_run());
        assert!(!Verdict::NotApplicable.fails_a_gated_run());
        assert!(!Verdict::Compliant.fails_a_gated_run());
    }

    #[test]
    fn default_profile_is_anssi() {
        assert_eq!(ComplianceProfile::default(), ComplianceProfile::Anssi2026);
    }

    #[test]
    fn display_is_stable_for_report_filenames() {
        assert_eq!(ComplianceProfile::Anssi2026.to_string(), "anssi-2026");
        assert_eq!(ComplianceProfile::NistFips203.to_string(), "nist-fips-203");
        assert_eq!(ComplianceProfile::Bsi2026.to_string(), "bsi-tr-02102-1");
        assert_eq!(ComplianceProfile::Cnsa2.to_string(), "cnsa-2.0");
        assert_eq!(
            ComplianceProfile::Custom(ProfileId::new("acme-2027")).to_string(),
            "custom:acme-2027"
        );
    }
}
