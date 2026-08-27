//! Regulatory profiles and the verdict they produce on a finding.

use crate::algorithm::AlgorithmId;
use crate::error::CoreError;
use crate::finding::Finding;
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
    /// Organisation-specific profile loaded from disk.
    Custom(ProfileId),
}

impl fmt::Display for ComplianceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anssi2026 => f.write_str("anssi-2026"),
            Self::NistFips203 => f.write_str("nist-fips-203"),
            Self::Custom(id) => write!(f, "custom:{id}"),
        }
    }
}

/// Outcome of evaluating one finding against one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Verdict {
    /// The observed primitive satisfies the profile.
    Compliant,
    /// The observed primitive violates the profile.
    NonCompliant,
    /// The profile has nothing to say about this primitive. Reported as such
    /// rather than as compliant: an auditor needs to see the gap.
    NotApplicable,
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
    use super::{ComplianceProfile, ProfileId};

    #[test]
    fn default_profile_is_anssi() {
        assert_eq!(ComplianceProfile::default(), ComplianceProfile::Anssi2026);
    }

    #[test]
    fn display_is_stable_for_report_filenames() {
        assert_eq!(ComplianceProfile::Anssi2026.to_string(), "anssi-2026");
        assert_eq!(ComplianceProfile::NistFips203.to_string(), "nist-fips-203");
        assert_eq!(
            ComplianceProfile::Custom(ProfileId::new("acme-2027")).to_string(),
            "custom:acme-2027"
        );
    }
}
