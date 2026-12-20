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
    /// The source accepts the primitive today and sets a dated end to that
    /// acceptance.
    ///
    /// NIST IR 8547 approving RSA until 2035, CNSA 2.0 keeping CNSA 1.0
    /// required « in the interim », BSI TR-02102-1 recommending classical key
    /// agreement until 2031: calling these `compliant` hides the deadline,
    /// calling them `non-compliant` contradicts the text. The deadline travels
    /// with the evaluation, and the verdict is computed against the reference
    /// date of the scan (`--as-of`). It does not fail a gated run.
    Transitional,
    /// The profile has nothing to say about this primitive. Reported as such
    /// rather than as compliant: an auditor needs to see the gap.
    NotApplicable,
    /// The observed primitive satisfies the profile.
    Compliant,
}

impl Verdict {
    /// Every verdict, from the most in need of attention to the least.
    pub const ALL: [Self; 6] = [
        Self::NonCompliant,
        Self::Undetermined,
        Self::RecommendationNotMet,
        Self::Transitional,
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
            Self::Transitional => "transitional",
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

/// Whether a verdict reads the source literally or interprets it.
///
/// An expert must be able to tell « the text says so » from « the tool
/// concluded so ». Every evaluation carries one of the two, and every report
/// prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Basis {
    /// The cited clause states the verdict: an explicit approval, prohibition,
    /// minimum, deadline or exhaustive list.
    Literal,
    /// The verdict applies a clause to a case the text does not name.
    Interpretation,
    /// The cited clause states the verdict once a declaration the user wrote
    /// in `pqc.toml` is taken as true (ADR-030). The tool cannot check it.
    DeclaredContext,
}

impl Basis {
    /// Canonical lowercase name, as it appears in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Interpretation => "interpretation",
            Self::DeclaredContext => "declared-context",
        }
    }
}

impl fmt::Display for Basis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Calendar date a scan is evaluated at, for dated verdicts.
///
/// A plain civil date, no time zone: the sources set deadlines by day
/// (« after 2030 », « bis Ende 2031 », « by December 31, 2031 »).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReferenceDate {
    year: u16,
    month: u8,
    day: u8,
}

impl ReferenceDate {
    /// A date, when the three fields name a real day of the Gregorian calendar.
    #[must_use]
    pub fn new(year: u16, month: u8, day: u8) -> Option<Self> {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (day >= 1 && day <= days).then_some(Self { year, month, day })
    }

    /// Parse `YYYY-MM-DD`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('-');
        let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || year.len() != 4 || month.len() != 2 || day.len() != 2 {
            return None;
        }
        Self::new(year.parse().ok()?, month.parse().ok()?, day.parse().ok()?)
    }

    /// Today in UTC, from the system clock.
    ///
    /// Falls back to the Unix epoch on a clock set before 1970, which makes
    /// every dated acceptance current rather than inventing an expiry.
    #[must_use]
    pub fn today() -> Self {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        Self::from_days(i64::try_from(seconds / 86_400).unwrap_or(0))
    }

    /// Civil date of a day count since 1970-01-01 (H. Hinnant's algorithm).
    fn from_days(days: i64) -> Self {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        Self {
            year: u16::try_from(year).unwrap_or(u16::MAX),
            month: u8::try_from(month).unwrap_or(1),
            day: u8::try_from(day).unwrap_or(1),
        }
    }
}

impl fmt::Display for ReferenceDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Profile-specific remediation guidance grounded in a cited clause of the
/// evaluated primary standard (ADR-049).
///
/// Present only when the verdict calls for action (`NonCompliant`,
/// `Transitional`, or `RecommendationNotMet`) and the profile's primary
/// standard literally states a replacement or migration target. Omitted for
/// `Compliant`, `NotApplicable`, `Undetermined`, or when the standard names
/// no target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRemediation {
    /// Target replacement or migration action as stated by the profile's
    /// primary standard.
    pub recommendation: String,
    /// Dated citation of the primary standard clause stating the target.
    pub reference: String,
}

/// A verdict with the clause it comes from.
///
/// Every verdict a report prints travels with its citation, a one-line reason,
/// whether that reason is literal or interpreted, and the deadline it depends
/// on, if any. A verdict without its source is an assertion an expert cannot
/// check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// The verdict.
    pub verdict: Verdict,
    /// Dated citation of the clause.
    pub reference: String,
    /// One-line reason.
    pub rationale: String,
    /// Literal reading or interpretation.
    pub basis: Basis,
    /// Date after which the verdict changes, when the clause sets one.
    pub deadline: Option<ReferenceDate>,
    /// The verdict is undetermined only because it rests on a declaration the
    /// user wrote (a declared hybrid, ADR-034). Such a verdict does not fail
    /// the exit code unless `--strict-declarations` is given.
    pub declaration_only: bool,
    /// Profile-specific remediation target and citation, when the verdict is
    /// actionable and the profile's standard states a literal replacement
    /// (ADR-049).
    pub remediation: Option<ProfileRemediation>,
}

impl Evaluation {
    /// Marker appended to the rationale of a verdict that rests on a
    /// declaration, in every format.
    pub const DECLARATION_MARKER: &'static str =
        "relies on declaration - not verified by the scanner";

    /// Whether this evaluation fails a gated run.
    ///
    /// Non-compliant always does; undetermined does, except when it is
    /// undetermined only because of a user declaration and strict mode is off.
    #[must_use]
    pub const fn fails_gated_run(&self, strict_declarations: bool) -> bool {
        match self.verdict {
            Verdict::NonCompliant => true,
            Verdict::Undetermined => strict_declarations || !self.declaration_only,
            _ => false,
        }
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
    evaluations: BTreeMap<FindingId, Evaluation>,
    as_of: Option<ReferenceDate>,
}

impl Assessment {
    /// Start an empty assessment for `profile`.
    #[must_use]
    pub fn new(profile: ComplianceProfile) -> Self {
        Self {
            profile,
            verdicts: BTreeMap::new(),
            evaluations: BTreeMap::new(),
            as_of: None,
        }
    }

    /// Record the reference date dated verdicts were computed at.
    pub fn set_as_of(&mut self, as_of: ReferenceDate) {
        self.as_of = Some(as_of);
    }

    /// Reference date dated verdicts were computed at, when one was recorded.
    #[must_use]
    pub const fn as_of(&self) -> Option<ReferenceDate> {
        self.as_of
    }

    /// Record a verdict together with its citation.
    pub fn record_evaluation(&mut self, finding: FindingId, evaluation: Evaluation) {
        self.verdicts.insert(finding.clone(), evaluation.verdict);
        self.evaluations.insert(finding, evaluation);
    }

    /// Citation and reason behind one finding's verdict, when recorded.
    #[must_use]
    pub fn evaluation(&self, finding: &FindingId) -> Option<&Evaluation> {
        self.evaluations.get(finding)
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

    /// Evaluate one finding and say why.
    ///
    /// The default carries no citation; a built-in profile overrides it.
    ///
    /// # Errors
    ///
    /// As [`ComplianceRuleSet::evaluate`].
    fn explain(&self, finding: &Finding) -> Result<Evaluation, CoreError> {
        Ok(Evaluation {
            verdict: self.evaluate(finding)?,
            reference: String::new(),
            rationale: String::new(),
            basis: Basis::Interpretation,
            deadline: None,
            declaration_only: false,
            remediation: None,
        })
    }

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
        assert!(!Verdict::Transitional.fails_a_gated_run());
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

    #[test]
    #[allow(clippy::expect_used)]
    fn reference_dates_parse_strictly_and_order_by_day() {
        use super::ReferenceDate;
        let date = ReferenceDate::parse("2031-12-31").expect("a date");
        assert_eq!(date.to_string(), "2031-12-31");
        assert!(ReferenceDate::parse("2032-01-01").expect("a date") > date);
        for bad in ["2031-02-30", "2031-13-01", "31-12-2031", "2031-1-01", ""] {
            assert!(ReferenceDate::parse(bad).is_none(), "{bad}");
        }
        assert!(ReferenceDate::parse("2028-02-29").is_some());
        assert_eq!(ReferenceDate::from_days(0).to_string(), "1970-01-01");
        assert_eq!(ReferenceDate::from_days(20_800).to_string(), "2026-12-13");
    }
}
