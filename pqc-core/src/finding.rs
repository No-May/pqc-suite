//! What a detector produces: one located, scored observation.

use crate::algorithm::{AlgorithmId, MigrationTarget};
use crate::detector::DetectorKind;
use std::fmt::{self, Write as _};
use std::num::NonZeroU32;
use std::path::PathBuf;

/// Upper bound of a [`RiskScore`], matching the CVSS base score scale times ten
/// so that both can be compared without a floating point conversion.
pub const RISK_SCORE_MAX: u8 = 100;

/// Where a finding was observed.
///
/// `line` and `column` are absent for detectors that have no notion of them:
/// a certificate on disk, a dependency in a lockfile, a key material blob found
/// in process memory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Location {
    /// File the observation comes from.
    pub path: PathBuf,
    /// One-based line number.
    pub line: Option<NonZeroU32>,
    /// One-based column number.
    pub column: Option<NonZeroU32>,
}

impl fmt::Display for Location {
    /// Renders the path with control characters replaced by U+FFFD.
    ///
    /// A POSIX file name can carry an ESC byte, and the default report goes to
    /// a terminal that acts on the sequence that follows it. The scanner is
    /// pointed at trees the operator did not write, so the name of a file is
    /// untrusted input exactly like its content.
    ///
    /// The substitution is in `Display` rather than in each writer: every
    /// format renders a location through it, so no output can be added that
    /// forgets the guard. `path` itself is left intact - it is what opens the
    /// file.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for character in self.path.display().to_string().chars() {
            if character.is_control() {
                f.write_char('\u{fffd}')?;
            } else {
                f.write_char(character)?;
            }
        }
        match (self.line, self.column) {
            (Some(line), Some(column)) => write!(f, ":{line}:{column}"),
            (Some(line), None) => write!(f, ":{line}"),
            _ => Ok(()),
        }
    }
}

/// Operational urgency of a finding.
///
/// Distinct from [`RiskScore`]: severity is a coarse bucket meant for humans
/// triaging a report, the score is what sorts findings inside a bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Quantum-broken primitive protecting data with a long confidentiality
    /// requirement. Harvest-now-decrypt-later applies today.
    Critical,
    /// Quantum-broken primitive on short-lived data, or a forbidden primitive.
    High,
    /// Weakened primitive, or a deprecated one still inside its transition
    /// window.
    Medium,
    /// Compliant primitive whose parameters sit at the low end of the guidance.
    Low,
    /// Recorded for inventory completeness, no action expected.
    Informational,
}

impl Severity {
    /// Every bucket, from the most urgent to the least.
    ///
    /// Used by the command line to validate `--min-severity` and to print the
    /// accepted values, so the two can never drift apart.
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Informational,
    ];

    /// Canonical lowercase name, as it appears in reports and on the command
    /// line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Informational => "informational",
        }
    }

    /// Parse a canonical name, case-insensitively.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|severity| severity.as_str().eq_ignore_ascii_case(value))
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalised risk score, from 0 to [`RISK_SCORE_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RiskScore(u8);

impl RiskScore {
    /// Lowest possible score.
    pub const MIN: Self = Self(0);
    /// Highest possible score.
    pub const MAX: Self = Self(RISK_SCORE_MAX);

    /// Build a score, rejecting values above [`RISK_SCORE_MAX`].
    ///
    /// Returns `None` rather than clamping: a rule producing 140 has a bug in
    /// its weighting, and silently turning that into 100 hides it.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value > RISK_SCORE_MAX {
            return None;
        }
        Some(Self(value))
    }

    /// Underlying value.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl fmt::Display for RiskScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Suggested fix attached to a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remediation {
    /// What to migrate to, and in which form.
    ///
    /// Carries the hybridation when the reference requires one, so a report can
    /// never say « migrate to ML-KEM-768 » where the applicable guide says that
    /// ML-KEM alone does not satisfy it.
    pub target: MigrationTarget,
    /// Command the user can run to apply or preview the change, when the
    /// migration is automatable.
    pub command: Option<String>,
    /// Constraint the user must resolve first, such as an interoperability
    /// requirement with a peer that does not support the target yet.
    pub caveat: Option<String>,
}

/// Parameter size actually observed at a site.
///
/// Deliberately not part of [`AlgorithmId`]. The registry is parameterless
/// where the parameter does not change the post-quantum verdict - Shor breaks
/// RSA-2048 and RSA-4096 alike, so both resolve to the same row. The size is
/// still what a dated classical rule turns on, so it is carried beside the
/// identifier rather than folded into it.
///
/// `Unknown` is the honest default and stays the common case: most call sites
/// name no size, and a detector that guessed one would be inventing the input
/// a compliance rule is about to consume.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum KeyStrength {
    /// The artefact does not state it, or no detector can read it here.
    #[default]
    Unknown,
    /// Modulus or group size in bits, as stated by the artefact.
    Bits(NonZeroU32),
    /// Named elliptic curve, with the size of its field.
    ///
    /// Both halves are kept: the name is what an operator recognises in a
    /// configuration, the size is what a rule compares.
    NamedCurve {
        /// Curve name, in the spelling the standards use (`P-256`).
        name: String,
        /// Size of the field, in bits.
        bits: NonZeroU32,
    },
}

impl KeyStrength {
    /// Size in bits, whichever form the observation took.
    #[must_use]
    pub const fn bits(&self) -> Option<NonZeroU32> {
        match self {
            Self::Unknown => None,
            Self::Bits(bits) | Self::NamedCurve { bits, .. } => Some(*bits),
        }
    }

    /// Curve name, when the observation took that form.
    ///
    /// Exists so that a reporter splitting the observation across two columns
    /// does not have to match on the enum. `KeyStrength` is `non_exhaustive`,
    /// so a match outside this crate needs a wildcard arm, and a wildcard arm
    /// is where a new variant goes missing without a compiler error.
    #[must_use]
    pub fn named_curve(&self) -> Option<&str> {
        match self {
            Self::NamedCurve { name, .. } => Some(name),
            _ => None,
        }
    }

    /// Whether anything was observed.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

impl fmt::Display for KeyStrength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("unknown"),
            Self::Bits(bits) => write!(f, "{bits} bits"),
            Self::NamedCurve { name, bits } => write!(f, "{name} ({bits} bits)"),
        }
    }
}

/// Stable identifier of a finding across runs.
///
/// Derived by the detector from the location and the observed primitive, never
/// from a counter: a report compared to the previous one must be able to tell
/// "still present" from "new", even when the file gained lines in between.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FindingId(String);

impl FindingId {
    /// Wrap an already computed identifier.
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

impl fmt::Display for FindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One cryptographic observation, located and scored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Identifier stable across runs.
    pub id: FindingId,
    /// Detector that produced this finding.
    pub detector: DetectorKind,
    /// Primitive that was observed.
    pub algorithm: AlgorithmId,
    /// Parameter size observed at the site, when the artefact states one.
    pub strength: KeyStrength,
    /// Other registry rows the same observation may denote.
    ///
    /// Filled when the artefact names a key but not what it is used for: an RSA
    /// key is a signature key or a key-transport key, and the file does not
    /// say. A profile then evaluates every candidate and states a verdict only
    /// when they agree (ADR-037). Empty when the artefact is unambiguous.
    pub alternatives: Vec<AlgorithmId>,
    /// An assumption the observation rests on, in words, when the artefact does
    /// not state a value the row needs and a documented default was applied.
    ///
    /// Its presence forces the verdict basis to `interpretation` and the text is
    /// appended to the rationale (ADR-037).
    pub assumption: Option<String>,
    /// Where it was observed.
    pub location: Location,
    /// Triage bucket.
    pub severity: Severity,
    /// Score used to order findings inside a bucket.
    pub score: RiskScore,
    /// Source excerpt supporting the finding.
    ///
    /// Always `None` under `--anonymize`. Reports carry the user's own code, so
    /// this field is the one that decides whether a report can be shared with a
    /// third party.
    pub evidence: Option<String>,
    /// Suggested fix, absent when no automated path exists.
    pub remediation: Option<Remediation>,
}

#[cfg(test)]
mod tests {
    use super::{KeyStrength, Location, RiskScore, Severity, RISK_SCORE_MAX};
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    fn line(n: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(n)
    }

    #[test]
    fn a_curve_name_is_readable_without_matching_the_enum() {
        // The accessor exists so that a reporter splitting the observation
        // across two columns needs no wildcard arm. If it ever stopped
        // answering, those columns would silently empty.
        // The bit count is irrelevant here, so the test uses the one value
        // that needs no fallible constructor: pqc-core's tests carry no
        // `expect_used` waiver, and adding one for a fixture would be a poor
        // trade.
        let curve = KeyStrength::NamedCurve {
            name: "P-256".to_owned(),
            bits: NonZeroU32::MIN,
        };
        assert_eq!(curve.named_curve(), Some("P-256"));
        assert_eq!(curve.bits(), Some(NonZeroU32::MIN));

        assert_eq!(KeyStrength::Bits(NonZeroU32::MIN).named_curve(), None);
        assert_eq!(KeyStrength::Unknown.named_curve(), None);
    }

    #[test]
    fn severity_names_round_trip() {
        for severity in Severity::ALL {
            assert_eq!(Severity::parse(severity.as_str()), Some(severity));
        }
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse("urgent"), None);
    }

    #[test]
    fn score_rejects_out_of_range() {
        assert!(RiskScore::new(RISK_SCORE_MAX).is_some());
        assert!(RiskScore::new(RISK_SCORE_MAX + 1).is_none());
    }

    #[test]
    fn severity_orders_critical_first() {
        let mut buckets = [Severity::Low, Severity::Critical, Severity::Medium];
        buckets.sort_unstable();
        assert_eq!(buckets.first(), Some(&Severity::Critical));
    }

    #[test]
    fn a_control_character_in_a_path_does_not_reach_the_terminal() {
        // A POSIX file name can carry an ESC byte, and the text report is read
        // in a terminal that acts on what follows it.
        let location = Location {
            path: PathBuf::from("na\u{1b}[2Jme.py"),
            line: NonZeroU32::new(4),
            column: None,
        };
        let rendered = location.to_string();
        assert!(!rendered.chars().any(char::is_control), "{rendered:?}");
        assert!(rendered.ends_with(":4"), "{rendered:?}");
    }

    #[test]
    fn location_renders_available_coordinates_only() {
        let path = PathBuf::from("src/auth.rs");

        let full = Location {
            path: path.clone(),
            line: line(42),
            column: line(9),
        };
        assert_eq!(full.to_string(), "src/auth.rs:42:9");

        let line_only = Location {
            path: path.clone(),
            line: line(42),
            column: None,
        };
        assert_eq!(line_only.to_string(), "src/auth.rs:42");

        let bare = Location {
            path,
            line: None,
            column: None,
        };
        assert_eq!(bare.to_string(), "src/auth.rs");
    }
}
