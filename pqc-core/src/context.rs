//! Declared context: what a team states about a component in `pqc.toml` (ADR-030).
//!
//! Nothing here is observed. Every value comes from a declaration the scanned
//! team wrote, and every report that uses one says so: a verdict resolved from
//! it carries the [`crate::compliance::Basis::DeclaredContext`] basis, and a
//! Mosca risk is printed next to the three numbers it was computed from.

use crate::finding::FindingId;
use std::collections::BTreeMap;
use std::fmt;

/// Network exposure a team declares for a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Exposure {
    /// Reachable from the internet.
    Internet,
    /// Reachable from an internal network only.
    Internal,
    /// Not reachable over a network.
    None,
}

impl Exposure {
    /// Canonical lowercase name, as written in `pqc.toml` and in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Internal => "internal",
            Self::None => "none",
        }
    }

    /// Exposure named by `text`, exact spelling only.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "internet" => Some(Self::Internet),
            "internal" => Some(Self::Internal),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

impl fmt::Display for Exposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One `[[component]]` table of `pqc.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComponentContext {
    /// Name the team gave the component.
    pub name: String,
    /// Path globs, relative to the scan root, the component covers.
    pub paths: Vec<String>,
    /// Mosca x: years the data protected by this component must stay secret.
    pub confidentiality_years: Option<u32>,
    /// Mosca y: years the team estimates the migration will take.
    pub migration_years: Option<u32>,
    /// Whether the team targets post-quantum security for this component.
    pub pq_targeted: Option<bool>,
    /// Declared network exposure.
    pub exposure: Option<Exposure>,
    /// Data sensitivity class, in the team's own vocabulary.
    pub sensitivity: Option<String>,
    /// Sensitivity level the team maps its class to, for the priority matrix.
    pub sensitivity_level: Option<SensitivityLevel>,
    /// Post-quantum counterpart this component declares its classical
    /// asymmetric sites are hybridised with (ANSSI-PG-083 section 2.2).
    pub hybrid_with: Option<String>,
    /// Globs, inside the component, where the hybridisation applies. Empty
    /// means the whole component when `hybrid_with` is set.
    pub hybrid_paths: Vec<String>,
}

/// Sensitivity level used by the priority matrix (ADR-031).
///
/// A tool convention: the team's own class names are free text, so the team
/// says which of these four levels its class corresponds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SensitivityLevel {
    /// Public data.
    Public,
    /// Internal data.
    Internal,
    /// Confidential data.
    Confidential,
    /// Restricted or secret data.
    Restricted,
}

impl SensitivityLevel {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
        }
    }

    /// Level named by `text`, exact spelling only.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "public" => Some(Self::Public),
            "internal" => Some(Self::Internal),
            "confidential" => Some(Self::Confidential),
            "restricted" => Some(Self::Restricted),
            _ => None,
        }
    }
}

impl fmt::Display for SensitivityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The priority matrix, printed in the documentation and summarised in reports.
pub const PRIORITY_MATRIX: &str = "Priority matrix (pqc-scan convention, not a standard), for Mosca-exposed findings only; a finding that is not Mosca-exposed is P4. Rows: declared exposure. Columns: declared sensitivity_level. internet: public P3, internal P2, confidential P1, restricted P1, not declared P1. internal: public P4, internal P3, confidential P2, restricted P1, not declared P2. none: public P4, internal P4, confidential P3, restricted P2, not declared P3. exposure not declared: public P3, internal P3, confidential P2, restricted P1, not declared P2.";

/// Mosca z: the CRQC horizon the user chose, and where it comes from.
///
/// There is no default. A number shipped by the tool would be a forecast the
/// tool cannot cite for this user's threat model (ADR-031).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrqcHorizon {
    /// Years from the scan date until a cryptographically relevant quantum
    /// computer is assumed to exist.
    pub years: u32,
    /// Free text the user wrote to justify the number; printed in every report.
    pub source: String,
}

/// The three Mosca numbers for one finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mosca {
    /// Confidentiality lifetime, years.
    pub x: u32,
    /// Migration time, years.
    pub y: u32,
    /// CRQC horizon, years.
    pub z: u32,
}

impl Mosca {
    /// `x + y > z`: the data can still be secret when a CRQC exists.
    #[must_use]
    pub fn exposed(self) -> bool {
        u64::from(self.x) + u64::from(self.y) > u64::from(self.z)
    }

    /// `x + y - z`, in years; positive when exposed.
    #[must_use]
    pub fn margin(self) -> i64 {
        i64::from(self.x) + i64::from(self.y) - i64::from(self.z)
    }
}

/// Risk priority, a pqc-scan convention rather than a published scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Mosca-exposed and internet-facing.
    P1,
    /// Mosca-exposed, internal or exposure not declared.
    P2,
    /// Mosca-exposed, not networked.
    P3,
    /// Not Mosca-exposed.
    P4,
}

impl Priority {
    /// Priority for a Mosca result, a declared exposure and a declared
    /// sensitivity level, following [`PRIORITY_MATRIX`].
    #[must_use]
    pub fn of(mosca: Mosca, exposure: Option<Exposure>, level: Option<SensitivityLevel>) -> Self {
        if !mosca.exposed() {
            return Self::P4;
        }
        use SensitivityLevel::{Confidential, Internal as SensInternal, Public, Restricted};
        match (exposure, level) {
            (Some(Exposure::Internet), Some(Public)) => Self::P3,
            (Some(Exposure::Internet), Some(SensInternal)) => Self::P2,
            (Some(Exposure::Internet), None) => Self::P1,
            (Some(Exposure::Internet), Some(Confidential | Restricted)) => Self::P1,
            (Some(Exposure::Internal), Some(Public)) => Self::P4,
            (Some(Exposure::Internal), Some(SensInternal)) => Self::P3,
            (Some(Exposure::Internal), Some(Confidential) | None) => Self::P2,
            (Some(Exposure::Internal), Some(Restricted)) => Self::P1,
            (Some(Exposure::None), Some(Public | SensInternal)) => Self::P4,
            (Some(Exposure::None), Some(Confidential)) => Self::P3,
            (Some(Exposure::None), Some(Restricted)) => Self::P2,
            (Some(Exposure::None), None) => Self::P3,
            (None, Some(Public | SensInternal)) => Self::P3,
            (None, Some(Confidential) | None) => Self::P2,
            (None, Some(Restricted)) => Self::P1,
        }
    }

    /// Canonical name, as it appears in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::P4 => "P4",
        }
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The formula every report prints next to a Mosca result.
pub const MOSCA_FORMULA: &str = "Mosca inequality: x + y > z, with x the declared confidentiality lifetime (years), y the declared migration time (years) and z the CRQC horizon chosen by the user (years). When it holds, data protected today may still need to be secret once a cryptographically relevant quantum computer exists (harvest now, decrypt later). Computed only for primitives Shor's algorithm breaks. Priority is a pqc-scan convention, not a standard, read from the priority matrix over declared exposure and declared sensitivity_level: P1 first, P4 last; a finding that is not Mosca-exposed is P4.";

/// A loaded `pqc.toml`, and which component each finding fell under.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContextReport {
    /// File the declarations were read from, as the user designated it.
    pub file: String,
    /// Mosca z, absent when the user set none (no Mosca result is then given).
    pub horizon: Option<CrqcHorizon>,
    /// Components, in declaration order.
    pub components: Vec<ComponentContext>,
    assigned: BTreeMap<FindingId, (usize, bool, bool)>,
}

impl ContextReport {
    /// A context with no finding assigned yet.
    #[must_use]
    pub fn new(
        file: String,
        horizon: Option<CrqcHorizon>,
        components: Vec<ComponentContext>,
    ) -> Self {
        Self {
            file,
            horizon,
            components,
            assigned: BTreeMap::new(),
        }
    }

    /// Record that `finding` falls under component `index`; `shor` says whether
    /// its primitive is one Shor's algorithm breaks.
    pub fn assign(&mut self, finding: FindingId, index: usize, shor: bool, hybrid: bool) {
        if index < self.components.len() {
            self.assigned.insert(finding, (index, shor, hybrid));
        }
    }

    /// Whether the finding falls under a path its component declares hybrid.
    #[must_use]
    pub fn hybrid_declared(&self, finding: &FindingId) -> bool {
        self.assigned
            .get(finding)
            .is_some_and(|(_, _, hybrid)| *hybrid)
    }

    /// Post-quantum counterpart declared for the finding, when it is declared
    /// hybrid and the counterpart suits its primitive (same kind: a key
    /// exchange counterpart for a key exchange, a signature one for a
    /// signature). `counterpart_kind` and `site_kind` are compared by the caller.
    #[must_use]
    pub fn hybrid_with(&self, finding: &FindingId) -> Option<&str> {
        if !self.hybrid_declared(finding) {
            return None;
        }
        self.component(finding)?.hybrid_with.as_deref()
    }

    /// Component a finding falls under.
    #[must_use]
    pub fn component(&self, finding: &FindingId) -> Option<&ComponentContext> {
        let (index, _, _) = self.assigned.get(finding)?;
        self.components.get(*index)
    }

    /// Mosca numbers, when x, y and z are all declared and the primitive is
    /// one Shor breaks.
    #[must_use]
    pub fn mosca(&self, finding: &FindingId) -> Option<Mosca> {
        let (index, shor, _) = self.assigned.get(finding)?;
        if !shor {
            return None;
        }
        let component = self.components.get(*index)?;
        Some(Mosca {
            x: component.confidentiality_years?,
            y: component.migration_years?,
            z: self.horizon.as_ref()?.years,
        })
    }

    /// Priority derived from [`ContextReport::mosca`] and the declared exposure.
    #[must_use]
    pub fn priority(&self, finding: &FindingId) -> Option<Priority> {
        let mosca = self.mosca(finding)?;
        let component = self.component(finding)?;
        Some(Priority::of(
            mosca,
            component.exposure,
            component.sensitivity_level,
        ))
    }

    /// Number of findings that fell under a component.
    #[must_use]
    pub fn assigned_count(&self) -> usize {
        self.assigned.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{ComponentContext, ContextReport, CrqcHorizon, Exposure, Mosca, Priority};
    use crate::finding::FindingId;

    #[test]
    fn mosca_holds_strictly() {
        assert!(!Mosca { x: 5, y: 5, z: 10 }.exposed());
        assert!(Mosca { x: 6, y: 5, z: 10 }.exposed());
        assert_eq!(Mosca { x: 6, y: 5, z: 10 }.margin(), 1);
    }

    #[test]
    fn priority_follows_the_matrix() {
        use super::SensitivityLevel::{Confidential, Internal as SensInternal, Public, Restricted};
        let exposed = Mosca { x: 10, y: 3, z: 12 };
        let table = [
            (Some(Exposure::Internet), Some(Public), Priority::P3),
            (Some(Exposure::Internet), Some(SensInternal), Priority::P2),
            (Some(Exposure::Internet), Some(Confidential), Priority::P1),
            (Some(Exposure::Internet), Some(Restricted), Priority::P1),
            (Some(Exposure::Internet), None, Priority::P1),
            (Some(Exposure::Internal), Some(Public), Priority::P4),
            (Some(Exposure::Internal), Some(SensInternal), Priority::P3),
            (Some(Exposure::Internal), Some(Confidential), Priority::P2),
            (Some(Exposure::Internal), Some(Restricted), Priority::P1),
            (Some(Exposure::Internal), None, Priority::P2),
            (Some(Exposure::None), Some(Public), Priority::P4),
            (Some(Exposure::None), Some(SensInternal), Priority::P4),
            (Some(Exposure::None), Some(Confidential), Priority::P3),
            (Some(Exposure::None), Some(Restricted), Priority::P2),
            // Undeclared level: same as the exposure-only scale.
            (Some(Exposure::None), None, Priority::P3),
            (None, Some(Public), Priority::P3),
            (None, Some(SensInternal), Priority::P3),
            (None, Some(Confidential), Priority::P2),
            (None, Some(Restricted), Priority::P1),
            (None, None, Priority::P2),
        ];
        for (exposure, level, expected) in table {
            assert_eq!(
                Priority::of(exposed, exposure, level),
                expected,
                "{exposure:?} {level:?}"
            );
        }
        let safe = Mosca { x: 1, y: 1, z: 12 };
        assert_eq!(
            Priority::of(safe, Some(Exposure::Internet), Some(Restricted)),
            Priority::P4
        );
    }

    #[test]
    fn no_horizon_means_no_mosca() {
        let component = ComponentContext {
            name: "api".to_owned(),
            confidentiality_years: Some(10),
            migration_years: Some(3),
            ..ComponentContext::default()
        };
        let mut without = ContextReport::new("pqc.toml".to_owned(), None, vec![component.clone()]);
        without.assign(FindingId::new("a"), 0, true, false);
        assert_eq!(without.mosca(&FindingId::new("a")), None);

        let horizon = CrqcHorizon {
            years: 12,
            source: "test".to_owned(),
        };
        let mut with = ContextReport::new("pqc.toml".to_owned(), Some(horizon), vec![component]);
        with.assign(FindingId::new("a"), 0, true, false);
        with.assign(FindingId::new("b"), 0, false, false);
        assert_eq!(with.priority(&FindingId::new("a")), Some(Priority::P2));
        assert_eq!(with.mosca(&FindingId::new("b")), None);
    }
}
