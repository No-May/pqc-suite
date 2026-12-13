//! Scoring rules applied to findings.

use crate::algorithm::{Algorithm, AnssiStatus, Primitive};
use crate::error::CoreError;
use crate::finding::{Finding, RiskScore, Severity};
use std::fmt;

/// Identifier of a scoring rule, carried into SARIF output as the rule id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(String);

impl RuleId {
    /// Wrap a rule identifier.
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

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Condition a rule matches on.
///
/// Rules match on registry metadata, never on the raw identifier. A rule that
/// says "any signature primitive at or below Deprecated" keeps working when a
/// new algorithm is added to `pqc-rules`; one that lists spellings does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCondition {
    /// Primitive family the rule applies to, or all families when absent.
    pub primitive: Option<Primitive>,
    /// Worst acceptable status. Anything ranked below it matches.
    pub worst_acceptable_status: AnssiStatus,
}

impl RuleCondition {
    /// Whether `algorithm` matches this condition.
    #[must_use]
    pub fn matches(&self, algorithm: &Algorithm) -> bool {
        if let Some(primitive) = self.primitive {
            if primitive != algorithm.primitive {
                return false;
            }
        }
        algorithm.status > self.worst_acceptable_status
    }
}

/// One scoring rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Identifier, unique within a rule set.
    pub id: RuleId,
    /// What the rule matches on.
    pub condition: RuleCondition,
    /// Severity assigned to matching findings.
    pub severity: Severity,
    /// Score assigned to matching findings.
    pub score: RiskScore,
    /// Clause or publication this rule enforces.
    pub reference: String,
}

/// Applies a rule set to findings.
///
/// To be implemented by `pqc-rules`; no implementation exists yet, and
/// `pqc-scan::rating` carries the provisional scoring in the meantime. The
/// engine is intentionally read-only with
/// respect to findings: it returns a decision, the caller decides what to do
/// with it. That keeps the scoring path testable without constructing a full
/// [`Finding`] graph.
pub trait RuleEngine {
    /// Rules in evaluation order. First match wins.
    fn rules(&self) -> &[Rule];

    /// Rule that applies to `algorithm`, if any.
    fn first_match(&self, algorithm: &Algorithm) -> Option<&Rule>;

    /// Score and severity for a finding.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnknownAlgorithm`] when the finding names a
    /// primitive absent from the registry backing this engine.
    fn evaluate(&self, finding: &Finding) -> Result<(Severity, RiskScore), CoreError>;
}

#[cfg(test)]
mod tests {
    use super::RuleCondition;
    use crate::algorithm::{Algorithm, AlgorithmId, AnssiStatus, Primitive, QuantumRisk};

    fn algorithm(primitive: Primitive, status: AnssiStatus) -> Algorithm {
        Algorithm {
            id: AlgorithmId::new("SAMPLE"),
            primitive,
            risk: QuantumRisk::Broken,
            status,
            replacement: None,
            oid: None,
        }
    }

    #[test]
    fn matches_a_status_worse_than_the_threshold() {
        let condition = RuleCondition {
            primitive: None,
            worst_acceptable_status: AnssiStatus::Compliant,
        };
        assert!(condition.matches(&algorithm(Primitive::Signature, AnssiStatus::Forbidden)));
    }

    #[test]
    fn ignores_a_status_at_the_threshold() {
        let condition = RuleCondition {
            primitive: None,
            worst_acceptable_status: AnssiStatus::Compliant,
        };
        assert!(!condition.matches(&algorithm(Primitive::Signature, AnssiStatus::Compliant)));
    }

    #[test]
    fn primitive_filter_narrows_the_match() {
        let condition = RuleCondition {
            primitive: Some(Primitive::Signature),
            worst_acceptable_status: AnssiStatus::Compliant,
        };
        assert!(!condition.matches(&algorithm(Primitive::Hash, AnssiStatus::Forbidden)));
        assert!(condition.matches(&algorithm(Primitive::Signature, AnssiStatus::Forbidden)));
    }
}
