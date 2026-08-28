//! Provisional rating of a finding, and identifier hygiene.
//!
//! Shared by every detector: the rating derives from the primitive alone, so it
//! does not belong to whichever detector happened to observe it.

use pqc_core::algorithm::{Algorithm, AnssiStatus, QuantumRisk};
use pqc_core::finding::{RiskScore, Severity};

/// Severity and score derived from the primitive alone.
///
/// Provisional by construction: `Severity::Critical` is reserved for findings
/// whose data has a long confidentiality requirement, which a source file does
/// not state. The rule engine refines these against the applicable profile, see
/// ADR-006.
pub(crate) fn provisional_rating(algorithm: &Algorithm) -> (Severity, RiskScore) {
    let (severity, value) = match (algorithm.risk, algorithm.status) {
        (QuantumRisk::Broken, _) => (Severity::High, 70),
        (QuantumRisk::Weakened, AnssiStatus::Forbidden) => (Severity::High, 65),
        (QuantumRisk::Weakened, _) => (Severity::Medium, 40),
        (QuantumRisk::Resistant, AnssiStatus::Deprecated | AnssiStatus::Forbidden) => {
            (Severity::Medium, 35)
        }
        (QuantumRisk::Resistant, _) => (Severity::Informational, 5),
        // `QuantumRisk` et `AnssiStatus` sont non_exhaustive : une variante
        // ajoutee en amont arrive ici. On note Medium plutot que d'ignorer le
        // constat, pour qu'une lacune se voie dans le rapport au lieu de
        // disparaitre.
        _ => (Severity::Medium, 30),
    };
    (severity, RiskScore::new(value).unwrap_or(RiskScore::MAX))
}

/// Replace path separators so an identifier stays on one token.
pub(crate) fn sanitise(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '/' | '\\' | ' ' | ':' => '_',
            other => other,
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{provisional_rating, sanitise};
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_core::finding::Severity;
    use pqc_rules::StaticRegistry;

    #[test]
    fn a_broken_primitive_rates_high() {
        let registry = StaticRegistry::new();
        let rsa = registry
            .get(&AlgorithmId::new("RSA-KEY-TRANSPORT"))
            .expect("known entry");
        let (severity, score) = provisional_rating(rsa);
        assert_eq!(severity, Severity::High);
        assert_eq!(score.value(), 70);
    }

    #[test]
    fn a_resistant_primitive_rates_informational() {
        let registry = StaticRegistry::new();
        let sha3 = registry
            .get(&AlgorithmId::new("SHA3-256"))
            .expect("known entry");
        let (severity, _) = provisional_rating(sha3);
        assert_eq!(severity, Severity::Informational);
    }

    #[test]
    fn no_rating_saturates_the_scale() {
        // `RiskScore::new` returns None above the cap and `provisional_rating`
        // falls back to MAX. Reaching that fallback would mean a weighting bug
        // reading as a maximal score, so every rating must stay under it.
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            let (_, score) = provisional_rating(algorithm);
            assert!(score.value() < 100, "{} saturated the scale", algorithm.id);
        }
    }

    #[test]
    fn sanitise_flattens_separators() {
        assert_eq!(sanitise("a/b c\\d:e"), "a_b_c_d_e");
    }
}
