//! Provisional rating of a finding, and identifier hygiene.
//!
//! Shared by every detector: the rating derives from the primitive alone, so it
//! does not belong to whichever detector happened to observe it.

use pqc_core::algorithm::{Algorithm, AnssiStatus, QuantumRisk};
use pqc_core::finding::{KeyStrength, RiskScore, Severity};

/// Severity and score derived from the primitive alone.
///
/// Provisional by construction: `Severity::Critical` is reserved for findings
/// whose data has a long confidentiality requirement, which a source file does
/// not state. The rule engine refines these against the applicable profile, see
/// ADR-006.
pub(crate) fn provisional_rating(
    algorithm: &Algorithm,
    strength: &KeyStrength,
) -> (Severity, RiskScore) {
    let (severity, value) = match (algorithm.risk, algorithm.status) {
        (QuantumRisk::Broken, _) => (Severity::High, broken_score(algorithm, strength)),
        (QuantumRisk::Weakened, AnssiStatus::Forbidden) => (Severity::High, 65),
        (QuantumRisk::Weakened, _) => (Severity::Medium, 40),
        (QuantumRisk::Resistant, AnssiStatus::Deprecated | AnssiStatus::Forbidden) => {
            (Severity::Medium, 35)
        }
        (QuantumRisk::Resistant, _) => (Severity::Informational, 5),
        // A protocol version carries no quantum exposure of its own (ADR-038):
        // a version the references reject is worth a look, the others are an inventory line.
        (QuantumRisk::NotApplicable, AnssiStatus::Deprecated | AnssiStatus::Forbidden) => {
            (Severity::Medium, 35)
        }
        (QuantumRisk::NotApplicable, _) => (Severity::Informational, 5),
        // `QuantumRisk` and `AnssiStatus` are non_exhaustive: a variant added
        // upstream lands here. It is rated Medium rather than dropped, so that
        // a gap shows up in the report instead of disappearing.
        _ => (Severity::Medium, 30),
    };
    (severity, RiskScore::new(value).unwrap_or(RiskScore::MAX))
}

/// Score of a primitive Shor breaks, refined by the observed modulus size.
///
/// Every size is broken by Shor, so the severity stays High; the score orders
/// the work. ANSSI-PG-083 v3.00 (2026-03-20) section 2.2.1.1
/// (RegleFactorisation.1 and .2) and section 2.2.1.2 (RegleLogDiscretGFp.1 and
/// .2): at least 2048 bits for a use ending before the end of 2030, 3072 bits
/// from 2031. A modulus under 2048 bits is therefore already broken
/// classically by the reference's standard; one of 2048 to 3071 bits expires
/// at the end of 2030. Applies to the modulus-based rows only: a curve size is
/// not comparable, and an unknown size keeps the base score.
fn broken_score(algorithm: &Algorithm, strength: &KeyStrength) -> u8 {
    const BASE: u8 = 70;
    let modulus_based = matches!(
        algorithm.id.as_str(),
        "RSA-KEY-TRANSPORT" | "RSA-SIGNATURE" | "DH" | "DSA"
    );
    let Some(bits) = strength.named_curve().map_or(strength.bits(), |_| None) else {
        return BASE;
    };
    if !modulus_based {
        return BASE;
    }
    match bits.get() {
        0..=2047 => 85,
        2048..=3071 => 75,
        _ => BASE,
    }
}

/// Replace path separators so an identifier stays on one token.
pub(crate) fn sanitise(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '/' | '\\' | ' ' | ':' => '_',
            // A finding identifier is copied into a SARIF fingerprint, a CSV
            // cell and an HTML anchor, and it is built from a path taken from
            // the scanned tree. A POSIX file name may hold an ESC byte; an
            // identifier has no use for one.
            other if other.is_control() => '_',
            other => other,
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{provisional_rating, sanitise};
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_core::finding::{KeyStrength, Severity};
    use pqc_rules::StaticRegistry;
    use std::num::NonZeroU32;

    fn bits(value: u32) -> KeyStrength {
        KeyStrength::Bits(NonZeroU32::new(value).expect("non-zero"))
    }

    #[test]
    fn the_rsa_score_follows_the_dated_modulus_thresholds() {
        // PG-083 RegleFactorisation: 2048 bits until the end of 2030, 3072
        // from 2031. Shor breaks all three; the score orders the work.
        let registry = StaticRegistry::new();
        let rsa = registry
            .get(&AlgorithmId::new("RSA-SIGNATURE"))
            .expect("known entry");
        let score = |strength: KeyStrength| provisional_rating(rsa, &strength).1.value();
        assert_eq!(score(bits(1024)), 85);
        assert_eq!(score(bits(2048)), 75);
        assert_eq!(score(bits(3072)), 70);
        assert_eq!(score(KeyStrength::Unknown), 70);
        assert_eq!(provisional_rating(rsa, &bits(1024)).0, Severity::High);
    }

    #[test]
    fn a_curve_size_does_not_move_the_score() {
        let registry = StaticRegistry::new();
        let ecdh = registry
            .get(&AlgorithmId::new("ECDH"))
            .expect("known entry");
        assert_eq!(provisional_rating(ecdh, &bits(256)).1.value(), 70);
    }

    #[test]
    fn sanitise_drops_control_characters() {
        // The identifier travels into a SARIF fingerprint and an HTML anchor.
        let taken = sanitise("na\u{1b}[2Jme.py");
        assert!(!taken.chars().any(char::is_control), "{taken:?}");
        assert_eq!(taken, "na_[2Jme.py");
    }

    #[test]
    fn a_broken_primitive_rates_high() {
        let registry = StaticRegistry::new();
        let rsa = registry
            .get(&AlgorithmId::new("RSA-KEY-TRANSPORT"))
            .expect("known entry");
        let (severity, score) = provisional_rating(rsa, &KeyStrength::Unknown);
        assert_eq!(severity, Severity::High);
        assert_eq!(score.value(), 70);
    }

    #[test]
    fn a_resistant_primitive_rates_informational() {
        let registry = StaticRegistry::new();
        let sha3 = registry
            .get(&AlgorithmId::new("SHA3-256"))
            .expect("known entry");
        let (severity, _) = provisional_rating(sha3, &KeyStrength::Unknown);
        assert_eq!(severity, Severity::Informational);
    }

    #[test]
    fn no_rating_saturates_the_scale() {
        // `RiskScore::new` returns None above the cap and `provisional_rating`
        // falls back to MAX. Reaching that fallback would mean a weighting bug
        // reading as a maximal score, so every rating must stay under it.
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            for strength in [KeyStrength::Unknown, bits(512), bits(4096)] {
                let (_, score) = provisional_rating(algorithm, &strength);
                assert!(score.value() < 100, "{} saturated the scale", algorithm.id);
            }
        }
    }

    #[test]
    fn sanitise_flattens_separators() {
        assert_eq!(sanitise("a/b c\\d:e"), "a_b_c_d_e");
    }
}
