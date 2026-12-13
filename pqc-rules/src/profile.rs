//! Compliance profiles: what each reference frame says about each primitive.
//!
//! A profile is knowledge, not a report. It lives here, next to the algorithm
//! table, for the same reason that table does: it decides whether a system is
//! declared compliant, so it belongs in the artefact that was audited. ADR-016
//! records the arbitration, including why it is not in `pqc-compliance`.
//!
//! # What a row asserts
//!
//! A row says what one publication says about one primitive, and cites the
//! clause. Nothing is derived from the algorithm table: the two are independent
//! statements about the same primitive, and the day they disagree, the
//! disagreement is a finding about our own knowledge base rather than something
//! a silent `impl From` should paper over.
//!
//! # Why the two profiles must differ
//!
//! `anssi-2026` and `nist-fips-203` are not two spellings of one truth.
//! ANSSI-PG-083 v3.00 sections 2.2.2 and 2.2.3 state that ML-KEM and ML-DSA do
//! not satisfy RegleSecuAsym on their own, whatever the parameter set: under
//! the French frame a bare ML-KEM-768 deployment is non compliant. FIPS 203
//! standardises exactly that deployment and asks for no classical companion.
//! A test asserts the two profiles disagree on at least one primitive, so that
//! `--profile` can never quietly become an etiquette again.

use crate::registry::normalise;
use crate::StaticRegistry;
use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
use pqc_core::compliance::{ComplianceProfile, ComplianceRuleSet, Requirement, Verdict};
use pqc_core::error::CoreError;
use pqc_core::finding::Finding;
use std::sync::OnceLock;

/// One row of a profile, as compile-time data.
struct Row {
    /// Identifier as it appears in the algorithm table.
    id: &'static str,
    /// What the profile says about it.
    verdict: Verdict,
    /// Clause the verdict is drawn from.
    reference: &'static str,
}

/// ANSSI post-quantum migration guidance.
///
/// The rows here do not turn on a size. RegleFactorisation sets a minimum RSA
/// modulus, but ReglePQSecuAsym rules out the primitive whatever that modulus
/// is: no size rescues something Shor breaks, so the verdict is reached without
/// the input the NIST frame is still waiting for.
static ANSSI_2026: &[Row] = &[
    // Broken by Shor. No size rescues them, so the verdict depends on no
    // missing input, unlike the RegleFactorisation thresholds.
    Row {
        id: "RSA-KEY-TRANSPORT",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym) ; section 2.2.1.1",
    },
    Row {
        id: "RSA-SIGNATURE",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym) ; section 2.2.1.1",
    },
    Row {
        id: "ECDSA",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym) ; section 2.2.1.2",
    },
    Row {
        id: "ECDH",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym) ; section 2.2.1.2",
    },
    // EdDSA rests on the elliptic curve discrete logarithm, like ECDSA:
    // ReglePQSecuAsym does not distinguish between the schemes, it rules out
    // the family. No size and no date rescue what Shor breaks.
    Row {
        id: "ED25519",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym) ; section 2.2.1.2",
    },
    Row {
        id: "ED448",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym) ; section 2.2.1.2",
    },
    Row {
        id: "DH",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym) ; section 2.2.1.2",
    },
    Row {
        id: "DSA",
        verdict: Verdict::NonCompliant,
        reference: "FIPS 186-5 (2023-02-03), section 4",
    },
    // The point where the two profiles diverge. Sections 2.2.2 and 2.2.3: the
    // post-quantum mechanism alone does not satisfy RegleSecuAsym.
    Row {
        id: "ML-KEM-768",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.2 (RegleSecuAsym)",
    },
    Row {
        id: "ML-DSA-65",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3 (RegleSecuAsym)",
    },
    Row {
        id: "SLH-DSA",
        verdict: Verdict::Compliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3",
    },
    // Symmetric. RegleTailleCleSym sets the mandatory floor,
    // RecoPQTailleCleSym advises 192 bits: AES-128 violates nothing and misses
    // the recommendation. The two verdicts differ because the two clauses
    // differ.
    Row {
        id: "AES-128-GCM",
        verdict: Verdict::RecommendationNotMet,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RecoPQTailleCleSym)",
    },
    Row {
        id: "AES-256-GCM",
        verdict: Verdict::Compliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RecoPQTailleCleSym)",
    },
    // Digests, section 2.1.4 (not 2.1.3, which covers MACs). RegleHachage.1
    // sets a 256-bit floor, which SHA-1 misses. RecoPQHachage advises digests
    // of at least 384 bits when post-quantum security is sought, and the
    // section names SHA2-256 and SHA3-256 as not meeting it: the same
    // rule/recommendation split as AES-128, hence the same verdict.
    Row {
        id: "SHA-1",
        verdict: Verdict::NonCompliant,
        reference:
            "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage.1, RegleHachage.2)",
    },
    Row {
        id: "SHA-256",
        verdict: Verdict::RecommendationNotMet,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RecoPQHachage)",
    },
    Row {
        id: "SHA-384",
        verdict: Verdict::Compliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RecoPQHachage)",
    },
    Row {
        id: "SHA-512",
        verdict: Verdict::Compliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RecoPQHachage)",
    },
    Row {
        id: "SHA3-256",
        verdict: Verdict::RecommendationNotMet,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RecoPQHachage)",
    },
    Row {
        id: "MD5",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage.1)",
    },
    Row {
        id: "DES",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RegleTailleCleSym)",
    },
    Row {
        id: "3DES",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.1.1 (RegleTailleCleSym) et 2.1.2.1 (RegleTailleBlocSym)",
    },
    Row {
        id: "RC4",
        verdict: Verdict::NonCompliant,
        reference: "RFC 7465 (2015-02); not named by ANSSI-PG-083 v3.00 (2026-03-20)",
    },
    Row {
        id: "ML-KEM-512",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.2 (RegleSecuAsym)",
    },
    Row {
        id: "ML-KEM-1024",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.2 (RegleSecuAsym)",
    },
    Row {
        id: "ML-DSA-44",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3 (RegleSecuAsym)",
    },
    Row {
        id: "ML-DSA-87",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3 (RegleSecuAsym)",
    },
    Row {
        id: "FRODOKEM",
        verdict: Verdict::NonCompliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.2 (RegleSecuAsym, unless hybridised)",
    },
    Row {
        id: "FN-DSA",
        verdict: Verdict::NotApplicable,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
    },
    Row {
        id: "HQC",
        verdict: Verdict::NotApplicable,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
    },
    Row {
        id: "CLASSIC-MCELIECE",
        verdict: Verdict::NotApplicable,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
    },
    Row {
        id: "LMS",
        verdict: Verdict::NotApplicable,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
    },
    Row {
        id: "XMSS",
        verdict: Verdict::NotApplicable,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
    },
    Row {
        id: "X25519MLKEM768",
        verdict: Verdict::Compliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (hybridation) et section 2.2.2",
    },
    Row {
        id: "SECP256R1MLKEM768",
        verdict: Verdict::Compliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (hybridation) et section 2.2.2",
    },
    Row {
        id: "SECP384R1MLKEM1024",
        verdict: Verdict::Compliant,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (hybridation) et section 2.2.2",
    },
];

/// NIST post-quantum standards, without the ANSSI overlay.
///
/// FIPS 203, 204 and 205 standardise the post-quantum mechanisms as deployable
/// on their own. NIST discusses hybridation as permitted, not as required, so
/// this profile clears what `anssi-2026` refuses.
static NIST_FIPS_203: &[Row] = &[
    Row {
        id: "RSA-KEY-TRANSPORT",
        verdict: Verdict::Undetermined,
        reference: "NIST SP 800-131A Rev. 3 ipd (2024-11): the verdict turns on the modulus size and on the intended lifetime; no dated threshold is modelled yet",
    },
    Row {
        id: "RSA-SIGNATURE",
        verdict: Verdict::Undetermined,
        reference: "NIST SP 800-131A Rev. 3 ipd (2024-11): the verdict turns on the modulus size and on the intended lifetime; no dated threshold is modelled yet",
    },
    Row {
        id: "ECDSA",
        verdict: Verdict::Undetermined,
        reference: "NIST SP 800-131A Rev. 3 ipd (2024-11): the verdict turns on the named curve and on the intended lifetime; no dated threshold is modelled yet",
    },
    Row {
        id: "ECDH",
        verdict: Verdict::Undetermined,
        reference: "NIST SP 800-131A Rev. 3 ipd (2024-11): the verdict turns on the named curve and on the intended lifetime; no dated threshold is modelled yet",
    },
    // FIPS 186-5 approved EdDSA, unlike DSA which it withdraws. The NIST frame
    // therefore does not condemn Ed25519 today, and the only open point is the
    // intended lifetime - the same missing input as for ECDSA.
    Row {
        id: "ED25519",
        verdict: Verdict::Undetermined,
        reference: "FIPS 186-5 (2023-02-03) approves EdDSA; the verdict turns on the intended lifetime, and no dated threshold is modelled yet",
    },
    Row {
        id: "ED448",
        verdict: Verdict::Undetermined,
        reference: "FIPS 186-5 (2023-02-03) approves EdDSA; the verdict turns on the intended lifetime, and no dated threshold is modelled yet",
    },
    Row {
        id: "DH",
        verdict: Verdict::Undetermined,
        reference: "NIST SP 800-131A Rev. 3 ipd (2024-11): the verdict turns on the group size and on the intended lifetime; no dated threshold is modelled yet",
    },
    Row {
        id: "DSA",
        verdict: Verdict::NonCompliant,
        reference: "FIPS 186-5 (2023-02-03), section 4",
    },
    Row {
        id: "ML-KEM-768",
        verdict: Verdict::Compliant,
        reference: "FIPS 203 (2024-08-13)",
    },
    Row {
        id: "ML-DSA-65",
        verdict: Verdict::Compliant,
        reference: "FIPS 204 (2024-08-13)",
    },
    Row {
        id: "SLH-DSA",
        verdict: Verdict::Compliant,
        reference: "FIPS 205 (2024-08-13)",
    },
    Row {
        id: "AES-128-GCM",
        verdict: Verdict::Compliant,
        reference: "FIPS 197 (2023-05-09, updated edition); NIST IR 8547 (2026-10), section 4.1.3, table 6",
    },
    Row {
        id: "AES-256-GCM",
        verdict: Verdict::Compliant,
        reference: "FIPS 197 (2023-05-09, updated edition); NIST IR 8547 (2026-10), section 4.1.3, table 6",
    },
    Row {
        id: "SHA-1",
        verdict: Verdict::NonCompliant,
        reference: "NIST IR 8547 (2026-10), section 4.1.3, table 8 and note 4",
    },
    Row {
        id: "SHA-256",
        verdict: Verdict::Compliant,
        reference: "NIST IR 8547 (2026-10), section 4.1.3, table 8",
    },
    Row {
        id: "SHA-384",
        verdict: Verdict::Compliant,
        reference: "NIST IR 8547 (2026-10), section 4.1.3, table 8",
    },
    Row {
        id: "SHA-512",
        verdict: Verdict::Compliant,
        reference: "NIST IR 8547 (2026-10), section 4.1.3, table 8",
    },
    Row {
        id: "SHA3-256",
        verdict: Verdict::Compliant,
        reference: "FIPS 202 (2015-08-04)",
    },
    Row {
        id: "MD5",
        verdict: Verdict::NonCompliant,
        reference: "FIPS 180-4 (2015-08): MD5 is not an approved hash function",
    },
    Row {
        id: "DES",
        verdict: Verdict::NonCompliant,
        reference: "FIPS 46-3 withdrawn (2005-05-19)",
    },
    Row {
        id: "3DES",
        verdict: Verdict::NonCompliant,
        reference: "NIST SP 800-131A Rev. 2 (2019-03): TDEA encryption disallowed after 2023",
    },
    Row {
        id: "RC4",
        verdict: Verdict::NonCompliant,
        reference: "RFC 7465 (2015-02); RC4 was never NIST-approved",
    },
    Row {
        id: "ML-KEM-512",
        verdict: Verdict::Compliant,
        reference: "FIPS 203 (2024-08-13)",
    },
    Row {
        id: "ML-KEM-1024",
        verdict: Verdict::Compliant,
        reference: "FIPS 203 (2024-08-13)",
    },
    Row {
        id: "ML-DSA-44",
        verdict: Verdict::Compliant,
        reference: "FIPS 204 (2024-08-13)",
    },
    Row {
        id: "ML-DSA-87",
        verdict: Verdict::Compliant,
        reference: "FIPS 204 (2024-08-13)",
    },
    Row {
        id: "FRODOKEM",
        verdict: Verdict::NonCompliant,
        reference: "NIST IR 8547 (2026-10), section 4.1.2: ML-KEM is the only approved post-quantum key-establishment scheme",
    },
    Row {
        id: "CLASSIC-MCELIECE",
        verdict: Verdict::NonCompliant,
        reference: "NIST IR 8547 (2026-10), section 4.1.2: ML-KEM is the only approved post-quantum key-establishment scheme",
    },
    Row {
        id: "FN-DSA",
        verdict: Verdict::NotApplicable,
        reference: "FIPS 206 in development, not published (NIST PQC project page, consulted 2026-12-13)",
    },
    Row {
        id: "HQC",
        verdict: Verdict::NotApplicable,
        reference: "Selected 2025-03-11 (NIST IR 8545, 2025-03); approved only after publication, NIST IR 8547 (2026-10) section 4.1.2",
    },
    Row {
        id: "LMS",
        verdict: Verdict::Compliant,
        reference: "NIST SP 800-208 (2020-10)",
    },
    Row {
        id: "XMSS",
        verdict: Verdict::Compliant,
        reference: "NIST SP 800-208 (2020-10)",
    },
    Row {
        id: "X25519MLKEM768",
        verdict: Verdict::Compliant,
        reference: "NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2 ; RFC 10024 (2026-08)",
    },
    Row {
        id: "SECP256R1MLKEM768",
        verdict: Verdict::Compliant,
        reference: "NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2 ; RFC 10024 (2026-08)",
    },
    Row {
        id: "SECP384R1MLKEM1024",
        verdict: Verdict::Compliant,
        reference: "NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2 ; RFC 10024 (2026-08)",
    },
];

/// Smallest modulus that reaches 112 bits of classical security, for RSA and
/// finite-field Diffie-Hellman: NIST SP 800-57 Part 1 Rev. 5 (2020-05),
/// table 2.
const NIST_MIN_MODULUS_BITS: u32 = 2048;

/// Settle an `undetermined` row when the finding carries the missing input.
///
/// Only one case is modelled, and only for the NIST frame: NIST IR 8547
/// (2026-10) tables 2 and 4 list the quantum-vulnerable schemes with
/// « >= 112 bits of classical security strength » as the only parameters
/// still approved. A modulus stated below 2048 bits is therefore outside the
/// standard today, whatever the lifetime. At or above it, the verdict still
/// turns on the intended lifetime (deprecated after 2030, disallowed after
/// 2035), which the scan does not receive, so it stays `undetermined`.
fn refine_with_strength(profile: &ComplianceProfile, row: &Row, finding: &Finding) -> Verdict {
    let modulus_based = matches!(row.id, "RSA-KEY-TRANSPORT" | "RSA-SIGNATURE" | "DH");
    if !matches!(profile, ComplianceProfile::NistFips203)
        || row.verdict != Verdict::Undetermined
        || !modulus_based
        || finding.strength.named_curve().is_some()
    {
        return row.verdict;
    }
    match finding.strength.bits() {
        Some(bits) if bits.get() < NIST_MIN_MODULUS_BITS => Verdict::NonCompliant,
        _ => row.verdict,
    }
}

/// A built-in profile, evaluating findings against one publication.
pub struct StaticProfile {
    profile: ComplianceProfile,
    rows: &'static [Row],
    /// Used to resolve an observation to its canonical identifier before the
    /// lookup. Without it a profile would have to repeat every alias of every
    /// primitive, and would silently clear a finding that named one.
    registry: StaticRegistry,
    requirements: OnceLock<Vec<Requirement>>,
}

impl StaticProfile {
    /// Profile for a reference frame, or `None` when none is built in.
    ///
    /// `Custom` returns `None` on purpose: a profile an organisation writes is
    /// loaded by that organisation, and pretending to know it here would be the
    /// worst possible answer.
    #[must_use]
    pub fn for_profile(profile: &ComplianceProfile) -> Option<Self> {
        let rows = match profile {
            ComplianceProfile::Anssi2026 => ANSSI_2026,
            ComplianceProfile::NistFips203 => NIST_FIPS_203,
            _ => return None,
        };
        Some(Self {
            profile: profile.clone(),
            rows,
            registry: StaticRegistry::new(),
            requirements: OnceLock::new(),
        })
    }

    fn row(&self, id: &AlgorithmId) -> Option<&'static Row> {
        let canonical = self.registry.resolve(id.as_str()).map_or_else(
            || normalise(id.as_str()),
            |algorithm| algorithm.id.as_str().to_owned(),
        );
        self.rows.iter().find(|row| row.id == canonical)
    }
}

impl ComplianceRuleSet for StaticProfile {
    fn profile(&self) -> &ComplianceProfile {
        &self.profile
    }

    fn evaluate(&self, finding: &Finding) -> Result<Verdict, CoreError> {
        // A built-in table cannot hold two rows for one primitive: an invariant
        // test rejects that at build time, so ProfileConflict is unreachable
        // here. It stays in the trait signature for profiles loaded from disk.
        let Some(row) = self.row(&finding.algorithm) else {
            return Ok(Verdict::NotApplicable);
        };
        Ok(refine_with_strength(&self.profile, row, finding))
    }

    fn requirements(&self) -> &[Requirement] {
        self.requirements.get_or_init(|| {
            self.rows
                .iter()
                .map(|row| Requirement {
                    algorithm: AlgorithmId::new(row.id),
                    verdict: row.verdict,
                    reference: row.reference.to_owned(),
                })
                .collect()
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{StaticProfile, ANSSI_2026, NIST_FIPS_203};
    use crate::registry::normalise;
    use crate::StaticRegistry;
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_core::compliance::{ComplianceProfile, ComplianceRuleSet, ProfileId, Verdict};
    use pqc_core::detector::DetectorKind;
    use pqc_core::finding::{Finding, FindingId, KeyStrength, Location, RiskScore, Severity};
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn finding(algorithm: &str) -> Finding {
        Finding {
            id: FindingId::new("TEST-0001"),
            detector: DetectorKind::StaticSource,
            algorithm: AlgorithmId::new(algorithm),
            strength: KeyStrength::Unknown,
            location: Location {
                path: PathBuf::from("sample"),
                line: None,
                column: None,
            },
            severity: Severity::Informational,
            score: RiskScore::MIN,
            evidence: None,
            remediation: None,
        }
    }

    fn verdict(profile: &ComplianceProfile, algorithm: &str) -> Verdict {
        StaticProfile::for_profile(profile)
            .expect("built-in profile")
            .evaluate(&finding(algorithm))
            .expect("a built-in table never conflicts")
    }

    #[test]
    fn every_row_names_a_primitive_the_registry_knows() {
        let registry = StaticRegistry::new();
        for rows in [ANSSI_2026, NIST_FIPS_203] {
            for row in rows {
                assert!(
                    registry.get(&AlgorithmId::new(row.id)).is_some(),
                    "{} is not in the algorithm table",
                    row.id
                );
            }
        }
    }

    #[test]
    fn every_profile_covers_every_primitive_the_registry_knows() {
        // Without this, adding a row to the algorithm table would give that
        // primitive a silent NotApplicable under both profiles: the tool would
        // report it in the inventory and say nothing about its conformity.
        // Covering it means deciding, in the same review, what each frame says.
        let registry = StaticRegistry::new();
        let known: BTreeSet<&str> = registry
            .algorithms()
            .map(|algorithm| algorithm.id.as_str())
            .collect();
        for (name, rows) in [("anssi-2026", ANSSI_2026), ("nist-fips-203", NIST_FIPS_203)] {
            let covered: BTreeSet<&str> = rows.iter().map(|row| row.id).collect();
            let missing: Vec<&&str> = known.difference(&covered).collect();
            assert!(missing.is_empty(), "{name} says nothing about {missing:?}");
        }
    }

    #[test]
    fn every_identifier_is_already_normalised() {
        // evaluate() normalises what it is given; a row that is not already
        // normalised would silently never match.
        for rows in [ANSSI_2026, NIST_FIPS_203] {
            for row in rows {
                assert_eq!(normalise(row.id), row.id);
            }
        }
    }

    #[test]
    fn a_profile_never_holds_two_rows_for_one_primitive() {
        for rows in [ANSSI_2026, NIST_FIPS_203] {
            let ids: BTreeSet<&str> = rows.iter().map(|row| row.id).collect();
            assert_eq!(ids.len(), rows.len(), "a primitive is covered twice");
        }
    }

    #[test]
    fn every_row_cites_a_dated_edition() {
        for rows in [ANSSI_2026, NIST_FIPS_203] {
            for row in rows {
                assert!(
                    row.reference.contains("19") || row.reference.contains("20"),
                    "{} cites {} without a date",
                    row.id,
                    row.reference
                );
            }
        }
    }

    #[test]
    fn the_two_profiles_disagree_on_at_least_one_primitive() {
        // The whole point of --profile. If this ever passes vacuously, the flag
        // has gone back to being an etiquette on a report.
        let disagreements = ANSSI_2026
            .iter()
            .filter(|anssi| {
                NIST_FIPS_203
                    .iter()
                    .any(|nist| nist.id == anssi.id && nist.verdict != anssi.verdict)
            })
            .count();
        assert!(disagreements > 0, "the two profiles are interchangeable");
    }

    #[test]
    fn a_bare_post_quantum_mechanism_splits_the_two_frames() {
        // PG-083 sections 2.2.2 and 2.2.3 against FIPS 203 and 204.
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "ML-KEM-768"),
            Verdict::NonCompliant
        );
        assert_eq!(
            verdict(&ComplianceProfile::NistFips203, "ML-KEM-768"),
            Verdict::Compliant
        );
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "ML-DSA-65"),
            Verdict::NonCompliant
        );
        assert_eq!(
            verdict(&ComplianceProfile::NistFips203, "ML-DSA-65"),
            Verdict::Compliant
        );
    }

    #[test]
    fn a_recommendation_is_not_reported_as_a_breach() {
        // No rule forbids AES-128; RecoPQTailleCleSym advises against it.
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "AES-128"),
            Verdict::RecommendationNotMet
        );
    }

    #[test]
    fn a_missing_input_is_named_rather_than_guessed() {
        // The NIST frame turns on the modulus size; the ANSSI post-quantum
        // frame does not, because no size rescues a primitive Shor breaks.
        assert_eq!(
            verdict(&ComplianceProfile::NistFips203, "RSA-2048"),
            Verdict::Undetermined
        );
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "RSA-2048"),
            Verdict::NonCompliant
        );
    }

    #[test]
    fn an_uncovered_primitive_is_not_cleared() {
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "SOMETHING-UNKNOWN"),
            Verdict::NotApplicable
        );
    }

    #[test]
    fn an_alias_reaches_the_same_row_as_its_identifier() {
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "sha256WithRSAEncryption"),
            verdict(&ComplianceProfile::Anssi2026, "RSA-SIGNATURE"),
        );
    }

    #[test]
    fn a_custom_profile_has_no_built_in_table() {
        let custom = ComplianceProfile::Custom(ProfileId::new("acme-2027"));
        assert!(StaticProfile::for_profile(&custom).is_none());
    }

    #[test]
    fn requirements_are_exposed_in_declaration_order() {
        let profile =
            StaticProfile::for_profile(&ComplianceProfile::Anssi2026).expect("built-in profile");
        let requirements = profile.requirements();
        assert_eq!(requirements.len(), ANSSI_2026.len());
        for (requirement, row) in requirements.iter().zip(ANSSI_2026) {
            assert_eq!(requirement.algorithm.as_str(), row.id);
            assert_eq!(requirement.reference, row.reference);
            assert_eq!(requirement.verdict, row.verdict);
        }
    }

    #[test]
    fn anssi_citations_agree_with_the_algorithm_table() {
        // The two tables are independent statements (ADR-016), but when both
        // cite PG-083 for the same primitive they must point at the same
        // section. They once disagreed - SHA-1 in 2.1.4 here and 2.1.3 there,
        // AES-128 in 2.1.1 and 2.1.4 - and nothing noticed.
        fn sections(reference: &str) -> Vec<&str> {
            reference
                .split(|c: char| !(c.is_ascii_digit() || c == '.'))
                .filter(|token| token.starts_with("2.") && token.len() >= 3)
                .map(|token| token.trim_end_matches('.'))
                .collect()
        }
        for row in ANSSI_2026 {
            let Some((_, cited)) = row.reference.split_once("ANSSI-PG-083") else {
                continue;
            };
            let Some(entry) = crate::table::ENTRIES
                .iter()
                .find(|entry| entry.id == row.id)
            else {
                continue;
            };
            let Some((_, table)) = entry.reference.split_once("ANSSI-PG-083") else {
                continue;
            };
            let table_sections = sections(table);
            for section in sections(cited) {
                assert!(
                    table_sections.contains(&section),
                    "{}: the profile cites section {section}, the table cites {table_sections:?}",
                    row.id
                );
            }
        }
    }

    #[test]
    fn a_256_bit_digest_misses_the_post_quantum_recommendation_only() {
        // PG-083 section 2.1.4: SHA2-256 and SHA3-256 satisfy RegleHachage and
        // miss RecoPQHachage (384 bits); SHA-1 breaks RegleHachage.1.
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "SHA-256"),
            Verdict::RecommendationNotMet
        );
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "SHA3-256"),
            Verdict::RecommendationNotMet
        );
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "SHA-384"),
            Verdict::Compliant
        );
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "SHA-1"),
            Verdict::NonCompliant
        );
    }

    #[test]
    fn a_hybrid_tls_group_is_what_the_anssi_frame_accepts() {
        // PG-083 section 2.2: hybridation is the compliant mode; the bare
        // mechanism is not, whatever the parameter set (section 2.2.2).
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "X25519MLKEM768"),
            Verdict::Compliant
        );
        assert_eq!(
            verdict(&ComplianceProfile::Anssi2026, "ML-KEM-1024"),
            Verdict::NonCompliant
        );
        assert_eq!(
            verdict(&ComplianceProfile::NistFips203, "ML-KEM-1024"),
            Verdict::Compliant
        );
    }

    #[test]
    fn an_unpublished_standard_is_not_cleared() {
        // FIPS 206 and the HQC standard do not exist yet: no frame may call
        // them compliant.
        for profile in [ComplianceProfile::Anssi2026, ComplianceProfile::NistFips203] {
            for id in ["FN-DSA", "HQC"] {
                assert_ne!(verdict(&profile, id), Verdict::Compliant, "{id}");
            }
        }
    }

    #[test]
    fn a_stated_modulus_below_112_bits_settles_the_nist_verdict() {
        use pqc_core::finding::KeyStrength;
        use std::num::NonZeroU32;
        let profile =
            StaticProfile::for_profile(&ComplianceProfile::NistFips203).expect("built-in profile");
        let with_bits = |id: &str, bits: u32| {
            let mut sample = finding(id);
            sample.strength = KeyStrength::Bits(NonZeroU32::new(bits).expect("non-zero"));
            profile.evaluate(&sample).expect("no conflict")
        };
        assert_eq!(with_bits("RSA-SIGNATURE", 1024), Verdict::NonCompliant);
        assert_eq!(with_bits("DH", 1024), Verdict::NonCompliant);
        // At 2048 bits the lifetime decides, and the scan does not know it.
        assert_eq!(with_bits("RSA-KEY-TRANSPORT", 2048), Verdict::Undetermined);
        // An unknown size changes nothing.
        assert_eq!(
            verdict(&ComplianceProfile::NistFips203, "RSA-SIGNATURE"),
            Verdict::Undetermined
        );
    }
}
