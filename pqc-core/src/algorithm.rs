//! Algorithm vocabulary: identity, primitive family, quantum exposure and the
//! post-quantum replacement recommended for it.
//!
//! The mapping data itself lives in `pqc-rules`, not here. This module only
//! fixes the shape that data must take.

use std::fmt;

/// Normalised algorithm identifier.
///
/// Detectors observe wildly different spellings for the same primitive
/// (`RSA-2048`, `rsaEncryption`, `sha1WithRSAEncryption`, OIDs). Normalisation
/// is the registry's job, not the caller's: everything downstream of a lookup
/// compares `AlgorithmId` values, never raw strings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlgorithmId(String);

impl AlgorithmId {
    /// Build an identifier from an already normalised string.
    ///
    /// Only the registry should call this. Detectors pass their raw observation
    /// to [`AlgorithmRegistry::resolve`] instead.
    #[must_use]
    pub fn new(normalised: impl Into<String>) -> Self {
        Self(normalised.into())
    }

    /// Borrow the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Cryptographic function a primitive performs.
///
/// This drives replacement selection: a KEM cannot stand in for a signature
/// scheme, and `replacements_stay_within_the_same_primitive_family` in
/// `pqc-rules` rejects any table row that crosses families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Primitive {
    /// Key establishment: Diffie-Hellman, ECDH, and the ML-KEM family.
    KeyExchange,
    /// Digital signature: RSA-PSS, ECDSA, ML-DSA, SLH-DSA.
    Signature,
    /// Asymmetric encryption of a payload, as opposed to key establishment.
    ///
    /// Reserved: no registry row uses it today. `rsaEncryption` denotes key
    /// transport in the artefacts this tool reads, so it is filed under
    /// `KeyExchange` - see the modelling note in `docs/ARCHITECTURE.md`.
    Encryption,
    /// Cryptographic hash function.
    Hash,
    /// Symmetric cipher or AEAD construction.
    Symmetric,
    /// A protocol version (TLS, SSH): a `protocol` row names a version of a
    /// protocol, not a mathematical primitive. It carries `QuantumRisk::NotApplicable`
    /// and migrates nowhere: ADR-038.
    Protocol,
}

/// Exposure of a primitive to a cryptographically relevant quantum computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum QuantumRisk {
    /// Shor's algorithm recovers the private key in polynomial time. Applies to
    /// every primitive whose security rests on factoring or discrete log.
    Broken,
    /// Grover's algorithm halves the effective security level. A 128-bit
    /// symmetric cipher drops to 64 bits of quantum security; a 256-bit one
    /// stays above any practical threshold.
    Weakened,
    /// No known quantum speedup beyond generic search at the current parameter
    /// size.
    Resistant,
    /// The row is not a primitive a quantum computer attacks: a protocol version
    /// (ADR-038). The key exchange it carries is what is exposed, and that is a
    /// finding of its own.
    NotApplicable,
}

/// NIST publication a primitive is standardised under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum NistStandard {
    /// FIPS 197, AES.
    Fips197,
    /// FIPS 202, SHA-3 and SHAKE.
    Fips202,
    /// FIPS 203, ML-KEM (formerly CRYSTALS-Kyber).
    Fips203,
    /// FIPS 204, ML-DSA (formerly CRYSTALS-Dilithium).
    Fips204,
    /// FIPS 205, SLH-DSA (formerly SPHINCS+).
    ///
    /// Reserved: SLH-DSA is in the registry but no row names it as a
    /// replacement target, so this variant is never constructed today.
    Fips205,
}

impl fmt::Display for NistStandard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Fips197 => "FIPS 197",
            Self::Fips202 => "FIPS 202",
            Self::Fips203 => "FIPS 203",
            Self::Fips204 => "FIPS 204",
            Self::Fips205 => "FIPS 205",
        };
        f.write_str(label)
    }
}

/// Position of a primitive in the ANSSI migration guidance.
///
/// Ordered from most to least desirable, so a rule can express "at least
/// `Recommended`" as a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AnssiStatus {
    /// Required by the applicable profile; absence is a finding on its own.
    Mandatory,
    /// Recommended target for new deployments.
    Recommended,
    /// Acceptable in existing deployments, not a migration target.
    Compliant,
    /// Tolerated during migration, with an end date.
    Deprecated,
    /// Must not appear in a compliant system.
    Forbidden,
}

/// Post-quantum primitive recommended in place of a vulnerable one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// What to migrate to, and in which form.
    pub target: MigrationTarget,
    /// Publication the post-quantum primitive is standardised under.
    pub standard: NistStandard,
}

/// Form a replacement must take.
///
/// Not every post-quantum mechanism stands on its own. ANSSI-PG-083 v3.00,
/// section 2.2.2, states that ML-KEM « utilise sans hybridation et quel que soit
/// le jeu de parametres utilise [...] ne respecte pas la regle RegleSecuAsym »,
/// and section 2.2.3 says the same of ML-DSA. Naming one of them as a bare
/// target would recommend a configuration the cited authority declares
/// non-conformant.
///
/// SLH-DSA is the counter-example that makes the distinction necessary rather
/// than cosmetic: its security rests on a hash function, so it satisfies both
/// the classical and the post-quantum rule alone.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrationTarget {
    /// The named primitive replaces the observed one on its own.
    Direct(AlgorithmId),
    /// The post-quantum primitive must be combined with a classical one.
    ///
    /// The classical component is, by construction, broken by Shor. That is not
    /// a contradiction: hybridation exists so that a weakness discovered in the
    /// post-quantum mechanism does not leave the construction with nothing.
    Hybrid {
        /// Post-quantum component.
        post_quantum: AlgorithmId,
        /// Classical component it is combined with.
        classical: AlgorithmId,
    },
}

impl MigrationTarget {
    /// The post-quantum primitive, whichever form the target takes.
    #[must_use]
    pub fn post_quantum(&self) -> &AlgorithmId {
        match self {
            Self::Direct(target) => target,
            Self::Hybrid { post_quantum, .. } => post_quantum,
        }
    }

    /// The classical companion, present only when hybridation is required.
    #[must_use]
    pub fn classical(&self) -> Option<&AlgorithmId> {
        match self {
            Self::Direct(_) => None,
            Self::Hybrid { classical, .. } => Some(classical),
        }
    }

    /// Whether this target requires hybridation.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        self.classical().is_some()
    }

    /// Instruction phrased for a site where `observed` was found.
    ///
    /// Hybridation keeps the classical mechanism and adds a post-quantum one
    /// beside it. When the observed primitive *is* that classical half, the
    /// plain rendering reads as a circularity - "migrate ECDH to ML-KEM-768
    /// hybridised with ECDH" - and a reader concludes the tool is broken rather
    /// than that it is asking for an addition. The verb changes; the target
    /// does not.
    #[must_use]
    pub fn instruction(&self, observed: &AlgorithmId) -> String {
        match self {
            Self::Direct(target) => format!("migrate to {target}"),
            Self::Hybrid {
                post_quantum,
                classical,
            } if classical == observed => {
                format!("keep {classical} and combine it with {post_quantum}")
            }
            Self::Hybrid {
                post_quantum,
                classical,
            } => format!("migrate to {post_quantum} hybridised with {classical}"),
        }
    }
}

impl fmt::Display for MigrationTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct(target) => write!(f, "{target}"),
            Self::Hybrid {
                post_quantum,
                classical,
            } => write!(f, "{post_quantum} hybridised with {classical}"),
        }
    }
}

/// One entry of the algorithm registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Algorithm {
    /// Normalised identifier, unique across the registry.
    pub id: AlgorithmId,
    /// Function the primitive performs.
    pub primitive: Primitive,
    /// Exposure to quantum attack.
    pub risk: QuantumRisk,
    /// ANSSI position on this primitive.
    pub status: AnssiStatus,
    /// Recommended replacement, absent when the primitive is already resistant.
    pub replacement: Option<Replacement>,
    /// Object identifier, when a standard assigns one to this primitive.
    ///
    /// Carried because an inventory handed to an auditor is cross-referenced by
    /// OID, not by the spelling a language happens to use. Absent for the rows
    /// that have none - a bare `SHA3-256` is named by FIPS 202, not by an OID
    /// this registry needs to assert.
    pub oid: Option<&'static str>,
}

impl Algorithm {
    /// Whether this primitive must be migrated to satisfy the ANSSI guidance.
    ///
    /// `Broken` is not sufficient on its own: AES-128 is `Weakened` and still
    /// requires action, while a `Resistant` primitive marked `Deprecated` for
    /// unrelated reasons also does.
    #[must_use]
    pub const fn requires_migration(&self) -> bool {
        !matches!(
            self.risk,
            QuantumRisk::Resistant | QuantumRisk::NotApplicable
        ) || matches!(
            self.status,
            AnssiStatus::Deprecated | AnssiStatus::Forbidden
        )
    }
}

/// Lookup surface over the algorithm knowledge base.
///
/// Implemented by `pqc-rules`. Kept as a trait so that tests can substitute a
/// three-entry fixture instead of the full compiled table, and so that an
/// air-gapped deployment can swap in an organisation-specific table.
pub trait AlgorithmRegistry {
    /// Resolve a raw observation to a registry entry.
    ///
    /// Implementations own normalisation: casing, separators, OID forms and
    /// vendor spellings all collapse to the same entry. Returns `None` when the
    /// observation matches nothing, which the caller usually turns into
    /// [`crate::error::CoreError::UnknownAlgorithm`].
    fn resolve(&self, observed: &str) -> Option<&Algorithm>;

    /// Fetch an entry by its normalised identifier.
    fn get(&self, id: &AlgorithmId) -> Option<&Algorithm>;

    /// Iterate over every entry, in an unspecified order.
    ///
    /// Boxed rather than an associated type: the registry is used through
    /// `dyn AlgorithmRegistry` in the scanner, and object safety matters more
    /// here than avoiding one allocation per full-table walk.
    fn algorithms(&self) -> Box<dyn Iterator<Item = &Algorithm> + '_>;
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, AlgorithmId, AnssiStatus, MigrationTarget, Primitive, QuantumRisk};

    #[test]
    fn hybridising_the_observed_primitive_reads_as_an_addition() {
        // "migrate ECDH to ML-KEM-768 hybridised with ECDH" reads as a
        // circularity and gets the tool dismissed. The advice is unchanged:
        // keep the classical half, add the post-quantum one.
        let target = MigrationTarget::Hybrid {
            post_quantum: AlgorithmId::new("ML-KEM-768"),
            classical: AlgorithmId::new("ECDH"),
        };
        assert_eq!(
            target.instruction(&AlgorithmId::new("ECDH")),
            "keep ECDH and combine it with ML-KEM-768"
        );
        assert_eq!(
            target.instruction(&AlgorithmId::new("RSA-KEY-TRANSPORT")),
            "migrate to ML-KEM-768 hybridised with ECDH"
        );
        assert_eq!(
            MigrationTarget::Direct(AlgorithmId::new("SHA3-256"))
                .instruction(&AlgorithmId::new("SHA-1")),
            "migrate to SHA3-256"
        );
    }

    fn sample(risk: QuantumRisk, status: AnssiStatus) -> Algorithm {
        Algorithm {
            id: AlgorithmId::new("SAMPLE"),
            primitive: Primitive::Hash,
            risk,
            status,
            replacement: None,
            oid: None,
        }
    }

    #[test]
    fn status_ordering_supports_at_least_comparisons() {
        assert!(AnssiStatus::Mandatory < AnssiStatus::Recommended);
        assert!(AnssiStatus::Recommended < AnssiStatus::Forbidden);
    }

    #[test]
    fn resistant_and_compliant_needs_no_migration() {
        let algorithm = sample(QuantumRisk::Resistant, AnssiStatus::Compliant);
        assert!(!algorithm.requires_migration());
    }

    #[test]
    fn deprecated_needs_migration_even_when_resistant() {
        let algorithm = sample(QuantumRisk::Resistant, AnssiStatus::Deprecated);
        assert!(algorithm.requires_migration());
    }

    #[test]
    fn a_hybrid_target_names_both_components() {
        let target = MigrationTarget::Hybrid {
            post_quantum: AlgorithmId::new("ML-KEM-768"),
            classical: AlgorithmId::new("ECDH"),
        };
        assert_eq!(target.post_quantum().as_str(), "ML-KEM-768");
        assert_eq!(target.classical().map(AlgorithmId::as_str), Some("ECDH"));
        assert!(target.is_hybrid());
        assert_eq!(target.to_string(), "ML-KEM-768 hybridised with ECDH");
    }

    #[test]
    fn a_direct_target_has_no_classical_component() {
        let target = MigrationTarget::Direct(AlgorithmId::new("SHA3-256"));
        assert_eq!(target.post_quantum().as_str(), "SHA3-256");
        assert!(target.classical().is_none());
        assert!(!target.is_hybrid());
        assert_eq!(target.to_string(), "SHA3-256");
    }

    #[test]
    fn weakened_needs_migration() {
        let algorithm = sample(QuantumRisk::Weakened, AnssiStatus::Compliant);
        assert!(algorithm.requires_migration());
    }
}
