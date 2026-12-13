//! `AlgorithmRegistry` backed by the compiled table.

use crate::table::{Entry, ENTRIES};
use pqc_core::algorithm::{
    Algorithm, AlgorithmId, AlgorithmRegistry, MigrationTarget, Replacement,
};
use std::collections::BTreeMap;

/// Normalise a raw observation so that spellings collapse onto one identifier.
///
/// Uppercases, drops whitespace, and maps underscores to hyphens. Dots survive
/// untouched because OIDs rely on them.
///
/// Deliberately not a full parser: it is a canonicalisation step in front of an
/// exact lookup. Anything smarter belongs in the detector, which has the context
/// to know whether `RSA` appeared as a key algorithm or as a signature suite.
#[must_use]
pub fn normalise(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

/// Knowledge base compiled into the binary.
///
/// Backed by `BTreeMap`, so iteration order is deterministic. Two runs on the
/// same input produce byte-identical reports, which is what makes a diff between
/// two audits readable.
#[derive(Debug, Clone)]
pub struct StaticRegistry {
    by_id: BTreeMap<AlgorithmId, Algorithm>,
    aliases: BTreeMap<String, AlgorithmId>,
    references: BTreeMap<AlgorithmId, &'static str>,
}

impl StaticRegistry {
    /// Build the registry from the compiled table.
    #[must_use]
    pub fn new() -> Self {
        let mut by_id = BTreeMap::new();
        let mut aliases = BTreeMap::new();
        let mut references = BTreeMap::new();

        for entry in ENTRIES {
            let id = AlgorithmId::new(entry.id);
            for alias in entry.aliases {
                aliases.insert((*alias).to_owned(), id.clone());
            }
            references.insert(id.clone(), entry.reference);
            by_id.insert(id.clone(), to_algorithm(entry, id));
        }

        Self {
            by_id,
            aliases,
            references,
        }
    }

    /// Publication the entry is drawn from, for citation in reports.
    #[must_use]
    pub fn reference(&self, id: &AlgorithmId) -> Option<&'static str> {
        self.references.get(id).copied()
    }

    /// Every identifier the table carries, in table order.
    ///
    /// Exists for the guards that have to stay exhaustive while the table
    /// grows. The CBOM writer maps each row to a CycloneDX primitive; a row
    /// added without its mapping emits a component with no `primitive`, which
    /// is a valid document and therefore a gap nothing would report.
    pub fn identifiers(&self) -> impl Iterator<Item = &AlgorithmId> {
        self.by_id.keys()
    }

    /// Number of entries in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether the table is empty. Always false for the compiled registry; the
    /// method exists because clippy expects it next to `len`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

impl Default for StaticRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AlgorithmRegistry for StaticRegistry {
    fn resolve(&self, observed: &str) -> Option<&Algorithm> {
        let key = normalise(observed);
        let id = AlgorithmId::new(key.clone());
        if let Some(algorithm) = self.by_id.get(&id) {
            return Some(algorithm);
        }
        self.aliases.get(&key).and_then(|id| self.by_id.get(id))
    }

    fn get(&self, id: &AlgorithmId) -> Option<&Algorithm> {
        self.by_id.get(id)
    }

    fn algorithms(&self) -> Box<dyn Iterator<Item = &Algorithm> + '_> {
        Box::new(self.by_id.values())
    }
}

/// Object identifier of the primitive itself, where exactly one exists.
///
/// An explicit list, not a value derived from the aliases. The first dotted
/// alias looked like a safe shortcut and was not: for `ECDSA` it was
/// `ecdsa-with-SHA256` (a signature-with-digest suite), for `RSA-SIGNATURE` it
/// was `sha1WithRSAEncryption`, and for `ECDH` it was the X25519 key OID. A
/// CBOM handed to an auditor is cross-referenced by OID, so a plausible wrong
/// value is worse than none.
///
/// Rows that cover a family with no single OID (ECDSA and ECDH over many
/// curves, RSA signatures over many digests) carry none, and the post-quantum
/// rows are absent until a published standard assigns them one this table has
/// verified. `every_declared_oid_is_an_alias_of_its_row` keeps this list and
/// the alias table from drifting apart.
const ALGORITHM_OIDS: [(&str, &str); 10] = [
    // rsaEncryption, RFC 8017 appendix A.1.
    ("RSA-KEY-TRANSPORT", "1.2.840.113549.1.1.1"),
    // id-dsa, RFC 3279 section 2.3.2.
    ("DSA", "1.2.840.10040.4.1"),
    // dhKeyAgreement, PKCS #3.
    ("DH", "1.2.840.113549.1.3.1"),
    // RFC 8410 section 3.
    ("ED25519", "1.3.101.112"),
    ("ED448", "1.3.101.113"),
    // Digests: FIPS 180-4 and FIPS 202 arcs, plus the SHA-1 arc of RFC 3279.
    ("SHA-1", "1.3.14.3.2.26"),
    ("SHA-256", "2.16.840.1.101.3.4.2.1"),
    ("SHA-384", "2.16.840.1.101.3.4.2.2"),
    ("SHA-512", "2.16.840.1.101.3.4.2.3"),
    ("SHA3-256", "2.16.840.1.101.3.4.2.8"),
];

fn oid_of(entry: &Entry) -> Option<&'static str> {
    ALGORITHM_OIDS
        .iter()
        .find(|(id, _)| *id == entry.id)
        .map(|(_, oid)| *oid)
}

fn to_algorithm(entry: &Entry, id: AlgorithmId) -> Algorithm {
    Algorithm {
        oid: oid_of(entry),
        id,
        primitive: entry.primitive,
        risk: entry.risk,
        status: entry.status,
        replacement: entry.replacement.as_ref().map(|target| Replacement {
            target: match target.classical {
                Some(classical) => MigrationTarget::Hybrid {
                    post_quantum: AlgorithmId::new(target.post_quantum),
                    classical: AlgorithmId::new(classical),
                },
                None => MigrationTarget::Direct(AlgorithmId::new(target.post_quantum)),
            },
            standard: target.standard,
        }),
    }
}

#[cfg(test)]
// Tests are allowed to panic: it is how they report a failure.
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::{normalise, StaticRegistry};
    use crate::table::ENTRIES;
    use pqc_core::algorithm::{
        AlgorithmId, AlgorithmRegistry, MigrationTarget, Primitive, QuantumRisk,
    };
    use std::collections::BTreeSet;

    #[test]
    fn normalisation_collapses_common_spellings() {
        assert_eq!(normalise("rsa_2048"), "RSA-2048");
        assert_eq!(
            normalise("  sha256WithRSAEncryption "),
            "SHA256WITHRSAENCRYPTION"
        );
        assert_eq!(normalise("1.2.840.113549.1.1.1"), "1.2.840.113549.1.1.1");
    }

    #[test]
    fn every_declared_oid_is_an_alias_of_its_row() {
        // One source of truth: an OID declared here but unknown to the alias
        // table would be emitted in a CBOM yet never resolve a certificate.
        for (id, oid) in super::ALGORITHM_OIDS {
            let entry = ENTRIES
                .iter()
                .find(|entry| entry.id == id)
                .unwrap_or_else(|| panic!("{id} is not a row of the table"));
            assert!(
                entry.aliases.contains(&oid),
                "{oid} is not an alias of {id}"
            );
        }
    }

    #[test]
    fn a_family_without_a_single_oid_carries_none() {
        // These rows each cover several OIDs (one per curve or per digest).
        // Picking the first alias gave ecdsa-with-SHA256, sha1WithRSAEncryption
        // and the X25519 key OID; none of them names the primitive.
        let registry = StaticRegistry::new();
        for id in ["ECDSA", "ECDH", "RSA-SIGNATURE"] {
            let algorithm = registry.get(&AlgorithmId::new(id)).expect("known entry");
            assert_eq!(algorithm.oid, None, "{id} must not carry an OID");
        }
    }

    #[test]
    fn every_alias_is_already_normalised() {
        for entry in ENTRIES {
            assert_eq!(normalise(entry.id), entry.id, "id not normalised");
            for alias in entry.aliases {
                assert_eq!(normalise(alias), *alias, "alias not normalised: {alias}");
            }
        }
    }

    #[test]
    fn identifiers_are_unique() {
        let ids: BTreeSet<&str> = ENTRIES.iter().map(|entry| entry.id).collect();
        assert_eq!(ids.len(), ENTRIES.len(), "two rows share an identifier");
    }

    #[test]
    fn aliases_are_unique_and_never_shadow_an_identifier() {
        let ids: BTreeSet<&str> = ENTRIES.iter().map(|entry| entry.id).collect();
        let mut seen: BTreeSet<&str> = BTreeSet::new();

        for alias in ENTRIES.iter().flat_map(|entry| entry.aliases) {
            assert!(!ids.contains(alias), "alias collides with an id: {alias}");
            assert!(seen.insert(alias), "alias declared twice: {alias}");
        }
    }

    #[test]
    fn every_replacement_component_exists() {
        let registry = StaticRegistry::new();
        for entry in ENTRIES {
            let Some(target) = entry.replacement.as_ref() else {
                continue;
            };
            for component in [Some(target.post_quantum), target.classical]
                .into_iter()
                .flatten()
            {
                assert!(
                    registry.get(&AlgorithmId::new(component)).is_some(),
                    "{} points at an unknown component: {component}",
                    entry.id
                );
            }
        }
    }

    #[test]
    fn replacements_stay_within_the_same_primitive_family() {
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            let Some(replacement) = algorithm.replacement.as_ref() else {
                continue;
            };
            for component in components(&replacement.target) {
                let Some(target) = registry.get(component) else {
                    continue;
                };
                assert_eq!(
                    algorithm.primitive, target.primitive,
                    "{} would be replaced by a primitive of another family",
                    algorithm.id
                );
            }
        }
    }

    #[test]
    fn the_post_quantum_component_is_resistant() {
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            let Some(replacement) = algorithm.replacement.as_ref() else {
                continue;
            };
            let Some(target) = registry.get(replacement.target.post_quantum()) else {
                continue;
            };
            assert_eq!(
                target.risk,
                QuantumRisk::Resistant,
                "{} points at a post-quantum component that is not resistant",
                algorithm.id
            );
        }
    }

    #[test]
    fn a_hybrid_classical_component_is_the_one_shor_breaks() {
        // The classical half of a hybrid is broken by Shor, and that is the
        // point: hybridation exists so that a weakness found in the
        // post-quantum mechanism does not leave the construction with nothing.
        // A classical half that were already resistant would signal a
        // modelling error, not a precaution.
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            let Some(replacement) = algorithm.replacement.as_ref() else {
                continue;
            };
            let Some(classical) = replacement.target.classical() else {
                continue;
            };
            let Some(target) = registry.get(classical) else {
                continue;
            };
            assert_eq!(
                target.risk,
                QuantumRisk::Broken,
                "{} hybridises with {classical}, which is not a classical mechanism",
                algorithm.id
            );
        }
    }

    #[test]
    fn every_broken_asymmetric_primitive_migrates_to_a_hybrid() {
        // ANSSI-PG-083 sections 2.2.2 and 2.2.3: ML-KEM and ML-DSA alone do
        // not satisfy RegleSecuAsym. A direct target on a broken asymmetric
        // primitive would therefore recommend a configuration the reference
        // declares non compliant.
        //
        // The filter is on the family and not on the risk alone: a weakened
        // hash function migrates without hybridation, and a broken asymmetric
        // entry with no replacement at all must fail here rather than be
        // ignored.
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            if algorithm.risk != QuantumRisk::Broken {
                continue;
            }
            if !matches!(
                algorithm.primitive,
                Primitive::KeyExchange | Primitive::Signature | Primitive::Encryption
            ) {
                continue;
            }
            let replacement = algorithm
                .replacement
                .as_ref()
                .unwrap_or_else(|| panic!("{} is broken and carries no replacement", algorithm.id));
            assert!(
                replacement.target.is_hybrid(),
                "{} recommends a bare post-quantum target",
                algorithm.id
            );
        }
    }

    /// Both components of a target, in a single list.
    fn components(target: &MigrationTarget) -> Vec<&AlgorithmId> {
        let mut found = vec![target.post_quantum()];
        found.extend(target.classical());
        found
    }

    #[test]
    fn a_resistant_primitive_carries_no_replacement() {
        for algorithm in StaticRegistry::new().algorithms() {
            if algorithm.risk == QuantumRisk::Resistant {
                assert!(
                    algorithm.replacement.is_none(),
                    "{} is resistant yet points at a replacement",
                    algorithm.id
                );
            }
        }
    }

    #[test]
    fn resolves_a_certificate_signature_oid_to_the_rsa_signature_row() {
        let registry = StaticRegistry::new();
        let algorithm = registry
            .resolve("1.2.840.113549.1.1.11")
            .expect("OID should resolve");
        assert_eq!(algorithm.id.as_str(), "RSA-SIGNATURE");
        assert_eq!(algorithm.primitive, Primitive::Signature);
    }

    #[test]
    fn separates_rsa_key_transport_from_rsa_signature() {
        let registry = StaticRegistry::new();
        let transport = registry.resolve("rsaEncryption").expect("known alias");
        let signature = registry.resolve("RSA-PSS").expect("known alias");

        assert_eq!(transport.id.as_str(), "RSA-KEY-TRANSPORT");
        assert_eq!(transport.primitive, Primitive::KeyExchange);
        assert_eq!(signature.primitive, Primitive::Signature);
    }

    #[test]
    fn sha256_is_not_flagged_for_migration() {
        let registry = StaticRegistry::new();
        let sha256 = registry.resolve("SHA-256").expect("known entry");
        assert!(!sha256.requires_migration());
    }

    #[test]
    fn aes128_is_flagged_but_aes256_is_not() {
        let registry = StaticRegistry::new();
        let weak = registry.resolve("aes_128_gcm").expect("known entry");
        let strong = registry.resolve("AES-256-GCM").expect("known entry");
        assert!(weak.requires_migration());
        assert!(!strong.requires_migration());
    }

    #[test]
    fn an_unknown_observation_resolves_to_nothing() {
        assert!(StaticRegistry::new().resolve("GOST-R-34.10-2012").is_none());
    }

    #[test]
    fn every_entry_cites_a_reference() {
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            let reference = registry.reference(&algorithm.id);
            assert!(
                reference.is_some_and(|value| !value.is_empty()),
                "{} has no reference",
                algorithm.id
            );
        }
    }

    #[test]
    fn every_reference_names_a_dated_edition() {
        // A citation without an edition year ages without anyone noticing:
        // « ANSSI, RGS annexe B1 » designated, for months, a 2014 document
        // that did not cover the subject. A dated edition can be checked.
        let registry = StaticRegistry::new();
        for algorithm in registry.algorithms() {
            let reference = registry.reference(&algorithm.id).unwrap_or_default();
            let has_year = reference.as_bytes().windows(4).any(|window| {
                window.iter().all(u8::is_ascii_digit)
                    && (window.starts_with(b"19") || window.starts_with(b"20"))
            });
            assert!(
                has_year,
                "{} cites a reference without an edition date: {reference}",
                algorithm.id
            );
        }
    }

    #[test]
    fn legacy_primitives_resolve_and_are_forbidden() {
        use pqc_core::algorithm::AnssiStatus;
        let registry = StaticRegistry::new();
        for (observed, id) in [
            ("md5", "MD5"),
            ("des-cbc", "DES"),
            ("des-ede3-cbc", "3DES"),
            ("DESede", "3DES"),
            ("arcfour", "RC4"),
        ] {
            let algorithm = registry.resolve(observed).expect("known alias");
            assert_eq!(algorithm.id.as_str(), id, "{observed}");
            assert_eq!(algorithm.status, AnssiStatus::Forbidden, "{observed}");
            assert!(algorithm.requires_migration(), "{observed}");
        }
    }

    #[test]
    fn post_quantum_parameter_sets_are_distinct_rows() {
        let registry = StaticRegistry::new();
        for (observed, id) in [
            ("Kyber512", "ML-KEM-512"),
            ("Kyber768", "ML-KEM-768"),
            ("ML-KEM-1024", "ML-KEM-1024"),
            ("Dilithium2", "ML-DSA-44"),
            ("ML-DSA-87", "ML-DSA-87"),
            ("SLH-DSA-SHAKE-256f", "SLH-DSA"),
            ("Falcon-512", "FN-DSA"),
            ("HQC-128", "HQC"),
            ("FrodoKEM-976-AES", "FRODOKEM"),
            ("Classic-McEliece-6960119", "CLASSIC-MCELIECE"),
            ("X25519MLKEM768", "X25519MLKEM768"),
            ("SecP256r1MLKEM768", "SECP256R1MLKEM768"),
            ("SecP384r1MLKEM1024", "SECP384R1MLKEM1024"),
        ] {
            let algorithm = registry.resolve(observed).expect("known alias");
            assert_eq!(algorithm.id.as_str(), id, "{observed}");
            assert_eq!(algorithm.risk, QuantumRisk::Resistant, "{observed}");
        }
    }

    #[test]
    fn nist_csor_oids_resolve_to_their_parameter_set() {
        // Checked against the NIST CSOR algorithm registration page and
        // RFC 9881 (ML-DSA), RFC 9935 (ML-KEM), RFC 9909 (SLH-DSA).
        let registry = StaticRegistry::new();
        for (oid, id) in [
            ("2.16.840.1.101.3.4.4.1", "ML-KEM-512"),
            ("2.16.840.1.101.3.4.4.2", "ML-KEM-768"),
            ("2.16.840.1.101.3.4.4.3", "ML-KEM-1024"),
            ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
            ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
            ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
            ("2.16.840.1.101.3.4.3.34", "ML-DSA-87"),
            ("2.16.840.1.101.3.4.3.20", "SLH-DSA"),
            ("2.16.840.1.101.3.4.3.31", "SLH-DSA"),
            ("2.16.840.1.101.3.4.3.46", "SLH-DSA"),
        ] {
            let algorithm = registry.resolve(oid).expect("registered OID");
            assert_eq!(algorithm.id.as_str(), id, "{oid}");
        }
    }
}
