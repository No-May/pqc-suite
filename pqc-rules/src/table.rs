//! The algorithm knowledge base, as compile-time data.
//!
//! Every row cites the publication it comes from. Adding or changing a row is a
//! reviewed change like any other: the reference is what a reader checks the
//! entry against, not the commit message.
//!
//! Identifiers are parameterless where the parameter does not change the
//! post-quantum verdict. Shor's algorithm breaks RSA-2048 and RSA-4096 alike,
//! so a single `RSA-KEY-TRANSPORT` entry covers both. AES is the exception:
//! 128 and 256 bits land on opposite sides of the Grover margin, so they are
//! separate rows.
//!
//! No detector reports the observed key size today. That is a known gap, not an
//! omission of this module: it becomes blocking the day a row depends on the
//! size, which the dated ANSSI rules on RSA moduli will require.

use pqc_core::algorithm::{AnssiStatus, NistStandard, Primitive, QuantumRisk};

/// One row of the knowledge base.
pub(crate) struct Entry {
    /// Normalised identifier, unique across the table.
    pub(crate) id: &'static str,
    /// Other spellings that resolve to this row, already normalised.
    pub(crate) aliases: &'static [&'static str],
    /// Function the primitive performs.
    pub(crate) primitive: Primitive,
    /// Exposure to quantum attack.
    pub(crate) risk: QuantumRisk,
    /// ANSSI position on this primitive.
    pub(crate) status: AnssiStatus,
    /// Recommended replacement, when the primitive requires one.
    ///
    /// `classical` is `Some` when the post-quantum mechanism does not satisfy
    /// the reference on its own: ANSSI-PG-083 v3.00 sections 2.2.2 and 2.2.3
    /// state that neither ML-KEM nor ML-DSA does, whatever the parameter set.
    pub(crate) replacement: Option<Target>,
    /// Publication or clause the row is drawn from.
    pub(crate) reference: &'static str,
}

/// A replacement row, before conversion to `pqc_core::algorithm::Replacement`.
pub(crate) struct Target {
    /// Post-quantum primitive to migrate to.
    pub(crate) post_quantum: &'static str,
    /// Classical primitive it must be combined with, when hybridation is
    /// required for conformance.
    pub(crate) classical: Option<&'static str>,
    /// Publication the post-quantum primitive is standardised under.
    pub(crate) standard: NistStandard,
}

/// Shorthand for a target that requires hybridation.
const fn hybrid(
    post_quantum: &'static str,
    classical: &'static str,
    standard: NistStandard,
) -> Option<Target> {
    Some(Target {
        post_quantum,
        classical: Some(classical),
        standard,
    })
}

/// Shorthand for a target that stands on its own.
const fn direct(post_quantum: &'static str, standard: NistStandard) -> Option<Target> {
    Some(Target {
        post_quantum,
        classical: None,
        standard,
    })
}

/// The knowledge base.
pub(crate) const ENTRIES: &[Entry] = &[
    // --- Primitives broken by Shor ---------------------------------------
    // Classified as `KeyExchange` and not as `Encryption`: in the artefacts
    // this tool examines (TLS suites, certificates, configurations),
    // rsaEncryption designates key transport. That is exactly what a KEM
    // replaces, and it is what makes the ML-KEM target coherent within the
    // family. Payload encryption with RSA-OAEP migrates to the same target, in
    // a KEM-DEM construction.
    Entry {
        id: "RSA-KEY-TRANSPORT",
        aliases: &[
            "RSA",
            "RSA-ENCRYPTION",
            "RSA-1024",
            "RSA-2048",
            "RSA-3072",
            "RSA-4096",
            "RSAENCRYPTION",
            "RSA-OAEP",
            "RSAES-OAEP",
            "RSA-PKCS1",
            "1.2.840.113549.1.1.1",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-KEM-768", "ECDH", NistStandard::Fips203),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (ReglePQSecuAsym) et 2.2.1.1",
    },
    Entry {
        id: "RSA-SIGNATURE",
        aliases: &[
            "RSA-PSS",
            "RSASSA-PSS",
            "SHA1WITHRSA",
            "SHA1WITHRSAENCRYPTION",
            "1.2.840.113549.1.1.5",
            "SHA256WITHRSA",
            "SHA256WITHRSAENCRYPTION",
            "SHA384WITHRSA",
            "SHA384WITHRSAENCRYPTION",
            "SHA512WITHRSA",
            "SHA512WITHRSAENCRYPTION",
            "1.2.840.113549.1.1.10",
            "1.2.840.113549.1.1.11",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ECDSA", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (ReglePQSecuAsym), 2.2.1.1 et 2.2.3",
    },
    Entry {
        id: "ECDSA",
        aliases: &[
            "ES256",
            "ES384",
            "ES512",
            "ECDSA-WITH-SHA256",
            "ECDSA-WITH-SHA384",
            // JCA signature names (java.security.Signature), which fold the
            // digest and the scheme into one token like the RSA ones above.
            "SHA1WITHECDSA",
            "SHA256WITHECDSA",
            "SHA384WITHECDSA",
            "SHA512WITHECDSA",
            "1.2.840.10045.4.3.2",
            "1.2.840.10045.4.3.3",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ECDSA", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (ReglePQSecuAsym), 2.2.1.2 et 2.2.3",
    },
    // EdDSA is not an alias of ECDSA, and the reason is not taxonomic. The
    // migration target names the classical half that is kept: an Ed25519
    // finding filed under ECDSA would make the report say « keep ECDSA and
    // combine it with ML-DSA-65 » about a certificate that contains none.
    // Two distinct schemes, two distinct OIDs, two rows.
    Entry {
        id: "ED25519",
        aliases: &["EDDSA25519", "1.3.101.112"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ED25519", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (ReglePQSecuAsym), 2.2.1.2 et 2.2.3",
    },
    Entry {
        id: "ED448",
        aliases: &["EDDSA448", "1.3.101.113"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-DSA-65", "ED448", NistStandard::Fips204),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (ReglePQSecuAsym), 2.2.1.2 et 2.2.3",
    },
    Entry {
        id: "ECDH",
        aliases: &[
            "ECDHE",
            // `EC` alone appears as a key type (node:crypto, openssl
            // genpkey). The usage is not stated at the generation site; it is
            // filed under key exchange, the ECDSA entry remaining reachable
            // through the signature aliases.
            "EC",
            "X25519",
            "X448",
            // OIDs of the Montgomery curves, RFC 8410 section 3. Decoded
            // from certificates produced by OpenSSL 3.0, not copied over.
            "1.3.101.110",
            "1.3.101.111",
            "SECP256R1",
            "SECP384R1",
            "PRIME256V1",
            "ID-ECPUBLICKEY",
            "1.2.840.10045.2.1",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-KEM-768", "ECDH", NistStandard::Fips203),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (ReglePQSecuAsym), 2.2.1.2 et 2.2.4",
    },
    Entry {
        id: "DSA",
        aliases: &[
            "DSS",
            "DSA-1024",
            "DSA-2048",
            "1.2.840.10040.4.1",
            // dsa-with-sha1, the signature OID seen in certificates.
            "1.2.840.10040.4.3",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Broken,
        // More severe than RSA and ECDSA, and for a reason that predates the
        // quantum one: FIPS 186-5 section 4 withdraws DSA signature
        // generation - « This standard no longer approves the DSA for digital
        // signature generation ». Only verification of earlier signatures
        // remains permitted.
        //
        // The reference is NIST and not ANSSI: ANSSI-PG-083 v3.00 does not
        // cover classical DSA, only ECDSA and ECKCDSA. Citing ANSSI here would
        // have been borrowed authority.
        status: AnssiStatus::Forbidden,
        replacement: hybrid("ML-DSA-65", "ECDSA", NistStandard::Fips204),
        reference: "FIPS 186-5 (2023-02-03), section 4",
    },
    Entry {
        id: "DH",
        aliases: &[
            "DHE",
            "DIFFIE-HELLMAN",
            "DH-1024",
            "DH-2048",
            "1.2.840.113549.1.3.1",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Broken,
        status: AnssiStatus::Deprecated,
        replacement: hybrid("ML-KEM-768", "ECDH", NistStandard::Fips203),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (ReglePQSecuAsym) et 2.2.1.2",
    },
    // --- Hashing ----------------------------------------------------------
    Entry {
        id: "SHA-1",
        aliases: &["SHA1", "SHA-160", "1.3.14.3.2.26"],
        // Grover only reduces preimage resistance. What condemns SHA-1 is
        // classical: collisions have been computable since 2017 (SHAttered).
        // The status therefore does not come from the quantum threat.
        primitive: Primitive::Hash,
        risk: QuantumRisk::Weakened,
        status: AnssiStatus::Forbidden,
        replacement: direct("SHA3-256", NistStandard::Fips202),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage.1, RegleHachage.2)",
    },
    Entry {
        id: "SHA-256",
        aliases: &["SHA256", "SHA2-256", "SHA-2-256", "2.16.840.1.101.3.4.2.1"],
        primitive: Primitive::Hash,
        // Grover brings preimage resistance from 2^256 down to 2^128, out of
        // reach. Collision resistance is not affected under a realistic model.
        // NIST IR 8547 section 2.1.3: « NIST does not expect to need to
        // transition away from these standards as part of the PQC migration ».
        // Reporting it would drown the findings that matter.
        //
        // The report was an Initial Public Draft (2024-11) until its final
        // edition of October 2026, against which this citation was re-read.
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST IR 8547 (2026-10), sections 2.1.3 and 4.1.3",
    },
    // SHA-384 and SHA-512 are here because a certificate scanner meets them
    // constantly: they are the digests of the most common RSA and ECDSA
    // signature suites after SHA-256. Same reasoning as for SHA-256, with an
    // even wider margin.
    Entry {
        id: "SHA-384",
        aliases: &["SHA384", "SHA2-384", "2.16.840.1.101.3.4.2.2"],
        primitive: Primitive::Hash,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST IR 8547 (2026-10), sections 2.1.3 and 4.1.3",
    },
    Entry {
        id: "SHA-512",
        aliases: &["SHA512", "SHA2-512", "2.16.840.1.101.3.4.2.3"],
        primitive: Primitive::Hash,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST IR 8547 (2026-10), sections 2.1.3 and 4.1.3",
    },
    // --- Symmetric --------------------------------------------------------
    Entry {
        id: "AES-128-GCM",
        aliases: &["AES-128", "AES128-GCM", "AES-128-CBC", "AES128"],
        primitive: Primitive::Symmetric,
        // 128 bits of classical security, 64 bits against Grover. This is the
        // only case where the parameter size changes the verdict, hence two
        // distinct rows for AES.
        risk: QuantumRisk::Weakened,
        // `Compliant` and not `Deprecated`. ANSSI does not deprecate AES-128:
        // RegleTailleCleSym sets the minimum at 128 bits, which it meets. What
        // it does not meet is RecoPQTailleCleSym - « lorsqu'une securite
        // post-quantique est visee, il est recommande d'employer des cles
        // symetriques d'au moins 192 bits ».
        //
        // The migration is therefore carried by `QuantumRisk::Weakened`, not by
        // the status. Writing `Deprecated` would have attributed to ANSSI a
        // position it does not hold.
        status: AnssiStatus::Compliant,
        // AES-192 already satisfies RecoPQTailleCleSym. The table only carries
        // AES-256 as a target, so the recommendation issued here is stricter
        // than the cited source: that is a choice, not a reading.
        replacement: direct("AES-256-GCM", NistStandard::Fips197),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RecoPQTailleCleSym)",
    },
    Entry {
        id: "AES-256-GCM",
        aliases: &["AES-256", "AES256-GCM", "AES-256-CBC", "AES256"],
        primitive: Primitive::Symmetric,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "FIPS 197 (2023-05-09, updated edition) ; ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1",
    },
    // --- Post-quantum targets ---------------------------------------------
    Entry {
        id: "ML-KEM-768",
        aliases: &["KYBER-768", "CRYSTALS-KYBER-768", "MLKEM768"],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        // Recommended in hybridation, not alone. PG-083 section 2.2.2:
        // « utilise sans hybridation et quel que soit le jeu de parametres
        // utilise, le mecanisme d'encapsulation de cles ML-KEM ne respecte pas
        // la regle RegleSecuAsym ». That is why the migration targets in this
        // table are `MigrationTarget::Hybrid`.
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 203 (2024-08-13) ; ANSSI-PG-083 v3.00, section 2.2.2",
    },
    Entry {
        id: "ML-DSA-65",
        aliases: &["DILITHIUM-3", "CRYSTALS-DILITHIUM-3", "MLDSA65"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        // Same caveat as above, PG-083 section 2.2.3 for signature.
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 204 (2024-08-13) ; ANSSI-PG-083 v3.00, section 2.2.3",
    },
    // The only post-quantum primitive in this table that is compliant without
    // hybridation, and the reason the distinction between a direct target and a
    // hybrid target is not cosmetic. Its security rests on a compliant hash
    // function, which satisfies both RegleSecuAsym and ReglePQSecuAsym.
    // PG-083: « peut donc etre utilise tel quel apres 2030 ».
    //
    // Identifier without a parameter set: as for RSA, the parameter does not
    // change the post-quantum verdict. SLH-DSA signatures are, on the other
    // hand, far larger than ML-DSA ones, which makes it a design choice and not
    // a transparent replacement.
    Entry {
        id: "SLH-DSA",
        aliases: &["SPHINCS+", "SPHINCSPLUS", "SLH-DSA-SHA2-192S"],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3",
    },
    Entry {
        id: "SHA3-256",
        aliases: &["SHA-3-256", "SHA3256", "2.16.840.1.101.3.4.2.8"],
        primitive: Primitive::Hash,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 202 (2015-08-05)",
    },
];
