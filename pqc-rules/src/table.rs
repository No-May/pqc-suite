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
            // JOSE algorithm names (RFC 7518 section 3.1) and node:crypto
            // signature digests.
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            "PS384",
            "PS512",
            "RSA-SHA1",
            "RSA-SHA256",
            "RSA-SHA384",
            "RSA-SHA512",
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
        aliases: &[
            "KYBER-768",
            "KYBER768",
            "CRYSTALS-KYBER-768",
            "MLKEM768",
            "2.16.840.1.101.3.4.4.2",
        ],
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
        aliases: &[
            "DILITHIUM-3",
            "DILITHIUM3",
            "CRYSTALS-DILITHIUM-3",
            "MLDSA65",
            "2.16.840.1.101.3.4.3.18",
            // HashML-DSA with SHA-512.
            "2.16.840.1.101.3.4.3.33",
        ],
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
        aliases: &[
            "SPHINCS+",
            "SPHINCSPLUS",
            "SLH-DSA-SHA2-192S",
            // NIST CSOR sigAlgs 20-31 (pure) and 35-46 (pre-hash), RFC 9909.
            "2.16.840.1.101.3.4.3.20",
            "2.16.840.1.101.3.4.3.21",
            "2.16.840.1.101.3.4.3.22",
            "2.16.840.1.101.3.4.3.23",
            "2.16.840.1.101.3.4.3.24",
            "2.16.840.1.101.3.4.3.25",
            "2.16.840.1.101.3.4.3.26",
            "2.16.840.1.101.3.4.3.27",
            "2.16.840.1.101.3.4.3.28",
            "2.16.840.1.101.3.4.3.29",
            "2.16.840.1.101.3.4.3.30",
            "2.16.840.1.101.3.4.3.31",
            "2.16.840.1.101.3.4.3.35",
            "2.16.840.1.101.3.4.3.36",
            "2.16.840.1.101.3.4.3.37",
            "2.16.840.1.101.3.4.3.38",
            "2.16.840.1.101.3.4.3.39",
            "2.16.840.1.101.3.4.3.40",
            "2.16.840.1.101.3.4.3.41",
            "2.16.840.1.101.3.4.3.42",
            "2.16.840.1.101.3.4.3.43",
            "2.16.840.1.101.3.4.3.44",
            "2.16.840.1.101.3.4.3.45",
            "2.16.840.1.101.3.4.3.46",
            "SLH-DSA-SHA2-128S",
            "SLH-DSA-SHA2-128F",
            "SLH-DSA-SHA2-192F",
            "SLH-DSA-SHA2-256S",
            "SLH-DSA-SHA2-256F",
            "SLH-DSA-SHAKE-128S",
            "SLH-DSA-SHAKE-128F",
            "SLH-DSA-SHAKE-192S",
            "SLH-DSA-SHAKE-192F",
            "SLH-DSA-SHAKE-256S",
            "SLH-DSA-SHAKE-256F",
        ],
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
    // --- Classical legacy primitives -------------------------------------
    // Condemned classically, like SHA-1, and more so: 128-bit digests fall below
    // the 256-bit floor of RegleHachage.1, and collisions are practical. The
    // quantum risk is Weakened (Grover), the status is what makes it urgent.
    Entry {
        id: "MD5",
        aliases: &[
            "MD-5",
            "1.2.840.113549.2.5",
        ],
        primitive: Primitive::Hash,
        risk: QuantumRisk::Weakened,
        status: AnssiStatus::Forbidden,
        replacement: direct("SHA3-256", NistStandard::Fips202),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage.1)",
    },
    // Section 2.1.1 states the DES effective key size, 56 bits, while defining
    // the 128-bit floor of RegleTailleCleSym.
    Entry {
        id: "DES",
        aliases: &[
            "DES-CBC",
            "DES-ECB",
            "DES-CFB",
            "DES-OFB",
        ],
        primitive: Primitive::Symmetric,
        risk: QuantumRisk::Weakened,
        status: AnssiStatus::Forbidden,
        replacement: direct("AES-256-GCM", NistStandard::Fips197),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RegleTailleCleSym)",
    },
    // PG-083 names both variants as non compliant: two-key Triple-DES fails
    // RegleTailleCleSym (112 bits, section 2.1.1), and both two- and three-key
    // Triple-DES fail RegleTailleBlocSym (64-bit blocks, section 2.1.2.1).
    Entry {
        id: "3DES",
        aliases: &[
            "TRIPLE-DES",
            "TRIPLEDES",
            "TDES",
            "TDEA",
            "DESEDE",
            "DES3",
            "DES-EDE",
            "DES-EDE-CBC",
            "DES-EDE3",
            "DES-EDE3-CBC",
            "DES-EDE3-CFB",
            "DES-EDE3-OFB",
            "DES-EDE3-ECB",
        ],
        primitive: Primitive::Symmetric,
        risk: QuantumRisk::Weakened,
        status: AnssiStatus::Forbidden,
        replacement: direct("AES-256-GCM", NistStandard::Fips197),
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.1.1 et 2.1.2.1",
    },
    // PG-083 v3.00 does not name RC4. RFC 7465 prohibits it in TLS; citing ANSSI
    // here would be borrowed authority, as for DSA.
    Entry {
        id: "RC4",
        aliases: &[
            "ARC4",
            "ARCFOUR",
            "RC4-128",
            "RC4-40",
        ],
        primitive: Primitive::Symmetric,
        risk: QuantumRisk::Weakened,
        status: AnssiStatus::Forbidden,
        replacement: direct("AES-256-GCM", NistStandard::Fips197),
        reference: "RFC 7465 (2015-02)",
    },
    // --- Post-quantum parameter sets and alternatives ----------------------
    // Compliant and not Recommended: PG-083 section 2.2.2 accepts ML-KEM-512 in
    // hybridation but states « il est toutefois preferable d utiliser le niveau
    // de securite superieur, ML-KEM-768 ».
    Entry {
        id: "ML-KEM-512",
        aliases: &[
            "KYBER-512",
            "KYBER512",
            "CRYSTALS-KYBER-512",
            "MLKEM512",
            "2.16.840.1.101.3.4.4.1",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "FIPS 203 (2024-08-13) ; ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.2",
    },
    Entry {
        id: "ML-KEM-1024",
        aliases: &[
            "KYBER-1024",
            "KYBER1024",
            "CRYSTALS-KYBER-1024",
            "MLKEM1024",
            "2.16.840.1.101.3.4.4.3",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 203 (2024-08-13) ; ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.2",
    },
    Entry {
        id: "ML-DSA-44",
        aliases: &[
            "DILITHIUM-2",
            "DILITHIUM2",
            "CRYSTALS-DILITHIUM-2",
            "MLDSA44",
            "2.16.840.1.101.3.4.3.17",
            // HashML-DSA with SHA-512, same parameter set.
            "2.16.840.1.101.3.4.3.32",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 204 (2024-08-13) ; ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3",
    },
    Entry {
        id: "ML-DSA-87",
        aliases: &[
            "DILITHIUM-5",
            "DILITHIUM5",
            "CRYSTALS-DILITHIUM-5",
            "MLDSA87",
            "2.16.840.1.101.3.4.3.19",
            // HashML-DSA with SHA-512.
            "2.16.840.1.101.3.4.3.34",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "FIPS 204 (2024-08-13) ; ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3",
    },
    // Selected by NIST, but FIPS 206 is still in development: no edition exists
    // to cite. ANSSI does not name it. Compliant is the neutral value here - not a
    // target, not condemned - until a standard is published.
    Entry {
        id: "FN-DSA",
        aliases: &[
            "FALCON",
            "FALCON-512",
            "FALCON-1024",
            "FALCON512",
            "FALCON1024",
            "FN-DSA-512",
            "FN-DSA-1024",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST PQC project page (consulted 2026-12-13): FIPS 206 in development, not yet published",
    },
    // Code-based KEM selected as a backup to ML-KEM. NIST IR 8547 (2026-10)
    // section 4.1.2: « After publication, HQC will also be an approved
    // post-quantum key-establishment scheme ». Not approved yet.
    Entry {
        id: "HQC",
        aliases: &[
            "HQC-128",
            "HQC-192",
            "HQC-256",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST IR 8545 (2025-03): selected 2025-03-11, standard not yet published",
    },
    // Unstructured-lattice KEM, the conservative choice: PG-083 section 2.2.2
    // accepts Frodo-KEM-640 in hybridation and prefers Frodo-KEM-976; BSI
    // TR-02102-1 section 2.4.1 recommends FrodoKEM-976 and -1344. NIST chose not
    // to standardise it.
    Entry {
        id: "FRODOKEM",
        aliases: &[
            "FRODO-KEM",
            "FRODOKEM-640",
            "FRODOKEM-976",
            "FRODOKEM-1344",
            "FRODO-KEM-640",
            "FRODO-KEM-976",
            "FRODO-KEM-1344",
            "FRODOKEM-640-AES",
            "FRODOKEM-640-SHAKE",
            "FRODOKEM-976-AES",
            "FRODOKEM-976-SHAKE",
            "FRODOKEM-1344-AES",
            "FRODOKEM-1344-SHAKE",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.2 ; BSI TR-02102-1 (2026-01), section 2.4.1",
    },
    // Code-based KEM with very large public keys. Recommended by BSI
    // (TR-02102-1 section 2.4.2, ISO standardisation in progress); PG-083 v3.00
    // does not name it; not selected by NIST.
    Entry {
        id: "CLASSIC-MCELIECE",
        aliases: &[
            "MCELIECE",
            "CLASSIC-MCELIECE-348864",
            "CLASSIC-MCELIECE-460896",
            "CLASSIC-MCELIECE-6688128",
            "CLASSIC-MCELIECE-6960119",
            "CLASSIC-MCELIECE-8192128",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "BSI TR-02102-1 (2026-01), section 2.4.2",
    },
    // Stateful hash-based signatures: secure only if no one-time key is ever
    // reused, which is an operational property this tool cannot observe.
    Entry {
        id: "LMS",
        aliases: &[
            "HSS",
            "HSS-LMS",
            "LMS-HSS",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST SP 800-208 (2020-10) ; NIST IR 8547 (2026-10), section 4.1.1, table 3",
    },
    Entry {
        id: "XMSS",
        aliases: &[
            "XMSSMT",
            "XMSS-MT",
        ],
        primitive: Primitive::Signature,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "NIST SP 800-208 (2020-10) ; NIST IR 8547 (2026-10), section 4.1.1, table 3",
    },
    // --- Hybrid TLS 1.3 groups, RFC 10024 --------------------------------
    // The deployed form of what this table recommends: ML-KEM combined with
    // ECDHE. Exactly the « mode d hybridation conforme » of PG-083 section 2.2.
    Entry {
        id: "X25519MLKEM768",
        aliases: &[
            "X25519-MLKEM768",
            "X25519-ML-KEM-768",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "RFC 10024 (2026-08) ; ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 et 2.2.2",
    },
    Entry {
        id: "SECP256R1MLKEM768",
        aliases: &[
            "SECP256R1-MLKEM768",
            "P256-MLKEM768",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "RFC 10024 (2026-08) ; ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 et 2.2.2",
    },
    Entry {
        id: "SECP384R1MLKEM1024",
        aliases: &[
            "SECP384R1-MLKEM1024",
            "P384-MLKEM1024",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "RFC 10024 (2026-08) ; ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 et 2.2.2",
    },
    Entry {
        id: "SSL-2.0",
        aliases: &[
            "SSLV2",
            "SSLV2.0",
            "SSL2",
            "SSL-2",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Forbidden,
        replacement: None,
        reference: "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4 ; BSI TR-02102-2 (2026-01), section 3.2 ; NIST SP 800-52 Rev. 2, section 3.1",
    },
    Entry {
        id: "SSL-3.0",
        aliases: &[
            "SSLV3",
            "SSLV3.0",
            "SSL3",
            "SSL-3",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Forbidden,
        replacement: None,
        reference: "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4 ; BSI TR-02102-2 (2026-01), section 3.2 ; NIST SP 800-52 Rev. 2, section 3.1",
    },
    Entry {
        id: "TLS-1.0",
        aliases: &[
            "TLSV1",
            "TLSV1.0",
            "TLS1.0",
            "TLS1",
            "TLS-1",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Forbidden,
        replacement: None,
        reference: "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4 ; BSI TR-02102-2 (2026-01), section 3.2 ; NIST SP 800-52 Rev. 2, section 3.1",
    },
    Entry {
        id: "TLS-1.1",
        aliases: &[
            "TLSV1.1",
            "TLS1.1",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Forbidden,
        replacement: None,
        reference: "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4 ; BSI TR-02102-2 (2026-01), section 3.2 ; NIST SP 800-52 Rev. 2, section 3.1",
    },
    Entry {
        id: "TLS-1.2",
        aliases: &[
            "TLSV1.2",
            "TLS1.2",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4 ; BSI TR-02102-2 (2026-01), section 3.2 ; NIST SP 800-52 Rev. 2, section 3.1",
    },
    Entry {
        id: "TLS-1.3",
        aliases: &[
            "TLSV1.3",
            "TLS1.3",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Recommended,
        replacement: None,
        reference: "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4 ; BSI TR-02102-2 (2026-01), section 3.2 ; NIST SP 800-52 Rev. 2, section 3.1",
    },
    Entry {
        id: "SSH-1",
        aliases: &[
            "SSH1",
            "SSHV1",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Deprecated,
        replacement: None,
        reference: "BSI TR-02102-4 (2026-01), section 3.2",
    },
    Entry {
        id: "SSH-2",
        aliases: &[
            "SSH2",
            "SSHV2",
            "SSH-2.0",
        ],
        primitive: Primitive::Protocol,
        risk: QuantumRisk::NotApplicable,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "BSI TR-02102-4 (2026-01), section 3.2",
    },
    Entry {
        id: "MLKEM768X25519-SHA256",
        aliases: &[
            "MLKEM768X25519",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "OpenSSH 9.9 (2024-09-19) release notes, hybrid ML-KEM-768/X25519 key exchange mlkem768x25519-sha256 (draft-kampanakis-curdle-ssh-pq-ke-03) ; FIPS 203",
    },
    Entry {
        id: "SNTRUP761X25519-SHA512",
        aliases: &[
            "SNTRUP761X25519-SHA512@OPENSSH.COM",
            "SNTRUP761X25519",
        ],
        primitive: Primitive::KeyExchange,
        risk: QuantumRisk::Resistant,
        status: AnssiStatus::Compliant,
        replacement: None,
        reference: "OpenSSH 9.9 (2024-09-19) release notes, IANA-assigned name sntrup761x25519-sha512 of the hybrid Streamlined NTRU Prime/X25519 key exchange ; no ANSSI, NIST or BSI text read for the profiles names NTRU Prime",
    },
];
