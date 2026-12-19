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
use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry, Primitive};
use pqc_core::compliance::{
    Basis, ComplianceProfile, ComplianceRuleSet, Evaluation, ProfileRemediation, ReferenceDate,
    Requirement, Verdict,
};
use pqc_core::error::CoreError;
use pqc_core::finding::Finding;
use std::sync::OnceLock;

/// One row of a profile, as compile-time data.
struct Row {
    /// Identifier as it appears in the algorithm table.
    id: &'static str,
    /// What the profile says about it when the finding carries no size.
    verdict: Verdict,
    /// Whether the clause states the verdict or the tool applies it.
    basis: Basis,
    /// Clause the verdict is drawn from, with the dated edition.
    reference: &'static str,
    /// One-line reason, printed next to the verdict.
    rationale: &'static str,
}

impl Row {
    const fn new(
        id: &'static str,
        verdict: Verdict,
        basis: Basis,
        reference: &'static str,
        rationale: &'static str,
    ) -> Self {
        Self {
            id,
            verdict,
            basis,
            reference,
            rationale,
        }
    }
}

/// ANSSI-PG-083 v3.00 (2026-03-20). See ADR-029 for the reading of
/// ReglePQSecuAsym: it binds « lorsqu une securite post-quantique est visee »,
/// so a classical primitive of conformant size is not a breach by itself.
static ANSSI_2026: &[Row] = &[
    Row::new(
        "RSA-KEY-TRANSPORT",
        Verdict::Undetermined,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.1 (RegleFactorisation.1-2, RecoFactorisation.1); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "modulus not stated: 2048 bits suffice until the end of 2030, 3072 bits from 2031",
    ),
    Row::new(
        "RSA-SIGNATURE",
        Verdict::Undetermined,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.1 (RegleFactorisation.1-2, RecoFactorisation.1); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "modulus not stated: 2048 bits suffice until the end of 2030, 3072 bits from 2031",
    ),
    Row::new(
        "ECDSA",
        Verdict::Undetermined,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.2 (RegleCourbeElliptiqueGFp.1, curves named conformant); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "curve not stated: RegleCourbeElliptiqueGFp.1 asks for a prime subgroup order of at least 250 bits",
    ),
    Row::new(
        "ECDH",
        Verdict::Undetermined,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.2 (RegleCourbeElliptiqueGFp.1, curves named conformant); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "curve not stated: RegleCourbeElliptiqueGFp.1 asks for a prime subgroup order of at least 250 bits",
    ),
    Row::new(
        "ED25519",
        Verdict::RecommendationNotMet,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.2 (RegleCourbeElliptiqueGFp.1, curves named conformant); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "EdDSA is not named; its subgroup order meets RegleCourbeElliptiqueGFp.1; post-quantum security is recommended (RecoSecuLongTerme) and required when targeted (ReglePQSecuAsym)",
    ),
    Row::new(
        "ED448",
        Verdict::RecommendationNotMet,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.2 (RegleCourbeElliptiqueGFp.1, curves named conformant); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "EdDSA is not named; its subgroup order meets RegleCourbeElliptiqueGFp.1; post-quantum security is recommended (RecoSecuLongTerme) and required when targeted (ReglePQSecuAsym)",
    ),
    Row::new(
        "DH",
        Verdict::Undetermined,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.2 (RegleLogDiscretGFp.1-2, RecoLogDiscretGFp.1); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "group not stated: 2048 bits suffice until the end of 2030, 3072 bits from 2031",
    ),
    Row::new(
        "DSA",
        Verdict::Undetermined,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.1.2 (RegleLogDiscretGFp.1-2, RecoLogDiscretGFp.1); section 2 (RecoSecuLongTerme); section 2.2 (ReglePQSecuAsym)",
        "DSA is not named; RegleLogDiscretGFp governs it; group not stated",
    ),
    Row::new(
        "SHA-1",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage.1, RegleHachage.2)",
        "named non-conformant",
    ),
    Row::new(
        "MD5",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage.1)",
        "128-bit digest, below the 256-bit minimum",
    ),
    Row::new(
        "SHA-256",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RecoPQHachage)",
        "named conformant to the rules and not to RecoPQHachage (applies when post-quantum security is targeted)",
    ),
    Row::new(
        "SHA-384",
        Verdict::Compliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage, RecoPQHachage)",
        "384-bit digest meets RegleHachage.1 and RecoPQHachage",
    ),
    Row::new(
        "SHA-512",
        Verdict::Compliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage, RecoPQHachage)",
        "512-bit digest meets RegleHachage.1 and RecoPQHachage",
    ),
    Row::new(
        "SHA3-256",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RecoPQHachage)",
        "named conformant to the rules and not to RecoPQHachage (applies when post-quantum security is targeted)",
    ),
    Row::new(
        "AES-128-GCM",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RecoPQTailleCleSym)",
        "meets RegleTailleCleSym, misses the 192-bit post-quantum recommendation",
    ),
    Row::new(
        "AES-256-GCM",
        Verdict::Compliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RecoPQTailleCleSym)",
        "meets the rule and the post-quantum recommendation",
    ),
    Row::new(
        "DES",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.1 (RegleTailleCleSym)",
        "56-bit key, below the minimum",
    ),
    Row::new(
        "3DES",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.1.1 (RegleTailleCleSym) and 2.1.2.1 (RegleTailleBlocSym)",
        "key and 64-bit block below the minimums",
    ),
    Row::new(
        "RC4",
        Verdict::NonCompliant,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.2.2 (RegleChiffFlot); RFC 7465 (2015-02)",
        "RC4 is not named; its published keystream biases are attacks far cheaper than 2^128, which RegleChiffFlot forbids",
    ),
    Row::new(
        "ML-KEM-512",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 and 2.2.2 (RegleSecuAsym)",
        "used without hybridisation, ML-KEM breaches RegleSecuAsym whatever the parameter set",
    ),
    Row::new(
        "ML-KEM-768",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 and 2.2.2 (RegleSecuAsym)",
        "used without hybridisation, ML-KEM breaches RegleSecuAsym whatever the parameter set",
    ),
    Row::new(
        "ML-KEM-1024",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 and 2.2.2 (RegleSecuAsym)",
        "used without hybridisation, ML-KEM breaches RegleSecuAsym whatever the parameter set",
    ),
    Row::new(
        "ML-DSA-44",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 and 2.2.3 (RegleSecuAsym)",
        "mechanisms resting only on module lattices breach RegleSecuAsym; hybridise with a classical signature",
    ),
    Row::new(
        "ML-DSA-65",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 and 2.2.3 (RegleSecuAsym)",
        "mechanisms resting only on module lattices breach RegleSecuAsym; hybridise with a classical signature",
    ),
    Row::new(
        "ML-DSA-87",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 and 2.2.3 (RegleSecuAsym)",
        "mechanisms resting only on module lattices breach RegleSecuAsym; hybridise with a classical signature",
    ),
    Row::new(
        "SLH-DSA",
        Verdict::Compliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3",
        "named conformant to RegleSecuAsym and ReglePQSecuAsym, usable as is after 2030",
    ),
    Row::new(
        "FN-DSA",
        Verdict::NotApplicable,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
        "not named",
    ),
    Row::new(
        "HQC",
        Verdict::NotApplicable,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
        "not named",
    ),
    Row::new(
        "FRODOKEM",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 and 2.2.2 (RegleSecuAsym)",
        "LWE-only mechanisms breach RegleSecuAsym; FrodoKEM is conformant only hybridised",
    ),
    Row::new(
        "CLASSIC-MCELIECE",
        Verdict::NotApplicable,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20) does not name this mechanism",
        "not named",
    ),
    Row::new(
        "LMS",
        Verdict::Undetermined,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (hash-based signatures with a security proof)",
        "not named; hash-based signatures conform when used consistently with their proof, which for a stateful scheme depends on state management the scan cannot see",
    ),
    Row::new(
        "XMSS",
        Verdict::Undetermined,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (hash-based signatures with a security proof)",
        "not named; hash-based signatures conform when used consistently with their proof, which for a stateful scheme depends on state management the scan cannot see",
    ),
    Row::new(
        "X25519MLKEM768",
        Verdict::Undetermined,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (Modes d hybridation conformes); section 2.2.1.2 (curves named conformant); section 2.2.2",
        "the hybrid mode conforms if its classical part does; X25519 is not named in section 2.2.1.2, though its subgroup order meets RegleCourbeElliptiqueGFp.1: expert judgement",
    ),
    Row::new(
        "SECP256R1MLKEM768",
        Verdict::Compliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (Modes d hybridation conformes); section 2.2.1.2 (curves named conformant); section 2.2.2",
        "P-256 is named conformant, ML-KEM conforms hybridised; the combiner must be a well-chosen KDF",
    ),
    Row::new(
        "SECP384R1MLKEM1024",
        Verdict::Compliant,
        Basis::Literal,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (Modes d hybridation conformes); section 2.2.1.2 (curves named conformant); section 2.2.2",
        "P-384 is named conformant, ML-KEM conforms hybridised; the combiner must be a well-chosen KDF",
    ),
    Row::new(
        "SSL-2.0",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4",
        "R4: « les versions SSLv2, SSLv3, TLS 1.0 et TLS 1.1 sont à proscrire »",
    ),
    Row::new(
        "SSL-3.0",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4",
        "R4: « les versions SSLv2, SSLv3, TLS 1.0 et TLS 1.1 sont à proscrire »",
    ),
    Row::new(
        "TLS-1.0",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4",
        "R4: « les versions SSLv2, SSLv3, TLS 1.0 et TLS 1.1 sont à proscrire »",
    ),
    Row::new(
        "TLS-1.1",
        Verdict::NonCompliant,
        Basis::Literal,
        "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4",
        "R4: « les versions SSLv2, SSLv3, TLS 1.0 et TLS 1.1 sont à proscrire »",
    ),
    Row::new(
        "TLS-1.2",
        Verdict::Compliant,
        Basis::Interpretation,
        "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3",
        "R3: « la version TLS 1.2 est également acceptée sous condition de suivre les recommandations de ce guide » (interpretation: accepted). Caveat: the conditions (cipher suites, groups, certificates) are evaluated by their own findings, not here. SDE-NT-35 v1.2 (2020) predates the post-quantum recommendations of ANSSI-PG-083",
    ),
    Row::new(
        "TLS-1.3",
        Verdict::Compliant,
        Basis::Literal,
        "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4",
        "R3: « la version TLS 1.3 doit être prise en charge et privilégiée »; the version only, not the cipher suites or groups",
    ),
    Row::new(
        "SSH-1",
        Verdict::NotApplicable,
        Basis::Literal,
        "ANSSI-PA-035 v1.2 (2020-03-26) covers TLS only",
        "the ANSSI text read for this profile covers TLS, not SSH; no verdict is drawn",
    ),
    Row::new(
        "SSH-2",
        Verdict::NotApplicable,
        Basis::Literal,
        "ANSSI-PA-035 v1.2 (2020-03-26) covers TLS only",
        "the ANSSI text read for this profile covers TLS, not SSH; no verdict is drawn",
    ),
    Row::new(
        "MLKEM768X25519-SHA256",
        Verdict::Undetermined,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (Modes d hybridation conformes); section 2.2.1.2",
        "same reading as the TLS group X25519MLKEM768: the hybrid conforms if its classical part does, X25519 is not named in section 2.2.1.2: expert judgement; the SSH combiner is not evaluated",
    ),
    Row::new(
        "SNTRUP761X25519-SHA512",
        Verdict::Undetermined,
        Basis::Interpretation,
        "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (Modes d hybridation conformes); section 2.2.2",
        "NTRU Prime is not named by the guide and X25519 is not named in section 2.2.1.2: whether the hybrid conforms is expert judgement",
    ),
];

/// NIST FIPS 203 to 205 and NIST IR 8547 (2026-10).
static NIST_FIPS_203: &[Row] = &[
    Row::new(
        "RSA-KEY-TRANSPORT",
        Verdict::Undetermined,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.2, table 4; SP 800-57 Part 1 Rev. 5 (2020-05), table 2",
        "modulus not stated: approved from 2048 bits (112-bit strength), deprecated after 2030, disallowed after 2035",
    ),
    Row::new(
        "RSA-SIGNATURE",
        Verdict::Undetermined,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.1, table 2; SP 800-57 Part 1 Rev. 5 (2020-05), table 2",
        "modulus not stated: approved from 2048 bits (112-bit strength), deprecated after 2030, disallowed after 2035",
    ),
    Row::new(
        "ECDSA",
        Verdict::Undetermined,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.1, table 2; SP 800-57 Part 1 Rev. 5 (2020-05), table 2",
        "curve not stated: approved from 112-bit strength (224-bit curves), deprecated after 2030, disallowed after 2035",
    ),
    Row::new(
        "ECDH",
        Verdict::Undetermined,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.2, table 4; SP 800-57 Part 1 Rev. 5 (2020-05), table 2",
        "curve not stated: approved from 112-bit strength (224-bit curves), deprecated after 2030, disallowed after 2035",
    ),
    Row::new(
        "ED25519",
        Verdict::Transitional,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.1, table 2",
        "EdDSA (128-bit strength) is approved, deprecated after 2030 and disallowed after 2035",
    ),
    Row::new(
        "ED448",
        Verdict::Transitional,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.1, table 2",
        "EdDSA (128-bit strength) is approved, deprecated after 2030 and disallowed after 2035",
    ),
    Row::new(
        "DH",
        Verdict::Undetermined,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.2, table 4; SP 800-57 Part 1 Rev. 5 (2020-05), table 2",
        "group not stated: approved from 2048 bits (112-bit strength), deprecated after 2030, disallowed after 2035",
    ),
    Row::new(
        "DSA",
        Verdict::NonCompliant,
        Basis::Literal,
        "FIPS 186-5 (2023-02-03), section 4",
        "DSA is no longer approved for signature generation",
    ),
    Row::new(
        "ML-KEM-768",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 203 (2024-08-13); NIST IR 8547 (2026-10), section 4.1.2, table 5",
        "approved",
    ),
    Row::new(
        "ML-DSA-65",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 204 (2024-08-13); NIST IR 8547 (2026-10), section 4.1.1, table 3",
        "approved",
    ),
    Row::new(
        "SLH-DSA",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 205 (2024-08-13); NIST IR 8547 (2026-10), section 4.1.1, table 3",
        "approved",
    ),
    Row::new(
        "AES-128-GCM",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 197 (2023-05-09, updated edition); NIST IR 8547 (2026-10), section 4.1.3, table 6",
        "approved",
    ),
    Row::new(
        "AES-256-GCM",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 197 (2023-05-09, updated edition); NIST IR 8547 (2026-10), section 4.1.3, table 6",
        "approved",
    ),
    Row::new(
        "SHA-1",
        Verdict::NonCompliant,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.3, table 8 and note 4",
        "disallowed for the uses note 4 lists",
    ),
    Row::new(
        "SHA-256",
        Verdict::Compliant,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.3, table 8",
        "approved",
    ),
    Row::new(
        "SHA-384",
        Verdict::Compliant,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.3, table 8",
        "approved",
    ),
    Row::new(
        "SHA-512",
        Verdict::Compliant,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.3, table 8",
        "approved",
    ),
    Row::new(
        "SHA3-256",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 202 (2015-08-04); NIST IR 8547 (2026-10), section 4.1.3, table 8",
        "approved",
    ),
    Row::new(
        "MD5",
        Verdict::NonCompliant,
        Basis::Literal,
        "FIPS 180-4 (2015-08); NIST IR 8547 (2026-10), section 4.1.3, table 8",
        "not an approved hash function",
    ),
    Row::new(
        "DES",
        Verdict::NonCompliant,
        Basis::Literal,
        "FIPS 46-3 withdrawn (2005-05-19)",
        "withdrawn standard",
    ),
    Row::new(
        "3DES",
        Verdict::NonCompliant,
        Basis::Literal,
        "NIST SP 800-131A Rev. 2 (2019-03)",
        "TDEA encryption disallowed after 2023",
    ),
    Row::new(
        "RC4",
        Verdict::NonCompliant,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.3, table 6; RFC 7465 (2015-02)",
        "not among the approved block ciphers; never NIST-approved",
    ),
    Row::new(
        "ML-KEM-512",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 203 (2024-08-13); NIST IR 8547 (2026-10), section 4.1.2, table 5",
        "approved (category 1)",
    ),
    Row::new(
        "ML-KEM-1024",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 203 (2024-08-13); NIST IR 8547 (2026-10), section 4.1.2, table 5",
        "approved",
    ),
    Row::new(
        "ML-DSA-44",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 204 (2024-08-13); NIST IR 8547 (2026-10), section 4.1.1, table 3",
        "approved",
    ),
    Row::new(
        "ML-DSA-87",
        Verdict::Compliant,
        Basis::Literal,
        "FIPS 204 (2024-08-13); NIST IR 8547 (2026-10), section 4.1.1, table 3",
        "approved",
    ),
    Row::new(
        "FRODOKEM",
        Verdict::NonCompliant,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.2",
        "« At this time, ML-KEM is the only approved post-quantum key-establishment scheme »; usable only as a non-approved input of an approved hybrid (section 3.2.1)",
    ),
    Row::new(
        "CLASSIC-MCELIECE",
        Verdict::NonCompliant,
        Basis::Literal,
        "NIST IR 8547 (2026-10), section 4.1.2",
        "« At this time, ML-KEM is the only approved post-quantum key-establishment scheme »; usable only as a non-approved input of an approved hybrid (section 3.2.1)",
    ),
    Row::new(
        "FN-DSA",
        Verdict::NotApplicable,
        Basis::Literal,
        "FIPS 206 in development, not published (NIST PQC project page, consulted 2026-12-13)",
        "not yet a standard",
    ),
    Row::new(
        "HQC",
        Verdict::NotApplicable,
        Basis::Literal,
        "Selected 2025-03-11 (NIST IR 8545, 2025-03); NIST IR 8547 (2026-10), section 4.1.2",
        "approved only after publication",
    ),
    Row::new(
        "LMS",
        Verdict::Compliant,
        Basis::Literal,
        "NIST SP 800-208 (2020-10); NIST IR 8547 (2026-10), section 4.1.1, table 3",
        "approved",
    ),
    Row::new(
        "XMSS",
        Verdict::Compliant,
        Basis::Literal,
        "NIST SP 800-208 (2020-10); NIST IR 8547 (2026-10), section 4.1.1, table 3",
        "approved",
    ),
    Row::new(
        "X25519MLKEM768",
        Verdict::Compliant,
        Basis::Interpretation,
        "NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2; SP 800-56C Rev. 2 (2020-08), section 5; SP 800-52 Rev. 2 (2019-08); RFC 10024 (2026-08)",
        "a hybrid is approved when at least one input comes from an approved scheme, here ML-KEM-768, provided an SP 800-56C key-derivation method is applied to the concatenated secret Z' (IR 8547 section 3.2.1); read here as: in TLS 1.3 the secret enters the HKDF (RFC 5869) key schedule, which SP 800-56C Rev. 2 describes as a version of its two-step extraction-then-expansion procedure and SP 800-52 Rev. 2 names as the TLS 1.3 key derivation; no NIST text read states literally that the TLS 1.3 schedule is an approved SP 800-56C derivation, hence basis = interpretation",
    ),
    Row::new(
        "SECP256R1MLKEM768",
        Verdict::Compliant,
        Basis::Interpretation,
        "NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2; SP 800-56C Rev. 2 (2020-08), section 5; SP 800-52 Rev. 2 (2019-08); RFC 10024 (2026-08)",
        "a hybrid is approved when at least one input comes from an approved scheme, here ML-KEM-768, provided an SP 800-56C key-derivation method is applied to the concatenated secret Z' (IR 8547 section 3.2.1); read here as: in TLS 1.3 the secret enters the HKDF (RFC 5869) key schedule, which SP 800-56C Rev. 2 describes as a version of its two-step extraction-then-expansion procedure and SP 800-52 Rev. 2 names as the TLS 1.3 key derivation; no NIST text read states literally that the TLS 1.3 schedule is an approved SP 800-56C derivation, hence basis = interpretation",
    ),
    Row::new(
        "SECP384R1MLKEM1024",
        Verdict::Compliant,
        Basis::Interpretation,
        "NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2; SP 800-56C Rev. 2 (2020-08), section 5; SP 800-52 Rev. 2 (2019-08); RFC 10024 (2026-08)",
        "a hybrid is approved when at least one input comes from an approved scheme, here ML-KEM-1024, provided an SP 800-56C key-derivation method is applied to the concatenated secret Z' (IR 8547 section 3.2.1); read here as: in TLS 1.3 the secret enters the HKDF (RFC 5869) key schedule, which SP 800-56C Rev. 2 describes as a version of its two-step extraction-then-expansion procedure and SP 800-52 Rev. 2 names as the TLS 1.3 key derivation; no NIST text read states literally that the TLS 1.3 schedule is an approved SP 800-56C derivation, hence basis = interpretation",
    ),
    Row::new(
        "SSL-2.0",
        Verdict::NonCompliant,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1",
        "« shall not use TLS 1.0, SSL 3.0, or SSL 2.0 » (government-only) and « shall not allow the use of SSL 2.0 or SSL 3.0 » (citizen or business-facing)",
    ),
    Row::new(
        "SSL-3.0",
        Verdict::NonCompliant,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1",
        "« shall not use TLS 1.0, SSL 3.0, or SSL 2.0 » (government-only) and « shall not allow the use of SSL 2.0 or SSL 3.0 » (citizen or business-facing)",
    ),
    Row::new(
        "TLS-1.0",
        Verdict::Undetermined,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1",
        "government-only servers « shall not use TLS 1.0 »; citizen or business-facing servers « may » configure it « when necessary »: the finding does not say which category the server belongs to",
    ),
    Row::new(
        "TLS-1.1",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1",
        "government-only servers « should not » be configured to use TLS 1.1; for the others the use is « generally discouraged » but may be configured when necessary",
    ),
    Row::new(
        "TLS-1.2",
        Verdict::Compliant,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1",
        "servers « shall be configured to use TLS 1.2 »; the version only, not the cipher suites",
    ),
    Row::new(
        "TLS-1.3",
        Verdict::Compliant,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1",
        "servers « should be configured to use TLS 1.3 » and shall support it from 2024-01-01; the version only",
    ),
    Row::new(
        "SSH-1",
        Verdict::NotApplicable,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1 covers TLS only",
        "the NIST text read for this profile covers TLS, not SSH; no verdict is drawn",
    ),
    Row::new(
        "SSH-2",
        Verdict::NotApplicable,
        Basis::Literal,
        "NIST SP 800-52 Rev. 2 (2019-08), section 3.1 covers TLS only",
        "the NIST text read for this profile covers TLS, not SSH; no verdict is drawn",
    ),
    Row::new(
        "MLKEM768X25519-SHA256",
        Verdict::Undetermined,
        Basis::Interpretation,
        "NIST IR 8547 (2026-10), section 3.2.1; SP 800-56C Rev. 2 (2020-08), sections 2 and 4.1; SP 800-227 (2025-09), section 4.6.2; SP 800-135 Rev. 1 (2011-12), section 5.2; FIPS 203",
        "ML-KEM-768 is approved (FIPS 203). IR 8547 section 3.2.1 allows the hybrid secret Z' = Z || T only when an SP 800-56C key-derivation method is applied to Z' (SP 800-227 section 4.6.2: approved combiners are SP 800-56C or SP 800-133 methods). mlkem768x25519-sha256 hashes the concatenation with SHA-256, without the counter and FixedInfo of the SP 800-56C one-step KDF, then feeds that hash as K to the SSH KDF of SP 800-135 Rev. 1 section 5.2, written for K from an SP 800-56A primitive: the chain is not literally covered, and no NIST or CMVP position on it was found",
    ),
    Row::new(
        "SNTRUP761X25519-SHA512",
        Verdict::Undetermined,
        Basis::Interpretation,
        "NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2; SP 800-56A Rev. 3 (2018-04), appendix D, table 24; SP 800-227 (2025-09), section 4.6.2",
        "neither half is approved: X25519 is not an SP 800-56A Rev. 3 scheme (table 24 lists only P-, K- and B- curves) and Streamlined NTRU Prime is not a FIPS KEM, so the condition of IR 8547 section 3.2.1 and SP 800-227 section 4.6.2 (at least one shared secret from SP 800-56A/56B or an approved KEM) is not met; no text read states the combination disallowed for key establishment, hence no literal non-compliant verdict",
    ),
];

/// BSI TR-02102-1, edition 2026-01. ADR-027 records how its recommendations
/// map to verdicts.
static BSI_TR_02102: &[Row] = &[
    Row::new(
        "RSA-KEY-TRANSPORT",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.1, 2.3.2, table 2.2; remark 2.1",
        "modulus not stated: at least 3000 bits, recommended alone until the end of 2031",
    ),
    Row::new(
        "RSA-SIGNATURE",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.1, 5.3.1, table 5.3",
        "modulus not stated: at least 3000 bits; classical signatures expected to be recommended until the end of 2035",
    ),
    Row::new(
        "ECDSA",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.1, 5.3.3, table 5.5, table B.3",
        "curve not stated: order of at least 2^250, brainpool curves recommended (table B.3)",
    ),
    Row::new(
        "ECDH",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.1, 2.3.6, table 2.2, table B.3",
        "curve not stated: order of at least 2^250, brainpool curves recommended, alone until the end of 2031",
    ),
    Row::new(
        "ED25519",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), tables 5.3 and 5.5",
        "EdDSA is not among the recommended signature schemes",
    ),
    Row::new(
        "ED448",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), tables 5.3 and 5.5",
        "EdDSA is not among the recommended signature schemes",
    ),
    Row::new(
        "DH",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.1, 2.3.5, table 2.2; remark 2.1",
        "group not stated: at least 3000 bits, recommended alone until the end of 2031",
    ),
    Row::new(
        "DSA",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 5.3.2, table 5.3 note 1",
        "group not stated: p of at least 3000 bits; DSA recommended only until 2029",
    ),
    Row::new(
        "SHA-1",
        Verdict::NonCompliant,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 4, remark 4.2 (i)",
        "« SHA1 sollte daher niemals als sichere kryptographische Hashfunktion verwendet werden »",
    ),
    Row::new(
        "MD5",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 4, table 4.1",
        "not a recommended hash function; the TR states no explicit prohibition",
    ),
    Row::new(
        "SHA-256",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 4, table 4.1",
        "recommended (384 bits advised where collision resistance must hold long-term)",
    ),
    Row::new(
        "SHA-384",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 4, table 4.1",
        "recommended",
    ),
    Row::new(
        "SHA-512",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 4, table 4.1",
        "recommended",
    ),
    Row::new(
        "SHA3-256",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 4, table 4.1",
        "recommended",
    ),
    Row::new(
        "AES-128-GCM",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 3.1, table 3.1",
        "recommended",
    ),
    Row::new(
        "AES-256-GCM",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 3.1, table 3.1",
        "recommended",
    ),
    Row::new(
        "DES",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 3.1, table 3.1",
        "AES is the only recommended block cipher",
    ),
    Row::new(
        "3DES",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 3.1, table 3.1",
        "AES is the only recommended block cipher; new applications should use 128-bit blocks",
    ),
    Row::new(
        "RC4",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 3.2",
        "« Zurzeit werden keine dedizierten Stromchiffren empfohlen »",
    ),
    Row::new(
        "ML-KEM-512",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 2.4.3, table 2.7",
        "not a recommended parameter set (categories 3 and 5 only)",
    ),
    Row::new(
        "ML-KEM-768",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.1, 2.2 and 2.4.3, table 2.7",
        "recommended, but hybridised with a classical mechanism",
    ),
    Row::new(
        "ML-KEM-1024",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.1, 2.2 and 2.4.3, table 2.7",
        "recommended, but hybridised with a classical mechanism",
    ),
    Row::new(
        "ML-DSA-44",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 5.3.4.2, table 5.7",
        "not a recommended parameter set (categories 3 and 5 only)",
    ),
    Row::new(
        "ML-DSA-65",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 5.3.4 and 5.3.4.2, table 5.7",
        "recommended, but only combined with a classical signature",
    ),
    Row::new(
        "ML-DSA-87",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 5.3.4 and 5.3.4.2, table 5.7",
        "recommended, but only combined with a classical signature",
    ),
    Row::new(
        "SLH-DSA",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 5.3.4.1, table 5.6",
        "only the 192 and 256 parameter sets are recommended; the finding does not state the set",
    ),
    Row::new(
        "FN-DSA",
        Verdict::NotApplicable,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01) does not name FN-DSA",
        "not named",
    ),
    Row::new(
        "HQC",
        Verdict::NotApplicable,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 2.4.4",
        "to be recommended after publication of the standard",
    ),
    Row::new(
        "FRODOKEM",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 2.4.1, table 2.5",
        "only FrodoKEM-976 and -1344 are recommended, hybridised; the finding does not state the set",
    ),
    Row::new(
        "CLASSIC-MCELIECE",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 2.4.2, table 2.6",
        "only the 460896, 6688128 and 8192128 sets are recommended, hybridised; the finding does not state the set",
    ),
    Row::new(
        "LMS",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 5.3.4.3, table 5.8",
        "recommended only where safe state management is guaranteed, which the scan cannot see",
    ),
    Row::new(
        "XMSS",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 5.3.4.3, table 5.8",
        "recommended only where safe state management is guaranteed, which the scan cannot see",
    ),
    Row::new(
        "X25519MLKEM768",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.2 and 2.4, tables 2.1 and B.3",
        "hybridisation recommended with the combiners of table 2.1 and the curves of table B.3; the TLS group states neither",
    ),
    Row::new(
        "SECP256R1MLKEM768",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.2 and 2.4, tables 2.1 and B.3",
        "hybridisation recommended with the combiners of table 2.1 and the curves of table B.3; the TLS group states neither",
    ),
    Row::new(
        "SECP384R1MLKEM1024",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), sections 2.2 and 2.4, tables 2.1 and B.3",
        "hybridisation recommended with the combiners of table 2.1 and the curves of table B.3; the TLS group states neither",
    ),
    Row::new(
        "SSL-2.0",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-2 (2026-01), section 3.2, table 2",
        "absent from the table of recommended versions (TLS 1.3, TLS 1.2): a recommendation the configuration does not follow, not a prohibition (ADR-027)",
    ),
    Row::new(
        "SSL-3.0",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-2 (2026-01), section 3.2, table 2",
        "absent from the table of recommended versions (TLS 1.3, TLS 1.2): a recommendation the configuration does not follow, not a prohibition (ADR-027)",
    ),
    Row::new(
        "TLS-1.0",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-2 (2026-01), section 3.2, table 2",
        "« TLS 1.0 and TLS 1.1 are not recommended (see also RFC 8996) »",
    ),
    Row::new(
        "TLS-1.1",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-2 (2026-01), section 3.2, table 2",
        "« TLS 1.0 and TLS 1.1 are not recommended (see also RFC 8996) »",
    ),
    Row::new(
        "TLS-1.2",
        Verdict::Transitional,
        Basis::Literal,
        "BSI TR-02102-2 (2026-01), section 3.2, table 2",
        "« TLS 1.2 is only recommended until the end of 2031 »; the version only, the cipher suites have their own tables",
    ),
    Row::new(
        "TLS-1.3",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-2 (2026-01), section 3.2, table 2",
        "TLS 1.3 « should be used in preference », recommended up to 2032+; the version only",
    ),
    Row::new(
        "SSH-1",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-4 (2026-01), section 3.2",
        "« Using SSH-1 is not recommended, since this protocol version contains cryptographic vulnerabilities »",
    ),
    Row::new(
        "SSH-2",
        Verdict::Compliant,
        Basis::Literal,
        "BSI TR-02102-4 (2026-01), section 3.2",
        "« The use of SSH-2 is recommended »; the version only, the algorithms have their own tables",
    ),
    Row::new(
        "MLKEM768X25519-SHA256",
        Verdict::Undetermined,
        Basis::Literal,
        "BSI TR-02102-4 (2026-01), section 3.3, table 2 and note; BSI TR-02102-1 (2026-01), section 2.2",
        "table 2 lists classical methods only and announces mlkem768nistp256-sha256 and mlkem1024nistp384-sha384; this method is neither listed nor announced, so the recommendation cannot be read for it",
    ),
    Row::new(
        "SNTRUP761X25519-SHA512",
        Verdict::RecommendationNotMet,
        Basis::Literal,
        "BSI TR-02102-1 (2026-01), section 2.4.1, table 2.5; BSI TR-02102-4 (2026-01), section 3.3",
        "NTRU Prime appears in neither the key-establishment tables of TR-02102-1 nor table 2 of TR-02102-4: absence from the tables is a recommendation not met (ADR-027)",
    ),
];

/// NSA CNSA 2.0, FAQ v2.2 (2026-10). CNSA 1.0 algorithms are transitional
/// until 2031-12-31 (ADR-028, ADR-029).
static CNSA_2_0: &[Row] = &[
    Row::new(
        "RSA-KEY-TRANSPORT",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Timeframe » (CNSA 2.0 mandated by 2031-12-31); NSA advisory PP-22-1338 v1.0 (2022-09), CNSA 1.0 table and « In the interim, CNSA 1.0 compliance continues to be required »",
        "modulus not stated: CNSA 1.0 requires at least 3072 bits until CNSA 2.0 is mandated",
    ),
    Row::new(
        "RSA-SIGNATURE",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Timeframe » (CNSA 2.0 mandated by 2031-12-31); NSA advisory PP-22-1338 v1.0 (2022-09), CNSA 1.0 table and « In the interim, CNSA 1.0 compliance continues to be required »",
        "modulus not stated: CNSA 1.0 requires at least 3072 bits until CNSA 2.0 is mandated",
    ),
    Row::new(
        "ECDSA",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Timeframe » (CNSA 2.0 mandated by 2031-12-31); NSA advisory PP-22-1338 v1.0 (2022-09), CNSA 1.0 table and « In the interim, CNSA 1.0 compliance continues to be required »",
        "curve not stated: CNSA 1.0 allows P-384 only until CNSA 2.0 is mandated",
    ),
    Row::new(
        "ECDH",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Timeframe » (CNSA 2.0 mandated by 2031-12-31); NSA advisory PP-22-1338 v1.0 (2022-09), CNSA 1.0 table and « In the interim, CNSA 1.0 compliance continues to be required »",
        "curve not stated: CNSA 1.0 allows P-384 only until CNSA 2.0 is mandated",
    ),
    Row::new(
        "ED25519",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 » (« CNSA 2.0 algorithms will be required for all products that employ public-standard algorithms in NSS »); question « Given the threat... »: compliant devices use P-384, RSA of at least 3072 bits or an NSA-approved alternative",
        "in neither CNSA 1.0 nor CNSA 2.0; only an NSA-granted exception changes this",
    ),
    Row::new(
        "ED448",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 » (« CNSA 2.0 algorithms will be required for all products that employ public-standard algorithms in NSS »); question « Given the threat... »: compliant devices use P-384, RSA of at least 3072 bits or an NSA-approved alternative",
        "in neither CNSA 1.0 nor CNSA 2.0; only an NSA-granted exception changes this",
    ),
    Row::new(
        "DH",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Timeframe » (CNSA 2.0 mandated by 2031-12-31); NSA advisory PP-22-1338 v1.0 (2022-09), CNSA 1.0 table and « In the interim, CNSA 1.0 compliance continues to be required »",
        "modulus not stated: CNSA 1.0 requires at least 3072 bits until CNSA 2.0 is mandated",
    ),
    Row::new(
        "DSA",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 » (« CNSA 2.0 algorithms will be required for all products that employ public-standard algorithms in NSS »); section « CNSSP 15 and NSM-10 »",
        "in neither CNSA 1.0 nor CNSA 2.0; quantum-vulnerable algorithms are deprecated",
    ),
    Row::new(
        "SHA-1",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« Use SHA-384 or SHA-512 »",
    ),
    Row::new(
        "MD5",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« Use SHA-384 or SHA-512 »",
    ),
    Row::new(
        "SHA-256",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« Use SHA-384 or SHA-512 »",
    ),
    Row::new(
        "SHA-384",
        Verdict::Compliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "required hash",
    ),
    Row::new(
        "SHA-512",
        Verdict::Compliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "required hash",
    ),
    Row::new(
        "SHA3-256",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 »",
        "« neither SHA-3 nor SHAKE are approved for use in CNSA 2.0 as a general purpose hash algorithm »",
    ),
    Row::new(
        "AES-128-GCM",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« Use 256-bit keys for all classification levels »",
    ),
    Row::new(
        "AES-256-GCM",
        Verdict::Compliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "required (FIPS 197, 256-bit keys)",
    ),
    Row::new(
        "DES",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "AES-256 is the only symmetric cipher",
    ),
    Row::new(
        "3DES",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "AES-256 is the only symmetric cipher",
    ),
    Row::new(
        "RC4",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "AES-256 is the only symmetric cipher",
    ),
    Row::new(
        "ML-KEM-512",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« ML-KEM-1024 for all classification levels »",
    ),
    Row::new(
        "ML-KEM-768",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« ML-KEM-1024 for all classification levels »",
    ),
    Row::new(
        "ML-KEM-1024",
        Verdict::Compliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table; section « Hybrids and composites »",
        "required; NSA does not require a hybrid",
    ),
    Row::new(
        "ML-DSA-44",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« ML-DSA-87 for all classification levels »",
    ),
    Row::new(
        "ML-DSA-65",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
        "« ML-DSA-87 for all classification levels »",
    ),
    Row::new(
        "ML-DSA-87",
        Verdict::Compliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table; section « CNSA 2.0 » (HashML-DSA not allowed)",
        "required (pure ML-DSA; the registry resolves HashML-DSA to this row)",
    ),
    Row::new(
        "SLH-DSA",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 »",
        "« not part of CNSA and is not approved for any use in NSS »",
    ),
    Row::new(
        "FN-DSA",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 »",
        "« NSA does not anticipate adding FN-DSA to CNSA 2.0 when it is available »",
    ),
    Row::new(
        "HQC",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 » (« CNSA 2.0 algorithms will be required for all products that employ public-standard algorithms in NSS »); section « Future cryptographic algorithms »",
        "not a CNSA algorithm; use requires consulting NSA",
    ),
    Row::new(
        "FRODOKEM",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 » (« CNSA 2.0 algorithms will be required for all products that employ public-standard algorithms in NSS »); section « Future cryptographic algorithms »",
        "not a CNSA algorithm; use requires consulting NSA",
    ),
    Row::new(
        "CLASSIC-MCELIECE",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 » (« CNSA 2.0 algorithms will be required for all products that employ public-standard algorithms in NSS »); section « Future cryptographic algorithms »",
        "not a CNSA algorithm; use requires consulting NSA",
    ),
    Row::new(
        "LMS",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 »",
        "approved only for signing firmware and software, which the finding does not state; HSS, grouped in this row, is not allowed",
    ),
    Row::new(
        "XMSS",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 »",
        "approved only for signing firmware and software, which the finding does not state; XMSS-MT, grouped in this row, is not allowed",
    ),
    Row::new(
        "X25519MLKEM768",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table; section « Hybrids and composites »",
        "« ML-KEM-1024 for all classification levels »",
    ),
    Row::new(
        "SECP256R1MLKEM768",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table; section « Hybrids and composites »",
        "« ML-KEM-1024 for all classification levels »",
    ),
    Row::new(
        "SECP384R1MLKEM1024",
        Verdict::Undetermined,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Hybrids and composites »",
        "only a hybrid NSA identified is « CNSA 2.0 compliant »; the FAQ names the IKEv2 construction, no TLS group",
    ),
    Row::new(
        "SSL-2.0",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "SSL-3.0",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "TLS-1.0",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "TLS-1.1",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "TLS-1.2",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "TLS-1.3",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "SSH-1",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "SSH-2",
        Verdict::NotApplicable,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), no mention of TLS or SSH",
        "the FAQ names algorithms, not protocol versions; no verdict is drawn",
    ),
    Row::new(
        "MLKEM768X25519-SHA256",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table; section « Hybrids and composites »",
        "« ML-KEM-1024 for all classification levels »; the ML-KEM component is ML-KEM-768",
    ),
    Row::new(
        "SNTRUP761X25519-SHA512",
        Verdict::NonCompliant,
        Basis::Literal,
        "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « CNSA 2.0 »; section « Future cryptographic algorithms »",
        "not a CNSA algorithm; use requires consulting NSA",
    ),
];

/// What a dated clause turns a verdict into once its deadline has passed.
struct Expiry {
    /// Last day of acceptance.
    last_day: (u16, u8, u8),
    verdict: Verdict,
    basis: Basis,
    rationale: &'static str,
}

impl Expiry {
    fn date(&self) -> ReferenceDate {
        let (year, month, day) = self.last_day;
        // The dates below are literals checked by a test; a bad one would be a
        // build-time bug, never a runtime input.
        ReferenceDate::new(year, month, day).unwrap_or_else(ReferenceDate::today)
    }
}

/// Which size a graded row reads.
#[derive(Clone, Copy)]
enum Size {
    /// The verdict does not depend on a size.
    None,
    /// Modulus or group size, in bits (RSA, finite-field DH, DSA).
    Modulus,
    /// Named curve, in bits.
    Curve,
}

/// One size band and the verdict it earns.
struct Tier {
    /// Smallest size, in bits, the band starts at.
    min_bits: u32,
    verdict: Verdict,
    basis: Basis,
    rationale: &'static str,
    /// Deadline after which this band changes verdict.
    until: Option<Expiry>,
}

/// A row whose verdict depends on the stated size and on the reference date.
///
/// Sizes below the lowest band breach the explicit minimum of the source and
/// are `non-compliant`. A size the finding does not state leaves the row's own
/// verdict (`undetermined`). `global` applies whatever the size once passed:
/// « disallowed after 2035 » does not care about the modulus.
struct Graded {
    size: Size,
    tiers: &'static [Tier],
    /// Curves the source names, uppercase; a stated curve outside the list
    /// earns `off_list`.
    curves: Option<&'static [&'static str]>,
    off_list: Option<(Verdict, &'static str)>,
    global: Option<Expiry>,
}

const fn expiry(
    last_day: (u16, u8, u8),
    verdict: Verdict,
    basis: Basis,
    rationale: &'static str,
) -> Option<Expiry> {
    Some(Expiry {
        last_day,
        verdict,
        basis,
        rationale,
    })
}

const ANSSI_FACTORING: Graded = Graded {
    size: Size::Modulus,
    tiers: &[
        Tier {
            min_bits: 3072,
            verdict: Verdict::RecommendationNotMet,
            basis: Basis::Interpretation,
            rationale: "meets the size rules; post-quantum security is recommended for a use beyond 2030-01-01 (RecoSecuLongTerme, assumed to apply) and required when targeted (ReglePQSecuAsym)",
            until: None,
        },
        Tier {
            min_bits: 2048,
            verdict: Verdict::Transitional,
            basis: Basis::Literal,
            rationale: "2048 bits are the minimum for a use not extending past the end of 2030 (rule 1); 3072 bits from 2031 (rule 2)",
            until: expiry(
                (2030, 12, 31),
                Verdict::NonCompliant,
                Basis::Literal,
                "below the 3072-bit minimum for a use from 2031 (rule 2)",
            ),
        },
    ],
    curves: None,
    off_list: None,
    global: None,
};

const ANSSI_CURVE: Graded = Graded {
    size: Size::Curve,
    tiers: &[Tier {
        min_bits: 250,
        verdict: Verdict::RecommendationNotMet,
        basis: Basis::Interpretation,
        rationale: "meets RegleCourbeElliptiqueGFp.1; post-quantum security is recommended for a use beyond 2030-01-01 (RecoSecuLongTerme, assumed to apply) and required when targeted (ReglePQSecuAsym)",
        until: None,
    }],
    curves: None,
    off_list: None,
    global: None,
};

const NIST_DISALLOWED_AFTER_2035: Option<Expiry> = expiry(
    (2035, 12, 31),
    Verdict::NonCompliant,
    Basis::Literal,
    "quantum-vulnerable algorithms are disallowed after 2035 (NIST IR 8547, tables 2 and 4)",
);

const NIST_MODULUS: Graded = Graded {
    size: Size::Modulus,
    tiers: &[Tier {
        min_bits: 2048,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale:
            "approved at 112 bits of strength or more; deprecated after 2030, disallowed after 2035",
        until: NIST_DISALLOWED_AFTER_2035,
    }],
    curves: None,
    off_list: None,
    global: NIST_DISALLOWED_AFTER_2035,
};

const NIST_CURVE: Graded = Graded {
    size: Size::Curve,
    tiers: &[Tier {
        min_bits: 224,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale:
            "approved at 112 bits of strength or more; deprecated after 2030, disallowed after 2035",
        until: NIST_DISALLOWED_AFTER_2035,
    }],
    curves: None,
    off_list: None,
    global: NIST_DISALLOWED_AFTER_2035,
};

const NIST_EDDSA: Graded = Graded {
    size: Size::None,
    tiers: &[Tier {
        min_bits: 0,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale: "EdDSA is approved, deprecated after 2030 and disallowed after 2035",
        until: NIST_DISALLOWED_AFTER_2035,
    }],
    curves: None,
    off_list: None,
    global: NIST_DISALLOWED_AFTER_2035,
};

const BSI_TLS_1_2_2031: Option<Expiry> = expiry(
    (2031, 12, 31),
    Verdict::NonCompliant,
    Basis::Literal,
    "TLS 1.2 is recommended only until the end of 2031 (TR-02102-2 section 3.2); a mechanism losing the recommendation loses conformity (TR-02102-1 remark 2.1)",
);

const BSI_TLS_1_2: Graded = Graded {
    size: Size::None,
    tiers: &[Tier {
        min_bits: 0,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale: "TLS 1.2 is only recommended until the end of 2031; the version only, the cipher suites have their own tables",
        until: BSI_TLS_1_2_2031,
    }],
    curves: None,
    off_list: None,
    global: BSI_TLS_1_2_2031,
};

const BSI_KEY_AGREEMENT_2031: Option<Expiry> = expiry(
    (2031, 12, 31),
    Verdict::NonCompliant,
    Basis::Literal,
    "classical key agreement alone is recommended only until the end of 2031 (section 2.1, table 2.2); a mechanism losing the recommendation loses conformity (remark 2.1)",
);

const BSI_SIGNATURE_2035: Option<Expiry> = expiry(
    (2035, 12, 31),
    Verdict::Undetermined,
    Basis::Interpretation,
    "classical signatures are « voraussichtlich » recommended only until the end of 2035 (section 2.1); this edition does not decide beyond",
);

const BSI_MODULUS_KEY_AGREEMENT: Graded = Graded {
    size: Size::Modulus,
    tiers: &[Tier {
        min_bits: 3000,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale: "at least 3000 bits, recommended alone until the end of 2031 (table 2.2)",
        until: BSI_KEY_AGREEMENT_2031,
    }],
    curves: None,
    off_list: None,
    global: BSI_KEY_AGREEMENT_2031,
};

const BSI_MODULUS_SIGNATURE: Graded = Graded {
    size: Size::Modulus,
    tiers: &[Tier {
        min_bits: 3000,
        verdict: Verdict::Transitional,
        basis: Basis::Interpretation,
        rationale: "at least 3000 bits (section 5.3.1); expected to be recommended until the end of 2035 (section 2.1)",
        until: BSI_SIGNATURE_2035,
    }],
    curves: None,
    off_list: None,
    global: BSI_SIGNATURE_2035,
};

const BSI_DSA_2029: Option<Expiry> = expiry(
    (2029, 12, 31),
    Verdict::NonCompliant,
    Basis::Literal,
    "DSA is recommended only until 2029 (table 5.3, note 1)",
);

const BSI_DSA: Graded = Graded {
    size: Size::Modulus,
    tiers: &[Tier {
        min_bits: 3000,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale: "p of at least 3000 bits (section 5.3.2); recommended only until 2029 (table 5.3, note 1)",
        until: BSI_DSA_2029,
    }],
    curves: None,
    off_list: None,
    global: BSI_DSA_2029,
};

const BSI_BRAINPOOL: &[&str] = &[
    "BRAINPOOLP256R1",
    "BRAINPOOLP320R1",
    "BRAINPOOLP384R1",
    "BRAINPOOLP512R1",
];

const BSI_OFF_LIST: Option<(Verdict, &str)> = Some((
    Verdict::RecommendationNotMet,
    "order large enough, but table B.3 recommends only the brainpool curves",
));

const BSI_ECDH: Graded = Graded {
    size: Size::Curve,
    tiers: &[Tier {
        min_bits: 250,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale: "brainpool curve with an order of at least 2^250, recommended alone until the end of 2031 (table 2.2)",
        until: BSI_KEY_AGREEMENT_2031,
    }],
    curves: Some(BSI_BRAINPOOL),
    off_list: BSI_OFF_LIST,
    global: BSI_KEY_AGREEMENT_2031,
};

const BSI_ECDSA: Graded = Graded {
    size: Size::Curve,
    tiers: &[Tier {
        min_bits: 250,
        verdict: Verdict::Transitional,
        basis: Basis::Interpretation,
        rationale: "brainpool curve with an order of at least 2^250 (section 5.3.3); expected to be recommended until the end of 2035 (section 2.1)",
        until: BSI_SIGNATURE_2035,
    }],
    curves: Some(BSI_BRAINPOOL),
    off_list: BSI_OFF_LIST,
    global: BSI_SIGNATURE_2035,
};

const CNSA_2031: Option<Expiry> = expiry(
    (2031, 12, 31),
    Verdict::NonCompliant,
    Basis::Literal,
    "CNSA 2.0 algorithms are mandated from 2031-12-31 (FAQ v2.2, section « Timeframe »)",
);

const CNSA_MODULUS: Graded = Graded {
    size: Size::Modulus,
    tiers: &[Tier {
        min_bits: 3072,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale: "CNSA 1.0 (3072 bits or more) remains required in the interim; CNSA 2.0 mandated by 2031-12-31",
        until: CNSA_2031,
    }],
    curves: None,
    off_list: None,
    global: CNSA_2031,
};

const CNSA_CURVE: Graded = Graded {
    size: Size::Curve,
    tiers: &[Tier {
        min_bits: 384,
        verdict: Verdict::Transitional,
        basis: Basis::Literal,
        rationale:
            "CNSA 1.0 (P-384) remains required in the interim; CNSA 2.0 mandated by 2031-12-31",
        until: CNSA_2031,
    }],
    curves: Some(&["P-384", "SECP384R1"]),
    off_list: Some((
        Verdict::NonCompliant,
        "CNSA 1.0 allows Curve P-384 only (« Use Curve P-384 for all classification levels »)",
    )),
    global: CNSA_2031,
};

/// Graded behaviour of a row, when its source sets a size or a date.
fn graded_of(profile: &ComplianceProfile, id: &str) -> Option<&'static Graded> {
    use ComplianceProfile as P;
    Some(match (profile, id) {
        (P::Anssi2026, "RSA-KEY-TRANSPORT" | "RSA-SIGNATURE" | "DH" | "DSA") => &ANSSI_FACTORING,
        (P::Anssi2026, "ECDSA" | "ECDH") => &ANSSI_CURVE,
        (P::NistFips203, "RSA-KEY-TRANSPORT" | "RSA-SIGNATURE" | "DH") => &NIST_MODULUS,
        (P::NistFips203, "ECDSA" | "ECDH") => &NIST_CURVE,
        (P::NistFips203, "ED25519" | "ED448") => &NIST_EDDSA,
        (P::Bsi2026, "RSA-KEY-TRANSPORT" | "DH") => &BSI_MODULUS_KEY_AGREEMENT,
        (P::Bsi2026, "RSA-SIGNATURE") => &BSI_MODULUS_SIGNATURE,
        (P::Bsi2026, "DSA") => &BSI_DSA,
        (P::Bsi2026, "TLS-1.2") => &BSI_TLS_1_2,
        (P::Bsi2026, "ECDH") => &BSI_ECDH,
        (P::Bsi2026, "ECDSA") => &BSI_ECDSA,
        (P::Cnsa2, "RSA-KEY-TRANSPORT" | "RSA-SIGNATURE" | "DH") => &CNSA_MODULUS,
        (P::Cnsa2, "ECDSA" | "ECDH") => &CNSA_CURVE,
        _ => return None,
    })
}

/// ANSSI rows whose security rests only on factoring or discrete log
/// (ANSSI-PG-083 section 2.2, « Mécanismes non conformes » to RèglePQSécuAsym).
const ANSSI_CLASSICAL_ASYMMETRIC: &[&str] = &[
    "RSA-KEY-TRANSPORT",
    "RSA-SIGNATURE",
    "ECDSA",
    "ECDH",
    "ED25519",
    "ED448",
    "DH",
    "DSA",
];

/// ANSSI rows whose only miss is a RecoPQ recommendation (RecoPQHachage,
/// RecoPQTailleCléSym), conditioned on a targeted post-quantum security.
const ANSSI_PQ_RECOMMENDATION_ONLY: &[&str] = &["SHA-256", "SHA3-256", "AES-128-GCM"];

/// Citation for a verdict resolved from `pq_targeted = true`.
const ANSSI_PQ_REFERENCE: &str =
    "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym, Mecanismes non conformes)";

/// Classical signature rows among [`ANSSI_CLASSICAL_ASYMMETRIC`].
const ANSSI_CLASSICAL_SIGNATURES: &[&str] = &["RSA-SIGNATURE", "ECDSA", "ED25519", "ED448", "DSA"];

/// Post-quantum signature counterparts a declaration may name.
const PQ_SIGNATURE_COUNTERPARTS: &[&str] = &[
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA",
    "LMS",
    "XMSS",
];

/// Citation for a site declared hybrid.
const ANSSI_HYBRID_REFERENCE: &str =
    "ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym, Modes d hybridation conformes)";

/// A built-in profile, evaluating findings against one publication.
pub struct StaticProfile {
    profile: ComplianceProfile,
    rows: &'static [Row],
    /// Used to resolve an observation to its canonical identifier before the
    /// lookup. Without it a profile would have to repeat every alias of every
    /// primitive, and would silently clear a finding that named one.
    registry: StaticRegistry,
    requirements: OnceLock<Vec<Requirement>>,
    /// Date dated clauses are evaluated at.
    as_of: ReferenceDate,
}

impl StaticProfile {
    /// Profile for a reference frame, or `None` when none is built in.
    ///
    /// `Custom` returns `None` on purpose: a profile an organisation writes is
    /// loaded by that organisation, and pretending to know it here would be the
    /// worst possible answer. Dated clauses are evaluated at today's date until
    /// [`StaticProfile::with_as_of`] says otherwise.
    #[must_use]
    pub fn for_profile(profile: &ComplianceProfile) -> Option<Self> {
        let rows = match profile {
            ComplianceProfile::Anssi2026 => ANSSI_2026,
            ComplianceProfile::NistFips203 => NIST_FIPS_203,
            ComplianceProfile::Bsi2026 => BSI_TR_02102,
            ComplianceProfile::Cnsa2 => CNSA_2_0,
            _ => return None,
        };
        Some(Self {
            profile: profile.clone(),
            rows,
            registry: StaticRegistry::new(),
            requirements: OnceLock::new(),
            as_of: ReferenceDate::today(),
        })
    }

    /// Evaluate dated clauses at `as_of` rather than today.
    #[must_use]
    pub fn with_as_of(mut self, as_of: ReferenceDate) -> Self {
        self.as_of = as_of;
        self
    }

    /// Date dated clauses are evaluated at.
    #[must_use]
    pub fn as_of(&self) -> ReferenceDate {
        self.as_of
    }

    /// Evaluate one finding, then resolve what a declared `pq_targeted` settles
    /// literally (ADR-030).
    ///
    /// Only ANSSI-PG-083 conditions a clause on « lorsqu'une sécurité
    /// post-quantique est visée », so only that profile changes:
    ///
    /// - `true`: RèglePQSécuAsym applies, and section 2.2 states that a
    ///   mechanism resting only on factoring or discrete log does not meet it.
    ///   A classical asymmetric site becomes non-compliant, unless the table
    ///   already holds a literal non-compliant verdict for it.
    /// - `false`: RecoPQHachage and RecoPQTailleCléSym do not apply. A
    ///   primitive whose only miss was one of them becomes compliant.
    ///
    /// `origin` names the declaration (file and component) in the rationale.
    /// Every resolved verdict carries [`Basis::DeclaredContext`].
    ///
    /// # Errors
    ///
    /// As [`ComplianceRuleSet::explain`].
    pub fn explain_declared(
        &self,
        finding: &Finding,
        pq_targeted: Option<bool>,
        origin: &str,
    ) -> Result<Evaluation, CoreError> {
        self.explain_declared_hybrid(finding, pq_targeted, origin, None)
    }

    /// As [`StaticProfile::explain_declared`], with a declared hybridisation.
    ///
    /// `hybrid_with` is the post-quantum counterpart the team declares this
    /// site is hybridised with. Under `pq_targeted = true`, a classical
    /// asymmetric site declared hybrid is not turned into non-compliant:
    /// section 2.2 (« Modes d'hybridation conformes ») says a classical
    /// mechanism hybridised with a post-quantum one can meet RèglePQSécuAsym.
    /// The scanner cannot see the combination, so:
    ///
    /// - the classical verdict is kept when it is already failing
    ///   (non-compliant, undetermined) or when the counterpart is of another
    ///   kind (a signature counterpart for a key exchange);
    /// - otherwise the verdict is `undetermined` with basis
    ///   `declared-context`: never compliant, since compliance of the hybrid
    ///   depends on a construction the scan does not observe.
    ///
    /// # Errors
    ///
    /// As [`ComplianceRuleSet::explain`].
    pub fn explain_declared_hybrid(
        &self,
        finding: &Finding,
        pq_targeted: Option<bool>,
        origin: &str,
        hybrid_with: Option<&str>,
    ) -> Result<Evaluation, CoreError> {
        // ADR-037 applies under a declaration too: each candidate usage is
        // evaluated with the declaration, a verdict is stated only when they
        // agree, and a documented default forces basis = interpretation.
        // Usage not declared by the artefact, but a hybrid counterpart is:
        // the counterpart's kind names the usage the declaration is about
        // (a PQ signature hybridises a signature, a PQ KEM a key
        // establishment). The usage then rests on the declaration, so the
        // result keeps basis = declared-context and, when the hybrid reading
        // applies, is declaration-only (ADR-034).
        let resolved = if finding.alternatives.is_empty() || pq_targeted != Some(true) {
            None
        } else {
            hybrid_with.and_then(|counterpart| counterpart_usage(finding, counterpart))
        };
        let evaluation = if let (Some(id), Some(counterpart)) = (resolved.as_ref(), hybrid_with) {
            let mut one = finding.clone();
            one.algorithm = id.clone();
            one.alternatives = Vec::new();
            let mut evaluation =
                self.explain_declared_one(&one, pq_targeted, origin, hybrid_with)?;
            evaluation.rationale = format!(
                "usage not declared by the artefact; resolved as {id} from the kind of the declared counterpart {counterpart}: {}",
                evaluation.rationale
            );
            evaluation
        } else if finding.alternatives.is_empty() {
            self.explain_declared_one(finding, pq_targeted, origin, hybrid_with)?
        } else {
            let mut candidates = Vec::with_capacity(1 + finding.alternatives.len());
            for id in std::iter::once(&finding.algorithm).chain(finding.alternatives.iter()) {
                let mut one = finding.clone();
                one.algorithm = id.clone();
                one.alternatives = Vec::new();
                candidates.push((
                    id.clone(),
                    self.explain_declared_one(&one, pq_targeted, origin, hybrid_with)?,
                ));
            }
            combine_candidates(candidates)
        };
        if resolved.is_some() {
            // The documented provider default is superseded by the declared
            // counterpart; it is still named so the reading stays auditable.
            if let Some(assumption) = &finding.assumption {
                let mut evaluation = evaluation;
                evaluation.rationale = format!(
                    "{} [provider default not used: {assumption}]",
                    evaluation.rationale
                );
                return Ok(evaluation);
            }
        }
        Ok(with_assumption(finding, evaluation))
    }

    /// [`Self::explain_declared_hybrid`] for one usage, without ADR-037.
    fn explain_declared_one(
        &self,
        finding: &Finding,
        pq_targeted: Option<bool>,
        origin: &str,
        hybrid_with: Option<&str>,
    ) -> Result<Evaluation, CoreError> {
        let evaluation =
            self.explain_declared_one_raw(finding, pq_targeted, origin, hybrid_with)?;
        Ok(self.with_remediation(&finding.algorithm, evaluation))
    }

    fn explain_declared_one_raw(
        &self,
        finding: &Finding,
        pq_targeted: Option<bool>,
        origin: &str,
        hybrid_with: Option<&str>,
    ) -> Result<Evaluation, CoreError> {
        let base = self.explain_one(finding)?;
        if self.profile != ComplianceProfile::Anssi2026 {
            return Ok(base);
        }
        let (Some(targeted), Some(row)) = (pq_targeted, self.row(&finding.algorithm)) else {
            return Ok(base);
        };
        if targeted && ANSSI_CLASSICAL_ASYMMETRIC.contains(&row.id) {
            if base.verdict == Verdict::NonCompliant && base.basis == Basis::Literal {
                return Ok(base);
            }
            if let Some(counterpart) = hybrid_with {
                return Ok(self.declared_hybrid(row.id, base, counterpart, origin));
            }
            return Ok(Evaluation {
                verdict: Verdict::NonCompliant,
                reference: ANSSI_PQ_REFERENCE.to_owned(),
                rationale: format!(
                    "pq_targeted = true declared in {origin}: ReglePQSecuAsym applies, and \
                     section 2.2 states that mechanisms whose security rests only on \
                     factoring or discrete log do not meet it. This site is read as a \
                     classical-only mechanism; the classical half of a conformant hybrid \
                     (section 2.2, Modes d'hybridation conformes) is outside this verdict"
                ),
                basis: Basis::DeclaredContext,
                deadline: None,
                declaration_only: false,
                remediation: None,
            });
        }
        if !targeted
            && ANSSI_PQ_RECOMMENDATION_ONLY.contains(&row.id)
            && base.verdict == Verdict::RecommendationNotMet
        {
            return Ok(Evaluation {
                verdict: Verdict::Compliant,
                reference: base.reference,
                rationale: format!(
                    "pq_targeted = false declared in {origin}: the only recommendation \
                     this primitive misses applies « lorsqu'une securite post-quantique \
                     est visee », and the classical rules are met"
                ),
                basis: Basis::DeclaredContext,
                deadline: None,
                declaration_only: false,
                remediation: None,
            });
        }
        Ok(base)
    }

    fn declared_hybrid(
        &self,
        id: &str,
        base: Evaluation,
        counterpart: &str,
        origin: &str,
    ) -> Evaluation {
        let signature = ANSSI_CLASSICAL_SIGNATURES.contains(&id);
        let counterpart_signature = PQ_SIGNATURE_COUNTERPARTS.contains(&counterpart);
        let kind = if signature {
            "signature"
        } else {
            "key exchange"
        };
        if signature != counterpart_signature {
            return Evaluation {
                verdict: Verdict::NonCompliant,
                reference: ANSSI_PQ_REFERENCE.to_owned(),
                rationale: format!(
                    "pq_targeted = true declared in {origin}: ReglePQSecuAsym applies. The \
                     declared hybridisation with {counterpart} does not cover this {kind} \
                     site, because {counterpart} is not a post-quantum {kind} mechanism; \
                     the site is read as a classical-only mechanism"
                ),
                basis: Basis::DeclaredContext,
                deadline: None,
                declaration_only: false,
                remediation: None,
            };
        }
        if base.verdict == Verdict::NonCompliant {
            return Evaluation {
                rationale: format!(
                    "{}; hybridisation with {counterpart} declared in {origin}, which \
                     does not lift a classical non-compliance",
                    base.rationale
                ),
                ..base
            };
        }
        let classical = if base.verdict == Verdict::Undetermined {
            "not established by the scan".to_owned()
        } else {
            format!("{} ({})", base.verdict, base.rationale)
        };
        Evaluation {
            verdict: Verdict::Undetermined,
            reference: ANSSI_HYBRID_REFERENCE.to_owned(),
            rationale: format!(
                "hybridisation with {counterpart} declared in {origin}: section 2.2 \
                 (Modes d hybridation conformes) accepts a classical {kind} hybridised \
                 with a post-quantum one. The scan sees only the classical half and \
                 cannot check the combination, so the verdict is undetermined and \
                 relies on the declaration ({}). Classical verdict of this site: {}",
                Evaluation::DECLARATION_MARKER,
                classical
            ),
            basis: Basis::DeclaredContext,
            deadline: None,
            declaration_only: true,
            remediation: None,
        }
    }

    fn row(&self, id: &AlgorithmId) -> Option<&'static Row> {
        let canonical = self.registry.resolve(id.as_str()).map_or_else(
            || normalise(id.as_str()),
            |algorithm| algorithm.id.as_str().to_owned(),
        );
        self.rows.iter().find(|row| row.id == canonical)
    }

    fn expired(&self, expiry: &Expiry, reference: &str) -> Evaluation {
        Evaluation {
            verdict: expiry.verdict,
            reference: reference.to_owned(),
            rationale: format!("{} (deadline {} passed)", expiry.rationale, expiry.date()),
            basis: expiry.basis,
            deadline: Some(expiry.date()),
            declaration_only: false,
            remediation: None,
        }
    }

    fn grade(&self, row: &Row, graded: &Graded, finding: &Finding) -> Evaluation {
        if let Some(global) = &graded.global {
            if self.as_of > global.date() {
                return self.expired(global, row.reference);
            }
        }
        let unknown = Evaluation {
            verdict: row.verdict,
            reference: row.reference.to_owned(),
            rationale: row.rationale.to_owned(),
            basis: row.basis,
            deadline: graded.global.as_ref().map(Expiry::date),
            declaration_only: false,
            remediation: None,
        };
        let strength = &finding.strength;
        let bits = match graded.size {
            Size::None => 0,
            Size::Modulus if strength.named_curve().is_none() => match strength.bits() {
                Some(bits) => bits.get(),
                None => return unknown,
            },
            Size::Curve => match (strength.named_curve(), strength.bits()) {
                (Some(name), Some(bits)) => {
                    if let (Some(curves), Some((verdict, why))) = (graded.curves, graded.off_list) {
                        let name = name.to_ascii_uppercase();
                        if !curves.contains(&name.as_str()) {
                            return Evaluation {
                                verdict,
                                reference: row.reference.to_owned(),
                                rationale: format!("{name}: {why}"),
                                basis: Basis::Literal,
                                deadline: unknown.deadline,
                                declaration_only: false,
                                remediation: None,
                            };
                        }
                    }
                    bits.get()
                }
                _ => return unknown,
            },
            Size::Modulus => return unknown,
        };
        let Some(tier) = graded.tiers.iter().find(|tier| bits >= tier.min_bits) else {
            let floor = graded.tiers.last().map_or(0, |tier| tier.min_bits);
            return Evaluation {
                verdict: Verdict::NonCompliant,
                reference: row.reference.to_owned(),
                rationale: format!(
                    "{bits} bits stated, below the explicit minimum of {floor} bits"
                ),
                basis: Basis::Literal,
                deadline: None,
                declaration_only: false,
                remediation: None,
            };
        };
        if let Some(until) = &tier.until {
            if self.as_of > until.date() {
                return self.expired(until, row.reference);
            }
        }
        Evaluation {
            verdict: tier.verdict,
            reference: row.reference.to_owned(),
            rationale: tier.rationale.to_owned(),
            basis: tier.basis,
            deadline: tier.until.as_ref().map(Expiry::date),
            declaration_only: false,
            remediation: None,
        }
    }
}

impl ComplianceRuleSet for StaticProfile {
    fn profile(&self) -> &ComplianceProfile {
        &self.profile
    }

    fn evaluate(&self, finding: &Finding) -> Result<Verdict, CoreError> {
        self.explain(finding).map(|evaluation| evaluation.verdict)
    }

    fn explain(&self, finding: &Finding) -> Result<Evaluation, CoreError> {
        let evaluation = self.explain_candidates(finding)?;
        Ok(with_assumption(finding, evaluation))
    }

    fn requirements(&self) -> &[Requirement] {
        self.requirement_list()
    }
}

impl StaticProfile {
    /// Evaluate the finding, and every other usage it may denote (ADR-037).
    ///
    /// When the artefact does not say what a key is for, the verdicts of the
    /// candidate rows are compared: if they agree the verdict is stated, and if
    /// they differ it is `undetermined` with each candidate and its reason listed.
    /// Never a pick of the convenient one.
    fn explain_candidates(&self, finding: &Finding) -> Result<Evaluation, CoreError> {
        let primary = self.explain_one(finding)?;
        if finding.alternatives.is_empty() {
            return Ok(primary);
        }
        let mut candidates = vec![(finding.algorithm.clone(), primary)];
        for alternative in &finding.alternatives {
            let mut other = finding.clone();
            other.algorithm = alternative.clone();
            other.alternatives = Vec::new();
            candidates.push((alternative.clone(), self.explain_one(&other)?));
        }
        Ok(combine_candidates(candidates))
    }

    fn explain_one(&self, finding: &Finding) -> Result<Evaluation, CoreError> {
        // A built-in table cannot hold two rows for one primitive: an invariant
        // test rejects that at build time, so ProfileConflict is unreachable
        // here. It stays in the trait signature for profiles loaded from disk.
        let Some(row) = self.row(&finding.algorithm) else {
            return Ok(Evaluation {
                verdict: Verdict::NotApplicable,
                reference: format!("{} carries no row for this primitive", self.profile),
                rationale: "the profile is silent".to_owned(),
                basis: Basis::Literal,
                deadline: None,
                declaration_only: false,
                remediation: None,
            });
        };
        let evaluation = if let Some(graded) = graded_of(&self.profile, row.id) {
            self.grade(row, graded, finding)
        } else {
            Evaluation {
                verdict: row.verdict,
                reference: row.reference.to_owned(),
                rationale: row.rationale.to_owned(),
                basis: row.basis,
                deadline: None,
                declaration_only: false,
                remediation: None,
            }
        };
        Ok(self.with_remediation(&finding.algorithm, evaluation))
    }

    fn requirement_list(&self) -> &[Requirement] {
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

/// Combine the evaluations of every candidate usage of one finding (ADR-037).
///
/// A verdict is stated only when every candidate gives it; otherwise the
/// result is `undetermined` and lists each candidate with its reason.
fn combine_candidates(candidates: Vec<(AlgorithmId, Evaluation)>) -> Evaluation {
    let verdict = candidates.first().map(|(_, e)| e.verdict);
    let agree = candidates.iter().all(|(_, e)| Some(e.verdict) == verdict);
    let listed: Vec<String> = candidates
        .iter()
        .map(|(id, e)| format!("{id}: {} ({})", e.verdict, e.rationale))
        .collect();
    let mut references: Vec<&str> = Vec::new();
    for (_, evaluation) in &candidates {
        if !references.contains(&evaluation.reference.as_str()) {
            references.push(evaluation.reference.as_str());
        }
    }
    let reference = references.join(" ; ");
    let deadline = candidates.iter().filter_map(|(_, e)| e.deadline).min();
    if agree {
        let interpreted = candidates
            .iter()
            .any(|(_, e)| e.basis == Basis::Interpretation);
        let declared = candidates
            .iter()
            .any(|(_, e)| e.basis == Basis::DeclaredContext);
        let declaration_only = candidates.iter().all(|(_, e)| e.declaration_only);
        let remediation = combine_remediations(&candidates);
        return Evaluation {
            verdict: verdict.unwrap_or(Verdict::Undetermined),
            reference,
            rationale: format!(
                "usage not declared; every candidate usage gives the same verdict - {}",
                listed.join("; ")
            ),
            basis: if interpreted {
                Basis::Interpretation
            } else if declared {
                Basis::DeclaredContext
            } else {
                Basis::Literal
            },
            deadline,
            declaration_only,
            remediation,
        };
    }
    Evaluation {
        verdict: Verdict::Undetermined,
        reference,
        rationale: format!(
            "usage not declared and the candidate usages differ - {}",
            listed.join("; ")
        ),
        basis: Basis::Literal,
        deadline,
        // Ambiguous usage is not a declaration-only result: it blocks.
        declaration_only: false,
        remediation: None,
    }
}

/// Combine profile remediations when every candidate usage carries one.
fn combine_remediations(candidates: &[(AlgorithmId, Evaluation)]) -> Option<ProfileRemediation> {
    let items: Vec<(&AlgorithmId, &ProfileRemediation)> = candidates
        .iter()
        .filter_map(|(id, e)| e.remediation.as_ref().map(|r| (id, r)))
        .collect();
    if items.len() != candidates.len() {
        return None;
    }
    let (_, first) = items.first().copied()?;
    if items
        .iter()
        .all(|(_, r)| r.recommendation == first.recommendation && r.reference == first.reference)
    {
        return Some(first.clone());
    }
    let recommendation = items
        .iter()
        .map(|(id, r)| format!("For {id}: {}", r.recommendation))
        .collect::<Vec<_>>()
        .join("; ");
    let mut refs: Vec<&str> = Vec::new();
    for (_, r) in &items {
        if !refs.contains(&r.reference.as_str()) {
            refs.push(r.reference.as_str());
        }
    }
    Some(ProfileRemediation {
        recommendation,
        reference: refs.join(" ; "),
    })
}

impl StaticProfile {
    /// Attach profile-specific remediation guidance when the verdict calls for
    /// action and the profile's primary standard literally states a target
    /// (ADR-049).
    fn with_remediation(&self, algorithm: &AlgorithmId, mut evaluation: Evaluation) -> Evaluation {
        evaluation.remediation = self.remediation_for(algorithm, evaluation.verdict);
        evaluation
    }

    fn remediation_for(
        &self,
        algorithm: &AlgorithmId,
        verdict: Verdict,
    ) -> Option<ProfileRemediation> {
        if !matches!(
            verdict,
            Verdict::NonCompliant | Verdict::Transitional | Verdict::RecommendationNotMet
        ) {
            return None;
        }
        let resolved = self.registry.resolve(algorithm.as_str())?;
        let canonical = resolved.id.as_str();
        let is_tls = matches!(
            canonical,
            "SSL-2.0" | "SSL-3.0" | "TLS-1.0" | "TLS-1.1" | "TLS-1.2" | "TLS-1.3"
        );
        let is_ssh = matches!(canonical, "SSH-1" | "SSH-2");

        let (recommendation, reference) = match (&self.profile, resolved.primitive) {
            // ANSSI-PG-083 v3.00 (2026-03-20) & ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26)
            (ComplianceProfile::Anssi2026, Primitive::KeyExchange) => (
                "Hybridise ML-KEM-768 (or ML-KEM-512, ML-KEM-768 preferred; or FrodoKEM-976/-640)                  with a conformant classical key-establishment mechanism (ECIES-KEM/ECDHE on a                  conformant curve or RSAES-OAEP/DH meeting factoring/discrete-log rules);                  standalone ML-KEM or FrodoKEM breaches RegleSecuAsym",
                "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (RegleSecuAsym, ReglePQSecuAsym,                  Modes d hybridation conformes) and 2.2.2",
            ),
            (ComplianceProfile::Anssi2026, Primitive::Signature) => (
                "Hybridise ML-DSA (FIPS 204) with a conformant classical signature (RSA-SSA-PSS                  or ECDSA on FRP256v1/P-256/P-384/P-521), or use standalone SLH-DSA (FIPS 205),                  which conforms to RegleSecuAsym and ReglePQSecuAsym without hybridisation",
                "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.2 (RegleSecuAsym, ReglePQSecuAsym,                  Modes d hybridation conformes) and 2.2.3",
            ),
            (ComplianceProfile::Anssi2026, Primitive::Symmetric) => (
                "Migrate to AES-256 (meets RegleTailleCleSym and RecoPQTailleCleSym when                  post-quantum security is targeted; AES-128 meets classical rules only)",
                "ANSSI-PG-083 v3.00 (2026-03-20), sections 2.1.1 (RegleTailleCleSym,                  RecoPQTailleCleSym) and 2.1.2 (ReglePrimChiffBloc, RecoPQPrimChiffBloc)",
            ),
            (ComplianceProfile::Anssi2026, Primitive::Hash) => (
                "Migrate to SHA-384, SHA-512, SHA3-384, or SHA3-512 (384-bit or larger digest                  meets RegleHachage and RecoPQHachage)",
                "ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage, RecoPQHachage)",
            ),
            (ComplianceProfile::Anssi2026, Primitive::Protocol) if is_tls => (
                "Migrate to TLS 1.3 (preferred per R3; TLS 1.2 is accepted only with conformant                  cipher suites and parameters)",
                "ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3 et R4",
            ),

            // NIST FIPS 203/204/205, NIST IR 8547 (2026-10), NIST SP 800-52 Rev. 2 (2019-08)
            (ComplianceProfile::NistFips203, Primitive::KeyExchange) => (
                "Migrate to ML-KEM (FIPS 203: ML-KEM-768 or ML-KEM-1024; ML-KEM-512 for                  category 1), standalone or in an approved hybrid key establishment",
                "FIPS 203 (2024-08-13); NIST IR 8547 (2026-10), sections 3.2.1 and 4.1.2, table 5",
            ),
            (ComplianceProfile::NistFips203, Primitive::Signature) => (
                "Migrate to ML-DSA (FIPS 204: ML-DSA-44, ML-DSA-65, or ML-DSA-87), SLH-DSA                  (FIPS 205), or stateful hash-based LMS/XMSS (NIST SP 800-208)",
                "FIPS 204 (2024-08-13); FIPS 205 (2024-08-13); NIST SP 800-208 (2020-10);                  NIST IR 8547 (2026-10), section 4.1.1, table 3",
            ),
            (ComplianceProfile::NistFips203, Primitive::Symmetric) => (
                "Migrate to AES-128, AES-192, or AES-256 (FIPS 197)",
                "FIPS 197 (2023-05-09, updated edition); NIST IR 8547 (2026-10), section 4.1.3,                  table 6",
            ),
            (ComplianceProfile::NistFips203, Primitive::Hash) => (
                "Migrate to SHA-256, SHA-384, SHA-512, or SHA-3 (FIPS 180-4 / FIPS 202)",
                "NIST IR 8547 (2026-10), section 4.1.3, table 8",
            ),
            (ComplianceProfile::NistFips203, Primitive::Protocol) if is_tls => (
                "Migrate to TLS 1.3 (or TLS 1.2 with approved cipher suites)",
                "NIST SP 800-52 Rev. 2 (2019-08), section 3.1",
            ),

            // BSI TR-02102-1 / -2 / -4 (2026-01)
            (ComplianceProfile::Bsi2026, Primitive::KeyExchange) => (
                "Hybridise ML-KEM-768 or ML-KEM-1024 (or FrodoKEM-976/-1344, Classic McEliece                  460896/6688128/8192128) with a recommended classical key-agreement mechanism                  using a combiner from table 2.1",
                "BSI TR-02102-1 (2026-01), sections 2.1, 2.2 and 2.4, tables 2.1, 2.2 and 2.5-2.7",
            ),
            (ComplianceProfile::Bsi2026, Primitive::Signature) => (
                "Combine ML-DSA-65 or ML-DSA-87 with a recommended classical signature, or use                  SLH-DSA (192 or 256 parameter sets) or stateful LMS/XMSS where safe state                  management is guaranteed",
                "BSI TR-02102-1 (2026-01), sections 5.3.4 and 5.3.4.1-5.3.4.3, tables 5.6-5.8",
            ),
            (ComplianceProfile::Bsi2026, Primitive::Symmetric) => (
                "Migrate to AES-128, AES-192, or AES-256 (AES-256 recommended for long-term                  post-quantum security)",
                "BSI TR-02102-1 (2026-01), section 3.1, table 3.1",
            ),
            (ComplianceProfile::Bsi2026, Primitive::Hash) => (
                "Migrate to SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, or SHA3-512                  (384-bit or larger digest advised for long-term collision resistance)",
                "BSI TR-02102-1 (2026-01), section 4, table 4.1",
            ),
            (ComplianceProfile::Bsi2026, Primitive::Protocol) if is_tls => (
                "Migrate to TLS 1.3 (preferred and recommended up to 2032+; TLS 1.2 is                  recommended only until the end of 2031)",
                "BSI TR-02102-2 (2026-01), section 3.2, table 2",
            ),
            (ComplianceProfile::Bsi2026, Primitive::Protocol) if is_ssh => (
                "Migrate to SSH-2 with recommended key-exchange and host-key algorithms",
                "BSI TR-02102-4 (2026-01), section 3.2",
            ),

            // NSA CNSA 2.0 FAQ v2.2 (2026-10)
            (ComplianceProfile::Cnsa2, Primitive::KeyExchange) => (
                "Migrate to ML-KEM-1024 (required for all classification levels)",
                "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
            ),
            (ComplianceProfile::Cnsa2, Primitive::Signature) => (
                "Migrate to ML-DSA-87 for general-purpose signatures, or LMS/XMSS per NIST \
                 SP 800-208 for firmware and software signing only",
                "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table; \
                 section « CNSA 2.0 »",
            ),
            (ComplianceProfile::Cnsa2, Primitive::Symmetric) => (
                "Migrate to AES-256 (256-bit keys required for all classification levels)",
                "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
            ),
            (ComplianceProfile::Cnsa2, Primitive::Hash) => (
                "Migrate to SHA-384 or SHA-512 (required for all classification levels)",
                "NSA CNSA 2.0 FAQ v2.2 (2026-10), section « Background », algorithm table",
            ),

            _ => return None,
        };

        Some(ProfileRemediation {
            recommendation: recommendation.to_owned(),
            reference: reference.to_owned(),
        })
    }
}

/// Apply a documented default (ADR-037): the verdict then leans on the tool's
/// reading, whatever the clause says, so the basis becomes `interpretation`.
fn with_assumption(finding: &Finding, mut evaluation: Evaluation) -> Evaluation {
    if let Some(assumption) = &finding.assumption {
        evaluation.basis = Basis::Interpretation;
        evaluation.rationale = format!("{} [assumption: {assumption}]", evaluation.rationale);
    }
    evaluation
}

/// Candidate usage of an ambiguous finding whose kind matches the declared
/// hybrid counterpart: the signature usage for ML-DSA, SLH-DSA, LMS or XMSS,
/// the key-establishment usage for ML-KEM or FrodoKEM. `BNone` when the
/// counterpart is unknown or no candidate has that kind.
fn counterpart_usage(finding: &Finding, counterpart: &str) -> Option<AlgorithmId> {
    let wants_signature = if PQ_SIGNATURE_COUNTERPARTS.contains(&counterpart) {
        true
    } else if counterpart.starts_with("ML-KEM") || counterpart.starts_with("FRODOKEM") {
        false
    } else {
        return None;
    };
    std::iter::once(&finding.algorithm)
        .chain(finding.alternatives.iter())
        .find(|id| {
            let id = id.as_str();
            let signature = ANSSI_CLASSICAL_SIGNATURES.contains(&id);
            let key_establishment = KEY_ESTABLISHMENT_USAGES.contains(&id);
            (signature || key_establishment) && signature == wants_signature
        })
        .cloned()
}

/// Classical key-establishment usages a declaration may resolve to.
const KEY_ESTABLISHMENT_USAGES: &[&str] = &["RSA-KEY-TRANSPORT", "ECDH", "DH", "X25519", "X448"];

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{StaticProfile, ANSSI_2026, BSI_TR_02102, CNSA_2_0, NIST_FIPS_203};
    use crate::registry::normalise;
    use crate::StaticRegistry;
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_core::compliance::{
        Basis, ComplianceProfile, ComplianceRuleSet, Evaluation, ProfileId, ReferenceDate, Verdict,
    };
    use pqc_core::detector::DetectorKind;
    use pqc_core::finding::{Finding, FindingId, KeyStrength, Location, RiskScore, Severity};
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    fn finding(algorithm: &str) -> Finding {
        Finding {
            id: FindingId::new("TEST-0001"),
            detector: DetectorKind::StaticSource,
            alternatives: Vec::new(),
            assumption: None,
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
        for rows in [ANSSI_2026, NIST_FIPS_203, BSI_TR_02102, CNSA_2_0] {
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
        for (name, rows) in [
            ("anssi-2026", ANSSI_2026),
            ("nist-fips-203", NIST_FIPS_203),
            ("bsi-tr-02102-1", BSI_TR_02102),
            ("cnsa-2.0", CNSA_2_0),
        ] {
            let covered: BTreeSet<&str> = rows.iter().map(|row| row.id).collect();
            let missing: Vec<&&str> = known.difference(&covered).collect();
            assert!(missing.is_empty(), "{name} says nothing about {missing:?}");
        }
    }

    #[test]
    fn every_identifier_is_already_normalised() {
        // evaluate() normalises what it is given; a row that is not already
        // normalised would silently never match.
        for rows in [ANSSI_2026, NIST_FIPS_203, BSI_TR_02102, CNSA_2_0] {
            for row in rows {
                assert_eq!(normalise(row.id), row.id);
            }
        }
    }

    #[test]
    fn a_profile_never_holds_two_rows_for_one_primitive() {
        for rows in [ANSSI_2026, NIST_FIPS_203, BSI_TR_02102, CNSA_2_0] {
            let ids: BTreeSet<&str> = rows.iter().map(|row| row.id).collect();
            assert_eq!(ids.len(), rows.len(), "a primitive is covered twice");
        }
    }

    #[test]
    fn every_row_cites_a_dated_edition() {
        for rows in [ANSSI_2026, NIST_FIPS_203, BSI_TR_02102, CNSA_2_0] {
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
            // The profile may cite more clauses than the table (the rule, the
            // dated recommendation, the post-quantum rule), never a disjoint set.
            let table_sections = sections(table);
            let cited = sections(cited);
            assert!(
                cited.is_empty() || cited.iter().any(|section| table_sections.contains(section)),
                "{}: the profile cites sections {cited:?}, the table cites {table_sections:?}",
                row.id
            );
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
    fn an_unpublished_standard_is_not_cleared() {
        // FIPS 206 and the HQC standard do not exist yet: no frame may call
        // them compliant.
        for profile in [
            ComplianceProfile::Anssi2026,
            ComplianceProfile::NistFips203,
            ComplianceProfile::Bsi2026,
            ComplianceProfile::Cnsa2,
        ] {
            for id in ["FN-DSA", "HQC"] {
                assert_ne!(verdict(&profile, id), Verdict::Compliant, "{id}");
            }
        }
    }

    fn date(text: &str) -> ReferenceDate {
        ReferenceDate::parse(text).expect("a valid date")
    }

    fn explain_at(
        profile: &ComplianceProfile,
        algorithm: &str,
        strength: KeyStrength,
        as_of: &str,
    ) -> Evaluation {
        let mut sample = finding(algorithm);
        sample.strength = strength;
        StaticProfile::for_profile(profile)
            .expect("built-in profile")
            .with_as_of(date(as_of))
            .explain(&sample)
            .expect("a built-in table never conflicts")
    }

    fn bits(value: u32) -> KeyStrength {
        KeyStrength::Bits(NonZeroU32::new(value).expect("non-zero"))
    }

    fn curve(name: &str, size: u32) -> KeyStrength {
        KeyStrength::NamedCurve {
            name: name.to_owned(),
            bits: NonZeroU32::new(size).expect("non-zero"),
        }
    }

    #[test]
    fn every_dated_clause_is_a_real_day() {
        // Expiry::date falls back to today on an impossible literal; this test
        // makes that fallback unreachable.
        for profile in [
            ComplianceProfile::Anssi2026,
            ComplianceProfile::NistFips203,
            ComplianceProfile::Bsi2026,
            ComplianceProfile::Cnsa2,
        ] {
            for row in StaticProfile::for_profile(&profile).expect("built-in").rows {
                let Some(graded) = super::graded_of(&profile, row.id) else {
                    continue;
                };
                let expiries = graded
                    .global
                    .iter()
                    .chain(graded.tiers.iter().filter_map(|tier| tier.until.as_ref()));
                for expiry in expiries {
                    let (y, m, d) = expiry.last_day;
                    assert!(
                        ReferenceDate::new(y, m, d).is_some(),
                        "{profile} {}",
                        row.id
                    );
                }
            }
        }
    }

    #[test]
    fn anssi_reads_its_rsa_rule_by_date_and_size() {
        let p = &ComplianceProfile::Anssi2026;
        // RegleFactorisation.1: 2048 bits until the end of 2030.
        let e = explain_at(p, "RSA-SIGNATURE", bits(2048), "2026-12-13");
        assert_eq!(e.verdict, Verdict::Transitional);
        assert_eq!(e.deadline, Some(date("2030-12-31")));
        // RegleFactorisation.2: 3072 bits from 2031.
        assert_eq!(
            explain_at(p, "RSA-SIGNATURE", bits(2048), "2031-01-01").verdict,
            Verdict::NonCompliant
        );
        assert_eq!(
            explain_at(p, "RSA-SIGNATURE", bits(1024), "2026-12-13").verdict,
            Verdict::NonCompliant
        );
        // ReglePQSecuAsym binds only when post-quantum security is targeted:
        // a conformant size is a missed recommendation, flagged as interpreted.
        let e = explain_at(p, "RSA-SIGNATURE", bits(3072), "2026-12-13");
        assert_eq!(e.verdict, Verdict::RecommendationNotMet);
        assert_eq!(e.basis, Basis::Interpretation);
        assert_eq!(
            explain_at(p, "RSA-SIGNATURE", KeyStrength::Unknown, "2026-12-13").verdict,
            Verdict::Undetermined
        );
        assert_eq!(
            explain_at(p, "ECDSA", curve("P-224", 224), "2026-12-13").verdict,
            Verdict::NonCompliant
        );
    }

    #[test]
    fn anssi_does_not_clear_x25519_it_never_names() {
        let p = &ComplianceProfile::Anssi2026;
        let e = explain_at(p, "X25519MLKEM768", KeyStrength::Unknown, "2026-12-13");
        assert_eq!(e.verdict, Verdict::Undetermined);
        assert_eq!(e.basis, Basis::Interpretation);
        assert_eq!(verdict(p, "SECP256R1MLKEM768"), Verdict::Compliant);
        assert_eq!(verdict(p, "ML-KEM-768"), Verdict::NonCompliant);
    }

    #[test]
    fn nist_approves_quantum_vulnerable_algorithms_until_2035() {
        let p = &ComplianceProfile::NistFips203;
        let e = explain_at(p, "RSA-SIGNATURE", bits(2048), "2026-12-13");
        assert_eq!(e.verdict, Verdict::Transitional);
        assert_eq!(e.deadline, Some(date("2035-12-31")));
        assert_eq!(
            explain_at(p, "RSA-SIGNATURE", bits(1024), "2026-12-13").verdict,
            Verdict::NonCompliant
        );
        // Disallowed after 2035, whatever the size and even when unstated.
        for strength in [bits(4096), KeyStrength::Unknown] {
            assert_eq!(
                explain_at(p, "RSA-SIGNATURE", strength, "2036-01-01").verdict,
                Verdict::NonCompliant
            );
        }
        assert_eq!(
            explain_at(p, "ED25519", KeyStrength::Unknown, "2026-12-13").verdict,
            Verdict::Transitional
        );
        // « ML-KEM is the only approved post-quantum key-establishment scheme ».
        assert_eq!(verdict(p, "FRODOKEM"), Verdict::NonCompliant);
    }

    #[test]
    fn bsi_separates_absence_from_prohibition() {
        let p = &ComplianceProfile::Bsi2026;
        // Absent from the tables: a recommendation the code does not follow.
        for id in ["MD5", "3DES", "RC4", "ED25519", "ML-KEM-512", "ML-DSA-44"] {
            assert_eq!(verdict(p, id), Verdict::RecommendationNotMet, "{id}");
        }
        // « niemals »: an explicit prohibition.
        assert_eq!(verdict(p, "SHA-1"), Verdict::NonCompliant);
        // Below the stated minimum, or past the dated recommendation.
        assert_eq!(
            explain_at(p, "RSA-KEY-TRANSPORT", bits(2048), "2026-12-13").verdict,
            Verdict::NonCompliant
        );
        assert_eq!(
            explain_at(p, "RSA-KEY-TRANSPORT", bits(3072), "2026-12-13").verdict,
            Verdict::Transitional
        );
        assert_eq!(
            explain_at(p, "RSA-KEY-TRANSPORT", bits(3072), "2032-01-01").verdict,
            Verdict::NonCompliant
        );
        // Table B.3 names only brainpool curves.
        assert_eq!(
            explain_at(p, "ECDH", curve("P-256", 256), "2026-12-13").verdict,
            Verdict::RecommendationNotMet
        );
        assert_eq!(
            explain_at(p, "ECDH", curve("brainpoolP256r1", 256), "2026-12-13").verdict,
            Verdict::Transitional
        );
    }

    #[test]
    fn cnsa_keeps_cnsa_1_0_until_2031_and_rejects_the_rest() {
        let p = &ComplianceProfile::Cnsa2;
        let e = explain_at(p, "RSA-SIGNATURE", bits(3072), "2026-12-13");
        assert_eq!(e.verdict, Verdict::Transitional);
        assert_eq!(e.deadline, Some(date("2031-12-31")));
        assert_eq!(
            explain_at(p, "RSA-SIGNATURE", bits(3072), "2032-01-01").verdict,
            Verdict::NonCompliant
        );
        assert_eq!(
            explain_at(p, "RSA-SIGNATURE", bits(2048), "2026-12-13").verdict,
            Verdict::NonCompliant
        );
        assert_eq!(
            explain_at(p, "ECDH", curve("P-384", 384), "2026-12-13").verdict,
            Verdict::Transitional
        );
        assert_eq!(
            explain_at(p, "ECDH", curve("P-256", 256), "2026-12-13").verdict,
            Verdict::NonCompliant
        );
        for id in [
            "FRODOKEM",
            "CLASSIC-MCELIECE",
            "HQC",
            "SLH-DSA",
            "ML-KEM-768",
            "SHA-256",
        ] {
            assert_eq!(verdict(p, id), Verdict::NonCompliant, "{id}");
        }
        assert_eq!(verdict(p, "ML-KEM-1024"), Verdict::Compliant);
        assert_eq!(verdict(p, "LMS"), Verdict::Undetermined);
    }

    #[test]
    fn protocol_versions_follow_the_text_that_names_them() {
        // ADR-038. A verdict only where a primary text covers the version.
        let anssi = &ComplianceProfile::Anssi2026;
        let nist = &ComplianceProfile::NistFips203;
        let bsi = &ComplianceProfile::Bsi2026;
        let cnsa = &ComplianceProfile::Cnsa2;
        for id in ["SSL-2.0", "SSL-3.0", "TLS-1.0", "TLS-1.1"] {
            assert_eq!(verdict(anssi, id), Verdict::NonCompliant, "{id}");
        }
        assert_eq!(verdict(anssi, "TLS-1.3"), Verdict::Compliant);
        // R3: TLS 1.2 is accepted under conditions evaluated by their own findings.
        assert_eq!(verdict(anssi, "TLS-1.2"), Verdict::Compliant);
        let tls12 = explain_at(anssi, "TLS-1.2", KeyStrength::Unknown, "2026-12-14");
        assert_eq!(tls12.basis, Basis::Interpretation);
        assert!(tls12.rationale.contains("Caveat"));
        assert!(tls12.rationale.contains("predates"));
        // SP 800-52r2 section 3.1.
        assert_eq!(verdict(nist, "SSL-3.0"), Verdict::NonCompliant);
        assert_eq!(verdict(nist, "TLS-1.0"), Verdict::Undetermined);
        assert_eq!(verdict(nist, "TLS-1.1"), Verdict::RecommendationNotMet);
        assert_eq!(verdict(nist, "TLS-1.2"), Verdict::Compliant);
        // BSI: absence from the table is not a prohibition (ADR-027).
        assert_eq!(verdict(bsi, "TLS-1.0"), Verdict::RecommendationNotMet);
        assert_eq!(verdict(bsi, "TLS-1.3"), Verdict::Compliant);
        assert_eq!(verdict(bsi, "SSH-2"), Verdict::Compliant);
        assert_eq!(verdict(bsi, "SSH-1"), Verdict::RecommendationNotMet);
        let now = explain_at(bsi, "TLS-1.2", KeyStrength::Unknown, "2026-12-14");
        assert_eq!(now.verdict, Verdict::Transitional);
        assert_eq!(now.deadline, Some(date("2031-12-31")));
        assert_eq!(
            explain_at(bsi, "TLS-1.2", KeyStrength::Unknown, "2032-01-01").verdict,
            Verdict::NonCompliant
        );
        // No text read for these: stated as such, never a verdict.
        for id in ["TLS-1.2", "TLS-1.3", "SSL-3.0", "SSH-1", "SSH-2"] {
            assert_eq!(verdict(cnsa, id), Verdict::NotApplicable, "{id}");
        }
        for id in ["SSH-1", "SSH-2"] {
            assert_eq!(verdict(anssi, id), Verdict::NotApplicable, "{id}");
            assert_eq!(verdict(nist, id), Verdict::NotApplicable, "{id}");
        }
    }

    #[test]
    fn ssh_hybrids_are_not_ml_kem_alone() {
        let anssi = &ComplianceProfile::Anssi2026;
        // ML-KEM-768 alone is non compliant under ANSSI; the hybrid is not
        // declared so, and the tool does not invent it: the verdict is open.
        assert_eq!(verdict(anssi, "ML-KEM-768"), Verdict::NonCompliant);
        let hybrid = explain_at(
            anssi,
            "mlkem768x25519-sha256",
            KeyStrength::Unknown,
            "2026-12-14",
        );
        assert_eq!(hybrid.verdict, Verdict::Undetermined);
        assert_eq!(hybrid.basis, Basis::Interpretation);
        assert_eq!(
            verdict(anssi, "sntrup761x25519-sha512@openssh.com"),
            Verdict::Undetermined
        );
        assert_eq!(
            verdict(&ComplianceProfile::Cnsa2, "mlkem768x25519-sha256"),
            Verdict::NonCompliant
        );
        // NIST: the SSH combiner (SHA-256 of the concatenation, then the
        // SP 800-135 SSH KDF) is not literally an SP 800-56C derivation on Z'.
        let nist = explain_at(
            &ComplianceProfile::NistFips203,
            "mlkem768x25519-sha256",
            KeyStrength::Unknown,
            "2026-12-14",
        );
        assert_eq!(nist.verdict, Verdict::Undetermined);
        assert_eq!(nist.basis, Basis::Interpretation);
        assert!(nist.rationale.contains("SP 800-56C"));
    }

    /// Golden table: every (profile, primitive) pair, its verdict at two
    /// reference dates for a finding that states no size, its basis and its
    /// citation. Any change to a verdict shows up as a reviewed diff of
    /// `tests/golden/verdicts.tsv`; regenerate with `PQC_BLESS=1 cargo test`.
    #[test]
    fn verdicts_match_the_reviewed_golden_table() {
        let mut rendered = String::from(
            "# profile\tprimitive\tverdict@2026-12-13\tverdict@2036-01-01\tbasis\tdeadline\treference\trationale\n",
        );
        for profile in [
            ComplianceProfile::Anssi2026,
            ComplianceProfile::NistFips203,
            ComplianceProfile::Bsi2026,
            ComplianceProfile::Cnsa2,
        ] {
            for row in StaticProfile::for_profile(&profile).expect("built-in").rows {
                let now = explain_at(&profile, row.id, KeyStrength::Unknown, "2026-12-13");
                let later = explain_at(&profile, row.id, KeyStrength::Unknown, "2036-01-01");
                let deadline = now.deadline.map(|d| d.to_string()).unwrap_or_default();
                rendered.push_str(&format!(
                    "{profile}\t{}\t{}\t{}\t{}\t{deadline}\t{}\t{}\n",
                    row.id, now.verdict, later.verdict, now.basis, now.reference, now.rationale
                ));
            }
        }
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/verdicts.tsv");
        if std::env::var_os("PQC_BLESS").is_some() {
            std::fs::write(&path, &rendered).expect("golden table written");
            return;
        }
        let golden = std::fs::read_to_string(&path).expect("golden table present");
        for (line, (want, got)) in golden.lines().zip(rendered.lines()).enumerate() {
            assert_eq!(want, got, "golden table line {}", line + 1);
        }
        assert_eq!(golden.lines().count(), rendered.lines().count());
    }
    /// Golden table for declared-context resolution (ADR-030): every ANSSI row
    /// under `pq_targeted = true` and `false`, at 2026-12-13, for a finding
    /// that states no size. Regenerate with `PQC_BLESS=1 cargo test`.
    #[test]
    fn declared_context_verdicts_match_the_reviewed_golden_table() {
        let mut rendered = String::from(
            "# profile\tprimitive\tpq_targeted\tverdict\tbasis\treference\trationale\n",
        );
        let profile = ComplianceProfile::Anssi2026;
        let rules = StaticProfile::for_profile(&profile)
            .expect("built-in")
            .with_as_of(date("2026-12-13"));
        for row in rules.rows {
            for targeted in [true, false] {
                let got = rules
                    .explain_declared(
                        &finding(row.id),
                        Some(targeted),
                        "pqc.toml (component golden)",
                    )
                    .expect("a built-in table never conflicts");
                rendered.push_str(&format!(
                    "{profile}\t{}\t{targeted}\t{}\t{}\t{}\t{}\n",
                    row.id, got.verdict, got.basis, got.reference, got.rationale
                ));
            }
            // Declared hybridisation (ADR-030): same kind, and the other kind.
            for counterpart in ["ML-KEM-768", "ML-DSA-65"] {
                let got = rules
                    .explain_declared_hybrid(
                        &finding(row.id),
                        Some(true),
                        "pqc.toml (component golden)",
                        Some(counterpart),
                    )
                    .expect("a built-in table never conflicts");
                rendered.push_str(&format!(
                    "{profile}\t{}\ttrue, hybrid_with {counterpart}\t{}\t{}\t{}\t{}\n",
                    row.id, got.verdict, got.basis, got.reference, got.rationale
                ));
            }
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/verdicts-context.tsv");
        if std::env::var_os("PQC_BLESS").is_some() {
            std::fs::write(&path, &rendered).expect("golden table written");
            return;
        }
        let golden = std::fs::read_to_string(&path).expect("golden table present");
        for (line, (want, got)) in golden.lines().zip(rendered.lines()).enumerate() {
            assert_eq!(want, got, "context golden table line {}", line + 1);
        }
        assert_eq!(golden.lines().count(), rendered.lines().count());
    }

    #[test]
    fn declared_hybrid_applies_adr_037_alternatives_and_assumption() {
        let rules = StaticProfile::for_profile(&ComplianceProfile::Anssi2026)
            .expect("built-in")
            .with_as_of(date("2026-12-13"));
        // Usage unknown (RSA signature or key transport), with a documented
        // default: the declared counterpart ML-KEM-768 is a key
        // establishment, so the usage is resolved as RSA-KEY-TRANSPORT and
        // the result rests on the declaration (declaration-only, ADR-034).
        let mut ambiguous = finding("RSA-SIGNATURE");
        ambiguous.alternatives = vec![AlgorithmId::new("RSA-KEY-TRANSPORT")];
        ambiguous.assumption = Some("documented provider default".to_owned());
        let got = rules
            .explain_declared_hybrid(
                &ambiguous,
                Some(true),
                "pqc.toml (component t)",
                Some("ML-KEM-768"),
            )
            .expect("a built-in table never conflicts");
        assert_eq!(got.basis, Basis::DeclaredContext, "{got:?}");
        assert!(
            got.rationale.contains("resolved as RSA-KEY-TRANSPORT"),
            "{got:?}"
        );
        assert!(
            got.rationale
                .contains("[provider default not used: documented provider default]"),
            "{got:?}"
        );
        assert_eq!(got.verdict, Verdict::Undetermined, "{got:?}");
        assert!(got.declaration_only, "{got:?}");

        // A signature counterpart resolves the same key as a signature: the
        // declared ML-DSA-65 covers it, again declaration-only.
        let sig = rules
            .explain_declared_hybrid(
                &ambiguous,
                Some(true),
                "pqc.toml (component t)",
                Some("ML-DSA-65"),
            )
            .expect("a built-in table never conflicts");
        assert!(
            sig.rationale.contains("resolved as RSA-SIGNATURE"),
            "{sig:?}"
        );
        assert_eq!(sig.basis, Basis::DeclaredContext, "{sig:?}");
        assert!(sig.declaration_only, "{sig:?}");

        // No counterpart declared: ADR-037 combination, nothing is resolved.
        let no_counterpart = rules
            .explain_declared_hybrid(&ambiguous, Some(true), "pqc.toml (component t)", None)
            .expect("a built-in table never conflicts");
        assert_eq!(
            no_counterpart.basis,
            Basis::Interpretation,
            "{no_counterpart:?}"
        );
        assert!(!no_counterpart.declaration_only, "{no_counterpart:?}");

        // ECC key whose usage is undeclared (ECDSA or ECDH): LMS resolves it
        // as ECDSA.
        let mut ecc = finding("ECDSA");
        ecc.alternatives = vec![AlgorithmId::new("ECDH")];
        let ecc_sig = rules
            .explain_declared_hybrid(&ecc, Some(true), "pqc.toml (component t)", Some("LMS"))
            .expect("a built-in table never conflicts");
        assert!(
            ecc_sig.rationale.contains("resolved as ECDSA"),
            "{ecc_sig:?}"
        );
        assert!(ecc_sig.declaration_only, "{ecc_sig:?}");

        // Unambiguous usage, no assumption: unchanged behaviour.
        let plain = rules
            .explain_declared_hybrid(
                &finding("RSA-KEY-TRANSPORT"),
                Some(true),
                "pqc.toml (component t)",
                Some("ML-KEM-768"),
            )
            .expect("a built-in table never conflicts");
        assert_eq!(plain.basis, Basis::DeclaredContext, "{plain:?}");
        assert!(plain.declaration_only, "{plain:?}");
    }

    #[test]
    fn undeclared_context_changes_nothing() {
        for profile in [
            ComplianceProfile::Anssi2026,
            ComplianceProfile::NistFips203,
            ComplianceProfile::Bsi2026,
            ComplianceProfile::Cnsa2,
        ] {
            let rules = StaticProfile::for_profile(&profile).expect("built-in");
            for row in rules.rows {
                let sample = finding(row.id);
                assert_eq!(
                    rules
                        .explain_declared(&sample, None, "x")
                        .expect("no conflict"),
                    rules.explain(&sample).expect("no conflict")
                );
            }
        }
    }

    #[test]
    fn pq_targeted_only_moves_anssi() {
        let rules = StaticProfile::for_profile(&ComplianceProfile::Bsi2026).expect("built-in");
        let sample = finding("ECDSA");
        assert_eq!(
            rules
                .explain_declared(&sample, Some(true), "x")
                .expect("no conflict"),
            rules.explain(&sample).expect("no conflict")
        );
        let anssi = StaticProfile::for_profile(&ComplianceProfile::Anssi2026).expect("built-in");
        let resolved = anssi
            .explain_declared(&sample, Some(true), "x")
            .expect("no conflict");
        assert_eq!(resolved.verdict, Verdict::NonCompliant);
        assert_eq!(resolved.basis, Basis::DeclaredContext);
        assert!(resolved.reference.contains("section 2.2"));
    }

    #[test]
    fn remediation_is_profile_specific_and_omitted_when_compliant_or_not_applicable() {
        let as_of = ReferenceDate::parse("2026-12-20").expect("date");
        let check = |profile: ComplianceProfile, id: &str, strength: KeyStrength| {
            let engine = StaticProfile::for_profile(&profile)
                .expect("built-in")
                .with_as_of(as_of);
            let mut f = finding(id);
            f.strength = strength;
            engine.explain(&f).expect("explain")
        };

        // ANSSI: recommends hybrid ML-KEM / ML-DSA and allows standalone SLH-DSA
        let anssi_kex = check(
            ComplianceProfile::Anssi2026,
            "RSA-KEY-TRANSPORT",
            KeyStrength::Bits(std::num::NonZeroU32::new(2048).expect("bits")),
        );
        let rem = anssi_kex.remediation.as_ref().expect("anssi kex rem");
        assert!(
            rem.recommendation.contains("Hybridise ML-KEM-768"),
            "{rem:?}"
        );
        assert!(rem.reference.contains("ANSSI-PG-083 v3.00"), "{rem:?}");

        let anssi_sig = check(
            ComplianceProfile::Anssi2026,
            "RSA-SIGNATURE",
            KeyStrength::Bits(std::num::NonZeroU32::new(2048).expect("bits")),
        );
        let rem = anssi_sig.remediation.as_ref().expect("anssi sig rem");
        assert!(rem.recommendation.contains("Hybridise ML-DSA"), "{rem:?}");
        assert!(rem.recommendation.contains("standalone SLH-DSA"), "{rem:?}");
        assert!(rem.reference.contains("2.2.3"), "{rem:?}");

        // ANSSI compliant / not-applicable / undetermined -> None
        assert!(check(
            ComplianceProfile::Anssi2026,
            "SLH-DSA",
            KeyStrength::Unknown
        )
        .remediation
        .is_none());
        assert!(check(
            ComplianceProfile::Anssi2026,
            "AES-256-GCM",
            KeyStrength::Unknown
        )
        .remediation
        .is_none());
        assert!(
            check(ComplianceProfile::Anssi2026, "SSH-1", KeyStrength::Unknown)
                .remediation
                .is_none()
        );
        assert!(check(
            ComplianceProfile::Anssi2026,
            "RSA-SIGNATURE",
            KeyStrength::Unknown
        )
        .remediation
        .is_none());

        // ANSSI TLS non-compliant -> SDE-NT-35 remediation
        let anssi_tls = check(
            ComplianceProfile::Anssi2026,
            "TLS-1.0",
            KeyStrength::Unknown,
        );
        let rem = anssi_tls.remediation.as_ref().expect("anssi tls rem");
        assert!(rem.recommendation.contains("TLS 1.3"), "{rem:?}");
        assert!(rem.reference.contains("ANSSI-PA-035"), "{rem:?}");

        // ANSSI pq_targeted = false turns SHA-256 compliant -> remediation cleared
        let anssi_engine = StaticProfile::for_profile(&ComplianceProfile::Anssi2026)
            .expect("anssi")
            .with_as_of(as_of);
        let sha256_default = anssi_engine.explain(&finding("SHA-256")).expect("sha256");
        assert!(sha256_default.remediation.is_some());
        let sha256_no_pq = anssi_engine
            .explain_declared(&finding("SHA-256"), Some(false), "pqc.toml")
            .expect("sha256 declared");
        assert_eq!(sha256_no_pq.verdict, Verdict::Compliant);
        assert!(sha256_no_pq.remediation.is_none());

        // CNSA 2.0: strictly ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512;
        // NEVER recommends SLH-DSA or 128-bit parameters; omits protocols (NotApplicable).
        let cnsa_kex = check(ComplianceProfile::Cnsa2, "ML-KEM-768", KeyStrength::Unknown);
        let rem = cnsa_kex.remediation.as_ref().expect("cnsa kex rem");
        assert!(rem.recommendation.contains("ML-KEM-1024"), "{rem:?}");
        assert!(!rem.recommendation.contains("ML-KEM-512"), "{rem:?}");
        assert!(!rem.recommendation.contains("ML-KEM-768"), "{rem:?}");
        assert!(rem.reference.contains("CNSA 2.0 FAQ v2.2"), "{rem:?}");

        let cnsa_sig = check(ComplianceProfile::Cnsa2, "SLH-DSA", KeyStrength::Unknown);
        let rem = cnsa_sig.remediation.as_ref().expect("cnsa sig rem");
        assert!(rem.recommendation.contains("ML-DSA-87"), "{rem:?}");
        assert!(!rem.recommendation.contains("SLH-DSA"), "{rem:?}");
        assert!(!rem.recommendation.contains("ML-DSA-44"), "{rem:?}");
        assert!(!rem.recommendation.contains("ML-DSA-65"), "{rem:?}");

        let cnsa_sym = check(
            ComplianceProfile::Cnsa2,
            "AES-128-GCM",
            KeyStrength::Unknown,
        );
        let rem = cnsa_sym.remediation.as_ref().expect("cnsa sym rem");
        assert!(rem.recommendation.contains("AES-256"), "{rem:?}");
        assert!(!rem.recommendation.contains("128"), "{rem:?}");

        let cnsa_hash = check(ComplianceProfile::Cnsa2, "SHA-256", KeyStrength::Unknown);
        let rem = cnsa_hash.remediation.as_ref().expect("cnsa hash rem");
        assert!(rem.recommendation.contains("SHA-384 or SHA-512"), "{rem:?}");
        assert!(!rem.recommendation.contains("SHA-256"), "{rem:?}");

        assert!(
            check(ComplianceProfile::Cnsa2, "TLS-1.0", KeyStrength::Unknown)
                .remediation
                .is_none()
        );
        assert!(check(
            ComplianceProfile::Cnsa2,
            "ML-KEM-1024",
            KeyStrength::Unknown
        )
        .remediation
        .is_none());

        // NIST FIPS 203: approves standalone ML-KEM / ML-DSA / SLH-DSA; omits on Compliant/SSH
        let nist_kex = check(
            ComplianceProfile::NistFips203,
            "RSA-KEY-TRANSPORT",
            KeyStrength::Bits(std::num::NonZeroU32::new(2048).expect("bits")),
        );
        assert_eq!(nist_kex.verdict, Verdict::Transitional);
        let rem = nist_kex.remediation.as_ref().expect("nist kex rem");
        assert!(rem.recommendation.contains("FIPS 203"), "{rem:?}");
        assert!(rem.reference.contains("NIST IR 8547"), "{rem:?}");

        let nist_sig = check(
            ComplianceProfile::NistFips203,
            "ED25519",
            KeyStrength::Unknown,
        );
        let rem = nist_sig.remediation.as_ref().expect("nist sig rem");
        assert!(rem.recommendation.contains("ML-DSA"), "{rem:?}");
        assert!(rem.recommendation.contains("SLH-DSA"), "{rem:?}");
        assert!(check(
            ComplianceProfile::NistFips203,
            "ML-KEM-768",
            KeyStrength::Unknown
        )
        .remediation
        .is_none());
        assert!(check(
            ComplianceProfile::NistFips203,
            "SSH-1",
            KeyStrength::Unknown
        )
        .remediation
        .is_none());

        // BSI TR-02102: hybrid ML-KEM-768/1024, combined ML-DSA-65/87, TLS 1.3 (on transitional TLS 1.2), SSH-2 (on SSH-1)
        let bsi_tls12 = check(ComplianceProfile::Bsi2026, "TLS-1.2", KeyStrength::Unknown);
        assert_eq!(bsi_tls12.verdict, Verdict::Transitional);
        let rem = bsi_tls12.remediation.as_ref().expect("bsi tls 1.2 rem");
        assert!(rem.recommendation.contains("TLS 1.3"), "{rem:?}");
        assert!(rem.reference.contains("BSI TR-02102-2"), "{rem:?}");

        let bsi_ssh1 = check(ComplianceProfile::Bsi2026, "SSH-1", KeyStrength::Unknown);
        let rem = bsi_ssh1.remediation.as_ref().expect("bsi ssh 1 rem");
        assert!(rem.recommendation.contains("SSH-2"), "{rem:?}");
        assert!(rem.reference.contains("BSI TR-02102-4"), "{rem:?}");

        let bsi_kem = check(
            ComplianceProfile::Bsi2026,
            "ML-KEM-768",
            KeyStrength::Unknown,
        );
        let rem = bsi_kem.remediation.as_ref().expect("bsi kem rem");
        assert!(
            rem.recommendation.contains("Hybridise ML-KEM-768"),
            "{rem:?}"
        );
        assert!(rem.reference.contains("BSI TR-02102-1"), "{rem:?}");
    }
}
