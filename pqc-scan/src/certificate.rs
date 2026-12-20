//! Certificates on disk, PEM or DER.
//!
//! A certificate states its cryptography in two places, and they answer
//! different questions. The signature algorithm says how the issuer signed it -
//! a problem for whoever must re-issue the chain. The subject public key says
//! what the holder's key is - a problem for whoever must rotate the key. Both
//! are reported, separately.
//!
//! # No excerpt, ever
//!
//! [`Finding::evidence`] stays `None` for every finding produced here, even
//! without `--anonymize`. A `.pem` file is a container: the same file that
//! holds a certificate routinely holds the private key next to it. A detector
//! that copied bytes from such a file into a report would eventually copy key
//! material into it. There is no source line to show anyway.
//!
//! [`Finding::evidence`]: pqc_core::finding::Finding::evidence

use crate::rating::{provisional_rating, sanitise};
use crate::walk::collect_files;
use der::asn1::UintRef;
use der::{Decode, Reader as _, SliceReader};
use pqc_core::algorithm::{Algorithm, AlgorithmId, AlgorithmRegistry};
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, FindingId, KeyStrength, Location, Remediation};
use pqc_rules::StaticRegistry;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use x509_cert::Certificate;

/// Extensions this detector claims.
///
/// `.key` is deliberately absent. A file named that way holds private key
/// material, and this tool has no reason to open one.
pub(crate) const EXTENSIONS: &[&str] = &["pem", "crt", "cer", "der"];

/// Prefix of the finding identifiers this detector produces.
const ID_PREFIX: &str = "CERT";

/// One composite signature OID, split into what it actually names.
///
/// X.509 signature algorithms bundle a signature scheme and a digest into a
/// single OID: `sha1WithRSAEncryption` is both. Reporting only the signature
/// half would lose the SHA-1, which on a certificate is a present-day finding
/// and not a quantum one.
struct SignatureOid {
    oid: &'static str,
    /// Signature primitive, as known to the registry.
    signature: &'static str,
    /// Digest the OID names, when it names one.
    ///
    /// `None` for RSASSA-PSS, which carries its digest in the algorithm
    /// parameters rather than in the OID.
    ///
    /// Ed25519 is a different case: it is absent from this table entirely,
    /// because the registry has no entry for it. An Ed25519 certificate
    /// therefore produces no finding at all - a silent gap, recorded in
    /// `docs/ARCHITECTURE.md`.
    digest: Option<&'static str>,
}

/// Composite signature OIDs covered.
///
/// Explicit rows, matched exactly, for the same reason the language tables are:
/// an OID this list does not carry produces nothing rather than a guess. The
/// signature half still resolves through the registry aliases, so an uncovered
/// OID is a missing digest, not a missing finding.
const SIGNATURE_OIDS: &[SignatureOid] = &[
    // Pure EdDSA: the OID names the scheme and nothing else. The digest is
    // internal to the mechanism (RFC 8032), it does not appear in the
    // certificate's signature algorithm, so `digest` is absent - this is not an
    // incomplete row.
    SignatureOid {
        oid: "1.3.101.112",
        signature: "ED25519",
        digest: None,
    },
    SignatureOid {
        oid: "1.3.101.113",
        signature: "ED448",
        digest: None,
    },
    SignatureOid {
        oid: "1.2.840.113549.1.1.5",
        signature: "RSA-SIGNATURE",
        digest: Some("SHA-1"),
    },
    SignatureOid {
        oid: "1.2.840.113549.1.1.11",
        signature: "RSA-SIGNATURE",
        digest: Some("SHA-256"),
    },
    SignatureOid {
        oid: "1.2.840.113549.1.1.12",
        signature: "RSA-SIGNATURE",
        digest: Some("SHA-384"),
    },
    SignatureOid {
        oid: "1.2.840.113549.1.1.13",
        signature: "RSA-SIGNATURE",
        digest: Some("SHA-512"),
    },
    SignatureOid {
        oid: "1.2.840.113549.1.1.10",
        signature: "RSA-SIGNATURE",
        digest: None,
    },
    SignatureOid {
        oid: "1.2.840.10045.4.1",
        signature: "ECDSA",
        digest: Some("SHA-1"),
    },
    SignatureOid {
        oid: "1.2.840.10045.4.3.2",
        signature: "ECDSA",
        digest: Some("SHA-256"),
    },
    SignatureOid {
        oid: "1.2.840.10045.4.3.3",
        signature: "ECDSA",
        digest: Some("SHA-384"),
    },
    SignatureOid {
        oid: "1.2.840.10045.4.3.4",
        signature: "ECDSA",
        digest: Some("SHA-512"),
    },
    SignatureOid {
        oid: "1.2.840.10040.4.3",
        signature: "DSA",
        digest: Some("SHA-1"),
    },
];

/// One named elliptic curve, by the OID a certificate carries for it.
struct NamedCurve {
    /// Object identifier of the curve, in dotted form.
    oid: &'static str,
    /// Name in the spelling the standards use, which is what an operator
    /// recognises in a configuration file.
    name: &'static str,
    /// Size of the field, in bits.
    bits: u32,
}

/// Curves covered.
///
/// Same rule as the signature table: an OID absent from this list yields no
/// size rather than a guess. Restricted to the curves that actually appear in
/// the certificates this tool is pointed at; a longer list would be a claim of
/// coverage nobody has checked.
const NAMED_CURVES: &[NamedCurve] = &[
    NamedCurve {
        oid: "1.2.840.10045.3.1.7",
        name: "P-256",
        bits: 256,
    },
    NamedCurve {
        oid: "1.3.132.0.34",
        name: "P-384",
        bits: 384,
    },
    NamedCurve {
        oid: "1.3.132.0.35",
        name: "P-521",
        // 521, not 512. The field is a Mersenne prime; rounding it to a power
        // of two would be wrong in the direction that understates the key.
        bits: 521,
    },
];

/// A key whose parameters the algorithm identifier fully determines.
///
/// RFC 8410 section 3 requires the parameters field to be **absent** for the
/// Edwards and Montgomery curves: the OID alone fixes the curve. The size is
/// therefore stated by the certificate, just not in the field the other
/// families use, and reporting `Unknown` here would understate what the
/// artefact says.
struct ImpliedParameters {
    /// Object identifier of the algorithm, in dotted form.
    oid: &'static str,
    /// Curve the identifier implies.
    name: &'static str,
    /// Size of the underlying field, in bits.
    bits: u32,
}

/// Algorithms whose parameters are implied, RFC 8410 section 3.
///
/// The four OIDs were decoded from certificates and keys produced by OpenSSL
/// 3.0, not transcribed. Sizes are those of the underlying field, which is what
/// the NIST curve rows above report too, so the two are comparable.
const IMPLIED_PARAMETERS: &[ImpliedParameters] = &[
    ImpliedParameters {
        oid: "1.3.101.110",
        name: "Curve25519",
        bits: 255,
    },
    ImpliedParameters {
        oid: "1.3.101.111",
        name: "Curve448",
        bits: 448,
    },
    ImpliedParameters {
        oid: "1.3.101.112",
        name: "Curve25519",
        bits: 255,
    },
    ImpliedParameters {
        oid: "1.3.101.113",
        name: "Curve448",
        bits: 448,
    },
];

/// Bit length of a big-endian integer whose leading zeroes are already stripped.
///
/// A 2048-bit modulus is 256 bytes whose top byte has its high bit set, so the
/// byte count alone is right only when that bit is set. Certificates in the
/// wild do carry moduli one or two bits short of the round figure, and
/// reporting 2048 for a 2047-bit key would be the kind of rounding that makes
/// a threshold rule wrong at exactly the boundary it exists for.
fn bit_length(bytes: &[u8]) -> Option<NonZeroU32> {
    let (first, rest) = bytes.split_first()?;
    // `u8::leading_zeros` already counts within eight bits. Treating it as a
    // 32-bit count and subtracting 24 is the mistake this comment exists to
    // prevent: it underflows on every input, and the size silently disappears
    // from every report.
    let bits_in_first = 8u32.checked_sub(first.leading_zeros())?;
    let rest_bits = u32::try_from(rest.len()).ok()?.checked_mul(8)?;
    NonZeroU32::new(bits_in_first.checked_add(rest_bits)?)
}

/// Modulus size of an RSA public key, from the DER inside the SPKI bit string.
///
/// RFC 8017 appendix A.1.1: `RSAPublicKey ::= SEQUENCE { modulus INTEGER,
/// publicExponent INTEGER }`. Decoded with `der` rather than by walking the
/// bytes: a hand-rolled length parser on attacker-supplied input is exactly
/// what this project refuses elsewhere.
fn rsa_modulus_bits(key: &[u8]) -> Option<NonZeroU32> {
    let mut reader = SliceReader::new(key).ok()?;
    let bits = reader
        .sequence(|body| {
            let modulus: UintRef<'_> = body.decode()?;
            // The exponent is read so the sequence is consumed as the standard
            // defines it. A trailing field would mean this is not an
            // RSAPublicKey and the size must not be reported.
            let _exponent: UintRef<'_> = body.decode()?;
            Ok::<_, der::Error>(bit_length(modulus.as_bytes()))
        })
        .ok()??;
    Some(bits)
}

fn split_signature(oid: &str) -> Option<&'static SignatureOid> {
    SIGNATURE_OIDS.iter().find(|entry| entry.oid == oid)
}

/// Certificate inventory over a directory or a single file.
pub struct CertificateDetector {
    registry: StaticRegistry,
}

impl CertificateDetector {
    /// Build a detector over the compiled algorithm registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: StaticRegistry::new(),
        }
    }

    /// Parse one DER- or PEM-encoded certificate buffer into findings.
    ///
    /// Used by the opt-in TLS probe to feed server leaf certificates through
    /// the exact same X.509 parser and rating logic as on-disk certificates.
    #[must_use]
    pub fn scan_der(&self, bytes: &[u8], display_path: &Path) -> Option<Vec<Finding>> {
        let mut occurrences = BTreeMap::new();
        self.scan_bytes(bytes, display_path, &mut occurrences)
    }

    fn scan_file(
        &self,
        path: &Path,
        display_path: &Path,
        occurrences: &mut BTreeMap<String, u32>,
    ) -> Option<Vec<Finding>> {
        if !crate::within_size_limit(path) {
            return None;
        }
        let bytes = std::fs::read(path).ok()?;
        self.scan_bytes(&bytes, display_path, occurrences)
    }

    fn scan_bytes(
        &self,
        bytes: &[u8],
        display_path: &Path,
        occurrences: &mut BTreeMap<String, u32>,
    ) -> Option<Vec<Finding>> {
        let certificates = decode(bytes)?;

        let mut findings = Vec::new();
        for certificate in &certificates {
            let signature_oid = certificate.signature_algorithm().oid.to_string();
            let public_key_oid = certificate
                .tbs_certificate()
                .subject_public_key_info()
                .algorithm
                .oid
                .to_string();

            // The signature is the issuer's key, whose size this certificate
            // does not state. Only the subject public key carries its own
            // parameters, so only it gets a strength.
            for algorithm in self.signature_algorithms(&signature_oid) {
                findings.push(self.build_finding(
                    algorithm,
                    KeyStrength::Unknown,
                    display_path,
                    occurrences,
                ));
            }
            if let Some(algorithm) = self.registry.resolve(&public_key_oid) {
                let strength = subject_key_strength(certificate);
                findings.push(self.build_finding(algorithm, strength, display_path, occurrences));
            }
        }
        Some(findings)
    }

    /// Primitives named by one signature algorithm OID, signature first.
    fn signature_algorithms(&self, oid: &str) -> Vec<&Algorithm> {
        let Some(entry) = split_signature(oid) else {
            // Not a composite OID we cover: the registry may still know the
            // signature scheme through its aliases.
            return self.registry.resolve(oid).into_iter().collect();
        };

        let mut found = Vec::new();
        if let Some(signature) = self.registry.get(&AlgorithmId::new(entry.signature)) {
            found.push(signature);
        }
        if let Some(digest) = entry
            .digest
            .and_then(|id| self.registry.get(&AlgorithmId::new(id)))
        {
            found.push(digest);
        }
        found
    }

    fn build_finding(
        &self,
        algorithm: &Algorithm,
        strength: KeyStrength,
        display_path: &Path,
        occurrences: &mut BTreeMap<String, u32>,
    ) -> Finding {
        let occurrence_id = format!("{}|{}", display_path.display(), algorithm.id);
        let occurrence = occurrences
            .entry(occurrence_id)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);

        let (severity, score) = provisional_rating(algorithm, &strength);

        Finding {
            id: FindingId::new(format!(
                "{ID_PREFIX}-{}-{}-{occurrence}",
                algorithm.id,
                sanitise(&display_path.display().to_string())
            )),
            detector: DetectorKind::Certificate,
            alternatives: Vec::new(),
            assumption: None,
            algorithm: algorithm.id.clone(),
            strength,
            location: Location {
                path: display_path.to_path_buf(),
                // A certificate has no line and no column. The contract in
                // pqc-core allows both to be absent for exactly this case.
                line: None,
                column: None,
            },
            severity,
            score,
            // See the module documentation: never, not even without
            // --anonymize.
            evidence: None,
            remediation: algorithm
                .replacement
                .as_ref()
                .map(|replacement| Remediation {
                    target: replacement.target.clone(),
                    command: None,
                    caveat: None,
                }),
        }
    }
}

impl Default for CertificateDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoDetector for CertificateDetector {
    fn kind(&self) -> DetectorKind {
        DetectorKind::Certificate
    }

    fn supports(&self, target: &Path) -> bool {
        target
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| {
                EXTENSIONS
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(extension))
            })
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, CoreError> {
        let files = collect_files(request, EXTENSIONS)?;
        // A single file as the scan root is a request about that file. Anywhere
        // else, an undecodable file is one entry of an inventory and must not
        // void the rest: a `.pem` holding a private key is the common case.
        let single_target = request.root.is_file();

        let mut occurrences: BTreeMap<String, u32> = BTreeMap::new();
        let mut findings = Vec::new();

        for (index, path) in files.iter().enumerate() {
            let display_path = if request.anonymize {
                // See the note in `source.rs`: the label carries the
                // detector prefix so it stays unique in an aggregated report.
                PathBuf::from(format!("file-{ID_PREFIX}-{index:04}"))
            } else {
                path.clone()
            };

            match self.scan_file(path, &display_path, &mut occurrences) {
                Some(found) => findings.extend(found),
                None if single_target => {
                    return Err(CoreError::MalformedCertificate {
                        path: display_path,
                        // The decoder is tried in two forms and neither
                        // reports a usable offset for a file that is not a
                        // certificate at all.
                        offset: 0,
                        reason: "neither a PEM certificate chain nor a DER certificate".to_owned(),
                    });
                }
                None => {}
            }
        }

        findings.sort_by(|left, right| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| left.location.cmp(&right.location))
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(findings)
    }
}

/// Certificates held by a file, whatever its extension says.
///
/// The form is decided by the content, not by the name: `.crt` holds DER as
/// often as PEM, and a wrong guess would silently report nothing. PEM is tried
/// first because a DER decoder accepts a surprising amount of garbage before
/// failing.
/// Parameters of the subject public key, when the certificate states them.
///
/// Two shapes, because the two families state it in different places. RSA
/// carries the modulus inside the key itself; an elliptic curve key carries a
/// curve OID in the algorithm parameters and says nothing in the key bits. A
/// family this function does not cover yields `Unknown`, which is what the
/// report will then say.
fn subject_key_strength(certificate: &Certificate) -> KeyStrength {
    let spki = certificate.tbs_certificate().subject_public_key_info();

    let algorithm_oid = spki.algorithm.oid.to_string();
    if let Some(implied) = IMPLIED_PARAMETERS
        .iter()
        .find(|entry| entry.oid == algorithm_oid)
    {
        if let Some(bits) = NonZeroU32::new(implied.bits) {
            return KeyStrength::NamedCurve {
                name: implied.name.to_owned(),
                bits,
            };
        }
    }

    if let Some(parameters) = spki.algorithm.parameters.as_ref() {
        if let Ok(oid) = parameters.decode_as::<der::asn1::ObjectIdentifier>() {
            let dotted = oid.to_string();
            if let Some(curve) = NAMED_CURVES.iter().find(|entry| entry.oid == dotted) {
                if let Some(bits) = NonZeroU32::new(curve.bits) {
                    return KeyStrength::NamedCurve {
                        name: curve.name.to_owned(),
                        bits,
                    };
                }
            }
            // A curve OID this table does not carry: the key is elliptic and
            // its size stays unstated, which is the honest answer.
            return KeyStrength::Unknown;
        }
    }

    spki.subject_public_key
        .as_bytes()
        .and_then(rsa_modulus_bits)
        .map_or(KeyStrength::Unknown, KeyStrength::Bits)
}

fn decode(bytes: &[u8]) -> Option<Vec<Certificate>> {
    if let Ok(chain) = Certificate::load_pem_chain(bytes) {
        if !chain.is_empty() {
            return Some(chain);
        }
    }
    Certificate::from_der(bytes).ok().map(|one| vec![one])
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{split_signature, CertificateDetector, EXTENSIONS, SIGNATURE_OIDS};
    use pqc_core::algorithm::{AlgorithmId, AlgorithmRegistry};
    use pqc_core::detector::CryptoDetector;
    use pqc_rules::StaticRegistry;
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;
    use std::path::Path;

    #[test]
    fn claims_certificate_extensions_only() {
        let detector = CertificateDetector::new();
        for extension in EXTENSIONS {
            let path = format!("chain.{extension}");
            assert!(detector.supports(Path::new(&path)), "{extension} rejected");
        }
        assert!(!detector.supports(Path::new("server.key")));
        assert!(!detector.supports(Path::new("app.py")));
    }

    #[test]
    fn every_oid_row_maps_to_known_primitives() {
        let registry = StaticRegistry::new();
        for entry in SIGNATURE_OIDS {
            assert!(
                registry.get(&AlgorithmId::new(entry.signature)).is_some(),
                "{} names an unknown signature: {}",
                entry.oid,
                entry.signature
            );
            if let Some(digest) = entry.digest {
                assert!(
                    registry.get(&AlgorithmId::new(digest)).is_some(),
                    "{} names an unknown digest: {digest}",
                    entry.oid
                );
            }
        }
    }

    #[test]
    fn bit_length_counts_bits_not_bytes() {
        use super::bit_length;
        // The boundary that matters: a modulus one bit short of the round
        // figure must not be reported as the round figure, because that is
        // exactly where a threshold rule decides.
        let full = [0x80u8; 256];
        assert_eq!(bit_length(&full).map(NonZeroU32::get), Some(2048));

        let mut short = [0xffu8; 256];
        short[0] = 0x7f;
        assert_eq!(bit_length(&short).map(NonZeroU32::get), Some(2047));

        assert_eq!(bit_length(&[0x01]).map(NonZeroU32::get), Some(1));
        assert_eq!(bit_length(&[0xff]).map(NonZeroU32::get), Some(8));
        assert_eq!(bit_length(&[]), None);
    }

    #[test]
    fn curve_oids_are_unique_and_sized() {
        use super::NAMED_CURVES;
        let oids: BTreeSet<&str> = NAMED_CURVES.iter().map(|curve| curve.oid).collect();
        assert_eq!(oids.len(), NAMED_CURVES.len(), "two rows share an OID");
        for curve in NAMED_CURVES {
            assert!(curve.bits > 0, "{} has no size", curve.name);
        }
    }

    #[test]
    fn oids_are_unique() {
        let oids: BTreeSet<&str> = SIGNATURE_OIDS.iter().map(|entry| entry.oid).collect();
        assert_eq!(oids.len(), SIGNATURE_OIDS.len(), "two rows share an OID");
    }

    #[test]
    fn an_uncovered_oid_yields_nothing_from_the_table() {
        // A private enterprise arc, which no standard signature scheme will
        // ever occupy. This test used to name Ed25519, back when the registry
        // had no entry for it; the day the gap was closed, the test failed and
        // said so. A placeholder chosen from the real world dates the same way.
        assert!(split_signature("1.3.6.1.4.1.99999.1").is_none());
    }

    #[test]
    fn every_implied_parameter_names_a_covered_algorithm() {
        use super::IMPLIED_PARAMETERS;
        // A row here says « this OID fixes the curve ». If nothing else in the
        // detector or the registry recognises that OID, the size would be
        // attached to a finding that is never produced.
        let registry = StaticRegistry::new();
        for entry in IMPLIED_PARAMETERS {
            let known =
                registry.resolve(entry.oid).is_some() || split_signature(entry.oid).is_some();
            assert!(known, "{} implies a curve for nothing", entry.oid);
            assert!(entry.bits > 0, "{} has no size", entry.oid);
        }
    }
}
