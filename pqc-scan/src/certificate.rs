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
use der::Decode;
use pqc_core::algorithm::{Algorithm, AlgorithmId, AlgorithmRegistry};
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, FindingId, Location, Remediation};
use pqc_rules::StaticRegistry;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use x509_cert::Certificate;

/// Extensions this detector claims.
///
/// `.key` is deliberately absent. A file named that way holds private key
/// material, and this tool has no reason to open one.
const EXTENSIONS: &[&str] = &["pem", "crt", "cer", "der"];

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

    fn scan_file(
        &self,
        path: &Path,
        display_path: &Path,
        occurrences: &mut BTreeMap<String, u32>,
    ) -> Option<Vec<Finding>> {
        let bytes = std::fs::read(path).ok()?;
        let certificates = decode(&bytes)?;

        let mut findings = Vec::new();
        for certificate in &certificates {
            let signature_oid = certificate.signature_algorithm().oid.to_string();
            let public_key_oid = certificate
                .tbs_certificate()
                .subject_public_key_info()
                .algorithm
                .oid
                .to_string();

            for algorithm in self.signature_algorithms(&signature_oid) {
                findings.push(self.build_finding(algorithm, display_path, occurrences));
            }
            if let Some(algorithm) = self.registry.resolve(&public_key_oid) {
                findings.push(self.build_finding(algorithm, display_path, occurrences));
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
        display_path: &Path,
        occurrences: &mut BTreeMap<String, u32>,
    ) -> Finding {
        let occurrence_id = format!("{}|{}", display_path.display(), algorithm.id);
        let occurrence = occurrences
            .entry(occurrence_id)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);

        let (severity, score) = provisional_rating(algorithm);

        Finding {
            id: FindingId::new(format!(
                "{ID_PREFIX}-{}-{}-{occurrence}",
                algorithm.id,
                sanitise(&display_path.display().to_string())
            )),
            detector: DetectorKind::Certificate,
            algorithm: algorithm.id.clone(),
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
                // Voir la note dans `source.rs` : l'etiquette porte le prefixe
                // du detecteur pour rester unique dans un rapport agrege.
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
    fn oids_are_unique() {
        let oids: BTreeSet<&str> = SIGNATURE_OIDS.iter().map(|entry| entry.oid).collect();
        assert_eq!(oids.len(), SIGNATURE_OIDS.len(), "two rows share an OID");
    }

    #[test]
    fn an_uncovered_oid_yields_nothing_from_the_table() {
        // Ed25519. Absent on purpose: the registry has no entry for it, and
        // inventing one from the OID is not this table's job.
        assert!(split_signature("1.3.101.112").is_none());
    }
}
