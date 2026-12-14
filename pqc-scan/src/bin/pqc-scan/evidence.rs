//! `pqc-scan evidence`: a reproducible, auditor-ready bundle.
//!
//! The bundle is a directory holding the reports of one scan and a
//! `manifest.json` that pins everything an auditor needs to replay it: the
//! tool version and the SHA-256 of the running binary, a digest of the
//! compiled-in rules, the profile and the `--as-of` date, the scan root, the
//! SHA-256 of every file under the root, the SHA-256 of every report, and a
//! regulatory mapping. See ADR-040 in docs/ARCHITECTURE.md.
//!
//! Determinism is a contract: the same binary, the same tree and the same
//! `--as-of` produce a byte-identical manifest. Nothing here reads the clock
//! once `--as-of` is given, iterates a hash map, or writes an absolute path
//! the user did not type.

use crate::json::Json;
use pqc_core::compliance::{ComplianceProfile, ComplianceRuleSet, ReferenceDate};
use pqc_core::error::CoreError;
use pqc_core::finding::Finding;
use pqc_rules::StaticProfile;
use sha2::{Digest, Sha256};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Schema identifier written at the top of the manifest.
pub(crate) const SCHEMA: &str = "pqc-scan-evidence/1";

/// Name of the manifest inside the bundle.
pub(crate) const MANIFEST: &str = "manifest.json";

/// Whether the manifest lists the scanned files with their hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileHashes {
    /// Every regular file under the root, sorted, with its SHA-256.
    All,
    /// Only the count is written. For trees whose file names are themselves
    /// confidential; implied by --anonymize.
    Omit,
}

/// One report written into the bundle.
pub(crate) struct Output {
    pub(crate) name: &'static str,
    pub(crate) contents: String,
}

/// Everything the manifest states.
pub(crate) struct ManifestInput<'a> {
    pub(crate) binary_sha256: Option<String>,
    pub(crate) profile: &'a ComplianceProfile,
    pub(crate) as_of: ReferenceDate,
    pub(crate) as_of_explicit: bool,
    pub(crate) scanned_root: &'a str,
    pub(crate) anonymized: bool,
    pub(crate) excluded: &'a [String],
    pub(crate) files: &'a [(String, u64, String)],
    pub(crate) file_hashes: FileHashes,
    pub(crate) findings: &'a [Finding],
    pub(crate) outputs: &'a [Output],
    /// Declared context actually applied (ADR-030): file as designated and
    /// SHA-256 of its bytes, so a replay can prove it used the same
    /// declarations.
    pub(crate) context: Option<(String, String)>,
    /// Whether --strict-declarations was in force (ADR-034).
    pub(crate) strict_declarations: bool,
}

/// Hex encoding, lowercase.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// SHA-256 of a byte string, hex.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// SHA-256 of a file, streamed, with its size.
pub(crate) fn sha256_file(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size: u64 = 0;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = buffer.get(..read).unwrap_or_default();
        hasher.update(chunk);
        size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    Ok((size, hex(&hasher.finalize())))
}

/// Digest of the compiled-in rules: registry, verdict tables and profile logic.
///
/// Computed over the source files that define them, embedded at build time by
/// `pqc_rules::rule_sources`. Two binaries that print the same digest
/// evaluate with the same rules, whatever their version string says.
pub(crate) fn rules_sha256() -> String {
    let mut hasher = Sha256::new();
    for (name, source) in pqc_rules::rule_sources() {
        // Length-prefixed so that moving text between files changes the digest.
        hasher.update(name.as_bytes());
        hasher.update([0u8]);
        hasher.update(
            u64::try_from(source.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        hasher.update(source.as_bytes());
    }
    hex(&hasher.finalize())
}

/// Every regular file under `root`, relative, sorted, with size and SHA-256.
///
/// Symbolic links are not followed, as in the scan itself. Paths use `/` on
/// every platform so that a manifest made on Windows compares with one made on
/// Linux.
pub(crate) fn hash_tree(
    root: &Path,
    excluded: &[PathBuf],
) -> Result<Vec<(String, u64, String)>, CoreError> {
    let mut files = Vec::new();
    if root.is_file() {
        let (size, digest) = sha256_file(root).map_err(|_| CoreError::PermissionDenied {
            path: root.to_path_buf(),
        })?;
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        files.push((name, size, digest));
        return Ok(files);
    }
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| !excluded.iter().any(|ex| entry.path().starts_with(ex)));
    for entry in walker {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry.path().strip_prefix(root).unwrap_or(entry.path());
        let name = relative
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let (size, digest) =
            sha256_file(entry.path()).map_err(|_| CoreError::PermissionDenied {
                path: entry.path().to_path_buf(),
            })?;
        files.push((name, size, digest));
    }
    files.sort();
    Ok(files)
}

/// A regulatory text the bundle is relevant to, with the clause verified on
/// the official text. Never a statement of compliance.
struct Framework {
    id: &'static str,
    instrument: &'static str,
    clause: &'static str,
    subject: &'static str,
    source: &'static str,
}

/// Clauses verified on EUR-Lex on 2026-12-14 (consolidated HTML of each CELEX
/// number). Each line names a clause whose text asks for a cryptography policy,
/// an algorithm choice, key management or crypto-agility: an inventory of the
/// algorithms in use is an input to it, not proof of meeting it.
const FRAMEWORKS: [Framework; 7] = [
    Framework {
        id: "nis2-art21-2-h",
        instrument: "Directive (EU) 2022/2555 (NIS 2)",
        clause: "Article 21(2), point (h)",
        subject: "policies and procedures regarding the use of cryptography and, where appropriate, encryption",
        source: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj",
    },
    Framework {
        id: "ir2024-2690-annex-9-1",
        instrument: "Commission Implementing Regulation (EU) 2024/2690",
        clause: "Annex, point 9.1",
        subject: "policy and procedures related to cryptography, in line with asset classification and risk assessment",
        source: "https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj",
    },
    Framework {
        id: "ir2024-2690-annex-9-2",
        instrument: "Commission Implementing Regulation (EU) 2024/2690",
        clause: "Annex, point 9.2, points (a) to (c)",
        subject: "type and strength of cryptographic measures; algorithms and cipher strength to be approved, following where appropriate a cryptographic agility approach; key management",
        source: "https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj",
    },
    Framework {
        id: "dora-art9-2",
        instrument: "Regulation (EU) 2022/2554 (DORA)",
        clause: "Article 9(2)",
        subject: "ICT security policies, procedures, protocols and tools maintaining authenticity, integrity and confidentiality of data at rest, in use or in transit",
        source: "https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
    },
    Framework {
        id: "rts2024-1774-art6-2",
        instrument: "Commission Delegated Regulation (EU) 2024/1774 (DORA RTS on ICT risk management)",
        clause: "Article 6(2)",
        subject: "policy on encryption and cryptographic controls: data at rest, in transit, in use, network connections, key management",
        source: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj",
    },
    Framework {
        id: "rts2024-1774-art6-4",
        instrument: "Commission Delegated Regulation (EU) 2024/1774 (DORA RTS on ICT risk management)",
        clause: "Article 6(4)",
        subject: "updating or changing the cryptographic technology on the basis of developments in cryptanalysis",
        source: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj",
    },
    Framework {
        id: "rts2024-1774-art7",
        instrument: "Commission Delegated Regulation (EU) 2024/1774 (DORA RTS on ICT risk management)",
        clause: "Article 7(1) and 7(4)",
        subject: "cryptographic key lifecycle management; register of certificates and certificate-storing devices",
        source: "https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj",
    },
];

/// The four built-in profiles, in the order the manifest lists them.
fn built_in_profiles() -> [ComplianceProfile; 4] {
    [
        ComplianceProfile::Anssi2026,
        ComplianceProfile::NistFips203,
        ComplianceProfile::Bsi2026,
        ComplianceProfile::Cnsa2,
    ]
}

/// Render the manifest. Pure: same input, same bytes.
///
/// # Errors
///
/// Propagates a rule evaluation error.
pub(crate) fn render_manifest(input: &ManifestInput<'_>) -> Result<String, CoreError> {
    let mut json = Json::new();
    json.begin_object();
    json.key("schema");
    json.string(SCHEMA);

    json.key("tool");
    json.begin_object();
    json.key("name");
    json.string("pqc-scan");
    json.key("version");
    json.string(env!("CARGO_PKG_VERSION"));
    json.key("binarySha256");
    json.optional_string(input.binary_sha256.as_deref());
    json.key("rulesSha256");
    json.string(&rules_sha256());
    json.end_object();

    json.key("scan");
    json.begin_object();
    json.key("root");
    json.string(input.scanned_root);
    json.key("profile");
    json.string(&input.profile.to_string());
    json.key("asOf");
    json.string(&input.as_of.to_string());
    json.key("asOfSource");
    json.string(if input.as_of_explicit {
        "--as-of"
    } else {
        "scan date (UTC); pass --as-of to make the bundle reproducible"
    });
    json.key("anonymized");
    json.string(if input.anonymized { "yes" } else { "no" });
    json.key("context");
    match &input.context {
        Some((file, digest)) => {
            json.begin_object();
            json.key("file");
            json.string(file);
            json.key("sha256");
            json.string(digest);
            json.end_object();
        }
        None => json.string("none"),
    }
    json.key("strictDeclarations");
    json.string(if input.strict_declarations {
        "yes"
    } else {
        "no"
    });
    json.key("excluded");
    json.begin_array();
    for path in input.excluded {
        json.string(path);
    }
    json.end_array();
    json.key("findings");
    json.number(u64::try_from(input.findings.len()).unwrap_or(u64::MAX));
    json.end_object();

    json.key("inputs");
    json.begin_object();
    json.key("fileHashes");
    json.string(match input.file_hashes {
        FileHashes::All => "sha256",
        FileHashes::Omit => "omitted",
    });
    json.key("fileCount");
    json.number(u64::try_from(input.files.len()).unwrap_or(u64::MAX));
    json.key("files");
    json.begin_array();
    if input.file_hashes == FileHashes::All {
        for (path, size, digest) in input.files {
            json.begin_object();
            json.key("path");
            json.string(path);
            json.key("bytes");
            json.number(*size);
            json.key("sha256");
            json.string(digest);
            json.end_object();
        }
    }
    json.end_array();
    json.end_object();

    json.key("outputs");
    json.begin_array();
    for output in input.outputs {
        json.begin_object();
        json.key("file");
        json.string(output.name);
        json.key("sha256");
        json.string(&sha256_hex(output.contents.as_bytes()));
        json.end_object();
    }
    json.end_array();

    render_mapping(&mut json, input)?;

    json.end_object();
    let mut text = json.finish();
    text.push('\n');
    Ok(text)
}

fn render_mapping(json: &mut Json, input: &ManifestInput<'_>) -> Result<(), CoreError> {
    json.key("regulatoryMapping");
    json.begin_object();
    json.key("disclaimer");
    json.string(
        "Relevant to, not compliance with: each entry links an observed primitive to a clause that \
         governs the choice of cryptography. Verdicts come from the compiled-in profiles with their \
         citation and basis (docs/VERDICTS.md); the EU texts set no algorithm list and are listed \
         as relevant obligations only.",
    );

    json.key("findings");
    json.begin_array();
    let profiles: Vec<StaticProfile> = built_in_profiles()
        .iter()
        .filter_map(StaticProfile::for_profile)
        .map(|rules| rules.with_as_of(input.as_of))
        .collect();
    for finding in input.findings {
        json.begin_object();
        json.key("id");
        json.string(finding.id.as_str());
        json.key("algorithm");
        json.string(finding.algorithm.as_str());
        json.key("location");
        json.string(&finding.location.to_string());
        json.key("relevantTo");
        json.begin_array();
        for (profile, rules) in built_in_profiles().iter().zip(&profiles) {
            let evaluation = rules.explain(finding)?;
            json.begin_object();
            json.key("profile");
            json.string(&profile.to_string());
            json.key("verdict");
            json.string(evaluation.verdict.as_str());
            json.key("basis");
            json.string(evaluation.basis.as_str());
            json.key("reference");
            json.string(&evaluation.reference);
            json.key("deadline");
            json.optional_string(evaluation.deadline.map(|d| d.to_string()).as_deref());
            json.end_object();
        }
        json.end_array();
        json.end_object();
    }
    json.end_array();

    json.key("frameworks");
    json.begin_array();
    for framework in &FRAMEWORKS {
        json.begin_object();
        json.key("id");
        json.string(framework.id);
        json.key("instrument");
        json.string(framework.instrument);
        json.key("clause");
        json.string(framework.clause);
        json.key("relevantTo");
        json.string(framework.subject);
        json.key("source");
        json.string(framework.source);
        json.end_object();
    }
    json.end_array();
    json.end_object();
    Ok(())
}

/// SHA-256 of the running executable, or `None` when it cannot be read.
///
/// `None` is written as `null` rather than guessed: a manifest that claims a
/// hash it did not compute would be worse than one that admits it.
pub(crate) fn binary_sha256() -> Option<String> {
    let path = std::env::current_exe().ok()?;
    sha256_file(&path).ok().map(|(_, digest)| digest)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::{hex, sha256_hex, FRAMEWORKS};

    #[test]
    fn sha256_matches_the_fips_180_4_example() {
        // FIPS 180-4 / NIST CSRC example "abc".
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex(&[0x00, 0xff, 0x0a]), "00ff0a");
    }

    #[test]
    fn frameworks_say_relevant_never_compliant() {
        for framework in &FRAMEWORKS {
            assert!(!framework.subject.to_lowercase().contains("complian"));
            assert!(framework
                .source
                .starts_with("https://eur-lex.europa.eu/eli/"));
        }
    }
}
