//! Fingerprints that survive line moves (ADR-032).
//!
//! `FindingId` numbers the occurrences of a primitive in a file, so adding one
//! call above another renumbers it. A baseline comparison needs something
//! steadier: the fingerprint hashes what the finding *is* (detector,
//! primitive, file relative to the scan root, source excerpt with whitespace
//! collapsed) and never its line or column. Identical tuples in one file are
//! told apart by their rank in reading order.
//!
//! Format: `fp1:<16 hex digits of FNV-1a 64>:<rank>`. FNV-1a is not a
//! cryptographic hash and does not need to be: the input is the user's own
//! report, and a collision only merges two findings in a progress count.

use crate::finding::{Finding, FindingId};
use std::collections::BTreeMap;
use std::path::Path;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(FNV_OFFSET, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(FNV_PRIME)
    })
}

/// Evidence with every run of whitespace collapsed to one space.
fn normalise(evidence: Option<&str>) -> String {
    evidence
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Fingerprint of every finding, keyed by its identifier.
///
/// `root` is stripped from each path so that the same tree scanned from two
/// checkouts gives the same fingerprints.
#[must_use]
pub fn fingerprints(findings: &[Finding], root: &Path) -> BTreeMap<FindingId, String> {
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by(|left, right| left.location.cmp(&right.location));
    let mut ranks: BTreeMap<u64, u32> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for finding in ordered {
        let path = &finding.location.path;
        let relative = path.strip_prefix(root).unwrap_or(path);
        let relative = relative.to_string_lossy().replace('\\', "/");
        let key = format!(
            "{}\0{}\0{}\0{}",
            finding.detector.as_str(),
            finding.algorithm.as_str(),
            relative,
            normalise(finding.evidence.as_deref())
        );
        let hash = fnv1a(key.as_bytes());
        let rank = ranks.entry(hash).or_insert(0);
        *rank = rank.saturating_add(1);
        out.insert(finding.id.clone(), format!("fp1:{hash:016x}:{rank}"));
    }
    out
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::{fingerprints, fnv1a};
    use crate::algorithm::AlgorithmId;
    use crate::detector::DetectorKind;
    use crate::finding::{Finding, FindingId, KeyStrength, Location, RiskScore, Severity};
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};

    fn finding(id: &str, line: u32, evidence: &str) -> Finding {
        Finding {
            id: FindingId::new(id),
            detector: DetectorKind::StaticSource,
            algorithm: AlgorithmId::new("RSA-SIGNATURE"),
            strength: KeyStrength::Unknown,
            location: Location {
                path: PathBuf::from("/repo/src/app.py"),
                line: NonZeroU32::new(line),
                column: None,
            },
            severity: Severity::High,
            score: RiskScore::new(50).expect("in range"),
            evidence: Some(evidence.to_owned()),
            remediation: None,
            alternatives: Vec::new(),
            assumption: None,
        }
    }

    #[test]
    fn fnv_matches_the_reference_vector() {
        // FNV-1a 64 of "a", from the reference test suite.
        assert_eq!(fnv1a(b"a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn a_line_move_keeps_the_fingerprint() {
        let before = fingerprints(&[finding("a", 10, "rsa.sign(x)")], Path::new("/repo"));
        let after = fingerprints(&[finding("a", 42, "rsa.sign(x)   ")], Path::new("/repo"));
        assert_eq!(before[&FindingId::new("a")], after[&FindingId::new("a")]);
        assert!(before[&FindingId::new("a")].starts_with("fp1:"));
    }

    #[test]
    fn another_checkout_keeps_the_fingerprint() {
        let mut moved = finding("a", 10, "rsa.sign(x)");
        moved.location.path = PathBuf::from("/other/src/app.py");
        let here = fingerprints(&[finding("a", 10, "rsa.sign(x)")], Path::new("/repo"));
        let there = fingerprints(&[moved], Path::new("/other"));
        assert_eq!(here[&FindingId::new("a")], there[&FindingId::new("a")]);
    }

    #[test]
    fn identical_sites_are_ranked() {
        let both = fingerprints(
            &[
                finding("b", 20, "rsa.sign(x)"),
                finding("a", 10, "rsa.sign(x)"),
            ],
            Path::new("/repo"),
        );
        assert!(both[&FindingId::new("a")].ends_with(":1"));
        assert!(both[&FindingId::new("b")].ends_with(":2"));
    }
}
