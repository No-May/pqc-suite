//! `keygen`, `sign` and `verify` for ML-DSA, SLH-DSA and, with the feature,
//! hybrid ML-DSA + ECDSA P-384.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    missing_docs,
    unused_crate_dependencies
)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-signing-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> (Option<i32>, String) {
    let out = bin().args(args).output().unwrap();
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn slh_dsa_round_trip_tamper_and_cross_algorithm() {
    let dir = temp("slh");
    let stem = dir.join("k");
    let (code, out) = run(&[
        "keygen",
        "--algorithm",
        "slh-dsa-sha2-128s",
        "--out",
        p(&stem),
    ]);
    assert_eq!(code, Some(0), "{out}");
    let file = dir.join("data.txt");
    std::fs::write(&file, b"evidence").unwrap();
    let key = dir.join("k.key");
    let public = dir.join("k.pub");
    assert!(std::fs::read_to_string(&key)
        .unwrap()
        .contains("algorithm: slh-dsa-sha2-128s"));
    let (code, out) = run(&["sign", "--key", p(&key), p(&file)]);
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = run(&["verify", "--pub", p(&public), p(&file)]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("slh-dsa-sha2-128s"));

    std::fs::write(&file, b"evidencf").unwrap();
    let (code, _) = run(&["verify", "--pub", p(&public), p(&file)]);
    assert_eq!(code, Some(1));

    // An ML-DSA public key must not verify an SLH-DSA signature.
    let other = dir.join("m");
    run(&["keygen", "--out", p(&other)]);
    let (code, _) = run(&["verify", "--pub", p(&dir.join("m.pub")), p(&file)]);
    assert_eq!(code, Some(1));
}

#[test]
fn hybrid_is_explicitly_handled() {
    let dir = temp("hyb");
    let stem = dir.join("h");
    let (code, out) = run(&[
        "keygen",
        "--algorithm",
        "ml-dsa-65+ecdsa-p384",
        "--out",
        p(&stem),
    ]);
    if cfg!(feature = "hybrid-signing") {
        assert_eq!(code, Some(0), "{out}");
        let file = dir.join("data.txt");
        std::fs::write(&file, b"evidence").unwrap();
        let key = dir.join("h.key");
        let public = dir.join("h.pub");
        assert!(std::fs::read_to_string(&key)
            .unwrap()
            .starts_with("pqc-scan-private-key v2"));
        let (code, out) = run(&["sign", "--key", p(&key), p(&file)]);
        assert_eq!(code, Some(0), "{out}");
        let sig = dir.join("data.txt.sig");
        let text = std::fs::read_to_string(&sig).unwrap();
        assert!(text.starts_with("pqc-scan-signature v2"));
        let (code, out) = run(&["verify", "--pub", p(&public), p(&file)]);
        assert_eq!(code, Some(0), "{out}");

        // Break the ECDSA half only: the AND composition must reject.
        let broken: String = text
            .lines()
            .map(|l| {
                if let Some(rest) = l.strip_prefix("ecdsa-p384-signature: ") {
                    let flipped = if rest.starts_with('0') { "1" } else { "0" };
                    format!("ecdsa-p384-signature: {flipped}{}", &rest[1..])
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&sig, broken).unwrap();
        let (code, _) = run(&["verify", "--pub", p(&public), p(&file)]);
        assert_eq!(code, Some(1));
    } else {
        assert_eq!(code, Some(2), "{out}");
        assert!(out.contains("hybrid-signing"), "{out}");
    }
}
