//! Dependency files: what is reported, and what is never said.

#![allow(unused_crate_dependencies)]
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use pqc_core::compliance::ComplianceProfile;
use pqc_core::component::{Component, ReadinessStatus};
use pqc_core::detector::ScanRequest;
use pqc_scan::DependencyReader;
use std::path::PathBuf;

fn scan() -> Vec<Component> {
    let request = ScanRequest {
        root: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/dependencies"),
        profile: ComplianceProfile::Anssi2026,
        excluded: Vec::new(),
        anonymize: false,
    };
    DependencyReader::new().scan(&request).expect("scan")
}

fn find<'a>(components: &'a [Component], name: &str) -> &'a Component {
    components
        .iter()
        .find(|component| component.name == name)
        .unwrap_or_else(|| panic!("{name} not reported: {components:?}"))
}

#[test]
fn only_cryptographic_libraries_are_reported() {
    let components = scan();
    for absent in [
        "serde",
        "express",
        "requests",
        "junit:junit",
        "github.com/google/uuid",
        "zlib",
        "com.google.guava:guava",
    ] {
        assert!(
            components.iter().all(|component| component.name != absent),
            "{absent} is not a cryptographic library"
        );
    }
    for present in [
        "rustls",
        "aws-lc-rs",
        "openssl-sys",
        "node-forge",
        "jsonwebtoken",
        "@noble/post-quantum",
        "go",
        "golang.org/x/crypto",
        "github.com/cloudflare/circl",
        "cryptography",
        "pycryptodome",
        "pyjwt",
        "org.bouncycastle:bcprov-jdk18on",
        "openssl",
        "libssl3",
        "com.nimbusds:nimbus-jose-jwt",
    ] {
        find(&components, present);
    }
}

#[test]
fn versions_are_reported_verbatim() {
    let components = scan();
    assert_eq!(
        find(&components, "pycryptodome").version.as_deref(),
        Some(">=3.20")
    );
    assert_eq!(
        find(&components, "org.bouncycastle:bcprov-jdk18on")
            .version
            .as_deref(),
        Some("${bouncycastle.version}")
    );
    assert_eq!(
        find(&components, "golang.org/x/crypto").version.as_deref(),
        Some("v0.38.0")
    );
}

#[test]
fn readiness_compares_the_named_version_with_the_sourced_one() {
    let components = scan();
    let rustls = find(&components, "rustls");
    assert_eq!(rustls.readiness.len(), 2);
    assert!(rustls
        .readiness
        .iter()
        .all(|fact| fact.status == ReadinessStatus::AtOrAbove));

    // go 1.23 is the minimum the module declares: below the 1.24 facts.
    let go = find(&components, "go");
    assert!(go
        .readiness
        .iter()
        .all(|fact| fact.status == ReadinessStatus::Below));

    // cryptography 46.0.3 predates 47.0.0.
    let cryptography = find(&components, "cryptography");
    assert!(cryptography
        .readiness
        .iter()
        .all(|fact| fact.status == ReadinessStatus::Below));

    // OpenSSL 3.5.1 named by an SBOM.
    let openssl = find(&components, "openssl");
    assert!(openssl
        .readiness
        .iter()
        .all(|fact| fact.status == ReadinessStatus::AtOrAbove));

    // A distribution version string is not compared.
    let libssl = find(&components, "libssl3");
    assert!(libssl
        .readiness
        .iter()
        .all(|fact| fact.status == ReadinessStatus::NotComparable));
}

#[test]
fn a_binding_carries_no_fact_about_the_library_it_binds() {
    let components = scan();
    assert!(find(&components, "openssl-sys").readiness.is_empty());
    assert!(find(&components, "pycryptodome").readiness.is_empty());
}

#[test]
fn every_fact_cites_its_source() {
    for component in scan() {
        for fact in &component.readiness {
            assert!(fact.source.starts_with("https://"), "{}", component.name);
            assert_eq!(fact.retrieved.len(), 10, "{}", component.name);
        }
    }
}
