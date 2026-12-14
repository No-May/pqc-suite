//! Cryptographic libraries a dependency file can name, and what their own
//! release notes say about post-quantum support.
//!
//! Two tables, versioned together by [`TABLE_VERSION`].
//!
//! [`LIBRARIES`] says which package names are cryptographic libraries. It
//! states what a package *is*, from its name and its project page, and nothing
//! about how an application uses it.
//!
//! [`READINESS`] is the sourced part. Every row quotes a primary source - the
//! project's own release notes or changelog - with its URL, the publication
//! date when the source states one, and the date it was read. A library absent
//! from this table is not « not ready »: it is unverified, and the report says
//! nothing. A row is a fact about the library (« supports X since version N »),
//! never about the scanned application. ADR-036 records the inclusion rule.
//!
//! Binding crates are deliberately left without readiness rows when their
//! version is not the version of the library they bind: `openssl-sys 0.9`
//! says nothing about which OpenSSL is linked.

/// Edition of both tables. Bumped by any row change, printed in reports.
pub const TABLE_VERSION: &str = "2026-12-14";

/// One package name known to be a cryptographic library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Library {
    /// Ecosystem: `cargo`, `npm`, `pypi`, `golang`, `maven`, or
    /// `system` for operating-system packages named by an SBOM.
    pub ecosystem: &'static str,
    /// Package name as the ecosystem spells it (`group:artifact` for Maven).
    pub name: &'static str,
    /// What kind of library it is.
    pub category: &'static str,
}

/// One sourced readiness fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadinessEntry {
    /// Ecosystem, as in [`Library`].
    pub ecosystem: &'static str,
    /// Package name, as in [`Library`].
    pub name: &'static str,
    /// Capability announced.
    pub capability: &'static str,
    /// First version the source announces it in.
    pub since: &'static str,
    /// What the source says, condensed without adding to it.
    pub statement: &'static str,
    /// Condition the source attaches, if any.
    pub condition: Option<&'static str>,
    /// Release notes or changelog URL.
    pub source: &'static str,
    /// Publication date stated by the source.
    pub published: Option<&'static str>,
    /// Date the source was read.
    pub retrieved: &'static str,
}

const TLS: &str = "TLS library";
const GENERAL: &str = "general-purpose cryptographic library";
const BINDING: &str = "binding to a system cryptographic library";
const PRIMITIVE: &str = "single-primitive cryptographic crate";
const JOSE: &str = "JWT/JOSE library";
const PQC: &str = "post-quantum implementation";
const PASSWORD: &str = "password hashing library";
const PROTOCOL: &str = "protocol library with its own cryptography";
const STDLIB: &str = "language standard library (go directive of go.mod)";

const fn lib(ecosystem: &'static str, name: &'static str, category: &'static str) -> Library {
    Library {
        ecosystem,
        name,
        category,
    }
}

/// Package names recognised as cryptographic libraries.
pub const LIBRARIES: &[Library] = &[
    // Rust
    lib("cargo", "ring", GENERAL),
    lib("cargo", "rustls", TLS),
    lib("cargo", "aws-lc-rs", GENERAL),
    lib("cargo", "aws-lc-sys", BINDING),
    lib("cargo", "aws-lc-fips-sys", BINDING),
    lib("cargo", "openssl", BINDING),
    lib("cargo", "openssl-sys", BINDING),
    lib("cargo", "boring", BINDING),
    lib("cargo", "boring-sys", BINDING),
    lib("cargo", "native-tls", TLS),
    lib("cargo", "rsa", PRIMITIVE),
    lib("cargo", "p256", PRIMITIVE),
    lib("cargo", "p384", PRIMITIVE),
    lib("cargo", "p521", PRIMITIVE),
    lib("cargo", "ecdsa", PRIMITIVE),
    lib("cargo", "ed25519-dalek", PRIMITIVE),
    lib("cargo", "x25519-dalek", PRIMITIVE),
    lib("cargo", "curve25519-dalek", PRIMITIVE),
    lib("cargo", "sha1", PRIMITIVE),
    lib("cargo", "md-5", PRIMITIVE),
    lib("cargo", "md5", PRIMITIVE),
    lib("cargo", "des", PRIMITIVE),
    lib("cargo", "aes-gcm", PRIMITIVE),
    lib("cargo", "chacha20poly1305", PRIMITIVE),
    lib("cargo", "ml-kem", PQC),
    lib("cargo", "ml-dsa", PQC),
    lib("cargo", "slh-dsa", PQC),
    lib("cargo", "libcrux-ml-kem", PQC),
    lib("cargo", "pqcrypto", PQC),
    lib("cargo", "oqs", PQC),
    lib("cargo", "oqs-sys", PQC),
    lib("cargo", "rustls-post-quantum", PQC),
    lib("cargo", "jsonwebtoken", JOSE),
    lib("cargo", "ssh-key", PROTOCOL),
    lib("cargo", "russh", PROTOCOL),
    lib("cargo", "argon2", PASSWORD),
    // JavaScript
    lib("npm", "node-forge", GENERAL),
    lib("npm", "crypto-js", GENERAL),
    lib("npm", "jsonwebtoken", JOSE),
    lib("npm", "jose", JOSE),
    lib("npm", "elliptic", PRIMITIVE),
    lib("npm", "node-rsa", PRIMITIVE),
    lib("npm", "tweetnacl", GENERAL),
    lib("npm", "libsodium-wrappers", GENERAL),
    lib("npm", "openpgp", PROTOCOL),
    lib("npm", "sjcl", GENERAL),
    lib("npm", "@noble/curves", PRIMITIVE),
    lib("npm", "@noble/hashes", PRIMITIVE),
    lib("npm", "@noble/post-quantum", PQC),
    lib("npm", "ssh2", PROTOCOL),
    lib("npm", "bcrypt", PASSWORD),
    lib("npm", "bcryptjs", PASSWORD),
    // Python
    lib("pypi", "cryptography", GENERAL),
    lib("pypi", "pycryptodome", GENERAL),
    lib("pypi", "pycryptodomex", GENERAL),
    lib("pypi", "pycrypto", GENERAL),
    lib("pypi", "pyopenssl", BINDING),
    lib("pypi", "pynacl", GENERAL),
    lib("pypi", "paramiko", PROTOCOL),
    lib("pypi", "pyjwt", JOSE),
    lib("pypi", "python-jose", JOSE),
    lib("pypi", "jwcrypto", JOSE),
    lib("pypi", "ecdsa", PRIMITIVE),
    lib("pypi", "rsa", PRIMITIVE),
    lib("pypi", "liboqs-python", PQC),
    lib("pypi", "bcrypt", PASSWORD),
    lib("pypi", "passlib", PASSWORD),
    // Go
    lib("golang", "go", STDLIB),
    lib("golang", "golang.org/x/crypto", GENERAL),
    lib("golang", "github.com/cloudflare/circl", PQC),
    lib("golang", "github.com/open-quantum-safe/liboqs-go", PQC),
    lib("golang", "github.com/golang-jwt/jwt/v4", JOSE),
    lib("golang", "github.com/golang-jwt/jwt/v5", JOSE),
    lib("golang", "github.com/go-jose/go-jose/v4", JOSE),
    lib("golang", "filippo.io/edwards25519", PRIMITIVE),
    // Java
    lib("maven", "org.bouncycastle:bcprov-jdk18on", GENERAL),
    lib("maven", "org.bouncycastle:bcprov-jdk15on", GENERAL),
    lib("maven", "org.bouncycastle:bcpkix-jdk18on", GENERAL),
    lib("maven", "org.bouncycastle:bcpkix-jdk15on", GENERAL),
    lib("maven", "org.bouncycastle:bctls-jdk18on", TLS),
    lib("maven", "org.bouncycastle:bcpg-jdk18on", PROTOCOL),
    lib("maven", "com.google.crypto.tink:tink", GENERAL),
    lib("maven", "org.conscrypt:conscrypt-openjdk-uber", TLS),
    lib("maven", "com.nimbusds:nimbus-jose-jwt", JOSE),
    lib("maven", "io.jsonwebtoken:jjwt-api", JOSE),
    lib("maven", "com.auth0:java-jwt", JOSE),
    // Operating-system packages, as an SBOM names them.
    lib("system", "openssl", GENERAL),
    lib("system", "libssl3", GENERAL),
    lib("system", "libssl3t64", GENERAL),
    lib("system", "gnutls", TLS),
    lib("system", "libgcrypt", GENERAL),
    lib("system", "nss", TLS),
    lib("system", "wolfssl", TLS),
    lib("system", "libsodium", GENERAL),
    lib("system", "liboqs", PQC),
];

const OPENSSL_35: &str = "https://openssl-library.org/news/openssl-3.5-notes/";
const OPENSSL_35_KEM: &str =
    "OpenSSL 3.5.0 adds support for PQC algorithms (ML-KEM, ML-DSA and SLH-DSA)";
const OPENSSL_35_TLS: &str =
    "OpenSSL 3.5.0 changes the default TLS keyshares to offer X25519MLKEM768 and X25519";
const GO_124: &str = "https://go.dev/doc/go1.24";
const GO_126: &str = "https://go.dev/doc/go1.26";
const CRYPTOGRAPHY: &str = "https://cryptography.io/en/latest/changelog/";

/// Sourced readiness facts. Read before adding: ADR-036.
pub const READINESS: &[ReadinessEntry] = &[
    ReadinessEntry {
        ecosystem: "system",
        name: "openssl",
        capability: "ML-KEM, ML-DSA, SLH-DSA",
        since: "3.5.0",
        statement: OPENSSL_35_KEM,
        condition: None,
        source: OPENSSL_35,
        published: Some("2025-04-08"),
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "system",
        name: "openssl",
        capability: "X25519MLKEM768",
        since: "3.5.0",
        statement: OPENSSL_35_TLS,
        condition: None,
        source: OPENSSL_35,
        published: Some("2025-04-08"),
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "system",
        name: "libssl3",
        capability: "ML-KEM, ML-DSA, SLH-DSA",
        since: "3.5.0",
        statement: OPENSSL_35_KEM,
        condition: Some("libssl3 is the OpenSSL 3 shared library package; a distribution version suffix makes the version not comparable"),
        source: OPENSSL_35,
        published: Some("2025-04-08"),
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "golang",
        name: "go",
        capability: "ML-KEM (crypto/mlkem)",
        since: "1.24",
        statement: "Go 1.24 adds the crypto/mlkem package, which implements ML-KEM-768 and ML-KEM-1024 (FIPS 203)",
        condition: Some("the go directive is a minimum language version; the toolchain that builds the binary may be newer"),
        source: GO_124,
        published: None,
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "golang",
        name: "go",
        capability: "X25519MLKEM768",
        since: "1.24",
        statement: "Go 1.24 crypto/tls supports X25519MLKEM768 and enables it by default when Config.CurvePreferences is nil",
        condition: Some("GODEBUG tlsmlkem=0 reverts the default; an explicit Config.CurvePreferences replaces it"),
        source: GO_124,
        published: None,
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "golang",
        name: "go",
        capability: "SecP256r1MLKEM768, SecP384r1MLKEM1024",
        since: "1.26",
        statement: "Go 1.26 crypto/tls enables the hybrid SecP256r1MLKEM768 and SecP384r1MLKEM1024 key exchanges by default",
        condition: Some("GODEBUG tlssecpmlkem=0 or an explicit Config.CurvePreferences disables them"),
        source: GO_126,
        published: None,
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "cargo",
        name: "rustls",
        capability: "X25519MLKEM768",
        since: "0.23.22",
        statement: "rustls 0.23.22 supports X25519MLKEM768 key exchange with the aws-lc-rs provider, offered at a low negotiation priority",
        condition: Some("aws-lc-rs provider only; the prefer-post-quantum feature raises its priority"),
        source: "https://github.com/rustls/rustls/releases/tag/v%2F0.23.22",
        published: Some("2025-01-30"),
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "cargo",
        name: "rustls",
        capability: "X25519MLKEM768 preferred by default",
        since: "0.23.27",
        statement: "rustls 0.23.27 prefers post-quantum key exchange algorithms by default (prefer-post-quantum added to default features)",
        condition: Some("default features; a build with default-features = false does not get it"),
        source: "https://github.com/rustls/rustls/releases/tag/v%2F0.23.27",
        published: Some("2025-05-05"),
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "cargo",
        name: "aws-lc-rs",
        capability: "ML-KEM",
        since: "1.12.0",
        statement: "aws-lc-rs 1.12.0 makes the ML-KEM API stable (previously in the unstable module)",
        condition: None,
        source: "https://github.com/aws/aws-lc-rs/releases/tag/v1.12.0",
        published: Some("2024-12-17"),
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "pypi",
        name: "cryptography",
        capability: "ML-KEM, ML-DSA",
        since: "47.0.0",
        statement: "cryptography 47.0.0 adds ML-KEM key encapsulation and ML-DSA signing modules",
        condition: Some("47.0.0 requires an AWS-LC or BoringSSL backend, which the published wheels do not use"),
        source: CRYPTOGRAPHY,
        published: Some("2026-04-24"),
        retrieved: "2026-12-14",
    },
    ReadinessEntry {
        ecosystem: "pypi",
        name: "cryptography",
        capability: "ML-KEM, ML-DSA with OpenSSL",
        since: "48.0.0",
        statement: "cryptography 48.0.0 supports ML-KEM and ML-DSA when using OpenSSL 3.5.0 or later; post-quantum algorithms are available to users of the wheels",
        condition: None,
        source: CRYPTOGRAPHY,
        published: Some("2026-05-04"),
        retrieved: "2026-12-14",
    },
];

/// The library entry for a package, if the table knows it.
#[must_use]
pub fn library(ecosystem: &str, name: &str) -> Option<&'static Library> {
    LIBRARIES
        .iter()
        .find(|entry| entry.ecosystem == ecosystem && entry.name.eq_ignore_ascii_case(name))
}

/// Every readiness fact for a package, in table order.
pub fn readiness<'a>(
    ecosystem: &'a str,
    name: &'a str,
) -> impl Iterator<Item = &'static ReadinessEntry> + 'a {
    READINESS
        .iter()
        .filter(move |entry| entry.ecosystem == ecosystem && entry.name.eq_ignore_ascii_case(name))
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::{library, LIBRARIES, READINESS, TABLE_VERSION};
    use std::collections::BTreeSet;

    fn is_date(text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes.len() == 10
            && bytes.iter().enumerate().all(|(index, byte)| match index {
                4 | 7 => *byte == b'-',
                _ => byte.is_ascii_digit(),
            })
    }

    #[test]
    fn every_readiness_row_cites_a_primary_source_and_a_retrieval_date() {
        for row in READINESS {
            assert!(
                row.source.starts_with("https://"),
                "{}: {}",
                row.name,
                row.source
            );
            assert!(is_date(row.retrieved), "{}: {}", row.name, row.retrieved);
            if let Some(published) = row.published {
                assert!(is_date(published), "{}: {published}", row.name);
            }
            assert!(!row.statement.is_empty(), "{} has no statement", row.name);
        }
        assert!(is_date(TABLE_VERSION));
    }

    #[test]
    fn every_readiness_row_names_a_known_library() {
        // A fact about a package the scanner never reports would never reach a
        // reader, and would rot unnoticed.
        for row in READINESS {
            assert!(
                library(row.ecosystem, row.name).is_some(),
                "{}/{} has readiness but no library row",
                row.ecosystem,
                row.name
            );
        }
    }

    #[test]
    fn every_since_version_is_comparable() {
        for row in READINESS {
            assert!(
                pqc_core::component::compare_versions(row.since, row.since).is_some(),
                "{}: {} is not a plain version",
                row.name,
                row.since
            );
        }
    }

    #[test]
    fn library_rows_are_unique() {
        let mut seen = BTreeSet::new();
        for row in LIBRARIES {
            assert!(
                seen.insert((row.ecosystem, row.name)),
                "{}/{} twice",
                row.ecosystem,
                row.name
            );
        }
    }

    #[test]
    fn a_binding_crate_carries_no_readiness_of_the_library_it_binds() {
        // openssl-sys 0.9 says nothing about which OpenSSL is linked.
        for name in ["openssl", "openssl-sys", "aws-lc-sys", "boring-sys"] {
            assert_eq!(super::readiness("cargo", name).count(), 0, "{name}");
        }
        assert_eq!(super::readiness("pypi", "pyopenssl").count(), 0);
    }
}
