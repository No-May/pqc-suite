//! Configuration files: protocol versions, key-exchange groups and host key
//! algorithms a file names, and nothing the file leaves to a default.
//!
//! Six syntaxes, each checked against the vendor documentation on 2026-12-14
//! (ADR-039):
//!
//! - nginx (`ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, `ssl_conf_command`;
//!   nginx.org ngx_http_ssl_module);
//! - Apache mod_ssl (`SSLProtocol`, `SSLProxyProtocol`, `SSLCipherSuite`,
//!   `SSLProxyCipherSuite`, `SSLOpenSSLConfCmd`; httpd 2.4 mod_ssl);
//! - OpenSSH `sshd_config` and `ssh_config` (`KexAlgorithms`, `HostKeyAlgorithms`,
//!   `PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms`,
//!   `CASignatureAlgorithms`, `Ciphers`, `Protocol`; sshd_config(5));
//! - OpenSSL `.cnf` (`MinProtocol`, `MaxProtocol`, `Protocol`, `Groups`, `Curves`,
//!   `CipherString`, `default_md`; SSL_CONF_cmd(3));
//! - Kubernetes YAML: ingress-nginx ConfigMap keys (`ssl-protocols`, `ssl-ciphers`,
//!   `ssl-ecdh-curve`), nginx & ALB Ingress annotations (`nginx.ingress.kubernetes.io/*`,
//!   `alb.ingress.kubernetes.io/ssl-policy` where the TLS version is explicitly named),
//!   `cert-manager.io/v1` `Certificate` `spec.privateKey` (`algorithm`, `size`), and the
//!   Traefik TLS option fields `minVersion`, `maxVersion`, `curvePreferences`.
//!
//! Only a name the file writes is reported. `SSLProtocol all`, a default list, a
//! cipher string such as `HIGH` and a negated entry (`!RC4`, `-SSLv3`) name nothing
//! that is enabled and produce no finding. Cipher strings are read for four
//! OpenSSL keywords only (RC4, 3DES, DES, and the `kRSA` key exchange); a full
//! mapping of suites to their parts is not attempted. `java.security` is not read:
//! every key it carries that touches TLS is a restriction list (ADR-039).

use crate::rating::{provisional_rating, sanitise};
use crate::walk::collect_matching;
use pqc_core::algorithm::AlgorithmRegistry;
use pqc_core::detector::{CryptoDetector, DetectorKind, ScanRequest};
use pqc_core::error::CoreError;
use pqc_core::finding::{Finding, FindingId, KeyStrength, Location, Remediation};
use pqc_rules::StaticRegistry;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

/// Extensions this detector claims.
pub(crate) const EXTENSIONS: &[&str] = &["conf", "cnf", "yaml", "yml"];

/// File names claimed without an extension.
const NAMES: &[&str] = &["sshd_config", "ssh_config"];

const ID_PREFIX: &str = "CFG";

/// Longest evidence line kept in a finding.
const EVIDENCE_LIMIT: usize = 160;

/// Whether this detector opens the file.
pub(crate) fn claims(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| NAMES.contains(&name))
    {
        return true;
    }
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| {
            EXTENSIONS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(extension))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Syntax {
    /// `.conf`: nginx and Apache directives.
    Web,
    Ssh,
    OpenSsl,
    Yaml,
}

fn syntax_of(path: &Path) -> Option<Syntax> {
    let name = path.file_name().and_then(std::ffi::OsStr::to_str)?;
    if NAMES.contains(&name) {
        return Some(Syntax::Ssh);
    }
    let extension = path
        .extension()
        .and_then(std::ffi::OsStr::to_str)?
        .to_ascii_lowercase();
    match extension.as_str() {
        "conf" => {
            let in_ssh_directory = path.ancestors().skip(1).any(|ancestor| {
                ancestor
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|dir| dir == "sshd_config.d" || dir == "ssh_config.d")
            });
            Some(if in_ssh_directory {
                Syntax::Ssh
            } else {
                Syntax::Web
            })
        }
        "cnf" => Some(Syntax::OpenSsl),
        "yaml" | "yml" => Some(Syntax::Yaml),
        _ => None,
    }
}

/// One name a file writes, before it becomes a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    /// Registry identifier.
    pub(crate) id: &'static str,
    pub(crate) strength: KeyStrength,
    /// Candidate usages when the artefact does not state whether a key signs
    /// or establishes keys (ADR-037, ADR-049).
    pub(crate) alternatives: &'static [&'static str],
    /// 1-based line of the directive.
    pub(crate) line: usize,
    /// The directive as written, trimmed.
    pub(crate) evidence: String,
}

/// Identifiers of the rows that carry a post-quantum component.
fn is_post_quantum(id: &str) -> bool {
    matches!(
        id,
        "X25519MLKEM768"
            | "SECP256R1MLKEM768"
            | "SECP384R1MLKEM1024"
            | "MLKEM768X25519-SHA256"
            | "SNTRUP761X25519-SHA512"
            | "ML-KEM-512"
            | "ML-KEM-768"
            | "ML-KEM-1024"
    )
}

fn curve(name: &str, bits: u32) -> KeyStrength {
    NonZeroU32::new(bits).map_or(KeyStrength::Unknown, |bits| KeyStrength::NamedCurve {
        name: name.to_owned(),
        bits,
    })
}

fn modulus(bits: u32) -> KeyStrength {
    NonZeroU32::new(bits).map_or(KeyStrength::Unknown, KeyStrength::Bits)
}

/// Protocol version named by a token, in the spellings OpenSSL, nginx, Apache
/// and Traefik use. `all` and `ALL` name no version.
fn protocol(token: &str) -> Option<&'static str> {
    Some(match token.to_ascii_lowercase().as_str() {
        "sslv2" | "sslv2.0" => "SSL-2.0",
        "sslv3" | "sslv3.0" => "SSL-3.0",
        "tlsv1" | "tlsv1.0" | "versiontls10" => "TLS-1.0",
        "tlsv1.1" | "versiontls11" => "TLS-1.1",
        "tlsv1.2" | "versiontls12" => "TLS-1.2",
        "tlsv1.3" | "versiontls13" => "TLS-1.3",
        _ => return None,
    })
}

/// Key-exchange group named by a TLS configuration (IANA TLS Supported Groups
/// names, their OpenSSL aliases and the Go names Traefik takes).
fn group(token: &str) -> Option<(&'static str, KeyStrength)> {
    let token = token.trim_start_matches('?');
    Some(match token.to_ascii_lowercase().as_str() {
        "x25519" => ("ECDH", curve("Curve25519", 255)),
        "x448" => ("ECDH", curve("Curve448", 448)),
        "secp256r1" | "prime256v1" | "p-256" | "curvep256" => ("ECDH", curve("P-256", 256)),
        "secp384r1" | "p-384" | "curvep384" => ("ECDH", curve("P-384", 384)),
        "secp521r1" | "p-521" | "curvep521" => ("ECDH", curve("P-521", 521)),
        "ffdhe2048" => ("DH", modulus(2048)),
        "ffdhe3072" => ("DH", modulus(3072)),
        "ffdhe4096" => ("DH", modulus(4096)),
        "ffdhe6144" => ("DH", modulus(6144)),
        "ffdhe8192" => ("DH", modulus(8192)),
        "x25519mlkem768" => ("X25519MLKEM768", KeyStrength::Unknown),
        "secp256r1mlkem768" => ("SECP256R1MLKEM768", KeyStrength::Unknown),
        "secp384r1mlkem1024" => ("SECP384R1MLKEM1024", KeyStrength::Unknown),
        "mlkem512" => ("ML-KEM-512", KeyStrength::Unknown),
        "mlkem768" => ("ML-KEM-768", KeyStrength::Unknown),
        "mlkem1024" => ("ML-KEM-1024", KeyStrength::Unknown),
        _ => return None,
    })
}

/// Parts of an OpenSSL cipher string that name a primitive literally.
///
/// ciphers(1): `RC4`, `3DES` and `DES` are keywords, and every suite name
/// spells its cipher as a dash-separated part (`RC4-SHA`, `DES-CBC3-SHA`,
/// `EXP-DES-CBC-SHA`). A negated or reordered entry (`!`, `-`, `+`) enables
/// nothing and is skipped; so are options (`@STRENGTH`, `@SECLEVEL=2`).
fn cipher_names(spec: &str) -> Vec<(&'static str, KeyStrength)> {
    let mut found: Vec<(&'static str, KeyStrength)> = Vec::new();
    for token in spec.split(|c: char| c == ':' || c == ',' || c.is_whitespace()) {
        if token.is_empty() || token.starts_with(['!', '-', '+', '@']) {
            continue;
        }
        let parts: Vec<&str> = token.split('-').collect();
        let id = if parts.contains(&"RC4") {
            Some("RC4")
        } else if parts.contains(&"3DES") || parts.windows(2).any(|pair| pair == ["DES", "CBC3"]) {
            Some("3DES")
        } else if parts.contains(&"DES") {
            Some("DES")
        } else if token == "kRSA" {
            Some("RSA-KEY-TRANSPORT")
        } else {
            None
        };
        if let Some(id) = id {
            if !found.iter().any(|(known, _)| *known == id) {
                found.push((id, KeyStrength::Unknown));
            }
        }
    }
    found
}

/// OpenSSH key exchange method (sshd_config(5), RFC 4253 section 8.1, RFC 5656,
/// RFC 8268).
fn ssh_kex(name: &str) -> Option<(&'static str, KeyStrength)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "curve25519-sha256" | "curve25519-sha256@libssh.org" => ("ECDH", curve("Curve25519", 255)),
        "ecdh-sha2-nistp256" => ("ECDH", curve("P-256", 256)),
        "ecdh-sha2-nistp384" => ("ECDH", curve("P-384", 384)),
        "ecdh-sha2-nistp521" => ("ECDH", curve("P-521", 521)),
        // The group number fixes the modulus: Oakley group 2 (1024 bits) and
        // group 14 (2048 bits) in RFC 4253, groups 15 to 18 in RFC 8268.
        "diffie-hellman-group1-sha1" => ("DH", modulus(1024)),
        "diffie-hellman-group14-sha1" | "diffie-hellman-group14-sha256" => ("DH", modulus(2048)),
        "diffie-hellman-group15-sha512" => ("DH", modulus(3072)),
        "diffie-hellman-group16-sha512" => ("DH", modulus(4096)),
        "diffie-hellman-group17-sha512" => ("DH", modulus(6144)),
        "diffie-hellman-group18-sha512" => ("DH", modulus(8192)),
        // The server and the client negotiate the size: none is written.
        "diffie-hellman-group-exchange-sha1" | "diffie-hellman-group-exchange-sha256" => {
            ("DH", KeyStrength::Unknown)
        }
        "mlkem768x25519-sha256" => ("MLKEM768X25519-SHA256", KeyStrength::Unknown),
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => {
            ("SNTRUP761X25519-SHA512", KeyStrength::Unknown)
        }
        _ => return None,
    })
}

/// OpenSSH signature or host key algorithm.
fn ssh_signature(name: &str) -> Option<(&'static str, KeyStrength)> {
    let lower = name.to_ascii_lowercase();
    let bare = lower
        .strip_suffix("-cert-v01@openssh.com")
        .or_else(|| lower.strip_suffix("@openssh.com"))
        .unwrap_or(&lower);
    let bare = bare.strip_prefix("sk-").unwrap_or(bare);
    Some(match bare {
        "ssh-ed25519" => ("ED25519", KeyStrength::Unknown),
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => ("RSA-SIGNATURE", KeyStrength::Unknown),
        "ecdsa-sha2-nistp256" => ("ECDSA", curve("P-256", 256)),
        "ecdsa-sha2-nistp384" => ("ECDSA", curve("P-384", 384)),
        "ecdsa-sha2-nistp521" => ("ECDSA", curve("P-521", 521)),
        _ => return None,
    })
}

/// Remove a trailing comment: a `#` at the start of the text or after
/// whitespace, outside quotes.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut previous = ' ';
    for (index, character) in line.char_indices() {
        match character {
            '"' | '\'' if quote == Some(character) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(character),
            '#' if quote.is_none() && previous.is_whitespace() => {
                return line.get(..index).unwrap_or(line)
            }
            _ => {}
        }
        previous = character;
    }
    line
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

/// Collector for one file.
struct Reader {
    out: Vec<Named>,
}

impl Reader {
    fn push(&mut self, line: usize, evidence: &str, id: &'static str, strength: KeyStrength) {
        self.push_with_alternatives(line, evidence, id, strength, &[]);
    }

    fn push_with_alternatives(
        &mut self,
        line: usize,
        evidence: &str,
        id: &'static str,
        strength: KeyStrength,
        alternatives: &'static [&'static str],
    ) {
        let named = Named {
            id,
            strength,
            alternatives,
            line,
            evidence: evidence.chars().take(EVIDENCE_LIMIT).collect(),
        };
        if !self.out.iter().any(|known| {
            known.line == named.line && known.id == named.id && known.strength == named.strength
        }) {
            self.out.push(named);
        }
    }

    /// A list of protocol versions. `+` is dropped, an entry starting with `-`
    /// is a removal and is skipped.
    fn protocols(&mut self, line: usize, evidence: &str, list: &str) {
        for token in list.split(|c: char| c == ',' || c.is_whitespace()) {
            let token = unquote(token);
            if token.starts_with('-') || token.starts_with('$') {
                continue;
            }
            if let Some(id) = protocol(token.trim_start_matches('+')) {
                self.push(line, evidence, id, KeyStrength::Unknown);
            }
        }
    }

    fn groups(&mut self, line: usize, evidence: &str, list: &str) {
        for token in list.split([':', ',']) {
            let token = unquote(token);
            if token.is_empty() || token.starts_with(['-', '$', '!']) {
                continue;
            }
            if let Some((id, strength)) = group(token) {
                self.push(line, evidence, id, strength);
            }
        }
    }

    fn ciphers(&mut self, line: usize, evidence: &str, spec: &str) {
        if spec.contains('$') {
            return;
        }
        for (id, strength) in cipher_names(unquote(spec)) {
            self.push(line, evidence, id, strength);
        }
    }

    /// OpenSSL SSL_CONF command taken from a web server directive.
    fn ssl_conf(&mut self, line: usize, evidence: &str, command: &str, value: &str) {
        match command.to_ascii_lowercase().as_str() {
            "groups" | "curves" => self.groups(line, evidence, unquote(value)),
            "minprotocol" | "maxprotocol" | "protocol" => {
                self.protocols(line, evidence, unquote(value));
            }
            "cipherstring" => self.ciphers(line, evidence, value),
            _ => {}
        }
    }
}

fn split_first(text: &str) -> (&str, &str) {
    match text.split_once(char::is_whitespace) {
        Some((first, rest)) => (first, rest.trim()),
        None => (text, ""),
    }
}

fn read_web(text: &str, reader: &mut Reader) {
    for (index, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        let line = line.strip_suffix(';').unwrap_or(line).trim();
        let (name, value) = split_first(line);
        let number = index + 1;
        let evidence = line;
        match name {
            "ssl_protocols" => reader.protocols(number, evidence, value),
            "ssl_ecdh_curve" => reader.groups(number, evidence, unquote(value)),
            "ssl_ciphers" => reader.ciphers(number, evidence, value),
            "ssl_conf_command" => {
                let (command, rest) = split_first(value);
                reader.ssl_conf(number, evidence, command, rest);
            }
            _ => {
                let lower = name.to_ascii_lowercase();
                match lower.as_str() {
                    "sslprotocol" | "sslproxyprotocol" => {
                        reader.protocols(number, evidence, value);
                    }
                    "sslciphersuite" | "sslproxyciphersuite" => {
                        reader.ciphers(number, evidence, value);
                    }
                    "sslopensslconfcmd" => {
                        let (command, rest) = split_first(value);
                        reader.ssl_conf(number, evidence, command, rest);
                    }
                    _ => {}
                }
            }
        }
    }
}

fn read_ssh(text: &str, reader: &mut Reader) {
    for (index, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        let Some(split) = line.find(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        let (keyword, value) = line.split_at(split);
        let value = unquote(value.trim_start_matches(|c: char| c.is_whitespace() || c == '='));
        let number = index + 1;
        // A leading `-` removes entries from the default set: nothing is named.
        let entries = |value: &str| -> Vec<String> {
            if value.starts_with('-') {
                return Vec::new();
            }
            value
                .trim_start_matches(['+', '^'])
                .split(',')
                .map(|entry| entry.trim().to_owned())
                .filter(|entry| !entry.is_empty() && !entry.contains('*'))
                .collect()
        };
        match keyword.to_ascii_lowercase().as_str() {
            "kexalgorithms" => {
                for entry in entries(value) {
                    if let Some((id, strength)) = ssh_kex(&entry) {
                        reader.push(number, line, id, strength);
                    }
                }
            }
            "hostkeyalgorithms"
            | "pubkeyacceptedalgorithms"
            | "pubkeyacceptedkeytypes"
            | "hostbasedacceptedalgorithms"
            | "hostbasedacceptedkeytypes"
            | "casignaturealgorithms" => {
                for entry in entries(value) {
                    if let Some((id, strength)) = ssh_signature(&entry) {
                        reader.push(number, line, id, strength);
                    }
                }
            }
            "ciphers" => {
                // Only the one name of the documented list that is the DES
                // family; the other ciphers are not mapped.
                if entries(value).iter().any(|entry| entry == "3des-cbc") {
                    reader.push(number, line, "3DES", KeyStrength::Unknown);
                }
            }
            "protocol" => {
                for entry in value.split(',') {
                    match entry.trim() {
                        "1" => reader.push(number, line, "SSH-1", KeyStrength::Unknown),
                        "2" => reader.push(number, line, "SSH-2", KeyStrength::Unknown),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn read_openssl(text: &str, reader: &mut Reader) {
    for (index, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), unquote(value));
        let number = index + 1;
        match key.to_ascii_lowercase().as_str() {
            "minprotocol" | "maxprotocol" | "protocol" => {
                reader.protocols(number, line, value);
            }
            "groups" | "curves" => reader.groups(number, line, value),
            "cipherstring" => reader.ciphers(number, line, value),
            "default_md" => {
                let id = match value.to_ascii_lowercase().as_str() {
                    "md5" => Some("MD5"),
                    "sha1" => Some("SHA-1"),
                    "sha256" => Some("SHA-256"),
                    "sha384" => Some("SHA-384"),
                    "sha512" => Some("SHA-512"),
                    _ => None,
                };
                if let Some(id) = id {
                    reader.push(number, line, id, KeyStrength::Unknown);
                }
            }
            _ => {}
        }
    }
}

/// TLS protocol versions explicitly named by an AWS ALB `ssl-policy`
/// identifier (ADR-049).
///
/// Only policies whose name literally states the TLS version are matched
/// (e.g. `ELBSecurityPolicy-TLS13-1-2-2021-06`, `ELBSecurityPolicy-TLS-1-2-2017-01`,
/// `ELBSecurityPolicy-FS-1-2-2019-08`). Policies whose name carries no version
/// (such as `ELBSecurityPolicy-2016-08`) emit nothing: never infer a default.
fn alb_ssl_policy(policy: &str) -> Vec<&'static str> {
    let Some(rest) = policy.strip_prefix("ELBSecurityPolicy-") else {
        return Vec::new();
    };
    if let Some(after) = rest.strip_prefix("TLS13-") {
        let mut versions = Vec::new();
        if after.starts_with("1-0-") {
            versions.push("TLS-1.0");
        } else if after.starts_with("1-1-") {
            versions.push("TLS-1.1");
        } else if after.starts_with("1-2-") {
            versions.push("TLS-1.2");
        } else if !after.starts_with("1-3-") {
            return Vec::new();
        }
        versions.push("TLS-1.3");
        return versions;
    }
    if let Some(after) = rest
        .strip_prefix("TLS-")
        .or_else(|| rest.strip_prefix("FS-"))
    {
        if after.starts_with("1-0-") {
            return vec!["TLS-1.0"];
        }
        if after.starts_with("1-1-") {
            return vec!["TLS-1.1"];
        }
        if after.starts_with("1-2-") {
            return vec!["TLS-1.2"];
        }
        if after.starts_with("1-3-") {
            return vec!["TLS-1.3"];
        }
    }
    Vec::new()
}

/// Pending `spec.privateKey` fields of a `cert-manager.io/v1` `Certificate`.
#[derive(Default)]
struct CertPrivateKey {
    algorithm: Option<String>,
    size: Option<u32>,
    line: usize,
    evidence: String,
}

impl CertPrivateKey {
    fn flush(&mut self, reader: &mut Reader) {
        let Some(algorithm) = self.algorithm.take() else {
            self.size = None;
            return;
        };
        let size = self.size.take();
        let line = self.line;
        let evidence = std::mem::take(&mut self.evidence);
        match algorithm.as_str() {
            "RSA" => {
                let strength = size.map_or(KeyStrength::Unknown, modulus);
                reader.push_with_alternatives(
                    line,
                    &evidence,
                    "RSA-SIGNATURE",
                    strength,
                    &["RSA-KEY-TRANSPORT"],
                );
            }
            "ECDSA" => {
                let strength = match size {
                    Some(256) => curve("P-256", 256),
                    Some(384) => curve("P-384", 384),
                    Some(521) => curve("P-521", 521),
                    _ => KeyStrength::Unknown,
                };
                reader.push(line, &evidence, "ECDSA", strength);
            }
            "Ed25519" => {
                reader.push(line, &evidence, "ED25519", KeyStrength::Unknown);
            }
            _ => {}
        }
    }
}

fn read_yaml(text: &str, reader: &mut Reader) {
    let mut list_indent: Option<usize> = None;
    let mut api_version = String::new();
    let mut kind = String::new();
    let mut spec_indent: Option<usize> = None;
    let mut private_key_indent: Option<usize> = None;
    let mut cert_key = CertPrivateKey::default();

    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let content = strip_comment(raw);
        let trimmed = content.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            cert_key.flush(reader);
            list_indent = None;
            api_version.clear();
            kind.clear();
            spec_indent = None;
            private_key_indent = None;
            continue;
        }
        let indent = content.len() - content.trim_start().len();

        if let Some(pk_indent) = private_key_indent {
            if indent <= pk_indent {
                cert_key.flush(reader);
                private_key_indent = None;
            }
        }
        if let Some(sp_indent) = spec_indent {
            if indent <= sp_indent {
                spec_indent = None;
            }
        }

        if let Some(parent) = list_indent {
            if let Some(item) = trimmed.strip_prefix("- ") {
                if indent > parent {
                    reader.groups(number, trimmed, unquote(item));
                    continue;
                }
            }
            list_indent = None;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = unquote(key);
        let value = unquote(value);
        if value.contains("{{") || value == "|" || value == ">" {
            continue;
        }

        if indent == 0 {
            match key {
                "apiVersion" => {
                    api_version = value.to_owned();
                    continue;
                }
                "kind" => {
                    kind = value.to_owned();
                    continue;
                }
                "spec" if value.is_empty() => {
                    spec_indent = Some(indent);
                    continue;
                }
                _ => {}
            }
        }

        let is_cert_manager_cert = api_version == "cert-manager.io/v1" && kind == "Certificate";
        if is_cert_manager_cert {
            if let Some(pk_indent) = private_key_indent {
                if indent > pk_indent {
                    match key {
                        "algorithm" if !value.is_empty() => {
                            cert_key.algorithm = Some(value.to_owned());
                            cert_key.line = number;
                            cert_key.evidence =
                                format!("cert-manager Certificate privateKey: {trimmed}");
                        }
                        "size" => {
                            if let Ok(parsed) = value.parse::<u32>() {
                                cert_key.size = Some(parsed);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
            }
            if let Some(sp_indent) = spec_indent {
                if indent > sp_indent && key == "privateKey" && value.is_empty() {
                    private_key_indent = Some(indent);
                    continue;
                }
            }
        }

        match key {
            "ssl-protocols"
            | "nginx.ingress.kubernetes.io/ssl-protocols"
            | "nginx.ingress.kubernetes.io/proxy-ssl-protocols" => {
                reader.protocols(number, trimmed, value);
            }
            "ssl-ciphers"
            | "nginx.ingress.kubernetes.io/ssl-ciphers"
            | "nginx.ingress.kubernetes.io/proxy-ssl-ciphers" => {
                reader.ciphers(number, trimmed, value);
            }
            "ssl-ecdh-curve" | "nginx.ingress.kubernetes.io/ssl-ecdh-curve" => {
                reader.groups(number, trimmed, value);
            }
            "alb.ingress.kubernetes.io/ssl-policy" => {
                for id in alb_ssl_policy(value) {
                    reader.push(number, trimmed, id, KeyStrength::Unknown);
                }
            }
            // Traefik TLS options: the `VersionTLS1x` spelling is the only one
            // read, so a `minVersion` of another tool is not mistaken for it.
            "minVersion" | "maxVersion" if value.starts_with("VersionTLS") => {
                reader.protocols(number, trimmed, value);
            }
            "curvePreferences" => {
                if let Some(inline) = value
                    .strip_prefix('[')
                    .and_then(|rest| rest.strip_suffix(']'))
                {
                    reader.groups(number, trimmed, inline);
                } else if value.is_empty() {
                    list_indent = Some(indent);
                }
            }
            _ => {}
        }
    }
    cert_key.flush(reader);
}

/// Every name a configuration file writes.
pub(crate) fn read(syntax_path: &Path, text: &str) -> Vec<Named> {
    let mut reader = Reader { out: Vec::new() };
    match syntax_of(syntax_path) {
        Some(Syntax::Web) => read_web(text, &mut reader),
        Some(Syntax::Ssh) => read_ssh(text, &mut reader),
        Some(Syntax::OpenSsl) => read_openssl(text, &mut reader),
        Some(Syntax::Yaml) => read_yaml(text, &mut reader),
        None => {}
    }
    reader.out
}

/// Protocol versions, key exchanges and host keys named in configuration files.
pub struct ConfigDetector {
    registry: StaticRegistry,
}

impl ConfigDetector {
    /// A detector over the compiled-in registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: StaticRegistry::new(),
        }
    }
}

impl Default for ConfigDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoDetector for ConfigDetector {
    fn kind(&self) -> DetectorKind {
        DetectorKind::Configuration
    }

    fn supports(&self, target: &Path) -> bool {
        claims(target)
    }

    fn scan(&self, request: &ScanRequest) -> Result<Vec<Finding>, CoreError> {
        let files = collect_matching(request, claims)?;
        let mut findings = Vec::new();
        for (index, path) in files.iter().enumerate() {
            if !crate::within_size_limit(path) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            let display = if request.anonymize {
                PathBuf::from(format!("file-{ID_PREFIX}-{index:04}"))
            } else {
                path.clone()
            };
            let names = read(path, &text);
            for (ordinal, named) in names.iter().enumerate() {
                let Some(algorithm) = self.registry.resolve(named.id) else {
                    continue;
                };
                // A classical group listed beside a hybrid one in the same
                // directive is the fallback of a hybrid deployment, not a
                // deployment that has not started to migrate.
                let fallback = matches!(named.id, "ECDH" | "DH")
                    && names
                        .iter()
                        .any(|other| other.line == named.line && is_post_quantum(other.id));
                let (severity, score) = provisional_rating(algorithm, &named.strength);
                let line = u32::try_from(named.line).ok().and_then(NonZeroU32::new);
                findings.push(Finding {
                    id: FindingId::new(format!(
                        "{ID_PREFIX}-{}-{}-{}-{ordinal}",
                        algorithm.id,
                        sanitise(&display.display().to_string()),
                        named.line
                    )),
                    detector: DetectorKind::Configuration,
                    alternatives: named
                        .alternatives
                        .iter()
                        .filter_map(|other| self.registry.resolve(other))
                        .map(|other| other.id.clone())
                        .collect(),
                    assumption: None,
                    algorithm: algorithm.id.clone(),
                    strength: named.strength.clone(),
                    location: Location {
                        path: display.clone(),
                        line,
                        column: None,
                    },
                    severity,
                    score,
                    evidence: if request.anonymize {
                        None
                    } else {
                        Some(named.evidence.clone())
                    },
                    remediation: algorithm
                        .replacement
                        .as_ref()
                        .map(|replacement| Remediation {
                            target: replacement.target.clone(),
                            command: None,
                            caveat: fallback.then(|| {
                                "the same directive also names a post-quantum or hybrid group: this entry is the classical fallback"
                                    .to_owned()
                            }),
                        }),
                });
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

#[cfg(test)]
mod tests {
    use super::{cipher_names, protocol, ssh_kex, ssh_signature, strip_comment};

    #[test]
    fn a_negated_or_reordered_cipher_entry_names_nothing() {
        assert!(cipher_names("HIGH:!RC4:-3DES:+DES:@STRENGTH").is_empty());
        let ids: Vec<&str> = cipher_names("RC4-SHA:DES-CBC3-SHA:EXP-DES-CBC-SHA:kRSA")
            .iter()
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(ids, ["RC4", "3DES", "DES", "RSA-KEY-TRANSPORT"]);
    }

    #[test]
    fn a_default_or_a_shortcut_is_not_a_version() {
        assert_eq!(protocol("all"), None);
        assert_eq!(protocol("ALL"), None);
        assert_eq!(protocol("TLSv1.2"), Some("TLS-1.2"));
        assert_eq!(protocol("VersionTLS13"), Some("TLS-1.3"));
        assert_eq!(protocol("1.2"), None);
    }

    #[test]
    fn ssh_names_resolve_by_their_documented_meaning() {
        assert_eq!(
            ssh_kex("diffie-hellman-group16-sha512").map(|k| k.0),
            Some("DH")
        );
        assert_eq!(ssh_kex("mlkem768nistp256-sha256"), None);
        assert_eq!(
            ssh_signature("sk-ssh-ed25519@openssh.com").map(|k| k.0),
            Some("ED25519")
        );
        assert_eq!(
            ssh_signature("rsa-sha2-256-cert-v01@openssh.com").map(|k| k.0),
            Some("RSA-SIGNATURE")
        );
        assert_eq!(
            ssh_signature("webauthn-sk-ecdsa-sha2-nistp256@openssh.com"),
            None
        );
    }

    #[test]
    fn a_hash_inside_a_quoted_value_is_not_a_comment() {
        assert_eq!(strip_comment("a b # c"), "a b ");
        assert_eq!(strip_comment(r#"a "b # c""#), r#"a "b # c""#);
        assert_eq!(strip_comment("ssl_ciphers A#B;"), "ssl_ciphers A#B;");
    }
}
