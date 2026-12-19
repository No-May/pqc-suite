//! Opt-in live TLS and SSH endpoint probe (ADR-048).
//!
//! Static scans never touch this module: a socket is opened only when the
//! operator explicitly invokes `pqc-scan probe <TARGET>...`.
//!
//! All packet construction and parsing is implemented in pure Rust over
//! `std::net::TcpStream` with strict read bounds and timeouts, so the workspace
//! pulls no external network stack and keeps its MSRV (1.85) and `deny.toml`
//! untouched. Observed protocol versions, key-exchange groups, host keys and
//! X.509 certificates are mapped strictly to existing `pqc-rules` registry
//! identifiers so they go through the same profile evaluator as static scans.

pub mod ssh;
pub mod tls;

use crate::rating::{provisional_rating, sanitise};
use pqc_core::algorithm::AlgorithmRegistry;
use pqc_core::detector::DetectorKind;
use pqc_core::finding::{Finding, FindingId, KeyStrength, Location, Remediation};
use pqc_rules::StaticRegistry;
use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

/// Default connection and read/write timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 5;

/// Upper bound on `--timeout` in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;

/// Protocol selection passed by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolChoice {
    /// Infer from target scheme or port (port 22 -> SSH, otherwise TLS).
    Auto,
    /// Force TLS handshake probe.
    Tls,
    /// Force SSH banner + KEXINIT probe.
    Ssh,
}

impl ProtocolChoice {
    /// Parse a `--protocol` flag value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "tls" => Some(Self::Tls),
            "ssh" => Some(Self::Ssh),
            _ => None,
        }
    }
}

/// Resolved protocol for one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// TLS endpoint.
    Tls,
    /// SSH endpoint.
    Ssh,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls => f.write_str("tls"),
            Self::Ssh => f.write_str("ssh"),
        }
    }
}

/// Parsed endpoint target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    /// Display string used as the finding location path.
    pub display: String,
    /// Hostname or IP literal (without brackets for IPv6).
    pub host: String,
    /// TCP port (1..=65535).
    pub port: u16,
    /// Protocol to speak with this endpoint.
    pub protocol: Protocol,
    /// Optional SNI hostname for TLS (omitted for bare IP literals unless overridden).
    pub sni: Option<String>,
}

/// Error returned when parsing a target or probing an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// Invalid target syntax or conflicting options.
    InvalidTarget(String),
    /// DNS resolution, TCP connection, timeout or I/O failure.
    Io(String),
    /// Peer returned malformed, truncated or unexpected protocol bytes.
    Protocol(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget(msg) => write!(f, "invalid target: {msg}"),
            Self::Io(msg) => write!(f, "connection error: {msg}"),
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Parse one target string into a [`ProbeTarget`].
///
/// Accepts `tls://host[:port]`, `ssh://host[:port]`, `host:port`,
/// `[ipv6]:port`, or bare `host`.
pub fn parse_target(
    raw: &str,
    choice: ProtocolChoice,
    sni_override: Option<&str>,
) -> Result<ProbeTarget, ProbeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProbeError::InvalidTarget("empty target".to_owned()));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ProbeError::InvalidTarget(
            "target contains control characters".to_owned(),
        ));
    }

    let (scheme_proto, remainder) = if let Some(rest) = trimmed.strip_prefix("tls://") {
        (Some(Protocol::Tls), rest)
    } else if let Some(rest) = trimmed.strip_prefix("ssh://") {
        (Some(Protocol::Ssh), rest)
    } else if trimmed.contains("://") {
        return Err(ProbeError::InvalidTarget(format!(
            "unsupported scheme in '{trimmed}'; expected tls:// or ssh://"
        )));
    } else {
        (None, trimmed)
    };

    if let (Some(scheme), ProtocolChoice::Tls) = (scheme_proto, choice) {
        if scheme != Protocol::Tls {
            return Err(ProbeError::InvalidTarget(format!(
                "'{trimmed}' specifies ssh:// but --protocol tls was requested"
            )));
        }
    }
    if let (Some(scheme), ProtocolChoice::Ssh) = (scheme_proto, choice) {
        if scheme != Protocol::Ssh {
            return Err(ProbeError::InvalidTarget(format!(
                "'{trimmed}' specifies tls:// but --protocol ssh was requested"
            )));
        }
    }

    let remainder = remainder.trim_end_matches('/');
    let (host, explicit_port) = split_host_port(remainder)?;
    if host.is_empty() {
        return Err(ProbeError::InvalidTarget(format!(
            "missing host in '{trimmed}'"
        )));
    }

    let protocol = match (scheme_proto, choice) {
        (Some(proto), _) => proto,
        (None, ProtocolChoice::Tls) => Protocol::Tls,
        (None, ProtocolChoice::Ssh) => Protocol::Ssh,
        (None, ProtocolChoice::Auto) => match explicit_port {
            Some(22) => Protocol::Ssh,
            _ => Protocol::Tls,
        },
    };

    let port = match explicit_port {
        Some(port) => port,
        None => match protocol {
            Protocol::Tls => 443,
            Protocol::Ssh => 22,
        },
    };

    let sni = match sni_override {
        Some(override_host) => {
            let clean = override_host.trim();
            if clean.is_empty() || clean.chars().any(char::is_control) {
                return Err(ProbeError::InvalidTarget(
                    "--sni must be a non-empty hostname without control characters".to_owned(),
                ));
            }
            Some(clean.to_owned())
        }
        None => {
            if host.parse::<IpAddr>().is_ok() {
                None
            } else {
                Some(host.clone())
            }
        }
    };

    let display = if host.contains(':') {
        format!("{protocol}://[{host}]:{port}")
    } else {
        format!("{protocol}://{host}:{port}")
    };

    Ok(ProbeTarget {
        display,
        host,
        port,
        protocol,
        sni,
    })
}

fn split_host_port(input: &str) -> Result<(String, Option<u16>), ProbeError> {
    if let Some(after_open) = input.strip_prefix('[') {
        let Some((host, after_close)) = after_open.split_once(']') else {
            return Err(ProbeError::InvalidTarget(format!(
                "unclosed IPv6 bracket in '{input}'"
            )));
        };
        if after_close.is_empty() {
            return Ok((host.to_owned(), None));
        }
        let Some(port_str) = after_close.strip_prefix(':') else {
            return Err(ProbeError::InvalidTarget(format!(
                "unexpected characters after ']' in '{input}'"
            )));
        };
        let port = parse_port(port_str, input)?;
        return Ok((host.to_owned(), Some(port)));
    }

    // Bare IPv6 address without brackets (more than one colon).
    if input.matches(':').count() > 1 {
        if input.parse::<IpAddr>().is_ok() {
            return Ok((input.to_owned(), None));
        }
        return Err(ProbeError::InvalidTarget(format!(
            "ambiguous address '{input}'; wrap IPv6 literals in brackets: [addr]:port"
        )));
    }

    if let Some((host, port_str)) = input.rsplit_once(':') {
        let port = parse_port(port_str, input)?;
        Ok((host.to_owned(), Some(port)))
    } else {
        Ok((input.to_owned(), None))
    }
}

fn parse_port(port_str: &str, full: &str) -> Result<u16, ProbeError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| ProbeError::InvalidTarget(format!("invalid port '{port_str}' in '{full}'")))?;
    if port == 0 {
        return Err(ProbeError::InvalidTarget(format!(
            "port must be between 1 and 65535 in '{full}'"
        )));
    }
    Ok(port)
}

/// Connect to `target` over TCP with the given timeout applied to connect, read and write.
pub(crate) fn connect_tcp(
    target: &ProbeTarget,
    timeout: Duration,
) -> Result<TcpStream, ProbeError> {
    let addrs: Vec<SocketAddr> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|error| {
            ProbeError::Io(format!(
                "cannot resolve {}:{}: {error}",
                target.host, target.port
            ))
        })?
        .collect();

    if addrs.is_empty() {
        return Err(ProbeError::Io(format!(
            "no addresses resolved for {}:{}",
            target.host, target.port
        )));
    }

    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }

    let reason = last_error
        .map(|error| error.to_string())
        .unwrap_or_else(|| "unknown error".to_owned());
    Err(ProbeError::Io(format!(
        "cannot connect to {}:{}: {reason}",
        target.host, target.port
    )))
}

/// Probe a single endpoint and return findings mapped to the compiled-in registry.
pub fn probe_target(target: &ProbeTarget, timeout: Duration) -> Result<Vec<Finding>, ProbeError> {
    match target.protocol {
        Protocol::Tls => tls::probe(target, timeout),
        Protocol::Ssh => ssh::probe(target, timeout),
    }
}

/// Helper for building a `DetectorKind::Runtime` finding from a registry algorithm id.
pub(crate) fn build_runtime_finding(
    registry: &StaticRegistry,
    algorithm_id: &str,
    strength: KeyStrength,
    target_display: &str,
    evidence: String,
    ordinal: usize,
    fallback_caveat: bool,
) -> Option<Finding> {
    let algorithm = registry.resolve(algorithm_id)?;
    let (severity, score) = provisional_rating(algorithm, &strength);
    let remediation = algorithm
        .replacement
        .as_ref()
        .map(|replacement| Remediation {
            target: replacement.target.clone(),
            command: None,
            caveat: if fallback_caveat {
                Some(
                    "offered alongside a post-quantum hybrid key exchange on this endpoint                      (fallback for classical peers)"
                        .to_owned(),
                )
            } else {
                None
            },
        });
    Some(Finding {
        id: FindingId::new(format!(
            "PRB-{}-{}-{ordinal}",
            algorithm.id,
            sanitise(target_display)
        )),
        detector: DetectorKind::Runtime,
        alternatives: Vec::new(),
        assumption: None,
        algorithm: algorithm.id.clone(),
        strength,
        location: Location {
            path: PathBuf::from(target_display),
            line: None,
            column: None,
        },
        severity,
        score,
        evidence: Some(evidence),
        remediation,
    })
}

/// Construct a curve `KeyStrength`.
pub(crate) fn curve_strength(name: &'static str, bits: u32) -> KeyStrength {
    NonZeroU32::new(bits).map_or(KeyStrength::Unknown, |bits| KeyStrength::NamedCurve {
        name: name.to_owned(),
        bits,
    })
}

/// Construct a modulus `KeyStrength`.
pub(crate) fn modulus_strength(bits: u32) -> KeyStrength {
    NonZeroU32::new(bits).map_or(KeyStrength::Unknown, KeyStrength::Bits)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{parse_target, Protocol, ProtocolChoice};

    #[test]
    fn parses_schemes_ports_and_auto_protocol() {
        let t1 = parse_target("example.com", ProtocolChoice::Auto, None).expect("valid");
        assert_eq!(t1.protocol, Protocol::Tls);
        assert_eq!(t1.port, 443);
        assert_eq!(t1.sni.as_deref(), Some("example.com"));

        let t2 = parse_target("example.com:22", ProtocolChoice::Auto, None).expect("valid");
        assert_eq!(t2.protocol, Protocol::Ssh);
        assert_eq!(t2.port, 22);

        let t3 = parse_target("ssh://127.0.0.1:2222", ProtocolChoice::Auto, None).expect("valid");
        assert_eq!(t3.protocol, Protocol::Ssh);
        assert_eq!(t3.port, 2222);
        assert_eq!(t3.sni, None);

        let t4 = parse_target("tls://[::1]:8443", ProtocolChoice::Auto, Some("api.test"))
            .expect("valid");
        assert_eq!(t4.protocol, Protocol::Tls);
        assert_eq!(t4.host, "::1");
        assert_eq!(t4.port, 8443);
        assert_eq!(t4.sni.as_deref(), Some("api.test"));
    }

    #[test]
    fn rejects_conflicting_scheme_and_protocol() {
        assert!(parse_target("ssh://example.com", ProtocolChoice::Tls, None).is_err());
        assert!(parse_target("tls://example.com", ProtocolChoice::Ssh, None).is_err());
        assert!(parse_target("http://example.com", ProtocolChoice::Auto, None).is_err());
        assert!(parse_target("example.com:0", ProtocolChoice::Tls, None).is_err());
    }
}
