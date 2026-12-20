//! Pure-Rust SSH banner and KEXINIT endpoint probe (RFC 4253).
//!
//! Reads the server's identification banner (SSH-2.0-...), sends a minimal
//! client banner and SSH_MSG_KEXINIT, parses the server's SSH_MSG_KEXINIT
//! algorithm lists, and maps every offered protocol version, key-exchange
//! method and host-key algorithm onto existing pqc-rules registry identifiers.

use crate::probe::{
    build_runtime_finding, connect_tcp, curve_strength, modulus_strength, ProbeError, ProbeTarget,
};
use pqc_core::finding::{Finding, KeyStrength};
use pqc_rules::StaticRegistry;
use rand_core::{OsRng, RngCore};
use std::io::{Read, Write};
use std::time::Duration;

const SSH_MSG_KEXINIT: u8 = 20;
const CLIENT_BANNER: &[u8] = b"SSH-2.0-pqc-scan_probe\r\n";

/// Maximum pre-banner lines accepted before SSH- (RFC 4253 §4.2).
const MAX_BANNER_LINES: usize = 32;
/// Maximum line length for SSH identification strings (RFC 4253 §4.2).
const MAX_BANNER_LINE_LEN: usize = 512;
/// Maximum SSH binary packet length accepted for KEXINIT.
const MAX_PACKET_LEN: usize = 65_536;

/// Parsed SSH protocol versions from the server banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshBanner {
    /// Raw SSH-... identification line (trimmed of CR/LF).
    pub raw: String,
    /// Protocol identifiers (SSH-2, SSH-1, or both for SSH-1.99).
    pub protocols: Vec<&'static str>,
}

/// Server-offered algorithm lists from SSH_MSG_KEXINIT.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshKexInit {
    /// Offered kex_algorithms.
    pub kex_algorithms: Vec<String>,
    /// Offered server_host_key_algorithms.
    pub server_host_key_algorithms: Vec<String>,
    /// Offered encryption_algorithms_client_to_server.
    pub encryption_c2s: Vec<String>,
    /// Offered encryption_algorithms_server_to_client.
    pub encryption_s2c: Vec<String>,
}

/// Complete observation from one SSH probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshObservation {
    /// Server identification banner.
    pub banner: SshBanner,
    /// Server SSH_MSG_KEXINIT lists, when received.
    pub kexinit: Option<SshKexInit>,
}

/// Probe a live SSH endpoint over TCP and return findings mapped to the registry.
pub fn probe(target: &ProbeTarget, timeout: Duration) -> Result<Vec<Finding>, ProbeError> {
    let mut stream = connect_tcp(target, timeout)?;
    let mut cookie = [0u8; 16];
    OsRng.fill_bytes(&mut cookie);
    let obs = run_ssh_exchange(&mut stream, cookie)?;
    Ok(findings_from_observation(&obs, &target.display))
}

/// Perform the SSH banner + KEXINIT exchange over any Read + Write transport.
pub fn run_ssh_exchange<RW: Read + Write>(
    stream: &mut RW,
    cookie: [u8; 16],
) -> Result<SshObservation, ProbeError> {
    let raw_banner = read_server_banner(stream)?;
    let banner = parse_banner(&raw_banner)?;

    // SSH-1.5 servers do not speak the SSH-2 binary KEXINIT packet.
    if !banner.protocols.contains(&"SSH-2") {
        return Ok(SshObservation {
            banner,
            kexinit: None,
        });
    }

    let kex_packet = build_client_kexinit(cookie);
    let mut outbound = Vec::with_capacity(CLIENT_BANNER.len().saturating_add(kex_packet.len()));
    outbound.extend_from_slice(CLIENT_BANNER);
    outbound.extend_from_slice(&kex_packet);
    stream
        .write_all(&outbound)
        .map_err(|error| ProbeError::Io(format!("failed to send SSH banner/KEXINIT: {error}")))?;
    let _ = stream.flush();

    let payload = read_ssh_packet(stream)?;
    let kexinit = parse_kexinit_payload(&payload)?;
    Ok(SshObservation {
        banner,
        kexinit: Some(kexinit),
    })
}

/// Build a minimal, RFC 4253-compliant SSH_MSG_KEXINIT binary packet.
#[must_use]
pub fn build_client_kexinit(cookie: [u8; 16]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(256);
    payload.push(SSH_MSG_KEXINIT);
    payload.extend_from_slice(&cookie);

    // 10 name-lists per RFC 4253 §7.1
    push_name_list(
        &mut payload,
        "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256",
    );
    push_name_list(
        &mut payload,
        "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-rsa",
    );
    push_name_list(
        &mut payload,
        "aes256-gcm@openssh.com,aes128-gcm@openssh.com",
    );
    push_name_list(
        &mut payload,
        "aes256-gcm@openssh.com,aes128-gcm@openssh.com",
    );
    push_name_list(&mut payload, "hmac-sha2-256");
    push_name_list(&mut payload, "hmac-sha2-256");
    push_name_list(&mut payload, "none");
    push_name_list(&mut payload, "none");
    push_name_list(&mut payload, "");
    push_name_list(&mut payload, "");

    // first_kex_packet_follows = false, reserved = 0
    payload.push(0);
    payload.extend_from_slice(&0u32.to_be_bytes());

    wrap_ssh_packet(&payload)
}

/// Wrap an SSH payload into a binary packet (RFC 4253 §6, 8-byte alignment).
#[must_use]
pub fn wrap_ssh_packet(payload: &[u8]) -> Vec<u8> {
    let unpadded = 5usize.saturating_add(payload.len());
    let mut padding_len = (8 - (unpadded % 8)) % 8;
    if padding_len < 4 {
        padding_len = padding_len.saturating_add(8);
    }
    let packet_len = 1usize
        .saturating_add(payload.len())
        .saturating_add(padding_len);

    let mut packet = Vec::with_capacity(4usize.saturating_add(packet_len));
    packet.extend_from_slice(&u32::try_from(packet_len).unwrap_or(0).to_be_bytes());
    packet.push(u8::try_from(padding_len).unwrap_or(4));
    packet.extend_from_slice(payload);
    packet.resize(packet.len().saturating_add(padding_len), 0);
    packet
}

/// Parse an SSH-... identification string into protocol versions.
pub fn parse_banner(raw: &str) -> Result<SshBanner, ProbeError> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let Some(rest) = trimmed.strip_prefix("SSH-") else {
        return Err(ProbeError::Protocol(format!(
            "invalid SSH identification banner: '{trimmed}'"
        )));
    };
    let version = rest.split('-').next().unwrap_or("");
    let protocols = match version {
        "2.0" => vec!["SSH-2"],
        "1.99" => vec!["SSH-1", "SSH-2"],
        v if v.starts_with("1.") => vec!["SSH-1"],
        _ => {
            return Err(ProbeError::Protocol(format!(
                "unrecognised SSH protocol version '{version}' in banner '{trimmed}'"
            )));
        }
    };
    Ok(SshBanner {
        raw: trimmed.to_owned(),
        protocols,
    })
}

/// Parse an SSH_MSG_KEXINIT packet payload (starting at message type byte 20).
pub fn parse_kexinit_payload(payload: &[u8]) -> Result<SshKexInit, ProbeError> {
    let Some(&msg_type) = payload.first() else {
        return Err(ProbeError::Protocol("empty SSH packet payload".to_owned()));
    };
    if msg_type != SSH_MSG_KEXINIT {
        return Err(ProbeError::Protocol(format!(
            "expected SSH_MSG_KEXINIT (20), got message type {msg_type}"
        )));
    }
    if payload.len() < 17 {
        return Err(ProbeError::Protocol(
            "truncated SSH_MSG_KEXINIT (missing cookie)".to_owned(),
        ));
    }

    let mut offset = 17usize;
    let kex_algorithms = read_name_list(payload, &mut offset)?;
    let server_host_key_algorithms = read_name_list(payload, &mut offset)?;
    let encryption_c2s = read_name_list(payload, &mut offset)?;
    let encryption_s2c = read_name_list(payload, &mut offset)?;
    for _ in 0..6 {
        let _ = read_name_list(payload, &mut offset)?;
    }

    Ok(SshKexInit {
        kex_algorithms,
        server_host_key_algorithms,
        encryption_c2s,
        encryption_s2c,
    })
}

/// Convert an SshObservation into registry-backed findings.
#[must_use]
pub fn findings_from_observation(obs: &SshObservation, target_display: &str) -> Vec<Finding> {
    let registry = StaticRegistry::new();
    let mut findings = Vec::new();
    let mut ordinal = 1usize;

    // 1. Protocol versions from banner
    for &proto_id in &obs.banner.protocols {
        let evidence = format!("SSH banner: {}", obs.banner.raw);
        if let Some(finding) = build_runtime_finding(
            &registry,
            proto_id,
            KeyStrength::Unknown,
            target_display,
            evidence,
            ordinal,
            false,
        ) {
            findings.push(finding);
            ordinal = ordinal.saturating_add(1);
        }
    }

    let Some(kexinit) = &obs.kexinit else {
        return findings;
    };

    // 2. Key-exchange algorithms
    let mut mapped_kex: Vec<(&'static str, KeyStrength, String)> = Vec::new();
    for raw_name in &kexinit.kex_algorithms {
        if let Some((alg_id, strength)) = ssh_kex_mapping(raw_name) {
            if !mapped_kex
                .iter()
                .any(|(id, str_val, _)| *id == alg_id && *str_val == strength)
            {
                mapped_kex.push((alg_id, strength, raw_name.clone()));
            }
        }
    }
    let has_pq_kex = mapped_kex
        .iter()
        .any(|(id, _, _)| matches!(*id, "MLKEM768X25519-SHA256" | "SNTRUP761X25519-SHA512"));

    for (alg_id, strength, raw_name) in mapped_kex {
        let fallback = has_pq_kex && matches!(alg_id, "ECDH" | "DH");
        let evidence = format!("SSH KEXINIT kex_algorithms: {raw_name}");
        if let Some(finding) = build_runtime_finding(
            &registry,
            alg_id,
            strength,
            target_display,
            evidence,
            ordinal,
            fallback,
        ) {
            findings.push(finding);
            ordinal = ordinal.saturating_add(1);
        }
    }

    // 3. Server host key algorithms
    let mut mapped_host_keys: Vec<(&'static str, KeyStrength, String)> = Vec::new();
    for raw_name in &kexinit.server_host_key_algorithms {
        if let Some((alg_id, strength)) = ssh_host_key_mapping(raw_name) {
            if !mapped_host_keys
                .iter()
                .any(|(id, str_val, _)| *id == alg_id && *str_val == strength)
            {
                mapped_host_keys.push((alg_id, strength, raw_name.clone()));
            }
        }
    }
    for (alg_id, strength, raw_name) in mapped_host_keys {
        let evidence = format!("SSH KEXINIT server_host_key_algorithms: {raw_name}");
        if let Some(finding) = build_runtime_finding(
            &registry,
            alg_id,
            strength,
            target_display,
            evidence,
            ordinal,
            false,
        ) {
            findings.push(finding);
            ordinal = ordinal.saturating_add(1);
        }
    }

    // 4. Legacy 3DES cipher if offered
    let offers_3des = kexinit
        .encryption_c2s
        .iter()
        .chain(kexinit.encryption_s2c.iter())
        .any(|c| c.eq_ignore_ascii_case("3des-cbc"));
    if offers_3des {
        if let Some(finding) = build_runtime_finding(
            &registry,
            "3DES",
            KeyStrength::Unknown,
            target_display,
            "SSH KEXINIT encryption_algorithms: 3des-cbc".to_owned(),
            ordinal,
            false,
        ) {
            findings.push(finding);
        }
    }

    findings
}

fn ssh_kex_mapping(name: &str) -> Option<(&'static str, KeyStrength)> {
    Some(match name.to_ascii_lowercase().as_str() {
        "mlkem768x25519-sha256" => ("MLKEM768X25519-SHA256", KeyStrength::Unknown),
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => {
            ("SNTRUP761X25519-SHA512", KeyStrength::Unknown)
        }
        "curve25519-sha256" | "curve25519-sha256@libssh.org" => {
            ("ECDH", curve_strength("Curve25519", 255))
        }
        "ecdh-sha2-nistp256" => ("ECDH", curve_strength("P-256", 256)),
        "ecdh-sha2-nistp384" => ("ECDH", curve_strength("P-384", 384)),
        "ecdh-sha2-nistp521" => ("ECDH", curve_strength("P-521", 521)),
        "diffie-hellman-group1-sha1" => ("DH", modulus_strength(1024)),
        "diffie-hellman-group14-sha1" | "diffie-hellman-group14-sha256" => {
            ("DH", modulus_strength(2048))
        }
        "diffie-hellman-group15-sha512" => ("DH", modulus_strength(3072)),
        "diffie-hellman-group16-sha512" => ("DH", modulus_strength(4096)),
        "diffie-hellman-group17-sha512" => ("DH", modulus_strength(6144)),
        "diffie-hellman-group18-sha512" => ("DH", modulus_strength(8192)),
        "diffie-hellman-group-exchange-sha1" | "diffie-hellman-group-exchange-sha256" => {
            ("DH", KeyStrength::Unknown)
        }
        _ => return None,
    })
}

fn ssh_host_key_mapping(name: &str) -> Option<(&'static str, KeyStrength)> {
    let lower = name.to_ascii_lowercase();
    let bare = lower
        .strip_suffix("-cert-v01@openssh.com")
        .or_else(|| lower.strip_suffix("@openssh.com"))
        .unwrap_or(&lower);
    let bare = bare.strip_prefix("sk-").unwrap_or(bare);
    Some(match bare {
        "ssh-ed25519" => ("ED25519", KeyStrength::Unknown),
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => ("RSA-SIGNATURE", KeyStrength::Unknown),
        "ecdsa-sha2-nistp256" => ("ECDSA", curve_strength("P-256", 256)),
        "ecdsa-sha2-nistp384" => ("ECDSA", curve_strength("P-384", 384)),
        "ecdsa-sha2-nistp521" => ("ECDSA", curve_strength("P-521", 521)),
        "ssh-dss" => ("DSA", KeyStrength::Unknown),
        _ => return None,
    })
}

fn read_server_banner<R: Read>(reader: &mut R) -> Result<String, ProbeError> {
    for _ in 0..MAX_BANNER_LINES {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match reader.read(&mut byte) {
                Ok(0) => {
                    return Err(ProbeError::Protocol(
                        "peer closed connection before sending SSH banner".to_owned(),
                    ));
                }
                Ok(_) => {
                    line.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                    if line.len() >= MAX_BANNER_LINE_LEN {
                        return Err(ProbeError::Protocol(
                            "SSH banner line exceeded maximum length".to_owned(),
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(ProbeError::Io(format!("SSH banner read failed: {error}")));
                }
            }
        }
        let text = String::from_utf8_lossy(&line).into_owned();
        if text.starts_with("SSH-") {
            return Ok(text);
        }
    }
    Err(ProbeError::Protocol(
        "peer sent too many pre-banner lines without an SSH- identification".to_owned(),
    ))
}

fn read_ssh_packet<R: Read>(reader: &mut R) -> Result<Vec<u8>, ProbeError> {
    let mut len_buf = [0u8; 4];
    read_exact_io(reader, &mut len_buf)?;
    let packet_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if !(2..=MAX_PACKET_LEN).contains(&packet_len) {
        return Err(ProbeError::Protocol(format!(
            "invalid SSH packet length {packet_len}"
        )));
    }
    let mut body = vec![0u8; packet_len];
    read_exact_io(reader, &mut body)?;
    let padding_len = usize::from(*body.first().unwrap_or(&0));
    let payload_end = packet_len.checked_sub(padding_len).ok_or_else(|| {
        ProbeError::Protocol("SSH packet padding exceeds packet length".to_owned())
    })?;
    if payload_end <= 1 {
        return Err(ProbeError::Protocol(
            "SSH packet has empty payload".to_owned(),
        ));
    }
    let payload = body
        .get(1..payload_end)
        .ok_or_else(|| ProbeError::Protocol("SSH packet payload slice out of bounds".to_owned()))?;
    Ok(payload.to_vec())
}

fn read_exact_io<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), ProbeError> {
    let mut filled = 0;
    while filled < buf.len() {
        let Some(slice) = buf.get_mut(filled..) else {
            break;
        };
        match reader.read(slice) {
            Ok(0) => {
                return Err(ProbeError::Protocol(
                    "truncated SSH packet from peer".to_owned(),
                ));
            }
            Ok(n) => filled = filled.saturating_add(n),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(ProbeError::Io(format!("SSH read failed: {error}"))),
        }
    }
    Ok(())
}

fn push_name_list(out: &mut Vec<u8>, names: &str) {
    let bytes = names.as_bytes();
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn read_name_list(payload: &[u8], offset: &mut usize) -> Result<Vec<String>, ProbeError> {
    let len_bytes = payload
        .get(*offset..offset.saturating_add(4))
        .ok_or_else(|| ProbeError::Protocol("truncated SSH name-list length".to_owned()))?;
    let len = usize::try_from(u32::from_be_bytes([
        *len_bytes.first().unwrap_or(&0),
        *len_bytes.get(1).unwrap_or(&0),
        *len_bytes.get(2).unwrap_or(&0),
        *len_bytes.get(3).unwrap_or(&0),
    ]))
    .unwrap_or(usize::MAX);

    let start = offset.saturating_add(4);
    let end = start.saturating_add(len);
    let data = payload
        .get(start..end)
        .ok_or_else(|| ProbeError::Protocol("SSH name-list length out of bounds".to_owned()))?;
    *offset = end;

    if data.is_empty() {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| ProbeError::Protocol("non-UTF-8 SSH name-list".to_owned()))?;
    Ok(text
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn build_kexinit_payload(kex: &str, host_keys: &str, enc: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(SSH_MSG_KEXINIT);
        payload.extend_from_slice(&[0x55; 16]);
        push_name_list(&mut payload, kex);
        push_name_list(&mut payload, host_keys);
        push_name_list(&mut payload, enc);
        push_name_list(&mut payload, enc);
        for _ in 0..6 {
            push_name_list(&mut payload, "");
        }
        payload.push(0);
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload
    }

    #[test]
    fn parses_pqc_hybrid_ssh_kexinit() {
        let banner = parse_banner("SSH-2.0-OpenSSH_10.0\r\n").expect("banner");
        assert_eq!(banner.protocols, vec!["SSH-2"]);

        let payload = build_kexinit_payload(
            "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256",
            "aes256-gcm@openssh.com",
        );
        let kexinit = parse_kexinit_payload(&payload).expect("kexinit");
        let obs = SshObservation {
            banner,
            kexinit: Some(kexinit),
        };
        let findings = findings_from_observation(&obs, "ssh://bastion.test:22");
        let ids: Vec<&str> = findings.iter().map(|f| f.algorithm.as_str()).collect();
        assert!(ids.contains(&"SSH-2"));
        assert!(ids.contains(&"MLKEM768X25519-SHA256"));
        assert!(ids.contains(&"SNTRUP761X25519-SHA512"));
        assert!(ids.contains(&"ECDH"));
        assert!(ids.contains(&"ED25519"));
        assert!(ids.contains(&"RSA-SIGNATURE"));
        assert!(ids.contains(&"ECDSA"));
    }

    #[test]
    fn parses_classical_dh_ssh_kexinit() {
        let banner = parse_banner("SSH-1.99-LegacySSH").expect("banner");
        assert_eq!(banner.protocols, vec!["SSH-1", "SSH-2"]);

        let payload = build_kexinit_payload(
            "diffie-hellman-group1-sha1,diffie-hellman-group14-sha256",
            "ssh-rsa",
            "3des-cbc",
        );
        let kexinit = parse_kexinit_payload(&payload).expect("kexinit");
        let obs = SshObservation {
            banner,
            kexinit: Some(kexinit),
        };
        let findings = findings_from_observation(&obs, "ssh://old.test:22");
        assert!(findings.iter().any(|f| f.algorithm.as_str() == "SSH-1"));
        assert!(findings.iter().any(|f| f.algorithm.as_str() == "3DES"));
        assert!(findings.iter().any(|f| {
            f.algorithm.as_str() == "DH"
                && matches!(f.strength, KeyStrength::Bits(bits) if bits.get() == 1024)
        }));
        assert!(findings.iter().any(|f| {
            f.algorithm.as_str() == "DH"
                && matches!(f.strength, KeyStrength::Bits(bits) if bits.get() == 2048)
        }));
    }

    #[test]
    fn rejects_malformed_ssh_packets() {
        assert!(parse_banner("HTTP/1.1 200 OK").is_err());
        assert!(parse_kexinit_payload(&[]).is_err());
        assert!(parse_kexinit_payload(&[21, 0, 0]).is_err());
        assert!(parse_kexinit_payload(&[SSH_MSG_KEXINIT, 1, 2, 3]).is_err());
    }
}
