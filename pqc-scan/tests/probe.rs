//! End-to-end loopback integration tests for `pqc-scan probe` (ADR-048).

#![allow(
    unused_crate_dependencies,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use pqc_scan::probe::ssh::wrap_ssh_packet;
use pqc_scan::probe::tls::{
    GROUP_SECP256R1, GROUP_SECP256R1MLKEM768, GROUP_X25519MLKEM768, HELLO_RETRY_REQUEST_RANDOM,
};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::thread;

fn finish_mock_stream(mut stream: TcpStream) {
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
    let mut drain = [0u8; 512];
    while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
}

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_pqc-scan"))
}

fn fixture_cert_der() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/certificates/ecdsa-p256.der");
    std::fs::read(&path).expect("fixture ecdsa-p256.der should exist")
}

fn push_u16(out: &mut Vec<u8>, val: u16) {
    out.extend_from_slice(&val.to_be_bytes());
}

fn push_u24(out: &mut Vec<u8>, val: usize) {
    let bytes = u32::try_from(val).expect("u24").to_be_bytes();
    out.extend_from_slice(&bytes[1..4]);
}

fn wrap_tls_handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut rec = Vec::new();
    rec.push(22); // Handshake
    push_u16(&mut rec, 0x0303);
    push_u16(&mut rec, u16::try_from(body.len() + 4).expect("u16"));
    rec.push(msg_type);
    push_u24(&mut rec, body.len());
    rec.extend_from_slice(body);
    rec
}

fn build_server_hello(
    legacy_version: u16,
    random: [u8; 32],
    cipher_suite: u16,
    supported_version: Option<u16>,
    key_share_group: Option<u16>,
    hrr: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    push_u16(&mut body, legacy_version);
    body.extend_from_slice(&random);
    body.push(0); // session_id_len
    push_u16(&mut body, cipher_suite);
    body.push(0); // compression

    let mut exts = Vec::new();
    if let Some(ver) = supported_version {
        push_u16(&mut exts, 0x002b);
        push_u16(&mut exts, 2);
        push_u16(&mut exts, ver);
    }
    if let Some(group) = key_share_group {
        push_u16(&mut exts, 0x0033);
        if hrr {
            push_u16(&mut exts, 2);
            push_u16(&mut exts, group);
        } else {
            push_u16(&mut exts, 36);
            push_u16(&mut exts, group);
            push_u16(&mut exts, 32);
            exts.extend_from_slice(&[0xab; 32]);
        }
    }
    if !exts.is_empty() {
        push_u16(&mut body, u16::try_from(exts.len()).expect("u16"));
        body.extend_from_slice(&exts);
    }
    wrap_tls_handshake(2, &body)
}

fn build_certificate_record(der: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    push_u24(&mut body, der.len() + 3);
    push_u24(&mut body, der.len());
    body.extend_from_slice(der);
    wrap_tls_handshake(11, &body)
}

fn build_ske_ecdhe_record(group: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(3); // named_curve
    push_u16(&mut body, group);
    body.push(4);
    body.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    wrap_tls_handshake(12, &body)
}

fn build_server_hello_done_record() -> Vec<u8> {
    wrap_tls_handshake(14, &[])
}

fn build_ssh_kexinit_packet(kex: &str, host_keys: &str, enc: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(20); // SSH_MSG_KEXINIT
    payload.extend_from_slice(&[0x77; 16]);
    for list in [
        kex,
        host_keys,
        enc,
        enc,
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        let bytes = list.as_bytes();
        payload.extend_from_slice(&u32::try_from(bytes.len()).expect("u32").to_be_bytes());
        payload.extend_from_slice(bytes);
    }
    payload.push(0);
    payload.extend_from_slice(&0u32.to_be_bytes());
    wrap_ssh_packet(&payload)
}

#[test]
fn probe_tls13_hybrid_endpoint_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let handle = thread::spawn(move || {
        // First connection: Modern ClientHello -> TLS 1.3 ServerHello + encrypted record
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let mut resp = build_server_hello(
                0x0303,
                [0x12; 32],
                0x1302,
                Some(0x0304),
                Some(GROUP_X25519MLKEM768),
                false,
            );
            // Encrypted TLS 1.3 handshake record (ApplicationData)
            resp.extend_from_slice(&[23, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
            let _ = stream.write_all(&resp);
            finish_mock_stream(stream);
        }
        // Second connection: TLS 1.2 fallback probe -> reject with protocol_version alert
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let alert = [21u8, 0x03, 0x03, 0x00, 0x02, 2, 70];
            let _ = stream.write_all(&alert);
            finish_mock_stream(stream);
        }
    });

    let output = Command::new(binary())
        .args([
            "probe",
            &format!("tls://{addr}"),
            "--sni",
            "pqc.local",
            "--format",
            "json",
            "--profile",
            "anssi-2026",
            "--as-of",
            "2026-12-20",
        ])
        .output()
        .expect("run pqc-scan probe");

    handle.join().expect("server thread");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        matches!(output.status.code(), Some(0) | Some(1)),
        "unexpected exit {:?}; stderr: {stderr}",
        output.status.code()
    );

    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = json["findings"].as_array().expect("findings array");
    let algs: Vec<&str> = findings
        .iter()
        .filter_map(|f| f["algorithm"].as_str())
        .collect();
    assert!(algs.contains(&"TLS-1.3"), "algs: {algs:?}");
    assert!(algs.contains(&"X25519MLKEM768"), "algs: {algs:?}");
    assert!(algs.contains(&"AES-256-GCM"), "algs: {algs:?}");
}

#[test]
fn probe_tls12_with_real_x509_certificate_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let cert_der = fixture_cert_der();

    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let mut resp = build_server_hello(0x0303, [0x34; 32], 0xc02c, None, None, false);
            resp.extend_from_slice(&build_certificate_record(&cert_der));
            resp.extend_from_slice(&build_ske_ecdhe_record(GROUP_SECP256R1));
            resp.extend_from_slice(&build_server_hello_done_record());
            let _ = stream.write_all(&resp);
            finish_mock_stream(stream);
        }
    });

    let output = Command::new(binary())
        .args([
            "probe",
            &addr.to_string(),
            "--protocol",
            "tls",
            "--format",
            "json",
            "--profile",
            "anssi-2026",
            "--as-of",
            "2026-12-20",
        ])
        .output()
        .expect("run pqc-scan probe");

    handle.join().expect("server thread");

    // Classical ECDH + ECDSA certificate triggers exit code 1 (findings at/above high)
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    let findings = json["findings"].as_array().expect("findings array");
    let algs: Vec<&str> = findings
        .iter()
        .filter_map(|f| f["algorithm"].as_str())
        .collect();
    assert!(algs.contains(&"TLS-1.2"), "algs: {algs:?}");
    assert!(algs.contains(&"ECDH"), "algs: {algs:?}");
    assert!(algs.contains(&"AES-256-GCM"), "algs: {algs:?}");
    assert!(algs.contains(&"ECDSA"), "leaf cert ECDSA missing: {algs:?}");
    assert!(
        findings
            .iter()
            .any(|f| f["detector"] == "certificate" && f["algorithm"] == "ECDSA"),
        "expected certificate detector finding for leaf cert"
    );
}

#[test]
fn probe_tls13_retrieves_leaf_cert_via_tls12_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let cert_der = fixture_cert_der();

    let handle = thread::spawn(move || {
        // Primary probe: TLS 1.3 with X25519MLKEM768
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let mut resp = build_server_hello(
                0x0303,
                [0x56; 32],
                0x1302,
                Some(0x0304),
                Some(GROUP_X25519MLKEM768),
                false,
            );
            resp.extend_from_slice(&[23, 0x03, 0x03, 0x00, 0x02, 0x01, 0x02]);
            let _ = stream.write_all(&resp);
            finish_mock_stream(stream);
        }
        // Fallback probe: TLS 1.2 with plaintext Certificate
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let mut resp = build_server_hello(0x0303, [0x78; 32], 0xc02c, None, None, false);
            resp.extend_from_slice(&build_certificate_record(&cert_der));
            resp.extend_from_slice(&build_server_hello_done_record());
            let _ = stream.write_all(&resp);
            finish_mock_stream(stream);
        }
    });

    let output = Command::new(binary())
        .args([
            "probe",
            &format!("tls://{addr}"),
            "--format",
            "json",
            "--as-of",
            "2026-12-20",
        ])
        .output()
        .expect("run pqc-scan probe");

    handle.join().expect("server thread");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    let algs: Vec<&str> = json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["algorithm"].as_str())
        .collect();
    assert!(algs.contains(&"TLS-1.3"), "algs: {algs:?}");
    assert!(algs.contains(&"X25519MLKEM768"), "algs: {algs:?}");
    assert!(
        algs.contains(&"ECDSA"),
        "fallback leaf cert missing: {algs:?}"
    );
}

#[test]
fn probe_tls_hello_retry_request_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let resp = build_server_hello(
                0x0303,
                HELLO_RETRY_REQUEST_RANDOM,
                0x1302,
                Some(0x0304),
                Some(GROUP_SECP256R1MLKEM768),
                true,
            );
            let _ = stream.write_all(&resp);
            finish_mock_stream(stream);
        }
    });

    let output = Command::new(binary())
        .args([
            "probe",
            &format!("tls://{addr}"),
            "--format",
            "json",
            "--as-of",
            "2026-12-20",
        ])
        .output()
        .expect("run pqc-scan probe");

    handle.join().expect("server thread");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    let algs: Vec<&str> = json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["algorithm"].as_str())
        .collect();
    assert!(algs.contains(&"TLS-1.3"), "algs: {algs:?}");
    assert!(algs.contains(&"SECP256R1MLKEM768"), "algs: {algs:?}");
}

#[test]
fn probe_ssh_hybrid_pqc_endpoint_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_10.0\r\n");
            let _ = stream.flush();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let pkt = build_ssh_kexinit_packet(
                "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256",
                "aes256-gcm@openssh.com",
            );
            let _ = stream.write_all(&pkt);
            finish_mock_stream(stream);
        }
    });

    let output = Command::new(binary())
        .args([
            "probe",
            &format!("ssh://{addr}"),
            "--format",
            "json",
            "--profile",
            "anssi-2026",
            "--as-of",
            "2026-12-20",
        ])
        .output()
        .expect("run pqc-scan probe ssh");

    handle.join().expect("server thread");

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    let algs: Vec<&str> = json["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["algorithm"].as_str())
        .collect();
    assert!(algs.contains(&"SSH-2"), "algs: {algs:?}");
    assert!(algs.contains(&"MLKEM768X25519-SHA256"), "algs: {algs:?}");
    assert!(algs.contains(&"SNTRUP761X25519-SHA512"), "algs: {algs:?}");
    assert!(algs.contains(&"ECDH"), "algs: {algs:?}");
    assert!(algs.contains(&"ED25519"), "algs: {algs:?}");
    assert!(algs.contains(&"RSA-SIGNATURE"), "algs: {algs:?}");
    assert!(algs.contains(&"ECDSA"), "algs: {algs:?}");
}

#[test]
fn probe_handles_malformed_peer_and_usage_errors_cleanly() {
    // 1. Peer sends HTTP instead of TLS -> exit 3, no panic
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            finish_mock_stream(stream);
        }
    });

    let bad_peer = Command::new(binary())
        .args(["probe", &format!("tls://{addr}"), "--timeout", "2"])
        .output()
        .expect("run probe on bad peer");
    handle.join().expect("server thread");
    assert_eq!(bad_peer.status.code(), Some(3));

    // 2. Missing target -> exit 2
    let no_target = Command::new(binary())
        .args(["probe"])
        .output()
        .expect("run probe without target");
    assert_eq!(no_target.status.code(), Some(2));

    // 3. Invalid timeout -> exit 2
    let bad_timeout = Command::new(binary())
        .args(["probe", "example.com", "--timeout", "0"])
        .output()
        .expect("run probe with timeout 0");
    assert_eq!(bad_timeout.status.code(), Some(2));

    // 4. --help -> exit 0
    let help = Command::new(binary())
        .args(["probe", "--help"])
        .output()
        .expect("run probe --help");
    assert_eq!(help.status.code(), Some(0));
    let help_out = String::from_utf8(help.stdout).expect("utf8");
    assert!(help_out.contains("pqc-scan probe"));
}
