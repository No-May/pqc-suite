//! Pure-Rust TLS 1.3 / 1.2 endpoint probe (RFC 8446, RFC 5246).
//!
//! Sends a standards-compliant ClientHello advertising hybrid post-quantum
//! key-share groups (`X25519MLKEM768`, `SecP256r1MLKEM768`,
//! `SecP384r1MLKEM1024`) alongside classical ECDHE groups, parses the server's
//! ServerHello (including HelloRetryRequest), optional ServerKeyExchange and
//! plaintext Certificate messages, and maps every observation directly onto
//! existing `pqc-rules` registry identifiers.

use crate::certificate::CertificateDetector;
use crate::probe::{
    build_runtime_finding, connect_tcp, curve_strength, modulus_strength, ProbeError, ProbeTarget,
};
use pqc_core::finding::{Finding, KeyStrength};
use pqc_rules::StaticRegistry;
use rand_core::{OsRng, RngCore};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

const CONTENT_TYPE_ALERT: u8 = 21;
const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const CONTENT_TYPE_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_SERVER_HELLO_DONE: u8 = 14;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;

/// TLS NamedGroup: secp256r1 (RFC 8422).
pub const GROUP_SECP256R1: u16 = 0x0017;
/// TLS NamedGroup: secp384r1 (RFC 8422).
pub const GROUP_SECP384R1: u16 = 0x0018;
/// TLS NamedGroup: secp521r1 (RFC 8422).
pub const GROUP_SECP521R1: u16 = 0x0019;
/// TLS NamedGroup: x25519 (RFC 8422).
pub const GROUP_X25519: u16 = 0x001d;
/// TLS NamedGroup: x448 (RFC 8422).
pub const GROUP_X448: u16 = 0x001e;
/// TLS NamedGroup: ffdhe2048 (RFC 7919).
pub const GROUP_FFDHE2048: u16 = 0x0100;
/// TLS NamedGroup: ffdhe3072 (RFC 7919).
pub const GROUP_FFDHE3072: u16 = 0x0101;
/// TLS NamedGroup: ffdhe4096 (RFC 7919).
pub const GROUP_FFDHE4096: u16 = 0x0102;
/// TLS NamedGroup: ffdhe6144 (RFC 7919).
pub const GROUP_FFDHE6144: u16 = 0x0103;
/// TLS NamedGroup: ffdhe8192 (RFC 7919).
pub const GROUP_FFDHE8192: u16 = 0x0104;
/// TLS NamedGroup: SecP256r1MLKEM768 (draft-ietf-tls-ecdhe-mlkem).
pub const GROUP_SECP256R1MLKEM768: u16 = 0x11eb;
/// TLS NamedGroup: X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem).
pub const GROUP_X25519MLKEM768: u16 = 0x11ec;
/// TLS NamedGroup: SecP384r1MLKEM1024 (draft-ietf-tls-ecdhe-mlkem).
pub const GROUP_SECP384R1MLKEM1024: u16 = 0x11ed;

/// RFC 8446 section 4.1.3 HelloRetryRequest sentinel random.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Maximum TLS record payload length accepted (RFC 8446 allows up to 16 KiB + 2 KiB).
const MAX_RECORD_LEN: usize = 18_432;
/// Maximum total bytes read during one TLS probe.
const MAX_TOTAL_BYTES: usize = 131_072;
/// Maximum number of DER certificates retained from a Certificate message.
const MAX_CERTIFICATES: usize = 16;

/// Uncompressed NIST P-256 generator point G (SEC 2).
const P256_GENERATOR: [u8; 65] = [
    0x04, // uncompressed
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

/// Mode of the ClientHello sent by the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsClientMode {
    /// Advertise TLS 1.3 + TLS 1.2 with hybrid PQC and classical key shares.
    Modern,
    /// Advertise TLS 1.2 only to fetch a plaintext leaf certificate when the
    /// primary TLS 1.3 probe encrypted its Certificate message.
    Tls12CertFallback,
}

/// Raw cryptographic parameters observed during one TLS handshake probe.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsObservation {
    /// Negotiated TLS wire version (0x0304 = TLS 1.3, 0x0303 = TLS 1.2, ...).
    pub negotiated_version: Option<u16>,
    /// Negotiated cipher suite identifier.
    pub cipher_suite: Option<u16>,
    /// Selected NamedGroup from ServerHello key_share (or HRR / TLS 1.2 SKE).
    pub selected_group: Option<u16>,
    /// True when the ServerHello carried the RFC 8446 HelloRetryRequest sentinel.
    pub is_hello_retry_request: bool,
    /// DER-encoded X.509 certificates sent in plaintext by the server (leaf first).
    pub certificates: Vec<Vec<u8>>,
    /// TLS alert (level, description) if the server sent one.
    pub alert: Option<(u8, u8)>,
}

/// Build a TLS ClientHello record suitable for probing an endpoint.
#[must_use]
pub fn build_client_hello(
    sni: Option<&str>,
    mode: TlsClientMode,
    random: [u8; 32],
    session_id: [u8; 32],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(1600);
    // legacy_version = TLS 1.2 (0x0303)
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    // legacy_session_id
    body.push(32);
    body.extend_from_slice(&session_id);

    // cipher_suites
    let suites: &[u16] = match mode {
        TlsClientMode::Modern => &[
            0x1301, // TLS_AES_128_GCM_SHA256
            0x1302, // TLS_AES_256_GCM_SHA384
            0x1303, // TLS_CHACHA20_POLY1305_SHA256
            0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
            0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
            0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
            0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
        ],
        TlsClientMode::Tls12CertFallback => &[
            0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
    };
    let suites_bytes = u16::try_from(suites.len().saturating_mul(2)).unwrap_or(0);
    push_u16(&mut body, suites_bytes);
    for &suite in suites {
        push_u16(&mut body, suite);
    }

    // legacy_compression_methods: [null]
    body.push(1);
    body.push(0);

    // Extensions
    let mut extensions = Vec::with_capacity(1450);

    // SNI (0x0000)
    if let Some(host) = sni {
        let host_bytes = host.as_bytes();
        if let Ok(name_len) = u16::try_from(host_bytes.len()) {
            if let Some(list_len) = name_len.checked_add(3) {
                let mut ext = Vec::with_capacity(usize::from(list_len) + 2);
                push_u16(&mut ext, list_len);
                ext.push(0); // host_name
                push_u16(&mut ext, name_len);
                ext.extend_from_slice(host_bytes);
                push_extension(&mut extensions, EXT_SERVER_NAME, &ext);
            }
        }
    }

    // supported_versions (0x002b)
    match mode {
        TlsClientMode::Modern => {
            push_extension(
                &mut extensions,
                EXT_SUPPORTED_VERSIONS,
                &[4, 0x03, 0x04, 0x03, 0x03],
            );
        }
        TlsClientMode::Tls12CertFallback => {
            push_extension(&mut extensions, EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x03]);
        }
    }

    // signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0804, // rsa_pss_rsae_sha256
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0401, // rsa_pkcs1_sha256
        0x0501, // rsa_pkcs1_sha384
        0x0601, // rsa_pkcs1_sha512
        0x0807, // ed25519
        0x0808, // ed448
    ];
    let mut sig_ext = Vec::with_capacity(sig_algs.len() * 2 + 2);
    push_u16(&mut sig_ext, u16::try_from(sig_algs.len() * 2).unwrap_or(0));
    for &alg in sig_algs {
        push_u16(&mut sig_ext, alg);
    }
    push_extension(&mut extensions, EXT_SIGNATURE_ALGORITHMS, &sig_ext);

    // supported_groups (0x000a)
    let groups: &[u16] = match mode {
        TlsClientMode::Modern => &[
            GROUP_X25519MLKEM768,
            GROUP_SECP256R1MLKEM768,
            GROUP_SECP384R1MLKEM1024,
            GROUP_X25519,
            GROUP_SECP256R1,
            GROUP_SECP384R1,
        ],
        TlsClientMode::Tls12CertFallback => &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1],
    };
    let mut grp_ext = Vec::with_capacity(groups.len() * 2 + 2);
    push_u16(&mut grp_ext, u16::try_from(groups.len() * 2).unwrap_or(0));
    for &grp in groups {
        push_u16(&mut grp_ext, grp);
    }
    push_extension(&mut extensions, EXT_SUPPORTED_GROUPS, &grp_ext);

    // ec_point_formats (0x000b): uncompressed
    push_extension(&mut extensions, EXT_EC_POINT_FORMATS, &[1, 0]);

    // key_share (0x0033) for Modern mode
    if mode == TlsClientMode::Modern {
        let mut x25519_pub = [0u8; 32];
        x25519_pub[0] = 9; // RFC 7748 basepoint u = 9 (valid, non-low-order)

        // X25519MLKEM768 key_share = ML-KEM-768 ek (1184 bytes, all 12-bit coeffs = 0 < 3329)
        // || X25519 public key (32 bytes).
        let mut hybrid_share = vec![0u8; 1184 + 32];
        if let Some(tail) = hybrid_share.get_mut(1184..1216) {
            tail.copy_from_slice(&x25519_pub);
        }

        let mut ks_entries = Vec::with_capacity(1350);
        push_key_share_entry(&mut ks_entries, GROUP_X25519MLKEM768, &hybrid_share);
        push_key_share_entry(&mut ks_entries, GROUP_X25519, &x25519_pub);
        push_key_share_entry(&mut ks_entries, GROUP_SECP256R1, &P256_GENERATOR);

        let mut ks_ext = Vec::with_capacity(ks_entries.len() + 2);
        push_u16(&mut ks_ext, u16::try_from(ks_entries.len()).unwrap_or(0));
        ks_ext.extend_from_slice(&ks_entries);
        push_extension(&mut extensions, EXT_KEY_SHARE, &ks_ext);
    }

    push_u16(&mut body, u16::try_from(extensions.len()).unwrap_or(0));
    body.extend_from_slice(&extensions);

    // Wrap in Handshake message + TLS record header
    let hs_len = body.len();
    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.push(CONTENT_TYPE_HANDSHAKE);
    push_u16(&mut record, 0x0301); // legacy_record_version = TLS 1.0 (RFC 8446 §5.1)
    let rec_len = u16::try_from(hs_len.saturating_add(4)).unwrap_or(u16::MAX);
    push_u16(&mut record, rec_len);
    record.push(HS_CLIENT_HELLO);
    push_u24(&mut record, hs_len);
    record.extend_from_slice(&body);
    record
}

/// Probe a live TLS endpoint over TCP and return findings mapped to the registry.
pub fn probe(target: &ProbeTarget, timeout: Duration) -> Result<Vec<Finding>, ProbeError> {
    let mut obs = run_single_handshake(target, TlsClientMode::Modern, timeout)?;

    // In TLS 1.3 the server encrypts its Certificate message. When the primary
    // probe succeeded with TLS 1.3 and produced no plaintext certificate, try a
    // best-effort TLS 1.2 probe to retrieve the server's leaf X.509 certificate.
    if obs.negotiated_version == Some(0x0304)
        && obs.certificates.is_empty()
        && !obs.is_hello_retry_request
    {
        if let Ok(fallback) =
            run_single_handshake(target, TlsClientMode::Tls12CertFallback, timeout)
        {
            if !fallback.certificates.is_empty() {
                obs.certificates = fallback.certificates;
            }
        }
    }

    Ok(findings_from_observation(&obs, &target.display))
}

fn run_single_handshake(
    target: &ProbeTarget,
    mode: TlsClientMode,
    timeout: Duration,
) -> Result<TlsObservation, ProbeError> {
    let mut stream = connect_tcp(target, timeout)?;
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    OsRng.fill_bytes(&mut session_id);

    let hello = build_client_hello(target.sni.as_deref(), mode, random, session_id);
    stream
        .write_all(&hello)
        .map_err(|error| ProbeError::Io(format!("failed to send ClientHello: {error}")))?;
    let _ = stream.flush();

    read_tls_response(&mut stream)
}

/// Read and parse TLS records from a stream until the server's handshake flight ends.
pub fn read_tls_response<R: Read>(reader: &mut R) -> Result<TlsObservation, ProbeError> {
    let mut obs = TlsObservation::default();
    let mut handshake_buf = Vec::new();
    let mut total_read: usize = 0;

    loop {
        let mut header = [0u8; 5];
        match read_exact_or_eof(reader, &mut header)? {
            ReadStatus::Eof => break,
            ReadStatus::Truncated => {
                if obs.negotiated_version.is_some() {
                    break;
                }
                return Err(ProbeError::Protocol(
                    "truncated TLS record header from peer".to_owned(),
                ));
            }
            ReadStatus::Full => {}
        }

        let content_type = header[0];
        let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if record_len > MAX_RECORD_LEN {
            return Err(ProbeError::Protocol(format!(
                "TLS record length {record_len} exceeds limit {MAX_RECORD_LEN}"
            )));
        }
        total_read = total_read.saturating_add(5).saturating_add(record_len);
        if total_read > MAX_TOTAL_BYTES {
            break;
        }

        let mut payload = vec![0u8; record_len];
        match read_exact_or_eof(reader, &mut payload)? {
            ReadStatus::Full => {}
            ReadStatus::Eof | ReadStatus::Truncated => {
                if obs.negotiated_version.is_some() {
                    break;
                }
                return Err(ProbeError::Protocol(
                    "truncated TLS record payload from peer".to_owned(),
                ));
            }
        }

        match content_type {
            CONTENT_TYPE_HANDSHAKE => {
                handshake_buf.extend_from_slice(&payload);
                let done = drain_handshake_messages(&mut handshake_buf, &mut obs)?;
                if done || obs.is_hello_retry_request {
                    break;
                }
            }
            CONTENT_TYPE_ALERT => {
                if let (Some(&level), Some(&desc)) = (payload.first(), payload.get(1)) {
                    obs.alert = Some((level, desc));
                }
                break;
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                // In TLS 1.3, encrypted handshake records (EncryptedExtensions,
                // Certificate, Finished) arrive as ApplicationData right after
                // ServerHello. Once we have ServerHello, stop reading.
                if obs.negotiated_version.is_some() {
                    break;
                }
                return Err(ProbeError::Protocol(
                    "unexpected TLS application data before ServerHello".to_owned(),
                ));
            }
            _ => {
                // ChangeCipherSpec (20) appears in TLS 1.3 middlebox compatibility mode.
                if content_type != 20 && obs.negotiated_version.is_none() {
                    return Err(ProbeError::Protocol(format!(
                        "unexpected TLS record content type {content_type}"
                    )));
                }
            }
        }
    }

    if obs.negotiated_version.is_none() {
        if let Some((level, desc)) = obs.alert {
            return Err(ProbeError::Protocol(format!(
                "peer sent TLS alert (level={level}, description={desc}) before ServerHello"
            )));
        }
        return Err(ProbeError::Protocol(
            "peer closed connection without sending a TLS ServerHello".to_owned(),
        ));
    }

    Ok(obs)
}

/// Parse an in-memory buffer of raw TLS records (for unit tests and offline replay).
pub fn parse_tls_records(bytes: &[u8]) -> Result<TlsObservation, ProbeError> {
    let mut cursor = bytes;
    read_tls_response(&mut cursor)
}

fn drain_handshake_messages(
    buf: &mut Vec<u8>,
    obs: &mut TlsObservation,
) -> Result<bool, ProbeError> {
    let mut offset: usize = 0;
    let mut done = false;

    while let Some(header) = buf.get(offset..offset.saturating_add(4)) {
        let msg_type = *header.first().unwrap_or(&0);
        let msg_len = read_u24(header.get(1..4).unwrap_or_default());
        let end = offset.saturating_add(4).saturating_add(msg_len);
        let Some(body) = buf.get(offset.saturating_add(4)..end) else {
            break;
        };

        match msg_type {
            HS_SERVER_HELLO => parse_server_hello(body, obs)?,
            HS_CERTIFICATE => parse_certificate_message(body, obs)?,
            HS_SERVER_KEY_EXCHANGE => parse_server_key_exchange(body, obs),
            HS_SERVER_HELLO_DONE => {
                done = true;
            }
            _ => {}
        }

        offset = end;
        if done {
            break;
        }
    }

    if offset > 0 {
        buf.drain(..offset);
    }
    Ok(done)
}

fn parse_server_hello(body: &[u8], obs: &mut TlsObservation) -> Result<(), ProbeError> {
    let legacy_version = read_u16_at(body, 0)
        .ok_or_else(|| ProbeError::Protocol("ServerHello truncated at version".to_owned()))?;
    let random = body
        .get(2..34)
        .ok_or_else(|| ProbeError::Protocol("ServerHello truncated at random".to_owned()))?;
    let session_id_len =
        usize::from(*body.get(34).ok_or_else(|| {
            ProbeError::Protocol("ServerHello truncated at session_id".to_owned())
        })?);
    let cipher_offset = 35usize.saturating_add(session_id_len);
    let cipher_suite = read_u16_at(body, cipher_offset)
        .ok_or_else(|| ProbeError::Protocol("ServerHello truncated at cipher_suite".to_owned()))?;
    let comp_offset = cipher_offset.saturating_add(2);
    if body.get(comp_offset).is_none() {
        return Err(ProbeError::Protocol(
            "ServerHello truncated at compression_method".to_owned(),
        ));
    }

    let is_hrr = random == HELLO_RETRY_REQUEST_RANDOM;
    obs.is_hello_retry_request = is_hrr;
    obs.negotiated_version = Some(legacy_version);
    obs.cipher_suite = Some(cipher_suite);

    // Extensions are optional in TLS 1.2 ServerHello
    let ext_len_offset = comp_offset.saturating_add(1);
    if ext_len_offset >= body.len() {
        return Ok(());
    }
    let ext_total =
        usize::from(read_u16_at(body, ext_len_offset).ok_or_else(|| {
            ProbeError::Protocol("ServerHello truncated at extensions".to_owned())
        })?);
    let ext_start = ext_len_offset.saturating_add(2);
    let ext_end = ext_start.saturating_add(ext_total);
    let exts = body.get(ext_start..ext_end).ok_or_else(|| {
        ProbeError::Protocol("ServerHello extensions length out of bounds".to_owned())
    })?;

    let mut pos = 0;
    while pos < exts.len() {
        let ext_type = read_u16_at(exts, pos).ok_or_else(|| {
            ProbeError::Protocol("truncated ServerHello extension type".to_owned())
        })?;
        let ext_len = usize::from(read_u16_at(exts, pos.saturating_add(2)).ok_or_else(|| {
            ProbeError::Protocol("truncated ServerHello extension len".to_owned())
        })?);
        let data_start = pos.saturating_add(4);
        let data_end = data_start.saturating_add(ext_len);
        let data = exts.get(data_start..data_end).ok_or_else(|| {
            ProbeError::Protocol("ServerHello extension data out of bounds".to_owned())
        })?;

        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if let Some(version) = read_u16_at(data, 0) {
                    obs.negotiated_version = Some(version);
                }
            }
            EXT_KEY_SHARE => {
                // Both ServerHello KeyShareEntry and HelloRetryRequest key_share
                // begin with the 2-byte NamedGroup.
                if let Some(group) = read_u16_at(data, 0) {
                    obs.selected_group = Some(group);
                }
            }
            _ => {}
        }
        pos = data_end;
    }

    Ok(())
}

fn parse_certificate_message(body: &[u8], obs: &mut TlsObservation) -> Result<(), ProbeError> {
    let list_len_bytes = body
        .get(0..3)
        .ok_or_else(|| ProbeError::Protocol("Certificate message truncated".to_owned()))?;
    let list_len = read_u24(list_len_bytes);
    let list = body
        .get(3..3usize.saturating_add(list_len))
        .ok_or_else(|| ProbeError::Protocol("Certificate list length out of bounds".to_owned()))?;

    let mut pos = 0;
    while pos < list.len() && obs.certificates.len() < MAX_CERTIFICATES {
        let len_bytes = list
            .get(pos..pos.saturating_add(3))
            .ok_or_else(|| ProbeError::Protocol("Certificate entry length truncated".to_owned()))?;
        let cert_len = read_u24(len_bytes);
        let start = pos.saturating_add(3);
        let end = start.saturating_add(cert_len);
        let der = list
            .get(start..end)
            .ok_or_else(|| ProbeError::Protocol("Certificate entry out of bounds".to_owned()))?;
        if !der.is_empty() {
            obs.certificates.push(der.to_vec());
        }
        pos = end;
    }
    Ok(())
}

fn parse_server_key_exchange(body: &[u8], obs: &mut TlsObservation) {
    // TLS 1.2 ECDHE ServerKeyExchange starts with curve_type = 3 (named_curve)
    // followed by 2-byte NamedCurve.
    if obs.selected_group.is_none() && body.first() == Some(&3) {
        if let Some(group) = read_u16_at(body, 1) {
            obs.selected_group = Some(group);
        }
    }
}

/// Convert a TlsObservation into registry-backed findings.
#[must_use]
pub fn findings_from_observation(obs: &TlsObservation, target_display: &str) -> Vec<Finding> {
    let registry = StaticRegistry::new();
    let mut findings = Vec::new();
    let mut ordinal = 1usize;

    // 1. Negotiated protocol version
    if let Some(version) = obs.negotiated_version {
        if let Some(version_id) = tls_version_id(version) {
            let evidence = if obs.is_hello_retry_request {
                format!("TLS HelloRetryRequest version {version_id} (0x{version:04x})")
            } else {
                format!("TLS ServerHello negotiated {version_id} (0x{version:04x})")
            };
            if let Some(finding) = build_runtime_finding(
                &registry,
                version_id,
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
    }

    // 2. Selected key_share / ServerKeyExchange NamedGroup
    if let Some(group) = obs.selected_group {
        if let Some((group_id, strength, group_name)) = tls_group_mapping(group) {
            let evidence = if obs.is_hello_retry_request {
                format!(
                    "TLS HelloRetryRequest selected key_share group {group_name} (0x{group:04x})"
                )
            } else {
                format!("TLS negotiated key_share group {group_name} (0x{group:04x})")
            };
            if let Some(finding) = build_runtime_finding(
                &registry,
                group_id,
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
    }

    // 3. Negotiated cipher suite components (only exact registry matches)
    if let Some(suite) = obs.cipher_suite {
        for (alg_id, suite_name) in tls_cipher_suite_algorithms(suite) {
            let evidence = format!("TLS negotiated cipher suite {suite_name} (0x{suite:04x})");
            if let Some(finding) = build_runtime_finding(
                &registry,
                alg_id,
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
    }

    // 4. Leaf X.509 certificate via existing CertificateDetector
    if let Some(leaf_der) = obs.certificates.first() {
        let cert_detector = CertificateDetector::new();
        if let Some(cert_findings) = cert_detector.scan_der(leaf_der, Path::new(target_display)) {
            findings.extend(cert_findings);
        }
    }

    findings
}

fn tls_version_id(version: u16) -> Option<&'static str> {
    match version {
        0x0304 => Some("TLS-1.3"),
        0x0303 => Some("TLS-1.2"),
        0x0302 => Some("TLS-1.1"),
        0x0301 => Some("TLS-1.0"),
        0x0300 => Some("SSL-3.0"),
        _ => None,
    }
}

fn tls_group_mapping(group: u16) -> Option<(&'static str, KeyStrength, &'static str)> {
    match group {
        GROUP_X25519MLKEM768 => Some(("X25519MLKEM768", KeyStrength::Unknown, "X25519MLKEM768")),
        GROUP_SECP256R1MLKEM768 => Some((
            "SECP256R1MLKEM768",
            KeyStrength::Unknown,
            "SecP256r1MLKEM768",
        )),
        GROUP_SECP384R1MLKEM1024 => Some((
            "SECP384R1MLKEM1024",
            KeyStrength::Unknown,
            "SecP384r1MLKEM1024",
        )),
        GROUP_X25519 => Some(("ECDH", curve_strength("Curve25519", 255), "x25519")),
        GROUP_X448 => Some(("ECDH", curve_strength("Curve448", 448), "x448")),
        GROUP_SECP256R1 => Some(("ECDH", curve_strength("P-256", 256), "secp256r1")),
        GROUP_SECP384R1 => Some(("ECDH", curve_strength("P-384", 384), "secp384r1")),
        GROUP_SECP521R1 => Some(("ECDH", curve_strength("P-521", 521), "secp521r1")),
        GROUP_FFDHE2048 => Some(("DH", modulus_strength(2048), "ffdhe2048")),
        GROUP_FFDHE3072 => Some(("DH", modulus_strength(3072), "ffdhe3072")),
        GROUP_FFDHE4096 => Some(("DH", modulus_strength(4096), "ffdhe4096")),
        GROUP_FFDHE6144 => Some(("DH", modulus_strength(6144), "ffdhe6144")),
        GROUP_FFDHE8192 => Some(("DH", modulus_strength(8192), "ffdhe8192")),
        _ => None,
    }
}

const ALG_RSA_TRANSPORT: &str = "RSA-KEY-TRANSPORT";

fn tls_cipher_suite_algorithms(suite: u16) -> Vec<(&'static str, &'static str)> {
    match suite {
        0x1301 => vec![("AES-128-GCM", "TLS_AES_128_GCM_SHA256")],
        0x1302 => vec![("AES-256-GCM", "TLS_AES_256_GCM_SHA384")],
        0xc02f => vec![("AES-128-GCM", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")],
        0xc030 => vec![("AES-256-GCM", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")],
        0xc02b => vec![("AES-128-GCM", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")],
        0xc02c => vec![("AES-256-GCM", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")],
        0x009c => vec![
            (ALG_RSA_TRANSPORT, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
            ("AES-128-GCM", "TLS_RSA_WITH_AES_128_GCM_SHA256"),
        ],
        0x009d => vec![
            (ALG_RSA_TRANSPORT, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
            ("AES-256-GCM", "TLS_RSA_WITH_AES_256_GCM_SHA384"),
        ],
        0x002f => vec![(ALG_RSA_TRANSPORT, "TLS_RSA_WITH_AES_128_CBC_SHA")],
        0x0035 => vec![(ALG_RSA_TRANSPORT, "TLS_RSA_WITH_AES_256_CBC_SHA")],
        0x000a => vec![
            (ALG_RSA_TRANSPORT, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
            ("3DES", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
        ],
        0x0004 => vec![
            (ALG_RSA_TRANSPORT, "TLS_RSA_WITH_RC4_128_MD5"),
            ("RC4", "TLS_RSA_WITH_RC4_128_MD5"),
        ],
        0x0005 => vec![
            (ALG_RSA_TRANSPORT, "TLS_RSA_WITH_RC4_128_SHA"),
            ("RC4", "TLS_RSA_WITH_RC4_128_SHA"),
        ],
        _ => Vec::new(),
    }
}

enum ReadStatus {
    Full,
    Eof,
    Truncated,
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<ReadStatus, ProbeError> {
    let mut filled = 0;
    while filled < buf.len() {
        let Some(slice) = buf.get_mut(filled..) else {
            break;
        };
        match reader.read(slice) {
            Ok(0) => {
                return Ok(if filled == 0 {
                    ReadStatus::Eof
                } else {
                    ReadStatus::Truncated
                });
            }
            Ok(n) => filled = filled.saturating_add(n),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(ProbeError::Io(format!("TLS read failed: {error}")));
            }
        }
    }
    Ok(ReadStatus::Full)
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u24(out: &mut Vec<u8>, value: usize) {
    let val = u32::try_from(value).unwrap_or(0x00ff_ffff);
    let bytes = val.to_be_bytes();
    out.push(bytes[1]);
    out.push(bytes[2]);
    out.push(bytes[3]);
}

fn read_u16_at(slice: &[u8], offset: usize) -> Option<u16> {
    let bytes = slice.get(offset..offset.saturating_add(2))?;
    let first = *bytes.first()?;
    let second = *bytes.get(1)?;
    Some(u16::from_be_bytes([first, second]))
}

fn read_u24(bytes: &[u8]) -> usize {
    let b0 = usize::from(*bytes.first().unwrap_or(&0));
    let b1 = usize::from(*bytes.get(1).unwrap_or(&0));
    let b2 = usize::from(*bytes.get(2).unwrap_or(&0));
    (b0 << 16) | (b1 << 8) | b2
}

fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    push_u16(out, ext_type);
    push_u16(out, u16::try_from(data.len()).unwrap_or(0));
    out.extend_from_slice(data);
}

fn push_key_share_entry(out: &mut Vec<u8>, group: u16, key_exchange: &[u8]) {
    push_u16(out, group);
    push_u16(out, u16::try_from(key_exchange.len()).unwrap_or(0));
    out.extend_from_slice(key_exchange);
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn wrap_handshake_record(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut rec = Vec::new();
        rec.push(CONTENT_TYPE_HANDSHAKE);
        push_u16(&mut rec, 0x0303);
        push_u16(&mut rec, u16::try_from(body.len() + 4).expect("fits"));
        rec.push(msg_type);
        push_u24(&mut rec, body.len());
        rec.extend_from_slice(body);
        rec
    }

    fn mock_server_hello(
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
        body.push(0); // empty session_id
        push_u16(&mut body, cipher_suite);
        body.push(0); // null compression

        let mut exts = Vec::new();
        if let Some(ver) = supported_version {
            push_extension(&mut exts, EXT_SUPPORTED_VERSIONS, &ver.to_be_bytes());
        }
        if let Some(group) = key_share_group {
            if hrr {
                push_extension(&mut exts, EXT_KEY_SHARE, &group.to_be_bytes());
            } else {
                let mut ks = Vec::new();
                push_key_share_entry(&mut ks, group, &[0xaa; 32]);
                push_extension(&mut exts, EXT_KEY_SHARE, &ks);
            }
        }
        if !exts.is_empty() {
            push_u16(&mut body, u16::try_from(exts.len()).expect("fits"));
            body.extend_from_slice(&exts);
        }
        wrap_handshake_record(HS_SERVER_HELLO, &body)
    }

    #[test]
    fn client_hello_has_valid_tls_record_framing() {
        let hello =
            build_client_hello(Some("example.com"), TlsClientMode::Modern, [1; 32], [2; 32]);
        assert_eq!(hello.first(), Some(&CONTENT_TYPE_HANDSHAKE));
        let rec_len = usize::from(read_u16_at(&hello, 3).expect("len"));
        assert_eq!(rec_len + 5, hello.len());
        assert_eq!(hello.get(5), Some(&HS_CLIENT_HELLO));
    }

    #[test]
    fn parses_tls13_server_hello_with_hybrid_mlkem_group() {
        let rec = mock_server_hello(
            0x0303,
            [0x11; 32],
            0x1302,
            Some(0x0304),
            Some(GROUP_X25519MLKEM768),
            false,
        );
        let obs = parse_tls_records(&rec).expect("parses");
        assert_eq!(obs.negotiated_version, Some(0x0304));
        assert_eq!(obs.cipher_suite, Some(0x1302));
        assert_eq!(obs.selected_group, Some(GROUP_X25519MLKEM768));
        assert!(!obs.is_hello_retry_request);

        let findings = findings_from_observation(&obs, "tls://example.com:443");
        let ids: Vec<&str> = findings.iter().map(|f| f.algorithm.as_str()).collect();
        assert!(ids.contains(&"TLS-1.3"));
        assert!(ids.contains(&"X25519MLKEM768"));
        assert!(ids.contains(&"AES-256-GCM"));
    }

    #[test]
    fn parses_tls13_server_hello_with_classical_x25519() {
        let rec = mock_server_hello(
            0x0303,
            [0x22; 32],
            0x1301,
            Some(0x0304),
            Some(GROUP_X25519),
            false,
        );
        let obs = parse_tls_records(&rec).expect("parses");
        let findings = findings_from_observation(&obs, "tls://classic.test:443");
        assert!(findings.iter().any(|f| f.algorithm.as_str() == "TLS-1.3"));
        assert!(findings.iter().any(|f| {
            f.algorithm.as_str() == "ECDH"
                && matches!(f.strength, KeyStrength::NamedCurve { ref name, bits } if name == "Curve25519" && bits.get() == 255)
        }));
    }

    #[test]
    fn parses_hello_retry_request_cleanly() {
        let rec = mock_server_hello(
            0x0303,
            HELLO_RETRY_REQUEST_RANDOM,
            0x1302,
            Some(0x0304),
            Some(GROUP_SECP256R1MLKEM768),
            true,
        );
        let obs = parse_tls_records(&rec).expect("parses");
        assert!(obs.is_hello_retry_request);
        assert_eq!(obs.selected_group, Some(GROUP_SECP256R1MLKEM768));

        let findings = findings_from_observation(&obs, "tls://hrr.test:443");
        assert!(findings
            .iter()
            .any(|f| f.algorithm.as_str() == "SECP256R1MLKEM768"));
    }

    #[test]
    fn rejects_truncated_or_malformed_tls_records() {
        assert!(parse_tls_records(&[]).is_err());
        assert!(parse_tls_records(&[0x16, 0x03, 0x03]).is_err());
        assert!(parse_tls_records(&[0x16, 0x03, 0x03, 0x00, 0x20, 0x02, 0x00]).is_err());
        assert!(parse_tls_records(&[0x16, 0x03, 0x03, 0xff, 0xff]).is_err());
        assert!(parse_tls_records(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]).is_err());
    }
}
