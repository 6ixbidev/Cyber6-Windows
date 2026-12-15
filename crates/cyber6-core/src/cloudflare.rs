//! Cloudflare WARP (WireGuard) + MASQUE provisioning: pure
//! builders/parsers plus request specs. No network I/O happens
//! here — the app layer (src-tauri) executes an
//! [`HttpRequestSpec`] and feeds the response body back into the
//! parse functions. That keeps every byte of the wire format
//! unit-testable with fixtures.
//!
//! Parity sources (Android, read-only reference):
//! - WARP fetch: `WarpFetch.kt` (`WarpConfBuilder` /
//!   `WarpFetcher`) + `Curve25519.kt`. Anonymous registration:
//!   fresh X25519 keypair, random install id, synthetic FCM
//!   token; no personal data. POST
//!   `https://api.cloudflareclient.com/v0a2158/reg`,
//!   `CF-Client-Version: a-6.10-2158`, UA `okhttp/3.12.1`.
//!   Profile name `WARP · auto` (+ ` 2`, ` 3`, ...).
//! - MASQUE fetch: usque `api/cloudflare.go` (`Register` +
//!   `EnrollKey`) and masquelib `registerInner`: throwaway
//!   WireGuard-key device registration against `v0a4471`, then
//!   PATCH enrollment of a fresh ECDSA P-256 key
//!   (`key_type: secp256r1`, `tunnel_type: masque`). Profile
//!   name `MASQUE · H3` / `MASQUE · H2` (+ suffixes). Default
//!   SNI `consumer-masque.cloudflareclient.com`.
//!
//! This is Cloudflare's unofficial client API — it may change
//! or break; failures must surface the real HTTP error (Android
//! rule). Key material and access tokens are secrets: the
//! keypair/registration `Debug` impls redact them, and error
//! messages never embed response bodies.
//!
//! Hard timeouts (the executor MUST enforce these):
//! - WARP registration: 20 s connect + 20 s read (Android
//!   `WarpFetcher`), response capped at 256 KiB.
//! - MASQUE registration + enrollment: 20 s connect + 20 s
//!   read per request, 60 s overall for the two-step flow
//!   (Android's fetch-sheet timeout), 256 KiB per response.
//!   (The Go client sets no timeout; the caps above are the
//!   Windows hardening of the same flow.)

use crate::models::{Family, Profile, Protocol};
use crate::parser::{parse_wireguard_conf, stable_id};
use crate::usage::{civil_from_days, format_date_key};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

// ---------------------------------------------------------------------
// Request spec + errors
// ---------------------------------------------------------------------

/// One HTTP request for the app layer to execute verbatim.
/// `connect_timeout_ms` / `read_timeout_ms` are hard caps, and
/// the executor must abort (not truncate) a response larger
/// than `max_response_bytes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    /// Ordered headers, sent exactly as given.
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudflareError {
    /// OS CSPRNG failure.
    Random(String),
    /// Response body was not the expected JSON shape. The body
    /// itself is never included (it may carry a token).
    InvalidResponse(String),
    /// A required field was absent/blank.
    MissingField(&'static str),
    /// Transport other than `h3` / `h2`.
    InvalidTransport(String),
    /// Key bytes could not form a valid keypair.
    InvalidKey(String),
}

impl fmt::Display for CloudflareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloudflareError::Random(e) => write!(f, "random generation failed: {e}"),
            CloudflareError::InvalidResponse(e) => {
                write!(f, "unexpected response from Cloudflare: {e}")
            }
            CloudflareError::MissingField(name) => {
                write!(f, "Cloudflare response is missing {name}")
            }
            CloudflareError::InvalidTransport(t) => {
                write!(f, "MASQUE transport must be \"h3\" or \"h2\", got {t:?}")
            }
            CloudflareError::InvalidKey(e) => write!(f, "invalid key material: {e}"),
        }
    }
}
impl std::error::Error for CloudflareError {}

pub type CfResult<T> = Result<T, CloudflareError>;

fn random_bytes<const N: usize>() -> CfResult<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| CloudflareError::Random(e.to_string()))?;
    Ok(buf)
}

/// ISO-8601 UTC with millis, Android `WarpFetcher.tosNow`
/// (`yyyy-MM-dd'T'HH:mm:ss.SSS'Z'`).
pub fn format_tos_utc(epoch_ms: i64) -> String {
    let days = epoch_ms.div_euclid(86_400_000);
    let rem = epoch_ms.rem_euclid(86_400_000);
    let (h, m, s, ms) = (
        rem / 3_600_000,
        (rem / 60_000) % 60,
        (rem / 1_000) % 60,
        rem % 1_000,
    );
    format!(
        "{}T{h:02}:{m:02}:{s:02}.{ms:03}Z",
        format_date_key(civil_from_days(days))
    )
}

/// usque `TimeAsCfString`: local time with numeric offset
/// (`yyyy-MM-dd'T'HH:mm:ss.SSS±HH:MM`).
pub fn format_tos_with_offset(epoch_ms: i64, utc_offset_minutes: i64) -> String {
    let shifted = epoch_ms + utc_offset_minutes * 60_000;
    let base = format_tos_utc(shifted);
    let sign = if utc_offset_minutes < 0 { '-' } else { '+' };
    let abs = utc_offset_minutes.abs();
    format!(
        "{}{sign}{:02}:{:02}",
        base.trim_end_matches('Z'),
        abs / 60,
        abs % 60
    )
}

// ---------------------------------------------------------------------
// WARP (WireGuard) registration
// ---------------------------------------------------------------------

pub const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
pub const WARP_CF_CLIENT_VERSION: &str = "a-6.10-2158";
pub const WARP_USER_AGENT: &str = "okhttp/3.12.1";
/// Canonical WARP endpoint the generated profile points at
/// (the endpoint scanner can optimise it afterwards).
pub const WARP_DEFAULT_ENDPOINT: &str = "engage.cloudflareclient.com:2408";
pub const WARP_TIMEOUT_MS: u64 = 20_000;
pub const MAX_REG_RESPONSE_BYTES: usize = 256 * 1024;

/// X25519 keypair for one WARP registration. The private key is
/// a secret: `Debug` redacts it; it lives only inside the
/// generated profile, like any imported WireGuard profile.
#[derive(Clone, PartialEq, Eq)]
pub struct WarpKeypair {
    pub private_key_b64: String,
    pub public_key_b64: String,
}

impl fmt::Debug for WarpKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarpKeypair")
            .field("private_key_b64", &"<redacted>")
            .field("public_key_b64", &self.public_key_b64)
            .finish()
    }
}

/// Deterministic keypair from raw private-key bytes (clamping
/// happens inside X25519, exactly as Android `Curve25519`).
pub fn warp_keypair_from_private_bytes(private: [u8; 32]) -> WarpKeypair {
    let secret = x25519_dalek::StaticSecret::from(private);
    let public = x25519_dalek::PublicKey::from(&secret);
    WarpKeypair {
        private_key_b64: STANDARD.encode(secret.to_bytes()),
        public_key_b64: STANDARD.encode(public.to_bytes()),
    }
}

/// Fresh anonymous WARP keypair from the OS CSPRNG.
pub fn generate_warp_keypair() -> CfResult<WarpKeypair> {
    Ok(warp_keypair_from_private_bytes(random_bytes::<32>()?))
}

const ID_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn id_chars_from_bytes(bytes: &[u8]) -> String {
    // 64-char alphabet: the low 6 bits are uniform, no bias.
    bytes
        .iter()
        .map(|b| ID_CHARS[(b & 63) as usize] as char)
        .collect()
}

/// 22-char install id from injected randomness (testable);
/// Android `WarpConfBuilder.newInstallId`.
pub fn install_id_from_bytes(bytes: &[u8; 22]) -> String {
    id_chars_from_bytes(bytes)
}

/// Synthetic FCM token: `"<install_id>:APA91b<134 random>"`.
pub fn fcm_token_from_bytes(install_id: &str, bytes: &[u8; 134]) -> String {
    format!("{install_id}:APA91b{}", id_chars_from_bytes(bytes))
}

/// The `/reg` request exactly as Android sends it (field set
/// and order: key/install_id/fcm_token/tos/model/serial_number/
/// type/locale, model+type `Android`, serial = install id).
pub fn build_warp_registration_request(
    public_key_b64: &str,
    install_id: &str,
    fcm_token: &str,
    tos: &str,
) -> HttpRequestSpec {
    let body = serde_json::json!({
        "key": public_key_b64,
        "install_id": install_id,
        "fcm_token": fcm_token,
        "tos": tos,
        "model": "Android",
        "serial_number": install_id,
        "type": "Android",
        "locale": "en_US",
    })
    .to_string();
    HttpRequestSpec {
        method: "POST".to_string(),
        url: WARP_REG_URL.to_string(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/json; charset=UTF-8".to_string(),
            ),
            ("User-Agent".to_string(), WARP_USER_AGENT.to_string()),
            (
                "CF-Client-Version".to_string(),
                WARP_CF_CLIENT_VERSION.to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        body: Some(body),
        connect_timeout_ms: WARP_TIMEOUT_MS,
        read_timeout_ms: WARP_TIMEOUT_MS,
        max_response_bytes: MAX_REG_RESPONSE_BYTES,
    }
}

/// A prepared WARP registration: execute `request`, then pass
/// the response body to [`parse_warp_registration_response`]
/// and [`build_warp_profile`] with `keypair`.
#[derive(Debug, Clone)]
pub struct WarpRegistrationRequest {
    pub request: HttpRequestSpec,
    pub keypair: WarpKeypair,
    pub install_id: String,
}

/// Generate keypair + install id + FCM token and build the
/// registration request. `tos` is [`format_tos_utc`] of now.
pub fn prepare_warp_registration(tos: &str) -> CfResult<WarpRegistrationRequest> {
    let keypair = generate_warp_keypair()?;
    let install_id = install_id_from_bytes(&random_bytes::<22>()?);
    let fcm_token = fcm_token_from_bytes(&install_id, &random_bytes::<134>()?);
    let request =
        build_warp_registration_request(&keypair.public_key_b64, &install_id, &fcm_token, tos);
    Ok(WarpRegistrationRequest {
        request,
        keypair,
        install_id,
    })
}

// ---------------------------------------------------------------------
// Registration response (shared WARP + MASQUE AccountData shape)
// ---------------------------------------------------------------------

/// The parts of a `/reg` (or enrollment PATCH) response the
/// profiles are built from. `token` is present only on the
/// initial registration; it is a secret (`Debug` redacts it)
/// and is never stored in a WARP profile.
#[derive(Clone, PartialEq, Eq)]
pub struct CloudflareRegistration {
    pub device_id: String,
    pub token: Option<String>,
    /// e.g. `172.16.0.2` (no prefix in the response).
    pub address_v4: Option<String>,
    /// e.g. `2606:4700:110:...` (no prefix).
    pub address_v6: Option<String>,
    pub peer_public_key: String,
    /// e.g. `engage.cloudflareclient.com:2408` (WARP).
    pub peer_endpoint_host: Option<String>,
    /// e.g. `162.159.198.1:0` (MASQUE enrollment).
    pub peer_endpoint_v4: Option<String>,
    /// e.g. `[2606:4700:...::1]:0` (MASQUE enrollment).
    pub peer_endpoint_v6: Option<String>,
    pub peer_endpoint_ports: Vec<u16>,
    /// Base64 of the 3 WARP reserved bytes.
    pub client_id: Option<String>,
}

/// Android `WarpRegistration` — same response shape.
pub type WarpRegistration = CloudflareRegistration;

impl fmt::Debug for CloudflareRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareRegistration")
            .field("device_id", &self.device_id)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("address_v4", &self.address_v4)
            .field("address_v6", &self.address_v6)
            .field("peer_public_key", &self.peer_public_key)
            .field("peer_endpoint_host", &self.peer_endpoint_host)
            .field("peer_endpoint_v4", &self.peer_endpoint_v4)
            .field("peer_endpoint_v6", &self.peer_endpoint_v6)
            .field("peer_endpoint_ports", &self.peer_endpoint_ports)
            .field("client_id", &self.client_id)
            .finish()
    }
}

fn opt_string(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse a `/reg` / enrollment response body. Requires the
/// `config.interface.addresses` object and a first peer with a
/// public key (Android `WarpFetcher.parseResponse` shape);
/// addresses themselves may individually be absent.
pub fn parse_cloudflare_registration(text: &str) -> CfResult<CloudflareRegistration> {
    let root: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| CloudflareError::InvalidResponse("not JSON".to_string()))?;
    let config = root
        .get("config")
        .ok_or(CloudflareError::MissingField("config"))?;
    let addresses = config
        .get("interface")
        .and_then(|i| i.get("addresses"))
        .ok_or(CloudflareError::MissingField("config.interface.addresses"))?;
    let peer = config
        .get("peers")
        .and_then(|p| p.as_array())
        .and_then(|peers| peers.first())
        .ok_or(CloudflareError::MissingField("config.peers[0]"))?;
    let peer_public_key =
        opt_string(peer, "public_key").ok_or(CloudflareError::MissingField("peer public_key"))?;
    let endpoint = peer.get("endpoint");
    let ports = endpoint
        .and_then(|e| e.get("ports"))
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default();
    Ok(CloudflareRegistration {
        device_id: opt_string(&root, "id").unwrap_or_default(),
        token: opt_string(&root, "token"),
        address_v4: opt_string(addresses, "v4"),
        address_v6: opt_string(addresses, "v6"),
        peer_public_key,
        peer_endpoint_host: endpoint.and_then(|e| opt_string(e, "host")),
        peer_endpoint_v4: endpoint.and_then(|e| opt_string(e, "v4")),
        peer_endpoint_v6: endpoint.and_then(|e| opt_string(e, "v6")),
        peer_endpoint_ports: ports,
        client_id: opt_string(config, "client_id"),
    })
}

/// Parse the WARP `/reg` response (Android `parseResponse`).
pub fn parse_warp_registration_response(text: &str) -> CfResult<WarpRegistration> {
    parse_cloudflare_registration(text)
}

/// The 3 WireGuard "reserved" bytes a WARP `client_id`
/// encodes, or `None` when absent/undecodable/not 3 bytes.
pub fn reserved_from_client_id(client_id: Option<&str>) -> Option<[u8; 3]> {
    let text = client_id?.trim();
    if text.is_empty() {
        return None;
    }
    // Android B64.decode tolerates missing padding.
    let mut padded = text.to_string();
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    let bytes = STANDARD.decode(padded).ok()?;
    <[u8; 3]>::try_from(bytes.as_slice()).ok()
}

/// Build the `.conf` text exactly as Android
/// `WarpConfBuilder.buildConf`: canonical endpoint, Cloudflare
/// DNS, and the reserved bytes as a `Reserved` line in `[Peer]`
/// (our parser/generator map it to the peer's `reserved`).
pub fn build_warp_conf(private_key_b64: &str, reg: &WarpRegistration) -> CfResult<String> {
    let mut addresses = Vec::new();
    if let Some(v4) = &reg.address_v4 {
        addresses.push(format!("{v4}/32"));
    }
    if let Some(v6) = &reg.address_v6 {
        addresses.push(format!("{v6}/128"));
    }
    if addresses.is_empty() {
        return Err(CloudflareError::MissingField("interface addresses"));
    }
    if reg.peer_public_key.trim().is_empty() {
        return Err(CloudflareError::MissingField("peer public_key"));
    }
    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {private_key_b64}\n"));
    out.push_str(&format!("Address = {}\n", addresses.join(", ")));
    out.push_str("DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001\n");
    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {}\n", reg.peer_public_key));
    if let Some(r) = reserved_from_client_id(reg.client_id.as_deref()) {
        out.push_str(&format!("Reserved = {}, {}, {}\n", r[0], r[1], r[2]));
    }
    out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    out.push_str(&format!("Endpoint = {WARP_DEFAULT_ENDPOINT}\n"));
    Ok(out)
}

/// `WARP · auto`, then `WARP · auto 2`, ... (Android
/// `nextWarpAutoName`).
pub fn next_warp_auto_name<'a>(existing_names: impl IntoIterator<Item = &'a str>) -> String {
    next_auto_name("WARP · auto", existing_names)
}

fn next_auto_name<'a>(base: &str, existing_names: impl IntoIterator<Item = &'a str>) -> String {
    let names: Vec<&str> = existing_names.into_iter().collect();
    if !names.contains(&base) {
        return base.to_string();
    }
    let mut n = 2;
    while names.contains(&format!("{base} {n}").as_str()) {
        n += 1;
    }
    format!("{base} {n}")
}

/// Build the ready-to-store WireGuard profile for a fetched
/// WARP registration (conf text as `raw_link`, parsed params).
pub fn build_warp_profile(
    private_key_b64: &str,
    reg: &WarpRegistration,
    name: &str,
    created_at_ms: i64,
) -> CfResult<Profile> {
    let conf = build_warp_conf(private_key_b64, reg)?;
    let mut profile = parse_wireguard_conf(name, &conf)
        .map_err(|e| CloudflareError::InvalidResponse(e.to_string()))?;
    profile.created_at = created_at_ms;
    Ok(profile)
}

// ---------------------------------------------------------------------
// MASQUE registration + enrollment
// ---------------------------------------------------------------------

pub const MASQUE_API_BASE: &str = "https://api.cloudflareclient.com/v0a4471";
pub const MASQUE_CF_CLIENT_VERSION: &str = "a-6.35-4471";
pub const MASQUE_USER_AGENT: &str = "WARP for Android";
pub const MASQUE_DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
/// usque's built-in H2 anycast default endpoint.
pub const MASQUE_DEFAULT_H2_ENDPOINT_V4: &str = "162.159.198.2";
pub const MASQUE_TIMEOUT_MS: u64 = 20_000;
/// Hard cap for the whole two-step MASQUE fetch (Android).
pub const MASQUE_REGISTRATION_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MasqueTransport {
    H3,
    H2,
}

impl MasqueTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            MasqueTransport::H3 => "h3",
            MasqueTransport::H2 => "h2",
        }
    }
    pub fn parse(text: &str) -> CfResult<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "h3" => Ok(MasqueTransport::H3),
            "h2" => Ok(MasqueTransport::H2),
            other => Err(CloudflareError::InvalidTransport(other.to_string())),
        }
    }
    /// `MASQUE · H3` style label (Android `transportLabel`).
    pub fn label(self) -> &'static str {
        match self {
            MasqueTransport::H3 => "MASQUE · H3",
            MasqueTransport::H2 => "MASQUE · H2",
        }
    }
}

/// ECDSA P-256 keypair for MASQUE enrollment. Encodings match
/// Go usque exactly: `private_key_b64` is base64 SEC1 DER
/// (`x509.MarshalECPrivateKey`, what the stored profile's
/// `private_key` carries) and `public_key_b64` is base64 PKIX
/// DER (`x509.MarshalPKIXPublicKey`, what enrollment sends).
/// The private key is a secret: `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct MasqueKeypair {
    pub private_key_b64: String,
    pub public_key_b64: String,
}

impl fmt::Debug for MasqueKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasqueKeypair")
            .field("private_key_b64", &"<redacted>")
            .field("public_key_b64", &self.public_key_b64)
            .finish()
    }
}

/// Deterministic P-256 keypair from a 32-byte scalar
/// (must be in `1..n-1`).
pub fn masque_keypair_from_scalar_bytes(scalar: &[u8; 32]) -> CfResult<MasqueKeypair> {
    use p256::pkcs8::EncodePublicKey;
    let secret = p256::SecretKey::from_slice(scalar)
        .map_err(|_| CloudflareError::InvalidKey("P-256 scalar out of range".to_string()))?;
    let public_der = secret
        .public_key()
        .to_public_key_der()
        .map_err(|e| CloudflareError::InvalidKey(e.to_string()))?;
    // Go x509.MarshalECPrivateKey shape (what usque stores):
    // SEQUENCE { INTEGER 1, OCTET STRING scalar,
    //   [0] OID 1.2.840.10045.3.1.7,
    //   [1] BIT STRING uncompressed point }.
    // (Rust's to_sec1_der omits the curve OID; matching Go
    // byte-for-byte keeps every usque/sing-box parser happy.)
    let point = &public_der.as_bytes()[public_der.as_bytes().len() - 65..];
    let mut private_der = Vec::with_capacity(121);
    private_der.extend_from_slice(&[0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20]);
    private_der.extend_from_slice(scalar);
    private_der.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    private_der.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
    private_der.extend_from_slice(point);
    Ok(MasqueKeypair {
        private_key_b64: STANDARD.encode(&private_der),
        public_key_b64: STANDARD.encode(public_der.as_bytes()),
    })
}

/// Fresh P-256 keypair (rejection-sampled scalar from the OS
/// CSPRNG; out-of-range draws are astronomically rare).
pub fn generate_masque_keypair() -> CfResult<MasqueKeypair> {
    for _ in 0..16 {
        if let Ok(keypair) = masque_keypair_from_scalar_bytes(&random_bytes::<32>()?) {
            return Ok(keypair);
        }
    }
    Err(CloudflareError::Random(
        "could not draw a valid P-256 scalar".to_string(),
    ))
}

/// Percent-encode one URL path segment (unreserved kept).
fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn masque_headers() -> Vec<(String, String)> {
    // usque internal.Headers.
    vec![
        ("User-Agent".to_string(), MASQUE_USER_AGENT.to_string()),
        (
            "CF-Client-Version".to_string(),
            MASQUE_CF_CLIENT_VERSION.to_string(),
        ),
        (
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        ),
        ("Connection".to_string(), "Keep-Alive".to_string()),
    ]
}

/// Step 1: throwaway WireGuard-key device registration
/// (usque `api.Register` as called by masquelib
/// `registerInner`: model `Android`, locale `en_US`). The
/// WireGuard key is never stored or usable — it only mimics
/// the Android app's registration, as in usque.
pub fn build_masque_registration_request(
    wg_public_key_b64: &str,
    serial_number: &str,
    tos: &str,
) -> HttpRequestSpec {
    let body = serde_json::json!({
        "key": wg_public_key_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "Android",
        "serial_number": serial_number,
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
    })
    .to_string();
    HttpRequestSpec {
        method: "POST".to_string(),
        url: format!("{MASQUE_API_BASE}/reg"),
        headers: masque_headers(),
        body: Some(body),
        connect_timeout_ms: MASQUE_TIMEOUT_MS,
        read_timeout_ms: MASQUE_TIMEOUT_MS,
        max_response_bytes: MAX_REG_RESPONSE_BYTES,
    }
}

/// Step 2: enroll the MASQUE P-256 public key on the device
/// (usque `api.EnrollKey`). `access_token` is the `token` from
/// step 1's response — secret, sent only as the Bearer header
/// of this request.
pub fn build_masque_enroll_request(
    device_id: &str,
    access_token: &str,
    public_key_b64: &str,
) -> HttpRequestSpec {
    let body = serde_json::json!({
        "key": public_key_b64,
        "key_type": "secp256r1",
        "tunnel_type": "masque",
    })
    .to_string();
    let mut headers = masque_headers();
    headers.push((
        "Authorization".to_string(),
        format!("Bearer {access_token}"),
    ));
    HttpRequestSpec {
        method: "PATCH".to_string(),
        url: format!("{MASQUE_API_BASE}/reg/{}", encode_path_segment(device_id)),
        headers,
        body: Some(body),
        connect_timeout_ms: MASQUE_TIMEOUT_MS,
        read_timeout_ms: MASQUE_TIMEOUT_MS,
        max_response_bytes: MAX_REG_RESPONSE_BYTES,
    }
}

/// A prepared MASQUE fetch: execute `register_request`, parse
/// with [`parse_masque_registration_response`], then execute
/// [`MasqueRegistrationPlan::enroll_request`], parse with
/// [`parse_masque_enrollment_response`], and build the profile
/// with [`build_masque_profile`]. Whole flow hard-capped at
/// [`MASQUE_REGISTRATION_TIMEOUT_MS`].
#[derive(Debug, Clone)]
pub struct MasqueRegistrationPlan {
    pub transport: MasqueTransport,
    pub register_request: HttpRequestSpec,
    pub keypair: MasqueKeypair,
}

impl MasqueRegistrationPlan {
    /// Enrollment request for the step-1 account.
    pub fn enroll_request(&self, account: &CloudflareRegistration) -> CfResult<HttpRequestSpec> {
        if account.device_id.is_empty() {
            return Err(CloudflareError::MissingField("device id"));
        }
        let token = account
            .token
            .as_deref()
            .ok_or(CloudflareError::MissingField("token"))?;
        Ok(build_masque_enroll_request(
            &account.device_id,
            token,
            &self.keypair.public_key_b64,
        ))
    }
}

/// Generate the throwaway WG key, serial and P-256 keypair and
/// build step 1. `tos` is [`format_tos_with_offset`] of now.
pub fn prepare_masque_registration(
    transport: MasqueTransport,
    tos: &str,
) -> CfResult<MasqueRegistrationPlan> {
    // usque GenerateRandomWgPubkey: 32 random bytes, base64.
    let wg_public_key_b64 = STANDARD.encode(random_bytes::<32>()?);
    // usque GenerateRandomAndroidSerial: 8 random bytes, hex.
    let serial: String = random_bytes::<8>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(MasqueRegistrationPlan {
        transport,
        register_request: build_masque_registration_request(&wg_public_key_b64, &serial, tos),
        keypair: generate_masque_keypair()?,
    })
}

/// Parse step 1's response; requires the device id and token
/// enrollment needs.
pub fn parse_masque_registration_response(text: &str) -> CfResult<CloudflareRegistration> {
    let reg = parse_cloudflare_registration(text)?;
    if reg.device_id.is_empty() {
        return Err(CloudflareError::MissingField("device id"));
    }
    if reg.token.is_none() {
        return Err(CloudflareError::MissingField("token"));
    }
    Ok(reg)
}

/// Parse the enrollment PATCH response; requires a peer (its
/// public key is the endpoint's PEM key).
pub fn parse_masque_enrollment_response(text: &str) -> CfResult<CloudflareRegistration> {
    parse_cloudflare_registration(text)
}

/// Trim an enrollment endpoint the way masquelib does:
/// `162.159.198.1:0` -> `162.159.198.1`,
/// `[2606:...::1]:0` -> `2606:...::1`.
fn trim_enrollment_endpoint_v4(value: Option<&str>) -> String {
    value
        .unwrap_or_default()
        .strip_suffix(":0")
        .unwrap_or_else(|| value.unwrap_or_default())
        .to_string()
}

fn trim_enrollment_endpoint_v6(value: Option<&str>) -> String {
    let raw = value.unwrap_or_default();
    raw.strip_prefix('[')
        .unwrap_or(raw)
        .strip_suffix("]:0")
        .unwrap_or_else(|| raw.strip_prefix('[').unwrap_or(raw))
        .to_string()
}

/// Build the stored MASQUE profile JSON (usque config shape +
/// `kind`/`transport`/ports/`sni`). `access_token` comes from
/// step 1, everything else from the enrollment response, as in
/// masquelib `registerInner`. `sni: None` stores the default
/// [`MASQUE_DEFAULT_SNI`] explicitly.
pub fn build_masque_profile_json(
    transport: MasqueTransport,
    private_key_b64: &str,
    access_token: &str,
    enrollment: &CloudflareRegistration,
    sni: Option<&str>,
) -> CfResult<String> {
    if private_key_b64.trim().is_empty() {
        return Err(CloudflareError::MissingField("private_key"));
    }
    if enrollment.peer_public_key.trim().is_empty() {
        return Err(CloudflareError::MissingField("endpoint_pub_key"));
    }
    let value = serde_json::json!({
        "private_key": private_key_b64,
        "endpoint_v4": trim_enrollment_endpoint_v4(enrollment.peer_endpoint_v4.as_deref()),
        "endpoint_v6": trim_enrollment_endpoint_v6(enrollment.peer_endpoint_v6.as_deref()),
        "endpoint_h2_v4": MASQUE_DEFAULT_H2_ENDPOINT_V4,
        "endpoint_h2_v6": "",
        "endpoint_pub_key": enrollment.peer_public_key,
        "id": enrollment.device_id,
        "access_token": access_token,
        "ipv4": enrollment.address_v4.clone().unwrap_or_default(),
        "ipv6": enrollment.address_v6.clone().unwrap_or_default(),
        "kind": "masque",
        "transport": transport.as_str(),
        "endpoint_port": 0,
        "endpoint_h2_port": 0,
        "sni": sni.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(MASQUE_DEFAULT_SNI),
    });
    Ok(value.to_string())
}

/// Parsed MASQUE profile JSON (Android `MasqueProfile.Info`).
/// `private_key` / `access_token` are secrets; `Debug` redacts.
#[derive(Clone, PartialEq, Eq)]
pub struct MasqueProfileInfo {
    pub transport: MasqueTransport,
    pub endpoint_v4: String,
    pub endpoint_v6: String,
    pub endpoint_h2_v4: String,
    pub endpoint_h2_v6: String,
    pub endpoint_pub_key: String,
    pub device_id: String,
    pub access_token: String,
    pub private_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub endpoint_port: u16,
    pub endpoint_h2_port: u16,
    pub sni: String,
}

impl fmt::Debug for MasqueProfileInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasqueProfileInfo")
            .field("transport", &self.transport)
            .field("endpoint_v4", &self.endpoint_v4)
            .field("endpoint_v6", &self.endpoint_v6)
            .field("endpoint_h2_v4", &self.endpoint_h2_v4)
            .field("endpoint_h2_v6", &self.endpoint_h2_v6)
            .field("endpoint_pub_key", &self.endpoint_pub_key)
            .field("device_id", &self.device_id)
            .field("access_token", &"<redacted>")
            .field("private_key", &"<redacted>")
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .field("endpoint_port", &self.endpoint_port)
            .field("endpoint_h2_port", &self.endpoint_h2_port)
            .field("sni", &self.sni)
            .finish()
    }
}

impl MasqueProfileInfo {
    pub fn effective_sni(&self) -> &str {
        if self.sni.trim().is_empty() {
            MASQUE_DEFAULT_SNI
        } else {
            self.sni.trim()
        }
    }
    /// The endpoint IP this profile's transport dials.
    pub fn active_endpoint(&self) -> &str {
        match self.transport {
            MasqueTransport::H2 if self.endpoint_h2_v4.trim().is_empty() => {
                MASQUE_DEFAULT_H2_ENDPOINT_V4
            }
            MasqueTransport::H2 => self.endpoint_h2_v4.trim(),
            MasqueTransport::H3 => self.endpoint_v4.trim(),
        }
    }
    /// The endpoint port this profile's transport dials (443 unset).
    pub fn active_port(&self) -> u16 {
        let port = match self.transport {
            MasqueTransport::H2 => self.endpoint_h2_port,
            MasqueTransport::H3 => self.endpoint_port,
        };
        if port == 0 {
            443
        } else {
            port
        }
    }
    /// Card detail line: `"<endpoint>:<port> · H3"` style.
    pub fn detail_line(&self) -> String {
        let endpoint = self.active_endpoint();
        let host = if endpoint.contains(':') {
            format!("[{endpoint}]")
        } else {
            endpoint.to_string()
        };
        format!(
            "{host}:{} · {}",
            self.active_port(),
            match self.transport {
                MasqueTransport::H2 => "H2",
                MasqueTransport::H3 => "H3",
            }
        )
    }
}

/// Parse a MASQUE profile's raw JSON. A usable profile must
/// carry `kind: "masque"`, a valid transport and the enrolled
/// private key (Android `MasqueProfile.parse`).
pub fn parse_masque_profile_json(raw: &str) -> CfResult<MasqueProfileInfo> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|_| CloudflareError::InvalidResponse("MASQUE profile is not JSON".into()))?;
    if opt_string(&value, "kind").as_deref() != Some("masque") {
        return Err(CloudflareError::InvalidResponse(
            "MASQUE profile kind is not \"masque\"".into(),
        ));
    }
    let private_key =
        opt_string(&value, "private_key").ok_or(CloudflareError::MissingField("private_key"))?;
    let transport = MasqueTransport::parse(
        &opt_string(&value, "transport").ok_or(CloudflareError::MissingField("transport"))?,
    )?;
    let get = |key: &str| opt_string(&value, key).unwrap_or_default();
    let port = |key: &str| {
        value
            .get(key)
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(0)
    };
    Ok(MasqueProfileInfo {
        transport,
        endpoint_v4: get("endpoint_v4"),
        endpoint_v6: get("endpoint_v6"),
        endpoint_h2_v4: get("endpoint_h2_v4"),
        endpoint_h2_v6: get("endpoint_h2_v6"),
        endpoint_pub_key: get("endpoint_pub_key"),
        device_id: get("id"),
        access_token: get("access_token"),
        private_key,
        ipv4: get("ipv4"),
        ipv6: get("ipv6"),
        endpoint_port: port("endpoint_port"),
        endpoint_h2_port: port("endpoint_h2_port"),
        sni: get("sni"),
    })
}

/// `MASQUE · H3`, then `MASQUE · H3 2`, ... (Android
/// `nextMasqueAutoName`).
pub fn next_masque_auto_name<'a>(
    transport: MasqueTransport,
    existing_names: impl IntoIterator<Item = &'a str>,
) -> String {
    next_auto_name(transport.label(), existing_names)
}

/// Build the ready-to-store MASQUE profile: raw JSON as
/// `raw_link`, fields mirrored into `params` (the generator
/// reads params first), server/port = active endpoint.
pub fn build_masque_profile(
    transport: MasqueTransport,
    private_key_b64: &str,
    access_token: &str,
    enrollment: &CloudflareRegistration,
    name: &str,
    created_at_ms: i64,
    sni: Option<&str>,
) -> CfResult<Profile> {
    let raw = build_masque_profile_json(transport, private_key_b64, access_token, enrollment, sni)?;
    let info = parse_masque_profile_json(&raw)?;
    let mut params = BTreeMap::new();
    let mut put = |key: &str, value: &str| {
        params.insert(key.to_string(), value.to_string());
    };
    put("kind", "masque");
    put("transport", transport.as_str());
    put("private_key", &info.private_key);
    put("endpoint_v4", &info.endpoint_v4);
    put("endpoint_v6", &info.endpoint_v6);
    put("endpoint_h2_v4", &info.endpoint_h2_v4);
    put("endpoint_h2_v6", &info.endpoint_h2_v6);
    put("endpoint_pub_key", &info.endpoint_pub_key);
    put("id", &info.device_id);
    put("access_token", &info.access_token);
    put("ipv4", &info.ipv4);
    put("ipv6", &info.ipv6);
    put("sni", info.effective_sni());
    Ok(Profile {
        id: stable_id(&raw),
        name: name.to_string(),
        family: Family::Masque,
        protocol: Protocol::Masque,
        server: info.active_endpoint().to_string(),
        port: info.active_port(),
        credential: None,
        params,
        raw_link: Some(raw),
        subscription_id: None,
        ping_ms: None,
        created_at: created_at_ms,
        tls_fragment: Default::default(),
        last_scan_at_ms: None,
        pinned: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WARP_RESPONSE: &str = r#"{
        "id": "device-123",
        "token": "secret-token",
        "config": {
            "client_id": "AAEC",
            "peers": [{
                "public_key": "peer-public-key",
                "endpoint": {"host": "engage.cloudflareclient.com:2408",
                             "v4": "162.159.192.1:2408", "v6": "[2606:4700:d0::a29f:c001]:2408",
                             "ports": [2408, 500]}
            }],
            "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:abcd::2"}}
        }
    }"#;

    const ENROLL_RESPONSE: &str = r#"{
        "id": "device-456",
        "config": {
            "client_id": "AAEC",
            "peers": [{
                "public_key": "-----BEGIN PUBLIC KEY-----\nFAKE\n-----END PUBLIC KEY-----\n",
                "endpoint": {"v4": "162.159.198.1:0", "v6": "[2606:4700:103::1]:0", "ports": [443]}
            }],
            "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:abcd::2"}}
        }
    }"#;

    #[test]
    fn x25519_rfc7748_vector() {
        // RFC 7748 section 6.1 (Alice).
        let private: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let keypair = warp_keypair_from_private_bytes(private);
        let public = STANDARD.decode(&keypair.public_key_b64).unwrap();
        assert_eq!(
            public,
            vec![
                0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
                0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
                0xaa, 0x9b, 0x4e, 0x6a,
            ]
        );
        assert_eq!(STANDARD.decode(&keypair.private_key_b64).unwrap().len(), 32);
        // Debug must not leak the private key.
        assert!(!format!("{keypair:?}").contains(&keypair.private_key_b64));
        let generated = generate_warp_keypair().unwrap();
        assert_eq!(
            STANDARD.decode(&generated.public_key_b64).unwrap().len(),
            32
        );
    }

    #[test]
    fn warp_request_shape_matches_android() {
        let install_id = install_id_from_bytes(&[0u8; 22]);
        assert_eq!(install_id, "AAAAAAAAAAAAAAAAAAAAAA");
        let fcm = fcm_token_from_bytes(&install_id, &[1u8; 134]);
        assert!(fcm.starts_with(&format!("{install_id}:APA91b")));
        assert_eq!(fcm.len(), install_id.len() + 7 + 134);

        let spec = build_warp_registration_request(
            "PUBKEY",
            &install_id,
            &fcm,
            "2026-12-10T00:00:00.000Z",
        );
        assert_eq!(spec.method, "POST");
        assert_eq!(spec.url, "https://api.cloudflareclient.com/v0a2158/reg");
        assert_eq!(spec.connect_timeout_ms, 20_000);
        assert_eq!(spec.read_timeout_ms, 20_000);
        assert_eq!(spec.max_response_bytes, 256 * 1024);
        assert!(spec
            .headers
            .contains(&("CF-Client-Version".into(), "a-6.10-2158".into())));
        assert!(spec
            .headers
            .contains(&("User-Agent".into(), "okhttp/3.12.1".into())));
        let body: serde_json::Value = serde_json::from_str(spec.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["key"], "PUBKEY");
        assert_eq!(body["install_id"], install_id.as_str());
        assert_eq!(body["fcm_token"], fcm.as_str());
        assert_eq!(body["tos"], "2026-12-10T00:00:00.000Z");
        assert_eq!(body["model"], "Android");
        assert_eq!(body["serial_number"], install_id.as_str());
        assert_eq!(body["type"], "Android");
        assert_eq!(body["locale"], "en_US");
        assert_eq!(body.as_object().unwrap().len(), 8);
    }

    #[test]
    fn warp_response_parse_conf_and_profile() {
        let reg = parse_warp_registration_response(WARP_RESPONSE).unwrap();
        assert_eq!(reg.device_id, "device-123");
        assert_eq!(reg.address_v4.as_deref(), Some("172.16.0.2"));
        assert_eq!(reg.peer_public_key, "peer-public-key");
        assert_eq!(
            reg.peer_endpoint_host.as_deref(),
            Some("engage.cloudflareclient.com:2408")
        );
        assert_eq!(reg.peer_endpoint_ports, vec![2408, 500]);
        assert_eq!(
            reserved_from_client_id(reg.client_id.as_deref()),
            Some([0, 1, 2])
        );
    }

    #[test]
    fn reserved_bytes_edge_cases() {
        assert_eq!(reserved_from_client_id(None), None);
        assert_eq!(reserved_from_client_id(Some("")), None);
        assert_eq!(reserved_from_client_id(Some("!!!")), None);
        // 2 bytes is not a reserved triple.
        assert_eq!(reserved_from_client_id(Some("AAE=")), None);
        assert_eq!(reserved_from_client_id(Some("AAEC")), Some([0, 1, 2]));
    }

    #[test]
    fn warp_conf_text_and_profile_builder() {
        let reg = parse_warp_registration_response(WARP_RESPONSE).unwrap();
        let conf = build_warp_conf("PRIVATE", &reg).unwrap();
        assert_eq!(
            conf,
            "[Interface]\nPrivateKey = PRIVATE\nAddress = 172.16.0.2/32, 2606:4700:110:abcd::2/128\nDNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001\n\n[Peer]\nPublicKey = peer-public-key\nReserved = 0, 1, 2\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408\n"
        );
        // The account token never enters the profile.
        assert!(!conf.contains("secret-token"));

        assert_eq!(next_warp_auto_name([]), "WARP · auto");
        assert_eq!(next_warp_auto_name(["WARP · auto"]), "WARP · auto 2");
        assert_eq!(
            next_warp_auto_name(["WARP · auto", "WARP · auto 2"]),
            "WARP · auto 3"
        );
        let profile = build_warp_profile("PRIVATE", &reg, "WARP · auto", 42).unwrap();
        assert_eq!(profile.family, Family::WireGuard);
        assert_eq!(profile.server, "engage.cloudflareclient.com");
        assert_eq!(profile.port, 2408);
        assert_eq!(profile.params.get("reserved").unwrap(), "0, 1, 2");
        assert_eq!(profile.created_at, 42);

        // No addresses -> conf builder refuses (Android require).
        let mut empty = reg.clone();
        empty.address_v4 = None;
        empty.address_v6 = None;
        assert!(build_warp_conf("PRIVATE", &empty).is_err());
        assert!(parse_warp_registration_response("{}").is_err());
        assert!(parse_warp_registration_response("not json").is_err());
    }

    #[test]
    fn tos_formats() {
        // 2026-12-10T00:00:00Z.
        assert_eq!(
            format_tos_utc(1_796_860_800_000),
            "2026-12-10T00:00:00.000Z"
        );
        assert_eq!(
            format_tos_utc(1_796_860_800_123),
            "2026-12-10T00:00:00.123Z"
        );
        assert_eq!(
            format_tos_with_offset(1_796_860_800_000, 210),
            "2026-12-10T03:30:00.000+03:30"
        );
        assert_eq!(
            format_tos_with_offset(1_796_860_800_000, -300),
            "2026-12-09T19:00:00.000-05:00"
        );
    }

    #[test]
    fn p256_keypair_encodings_match_go() {
        // Scalar 1: public point is the generator G.
        let mut scalar = [0u8; 32];
        scalar[31] = 1;
        let keypair = masque_keypair_from_scalar_bytes(&scalar).unwrap();
        let private_der = STANDARD.decode(&keypair.private_key_b64).unwrap();
        // SEC1 ECPrivateKey: SEQUENCE, version 1, OCTET STRING scalar.
        assert_eq!(
            &private_der[..7],
            &[0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20]
        );
        assert_eq!(&private_der[7..39], &scalar);
        // [0] curve OID + [1] BIT STRING, Go MarshalECPrivateKey.
        assert_eq!(
            &private_der[39..51],
            &[0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
        );
        assert_eq!(&private_der[51..56], &[0xa1, 0x44, 0x03, 0x42, 0x00]);
        assert_eq!(private_der.len(), 121);
        assert_eq!(private_der[56], 0x04); // uncompressed point
        let public_der = STANDARD.decode(&keypair.public_key_b64).unwrap();
        // PKIX SubjectPublicKeyInfo for P-256.
        assert_eq!(
            &public_der[..26],
            &[
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
            ]
        );
        // Uncompressed point 04 || Gx || Gy.
        assert_eq!(public_der[26], 0x04);
        assert_eq!(
            &public_der[27..59],
            &[
                0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
                0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
                0xd8, 0x98, 0xc2, 0x96,
            ]
        );
        assert!(masque_keypair_from_scalar_bytes(&[0u8; 32]).is_err());
        assert!(masque_keypair_from_scalar_bytes(&[0xffu8; 32]).is_err());
        let generated = generate_masque_keypair().unwrap();
        assert!(!format!("{generated:?}").contains(&generated.private_key_b64));
    }

    #[test]
    fn masque_request_shapes_match_usque() {
        let register = build_masque_registration_request(
            "WGKEY",
            "0123456789abcdef",
            "2026-12-10T03:30:00.000+03:30",
        );
        assert_eq!(register.method, "POST");
        assert_eq!(register.url, "https://api.cloudflareclient.com/v0a4471/reg");
        assert!(register
            .headers
            .contains(&("CF-Client-Version".into(), "a-6.35-4471".into())));
        assert!(register
            .headers
            .contains(&("User-Agent".into(), "WARP for Android".into())));
        let body: serde_json::Value =
            serde_json::from_str(register.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["key"], "WGKEY");
        assert_eq!(body["install_id"], "");
        assert_eq!(body["fcm_token"], "");
        assert_eq!(body["model"], "Android");
        assert_eq!(body["serial_number"], "0123456789abcdef");
        assert_eq!(body["os_version"], "");
        assert_eq!(body["key_type"], "curve25519");
        assert_eq!(body["tunnel_type"], "wireguard");
        assert_eq!(body["locale"], "en_US");

        let enroll = build_masque_enroll_request("device-456", "tok", "P256PUB");
        assert_eq!(enroll.method, "PATCH");
        assert_eq!(
            enroll.url,
            "https://api.cloudflareclient.com/v0a4471/reg/device-456"
        );
        assert!(enroll
            .headers
            .contains(&("Authorization".into(), "Bearer tok".into())));
        let body: serde_json::Value =
            serde_json::from_str(enroll.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["key"], "P256PUB");
        assert_eq!(body["key_type"], "secp256r1");
        assert_eq!(body["tunnel_type"], "masque");
        assert!(body.get("name").is_none());
    }

    #[test]
    fn masque_profile_json_and_profile_builder() {
        let account = parse_masque_registration_response(WARP_RESPONSE).unwrap();
        assert_eq!(account.token.as_deref(), Some("secret-token"));
        let enrollment = parse_masque_enrollment_response(ENROLL_RESPONSE).unwrap();

        let json = build_masque_profile_json(
            MasqueTransport::H3,
            "PRIVB64",
            "secret-token",
            &enrollment,
            None,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["kind"], "masque");
        assert_eq!(value["transport"], "h3");
        assert_eq!(value["private_key"], "PRIVB64");
        assert_eq!(value["endpoint_v4"], "162.159.198.1");
        assert_eq!(value["endpoint_v6"], "2606:4700:103::1");
        assert_eq!(value["endpoint_h2_v4"], "162.159.198.2");
        assert_eq!(value["endpoint_h2_v6"], "");
        assert!(value["endpoint_pub_key"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PUBLIC KEY-----"));
        assert_eq!(value["id"], "device-456");
        assert_eq!(value["access_token"], "secret-token");
        assert_eq!(value["ipv4"], "172.16.0.2");
        assert_eq!(value["ipv6"], "2606:4700:110:abcd::2");
        assert_eq!(value["sni"], "consumer-masque.cloudflareclient.com");

        let info = parse_masque_profile_json(&json).unwrap();
        assert_eq!(info.active_endpoint(), "162.159.198.1");
        assert_eq!(info.active_port(), 443);
        assert_eq!(info.detail_line(), "162.159.198.1:443 · H3");
        assert_eq!(info.effective_sni(), MASQUE_DEFAULT_SNI);
        assert!(!format!("{info:?}").contains("secret-token"));

        assert_eq!(
            next_masque_auto_name(MasqueTransport::H2, []),
            "MASQUE · H2"
        );
        let profile = build_masque_profile(
            MasqueTransport::H2,
            "PRIVB64",
            "secret-token",
            &enrollment,
            "MASQUE · H2",
            7,
            None,
        )
        .unwrap();
        assert_eq!(profile.family, Family::Masque);
        assert_eq!(profile.protocol, Protocol::Masque);
        assert_eq!(profile.server, "162.159.198.2");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.params.get("transport").unwrap(), "h2");
        assert_eq!(profile.params.get("sni").unwrap(), MASQUE_DEFAULT_SNI);
        assert!(profile
            .raw_link
            .as_deref()
            .unwrap()
            .contains("\"kind\":\"masque\""));

        // Invalid stored shapes are refused.
        assert!(parse_masque_profile_json("{}").is_err());
        assert!(parse_masque_profile_json(
            r#"{"kind":"masque","transport":"h9","private_key":"x"}"#
        )
        .is_err());
        assert!(MasqueTransport::parse("h9").is_err());
    }

    #[test]
    fn prepare_flows_produce_specs() {
        let warp = prepare_warp_registration("2026-12-10T00:00:00.000Z").unwrap();
        assert_eq!(warp.install_id.len(), 22);
        assert_eq!(warp.request.url, WARP_REG_URL);

        let plan =
            prepare_masque_registration(MasqueTransport::H3, "2026-12-10T03:30:00.000+03:30")
                .unwrap();
        let account = parse_masque_registration_response(WARP_RESPONSE).unwrap();
        let enroll = plan.enroll_request(&account).unwrap();
        assert_eq!(enroll.method, "PATCH");
        assert!(enroll.url.ends_with("/reg/device-123"));
    }
}
