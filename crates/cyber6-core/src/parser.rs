//! Import parsers: share links (vless/vmess/trojan/ss/hysteria2/tuic),
//! WireGuard/AmneziaWG `.conf`, and subscription bodies (plain or
//! Base64 line lists). Ported to match the Android import surface;
//! unknown query parameters are preserved in `params` so nothing the
//! Android converter understands is silently dropped.

use crate::models::{Family, Profile, Protocol};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use percent_encoding::percent_decode_str;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    UnsupportedScheme(String),
    MissingHost,
    MissingPort,
    InvalidBase64,
    InvalidJson(String),
    InvalidWireGuard(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "empty input"),
            ParseError::UnsupportedScheme(s) => write!(f, "unsupported scheme: {s}"),
            ParseError::MissingHost => write!(f, "missing host"),
            ParseError::MissingPort => write!(f, "missing port"),
            ParseError::InvalidBase64 => write!(f, "invalid base64"),
            ParseError::InvalidJson(e) => write!(f, "invalid json: {e}"),
            ParseError::InvalidWireGuard(e) => write!(f, "invalid WireGuard conf: {e}"),
        }
    }
}
impl std::error::Error for ParseError {}

/// Deterministic id from content (FNV-1a) so re-importing the same
/// config deduplicates instead of duplicating.
pub fn stable_id(seed: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("p{hash:016x}")
}

fn b64_decode_flexible(s: &str) -> Result<Vec<u8>, ParseError> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let mut padded = cleaned.replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    STANDARD
        .decode(padded)
        .map_err(|_| ParseError::InvalidBase64)
}

fn pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn query_params(url: &url::Url) -> BTreeMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn name_from_fragment(url: &url::Url, fallback: &str) -> String {
    match url.fragment() {
        Some(f) if !f.is_empty() => pct(f),
        _ => fallback.to_string(),
    }
}

fn base_profile(
    raw: &str,
    protocol: Protocol,
    name: String,
    server: String,
    port: u16,
    credential: Option<String>,
    params: BTreeMap<String, String>,
) -> Profile {
    Profile {
        id: stable_id(raw),
        name,
        family: protocol.family(),
        protocol,
        server,
        port,
        credential,
        params,
        raw_link: Some(raw.to_string()),
        subscription_id: None,
        ping_ms: None,
        created_at: 0,
        tls_fragment: Default::default(),
        last_scan_at_ms: None,
        pinned: false,
    }
}

/// URL-style links: vless, trojan, hysteria2/hy2, tuic.
fn parse_url_link(raw: &str, protocol: Protocol) -> Result<Profile, ParseError> {
    let url = url::Url::parse(raw).map_err(|_| ParseError::MissingHost)?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or(ParseError::MissingHost)?
        .to_string();
    let port = url.port().ok_or(ParseError::MissingPort)?;
    let mut params = query_params(&url);
    let username = pct(url.username());
    let credential = match protocol {
        Protocol::Tuic => {
            // tuic://uuid:password@host:port
            if let Some(pw) = url.password() {
                params.insert("password".to_string(), pct(pw));
            }
            Some(username)
        }
        _ => {
            if username.is_empty() {
                None
            } else {
                Some(username)
            }
        }
    };
    let name = name_from_fragment(&url, &host);
    Ok(base_profile(
        raw, protocol, name, host, port, credential, params,
    ))
}

/// vmess://<base64-json>
fn parse_vmess(raw: &str) -> Result<Profile, ParseError> {
    let body = raw.trim_start_matches("vmess://");
    let bytes = b64_decode_flexible(body)?;
    let text = String::from_utf8(bytes).map_err(|_| ParseError::InvalidBase64)?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| ParseError::InvalidJson(e.to_string()))?;
    let get = |k: &str| -> Option<String> {
        v.get(k).and_then(|x| match x {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
    };
    let server = get("add")
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::MissingHost)?;
    let port: u16 = get("port")
        .and_then(|s| s.parse().ok())
        .ok_or(ParseError::MissingPort)?;
    let name = get("ps")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| server.clone());
    let mut params = BTreeMap::new();
    for key in [
        "aid", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp",
    ] {
        if let Some(val) = get(key) {
            if !val.is_empty() {
                params.insert(key.to_string(), val);
            }
        }
    }
    Ok(base_profile(
        raw,
        Protocol::Vmess,
        name,
        server,
        port,
        get("id"),
        params,
    ))
}

/// ss:// — SIP002 `ss://base64(method:password)@host:port#name` and the
/// legacy fully-encoded `ss://base64(method:password@host:port)#name`.
fn parse_shadowsocks(raw: &str) -> Result<Profile, ParseError> {
    let rest = raw.trim_start_matches("ss://");
    let (main, fragment) = match rest.split_once('#') {
        Some((m, f)) => (m, Some(pct(f))),
        None => (rest, None),
    };
    let (main, query) = match main.split_once('?') {
        Some((m, q)) => (m, Some(q.to_string())),
        None => (main, None),
    };
    let mut params = BTreeMap::new();
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                params.insert(pct(k), pct(v));
            }
        }
    }
    let (method, password, host, port) = if let Some((userinfo, hostport)) = main.rsplit_once('@') {
        // SIP002: userinfo is base64(method:password) or plain method:password.
        let decoded = b64_decode_flexible(userinfo)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|s| s.contains(':'))
            .unwrap_or_else(|| pct(userinfo));
        let (method, password) = decoded
            .split_once(':')
            .map(|(m, p)| (m.to_string(), p.to_string()))
            .ok_or(ParseError::MissingHost)?;
        let (host, port) = split_host_port(hostport)?;
        (method, password, host, port)
    } else {
        let decoded =
            String::from_utf8(b64_decode_flexible(main)?).map_err(|_| ParseError::InvalidBase64)?;
        let (userinfo, hostport) = decoded.rsplit_once('@').ok_or(ParseError::MissingHost)?;
        let (method, password) = userinfo
            .split_once(':')
            .map(|(m, p)| (m.to_string(), p.to_string()))
            .ok_or(ParseError::MissingHost)?;
        let (host, port) = split_host_port(hostport)?;
        (method, password, host, port)
    };
    params.insert("method".to_string(), method);
    let name = fragment
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host.clone());
    Ok(base_profile(
        raw,
        Protocol::Shadowsocks,
        name,
        host,
        port,
        Some(password),
        params,
    ))
}

fn split_host_port(s: &str) -> Result<(String, u16), ParseError> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        // [ipv6]:port
        let (host, port) = rest.split_once("]:").ok_or(ParseError::MissingPort)?;
        let port: u16 = port.parse().map_err(|_| ParseError::MissingPort)?;
        return Ok((host.to_string(), port));
    }
    let (host, port) = s.rsplit_once(':').ok_or(ParseError::MissingPort)?;
    if host.is_empty() {
        return Err(ParseError::MissingHost);
    }
    let port: u16 = port.parse().map_err(|_| ParseError::MissingPort)?;
    Ok((host.to_string(), port))
}

/// Parse one share link. WireGuard `.conf` text goes through
/// [`parse_wireguard_conf`]; MASQUE profiles are created by the
/// WARP/MASQUE provisioning flow, not from links (Android parity).
pub fn parse_link(raw: &str) -> Result<Profile, ParseError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(ParseError::Empty);
    }
    let scheme = raw
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .ok_or_else(|| ParseError::UnsupportedScheme(raw.chars().take(16).collect()))?;
    match scheme.as_str() {
        "vless" => parse_url_link(raw, Protocol::Vless),
        "trojan" => parse_url_link(raw, Protocol::Trojan),
        "hysteria2" | "hy2" => parse_url_link(raw, Protocol::Hysteria2),
        "tuic" => parse_url_link(raw, Protocol::Tuic),
        "vmess" => parse_vmess(raw),
        "ss" => parse_shadowsocks(raw),
        other => Err(ParseError::UnsupportedScheme(other.to_string())),
    }
}

/// AmneziaWG obfuscation keys recognised in `[Interface]`.
const AWG_KEYS: [&str; 13] = [
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2",
];

/// Parse a WireGuard / AmneziaWG `.conf`. Presence of AmneziaWG keys
/// marks the profile AmneziaWG; otherwise plain WireGuard. The first
/// peer's endpoint becomes server/port (scanner rewrites it later,
/// inside the profile, per Android rules).
pub fn parse_wireguard_conf(name: &str, text: &str) -> Result<Profile, ParseError> {
    let mut section = String::new();
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    let mut peer_count = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if section == "peer" {
                peer_count += 1;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let value = v.trim().to_string();
        // Keep the first peer only in flat params; extra peers are
        // counted so the UI can warn instead of silently dropping.
        if section == "peer" && peer_count > 1 {
            continue;
        }
        params.insert(key, value);
    }
    if !params.contains_key("privatekey") {
        return Err(ParseError::InvalidWireGuard("missing PrivateKey".into()));
    }
    if !params.contains_key("publickey") {
        return Err(ParseError::InvalidWireGuard(
            "missing peer PublicKey".into(),
        ));
    }
    let endpoint = params
        .get("endpoint")
        .cloned()
        .ok_or_else(|| ParseError::InvalidWireGuard("missing Endpoint".into()))?;
    let (server, port) = split_host_port(&endpoint)?;
    let is_awg = AWG_KEYS.iter().any(|k| params.contains_key(*k));
    let protocol = if is_awg {
        Protocol::AmneziaWg
    } else {
        Protocol::WireGuard
    };
    if peer_count > 1 {
        params.insert("extra_peers".to_string(), (peer_count - 1).to_string());
    }
    let display_name = if name.trim().is_empty() {
        server.clone()
    } else {
        name.trim().to_string()
    };
    let mut profile = base_profile(text, protocol, display_name, server, port, None, params);
    profile.family = Family::WireGuard;
    Ok(profile)
}

/// Subscription body: Base64 blob or plain text, one link per line.
/// Unparseable lines are skipped and counted, never fatal (Android
/// behaviour: a subscription with some broken lines still imports).
pub fn parse_subscription_body(body: &str) -> (Vec<Profile>, usize) {
    let text = match b64_decode_flexible(body.trim()) {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| body.to_string()),
        Err(_) => body.to_string(),
    };
    let mut profiles = Vec::new();
    let mut skipped = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_link(line) {
            Ok(p) => profiles.push(p),
            Err(_) => skipped += 1,
        }
    }
    (profiles, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Engine;

    #[test]
    fn vless_reality() {
        let p = parse_link(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=cdn.example.com&pbk=KEY&sid=ab&flow=xtls-rprx-vision&type=tcp#My%20Server",
        )
        .unwrap();
        assert_eq!(p.protocol, Protocol::Vless);
        assert_eq!(p.engine(), Engine::Xray);
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.name, "My Server");
        assert_eq!(p.params.get("security").unwrap(), "reality");
        assert_eq!(p.params.get("flow").unwrap(), "xtls-rprx-vision");
    }

    #[test]
    fn vmess_base64_json() {
        let json = r#"{"v":"2","ps":"VM One","add":"vm.example.com","port":"8443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","net":"ws","host":"h.example.com","path":"/ws","tls":"tls","sni":"s.example.com"}"#;
        let link = format!("vmess://{}", STANDARD.encode(json));
        let p = parse_link(&link).unwrap();
        assert_eq!(p.protocol, Protocol::Vmess);
        assert_eq!(p.name, "VM One");
        assert_eq!(p.port, 8443);
        assert_eq!(p.params.get("net").unwrap(), "ws");
    }

    #[test]
    fn trojan_and_hysteria2_and_tuic() {
        let t = parse_link("trojan://secret@tr.example.com:443?sni=tr.example.com#T").unwrap();
        assert_eq!(t.engine(), Engine::Xray);
        let h = parse_link("hy2://secret@hy.example.com:8443?sni=hy.example.com#H").unwrap();
        assert_eq!(h.protocol, Protocol::Hysteria2);
        assert_eq!(h.engine(), Engine::SingBox); // narrow exception
        let tu = parse_link(
            "tuic://11111111-2222-3333-4444-555555555555:pw@tu.example.com:443?congestion_control=bbr#TU",
        )
        .unwrap();
        assert_eq!(tu.protocol, Protocol::Tuic);
        assert_eq!(tu.engine(), Engine::SingBox);
        assert_eq!(tu.params.get("password").unwrap(), "pw");
    }

    #[test]
    fn shadowsocks_sip002_and_legacy() {
        let userinfo = STANDARD.encode("aes-256-gcm:secret");
        let p = parse_link(&format!("ss://{userinfo}@ss.example.com:8388#SS")).unwrap();
        assert_eq!(p.params.get("method").unwrap(), "aes-256-gcm");
        assert_eq!(p.port, 8388);
        let legacy = STANDARD.encode("chacha20-ietf-poly1305:secret@ss2.example.com:8389");
        let p2 = parse_link(&format!("ss://{legacy}#SS2")).unwrap();
        assert_eq!(p2.server, "ss2.example.com");
        assert_eq!(p2.port, 8389);
    }

    #[test]
    fn wireguard_and_amneziawg_conf() {
        let conf = "[Interface]\nPrivateKey = PRIV\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = PUB\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n";
        let p = parse_wireguard_conf("WG One", conf).unwrap();
        assert_eq!(p.protocol, Protocol::WireGuard);
        assert_eq!(p.server, "wg.example.com");
        assert_eq!(p.port, 51820);
        let awg = conf.replace(
            "DNS = 1.1.1.1",
            "DNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nH1 = 123456",
        );
        let p2 = parse_wireguard_conf("AWG One", &awg).unwrap();
        assert_eq!(p2.protocol, Protocol::AmneziaWg);
        assert_eq!(p2.params.get("jc").unwrap(), "4");
    }

    #[test]
    fn subscription_body_base64_skips_broken() {
        let body = STANDARD
            .encode("vless://u@a.example.com:443#A\nnot-a-link\ntrojan://pw@b.example.com:443#B\n");
        let (profiles, skipped) = parse_subscription_body(&body);
        assert_eq!(profiles.len(), 2);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn unsupported_scheme_errors() {
        assert!(matches!(
            parse_link("openvpn://x@example.com:1194"),
            Err(ParseError::UnsupportedScheme(_))
        ));
    }
}
