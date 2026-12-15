//! Config export/share text builders + built-in subscription
//! protection (Android `Export.kt` / `BuiltInSubscription` /
//! `ProfileDetailActivity` parity).
//!
//! Hard rule (user, 2026-12-10): configs from the built-in
//! Cyber6 subscription must not be exportable; only name,
//! IP/address and port are visible. Concretely:
//! - [`is_exportable`] is false for builtin-sub profiles and
//!   [`export_profile_text`] returns
//!   [`ExportError::BuiltinProfile`] for them — every family,
//!   no exceptions.
//! - [`export_backup`](crate::storage::export_backup) excludes
//!   builtin-sub profiles entirely (and strips the locked
//!   subscription's URL).
//! - [`profile_details`] returns only name/server/port for
//!   builtin-sub profiles.
//!
//! Export formats are format-native, as on Android:
//! - V2Ray (incl. HY2/TUIC): the share link, display name
//!   refreshed (fragment, or VMess `ps` + fragment).
//! - WireGuard family: the `.conf` text plus one leading
//!   `# Cyber6 profile: <name>` comment (ignored by other
//!   WireGuard clients).
//! - MASQUE: no standard share link exists and the profile is
//!   a registered device identity, so it exports as the
//!   versioned Cyber6 JSON wrapper around the exact
//!   registration profile.
//!
//! Every export payload carries connection secrets; callers
//! must warn the user and never log the text.

use crate::generate::server_endpoint;
use crate::models::{Family, Profile, Protocol, Subscription, BUILTIN_SUBSCRIPTION_ID};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::collections::BTreeMap;
use std::fmt;

pub const MASQUE_EXPORT_APP: &str = "Cyber6";
pub const MASQUE_EXPORT_KIND: &str = "cyber6-masque-profile";
pub const MASQUE_EXPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// Built-in Cyber6 subscription profile/subscription:
    /// never exportable.
    BuiltinProfile,
    /// Profile has no stored raw link/conf to export faithfully.
    MissingRawLink,
    /// Subscription has no URL to export.
    MissingUrl,
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExportError::BuiltinProfile => {
                write!(f, "built-in Cyber6 configs cannot be exported")
            }
            ExportError::MissingRawLink => {
                write!(f, "profile has no stored config text to export")
            }
            ExportError::MissingUrl => write!(f, "subscription has no link to export"),
        }
    }
}
impl std::error::Error for ExportError {}

/// True when the profile came from the built-in Cyber6
/// subscription (`subscription_id == "builtin-cyber6"`).
pub fn is_builtin_profile(profile: &Profile) -> bool {
    profile.subscription_id.as_deref() == Some(BUILTIN_SUBSCRIPTION_ID)
}

/// True when the subscription is the locked built-in one.
pub fn is_builtin_subscription(subscription: &Subscription) -> bool {
    subscription.locked || subscription.id == BUILTIN_SUBSCRIPTION_ID
}

/// Whether this profile may be exported/shared at all.
pub fn is_exportable(profile: &Profile) -> bool {
    !is_builtin_profile(profile)
}

/// Export text for one profile, per family. Builtin-sub
/// profiles always error, whatever their family.
pub fn export_profile_text(profile: &Profile) -> Result<String, ExportError> {
    if is_builtin_profile(profile) {
        return Err(ExportError::BuiltinProfile);
    }
    match profile.family {
        Family::V2ray => export_v2ray_link(profile),
        Family::WireGuard => export_wireguard_conf(profile),
        Family::Masque => export_masque_json(profile),
    }
}

/// Export text for a subscription (its URL). The built-in
/// subscription is never exportable.
pub fn export_subscription_url(subscription: &Subscription) -> Result<String, ExportError> {
    if is_builtin_subscription(subscription) {
        return Err(ExportError::BuiltinProfile);
    }
    subscription
        .url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_string)
        .ok_or(ExportError::MissingUrl)
}

// ---------------------------------------------------------------------
// Details visibility
// ---------------------------------------------------------------------

/// What a details screen may show for a profile. For
/// builtin-sub profiles this is name/server/port ONLY —
/// nothing else, not editable (Android `builtInSection`).
/// The `Full` variant's `params`/`raw_link` are secret-bearing:
/// mask key material in the UI and never log them.
#[derive(Debug, Clone, PartialEq)]
pub enum ProfileDetails {
    Restricted {
        name: String,
        server: String,
        port: u16,
    },
    Full {
        name: String,
        server: String,
        port: u16,
        family: Family,
        protocol: Protocol,
        params: BTreeMap<String, String>,
        raw_link: Option<String>,
    },
}

impl ProfileDetails {
    pub fn is_restricted(&self) -> bool {
        matches!(self, ProfileDetails::Restricted { .. })
    }
}

/// Details visibility for one profile. Server/port resolve
/// through [`server_endpoint`] so a MASQUE profile whose
/// endpoint lives only in its raw JSON still shows it.
pub fn profile_details(profile: &Profile) -> ProfileDetails {
    let (server, port) = server_endpoint(profile);
    if is_builtin_profile(profile) {
        ProfileDetails::Restricted {
            name: profile.name.clone(),
            server,
            port,
        }
    } else {
        ProfileDetails::Full {
            name: profile.name.clone(),
            server,
            port,
            family: profile.family,
            protocol: profile.protocol,
            params: profile.params.clone(),
            raw_link: profile.raw_link.clone(),
        }
    }
}

/// True when only name/server/port may be shown (builtin-sub).
pub fn is_details_restricted(profile: &Profile) -> bool {
    is_builtin_profile(profile)
}

// ---------------------------------------------------------------------
// Per-family builders
// ---------------------------------------------------------------------

fn encode_fragment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn export_v2ray_link(profile: &Profile) -> Result<String, ExportError> {
    let raw = profile
        .raw_link
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .ok_or(ExportError::MissingRawLink)?;
    let name = profile.name.trim();
    if name.is_empty() {
        return Ok(raw.to_string());
    }
    if profile.protocol == Protocol::Vmess {
        if let Some(link) = encode_vmess_link(raw, name) {
            return Ok(link);
        }
    }
    let base = raw.split('#').next().unwrap_or(raw);
    Ok(format!("{base}#{}", encode_fragment(name)))
}

/// VMess: refresh `ps` inside the base64 JSON (and the
/// fragment), preserving any query. `None` when the stored
/// link is not decodable VMess JSON (caller falls back to a
/// plain fragment refresh, as Android does).
fn encode_vmess_link(raw: &str, name: &str) -> Option<String> {
    let rest = raw
        .strip_prefix("vmess://")
        .or_else(|| raw.strip_prefix("VMESS://"))?;
    let before_fragment = rest.split('#').next().unwrap_or(rest);
    let (encoded, query) = match before_fragment.split_once('?') {
        Some((encoded, query)) => (encoded, Some(query)),
        None => (before_fragment, None),
    };
    let mut padded = encoded.trim().replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    let bytes = STANDARD.decode(padded).ok()?;
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.as_object_mut()?.insert(
        "ps".to_string(),
        serde_json::Value::String(name.to_string()),
    );
    let mut out = format!(
        "vmess://{}",
        STANDARD.encode(serde_json::to_string(&value).ok()?)
    );
    if let Some(query) = query.filter(|q| !q.is_empty()) {
        out.push('?');
        out.push_str(query);
    }
    out.push('#');
    out.push_str(&encode_fragment(name));
    Some(out)
}

fn export_wireguard_conf(profile: &Profile) -> Result<String, ExportError> {
    let body = match profile
        .raw_link
        .as_deref()
        .map(|raw| raw.trim_start_matches('\u{feff}'))
    {
        Some(raw) if !raw.trim().is_empty() => strip_cyber6_marker(raw).trim().to_string(),
        _ => wireguard_conf_from_params(profile).ok_or(ExportError::MissingRawLink)?,
    };
    let name = profile.name.replace(['\r', '\n'], " ").trim().to_string();
    if name.is_empty() {
        Ok(body)
    } else {
        Ok(format!("# Cyber6 profile: {name}\n{body}"))
    }
}

/// Remove existing `# Cyber6 profile: ...` marker lines so
/// re-export never stacks them (Android regex equivalent).
fn strip_cyber6_marker(text: &str) -> String {
    text.lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !(trimmed.starts_with('#') && trimmed[1..].trim_start().starts_with("Cyber6 profile:"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Rebuild a `.conf` from parsed params when no raw text was
/// stored (keys are the parser's lower-cased conf keys).
fn wireguard_conf_from_params(profile: &Profile) -> Option<String> {
    let get = |key: &str| {
        profile
            .params
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(key) && !v.trim().is_empty())
            .map(|(_, v)| v.trim().to_string())
    };
    let private_key = get("privatekey")?;
    let public_key = get("publickey")?;
    let mut out = String::from("[Interface]\n");
    out.push_str(&format!("PrivateKey = {private_key}\n"));
    for (param, label) in [
        ("address", "Address"),
        ("dns", "DNS"),
        ("mtu", "MTU"),
        ("listenport", "ListenPort"),
        // AmneziaWG obfuscation keys, canonical casing.
        ("jc", "Jc"),
        ("jmin", "Jmin"),
        ("jmax", "Jmax"),
        ("s1", "S1"),
        ("s2", "S2"),
        ("s3", "S3"),
        ("s4", "S4"),
        ("h1", "H1"),
        ("h2", "H2"),
        ("h3", "H3"),
        ("h4", "H4"),
        ("i1", "I1"),
        ("i2", "I2"),
    ] {
        if let Some(value) = get(param) {
            out.push_str(&format!("{label} = {value}\n"));
        }
    }
    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {public_key}\n"));
    if let Some(value) = get("presharedkey") {
        out.push_str(&format!("PresharedKey = {value}\n"));
    }
    if let Some(value) = get("reserved") {
        out.push_str(&format!("Reserved = {value}\n"));
    }
    let allowed = get("allowedips").unwrap_or_else(|| "0.0.0.0/0, ::/0".to_string());
    out.push_str(&format!("AllowedIPs = {allowed}\n"));
    let endpoint = get("endpoint").unwrap_or_else(|| {
        if profile.server.contains(':') {
            format!("[{}]:{}", profile.server, profile.port)
        } else {
            format!("{}:{}", profile.server, profile.port)
        }
    });
    out.push_str(&format!("Endpoint = {endpoint}\n"));
    if let Some(value) = get("persistentkeepalive") {
        out.push_str(&format!("PersistentKeepalive = {value}\n"));
    }
    Some(out.trim_end().to_string())
}

fn export_masque_json(profile: &Profile) -> Result<String, ExportError> {
    let raw = profile
        .raw_link
        .as_deref()
        .map(|raw| raw.trim_start_matches('\u{feff}').trim())
        .filter(|raw| !raw.is_empty());
    let profile_value = match raw {
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(value) if value.is_object() => value,
            // A broken stored profile still exports verbatim
            // (Android): inventing a wrapper around non-JSON
            // would only disguise that it cannot be imported.
            _ => return Ok(raw.to_string()),
        },
        None => masque_profile_value_from_params(profile).ok_or(ExportError::MissingRawLink)?,
    };
    let wrapper = serde_json::json!({
        "app": MASQUE_EXPORT_APP,
        "kind": MASQUE_EXPORT_KIND,
        "version": MASQUE_EXPORT_VERSION,
        "name": profile.name,
        "profile": profile_value,
    });
    Ok(serde_json::to_string_pretty(&wrapper).expect("wrapper is plain JSON"))
}

/// Rebuild the registration JSON object from mirrored params
/// when no raw text was stored.
fn masque_profile_value_from_params(profile: &Profile) -> Option<serde_json::Value> {
    let get = |key: &str| {
        profile
            .params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.clone())
    };
    let private_key = get("private_key").filter(|v| !v.trim().is_empty())?;
    let mut map = serde_json::Map::new();
    for key in [
        "endpoint_v4",
        "endpoint_v6",
        "endpoint_h2_v4",
        "endpoint_h2_v6",
        "endpoint_pub_key",
        "id",
        "access_token",
        "ipv4",
        "ipv6",
        "sni",
    ] {
        map.insert(
            key.to_string(),
            serde_json::Value::String(get(key).unwrap_or_default()),
        );
    }
    map.insert(
        "private_key".to_string(),
        serde_json::Value::String(private_key),
    );
    map.insert(
        "kind".to_string(),
        serde_json::Value::String("masque".to_string()),
    );
    map.insert(
        "transport".to_string(),
        serde_json::Value::String(get("transport").unwrap_or_else(|| "h3".to_string())),
    );
    Some(serde_json::Value::Object(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TlsFragmentMode;

    fn profile(family: Family, protocol: Protocol, raw: Option<&str>) -> Profile {
        Profile {
            id: "p1".into(),
            name: "My Server".into(),
            family,
            protocol,
            server: "example.com".into(),
            port: 443,
            credential: Some("uuid".into()),
            params: BTreeMap::new(),
            raw_link: raw.map(str::to_string),
            subscription_id: None,
            ping_ms: None,
            created_at: 0,
            tls_fragment: TlsFragmentMode::Off,
            last_scan_at_ms: None,
            pinned: false,
        }
    }

    fn builtin(mut p: Profile) -> Profile {
        p.subscription_id = Some(BUILTIN_SUBSCRIPTION_ID.to_string());
        p
    }

    #[test]
    fn builtin_profiles_are_never_exportable() {
        for (family, protocol, raw) in [
            (
                Family::V2ray,
                Protocol::Vless,
                "vless://u@example.com:443#X",
            ),
            (
                Family::WireGuard,
                Protocol::WireGuard,
                "[Interface]\nPrivateKey = K\n",
            ),
            (Family::Masque, Protocol::Masque, r#"{"kind":"masque"}"#),
        ] {
            let p = builtin(profile(family, protocol, Some(raw)));
            assert!(is_builtin_profile(&p));
            assert!(!is_exportable(&p));
            assert_eq!(export_profile_text(&p), Err(ExportError::BuiltinProfile));
            assert!(is_details_restricted(&p));
            match profile_details(&p) {
                ProfileDetails::Restricted { name, server, port } => {
                    assert_eq!(name, "My Server");
                    assert_eq!(server, "example.com");
                    assert_eq!(port, 443);
                }
                other => panic!("expected restricted details, got {other:?}"),
            }
        }
        // A normal subscription profile stays exportable.
        let mut p = profile(
            Family::V2ray,
            Protocol::Vless,
            Some("vless://u@example.com:443#Old"),
        );
        p.subscription_id = Some("some-other-sub".into());
        assert!(is_exportable(&p));
        assert!(!profile_details(&p).is_restricted());
    }

    #[test]
    fn v2ray_export_refreshes_name() {
        let p = profile(
            Family::V2ray,
            Protocol::Vless,
            Some("vless://u@example.com:443?security=tls#Old%20Name"),
        );
        assert_eq!(
            export_profile_text(&p).unwrap(),
            "vless://u@example.com:443?security=tls#My%20Server"
        );

        let json = r#"{"v":"2","ps":"Old","add":"vm.example.com","port":"8443","id":"u"}"#;
        let raw = format!("vmess://{}", STANDARD.encode(json));
        let p = profile(Family::V2ray, Protocol::Vmess, Some(&raw));
        let exported = export_profile_text(&p).unwrap();
        assert!(exported.ends_with("#My%20Server"));
        let body = exported
            .strip_prefix("vmess://")
            .unwrap()
            .split('#')
            .next()
            .unwrap();
        let decoded: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(body).unwrap()).unwrap();
        assert_eq!(decoded["ps"], "My Server");

        let p = profile(Family::V2ray, Protocol::Vless, None);
        assert_eq!(export_profile_text(&p), Err(ExportError::MissingRawLink));
    }

    #[test]
    fn wireguard_export_adds_single_marker() {
        let conf = "# Cyber6 profile: Old Name\n[Interface]\nPrivateKey = PRIV\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = PUB\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
        let p = profile(Family::WireGuard, Protocol::WireGuard, Some(conf));
        let exported = export_profile_text(&p).unwrap();
        assert!(exported.starts_with("# Cyber6 profile: My Server\n[Interface]"));
        assert_eq!(exported.matches("Cyber6 profile:").count(), 1);
        assert!(exported.contains("PrivateKey = PRIV"));

        // Params-only profile rebuilds a conf.
        let mut p = profile(Family::WireGuard, Protocol::WireGuard, None);
        p.server = "wg.example.com".into();
        p.port = 51820;
        p.params.insert("privatekey".into(), "PRIV".into());
        p.params.insert("publickey".into(), "PUB".into());
        p.params.insert("address".into(), "10.0.0.2/32".into());
        p.params.insert("reserved".into(), "0, 1, 2".into());
        let exported = export_profile_text(&p).unwrap();
        assert!(exported.contains("Reserved = 0, 1, 2"));
        assert!(exported.contains("Endpoint = wg.example.com:51820"));
    }

    #[test]
    fn masque_export_wraps_registration_json() {
        let raw = r#"{"kind":"masque","transport":"h3","private_key":"PRIV","endpoint_v4":"162.159.198.1"}"#;
        let p = profile(Family::Masque, Protocol::Masque, Some(raw));
        let exported = export_profile_text(&p).unwrap();
        let value: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(value["app"], "Cyber6");
        assert_eq!(value["kind"], "cyber6-masque-profile");
        assert_eq!(value["version"], 1);
        assert_eq!(value["name"], "My Server");
        assert_eq!(value["profile"]["private_key"], "PRIV");
        assert_eq!(value["profile"]["transport"], "h3");
    }

    #[test]
    fn subscription_url_export_rules() {
        let mut sub = Subscription::built_in_placeholder();
        sub.url = Some("https://example.invalid/sub".into());
        assert_eq!(
            export_subscription_url(&sub),
            Err(ExportError::BuiltinProfile)
        );
        let normal = Subscription {
            id: "s1".into(),
            name: "S".into(),
            url: Some(" https://example.com/sub ".into()),
            auto_update: false,
            locked: false,
            last_updated_at: None,
        };
        assert_eq!(
            export_subscription_url(&normal).unwrap(),
            "https://example.com/sub"
        );
        let no_url = Subscription {
            url: None,
            ..normal
        };
        assert_eq!(
            export_subscription_url(&no_url),
            Err(ExportError::MissingUrl)
        );
    }
}
