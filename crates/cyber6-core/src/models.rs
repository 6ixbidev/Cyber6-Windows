//! Typed profile / subscription / settings models.
//!
//! Parity notes (Android Cyber6 v3.0.0):
//! - Three families: V2Ray, WireGuard (incl. AmneziaWG), MASQUE.
//! - V2Ray is Xray-only, with the narrow sing-box exception for
//!   Hysteria2/TUIC. There is no engine choice and no sing-box fallback
//!   for VLESS/VMess/Trojan/Shadowsocks, and V2Ray ping runs via Xray.
//! - WireGuard/AmneziaWG and MASQUE run on sing-box (the sing-box-lx fork
//!   on Windows, which adds AmneziaWG + MASQUE/WARP), with usque kept as
//!   a documented alternative MASQUE engine.
//! - The selected config is always first in its list, in every state,
//!   including during ping tests and ping-based sorting.
//!
//! Secrets: `credential`, `raw_link` and WireGuard key material in
//! `params` are user-imported secrets. They live only in the local app
//! data file, must never be logged, and Phase 2 wraps the data file with
//! Windows DPAPI (see docs/ARCHITECTURE.md).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Family {
    V2ray,
    WireGuard,
    Masque,
}

impl Family {
    /// Stable storage key, matching Android's traffic-history
    /// protocol keys (`v2ray` / `wireguard` / `masque`).
    pub fn as_str(self) -> &'static str {
        match self {
            Family::V2ray => "v2ray",
            Family::WireGuard => "wireguard",
            Family::Masque => "masque",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    WireGuard,
    AmneziaWg,
    Masque,
}

impl Protocol {
    pub fn family(self) -> Family {
        match self {
            Protocol::Vless
            | Protocol::Vmess
            | Protocol::Trojan
            | Protocol::Shadowsocks
            | Protocol::Hysteria2
            | Protocol::Tuic => Family::V2ray,
            Protocol::WireGuard | Protocol::AmneziaWg => Family::WireGuard,
            Protocol::Masque => Family::Masque,
        }
    }

    /// Engine assignment is fixed by the Android rules, not user choice.
    pub fn engine(self) -> Engine {
        match self {
            // Xray-only family members.
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks => {
                Engine::Xray
            }
            // Narrow sing-box exception inside the V2Ray section.
            Protocol::Hysteria2 | Protocol::Tuic => Engine::SingBox,
            Protocol::WireGuard | Protocol::AmneziaWg => Engine::SingBox,
            // MASQUE runs on its own usque engine, as on Android.
            Protocol::Masque => Engine::Usque,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Engine {
    Xray,
    SingBox,
    /// Alternative MASQUE engine (documented, not the default path).
    Usque,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub family: Family,
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    /// UUID or password, depending on protocol. Secret: never log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// Transport/TLS/WireGuard parameters (security, sni, path, host,
    /// flow, public_key, allowed_ips, AmneziaWG jc/jmin/... ). Values
    /// such as `private_key` are secrets: never log `params` wholesale.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// Original import link/conf text, kept for faithful re-export.
    /// Secret-bearing: never log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<u32>,
    #[serde(default)]
    pub created_at: i64,
    /// Per-profile TLS fragmentation (Android parity; default Off).
    #[serde(default, skip_serializing_if = "TlsFragmentMode::is_off")]
    pub tls_fragment: TlsFragmentMode,
    /// Last endpoint/SNI auto-scan time (epoch ms), WG/MASQUE only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_at_ms: Option<i64>,
    /// User-pinned config (Android v3.0.8 pin icon): pinned
    /// configs sort right after the selected config. Older
    /// stored profiles/backups have no `pinned` key and load
    /// unpinned. Built-in-sub profiles are pinnable too; that
    /// does not make them exportable (see [`crate::export`]).
    #[serde(default)]
    pub pinned: bool,
}

impl Profile {
    pub fn engine(&self) -> Engine {
        self.protocol.engine()
    }
}

/// Selected config always first, then user-pinned configs,
/// then the rest — each group keeping its given order
/// (Android `ProfileOrdering.pinnedFirst`; callers may
/// ping-sort the tail, never the head).
pub fn selected_first<'a>(profiles: &'a [Profile], selected_id: Option<&str>) -> Vec<&'a Profile> {
    let mut out: Vec<&Profile> = Vec::with_capacity(profiles.len());
    if let Some(sel) = selected_id.and_then(|id| profiles.iter().find(|p| p.id == id)) {
        out.push(sel);
    }
    let rest = profiles
        .iter()
        .filter(|p| Some(p.id.as_str()) != selected_id);
    out.extend(rest.clone().filter(|p| p.pinned));
    out.extend(rest.filter(|p| !p.pinned));
    out
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    pub name: String,
    /// `None` only for the locked built-in subscription placeholder:
    /// its real link is injected at release-packaging time from a local,
    /// uncommitted release config and is never present in source,
    /// logs, or backups. See docs/ARCHITECTURE.md §"Built-in subscription".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub auto_update: bool,
    /// Locked subscriptions: link never visible/editable/renamable;
    /// only update / auto-update are offered (Android rule).
    #[serde(default)]
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<i64>,
}

/// Id of the locked built-in Cyber6 subscription. Profiles carrying
/// this `subscription_id` are non-exportable and detail-restricted
/// (see [`crate::export`]); the id itself is not a secret.
pub const BUILTIN_SUBSCRIPTION_ID: &str = "builtin-cyber6";

impl Subscription {
    /// Placeholder shipped in source. Carries no link and no secret.
    pub fn built_in_placeholder() -> Self {
        Subscription {
            id: BUILTIN_SUBSCRIPTION_ID.to_string(),
            name: "Cyber6".to_string(),
            url: None,
            auto_update: false,
            locked: true,
            last_updated_at: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Language {
    Fa,
    En,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Theme {
    Dark,
    Light,
    /// Follow the Windows system theme (Android drawer segment).
    System,
}

/// Per-profile TLS ClientHello fragmentation (Android
/// `TlsFragmentMode`, ROADMAP item 6): a rescue option,
/// default off, applied by the Xray generator only where an
/// outer TCP TLS/REALITY handshake exists. The stored strings
/// match Android's profile JSON (`""` / `"mild"` / `"strong"`)
/// so backup import can carry the value across; the app passes
/// the selected profile's mode to the generator via
/// `GenOptions::tls_fragment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum TlsFragmentMode {
    #[default]
    Off,
    Mild,
    Strong,
}

impl TlsFragmentMode {
    pub fn is_off(&self) -> bool {
        matches!(self, TlsFragmentMode::Off)
    }

    /// Android stored form (`TlsFragmentMode.stored`).
    pub fn stored(self) -> &'static str {
        match self {
            TlsFragmentMode::Off => "",
            TlsFragmentMode::Mild => "mild",
            TlsFragmentMode::Strong => "strong",
        }
    }

    /// Parse the Android stored form; anything unrecognised is
    /// off, exactly as Android `fromStored`.
    pub fn from_stored(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("mild") => TlsFragmentMode::Mild,
            Some("strong") => TlsFragmentMode::Strong,
            _ => TlsFragmentMode::Off,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RouteAction {
    Direct,
    Proxy,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RouteKind {
    Domain,
    Ip,
    /// Windows equivalent of Android per-app tunnel.
    Process,
}

/// Ordered custom-routing rule; evaluated above Iran mode (Android rule).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingRule {
    pub kind: RouteKind,
    pub value: String,
    pub action: RouteAction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub language: Language,
    pub theme: Theme,
    pub iran_mode: bool,
    /// Ad blocker (Android `blockAds`, Routing & tunnel):
    /// reject known ad-serving domains in V2Ray/WireGuard;
    /// MASQUE has no routing layer and is unaffected.
    #[serde(default)]
    pub block_ads: bool,
    /// V2Ray section toggle (Android Smart Connect).
    pub smart_connect: bool,
    /// WireGuard/MASQUE section toggle (endpoint/SNI auto-scan).
    pub auto_scan: bool,
    pub kill_switch: bool,
    pub proxy_mode: bool,
    /// Share VPN, SOCKS5 half (Android `shareLan`): LAN-facing
    /// SOCKS5 inbound on 10808, no auth. Fully closing the app
    /// must reset this (and `share_http`) to off — Android
    /// `ShareProxyService.onTaskRemoved` semantics; that reset
    /// is app-side.
    pub share_vpn: bool,
    /// Share VPN, HTTP half (Android `shareHttp`): LAN-facing
    /// HTTP proxy inbound on 8080, no auth. Independent of
    /// `share_vpn`, as on Android.
    #[serde(default)]
    pub share_http: bool,
    pub autostart: bool,
    pub auto_connect_on_boot: bool,
    #[serde(default)]
    pub routing_rules: Vec<RoutingRule>,
    /// Per-process tunnel selection (Windows per-app equivalent):
    /// process executable names and/or full exe paths (picked in
    /// File Explorer) forced through / kept out of the tunnel,
    /// per `per_process_mode`.
    #[serde(default)]
    pub tunnel_processes: Vec<String>,
    /// Legacy «Add site — Iran mode» entries (removed from the UI:
    /// redundant with a Domain/Direct routing rule). Kept only so
    /// old data/backups deserialize; `migrate_iran_sites` folds
    /// them into `routing_rules` and clears this list, and it is
    /// not serialized again once empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iran_sites: Vec<String>,
    /// Per-process tunnel mode: all / only listed / except listed.
    #[serde(default)]
    pub per_process_mode: PerProcessMode,
    /// Config-list sort mode (default / ping / name), persisted
    /// so the list reopens exactly as the user left it.
    #[serde(default)]
    pub config_sort_mode: ConfigSortMode,
}

/// Config-list sort mode chosen in the list header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ConfigSortMode {
    #[default]
    Default,
    Ping,
    Name,
}

/// Per-process tunnel selection mode (Android per-app equivalent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum PerProcessMode {
    #[default]
    All,
    Only,
    Except,
}

impl Settings {
    /// Fold legacy Iran-mode «add site» entries into routing rules
    /// (Domain/Direct — exactly what the removed UI section did),
    /// preserving order, skipping blanks and duplicates of an
    /// existing identical rule, then clear the legacy list so
    /// nothing the user added is lost and it never reappears.
    pub fn migrate_iran_sites(&mut self) {
        for raw in std::mem::take(&mut self.iran_sites) {
            let site = raw
                .trim()
                .to_ascii_lowercase()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if site.is_empty() {
                continue;
            }
            let exists = self.routing_rules.iter().any(|r| {
                r.kind == RouteKind::Domain
                    && r.action == RouteAction::Direct
                    && r.value.eq_ignore_ascii_case(&site)
            });
            if !exists {
                self.routing_rules.push(RoutingRule {
                    kind: RouteKind::Domain,
                    value: site,
                    action: RouteAction::Direct,
                });
            }
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: Language::Fa,
            theme: Theme::Dark,
            iran_mode: false,
            block_ads: false,
            smart_connect: false,
            auto_scan: false,
            kill_switch: false,
            proxy_mode: false,
            share_vpn: false,
            share_http: false,
            autostart: false,
            auto_connect_on_boot: false,
            routing_rules: Vec::new(),
            tunnel_processes: Vec::new(),
            iran_sites: Vec::new(),
            per_process_mode: PerProcessMode::All,
            config_sort_mode: ConfigSortMode::Default,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppData {
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub settings: Settings,
    /// Selection is per family, as on Android (selected V2Ray /
    /// WireGuard / MASQUE profiles are independent).
    #[serde(default)]
    pub selected: SelectedProfiles,
    /// Traffic usage history (sessions + per-day totals) backing
    /// the usage chart; see [`crate::usage`].
    #[serde(default)]
    pub usage: crate::usage::UsageData,
}

/// Per-family selected profile ids.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectedProfiles {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v2ray: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_guard: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masque: Option<String>,
}

impl SelectedProfiles {
    pub fn get(&self, family: Family) -> Option<&str> {
        match family {
            Family::V2ray => self.v2ray.as_deref(),
            Family::WireGuard => self.wire_guard.as_deref(),
            Family::Masque => self.masque.as_deref(),
        }
    }
    pub fn set(&mut self, family: Family, id: Option<String>) {
        match family {
            Family::V2ray => self.v2ray = id,
            Family::WireGuard => self.wire_guard = id,
            Family::Masque => self.masque = id,
        }
    }
    /// Select `id` for its family only if that family has no selection yet.
    pub fn set_if_empty(&mut self, family: Family, id: &str) {
        if self.get(family).is_none() {
            self.set(family, Some(id.to_string()));
        }
    }
    pub fn clear_id(&mut self, id: &str) {
        for family in [Family::V2ray, Family::WireGuard, Family::Masque] {
            if self.get(family) == Some(id) {
                self.set(family, None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: &str, pinned: bool) -> Profile {
        Profile {
            id: id.into(),
            name: id.into(),
            family: Family::V2ray,
            protocol: Protocol::Vless,
            server: "example.com".into(),
            port: 443,
            credential: None,
            params: BTreeMap::new(),
            raw_link: None,
            subscription_id: None,
            ping_ms: None,
            created_at: 0,
            tls_fragment: TlsFragmentMode::Off,
            last_scan_at_ms: None,
            pinned,
        }
    }

    #[test]
    fn pinned_sorts_after_selected() {
        let profiles = vec![
            profile("a", false),
            profile("b", true),
            profile("sel", true),
            profile("c", true),
            profile("d", false),
        ];
        let ids: Vec<&str> = selected_first(&profiles, Some("sel"))
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(ids, ["sel", "b", "c", "a", "d"]);
        // No selection: pinned group first, stable.
        let ids: Vec<&str> = selected_first(&profiles, None)
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(ids, ["b", "sel", "c", "a", "d"]);
    }

    #[test]
    fn pinned_defaults_false_for_old_json() {
        let old = r#"{"id":"p","name":"P","family":"v2ray","protocol":"vless","server":"example.com","port":443}"#;
        let p: Profile = serde_json::from_str(old).unwrap();
        assert!(!p.pinned);
        let mut p = p;
        p.pinned = true;
        let text = serde_json::to_string(&p).unwrap();
        assert!(text.contains("\"pinned\":true"));
        assert!(serde_json::from_str::<Profile>(&text).unwrap().pinned);
    }
}
