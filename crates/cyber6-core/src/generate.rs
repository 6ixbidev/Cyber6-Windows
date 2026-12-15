//! Core config generators: turn a [`Profile`] plus [`GenOptions`]
//! into the JSON document the matching external core consumes.
//!
//! Engine assignment is fixed (Android parity, see `models`):
//! - VLESS / VMess / Trojan / Shadowsocks → Xray only
//!   ([`generate_xray`]). There is no sing-box fallback and no
//!   engine choice; asking the wrong generator is an error.
//! - Hysteria2 / TUIC (the narrow sing-box exception inside the
//!   V2Ray section) and WireGuard / AmneziaWG → sing-box-lx
//!   ([`generate_singbox`]).
//! - MASQUE → usque ([`generate_usque`]). Android runs MASQUE on
//!   its own usque-based engine, separate from sing-box, and no
//!   sing-box-lx `masque` endpoint shape exists in the Android
//!   code to copy — so [`generate_singbox`] refuses MASQUE
//!   honestly instead of inventing a shape. If the lx MASQUE
//!   endpoint is adopted later, its field names must be verified
//!   against the pinned lx core first.
//!
//! Semantics ported from the Android builders
//! (`XrayConfigBuilder.kt` / `ConfigBuilder.kt` /
//! `MasqueProfile.kt`), notably: SOCKS inbound 10808 fronting
//! tun2socks in TUN mode, HTTP inbound 8080 added in proxy mode,
//! sniffing, DNS capture to `dns-out` / hijack-dns, the UDP/443
//! (QUIC) reject/block below custom/Iran rules (proxy-bound
//! QUIC only; direct and WireGuard QUIC pass), custom routing rules
//! in list order above the Iran-mode preset (route and DNS
//! halves), the Iranian resolver 217.218.127.127 scoped to
//! Iranian domains with `finalQuery`, a plain-DNS bootstrap entry
//! for a domain-addressed proxy server, and domain-addressed DoH
//! (cloudflare-dns.com) as the default remote resolver.
//!
//! Iran mode inlines the full Iranian CIDR/domain lists from
//! [`crate::iran_data`] into both generators, exactly like
//! Android: no `geoip:`/`geosite:` placeholders, no rule-set
//! files, no remote downloads, so the bypass depends only on
//! the generated config. Share VPN (LAN SOCKS5/HTTP inbounds,
//! no auth, Android ports) and per-profile TLS fragmentation
//! (Xray `finalmask`, Off/Mild/Strong) are [`GenOptions`]
//! knobs. MASQUE is the exception: the usque config has no
//! routing or inbound fields, so Iran mode and Share VPN
//! cannot be expressed there — Iran routes come from
//! [`crate::iran_data`]'s route-math helpers (helper-owned),
//! and sharing a MASQUE tunnel needs an app-side proxy.
//!
//! Known gaps vs Android (deliberate):
//! - No ad-block, WebRTC/IPv6 prevention, or per-app packages.
//!   Traffic counters are readable on loopback only: Xray gets
//!   `stats` + system policy counters behind a dokodemo-door
//!   `api` inbound (StatsService) and sing-box gets
//!   `experimental.clash_api`, both on [`GenOptions::api_port`]
//!   with no secret — never widen either bind, Share VPN does
//!   not apply to them.
//! - Per-process tunnel ([`ProcessSelection`], Android per-app
//!   ALL / ONLY_SELECTED / EXCEPT_SELECTED) and
//!   `RouteKind::Process` rules are emitted for sing-box
//!   (`process_name` / `process_path` — the core sees the
//!   originating process, so
//!   this is real routing). Xray (tun2socks -> SOCKS) and usque
//!   (nativetun) never see the originating process, so their
//!   generators reject process policy; callers must first run
//!   [`split_process_rules`], generate from the stripped options,
//!   and send the extracted rules to the helper, which enforces
//!   them with WFP app-id filters (see helper `process_policy`
//!   for exactly what WFP can and cannot do — it cannot reroute
//!   a Direct app around the TUN routes).
//! - WireGuard `[Interface] DNS` is ignored, exactly as on
//!   Android (the template resolver wins), and extra `[Peer]`
//!   sections (counted by the parser as `extra_peers`) are an
//!   honest error rather than silently dropped.
//! - Hysteria2/TUIC certificate pinning (`pinSHA256`) and ECH
//!   over QUIC error honestly, mirroring Android: the core has
//!   no equivalent field and faking the mapping would be worse.
//!
//! Secrets: generated JSON necessarily contains credentials and
//! keys. Callers must write it to a private temp file for the
//! core process and never log it.

use crate::adblock;
use crate::iran_data;
use crate::models::{Profile, Protocol, RouteAction, RouteKind, RoutingRule, TlsFragmentMode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Iranian resolver used by Android Iran mode (TCI public DNS).
pub const IRAN_DNS: &str = "217.218.127.127";
/// Default remote resolver (domain-addressed DoH, Android parity).
pub const DEFAULT_DOH_URL: &str = "https://cloudflare-dns.com/dns-query";
/// Plain-DNS bootstrap / custom-direct resolver (Android parity).
pub const BOOTSTRAP_DNS: &str = "8.8.8.8";
/// Default MASQUE SNI (Android `MasqueProfile.DEFAULT_SNI`).
pub const DEFAULT_MASQUE_SNI: &str = "consumer-masque.cloudflareclient.com";
/// Default loopback stats/API port (Xray StatsService inbound,
/// sing-box clash_api controller). Loopback only, no secret.
pub const DEFAULT_API_PORT: u16 = 10085;

/// How traffic reaches the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    /// TUN front-end: sing-box TUN inbound, or tun2socks feeding
    /// the Xray SOCKS inbound.
    #[default]
    Tun,
    /// No TUN: local SOCKS5 + HTTP proxy inbounds only.
    Proxy,
}

/// Per-process tunnel selection (Windows equivalent of Android
/// per-app tunnel `PerAppMode`). Entries are process *names*
/// (basenames such as `chrome.exe`, sing-box `process_name`) or
/// full exe *paths* picked in File Explorer (sing-box
/// `process_path`; helper WFP app-id directly, so they also
/// cover future launches of an app that is not running yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ProcessSelectionMode {
    /// Every process uses the tunnel (default).
    #[default]
    All,
    /// Only the selected processes use the tunnel; the rest go
    /// direct. Empty selection = `All` (Android
    /// `includePackages()` returns null when empty).
    OnlySelected,
    /// Selected processes bypass the tunnel; the rest use it.
    /// Empty selection = `All`.
    ExceptSelected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProcessSelection {
    pub mode: ProcessSelectionMode,
    pub processes: Vec<String>,
}

impl ProcessSelection {
    /// Trimmed, deduplicated entries (see
    /// [`process_entries_duplicate`]: case-insensitive, and a
    /// bare name duplicates a path with the same basename —
    /// keeping both would double-match; two paths with the
    /// same basename in different folders stay distinct).
    /// Validation errors on any malformed entry instead of
    /// silently dropping it (a dropped entry would silently
    /// change routing).
    pub fn cleaned(&self) -> Result<Vec<String>, String> {
        let mut out: Vec<String> = Vec::new();
        for raw in &self.processes {
            let entry = validate_process_value(raw)?;
            if !out.iter().any(|n| process_entries_duplicate(n, &entry)) {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Effective mode: an empty selection is `All` in both
    /// directions (Android parity).
    pub fn effective_mode(&self) -> Result<ProcessSelectionMode, String> {
        if self.cleaned()?.is_empty() {
            Ok(ProcessSelectionMode::All)
        } else {
            Ok(self.mode)
        }
    }

    /// The selection as helper process rules (Xray/MASQUE path):
    /// OnlySelected -> Proxy per process, ExceptSelected ->
    /// Direct per process. Note the helper/WFP semantics differ
    /// from sing-box routing; see module docs.
    pub fn helper_rules(&self) -> Result<Vec<RoutingRule>, String> {
        let action = match self.effective_mode()? {
            ProcessSelectionMode::All => return Ok(Vec::new()),
            ProcessSelectionMode::OnlySelected => RouteAction::Proxy,
            ProcessSelectionMode::ExceptSelected => RouteAction::Direct,
        };
        Ok(self
            .cleaned()?
            .into_iter()
            .map(|value| RoutingRule {
                kind: RouteKind::Process,
                value,
                action,
            })
            .collect())
    }
}

/// A process basename: non-empty, no path separators, wildcards,
/// quotes or control characters, at most 255 chars.
pub fn validate_process_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 255
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '*' | '?' | '<' | '>' | '|' | '"'))
    {
        return Err(format!("invalid process name: {raw:?}"));
    }
    Ok(name.to_string())
}

/// True when the entry carries a directory part (full exe path
/// from the File Explorer picker) rather than a bare basename.
pub fn is_process_path(value: &str) -> bool {
    value.contains('\\') || value.contains('/')
}

/// Basename of a process entry (`C:\\Games\\game.exe` ->
/// `game.exe`; a bare name is its own basename).
pub fn process_basename(value: &str) -> &str {
    value.rsplit(['\\', '/']).next().unwrap_or(value)
}

/// One selection/rule entry: a bare basename or a full exe
/// path. Paths get the same junk rejection as names (wildcards,
/// quotes, control characters, empty/`.`/`..` basename) with a
/// length cap generous enough for long Windows paths; the
/// helper applies the identical cap (`MAX_PROCESS_LEN`).
pub fn validate_process_value(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if !is_process_path(value) {
        return validate_process_name(value);
    }
    let basename = process_basename(value);
    if value.len() > 1024
        || basename.is_empty()
        || basename == "."
        || basename == ".."
        || basename.len() > 255
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '*' | '?' | '<' | '>' | '|' | '"'))
    {
        return Err(format!("invalid process path: {raw:?}"));
    }
    Ok(value.to_string())
}

/// Duplicate test for selection entries, case-insensitive
/// (Windows paths/names are): identical entries duplicate, and
/// a bare name duplicates a path whose basename it equals
/// (the name already matches that exe wherever it lives). Two
/// paths with the same basename in different folders do NOT
/// duplicate — `process_path` / WFP app-id tell them apart.
pub fn process_entries_duplicate(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    match (is_process_path(a), is_process_path(b)) {
        (false, true) => a.eq_ignore_ascii_case(process_basename(b)),
        (true, false) => process_basename(a).eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// Options shared by both generators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GenOptions {
    pub mode: Mode,
    /// Local SOCKS5 port (tun2socks target in TUN mode).
    pub socks_port: u16,
    /// Local HTTP proxy port (proxy mode only).
    pub http_port: u16,
    /// Loopback stats/API port: Xray's dokodemo-door `api`
    /// inbound (StatsService) / sing-box's clash_api
    /// `external_controller`. Always loopback-bound with no
    /// secret, including under Share VPN; the caller picks a
    /// free port if the default is taken. Counters read from
    /// it are cumulative since core start.
    pub api_port: u16,
    /// Iranian destinations go direct (see module docs).
    pub iran_mode: bool,
    /// Ad blocker (Android `blockAds`): reject the curated
    /// ad-domain suffixes in [`crate::adblock`] before custom
    /// and Iran rules. Off = no rule emitted. MASQUE (usque)
    /// has no routing layer and ignores this.
    pub block_ads: bool,
    /// Ordered custom rules, evaluated above Iran mode.
    pub routing_rules: Vec<RoutingRule>,
    /// Share VPN SOCKS5 half (Android `shareLan`): widen the
    /// SOCKS inbound to all interfaces (default port 10808,
    /// no auth, as Android `ShareProxy`). In sing-box TUN mode
    /// this adds a LAN SOCKS inbound beside the TUN.
    pub share_lan: bool,
    /// Share VPN HTTP half (Android `shareHttp`): LAN-facing
    /// HTTP proxy inbound (default port 8080, no auth). In
    /// proxy mode this widens the existing HTTP inbound.
    /// Toggling either share flag only takes effect on the
    /// next core start; fully closing the app must reset both
    /// to off (app-side, Android `onTaskRemoved` semantics).
    pub share_http: bool,
    /// Per-profile TLS ClientHello fragmentation (Xray only,
    /// TCP TLS/REALITY only, default off; a stale value on any
    /// other shape is ignored, as on Android).
    pub tls_fragment: TlsFragmentMode,
    /// Remote resolver: empty = Android default (DoH via proxy
    /// for the V2Ray family, UDP 1.1.1.1 via the tunnel for
    /// WireGuard endpoints); an `https://` URL = DoH; anything
    /// else = plain DNS server address.
    pub dns: String,
    /// Per-process tunnel selection. sing-box emits it as
    /// `process_name`/`process_path` rules; Xray rejects it (use
    /// [`split_process_rules`] + helper WFP enforcement).
    pub process_selection: ProcessSelection,
}

impl Default for GenOptions {
    fn default() -> Self {
        GenOptions {
            mode: Mode::Tun,
            socks_port: 10808,
            http_port: 8080,
            api_port: DEFAULT_API_PORT,
            iran_mode: false,
            block_ads: false,
            routing_rules: Vec::new(),
            share_lan: false,
            share_http: false,
            tls_fragment: TlsFragmentMode::Off,
            dns: String::new(),
            process_selection: ProcessSelection::default(),
        }
    }
}

/// The endpoint the core will dial, for loop-prevention exclusion
/// (the helper must keep this destination out of the TUN).
/// MASQUE profiles may carry the active endpoint only in params /
/// raw JSON; that is resolved here.
pub fn server_endpoint(profile: &Profile) -> (String, u16) {
    if profile.protocol == Protocol::Masque && profile.server.trim().is_empty() {
        if let Ok(info) = masque_info(profile) {
            return (info.active_endpoint().to_string(), info.active_port());
        }
    }
    (profile.server.clone(), profile.port)
}

/// Split process policy out of `opts` for engines that cannot
/// see the originating process (Xray, usque): returns options
/// with process routing rules and the process selection removed
/// (safe for [`generate_xray`]/[`generate_usque`]) plus the
/// extracted rules in evaluation order — custom process rules
/// first (list order), then the selection rules — for the
/// helper's `StartTunnel.processRules`. For sing-box do NOT
/// split: its `process_name` rules are real routing and must
/// stay in the config (sending them to the helper as well would
/// double-enforce with weaker WFP semantics).
pub fn split_process_rules(opts: &GenOptions) -> Result<(GenOptions, Vec<RoutingRule>), String> {
    let mut stripped = opts.clone();
    let mut rules: Vec<RoutingRule> = Vec::new();
    stripped.routing_rules.retain(|rule| {
        if rule.kind == RouteKind::Process {
            rules.push(RoutingRule {
                kind: RouteKind::Process,
                value: validate_process_value(&rule.value)
                    .unwrap_or_else(|_| rule.value.trim().to_string()),
                action: rule.action,
            });
            false
        } else {
            true
        }
    });
    // Validate extracted names properly (retain closure cannot fail).
    for rule in &rules {
        validate_process_value(&rule.value)?;
    }
    rules.extend(opts.process_selection.helper_rules()?);
    stripped.process_selection = ProcessSelection::default();
    Ok((stripped, rules))
}

// ---------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------

/// Case-insensitive param lookup: the parser preserves share-link
/// key casing (`serviceName`, `headerType`), Android lower-cases
/// keys, so generators must accept both. Empty values count as
/// absent (Android treats `security=` as no security).
fn param<'a>(profile: &'a Profile, keys: &[&str]) -> Option<&'a str> {
    profile
        .params
        .iter()
        .find(|(k, v)| !v.trim().is_empty() && keys.iter().any(|want| k.eq_ignore_ascii_case(want)))
        .map(|(_, v)| v.trim())
}

fn credential<'a>(profile: &'a Profile, what: &str) -> Result<&'a str, String> {
    profile
        .credential
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| format!("{} profile has no {what}", proto_name(profile.protocol)))
}

fn check_server(profile: &Profile) -> Result<(), String> {
    if profile.server.trim().is_empty() || profile.port == 0 {
        return Err(format!(
            "{} profile has no valid server host:port",
            proto_name(profile.protocol)
        ));
    }
    Ok(())
}

fn proto_name(p: Protocol) -> &'static str {
    match p {
        Protocol::Vless => "VLESS",
        Protocol::Vmess => "VMess",
        Protocol::Trojan => "Trojan",
        Protocol::Shadowsocks => "Shadowsocks",
        Protocol::Hysteria2 => "Hysteria2",
        Protocol::Tuic => "TUIC",
        Protocol::WireGuard => "WireGuard",
        Protocol::AmneziaWg => "AmneziaWG",
        Protocol::Masque => "MASQUE",
    }
}

/// Strict boolean param: a malformed security-relevant flag is an
/// honest error, never a guess (Android `boolParam`).
fn bool_param(profile: &Profile, keys: &[&str]) -> Result<Option<bool>, String> {
    match param(profile, keys) {
        None => Ok(None),
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Some(true)),
            "0" | "false" | "no" | "off" => Ok(Some(false)),
            _ => Err(format!(
                "{} parameter '{}' is not a boolean",
                proto_name(profile.protocol),
                keys[0]
            )),
        },
    }
}

fn insecure_param(profile: &Profile) -> Result<bool, String> {
    Ok(bool_param(
        profile,
        &[
            "insecure",
            "allowinsecure",
            "allow_insecure",
            "allow-insecure",
            "skip-cert-verify",
            "skip_cert_verify",
            "skipcertverify",
        ],
    )? == Some(true))
}

fn split_csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Normalise a custom-routing domain value to a bare suffix.
fn domain_suffix(rule: &RoutingRule) -> Result<String, String> {
    let v = rule.value.trim();
    let v = v.strip_prefix("*.").unwrap_or(v);
    let v = v.strip_prefix('.').unwrap_or(v);
    if v.is_empty() || v.contains(char::is_whitespace) || v.contains('/') {
        return Err(format!("invalid routing domain: '{}'", rule.value));
    }
    Ok(v.to_ascii_lowercase())
}

/// Normalise a custom-routing IP value to CIDR form.
fn ip_cidr(rule: &RoutingRule) -> Result<String, String> {
    let v = rule.value.trim();
    if v.is_empty() || v.contains(char::is_whitespace) {
        return Err(format!("invalid routing IP: '{}'", rule.value));
    }
    if v.contains('/') {
        Ok(v.to_string())
    } else if v.contains(':') {
        Ok(format!("{v}/128"))
    } else {
        Ok(format!("{v}/32"))
    }
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Server domain needing a bootstrap DNS entry, if any.
fn server_domain(profile: &Profile) -> Option<&str> {
    let host = profile.server.trim();
    if host.is_empty() || is_ip_literal(host) {
        None
    } else {
        Some(host)
    }
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut map = Map::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    Value::Object(map)
}

// ---------------------------------------------------------------------
// Xray (VLESS / VMess / Trojan / Shadowsocks only)
// ---------------------------------------------------------------------

/// Generate a complete Xray config. Errors for every protocol
/// that is not Xray's — no sing-box fallback, by design.
pub fn generate_xray(profile: &Profile, opts: &GenOptions) -> Result<Value, String> {
    let outbound = match profile.protocol {
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks => {
            xray_outbound(profile, opts.tls_fragment)?
        }
        other => {
            return Err(format!(
                "{} does not run on the Xray engine (no sing-box fallback for the Xray family, and no Xray path for {})",
                proto_name(other),
                proto_name(other)
            ))
        }
    };
    if opts
        .routing_rules
        .iter()
        .any(|r| r.kind == RouteKind::Process)
        || opts.process_selection.effective_mode()? != ProcessSelectionMode::All
    {
        return Err(
            "process routing cannot be expressed in Xray (tun2socks loses the originating process); call split_process_rules and send the rules to the helper"
                .to_string(),
        );
    }

    // --- DNS -----------------------------------------------------
    let doh = if opts.dns.trim().is_empty() {
        DEFAULT_DOH_URL.to_string()
    } else {
        opts.dns.trim().to_string()
    };
    let mut dns_servers: Vec<Value> = vec![json!(doh)];
    for (index, rule) in opts.routing_rules.iter().enumerate() {
        if rule.kind != RouteKind::Domain || rule.action == RouteAction::Block {
            continue;
        }
        let domains = json!([format!("domain:{}", domain_suffix(rule)?)]);
        let entry = match rule.action {
            RouteAction::Direct => obj(vec![
                ("address", json!(BOOTSTRAP_DNS)),
                ("port", json!(53)),
                ("domains", domains),
                ("skipFallback", json!(true)),
                ("finalQuery", json!(true)),
                ("tag", json!(format!("dns-custom-{index}"))),
            ]),
            _ => obj(vec![
                ("address", json!(doh)),
                ("domains", domains),
                ("skipFallback", json!(true)),
                ("finalQuery", json!(true)),
                ("tag", json!(format!("dns-custom-{index}"))),
            ]),
        };
        dns_servers.push(entry);
    }
    if opts.iran_mode {
        dns_servers.push(obj(vec![
            ("address", json!(IRAN_DNS)),
            ("port", json!(53)),
            ("domains", json!(iran_data::iran_xray_domain_rules())),
            ("skipFallback", json!(true)),
            ("finalQuery", json!(true)),
            ("tag", json!("dns-iran")),
        ]));
    }
    if let Some(domain) = server_domain(profile) {
        dns_servers.push(obj(vec![
            ("address", json!(BOOTSTRAP_DNS)),
            ("port", json!(53)),
            ("domains", json!([format!("full:{domain}")])),
            ("skipFallback", json!(true)),
            ("tag", json!("dns-bootstrap")),
        ]));
    }
    let mut dns = obj(vec![
        ("tag", json!("dns-module")),
        ("servers", Value::Array(dns_servers)),
        ("queryStrategy", json!("UseIP")),
    ]);
    if doh == DEFAULT_DOH_URL {
        dns["hosts"] = json!({ "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"] });
    }

    // --- Inbounds -------------------------------------------------
    // Share VPN widens the existing inbounds to all interfaces
    // instead of adding duplicates on the same ports (Android
    // ShareProxy binds the wildcard address, no auth). The
    // SOCKS settings `ip` stays loopback: it is the UDP
    // associate reply address, not the bind address.
    let socks_listen = if opts.share_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut inbounds = vec![obj(vec![
        ("tag", json!("socks-in")),
        ("listen", json!(socks_listen)),
        ("port", json!(opts.socks_port)),
        ("protocol", json!("socks")),
        (
            "settings",
            json!({ "auth": "noauth", "udp": true, "ip": "127.0.0.1", "userLevel": 0 }),
        ),
        (
            "sniffing",
            json!({ "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false }),
        ),
    ])];
    if opts.mode == Mode::Proxy || opts.share_http {
        inbounds.push(obj(vec![
            ("tag", json!("http-in")),
            (
                "listen",
                json!(if opts.share_http { "0.0.0.0" } else { "127.0.0.1" }),
            ),
            ("port", json!(opts.http_port)),
            ("protocol", json!("http")),
            ("settings", json!({ "allowTransparent": false })),
            (
                "sniffing",
                json!({ "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false }),
            ),
        ]));
    }
    // Stats API inbound: loopback only, always (Share VPN must
    // never widen it — it has no auth). Appended last so the
    // SOCKS/HTTP inbound positions stay stable.
    inbounds.push(obj(vec![
        ("tag", json!("api")),
        ("listen", json!("127.0.0.1")),
        ("port", json!(opts.api_port)),
        ("protocol", json!("dokodemo-door")),
        ("settings", json!({ "address": "127.0.0.1" })),
    ]));

    // --- Routing ---------------------------------------------------
    let field = |pairs: Vec<(&str, Value)>| {
        let mut pairs = pairs;
        pairs.insert(0, ("type", json!("field")));
        obj(pairs)
    };
    let mut rules: Vec<Value> = Vec::new();
    // API traffic loops back into the core's StatsService;
    // first, so no user/Iran rule can capture it.
    rules.push(field(vec![
        ("inboundTag", json!(["api"])),
        ("outboundTag", json!("api")),
    ]));
    // The DNS module's own queries ride the proxy, except the
    // scoped direct/iran/bootstrap entries, whose tagged queries
    // must leave direct (Android rule order).
    rules.push(field(vec![
        ("inboundTag", json!(["dns-module"])),
        ("outboundTag", json!("proxy")),
    ]));
    if server_domain(profile).is_some() {
        rules.push(field(vec![
            ("inboundTag", json!(["dns-bootstrap"])),
            ("outboundTag", json!("direct")),
        ]));
    }
    for (index, rule) in opts.routing_rules.iter().enumerate() {
        if rule.kind != RouteKind::Domain || rule.action == RouteAction::Block {
            continue;
        }
        rules.push(field(vec![
            ("inboundTag", json!([format!("dns-custom-{index}")])),
            (
                "outboundTag",
                json!(if rule.action == RouteAction::Direct {
                    "direct"
                } else {
                    "proxy"
                }),
            ),
        ]));
    }
    if opts.iran_mode {
        rules.push(field(vec![
            ("inboundTag", json!(["dns-iran"])),
            ("outboundTag", json!("direct")),
        ]));
    }
    // App DNS arriving over SOCKS is captured into dns-out.
    rules.push(field(vec![
        ("inboundTag", json!(["socks-in"])),
        ("port", json!("53")),
        ("outboundTag", json!("dns-out")),
    ]));
    // Ad blocker (opt-in, default off): block known
    // ad-serving domains before custom/Iran rules (Android
    // placement). Off = no rule emitted, byte-identical
    // config. Content domains are never in adblock::DOMAINS.
    if opts.block_ads {
        rules.push(field(vec![
            ("domain", json!(adblock::xray_rules())),
            ("outboundTag", json!("block")),
        ]));
    }
    // Custom rules, list order, above the Iran preset.
    for rule in &opts.routing_rules {
        let outbound_tag = match rule.action {
            RouteAction::Direct => "direct",
            RouteAction::Proxy => "proxy",
            RouteAction::Block => "block",
        };
        match rule.kind {
            RouteKind::Domain => rules.push(field(vec![
                (
                    "domain",
                    json!([format!("domain:{}", domain_suffix(rule)?)]),
                ),
                ("outboundTag", json!(outbound_tag)),
            ])),
            RouteKind::Ip => rules.push(field(vec![
                ("ip", json!([ip_cidr(rule)?])),
                ("outboundTag", json!(outbound_tag)),
            ])),
            RouteKind::Process => unreachable!("rejected above"),
        }
    }
    if opts.iran_mode {
        // Domain first, then IP (cross-engine order): an
        // Iranian domain goes direct by name even when its IPs
        // are foreign-hosted; the inlined CIDR rule (Iranian +
        // private, both families) catches the rest.
        rules.push(field(vec![
            ("domain", json!(iran_data::iran_xray_domain_rules())),
            ("outboundTag", json!("direct")),
        ]));
        rules.push(field(vec![
            ("ip", json!(iran_data::iran_bypass_all())),
            ("outboundTag", json!("direct")),
        ]));
    }
    // QUIC reject, BELOW custom + Iran rules: these proxy
    // servers do not relay UDP, so proxy-bound UDP/443 fails
    // fast and clients fall back to TCP — but a custom-rule or
    // Iranian destination leaves direct, where QUIC works and
    // some domestic sites/CDNs are HTTP/3-first or only.
    // (Android's builders document exactly this placement;
    // their emitted order drifted above the preset, which
    // blackholed domestic QUIC. Windows follows the intent.)
    rules.push(field(vec![
        ("network", json!("udp")),
        ("port", json!("443")),
        ("outboundTag", json!("block")),
    ]));
    let domain_strategy =
        if opts.iran_mode || opts.routing_rules.iter().any(|r| r.kind == RouteKind::Ip) {
            "IPIfNonMatch"
        } else {
            "AsIs"
        };

    Ok(obj(vec![
        ("log", json!({ "logLevel": "warning" })),
        ("dns", dns),
        ("inbounds", Value::Array(inbounds)),
        (
            "outbounds",
            json!([
                outbound,
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "dns-out", "protocol": "dns" },
                { "tag": "block", "protocol": "blackhole" },
                { "tag": "api", "protocol": "loopback" }
            ]),
        ),
        (
            "routing",
            obj(vec![
                ("domainStrategy", json!(domain_strategy)),
                ("rules", Value::Array(rules)),
            ]),
        ),
        ("stats", json!({})),
        ("api", json!({ "tag": "api", "services": ["StatsService"] })),
        (
            "policy",
            json!({ "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            } }),
        ),
    ]))
}

fn xray_outbound(profile: &Profile, tls_fragment: TlsFragmentMode) -> Result<Value, String> {
    check_server(profile)?;
    let (protocol, settings) = match profile.protocol {
        Protocol::Vless => {
            let mut user = obj(vec![
                ("id", json!(credential(profile, "UUID")?)),
                (
                    "encryption",
                    json!(param(profile, &["encryption"]).unwrap_or("none")),
                ),
            ]);
            if let Some(flow) = param(profile, &["flow"]) {
                user["flow"] = json!(flow);
            }
            (
                "vless",
                json!({ "vnext": [{
                    "address": profile.server,
                    "port": profile.port,
                    "users": [user]
                }] }),
            )
        }
        Protocol::Vmess => {
            let alter_id: u32 = param(profile, &["aid"])
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let user = obj(vec![
                ("id", json!(credential(profile, "UUID")?)),
                ("alterId", json!(alter_id)),
                (
                    "security",
                    json!(param(profile, &["scy", "security"]).unwrap_or("auto")),
                ),
            ]);
            (
                "vmess",
                json!({ "vnext": [{
                    "address": profile.server,
                    "port": profile.port,
                    "users": [user]
                }] }),
            )
        }
        Protocol::Trojan => (
            "trojan",
            json!({ "servers": [{
                "address": profile.server,
                "port": profile.port,
                "password": credential(profile, "password")?
            }] }),
        ),
        Protocol::Shadowsocks => {
            if param(profile, &["plugin"]).is_some() {
                return Err(
                    "Shadowsocks plugins are not supported by the Xray generator".to_string(),
                );
            }
            let method = param(profile, &["method"])
                .ok_or_else(|| "Shadowsocks profile has no cipher method".to_string())?;
            (
                "shadowsocks",
                json!({ "servers": [{
                    "address": profile.server,
                    "port": profile.port,
                    "method": method,
                    "password": credential(profile, "password")?
                }] }),
            )
        }
        _ => unreachable!("generate_xray filters protocols"),
    };
    let mut outbound = obj(vec![
        ("tag", json!("proxy")),
        ("protocol", json!(protocol)),
        ("settings", settings),
    ]);
    if profile.protocol != Protocol::Shadowsocks {
        if let Some(stream) = xray_stream_settings(profile, tls_fragment)? {
            outbound["streamSettings"] = stream;
        }
    }
    Ok(outbound)
}

/// Effective transport params: VMess carries `net`/`tls`/`type`
/// (header type) instead of `type`/`security`/`headerType`.
fn effective_params(profile: &Profile) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = profile
        .params
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();
    let set = |out: &mut Vec<(String, String)>, key: &str, value: String| {
        out.retain(|(k, _)| k != key);
        out.push((key.to_string(), value));
    };
    match profile.protocol {
        Protocol::Vmess => {
            let get = |out: &Vec<(String, String)>, key: &str| {
                out.iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            };
            let net = {
                let n = get(&out, "net");
                if n.trim().is_empty() {
                    "tcp".to_string()
                } else {
                    n.trim().to_ascii_lowercase()
                }
            };
            let header_type = get(&out, "type");
            let host = get(&out, "host");
            let path = get(&out, "path");
            let tls = get(&out, "tls");
            let sni = get(&out, "sni");
            set(&mut out, "type", net.clone());
            set(&mut out, "headertype", header_type);
            if net == "grpc" {
                set(&mut out, "servicename", path);
            }
            set(
                &mut out,
                "security",
                if tls.eq_ignore_ascii_case("tls") {
                    "tls".to_string()
                } else {
                    "none".to_string()
                },
            );
            if sni.trim().is_empty() && !host.trim().is_empty() {
                set(&mut out, "sni", host);
            }
        }
        Protocol::Trojan => {
            // Trojan defaults to TLS when security is absent/empty.
            let has_security = out
                .iter()
                .any(|(k, v)| k == "security" && !v.trim().is_empty());
            if !has_security {
                set(&mut out, "security", "tls".to_string());
            }
        }
        _ => {}
    }
    out
}

fn eparam<'a>(params: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, v)| !v.trim().is_empty() && keys.contains(&k.as_str()))
        .map(|(_, v)| v.trim())
}

fn xray_stream_settings(
    profile: &Profile,
    tls_fragment: TlsFragmentMode,
) -> Result<Option<Value>, String> {
    let params = effective_params(profile);
    let p = |keys: &[&str]| eparam(&params, keys);
    let transport = p(&["type", "net"]).unwrap_or("tcp").to_ascii_lowercase();
    let security = p(&["security"]).unwrap_or("none").to_ascii_lowercase();
    let header_type = p(&["headertype"]).unwrap_or("").to_ascii_lowercase();
    let mut ss = Map::new();
    let mut any = false;

    match transport.as_str() {
        "tcp" | "raw" => {
            ss.insert("network".into(), json!("tcp"));
            if !header_type.is_empty() && header_type != "none" {
                if header_type != "http" {
                    return Err(format!(
                        "TCP header type '{header_type}' is not supported by Xray (only 'http')"
                    ));
                }
                let paths = split_csv(p(&["path"]).unwrap_or("/"));
                let hosts = split_csv(p(&["host"]).unwrap_or(""));
                let mut headers = Map::new();
                if !hosts.is_empty() {
                    headers.insert("Host".into(), json!(hosts));
                }
                headers.insert(
                    "User-Agent".into(),
                    json!([p(&["ua", "user-agent"]).unwrap_or(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
                    )]),
                );
                headers.insert("Accept-Encoding".into(), json!(["gzip, deflate"]));
                headers.insert("Connection".into(), json!(["keep-alive"]));
                ss.insert(
                    "tcpSettings".into(),
                    json!({ "header": {
                        "type": "http",
                        "request": {
                            "version": "1.1",
                            "method": "GET",
                            "path": if paths.is_empty() { vec!["/".to_string()] } else { paths },
                            "headers": Value::Object(headers)
                        }
                    } }),
                );
                any = true;
            }
        }
        "ws" | "websocket" => {
            ss.insert("network".into(), json!("ws"));
            let mut ws = obj(vec![("path", json!(p(&["path"]).unwrap_or("/")))]);
            if let Some(host) = p(&["host"]) {
                ws["host"] = json!(host);
            }
            ss.insert("wsSettings".into(), ws);
            any = true;
        }
        "grpc" => {
            ss.insert("network".into(), json!("grpc"));
            let mut grpc = obj(vec![(
                "serviceName",
                json!(p(&["servicename"]).unwrap_or("")),
            )]);
            if let Some(authority) = p(&["host"]) {
                grpc["authority"] = json!(authority);
            }
            if p(&["mode"]).is_some_and(|m| m.eq_ignore_ascii_case("multi")) {
                grpc["multiMode"] = json!(true);
            }
            ss.insert("grpcSettings".into(), grpc);
            any = true;
        }
        "httpupgrade" => {
            ss.insert("network".into(), json!("httpupgrade"));
            let mut hu = obj(vec![("path", json!(p(&["path"]).unwrap_or("/")))]);
            if let Some(host) = p(&["host"]) {
                hu["host"] = json!(host);
            }
            ss.insert("httpupgradeSettings".into(), hu);
            any = true;
        }
        "xhttp" | "splithttp" => {
            ss.insert("network".into(), json!("xhttp"));
            let mut x = obj(vec![("path", json!(p(&["path"]).unwrap_or("/")))]);
            let host = p(&["host"]).unwrap_or(profile.server.trim());
            if !host.is_empty() {
                x["host"] = json!(host);
            }
            if let Some(mode) = p(&["mode"]) {
                x["mode"] = json!(mode);
            }
            if let Some(extra) = p(&["extra"]) {
                let parsed: Value = serde_json::from_str(extra)
                    .map_err(|e| format!("XHTTP 'extra' is not valid JSON: {e}"))?;
                x["extra"] = parsed;
            }
            ss.insert("xhttpSettings".into(), x);
            any = true;
        }
        "kcp" | "mkcp" => {
            ss.insert("network".into(), json!("kcp"));
            let mut kcp = obj(vec![(
                "header",
                json!({ "type": if header_type.is_empty() { "none" } else { &header_type } }),
            )]);
            if let Some(seed) = p(&["seed"]) {
                kcp["seed"] = json!(seed);
            }
            ss.insert("kcpSettings".into(), kcp);
            any = true;
        }
        "http" | "h2" => {
            return Err(
                "the HTTP (h2) transport was removed from Xray-core and cannot run on the Xray-only path"
                    .to_string(),
            )
        }
        "quic" => {
            return Err(
                "the QUIC transport was removed from Xray-core and cannot run on the Xray-only path"
                    .to_string(),
            )
        }
        other => return Err(format!("transport '{other}' is not supported by Xray")),
    }

    if security == "reality"
        && !matches!(
            transport.as_str(),
            "tcp" | "raw" | "xhttp" | "splithttp" | "grpc"
        )
    {
        // Proven by the real core's config test: "REALITY only
        // supports RAW, XHTTP and gRPC for now."
        return Err(format!(
            "REALITY does not support the '{transport}' transport (only tcp/raw, xhttp, grpc)"
        ));
    }
    match security.as_str() {
        "none" => {}
        "tls" => {
            ss.insert("security".into(), json!("tls"));
            let mut tls = Map::new();
            if let Some(sni) = p(&["sni", "peer"]) {
                tls.insert("serverName".into(), json!(sni));
            } else if server_domain(profile).is_some() {
                tls.insert("serverName".into(), json!(profile.server.trim()));
            }
            if insecure_param(profile)? {
                tls.insert("allowInsecure".into(), json!(true));
            }
            if let Some(alpn) = p(&["alpn"]) {
                tls.insert("alpn".into(), json!(split_csv(alpn)));
            }
            if let Some(fp) = p(&["fp", "fingerprint"]) {
                tls.insert("fingerprint".into(), json!(fp));
            }
            if let Some(ech) = p(&["ech"]) {
                tls.insert("echConfigList".into(), json!(ech));
            }
            ss.insert("tlsSettings".into(), Value::Object(tls));
            any = true;
        }
        "reality" => {
            ss.insert("security".into(), json!("reality"));
            let pbk = p(&["pbk"])
                .ok_or_else(|| "Reality security requires a public key (pbk)".to_string())?;
            let mut reality = Map::new();
            if let Some(sni) = p(&["sni", "peer"]) {
                reality.insert("serverName".into(), json!(sni));
            }
            reality.insert(
                "fingerprint".into(),
                json!(p(&["fp", "fingerprint"]).unwrap_or("chrome")),
            );
            reality.insert("publicKey".into(), json!(pbk));
            reality.insert("shortId".into(), json!(p(&["sid"]).unwrap_or("")));
            if let Some(spx) = p(&["spx"]) {
                reality.insert("spiderX".into(), json!(spx));
            }
            if let Some(pqv) = p(&["pqv"]) {
                reality.insert("mldsa65Verify".into(), json!(pqv));
            }
            ss.insert("realitySettings".into(), Value::Object(reality));
            any = true;
        }
        other => return Err(format!("unsupported security type: '{other}'")),
    }

    // TLS fragmentation (Android `TlsFragment` presets): the
    // finalmask TCP fragment mask splits only the TLS
    // ClientHello. Applied only where an outer TCP
    // TLS/REALITY handshake exists; a stale stored setting on
    // any other shape is ignored rather than breaking the
    // profile. Off (the default) emits nothing.
    let preset = match tls_fragment {
        TlsFragmentMode::Off => None,
        TlsFragmentMode::Mild => Some((vec!["40-80"], vec!["5-10"], "12-16")),
        TlsFragmentMode::Strong => Some((vec!["3-8", "8-16", "16-32"], vec!["8-15"], "24-32")),
    };
    if let Some((lengths, delays, max_split)) = preset {
        if (security == "tls" || security == "reality")
            && matches!(
                transport.as_str(),
                "tcp" | "raw" | "ws" | "websocket" | "grpc" | "httpupgrade" | "xhttp" | "splithttp"
            )
        {
            ss.insert(
                "finalmask".into(),
                json!({ "tcp": [{
                    "type": "fragment",
                    "settings": {
                        "packets": "tlshello",
                        "lengths": lengths,
                        "delays": delays,
                        "maxSplit": max_split
                    }
                }] }),
            );
            any = true;
        }
    }

    Ok(if any { Some(Value::Object(ss)) } else { None })
}

// ---------------------------------------------------------------------
// sing-box-lx (Hysteria2 / TUIC / WireGuard / AmneziaWG)
// ---------------------------------------------------------------------

/// Generate a complete sing-box config. Errors for the Xray
/// family (Xray-only, no sing-box fallback) and for MASQUE
/// (usque path, see module docs).
pub fn generate_singbox(profile: &Profile, opts: &GenOptions) -> Result<Value, String> {
    enum ProxyPart {
        Outbound(Value),
        Endpoint(Value),
    }
    let proxy = match profile.protocol {
        Protocol::Hysteria2 => ProxyPart::Outbound(hysteria2_outbound(profile)?),
        Protocol::Tuic => ProxyPart::Outbound(tuic_outbound(profile)?),
        Protocol::WireGuard | Protocol::AmneziaWg => {
            ProxyPart::Endpoint(wireguard_endpoint(profile)?)
        }
        Protocol::Masque => {
            return Err(
                "MASQUE runs on the usque engine (generate_usque); no sing-box-lx masque endpoint shape is verified yet"
                    .to_string(),
            )
        }
        other => {
            return Err(format!(
                "{} is Xray-only; there is no sing-box fallback",
                proto_name(other)
            ))
        }
    };
    let is_outbound = matches!(proxy, ProxyPart::Outbound(_));

    // --- DNS -----------------------------------------------------
    // Remote transport is family-dependent on Android: DoH
    // through the proxy for the V2Ray family, UDP through the
    // tunnel for WireGuard endpoints.
    let remote = singbox_remote_dns(opts, is_outbound);
    let mut dns_servers = vec![remote, json!({ "type": "local", "tag": "local" })];
    if is_outbound {
        dns_servers.push(json!({ "type": "udp", "tag": "bootstrap", "server": BOOTSTRAP_DNS }));
    }
    if opts.iran_mode {
        // No detour: rides the default dialer, which the
        // helper binds to the physical interface at spawn
        // (`route.default_interface`, see helper `core_bind`;
        // a literal detour to the option-less direct outbound
        // is fatal in the lx core). Unbound, this query would
        // re-enter the TUN by destination route and loop.
        dns_servers.push(json!({ "type": "udp", "tag": "iran", "server": IRAN_DNS }));
    }
    let has_custom_direct_domain = opts
        .routing_rules
        .iter()
        .any(|r| r.kind == RouteKind::Domain && r.action == RouteAction::Direct);
    if has_custom_direct_domain {
        dns_servers.push(json!({ "type": "udp", "tag": "custom-direct", "server": BOOTSTRAP_DNS }));
    }
    let mut dns_rules: Vec<Value> = Vec::new();
    for rule in &opts.routing_rules {
        if rule.kind != RouteKind::Domain {
            continue;
        }
        let suffix = json!([domain_suffix(rule)?]);
        dns_rules.push(match rule.action {
            RouteAction::Direct => json!({
                "domain_suffix": suffix, "action": "route", "server": "custom-direct"
            }),
            RouteAction::Proxy => json!({
                "domain_suffix": suffix, "action": "route", "server": "remote"
            }),
            RouteAction::Block => json!({
                "domain_suffix": suffix, "action": "reject"
            }),
        });
    }
    if opts.iran_mode {
        dns_rules.push(json!({
            "domain_suffix": iran_data::iran_domain_suffixes(),
            "action": "route", "server": "iran"
        }));
    }
    let mut dns = obj(vec![
        ("servers", Value::Array(dns_servers)),
        ("final", json!("remote")),
        ("strategy", json!("prefer_ipv4")),
    ]);
    if !dns_rules.is_empty() {
        dns["rules"] = Value::Array(dns_rules);
    }

    // --- Inbounds -------------------------------------------------
    // Share VPN: LAN-facing SOCKS5/HTTP inbounds, wildcard
    // bind, no auth (Android ShareProxy ports/auth). In TUN
    // mode they sit beside the TUN inbound; in proxy mode the
    // existing loopback inbounds are widened instead of
    // duplicated on the same ports. Route sniff/DNS-hijack
    // rules below apply to share traffic exactly as to TUN
    // traffic, so shared clients get the same Iran/custom
    // routing policy.
    let mut inbound_list: Vec<Value> = Vec::new();
    if opts.mode == Mode::Tun {
        inbound_list.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "Cyber6",
            "address": ["172.19.0.1/28", "fdfe:dcba:9876::1/126"],
            "mtu": 9000,
            "auto_route": false,
            "strict_route": false,
            "stack": "mixed"
        }));
        if opts.share_lan {
            inbound_list.push(json!({
                "type": "socks", "tag": "share-socks-in",
                "listen": "0.0.0.0", "listen_port": opts.socks_port
            }));
        }
        if opts.share_http {
            inbound_list.push(json!({
                "type": "http", "tag": "share-http-in",
                "listen": "0.0.0.0", "listen_port": opts.http_port
            }));
        }
    } else {
        inbound_list.push(json!({
            "type": "socks", "tag": "socks-in",
            "listen": if opts.share_lan { "0.0.0.0" } else { "127.0.0.1" },
            "listen_port": opts.socks_port
        }));
        inbound_list.push(json!({
            "type": "http", "tag": "http-in",
            "listen": if opts.share_http { "0.0.0.0" } else { "127.0.0.1" },
            "listen_port": opts.http_port
        }));
    }
    let inbounds = Value::Array(inbound_list);

    // --- Route -----------------------------------------------------
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];
    // Per-process selection (Android per-app parity). ExceptSelected
    // processes never enter the tunnel on Android, so their direct
    // rule sits ABOVE custom/Iran rules. OnlySelected processes do
    // enter it, so custom/Iran policy still applies to them first;
    // their proxy rule sits below those and `final` flips to direct
    // so every non-selected process leaves physically. (DNS is
    // still hijacked for all processes; sing-box DNS rules cannot
    // match process_name in this shape.)
    let selection_mode = opts.process_selection.effective_mode()?;
    let selection = opts.process_selection.cleaned()?;
    // Names match by basename anywhere; picked exe paths match
    // that exact file (`process_path`). Both shapes get their
    // own rule at the same position.
    let selection_rules = |outbound: &str| -> Vec<Value> {
        let (paths, names): (Vec<&String>, Vec<&String>) =
            selection.iter().partition(|e| is_process_path(e));
        let mut rules = Vec::new();
        if !names.is_empty() {
            rules.push(json!({ "process_name": names, "outbound": outbound }));
        }
        if !paths.is_empty() {
            rules.push(json!({ "process_path": paths, "outbound": outbound }));
        }
        rules
    };
    if selection_mode == ProcessSelectionMode::ExceptSelected {
        route_rules.extend(selection_rules("direct"));
    }
    // Ad blocker (opt-in, default off): reject known
    // ad-serving domains before custom/Iran rules (Android
    // placement). Below ExceptSelected so excepted processes
    // (direct, outside the tunnel) are untouched, exactly as
    // Android per-app exclusion; under OnlySelected the rule
    // is scoped to the selected processes (one rule per entry
    // shape — process_name + process_path would AND), so
    // non-selected processes keep their direct final. Off =
    // no rule emitted, byte-identical config.
    if opts.block_ads {
        if selection_mode == ProcessSelectionMode::OnlySelected {
            let (paths, names): (Vec<&String>, Vec<&String>) =
                selection.iter().partition(|e| is_process_path(e));
            if !names.is_empty() {
                route_rules.push(json!({
                    "domain_suffix": adblock::DOMAINS,
                    "process_name": names,
                    "action": "reject"
                }));
            }
            if !paths.is_empty() {
                route_rules.push(json!({
                    "domain_suffix": adblock::DOMAINS,
                    "process_path": paths,
                    "action": "reject"
                }));
            }
        } else {
            route_rules.push(json!({
                "domain_suffix": adblock::DOMAINS,
                "action": "reject"
            }));
        }
    }
    for rule in &opts.routing_rules {
        let mut r = match rule.kind {
            RouteKind::Domain => json!({ "domain_suffix": [domain_suffix(rule)?] }),
            RouteKind::Ip => json!({ "ip_cidr": [ip_cidr(rule)?] }),
            RouteKind::Process => {
                let value = validate_process_value(&rule.value)?;
                if is_process_path(&value) {
                    json!({ "process_path": [value] })
                } else {
                    json!({ "process_name": [value] })
                }
            }
        };
        match rule.action {
            RouteAction::Direct => r["outbound"] = json!("direct"),
            RouteAction::Proxy => r["outbound"] = json!("proxy"),
            RouteAction::Block => r["action"] = json!("reject"),
        }
        route_rules.push(r);
    }
    if opts.iran_mode {
        // Inlined bypass data (Android v1.2.1): domain rule
        // first, then private, then the Iranian CIDRs — the
        // cross-engine order, no rule-set files or downloads.
        route_rules.push(json!({
            "domain_suffix": iran_data::iran_domain_suffixes(),
            "outbound": "direct"
        }));
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
        route_rules.push(json!({
            "ip_cidr": iran_data::iran_cidrs_all(),
            "outbound": "direct"
        }));
    }
    // QUIC reject for the V2Ray-family outbounds only
    // (Hysteria2/TUIC here): their servers do not relay the
    // tunnel's UDP, so proxy-bound UDP/443 fails fast and
    // clients fall back to TCP. Placement is below
    // ExceptSelected/custom/Iran, so direct-bound QUIC —
    // domestic sites above all — still leaves direct, and
    // WireGuard/AmneziaWG endpoints get no reject at all (a
    // WG tunnel is UDP-native and carries QUIC fine). Under
    // OnlySelected the reject is scoped to the selected
    // processes: everyone else's final is direct, and their
    // QUIC must not be rejected on its way out physically.
    // (Android's builder documents this placement/scope; its
    // emitted order drifted to the top for every family.)
    if is_outbound {
        // One reject rule per entry shape: a rule carrying both
        // process_name and process_path would AND them.
        let mut quic_rules = vec![json!({ "network": "udp", "port": 443, "action": "reject" })];
        if selection_mode == ProcessSelectionMode::OnlySelected {
            let (paths, names): (Vec<&String>, Vec<&String>) =
                selection.iter().partition(|e| is_process_path(e));
            quic_rules.clear();
            if !names.is_empty() {
                quic_rules.push(json!({
                    "network": "udp", "port": 443, "action": "reject",
                    "process_name": names
                }));
            }
            if !paths.is_empty() {
                quic_rules.push(json!({
                    "network": "udp", "port": 443, "action": "reject",
                    "process_path": paths
                }));
            }
        }
        route_rules.extend(quic_rules);
    }
    if selection_mode == ProcessSelectionMode::OnlySelected {
        route_rules.extend(selection_rules("proxy"));
    }
    let route = obj(vec![
        ("rules", Value::Array(route_rules)),
        (
            "final",
            json!(if selection_mode == ProcessSelectionMode::OnlySelected {
                "direct"
            } else {
                "proxy"
            }),
        ),
        ("auto_detect_interface", json!(true)),
        ("default_domain_resolver", json!({ "server": "local" })),
    ]);

    let mut root = obj(vec![
        ("log", json!({ "level": "info", "timestamp": true })),
        ("dns", dns),
        ("inbounds", inbounds),
        ("route", route),
        // Traffic counters via the clash API, loopback only
        // with no secret (Share VPN must never widen it).
        (
            "experimental",
            json!({ "clash_api": {
                "external_controller": format!("127.0.0.1:{}", opts.api_port)
            } }),
        ),
    ]);
    match proxy {
        ProxyPart::Outbound(mut outbound) => {
            // Resolve the proxy server via bootstrap, never via
            // the platform resolver that can loop into the TUN.
            outbound["domain_resolver"] = json!({ "server": "bootstrap" });
            root["outbounds"] = json!([outbound, { "type": "direct", "tag": "direct" }]);
        }
        ProxyPart::Endpoint(endpoint) => {
            root["endpoints"] = json!([endpoint]);
            root["outbounds"] = json!([{ "type": "direct", "tag": "direct" }]);
        }
    }
    Ok(root)
}

fn singbox_remote_dns(opts: &GenOptions, is_outbound: bool) -> Value {
    let dns = opts.dns.trim();
    if dns.is_empty() {
        return if is_outbound {
            json!({
                "type": "https", "tag": "remote",
                "server": "cloudflare-dns.com", "detour": "proxy",
                "domain_resolver": { "server": "bootstrap" }
            })
        } else {
            json!({ "type": "udp", "tag": "remote", "server": "1.1.1.1", "detour": "proxy" })
        };
    }
    if let Some(rest) = dns.strip_prefix("https://") {
        let (host, path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (rest, "/dns-query".to_string()),
        };
        let mut server = json!({
            "type": "https", "tag": "remote",
            "server": host, "path": path, "detour": "proxy"
        });
        if is_outbound {
            server["domain_resolver"] = json!({ "server": "bootstrap" });
        }
        server
    } else {
        json!({ "type": "udp", "tag": "remote", "server": dns, "detour": "proxy" })
    }
}

/// TLS block for the QUIC protocols: TLS is mandatory in the
/// core, pinning/ECH error honestly (Android `quicTls`).
fn quic_tls(profile: &Profile) -> Result<Value, String> {
    let name = proto_name(profile.protocol);
    match param(profile, &["security"]).map(|s| s.to_ascii_lowercase()) {
        None => {}
        Some(s) if s == "tls" => {}
        Some(s) if s == "none" => {
            return Err(format!("{name} requires TLS — security=none cannot run"))
        }
        Some(s) => return Err(format!("{name} security '{s}' is not supported")),
    }
    if param(profile, &["pinsha256", "pcs", "certpin", "pin"]).is_some() {
        return Err(format!(
            "{name} certificate pinning (pinSHA256) is not supported by the sing-box core"
        ));
    }
    if param(profile, &["ech", "echconfig", "ech_config", "ech-config"]).is_some() {
        return Err(format!(
            "{name} ECH is not supported by the sing-box core over QUIC"
        ));
    }
    let mut tls = obj(vec![("enabled", json!(true))]);
    if bool_param(profile, &["disable_sni", "disable-sni", "disablesni"])? == Some(true) {
        tls["disable_sni"] = json!(true);
    } else {
        let sni = param(profile, &["sni", "peer"]).or_else(|| server_domain(profile));
        if let Some(sni) = sni {
            tls["server_name"] = json!(sni);
        }
    }
    if insecure_param(profile)? {
        tls["insecure"] = json!(true);
    }
    if let Some(alpn) = param(profile, &["alpn"]) {
        let values = split_csv(alpn);
        if values.is_empty() || values.iter().any(|v| v.contains(char::is_whitespace)) {
            return Err(format!("{name} ALPN is malformed"));
        }
        tls["alpn"] = json!(values);
    }
    Ok(tls)
}

fn network_list(profile: &Profile) -> Result<Option<Value>, String> {
    match param(profile, &["network"]) {
        None => Ok(None),
        Some(raw) => {
            let mut values: Vec<String> = Vec::new();
            for v in split_csv(&raw.to_ascii_lowercase()) {
                if v != "tcp" && v != "udp" {
                    return Err(format!(
                        "{} network '{raw}' is not supported (expected tcp and/or udp)",
                        proto_name(profile.protocol)
                    ));
                }
                if !values.contains(&v) {
                    values.push(v);
                }
            }
            if values.is_empty() {
                return Err(format!(
                    "{} network '{raw}' is not supported (expected tcp and/or udp)",
                    proto_name(profile.protocol)
                ));
            }
            Ok(Some(json!(values)))
        }
    }
}

/// Port-hopping spec ("443", "20000-30000", comma lists) to
/// sing-box `server_ports` entries ("20000:30000").
fn port_spec_entries(spec: &str, profile: &Profile) -> Result<Vec<String>, String> {
    let name = proto_name(profile.protocol);
    let mut entries: Vec<String> = Vec::new();
    for token in spec.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(format!("{name} port spec '{spec}' is malformed"));
        }
        let parts: Vec<&str> = token.split(['-', ':']).map(str::trim).collect();
        let entry = match parts.as_slice() {
            [single] => valid_port(single, spec, profile)?.to_string(),
            [lo, hi] => {
                let (lo, hi) = (
                    valid_port(lo, spec, profile)?,
                    valid_port(hi, spec, profile)?,
                );
                if hi < lo {
                    return Err(format!("{name} port range '{token}' is reversed"));
                }
                format!("{lo}:{hi}")
            }
            _ => return Err(format!("{name} port spec '{spec}' is malformed")),
        };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn valid_port(text: &str, spec: &str, profile: &Profile) -> Result<u16, String> {
    let name = proto_name(profile.protocol);
    let port: u32 = text
        .parse()
        .map_err(|_| format!("{name} port spec '{spec}' is malformed"))?;
    if !(1..=65535).contains(&port) {
        return Err(format!("{name} port {port} is out of range"));
    }
    Ok(port as u16)
}

fn bandwidth_mbps(value: &str, label: &str, profile: &Profile) -> Result<u32, String> {
    let name = proto_name(profile.protocol);
    let v = value.trim().to_ascii_lowercase().replace(' ', "");
    let (number, factor) = if let Some(n) = v.strip_suffix("gbps") {
        (n, 1000.0)
    } else if let Some(n) = v.strip_suffix("mbps") {
        (n, 1.0)
    } else if let Some(n) = v.strip_suffix("kbps") {
        (n, 0.001)
    } else {
        (v.as_str(), 1.0)
    };
    let mbps: f64 = number
        .parse::<f64>()
        .map(|n| n * factor)
        .map_err(|_| format!("{name} {label} bandwidth '{value}' is not a number"))?;
    let rounded = mbps.round();
    if !(1.0..=100_000.0).contains(&rounded) {
        return Err(format!(
            "{name} {label} bandwidth '{value}' is out of range"
        ));
    }
    Ok(rounded as u32)
}

/// Seconds-or-duration value to a sing-box duration string.
fn duration_text(value: &str, label: &str, profile: &Profile) -> Result<String, String> {
    let name = proto_name(profile.protocol);
    let v = value.trim().to_ascii_lowercase().replace(' ', "");
    let (number, unit) = if let Some(n) = v.strip_suffix("ms") {
        (n, "ms")
    } else if let Some(n) = v.strip_suffix('s') {
        (n, "s")
    } else if let Some(n) = v.strip_suffix('m') {
        (n, "m")
    } else {
        (v.as_str(), "s")
    };
    let n: f64 = number
        .parse()
        .map_err(|_| format!("{name} {label} '{value}' is not a duration"))?;
    if n <= 0.0 {
        return Err(format!("{name} {label} must be positive"));
    }
    let whole = if n.fract() == 0.0 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    };
    Ok(format!("{whole}{unit}"))
}

fn hysteria2_outbound(profile: &Profile) -> Result<Value, String> {
    check_server(profile)?;
    let password = credential(profile, "password")?;
    let mut out = obj(vec![
        ("type", json!("hysteria2")),
        ("tag", json!("proxy")),
        ("server", json!(profile.server.trim())),
    ]);
    // Port hopping via mport/ports params (the parser stores a
    // single authority port in profile.port).
    let mut entries: Vec<String> = Vec::new();
    if let Some(spec) = param(profile, &["mport", "ports", "server_ports", "serverports"]) {
        entries.extend(port_spec_entries(spec, profile)?);
    }
    if entries.is_empty() {
        out["server_port"] = json!(profile.port);
    } else if entries.len() == 1 && !entries[0].contains(':') {
        out["server_port"] = json!(entries[0].parse::<u16>().unwrap_or(profile.port));
    } else {
        let ports: Vec<String> = entries
            .iter()
            .map(|e| {
                if e.contains(':') {
                    e.clone()
                } else {
                    format!("{e}:{e}")
                }
            })
            .collect();
        out["server_ports"] = json!(ports);
    }
    if let Some(hop) = param(
        profile,
        &[
            "hop-interval",
            "hop_interval",
            "hopinterval",
            "mporthopint",
            "hop-int",
            "hop_int",
        ],
    ) {
        let range: Vec<&str> = hop
            .split('-')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        match range.as_slice() {
            [single] => {
                out["hop_interval"] = json!(duration_text(single, "hop interval", profile)?)
            }
            [lo, hi] => {
                out["hop_interval"] = json!(duration_text(lo, "hop interval", profile)?);
                out["hop_interval_max"] = json!(duration_text(hi, "hop interval max", profile)?);
            }
            _ => return Err(format!("Hysteria2 hop interval '{hop}' is malformed")),
        }
    }
    if let Some(up) = param(profile, &["up", "upmbps", "up_mbps", "up-mbps"]) {
        out["up_mbps"] = json!(bandwidth_mbps(up, "up", profile)?);
    }
    if let Some(down) = param(profile, &["down", "downmbps", "down_mbps", "down-mbps"]) {
        out["down_mbps"] = json!(bandwidth_mbps(down, "down", profile)?);
    }
    let obfs_type = param(profile, &["obfs"]).map(|s| s.to_ascii_lowercase());
    let obfs_password = param(profile, &["obfs-password", "obfs_password", "obfspassword"]);
    match (obfs_type.as_deref(), obfs_password) {
        (None, None) | (Some("none"), None) => {}
        (Some("none"), Some(_)) => {
            return Err("Hysteria2 obfs=none conflicts with an obfs password".to_string())
        }
        (kind, password) => {
            let kind = kind.unwrap_or("salamander");
            if kind != "salamander" && kind != "gecko" {
                return Err(format!("Hysteria2 obfs type '{kind}' is not supported"));
            }
            let password = password
                .filter(|p| !p.is_empty())
                .ok_or_else(|| format!("Hysteria2 obfs '{kind}' requires an obfs password"))?;
            let mut obfs = obj(vec![("type", json!(kind)), ("password", json!(password))]);
            if kind == "gecko" {
                let parse_size = |keys: &[&str], label: &str| -> Result<Option<u32>, String> {
                    match param(profile, keys) {
                        None => Ok(None),
                        Some(v) => v
                            .parse::<u32>()
                            .ok()
                            .filter(|n| *n > 0)
                            .map(Some)
                            .ok_or_else(|| {
                                format!("Hysteria2 gecko {label} packet size '{v}' is invalid")
                            }),
                    }
                };
                let min = parse_size(
                    &[
                        "gecko_min_packet_size",
                        "gecko-min-packet-size",
                        "min_packet_size",
                        "min-packet-size",
                    ],
                    "min",
                )?;
                let max = parse_size(
                    &[
                        "gecko_max_packet_size",
                        "gecko-max-packet-size",
                        "max_packet_size",
                        "max-packet-size",
                    ],
                    "max",
                )?;
                if let (Some(min), Some(max)) = (min, max) {
                    if max < min {
                        return Err("Hysteria2 gecko packet size range is reversed".to_string());
                    }
                }
                if let Some(min) = min {
                    obfs["min_packet_size"] = json!(min);
                }
                if let Some(max) = max {
                    obfs["max_packet_size"] = json!(max);
                }
            }
            out["obfs"] = obfs;
        }
    }
    out["password"] = json!(password);
    if let Some(network) = network_list(profile)? {
        out["network"] = network;
    }
    out["tls"] = quic_tls(profile)?;
    if let Some(profile_name) = param(profile, &["bbr_profile", "bbr-profile"]) {
        let lowered = profile_name.to_ascii_lowercase();
        if !["standard", "conservative", "aggressive"].contains(&lowered.as_str()) {
            return Err(format!(
                "Hysteria2 bbr_profile '{profile_name}' is not supported"
            ));
        }
        out["bbr_profile"] = json!(lowered);
    }
    Ok(out)
}

fn tuic_outbound(profile: &Profile) -> Result<Value, String> {
    check_server(profile)?;
    let uuid = credential(profile, "UUID")?;
    let hex: String = uuid
        .trim_start_matches('{')
        .trim_end_matches('}')
        .chars()
        .filter(|c| *c != '-')
        .collect();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("TUIC profile has no valid UUID".to_string());
    }
    let mut out = obj(vec![
        ("type", json!("tuic")),
        ("tag", json!("proxy")),
        ("server", json!(profile.server.trim())),
        ("server_port", json!(profile.port)),
        ("uuid", json!(uuid)),
    ]);
    if let Some(password) = param(profile, &["password"]) {
        out["password"] = json!(password);
    }
    if let Some(cc) = param(
        profile,
        &[
            "congestion_control",
            "congestion-controller",
            "congestioncontrol",
        ],
    ) {
        let cc = cc.to_ascii_lowercase().replace('-', "_");
        if !["cubic", "new_reno", "bbr"].contains(&cc.as_str()) {
            return Err(format!("TUIC congestion_control '{cc}' is not supported"));
        }
        out["congestion_control"] = json!(cc);
    }
    let udp_relay_mode = param(
        profile,
        &["udp_relay_mode", "udp-relay-mode", "udprelaymode"],
    )
    .map(|s| s.to_ascii_lowercase());
    if let Some(mode) = &udp_relay_mode {
        if mode != "native" && mode != "quic" {
            return Err(format!("TUIC udp_relay_mode '{mode}' is not supported"));
        }
    }
    let udp_over_stream = bool_param(
        profile,
        &["udp_over_stream", "udp-over-stream", "udpoverstream"],
    )? == Some(true);
    if udp_over_stream && udp_relay_mode.is_some() {
        return Err("TUIC udp_over_stream conflicts with udp_relay_mode".to_string());
    }
    if let Some(mode) = udp_relay_mode {
        out["udp_relay_mode"] = json!(mode);
    }
    if udp_over_stream {
        out["udp_over_stream"] = json!(true);
    }
    if bool_param(
        profile,
        &[
            "zero_rtt_handshake",
            "zero-rtt-handshake",
            "zerortthandshake",
            "reduce_rtt",
            "reduce-rtt",
        ],
    )? == Some(true)
    {
        out["zero_rtt_handshake"] = json!(true);
    }
    if let Some(heartbeat) = param(
        profile,
        &["heartbeat", "heartbeat_interval", "heartbeat-interval"],
    ) {
        out["heartbeat"] = json!(duration_text(heartbeat, "heartbeat", profile)?);
    }
    if let Some(network) = network_list(profile)? {
        out["network"] = network;
    }
    out["tls"] = quic_tls(profile)?;
    Ok(out)
}

/// WireGuard / AmneziaWG endpoint. AWG fields are emitted at
/// endpoint level with the exact names Android's ConfigBuilder
/// writes for sing-box-lx (`jc`, `jmin`, `jmax`, `s1`..`s4`,
/// `h1`..`h4`, `i1`..`i5`); plain sing-box rejects them.
fn wireguard_endpoint(profile: &Profile) -> Result<Value, String> {
    check_server(profile)?;
    if let Some(extra) = param(profile, &["extra_peers"]) {
        if extra.parse::<u32>().unwrap_or(0) > 0 {
            return Err(
                "WireGuard configs with multiple [Peer] sections are not supported yet".to_string(),
            );
        }
    }
    let private_key = param(profile, &["privatekey"])
        .ok_or_else(|| "WireGuard config has no PrivateKey".to_string())?;
    let addresses = param(profile, &["address"])
        .map(split_csv)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "WireGuard config has no Address".to_string())?;
    let public_key = param(profile, &["publickey"])
        .ok_or_else(|| "WireGuard peer has no PublicKey".to_string())?;

    let mut peer = obj(vec![
        ("address", json!(profile.server.trim())),
        ("port", json!(profile.port)),
        ("public_key", json!(public_key)),
    ]);
    if let Some(psk) = param(profile, &["presharedkey"]) {
        peer["pre_shared_key"] = json!(psk);
    }
    if let Some(reserved) = param(profile, &["reserved"]) {
        let bytes: Result<Vec<u32>, String> = reserved
            .split(',')
            .map(|b| {
                b.trim()
                    .parse::<u32>()
                    .map_err(|_| "WireGuard peer Reserved is not a byte list".to_string())
            })
            .collect();
        let bytes = bytes?;
        if bytes.len() != 3 || bytes.iter().any(|b| *b > 255) {
            return Err("WireGuard peer Reserved must be exactly 3 bytes (0-255)".to_string());
        }
        peer["reserved"] = json!(bytes);
    }
    let allowed = param(profile, &["allowedips"])
        .map(split_csv)
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string()]);
    peer["allowed_ips"] = json!(allowed);
    if let Some(keepalive) =
        param(profile, &["persistentkeepalive"]).and_then(|v| v.parse::<u32>().ok())
    {
        // sing-box-lx 1.14 field name (Android emits
        // `persistent_keep_alive_interval`, which this core
        // rejects as an unknown field — proven by `check`).
        peer["persistent_keepalive_interval"] = json!(keepalive);
    }

    let mut endpoint = obj(vec![
        ("type", json!("wireguard")),
        ("tag", json!("proxy")),
        ("address", json!(addresses)),
        ("private_key", json!(private_key)),
        ("peers", json!([peer])),
    ]);
    let mut has_awg = false;
    for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
        if let Some(v) = param(profile, &[key]) {
            has_awg = true;
            let n: i64 = v
                .parse()
                .map_err(|_| format!("AmneziaWG {key} is not a number: '{v}'"))?;
            endpoint[key] = json!(n);
        }
    }
    for key in ["h1", "h2", "h3", "h4"] {
        if let Some(v) = param(profile, &[key]) {
            has_awg = true;
            // AWG 2.0 header values may be ranges/lists, kept as
            // strings exactly as Android emits them.
            if v.contains('-') || v.contains(',') {
                endpoint[key] = json!(v);
            } else {
                let n: i64 = v
                    .parse()
                    .map_err(|_| format!("AmneziaWG {key} is not a number: '{v}'"))?;
                endpoint[key] = json!(n);
            }
        }
    }
    for key in ["i1", "i2", "i3", "i4", "i5"] {
        if let Some(v) = param(profile, &[key]) {
            has_awg = true;
            endpoint[key] = json!(v);
        }
    }
    let mtu = param(profile, &["mtu"])
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(if has_awg { 1280 } else { 1408 });
    endpoint["mtu"] = json!(mtu);
    Ok(endpoint)
}

// ---------------------------------------------------------------------
// MASQUE via usque
// ---------------------------------------------------------------------

/// MASQUE registration fields, mirroring Android `MasqueProfile`
/// (the usque config shape plus Cyber6 `transport`/`sni`/port
/// extensions). Values are secrets; never log this struct.
struct MasqueInfo {
    transport: String,
    endpoint_v4: String,
    endpoint_v6: String,
    endpoint_h2_v4: String,
    endpoint_h2_v6: String,
    endpoint_pub_key: String,
    id: String,
    access_token: String,
    private_key: String,
    ipv4: String,
    ipv6: String,
    endpoint_port: u16,
    endpoint_h2_port: u16,
    sni: String,
}

impl MasqueInfo {
    fn is_h2(&self) -> bool {
        self.transport == "h2"
    }
    fn active_endpoint(&self) -> &str {
        if self.is_h2() {
            if self.endpoint_h2_v4.is_empty() {
                "162.159.198.2" // usque's built-in H2 anycast default
            } else {
                &self.endpoint_h2_v4
            }
        } else {
            &self.endpoint_v4
        }
    }
    fn active_port(&self) -> u16 {
        let port = if self.is_h2() {
            self.endpoint_h2_port
        } else {
            self.endpoint_port
        };
        if (1..=65535).contains(&port) {
            port
        } else {
            443
        }
    }
}

/// Read MASQUE fields from params, falling back to the raw
/// registration JSON in `raw_link` (Android's stored form).
fn masque_info(profile: &Profile) -> Result<MasqueInfo, String> {
    let raw: Map<String, Value> = profile
        .raw_link
        .as_deref()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .and_then(|v| match v {
            Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default();
    let get = |key: &str| -> String {
        if let Some(v) = param(profile, &[key]) {
            return v.to_string();
        }
        match raw.get(key) {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let get_port = |key: &str| -> u16 { get(key).parse().unwrap_or(0) };
    let transport = {
        let t = get("transport").to_ascii_lowercase();
        if t.is_empty() {
            "h3".to_string()
        } else {
            t
        }
    };
    Ok(MasqueInfo {
        transport,
        endpoint_v4: get("endpoint_v4"),
        endpoint_v6: get("endpoint_v6"),
        endpoint_h2_v4: get("endpoint_h2_v4"),
        endpoint_h2_v6: get("endpoint_h2_v6"),
        endpoint_pub_key: get("endpoint_pub_key"),
        id: get("id"),
        access_token: get("access_token"),
        private_key: get("private_key"),
        ipv4: get("ipv4"),
        ipv6: get("ipv6"),
        endpoint_port: get_port("endpoint_port"),
        endpoint_h2_port: get_port("endpoint_h2_port"),
        sni: get("sni"),
    })
}

/// Generate the usque config document for a MASQUE profile.
/// Honest error listing the missing field names when the
/// registration material is incomplete.
///
/// Iran mode, custom routing, Share VPN and TLS
/// fragmentation have no fields in this document and are
/// deliberately not invented here: Android MASQUE expresses
/// Iran/custom IP policy as TUN routes (see
/// [`crate::iran_data`] route-math helpers; the Windows
/// helper installs them), domain rules have no MASQUE
/// expression (usque has no domain routing or split-DNS: an
/// Iranian domain resolving to a foreign IP is tunnelled, one
/// resolving to an Iranian/private IP goes direct via the
/// helper's exact exclusion routes — that IP-level
/// behaviour is the whole of MASQUE Iran mode, exactly as on
/// Android), sharing needs an app-side proxy, and there is
/// no outer TCP TLS ClientHello to fragment.
pub fn generate_usque(profile: &Profile) -> Result<Value, String> {
    if profile.protocol != Protocol::Masque {
        return Err(format!(
            "{} does not run on the usque engine; only MASQUE does",
            proto_name(profile.protocol)
        ));
    }
    let info = masque_info(profile)?;
    if info.transport != "h3" && info.transport != "h2" {
        return Err(format!(
            "MASQUE transport '{}' is not supported (expected h3 or h2)",
            info.transport
        ));
    }
    let mut missing: Vec<&str> = Vec::new();
    if info.private_key.is_empty() {
        missing.push("private_key");
    }
    if info.endpoint_pub_key.is_empty() {
        missing.push("endpoint_pub_key");
    }
    if info.active_endpoint().is_empty() {
        missing.push(if info.is_h2() {
            "endpoint_h2_v4"
        } else {
            "endpoint_v4"
        });
    }
    if info.ipv4.is_empty() && info.ipv6.is_empty() {
        missing.push("ipv4/ipv6");
    }
    if !missing.is_empty() {
        return Err(format!(
            "MASQUE profile is missing registration fields: {}",
            missing.join(", ")
        ));
    }
    let mut config = Map::new();
    let mut put = |key: &str, value: &str| {
        if !value.is_empty() {
            config.insert(key.to_string(), json!(value));
        }
    };
    put("private_key", &info.private_key);
    put("endpoint_v4", &info.endpoint_v4);
    put("endpoint_v6", &info.endpoint_v6);
    put("endpoint_h2_v4", &info.endpoint_h2_v4);
    put("endpoint_h2_v6", &info.endpoint_h2_v6);
    put("endpoint_pub_key", &info.endpoint_pub_key);
    put("id", &info.id);
    put("access_token", &info.access_token);
    put("ipv4", &info.ipv4);
    put("ipv6", &info.ipv6);
    config.insert("transport".into(), json!(info.transport));
    config.insert(
        "sni".into(),
        json!(if info.sni.is_empty() {
            DEFAULT_MASQUE_SNI
        } else {
            &info.sni
        }),
    );
    if info.endpoint_port != 0 {
        config.insert("endpoint_port".into(), json!(info.endpoint_port));
    }
    if info.endpoint_h2_port != 0 {
        config.insert("endpoint_h2_port".into(), json!(info.endpoint_h2_port));
    }
    Ok(Value::Object(config))
}

/// CLI arguments for `usque -c <config> nativetun ...`.
///
/// The pinned usque binary does NOT read the `transport`,
/// `sni`, `endpoint_port` or `endpoint_h2_port` fields of the
/// config document (those are Cyber6 extensions it silently
/// ignores): transport, SNI and connect port are CLI flags
/// only (`--http2`, `--sni-address`, `--connect-port`,
/// default 443). Spawning bare `nativetun` therefore always
/// dialled H3/443 with the default SNI — a scanned endpoint
/// that answered QUIC only on e.g. 8443/500 (the whole point
/// of scanning alternate ports where UDP/443 is filtered)
/// was then dialled on 443, never established, and connect
/// failed tunnel validation. The helper must pass these.
pub fn usque_nativetun_args(config_json: &str) -> Vec<String> {
    let config: Value = serde_json::from_str(config_json).unwrap_or(Value::Null);
    let get_str = |key: &str| {
        config
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let is_h2 = get_str("transport").is_some_and(|t| t.eq_ignore_ascii_case("h2"));
    let port = config
        .get(if is_h2 {
            "endpoint_h2_port"
        } else {
            "endpoint_port"
        })
        .and_then(Value::as_u64)
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(443);
    // SNI travels as one argv entry (no shell), but still
    // only accept a plain hostname shape.
    let sni = get_str("sni")
        .filter(|s| {
            s.len() <= 253
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        })
        .unwrap_or_else(|| DEFAULT_MASQUE_SNI.to_string());
    let mut args = vec![
        "nativetun".to_string(),
        "--connect-port".to_string(),
        port.to_string(),
        "--sni-address".to_string(),
        sni,
    ];
    if is_h2 {
        args.push("--http2".to_string());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Family;
    use crate::parser::{parse_link, parse_wireguard_conf};
    use std::collections::BTreeMap;

    // Synthetic key material only (sequential bytes, not secrets).
    const WG_PRIV: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    const WG_PUB: &str = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";
    const REALITY_PBK: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    const UUID: &str = "11111111-2222-3333-4444-555555555555";

    fn profile(protocol: Protocol, params: &[(&str, &str)]) -> Profile {
        Profile {
            id: "test".into(),
            name: "test".into(),
            family: protocol.family(),
            protocol,
            server: "srv.example.com".into(),
            port: 443,
            credential: Some(UUID.into()),
            params: params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>(),
            raw_link: None,
            subscription_id: None,
            ping_ms: None,
            created_at: 0,
            tls_fragment: Default::default(),
            last_scan_at_ms: None,
            pinned: false,
        }
    }

    fn rule(kind: RouteKind, value: &str, action: RouteAction) -> RoutingRule {
        RoutingRule {
            kind,
            value: value.into(),
            action,
        }
    }

    #[test]
    fn vless_reality_grpc_and_reality_ws_rejected() {
        // Reality+WS is rejected by the real Xray core ("REALITY
        // only supports RAW, XHTTP and gRPC"), so the generator
        // errors honestly instead of emitting a dead config.
        let ws = parse_link(&format!(
            "vless://{UUID}@srv.example.com:443?security=reality&sni=cdn.example.com&pbk={REALITY_PBK}&sid=abcd&type=ws&host=h.example.com&path=%2Fws#T"
        ))
        .unwrap();
        let err = generate_xray(&ws, &GenOptions::default()).unwrap_err();
        assert!(err.contains("REALITY"), "{err}");

        let p = parse_link(&format!(
            "vless://{UUID}@srv.example.com:443?security=reality&sni=cdn.example.com&pbk={REALITY_PBK}&sid=abcd&fp=chrome&type=grpc&serviceName=svc#T"
        ))
        .unwrap();
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["protocol"], "vless");
        assert_eq!(
            out["settings"]["vnext"][0]["users"][0]["encryption"],
            "none"
        );
        let ss = &out["streamSettings"];
        assert_eq!(ss["network"], "grpc");
        assert_eq!(ss["grpcSettings"]["serviceName"], "svc");
        assert_eq!(ss["security"], "reality");
        assert_eq!(ss["realitySettings"]["publicKey"], REALITY_PBK);
        assert_eq!(ss["realitySettings"]["shortId"], "abcd");
        assert_eq!(ss["realitySettings"]["serverName"], "cdn.example.com");
        assert_eq!(cfg["log"]["logLevel"], "warning");
        // TUN mode: SOCKS front + loopback api, no HTTP inbound.
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][0]["port"], 10808);
        assert_eq!(cfg["inbounds"][1]["tag"], "api");
    }

    #[test]
    fn vless_tls_ws() {
        let p = parse_link(&format!(
            "vless://{UUID}@srv.example.com:443?security=tls&sni=srv.example.com&type=ws&host=h.example.com&path=%2Fws#T"
        ))
        .unwrap();
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        let ss = &cfg["outbounds"][0]["streamSettings"];
        assert_eq!(ss["network"], "ws");
        assert_eq!(ss["wsSettings"]["path"], "/ws");
        assert_eq!(ss["wsSettings"]["host"], "h.example.com");
        assert_eq!(ss["security"], "tls");
    }

    #[test]
    fn vless_tcp_flow_and_encryption() {
        let p = profile(
            Protocol::Vless,
            &[
                ("security", "reality"),
                ("pbk", REALITY_PBK),
                ("flow", "xtls-rprx-vision"),
                ("encryption", "none"),
                ("type", "tcp"),
            ],
        );
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        let user = &cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0];
        assert_eq!(user["flow"], "xtls-rprx-vision");
        assert_eq!(cfg["outbounds"][0]["streamSettings"]["network"], "tcp");
    }

    #[test]
    fn vmess_ws_tls() {
        let p = profile(
            Protocol::Vmess,
            &[
                ("aid", "0"),
                ("scy", "auto"),
                ("net", "ws"),
                ("type", "none"),
                ("host", "h.example.com"),
                ("path", "/vm"),
                ("tls", "tls"),
                ("sni", "s.example.com"),
            ],
        );
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["protocol"], "vmess");
        assert_eq!(out["settings"]["vnext"][0]["users"][0]["alterId"], 0);
        assert_eq!(out["streamSettings"]["network"], "ws");
        assert_eq!(out["streamSettings"]["security"], "tls");
        assert_eq!(
            out["streamSettings"]["tlsSettings"]["serverName"],
            "s.example.com"
        );
    }

    #[test]
    fn trojan_defaults_tls_grpc() {
        let p = parse_link(
            "trojan://secret@srv.example.com:443?type=grpc&serviceName=svc&sni=srv.example.com#T",
        )
        .unwrap();
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        let ss = &cfg["outbounds"][0]["streamSettings"];
        assert_eq!(ss["network"], "grpc");
        assert_eq!(ss["grpcSettings"]["serviceName"], "svc");
        assert_eq!(ss["security"], "tls");
    }

    #[test]
    fn shadowsocks_and_plugin_error() {
        let mut p = profile(Protocol::Shadowsocks, &[("method", "aes-256-gcm")]);
        p.credential = Some("secret".into());
        p.port = 8388;
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        assert_eq!(
            cfg["outbounds"][0]["settings"]["servers"][0]["method"],
            "aes-256-gcm"
        );
        assert!(cfg["outbounds"][0].get("streamSettings").is_none());
        p.params.insert("plugin".into(), "obfs-local".into());
        assert!(generate_xray(&p, &GenOptions::default()).is_err());
    }

    #[test]
    fn wrong_engine_errors() {
        let hy2 = profile(Protocol::Hysteria2, &[]);
        assert!(generate_xray(&hy2, &GenOptions::default()).is_err());
        let wg = profile(Protocol::WireGuard, &[]);
        assert!(generate_xray(&wg, &GenOptions::default()).is_err());
        let masque = profile(Protocol::Masque, &[]);
        assert!(generate_xray(&masque, &GenOptions::default()).is_err());
        assert!(generate_singbox(&masque, &GenOptions::default()).is_err());
        let vless = profile(Protocol::Vless, &[]);
        assert!(generate_singbox(&vless, &GenOptions::default()).is_err());
        assert!(generate_usque(&vless).is_err());
    }

    #[test]
    fn xray_iran_custom_ordering_and_dns() {
        let p = profile(Protocol::Vless, &[("security", "tls")]);
        let opts = GenOptions {
            iran_mode: true,
            routing_rules: vec![
                rule(RouteKind::Domain, "example.ir", RouteAction::Proxy),
                rule(RouteKind::Ip, "203.0.113.0/24", RouteAction::Block),
                rule(RouteKind::Domain, "bank.example", RouteAction::Direct),
            ],
            ..GenOptions::default()
        };
        let cfg = generate_xray(&p, &opts).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let pos = |needle: &str| {
            rules
                .iter()
                .position(|r| r.to_string().contains(needle))
                .unwrap_or_else(|| panic!("rule containing {needle}"))
        };
        // Custom rules in list order, all above the Iran preset.
        assert!(pos("domain:example.ir") < pos("203.0.113.0/24"));
        assert!(pos("203.0.113.0/24") < pos("domain:bank.example"));
        // Iran preset is inlined: domain rule (190 entries,
        // domain:ir first) then CIDR rule (private + Iranian,
        // both families), no geo placeholders anywhere.
        let iran_domain = pos("\"domain:ir\"");
        let iran_ip = pos("217.218.0.0/15");
        assert!(pos("domain:bank.example") < iran_domain);
        assert!(iran_domain < iran_ip);
        assert_eq!(rules[iran_domain]["domain"].as_array().unwrap().len(), 190);
        assert_eq!(
            rules[iran_ip]["ip"].as_array().unwrap().len(),
            11 + 1780 + 4 + 578
        );
        let text = cfg.to_string();
        assert!(!text.contains("geoip:") && !text.contains("geosite:"));
        assert_eq!(cfg["routing"]["domainStrategy"], "IPIfNonMatch");
        // DNS: custom scoped entries ahead of dns-iran.
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        let tags: Vec<&str> = servers.iter().filter_map(|s| s["tag"].as_str()).collect();
        assert_eq!(
            tags,
            ["dns-custom-0", "dns-custom-2", "dns-iran", "dns-bootstrap"]
        );
        let iran = servers.iter().find(|s| s["tag"] == "dns-iran").unwrap();
        assert_eq!(iran["address"], IRAN_DNS);
        assert_eq!(iran["finalQuery"], true);
        assert_eq!(iran["domains"].as_array().unwrap().len(), 190);
        assert_eq!(iran["domains"][0], "domain:ir");
    }

    #[test]
    fn proxy_mode_ports_both_engines() {
        let opts = GenOptions {
            mode: Mode::Proxy,
            socks_port: 11080,
            http_port: 18080,
            ..GenOptions::default()
        };
        let vless = profile(Protocol::Vless, &[("security", "tls")]);
        let cfg = generate_xray(&vless, &opts).unwrap();
        assert_eq!(cfg["inbounds"][0]["port"], 11080);
        assert_eq!(cfg["inbounds"][1]["protocol"], "http");
        assert_eq!(cfg["inbounds"][1]["port"], 18080);

        let hy2 = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        let cfg = generate_singbox(&hy2, &opts).unwrap();
        assert_eq!(cfg["inbounds"][0]["type"], "socks");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 11080);
        assert_eq!(cfg["inbounds"][1]["type"], "http");
        assert_eq!(cfg["inbounds"][1]["listen_port"], 18080);

        let tun = generate_singbox(&hy2, &GenOptions::default()).unwrap();
        assert_eq!(tun["inbounds"][0]["type"], "tun");
        assert_eq!(tun["inbounds"][0]["interface_name"], "Cyber6");
        // Helper owns routes/DNS; sing-box must not auto-route.
        assert_eq!(tun["inbounds"][0]["auto_route"], false);
        assert_eq!(tun["inbounds"][0]["strict_route"], false);
    }

    #[test]
    fn hysteria2_obfs_and_tls() {
        let p = parse_link(
            "hy2://secret@srv.example.com:8443?sni=srv.example.com&obfs=salamander&obfs-password=obfspw&insecure=1&up=50&down=200#H",
        )
        .unwrap();
        let cfg = generate_singbox(&p, &GenOptions::default()).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["type"], "hysteria2");
        assert_eq!(out["server_port"], 8443);
        assert_eq!(out["obfs"]["type"], "salamander");
        assert_eq!(out["up_mbps"], 50);
        assert_eq!(out["down_mbps"], 200);
        assert_eq!(out["tls"]["enabled"], true);
        assert_eq!(out["tls"]["insecure"], true);
        assert_eq!(out["domain_resolver"]["server"], "bootstrap");
    }

    #[test]
    fn tuic_fields_and_validation() {
        let p = parse_link(&format!(
            "tuic://{UUID}:pw@srv.example.com:443?sni=srv.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#TU"
        ))
        .unwrap();
        let cfg = generate_singbox(&p, &GenOptions::default()).unwrap();
        let out = &cfg["outbounds"][0];
        assert_eq!(out["type"], "tuic");
        assert_eq!(out["uuid"], UUID);
        assert_eq!(out["password"], "pw");
        assert_eq!(out["congestion_control"], "bbr");
        assert_eq!(out["udp_relay_mode"], "native");
        assert_eq!(out["tls"]["alpn"][0], "h3");

        let bad = profile(Protocol::Tuic, &[("congestion_control", "vegas")]);
        assert!(generate_singbox(&bad, &GenOptions::default()).is_err());
    }

    #[test]
    fn wireguard_endpoint() {
        let conf = format!(
            "[Interface]\nPrivateKey = {WG_PRIV}\nAddress = 10.0.0.2/32, fd00::2/128\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {WG_PUB}\nEndpoint = srv.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        );
        let p = parse_wireguard_conf("WG", &conf).unwrap();
        let cfg = generate_singbox(&p, &GenOptions::default()).unwrap();
        let ep = &cfg["endpoints"][0];
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["private_key"], WG_PRIV);
        assert_eq!(ep["mtu"], 1408);
        assert_eq!(ep["peers"][0]["address"], "srv.example.com");
        assert_eq!(ep["peers"][0]["port"], 51820);
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        // Endpoint family: UDP remote resolver via the tunnel.
        assert_eq!(cfg["dns"]["servers"][0]["type"], "udp");
        assert_eq!(cfg["dns"]["servers"][0]["server"], "1.1.1.1");
        assert_eq!(server_endpoint(&p), ("srv.example.com".into(), 51820));
    }

    #[test]
    fn amneziawg_params_present() {
        let conf = format!(
            "[Interface]\nPrivateKey = {WG_PRIV}\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nS2 = 20\nS3 = 30\nS4 = 40\nH1 = 123456-123999\nH2 = 234567\nI1 = <b 0xc0><r 10>\n\n[Peer]\nPublicKey = {WG_PUB}\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let p = parse_wireguard_conf("AWG", &conf).unwrap();
        assert_eq!(p.protocol, Protocol::AmneziaWg);
        let cfg = generate_singbox(&p, &GenOptions::default()).unwrap();
        let ep = &cfg["endpoints"][0];
        assert_eq!(ep["jc"], 4);
        assert_eq!(ep["jmin"], 40);
        assert_eq!(ep["jmax"], 70);
        assert_eq!(ep["s1"], 10);
        assert_eq!(ep["s4"], 40);
        assert_eq!(ep["h1"], "123456-123999");
        assert_eq!(ep["h2"], 234567);
        assert_eq!(ep["i1"], "<b 0xc0><r 10>");
        assert_eq!(ep["mtu"], 1280);
    }

    #[test]
    fn singbox_iran_custom_ordering() {
        let p = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        let opts = GenOptions {
            iran_mode: true,
            routing_rules: vec![
                rule(RouteKind::Domain, "*.example.ir", RouteAction::Proxy),
                rule(RouteKind::Ip, "198.51.100.9", RouteAction::Direct),
            ],
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&p, &opts).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let pos = |needle: &str| {
            rules
                .iter()
                .position(|r| r.to_string().contains(needle))
                .unwrap_or_else(|| panic!("rule containing {needle}"))
        };
        assert!(pos("sniff") < pos("hijack-dns"));
        assert!(pos("example.ir") < pos("198.51.100.9/32"));
        // Iran preset inlined below custom rules: suffix rule,
        // private, then CIDR rule; no rule-sets at all.
        let iran_domain = rules
            .iter()
            .position(|r| {
                r["domain_suffix"]
                    .as_array()
                    .is_some_and(|a| a.len() == 190)
            })
            .unwrap();
        let iran_ip = rules
            .iter()
            .position(|r| {
                r["ip_cidr"]
                    .as_array()
                    .is_some_and(|a| a.len() == 1780 + 578)
            })
            .unwrap();
        assert!(pos("198.51.100.9/32") < iran_domain);
        assert!(iran_domain < iran_ip);
        assert_eq!(rules[iran_domain]["domain_suffix"][0], ".ir");
        assert!(cfg["route"].get("rule_set").is_none());
        let text = cfg.to_string();
        assert!(!text.contains("geoip") && !text.contains("geosite"));
        // DNS half: custom first, inlined Iran suffixes second.
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert_eq!(dns_rules[0]["server"], "remote");
        assert_eq!(dns_rules[1]["server"], "iran");
        assert_eq!(dns_rules[1]["domain_suffix"].as_array().unwrap().len(), 190);
    }

    #[test]
    fn quic_reject_below_custom_and_iran_and_absent_for_wireguard() {
        // Xray: UDP/443 block sits below the Iran preset, so
        // domestic QUIC leaves direct; only proxy-bound QUIC
        // is blocked.
        let vless = profile(Protocol::Vless, &[("security", "tls")]);
        let opts = GenOptions {
            iran_mode: true,
            ..GenOptions::default()
        };
        let cfg = generate_xray(&vless, &opts).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let iran_ip = rules
            .iter()
            .position(|r| r.to_string().contains("217.218.0.0/15"))
            .unwrap();
        let quic = rules
            .iter()
            .position(|r| r["network"] == "udp" && r["port"] == "443")
            .unwrap();
        assert!(iran_ip < quic);
        assert_eq!(rules[quic]["outboundTag"], "block");

        // sing-box HY2: reject below the Iran CIDR rule.
        let hy2 = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        let cfg = generate_singbox(&hy2, &opts).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let iran_ip = rules
            .iter()
            .position(|r| {
                r["ip_cidr"]
                    .as_array()
                    .is_some_and(|a| a.len() == 1780 + 578)
            })
            .unwrap();
        let quic = rules
            .iter()
            .position(|r| r["network"] == "udp" && r["port"] == 443)
            .unwrap();
        assert!(iran_ip < quic);
        assert!(rules[quic].get("process_name").is_none());

        // WireGuard endpoint: no QUIC reject at all (UDP-native).
        let conf = format!(
            "[Interface]\nPrivateKey = {WG_PRIV}\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = {WG_PUB}\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let wg = parse_wireguard_conf("WG", &conf).unwrap();
        let cfg = generate_singbox(&wg, &opts).unwrap();
        assert!(!cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["network"] == "udp" && r["port"] == 443));

        // OnlySelected: reject scoped to the selected process
        // so non-selected direct QUIC is untouched.
        let opts = GenOptions {
            iran_mode: true,
            process_selection: ProcessSelection {
                mode: ProcessSelectionMode::OnlySelected,
                processes: vec!["game.exe".into()],
            },
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&hy2, &opts).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let quic = rules
            .iter()
            .find(|r| r["network"] == "udp" && r["port"] == 443)
            .unwrap();
        assert_eq!(quic["process_name"][0], "game.exe");
    }

    #[test]
    fn process_rule_singbox_only() {
        let opts = GenOptions {
            routing_rules: vec![rule(RouteKind::Process, "chrome.exe", RouteAction::Proxy)],
            ..GenOptions::default()
        };
        let hy2 = profile(Protocol::Hysteria2, &[]);
        let cfg = generate_singbox(&hy2, &opts).unwrap();
        assert!(cfg["route"]["rules"].to_string().contains("chrome.exe"));
        let vless = profile(Protocol::Vless, &[]);
        assert!(generate_xray(&vless, &opts).is_err());
    }

    #[test]
    fn process_selection_singbox_ordering_and_final() {
        let wg = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        // ExceptSelected: direct rule above custom rules, final proxy.
        let opts = GenOptions {
            iran_mode: true,
            routing_rules: vec![rule(RouteKind::Domain, "example.com", RouteAction::Proxy)],
            process_selection: ProcessSelection {
                mode: ProcessSelectionMode::ExceptSelected,
                processes: vec!["chrome.exe".into(), "CHROME.EXE".into()],
            },
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&wg, &opts).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let pos = |needle: &str| {
            rules
                .iter()
                .position(|r| r.to_string().contains(needle))
                .unwrap()
        };
        assert!(pos("chrome.exe") < pos("example.com"));
        assert_eq!(cfg["route"]["final"], "proxy");
        // Deduplicated case-insensitively.
        let sel = rules
            .iter()
            .find(|r| r.to_string().contains("chrome.exe"))
            .unwrap();
        assert_eq!(sel["process_name"].as_array().unwrap().len(), 1);
        assert_eq!(sel["outbound"], "direct");

        // OnlySelected: proxy rule below custom + Iran, final direct.
        let opts = GenOptions {
            process_selection: ProcessSelection {
                mode: ProcessSelectionMode::OnlySelected,
                processes: vec!["game.exe".into()],
            },
            ..opts.clone()
        };
        let cfg = generate_singbox(&wg, &opts).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let pos = |needle: &str| {
            rules
                .iter()
                .position(|r| r.to_string().contains(needle))
                .unwrap()
        };
        assert!(pos("example.com") < pos("game.exe"));
        assert!(pos(".ir") < pos("game.exe"));
        assert_eq!(cfg["route"]["final"], "direct");

        // Empty selection = All (Android parity), bad names error.
        let opts = GenOptions {
            process_selection: ProcessSelection {
                mode: ProcessSelectionMode::OnlySelected,
                processes: vec![],
            },
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&wg, &opts).unwrap();
        assert_eq!(cfg["route"]["final"], "proxy");
        assert!(validate_process_name("a/b.exe").is_err());
        assert!(validate_process_name("  ").is_err());
        assert_eq!(validate_process_name(" chrome.exe ").unwrap(), "chrome.exe");
    }

    #[test]
    fn split_process_rules_for_xray_and_helper() {
        let opts = GenOptions {
            routing_rules: vec![
                rule(RouteKind::Domain, "example.com", RouteAction::Direct),
                rule(RouteKind::Process, "chrome.exe", RouteAction::Block),
            ],
            process_selection: ProcessSelection {
                mode: ProcessSelectionMode::ExceptSelected,
                processes: vec!["game.exe".into()],
            },
            ..GenOptions::default()
        };
        // Unsplit Xray generation refuses process policy.
        let vless = profile(Protocol::Vless, &[]);
        assert!(generate_xray(&vless, &opts).is_err());
        let (stripped, helper_rules) = split_process_rules(&opts).unwrap();
        assert_eq!(stripped.routing_rules.len(), 1);
        assert_eq!(stripped.process_selection.mode, ProcessSelectionMode::All);
        assert_eq!(helper_rules.len(), 2);
        assert_eq!(helper_rules[0].value, "chrome.exe");
        assert_eq!(helper_rules[0].action, RouteAction::Block);
        assert_eq!(helper_rules[1].value, "game.exe");
        assert_eq!(helper_rules[1].action, RouteAction::Direct);
        // Stripped options generate cleanly.
        assert!(generate_xray(&vless, &stripped).is_ok());
        // OnlySelected maps to Proxy helper rules.
        let only = ProcessSelection {
            mode: ProcessSelectionMode::OnlySelected,
            processes: vec!["a.exe".into()],
        };
        assert_eq!(only.helper_rules().unwrap()[0].action, RouteAction::Proxy);
    }

    #[test]
    fn picked_exe_paths_validate_dedupe_and_route() {
        // Validation: full paths pass, junk paths fail.
        assert_eq!(
            validate_process_value(r" C:\Games\game.exe ").unwrap(),
            r"C:\Games\game.exe"
        );
        for bad in [
            r"C:\Games\",
            r"C:\Games\*.exe",
            "C:\\Ga|mes\\game.exe",
            r"C:\..",
        ] {
            assert!(validate_process_value(bad).is_err(), "{bad:?}");
        }
        // Dedupe: same path different case, and name-vs-path with
        // the same basename, collapse; same basename in another
        // folder is a different app and stays.
        let sel = ProcessSelection {
            mode: ProcessSelectionMode::OnlySelected,
            processes: vec![
                r"C:\Games\game.exe".into(),
                r"c:\games\GAME.EXE".into(),
                "game.exe".into(),
                r"D:\Other\game.exe".into(),
                "chrome.exe".into(),
                r"C:\Program Files\Chrome\CHROME.EXE".into(),
            ],
        };
        assert_eq!(
            sel.cleaned().unwrap(),
            vec![
                r"C:\Games\game.exe".to_string(),
                r"D:\Other\game.exe".to_string(),
                "chrome.exe".to_string(),
            ]
        );
        // sing-box: paths become process_path, names process_name.
        let wg = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        let opts = GenOptions {
            process_selection: sel.clone(),
            routing_rules: vec![rule(
                RouteKind::Process,
                r"E:\Tools\tool.exe",
                RouteAction::Block,
            )],
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&wg, &opts).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let path_rule = rules
            .iter()
            .find(|r| r.get("process_path").is_some() && r["outbound"] == "proxy")
            .unwrap();
        assert_eq!(path_rule["process_path"].as_array().unwrap().len(), 2);
        let name_rule = rules
            .iter()
            .find(|r| r.get("process_name").is_some())
            .unwrap();
        assert_eq!(name_rule["process_name"], json!(["chrome.exe"]));
        assert!(rules.iter().any(|r| {
            r["process_path"] == json!([r"E:\Tools\tool.exe"]) && r["action"] == "reject"
        }));
        // QUIC reject (Hysteria2 outbound) is scoped to the
        // selection, paths included, never unscoped.
        assert!(rules.iter().any(|r| {
            r["network"] == "udp"
                && r["action"] == "reject"
                && r["process_path"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == r"C:\Games\game.exe"))
        }));
        assert!(!rules.iter().any(|r| {
            r["network"] == "udp"
                && r["action"] == "reject"
                && r.get("process_name").is_none()
                && r.get("process_path").is_none()
        }));
        // Xray/MASQUE split: the full path reaches the helper
        // unchanged (WFP app-id), never reduced to a basename.
        let (_, helper_rules) = split_process_rules(&opts).unwrap();
        assert!(helper_rules
            .iter()
            .any(|r| r.value == r"C:\Games\game.exe" && r.action == RouteAction::Proxy));
        assert!(helper_rules
            .iter()
            .any(|r| r.value == r"E:\Tools\tool.exe" && r.action == RouteAction::Block));
    }

    #[test]
    fn reality_missing_pbk_and_h2_transport_error() {
        let p = profile(Protocol::Vless, &[("security", "reality")]);
        assert!(generate_xray(&p, &GenOptions::default()).is_err());
        let p = profile(
            Protocol::Vless,
            &[
                ("security", "tls"),
                ("type", "h2"),
                ("host", "h.example.com"),
            ],
        );
        assert!(generate_xray(&p, &GenOptions::default()).is_err());
    }

    #[test]
    fn usque_from_params_and_missing_fields() {
        let mut p = profile(
            Protocol::Masque,
            &[
                ("transport", "h3"),
                ("private_key", WG_PRIV),
                ("endpoint_v4", "162.159.198.1"),
                ("endpoint_pub_key", WG_PUB),
                ("id", "device-id"),
                ("access_token", "token"),
                ("ipv4", "172.16.0.2"),
                ("ipv6", "fd00::2"),
            ],
        );
        p.family = Family::Masque;
        p.server = String::new();
        p.port = 0;
        let cfg = generate_usque(&p).unwrap();
        assert_eq!(cfg["endpoint_v4"], "162.159.198.1");
        assert_eq!(cfg["transport"], "h3");
        assert_eq!(cfg["sni"], DEFAULT_MASQUE_SNI);
        assert_eq!(server_endpoint(&p), ("162.159.198.1".into(), 443));

        let empty = profile(Protocol::Masque, &[]);
        let err = generate_usque(&empty).unwrap_err();
        assert!(err.contains("private_key"), "{err}");
        assert!(err.contains("endpoint_pub_key"), "{err}");
    }

    #[test]
    fn usque_from_raw_registration_json() {
        let mut p = profile(Protocol::Masque, &[]);
        p.raw_link = Some(
            json!({
                "kind": "masque",
                "transport": "h2",
                "private_key": WG_PRIV,
                "endpoint_h2_v4": "162.159.198.2",
                "endpoint_h2_port": 8443,
                "endpoint_pub_key": WG_PUB,
                "ipv4": "172.16.0.2",
                "sni": "example.com"
            })
            .to_string(),
        );
        let cfg = generate_usque(&p).unwrap();
        assert_eq!(cfg["transport"], "h2");
        assert_eq!(cfg["endpoint_h2_port"], 8443);
        assert_eq!(cfg["sni"], "example.com");
    }

    #[test]
    fn usque_nativetun_args_carry_port_sni_transport() {
        // Scanned H3 endpoint on an alternate port: the port
        // and SNI must reach usque as CLI flags (it ignores
        // the config fields), or it dials 443 and never
        // establishes where UDP/443 is filtered.
        let h3 = usque_nativetun_args(
            &json!({"transport": "h3", "endpoint_port": 8443, "sni": "example.com"}).to_string(),
        );
        assert_eq!(
            h3,
            vec![
                "nativetun",
                "--connect-port",
                "8443",
                "--sni-address",
                "example.com"
            ]
        );
        let h2 = usque_nativetun_args(
            &json!({"transport": "h2", "endpoint_h2_port": 500, "endpoint_port": 8443}).to_string(),
        );
        assert_eq!(
            h2,
            vec![
                "nativetun",
                "--connect-port",
                "500",
                "--sni-address",
                DEFAULT_MASQUE_SNI,
                "--http2"
            ]
        );
        // Defaults / malformed config: 443 + default SNI, H3.
        let bare = usque_nativetun_args("{}");
        assert_eq!(bare[2], "443");
        assert_eq!(bare[4], DEFAULT_MASQUE_SNI);
        assert_eq!(bare.len(), 5);
    }

    #[test]
    fn share_inbounds_xray() {
        let p = profile(Protocol::Vless, &[("security", "tls")]);
        // Default: loopback SOCKS + loopback api in TUN mode.
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][1]["tag"], "api");
        assert_eq!(cfg["inbounds"][1]["listen"], "127.0.0.1");
        // Share both: SOCKS widened (same port/tag, no auth),
        // HTTP added LAN-facing on the Android port.
        let opts = GenOptions {
            share_lan: true,
            share_http: true,
            ..GenOptions::default()
        };
        let cfg = generate_xray(&p, &opts).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert_eq!(inbounds[0]["tag"], "socks-in");
        assert_eq!(inbounds[0]["listen"], "0.0.0.0");
        assert_eq!(inbounds[0]["port"], 10808);
        assert_eq!(inbounds[0]["settings"]["auth"], "noauth");
        assert_eq!(inbounds[1]["protocol"], "http");
        assert_eq!(inbounds[1]["listen"], "0.0.0.0");
        assert_eq!(inbounds[1]["port"], 8080);
        assert!(inbounds[1]["settings"].get("accounts").is_none());
        // The api inbound never widens, even under Share VPN.
        assert_eq!(inbounds[2]["tag"], "api");
        assert_eq!(inbounds[2]["listen"], "127.0.0.1");
        // Proxy mode + share: widened, not duplicated.
        let opts = GenOptions {
            mode: Mode::Proxy,
            share_lan: true,
            share_http: true,
            ..GenOptions::default()
        };
        let cfg = generate_xray(&p, &opts).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert!(inbounds[..2].iter().all(|i| i["listen"] == "0.0.0.0"));
        assert_eq!(inbounds[2]["listen"], "127.0.0.1"); // api stays loopback
                                                        // HTTP share alone leaves SOCKS loopback.
        let opts = GenOptions {
            share_http: true,
            ..GenOptions::default()
        };
        let cfg = generate_xray(&p, &opts).unwrap();
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][1]["listen"], "0.0.0.0");
    }

    #[test]
    fn share_inbounds_singbox() {
        let hy2 = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        // TUN + share both: TUN plus LAN socks/http, no users.
        let opts = GenOptions {
            share_lan: true,
            share_http: true,
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&hy2, &opts).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert_eq!(inbounds[0]["type"], "tun");
        assert_eq!(inbounds[1]["tag"], "share-socks-in");
        assert_eq!(inbounds[1]["listen"], "0.0.0.0");
        assert_eq!(inbounds[1]["listen_port"], 10808);
        assert!(inbounds[1].get("users").is_none());
        assert_eq!(inbounds[2]["tag"], "share-http-in");
        assert_eq!(inbounds[2]["listen"], "0.0.0.0");
        assert_eq!(inbounds[2]["listen_port"], 8080);
        assert!(inbounds[2].get("users").is_none());
        // Proxy mode + share: widened, not duplicated.
        let opts = GenOptions {
            mode: Mode::Proxy,
            share_lan: true,
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&hy2, &opts).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["listen"], "0.0.0.0");
        assert_eq!(inbounds[1]["listen"], "127.0.0.1");
        // WireGuard endpoint family gets the same share inbounds.
        let conf = format!(
            "[Interface]\nPrivateKey = {WG_PRIV}\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = {WG_PUB}\nEndpoint = srv.example.com:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let wg = parse_wireguard_conf("WG", &conf).unwrap();
        let opts = GenOptions {
            share_lan: true,
            share_http: true,
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&wg, &opts).unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn tls_fragmentation_presets_and_stale_ignored() {
        let reality = profile(
            Protocol::Vless,
            &[
                ("security", "reality"),
                ("pbk", REALITY_PBK),
                ("type", "tcp"),
                ("sni", "cdn.example.com"),
            ],
        );
        // Default off: no finalmask.
        let cfg = generate_xray(&reality, &GenOptions::default()).unwrap();
        assert!(cfg["outbounds"][0]["streamSettings"]
            .get("finalmask")
            .is_none());
        // Mild / Strong presets, Android values verbatim.
        for (mode, lengths, delays, max_split) in [
            (TlsFragmentMode::Mild, vec!["40-80"], vec!["5-10"], "12-16"),
            (
                TlsFragmentMode::Strong,
                vec!["3-8", "8-16", "16-32"],
                vec!["8-15"],
                "24-32",
            ),
        ] {
            let opts = GenOptions {
                tls_fragment: mode,
                ..GenOptions::default()
            };
            let cfg = generate_xray(&reality, &opts).unwrap();
            let mask = &cfg["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0];
            assert_eq!(mask["type"], "fragment");
            assert_eq!(mask["settings"]["packets"], "tlshello");
            assert_eq!(mask["settings"]["lengths"], json!(lengths));
            assert_eq!(mask["settings"]["delays"], json!(delays));
            assert_eq!(mask["settings"]["maxSplit"], max_split);
        }
        // TLS over WS is TCP-based: fragmentation applies.
        let ws = profile(
            Protocol::Vless,
            &[("security", "tls"), ("type", "ws"), ("path", "/ws")],
        );
        let opts = GenOptions {
            tls_fragment: TlsFragmentMode::Mild,
            ..GenOptions::default()
        };
        let cfg = generate_xray(&ws, &opts).unwrap();
        assert!(cfg["outbounds"][0]["streamSettings"]
            .get("finalmask")
            .is_some());
        // Stale value on security=none / Shadowsocks: ignored,
        // not an error (Android semantics).
        let plain = profile(Protocol::Vless, &[("security", "none"), ("type", "tcp")]);
        let cfg = generate_xray(&plain, &opts).unwrap();
        assert!(!cfg.to_string().contains("finalmask"));
        let mut ss = profile(Protocol::Shadowsocks, &[("method", "aes-256-gcm")]);
        ss.credential = Some("secret".into());
        let cfg = generate_xray(&ss, &opts).unwrap();
        assert!(!cfg.to_string().contains("finalmask"));
        // Stored-form round trip (Android profile JSON values).
        assert_eq!(
            TlsFragmentMode::from_stored(Some("mild")),
            TlsFragmentMode::Mild
        );
        assert_eq!(
            TlsFragmentMode::from_stored(Some(" Strong ")),
            TlsFragmentMode::Strong
        );
        assert_eq!(TlsFragmentMode::from_stored(Some("")), TlsFragmentMode::Off);
        assert_eq!(TlsFragmentMode::from_stored(None), TlsFragmentMode::Off);
        assert_eq!(TlsFragmentMode::Strong.stored(), "strong");
    }

    #[test]
    fn iran_off_emits_no_iran_data() {
        let p = profile(Protocol::Vless, &[("security", "tls")]);
        let cfg = generate_xray(&p, &GenOptions::default()).unwrap();
        let text = cfg.to_string();
        assert!(!text.contains("217.218.0.0/15"));
        assert!(!text.contains("domain:ir"));
        let hy2 = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        let cfg = generate_singbox(&hy2, &GenOptions::default()).unwrap();
        assert!(!cfg.to_string().contains("217.218.0.0/15"));
    }

    #[test]
    fn ad_blocker_rules_both_engines_and_off_is_absent() {
        let opts = GenOptions {
            block_ads: true,
            iran_mode: true,
            routing_rules: vec![rule(RouteKind::Domain, "example.com", RouteAction::Direct)],
            ..GenOptions::default()
        };
        // Xray: domain-suffix block rule above custom + Iran.
        let vless = profile(Protocol::Vless, &[("security", "tls")]);
        let cfg = generate_xray(&vless, &opts).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let ad = rules
            .iter()
            .position(|r| r.to_string().contains("domain:doubleclick.net"))
            .unwrap();
        assert_eq!(rules[ad]["outboundTag"], "block");
        assert_eq!(
            rules[ad]["domain"].as_array().unwrap().len(),
            adblock::DOMAINS.len()
        );
        let custom = rules
            .iter()
            .position(|r| r.to_string().contains("domain:example.com"))
            .unwrap();
        assert!(ad < custom);
        // Content domains are never in the block list.
        let text = rules[ad].to_string();
        for content in ["googlevideo.com", "spotifycdn.com", "sndcdn.com"] {
            assert!(!text.contains(content));
        }
        // sing-box (WireGuard endpoint): reject rule, same list.
        let conf = format!(
            "[Interface]\nPrivateKey = {WG_PRIV}\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = {WG_PUB}\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let wg = parse_wireguard_conf("WG", &conf).unwrap();
        let cfg = generate_singbox(&wg, &opts).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let ad = rules
            .iter()
            .position(|r| r.to_string().contains("doubleclick.net"))
            .unwrap();
        assert_eq!(rules[ad]["action"], "reject");
        assert_eq!(
            rules[ad]["domain_suffix"].as_array().unwrap().len(),
            adblock::DOMAINS.len()
        );
        let custom = rules
            .iter()
            .position(|r| r.to_string().contains("example.com"))
            .unwrap();
        assert!(ad < custom);
        // Off: no ad rule in either engine.
        let off = GenOptions::default();
        let cfg = generate_xray(&vless, &off).unwrap();
        assert!(!cfg.to_string().contains("doubleclick"));
        let cfg = generate_singbox(&wg, &off).unwrap();
        assert!(!cfg.to_string().contains("doubleclick"));
    }

    #[test]
    fn xray_api_stats_inbound_loopback_and_first_rule() {
        let p = profile(Protocol::Vless, &[("security", "tls")]);
        // Default port, TUN and proxy mode alike.
        for mode in [Mode::Tun, Mode::Proxy] {
            let opts = GenOptions {
                mode,
                ..GenOptions::default()
            };
            let cfg = generate_xray(&p, &opts).unwrap();
            let api_in = cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["tag"] == "api")
                .expect("api inbound");
            assert_eq!(api_in["listen"], "127.0.0.1");
            assert_eq!(api_in["port"], 10085);
            assert_eq!(api_in["protocol"], "dokodemo-door");
            assert_eq!(
                cfg["api"],
                json!({ "tag": "api", "services": ["StatsService"] })
            );
            // Loopback outbound present; proxy stays the default
            // (first) outbound.
            let outbounds = cfg["outbounds"].as_array().unwrap();
            assert_eq!(outbounds[0]["tag"], "proxy");
            let api_out = outbounds
                .iter()
                .find(|o| o["tag"] == "api")
                .expect("api outbound");
            assert_eq!(api_out["protocol"], "loopback");
            // API rule is first, ahead of DNS/user/Iran rules.
            let rules = cfg["routing"]["rules"].as_array().unwrap();
            assert_eq!(rules[0]["inboundTag"], json!(["api"]));
            assert_eq!(rules[0]["outboundTag"], "api");
            // Stats + policy counters the API reads.
            assert_eq!(cfg["stats"], json!({}));
            let system = &cfg["policy"]["system"];
            assert_eq!(system["statsInboundUplink"], true);
            assert_eq!(system["statsInboundDownlink"], true);
            assert_eq!(system["statsOutboundUplink"], true);
            assert_eq!(system["statsOutboundDownlink"], true);
        }
        // Custom port is honoured; Share VPN never widens it.
        let opts = GenOptions {
            api_port: 19085,
            share_lan: true,
            share_http: true,
            iran_mode: true,
            routing_rules: vec![rule(RouteKind::Domain, "example.com", RouteAction::Direct)],
            ..GenOptions::default()
        };
        let cfg = generate_xray(&p, &opts).unwrap();
        let api_in = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "api")
            .unwrap();
        assert_eq!(api_in["port"], 19085);
        assert_eq!(api_in["listen"], "127.0.0.1");
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"], json!(["api"]));
        assert_eq!(rules[0]["outboundTag"], "api");
    }

    #[test]
    fn singbox_clash_api_loopback_no_secret() {
        // Outbound family (Hysteria2), default port.
        let hy2 = profile(Protocol::Hysteria2, &[("sni", "srv.example.com")]);
        let cfg = generate_singbox(&hy2, &GenOptions::default()).unwrap();
        let clash = &cfg["experimental"]["clash_api"];
        assert_eq!(clash["external_controller"], "127.0.0.1:10085");
        assert!(clash.get("secret").is_none());
        // Endpoint family (WireGuard), custom port, proxy mode +
        // share: controller stays loopback with no secret.
        let conf = format!(
            "[Interface]\nPrivateKey = {WG_PRIV}\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = {WG_PUB}\nEndpoint = srv.example.com:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let wg = parse_wireguard_conf("WG", &conf).unwrap();
        let opts = GenOptions {
            mode: Mode::Proxy,
            api_port: 19086,
            share_lan: true,
            share_http: true,
            ..GenOptions::default()
        };
        let cfg = generate_singbox(&wg, &opts).unwrap();
        let clash = &cfg["experimental"]["clash_api"];
        assert_eq!(clash["external_controller"], "127.0.0.1:19086");
        assert!(clash.get("secret").is_none());
        assert!(!cfg.to_string().contains("0.0.0.0:19086"));
    }

    #[test]
    fn gen_options_default_and_serde() {
        let opts = GenOptions::default();
        assert_eq!(opts.mode, Mode::Tun);
        assert_eq!(opts.socks_port, 10808);
        assert_eq!(opts.http_port, 8080);
        assert_eq!(opts.api_port, 10085);
        assert_eq!(opts.api_port, DEFAULT_API_PORT);
        // Older stored options without apiPort get the default.
        let parsed: GenOptions = serde_json::from_str(r#"{"mode":"proxy"}"#).unwrap();
        assert_eq!(parsed.mode, Mode::Proxy);
        assert_eq!(parsed.socks_port, 10808);
        assert_eq!(parsed.api_port, 10085);
        assert!(!parsed.share_lan && !parsed.share_http);
        assert_eq!(parsed.tls_fragment, TlsFragmentMode::Off);
        let parsed: GenOptions = serde_json::from_str(r#"{"apiPort":19085}"#).unwrap();
        assert_eq!(parsed.api_port, 19085);
    }
}
