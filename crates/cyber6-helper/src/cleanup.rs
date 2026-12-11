//! Pure planning/classification for self-healing cleanup and
//! disconnecting other VPNs (v0.2.4 parts B+C).
//!
//! User orders behind this module:
//! - Sometimes Connection Failed and then it will not connect at
//!   all: stale Cyber6 state from a previous run/crash (leftover
//!   core processes holding 10808/8080, split-default routes, DNS
//!   on a dead adapter, a helper session the UI lost track of)
//!   must be cleaned on app entry and before connect, and one
//!   bounded automatic retry must absorb a transient stage
//!   failure. Never fake Connected; manual cancel stays blue.
//! - Whenever entering the app, if another VPN is connected on
//!   the system, disconnect it completely (no prompt). The same
//!   runs before connect. Coverage, honestly:
//!   * Windows RAS/VPN connections (built-in IKEv2/L2TP/SSTP/
//!     PPTP and any client dialing through RAS): enumerated and
//!     hung up via RasEnumConnections/RasHangUp.
//!   * Known third-party tunnel services that are running:
//!     `WireGuardTunnel$*`, OpenVPN service/interactive, and the
//!     curated daemon list in [`is_other_vpn_service`]. Stopping
//!     is a plain service stop; the start type is never changed,
//!     so the other client can start it again itself.
//!   * Foreign TUN/TAP/Wintun adapters still carrying traffic
//!     after RAS/services are down — an IPv4 *or IPv6*
//!     default-ish route (families keyed by their own interface
//!     indexes), a global-unicast tunnel address, or a DNS
//!     override: disabled via SetupAPI (persistent until
//!     re-enabled in Windows Settings / by that client; the
//!     only way to guarantee a client with no RAS entry and no
//!     known service stops carrying traffic). Idle tunnel
//!     adapters carrying none of those are left alone, as are
//!     physical adapters (Ethernet/Wi-Fi/WWAN, Hyper-V/VMware
//!     virtual Ethernet) and Cyber6's own `Cyber6`/`usque`.
//!   * System-proxy-mode VPN leftovers: WinINET proxy enabled
//!     pointing at a loopback proxy that is not Cyber6's is
//!     disabled (values kept, so that client can re-enable).
//!     A non-loopback proxy (user/corporate) is never touched.
//!   * Not covered: a proxy-mode VPN whose leftover proxy is
//!     not loopback or not WinINET; split-tunnel TUNs carrying
//!     no default route, no global address and no DNS override
//!     with no known service/RAS entry; clients that
//!     immediately auto-reconnect themselves (we disconnect
//!     once per entry / connect attempt, we do not fight them
//!     in a loop).
//! - Sequencing is verification-based, not fixed sleeps: each
//!   step waits (bounded) until the OS state it needs is
//!   actually observed — RAS empty, service stopped, adapter
//!   gone/down, routes gone, ports free — and logs honestly
//!   when verification times out.
//!
//! Everything here is platform-independent and unit-tested on
//! Linux; `windows::cleanup` only translates these decisions
//! into Win32 calls. No console tool is spawned anywhere.

use crate::manager::Stage;

/// What one prepare pass should do. `own_stale` cleans Cyber6's
/// own leftovers and is only allowed when no live Cyber6 session
/// exists (killing "leftover" cores while connected would kill
/// the live tunnel). `other_vpns` disconnects foreign VPNs and
/// is safe even while Cyber6 is up (entry while connected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrepareOptions {
    pub own_stale: bool,
    pub other_vpns: bool,
    /// Clear a foreign system-proxy-mode VPN leftover (WinINET
    /// proxy enabled pointing at a loopback proxy that is not
    /// Cyber6's). The manager turns this off while Cyber6's own
    /// proxy-mode session is live — that proxy is ours.
    pub foreign_system_proxy: bool,
}

impl PrepareOptions {
    pub const ENTRY: Self = PrepareOptions {
        own_stale: true,
        other_vpns: true,
        foreign_system_proxy: true,
    };
    pub const ENTRY_WHILE_CONNECTED: Self = PrepareOptions {
        own_stale: false,
        other_vpns: true,
        foreign_system_proxy: true,
    };
    pub const BEFORE_CONNECT: Self = PrepareOptions {
        own_stale: true,
        other_vpns: true,
        foreign_system_proxy: true,
    };
    /// Helper service startup: own leftovers only. Disconnecting
    /// other VPNs is ordered for app entry / before connect, not
    /// for every helper (re)start at boot.
    pub const HELPER_STARTUP: Self = PrepareOptions {
        own_stale: true,
        other_vpns: false,
        foreign_system_proxy: false,
    };
}

/// One network adapter as enumerated by the platform layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
    pub if_type: u32,
    pub up: bool,
    pub interface_index: u32,
    /// IPv6 interface index. Windows numbers the two stacks
    /// separately (`Ipv6IfIndex`); keying IPv6 routes by the
    /// IPv4 index was a root cause of the v0.2.4 miss where a
    /// foreign tunnel kept carrying IPv6 traffic (FR exit)
    /// while cleanup reported the default route verified.
    pub interface_index_v6: u32,
    /// `NetworkGuid` formatted `{xxxxxxxx-...}` (lowercase).
    pub guid: String,
    /// Carries an IPv4 default-ish route: 0.0.0.0/0 or the
    /// split-default pair 0.0.0.0/1 + 128.0.0.0/1.
    pub has_default_route_v4: bool,
    /// Carries an IPv6 default-ish route: ::/0 or the
    /// split-default pair ::/1 + 8000::/1.
    pub has_default_route_v6: bool,
    /// Has a global-unicast address assigned (a live tunnel
    /// endpoint address, not ULA/link-local/private). A foreign
    /// tunnel that is up with a global address is carrying (or
    /// ready to carry) traffic even when its routes are
    /// split-tunnel shaped and no default route exists.
    pub has_global_unicast: bool,
    /// DNS servers configured on the adapter. On a foreign
    /// tunnel adapter this is a DNS override: name resolution
    /// is being steered into that tunnel even without a
    /// default route.
    pub dns_servers: Vec<std::net::IpAddr>,
}

impl AdapterInfo {
    pub fn has_default_route(&self) -> bool {
        self.has_default_route_v4 || self.has_default_route_v6
    }

    pub fn has_dns_override(&self) -> bool {
        !self.dns_servers.is_empty()
    }
}

pub const IF_TYPE_ETHERNET: u32 = 6;
pub const IF_TYPE_PPP: u32 = 23;
pub const IF_TYPE_LOOPBACK: u32 = 24;
pub const IF_TYPE_PROP_VIRTUAL: u32 = 53;
pub const IF_TYPE_WIFI: u32 = 71;
pub const IF_TYPE_TUNNEL: u32 = 131;
pub const IF_TYPE_WWAN_PP: u32 = 243;
pub const IF_TYPE_WWAN_PP2: u32 = 244;

/// Cyber6's own adapter names (sing-box/hev create `Cyber6`,
/// usque creates `usque`). Never treated as foreign.
pub fn is_own_adapter(name: &str) -> bool {
    let name = name.trim();
    name.eq_ignore_ascii_case(crate::manager::TUNNEL_ADAPTER_NAME)
        || name.eq_ignore_ascii_case("usque")
}

/// Description/name markers of TUN/TAP/Wintun VPN adapters.
/// Deliberately specific: generic "virtual" would match Hyper-V
/// and VMware Ethernet adapters, which are not VPNs and must
/// never be disabled.
const TUNNEL_MARKERS: &[&str] = &[
    "wintun",
    "wireguard",
    "openvpn",
    "tap-windows",
    "tap adapter",
    "tun adapter",
    "tunnel adapter",
    "nordlynx",
    "expressvpn",
    "protonvpn",
    "proton vpn",
    "surfshark",
    "mullvad",
    "tailscale",
    "zerotier",
    "hamachi",
    "anyconnect",
    "globalprotect",
    "forticlient",
    "fortinet",
    "pulse secure",
    "checkpoint",
    "check point",
    "sonicwall",
    "juniper",
    "cloudflare warp",
    "warp",
    "amnezia",
    "sing-box",
    "singbox",
    "xray",
    "v2ray",
    "clash",
    "nekobox",
    "hiddify",
    "windscribe",
    "cyberghost",
    "ipvanish",
    "hotspot shield",
    "private internet access",
    "psiphon",
    "outline",
    "shadowsocks",
    "softether",
    "astrill",
    "purevpn",
    "torguard",
    "vyprvpn",
    "ivpn",
    "airvpn",
    "azirevpn",
    "ovpn",
    "vpn adapter",
    "vpn tunnel",
    "virtual private network",
];

/// Is this a foreign TUN/TAP/Wintun-style adapter (regardless of
/// routes)? Physical types are excluded first, so a Wi-Fi
/// adapter whose vendor name happens to contain a marker can
/// never be classified as a tunnel.
pub fn is_foreign_tunnel_adapter(adapter: &AdapterInfo) -> bool {
    if is_own_adapter(&adapter.name) {
        return false;
    }
    let name = adapter.name.to_lowercase();
    let desc = adapter.description.to_lowercase();
    // Marker first: TAP-Windows adapters commonly report
    // IF_TYPE_ETHERNET, so the physical-type exclusion below
    // must not veto an explicit tunnel marker.
    if TUNNEL_MARKERS
        .iter()
        .any(|marker| name.contains(marker) || desc.contains(marker))
    {
        return true;
    }
    if matches!(
        adapter.if_type,
        IF_TYPE_ETHERNET | IF_TYPE_WIFI | IF_TYPE_WWAN_PP | IF_TYPE_WWAN_PP2 | IF_TYPE_LOOPBACK
    ) {
        return false;
    }
    // PPP / tunnel / proprietary-virtual interfaces with no
    // recognisable marker are still tunnel-shaped; the caller
    // only acts when they carry a default-ish route, and RAS
    // hang-up has already had first chance at PPP VPNs.
    matches!(
        adapter.if_type,
        IF_TYPE_PPP | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
    )
}

/// Why a foreign tunnel adapter must be disabled, for the LOG
/// line naming it. `None` = leave it alone: down, physical,
/// Cyber6's own, or an idle tunnel adapter with no default
/// route (either family), no global address, and no DNS
/// override — it is not carrying anything.
pub fn disable_reason(adapter: &AdapterInfo) -> Option<&'static str> {
    if !adapter.up || !is_foreign_tunnel_adapter(adapter) {
        return None;
    }
    if adapter.has_default_route_v4 && adapter.has_default_route_v6 {
        Some("owns the IPv4+IPv6 default routes")
    } else if adapter.has_default_route_v4 {
        Some("owns the IPv4 default route")
    } else if adapter.has_default_route_v6 {
        // The v0.2.4 screenshot shape: IPv4 looked clean while
        // the foreign tunnel still carried IPv6.
        Some("owns the IPv6 default route")
    } else if adapter.has_global_unicast {
        Some("is up with a global-unicast tunnel address")
    } else if adapter.has_dns_override() {
        Some("overrides DNS")
    } else {
        None
    }
}

/// Adapters to disable: foreign tunnels still carrying traffic
/// (default route either family, global address, or DNS
/// override) after RAS + services were disconnected.
pub fn adapters_to_disable(adapters: &[AdapterInfo]) -> Vec<&AdapterInfo> {
    adapters
        .iter()
        .filter(|a| disable_reason(a).is_some())
        .collect()
}

/// Is `ip` a global-unicast address (publicly routable)?
/// Manual ranges: `IpAddr::is_global` is unstable. Private,
/// CGNAT, loopback, link-local, ULA, multicast, documentation
/// and reserved space are all excluded, so a split-tunnel
/// overlay address (Tailscale 100.64/10, ZeroTier RFC1918,
/// WireGuard ULA) does not by itself condemn an adapter.
pub fn is_global_unicast(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(a == 0
                || a == 10
                || (a == 100 && (64..=127).contains(&b))
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 0 && c == 2)
                || (a == 192 && b == 88 && c == 99)
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || a >= 224)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_unicast(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // Global unicast is 2000::/3 minus documentation.
            (seg[0] & 0xe000) == 0x2000 && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

/// Bounded verification wait: poll `check` until it reports
/// the desired end state or `timeout` expires, returning
/// whether the state was verified. This replaces fixed sleeps
/// in cleanup sequencing — the next step starts as soon as
/// the OS actually reached the state (adapter gone, routes
/// gone, ports free), and a state that never arrives is
/// reported honestly after the bound instead of assumed.
pub fn wait_until(
    timeout: std::time::Duration,
    interval: std::time::Duration,
    mut check: impl FnMut() -> bool,
) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(interval));
    }
}

/// Known third-party VPN tunnel services. Matching is on the
/// service name (and, for a few, the display name) and only
/// running services are stopped by the caller. Cyber6's own
/// helper is explicitly excluded even if a future rename ever
/// collided with a pattern.
pub fn is_other_vpn_service(service_name: &str, display_name: &str) -> bool {
    let name = service_name.trim().to_lowercase();
    let display = display_name.trim().to_lowercase();
    if name == "cyber6helper" || name.starts_with("cyber6") {
        return false;
    }
    // WireGuard for Windows: one service per active tunnel,
    // `WireGuardTunnel$<tunnel name>`. The manager service is
    // deliberately not stopped: it does not carry traffic and
    // stopping it would only break that client's UI.
    if name.starts_with("wireguardtunnel$") {
        return true;
    }
    const EXACT: &[&str] = &[
        // OpenVPN: legacy service + interactive service.
        "openvpnservice",
        "openvpnserviceinteractive",
        "openvpnserv",
        "openvpn",
        // Daemon-style clients where the running service is the
        // tunnel owner.
        "cloudflarewarp",
        "cloudflare warp",
        "mullvad vpn",
        "mullvadvpn",
        "tailscale",
        "zerotieroneservice",
        "expressvpn service",
        "expressvpnservice",
        "protonvpn service",
        "protonvpnservice",
        "nordvpn-service",
        "nordvpnservice",
        "surfshark vpn",
        "surfsharkservice",
        "windscribeservice",
        "windscribe service",
        "pia-service",
        "private internet access",
        "cyberghost8",
        "cyberghost 8",
        "ipvanishservice",
        "hotspotshieldservice",
        "hsscp",
        "vpnagent", // Cisco AnyConnect
        "pangps",   // Palo Alto GlobalProtect
        "forticlient",
        "fa_scheduler",
        "pulse secure service",
        "check point endpoint security vpn",
        "cpsessionmanager",
        "sonicwall netextender",
        "nsservice",
        "f5 networks",
        "hamachi2svc",
        "logmein hamachi tunneling engine",
        "softether vpn client",
        "sevpnclient",
        "amneziavpnservice",
        "amneziawg",
        "nekobox",
        "hiddify",
        "sing-box",
        "singbox",
        "xray",
        "clash",
        "warp-svc",
        "cloudflared",
    ];
    if EXACT.contains(&name.as_str()) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "wireguardtunnel$",
        "openvpn",
        "expressvpn",
        "protonvpn",
        "nordvpn",
        "surfshark",
        "windscribe",
        "cyberghost",
        "ipvanish",
        "amnezia",
    ];
    if PREFIXES.iter().any(|p| name.starts_with(p)) {
        return true;
    }
    // Display-name fallback for services whose internal name is
    // opaque but whose display name is unambiguous.
    const DISPLAY_MARKERS: &[&str] = &[
        "wireguard tunnel",
        "openvpn",
        "cloudflare warp",
        "mullvad vpn",
        "tailscale",
        "zerotier",
        "expressvpn",
        "proton vpn",
        "nordvpn",
        "surfshark",
        "windscribe",
        "globalprotect",
        "anyconnect",
        "forticlient",
        "hamachi",
    ];
    DISPLAY_MARKERS.iter().any(|m| display.contains(m))
}

/// Is a failed connect stage worth exactly one automatic retry
/// (after re-running cleanup)? Transient/stale-state failures
/// yes; validation and honest permanent failures no — retrying
/// those only delays the real error. The stage is always named
/// in the LOG either way.
pub fn is_transient_connect_failure(stage: Stage, error: &str) -> bool {
    let error = error.to_lowercase();
    // Permanent: missing binary, bad config/validation, IPv6-only
    // server, unsupported mode. Cleanup cannot fix these.
    const PERMANENT: &[&str] = &[
        "core binary not found",
        "validation failed",
        "invalid state",
        "unsupported:",
        "not wired yet",
        "ipv4-only",
        "no usable ipv4 default gateway",
        "profile has no server endpoint",
    ];
    if PERMANENT.iter().any(|p| error.contains(p)) {
        return false;
    }
    match stage {
        Stage::ResolvingServer
        | Stage::PinningExclusionRoute
        | Stage::WaitingAdapter
        | Stage::ApplyingRoutes
        | Stage::ApplyingDns
        | Stage::ApplyingIranExclusions
        | Stage::ApplyingProcessPolicy => true,
        Stage::SpawningCore => {
            // Core exiting during startup is the classic stale
            // leftover symptom (port 10808/8080 still held,
            // adapter name still taken). Cleanup between
            // attempts is exactly what fixes it.
            error.contains("exited")
                || error.contains("already in use")
                || error.contains("bind")
                || error.contains("timed out")
                || error.contains("timeout")
        }
        _ => false,
    }
}

/// Default-route ownership per family: `(ipv4, ipv6)`.
/// `destinations` is every (destination, prefix_len) on one
/// interface (either or both families). Families are judged
/// separately — an IPv4 lower half plus an IPv6 upper half is
/// NOT a split-default pair (the old combined check could
/// both invent and miss ownership when the families were
/// keyed by the same interface index).
pub fn default_route_families(destinations: &[(std::net::IpAddr, u8)]) -> (bool, bool) {
    let family = |ipv4: bool| {
        let is_half = |dest: &std::net::IpAddr, upper: bool| match dest {
            std::net::IpAddr::V4(v4) => {
                ipv4 && v4.octets() == if upper { [128, 0, 0, 0] } else { [0, 0, 0, 0] }
            }
            std::net::IpAddr::V6(v6) => {
                if ipv4 {
                    return false;
                }
                let mut want = [0u8; 16];
                if upper {
                    want[0] = 0x80;
                }
                v6.octets() == want
            }
        };
        let has_default = destinations
            .iter()
            .any(|(dest, len)| *len == 0 && dest.is_unspecified() && dest.is_ipv4() == ipv4);
        let has_lower = destinations
            .iter()
            .any(|(dest, len)| *len == 1 && is_half(dest, false));
        let has_upper = destinations
            .iter()
            .any(|(dest, len)| *len == 1 && is_half(dest, true));
        // /0 default, or both halves of a split-default pair.
        has_default || (has_lower && has_upper)
    };
    (family(true), family(false))
}

/// Does a route set make its interface a default-route owner
/// in either family?
pub fn carries_default_route(destinations: &[(std::net::IpAddr, u8)]) -> bool {
    let (v4, v6) = default_route_families(destinations);
    v4 || v6
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn adapter(name: &str, desc: &str, if_type: u32, default: bool) -> AdapterInfo {
        AdapterInfo {
            name: name.to_string(),
            description: desc.to_string(),
            if_type,
            up: true,
            interface_index: 7,
            interface_index_v6: 9,
            guid: "{00000000-0000-0000-0000-000000000007}".to_string(),
            has_default_route_v4: default,
            has_default_route_v6: false,
            has_global_unicast: false,
            dns_servers: Vec::new(),
        }
    }

    #[test]
    fn own_and_physical_adapters_are_never_foreign_tunnels() {
        assert!(!is_foreign_tunnel_adapter(&adapter(
            "Cyber6",
            "Wintun Userspace Tunnel",
            IF_TYPE_PROP_VIRTUAL,
            true
        )));
        assert!(!is_foreign_tunnel_adapter(&adapter(
            "usque",
            "Wintun Userspace Tunnel",
            IF_TYPE_PROP_VIRTUAL,
            true
        )));
        assert!(!is_foreign_tunnel_adapter(&adapter(
            "Wi-Fi",
            "Intel(R) Wi-Fi 6 AX201",
            IF_TYPE_WIFI,
            true
        )));
        assert!(!is_foreign_tunnel_adapter(&adapter(
            "Ethernet",
            "Realtek PCIe GbE Family Controller",
            IF_TYPE_ETHERNET,
            true
        )));
        // Hyper-V / VMware virtual Ethernet: not VPNs.
        assert!(!is_foreign_tunnel_adapter(&adapter(
            "vEthernet (Default Switch)",
            "Hyper-V Virtual Ethernet Adapter",
            IF_TYPE_ETHERNET,
            true
        )));
        assert!(!is_foreign_tunnel_adapter(&adapter(
            "VMware Network Adapter VMnet8",
            "VMware Virtual Ethernet Adapter for VMnet8",
            IF_TYPE_ETHERNET,
            false
        )));
    }

    #[test]
    fn foreign_tunnels_detected_by_marker_or_type() {
        for (name, desc, ty) in [
            ("WireGuard Tunnel", "WireGuard Tunnel", IF_TYPE_PROP_VIRTUAL),
            ("OpenVPN Wintun", "OpenVPN Data Channel Offload", 53),
            ("Local Area Connection", "TAP-Windows Adapter V9", 6),
            ("NordLynx", "NordLynx Tunnel", 53),
            ("Tailscale", "Tailscale Tunnel", 53),
            ("Some VPN", "Wintun Userspace Tunnel", 53),
            ("PPP Connection", "WAN Miniport (IKEv2)", IF_TYPE_PPP),
            (
                "Mystery",
                "Proprietary Virtual Adapter",
                IF_TYPE_PROP_VIRTUAL,
            ),
        ] {
            // TAP-Windows reports as Ethernet type on some
            // drivers; marker must win over the physical-type
            // exclusion for that one case to be caught, so it is
            // asserted separately below if this fails.
            let a = adapter(name, desc, ty, true);
            if desc.contains("TAP-Windows") {
                continue;
            }
            assert!(is_foreign_tunnel_adapter(&a), "{name}/{desc}");
        }
    }

    #[test]
    fn tap_windows_ethernet_type_is_still_a_tunnel() {
        // TAP-Windows adapters commonly report IF_TYPE_ETHERNET.
        // The marker check must run before the physical-type
        // exclusion, or OpenVPN TAP tunnels slip through.
        let a = adapter(
            "OpenVPN TAP-Windows6",
            "TAP-Windows Adapter V9 for OpenVPN Connect",
            IF_TYPE_ETHERNET,
            true,
        );
        assert!(is_foreign_tunnel_adapter(&a));
    }

    #[test]
    fn only_default_carrying_up_tunnels_are_disabled() {
        let adapters = vec![
            adapter("WireGuard Tunnel", "WireGuard Tunnel", 53, true),
            adapter("Tailscale", "Tailscale Tunnel", 53, false),
            adapter("Wi-Fi", "Intel Wi-Fi", IF_TYPE_WIFI, true),
            AdapterInfo {
                up: false,
                ..adapter("OpenVPN", "OpenVPN Wintun", 53, true)
            },
        ];
        let picked = adapters_to_disable(&adapters);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].name, "WireGuard Tunnel");
    }

    #[test]
    fn other_vpn_services_classified_and_own_excluded() {
        for (name, display) in [
            ("WireGuardTunnel$home", "WireGuard Tunnel: home"),
            ("OpenVPNService", "OpenVPN Service"),
            ("OpenVPNServiceInteractive", "OpenVPN Interactive Service"),
            ("CloudflareWARP", "Cloudflare WARP"),
            ("Tailscale", "Tailscale"),
            ("vpnagent", "Cisco AnyConnect Secure Mobility Agent"),
            ("PanGPS", "GlobalProtect Service"),
            ("SomeOpaqueName", "Mullvad VPN Service"),
        ] {
            assert!(is_other_vpn_service(name, display), "{name}");
        }
        for (name, display) in [
            ("Cyber6Helper", "Cyber6Helper"),
            ("WireGuardManager", "WireGuard Manager"),
            ("Dhcp", "DHCP Client"),
            ("Dnscache", "DNS Client"),
            ("WlanSvc", "WLAN AutoConfig"),
            ("Spooler", "Print Spooler"),
        ] {
            assert!(!is_other_vpn_service(name, display), "{name}");
        }
    }

    #[test]
    fn transient_retry_classification() {
        assert!(is_transient_connect_failure(
            Stage::WaitingAdapter,
            "timed out at stage WaitingAdapter"
        ));
        assert!(is_transient_connect_failure(
            Stage::SpawningCore,
            "core exited during startup (code Some(1))"
        ));
        assert!(is_transient_connect_failure(
            Stage::ApplyingRoutes,
            "CreateIpForwardEntry2 failed (Win32 error 5010)"
        ));
        assert!(!is_transient_connect_failure(
            Stage::SpawningCore,
            "core binary not found: binaries/xray.exe"
        ));
        assert!(!is_transient_connect_failure(
            Stage::Validating,
            "validation failed: bad rule"
        ));
        assert!(!is_transient_connect_failure(
            Stage::PinningExclusionRoute,
            "no usable IPv4 default gateway found"
        ));
    }

    #[test]
    fn default_route_detection_split_and_plain() {
        let v4 = |a: u8, b: u8, c: u8, d: u8| IpAddr::from([a, b, c, d]);
        assert!(carries_default_route(&[(v4(0, 0, 0, 0), 0)]));
        assert!(carries_default_route(&[
            (v4(0, 0, 0, 0), 1),
            (v4(128, 0, 0, 0), 1)
        ]));
        assert!(!carries_default_route(&[(v4(0, 0, 0, 0), 1)]));
        assert!(!carries_default_route(&[(v4(10, 0, 0, 0), 8)]));
        assert!(!carries_default_route(&[]));
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(carries_default_route(&[(v6("::"), 0)]));
        assert!(carries_default_route(&[(v6("::"), 1), (v6("8000::"), 1)]));
        // Families judged separately: a v4 lower half plus a
        // v6 upper half is not a split-default pair, and a v6
        // default alone reports (false, true).
        assert_eq!(
            default_route_families(&[(v4(0, 0, 0, 0), 1), (v6("8000::"), 1)]),
            (false, false)
        );
        assert_eq!(default_route_families(&[(v6("::"), 0)]), (false, true));
        assert_eq!(
            default_route_families(&[(v4(0, 0, 0, 0), 0), (v6("::"), 1), (v6("8000::"), 1)]),
            (true, true)
        );
    }

    #[test]
    fn ipv6_only_global_and_dns_tunnels_are_disabled() {
        // v0.2.4 screenshot shape: no IPv4 default, IPv6 default
        // still on the foreign tunnel.
        let v6_only = AdapterInfo {
            has_default_route_v4: false,
            has_default_route_v6: true,
            ..adapter("Some VPN", "Wintun Userspace Tunnel", 53, false)
        };
        assert_eq!(
            disable_reason(&v6_only),
            Some("owns the IPv6 default route")
        );
        // Split-tunnel shaped but up with a global address.
        let global = AdapterInfo {
            has_global_unicast: true,
            ..adapter("WireGuard Tunnel", "WireGuard Tunnel", 53, false)
        };
        assert!(disable_reason(&global).is_some());
        // DNS override only.
        let dns = AdapterInfo {
            dns_servers: vec!["10.8.0.1".parse().unwrap()],
            ..adapter("OpenVPN", "OpenVPN Wintun", 53, false)
        };
        assert_eq!(disable_reason(&dns), Some("overrides DNS"));
        // Idle foreign tunnel: nothing carried, left alone.
        let idle = adapter("Tailscale", "Tailscale Tunnel", 53, false);
        assert_eq!(disable_reason(&idle), None);
        // Own/physical adapters never disabled even with every
        // signal set.
        for name_desc in [
            ("Cyber6", "Wintun Userspace Tunnel", 53),
            ("usque", "Wintun Userspace Tunnel", 53),
            ("Wi-Fi", "Intel Wi-Fi", IF_TYPE_WIFI),
            ("Ethernet", "Realtek PCIe GbE", IF_TYPE_ETHERNET),
        ] {
            let a = AdapterInfo {
                has_default_route_v6: true,
                has_global_unicast: true,
                dns_servers: vec!["1.1.1.1".parse().unwrap()],
                ..adapter(name_desc.0, name_desc.1, name_desc.2, true)
            };
            assert_eq!(disable_reason(&a), None, "{}", name_desc.0);
        }
        let all = [v6_only, global, dns, idle];
        let picked = adapters_to_disable(&all);
        assert_eq!(picked.len(), 3);
    }

    #[test]
    fn global_unicast_classification() {
        for ip in [
            "8.8.8.8",
            "193.29.139.221",
            "2606:4700:4700::1111",
            "2a01::1",
        ] {
            assert!(is_global_unicast(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.8.0.2",
            "172.16.0.2",
            "192.168.1.2",
            "100.64.0.2", // CGNAT / Tailscale
            "169.254.1.1",
            "127.0.0.1",
            "198.18.0.1", // benchmark / tun2socks
            "fdfe:dcba:9876::1",
            "fe80::1",
            "::1",
            "2001:db8::1",
            "ff02::1",
        ] {
            assert!(!is_global_unicast(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn wait_until_verifies_or_times_out() {
        use std::time::Duration;
        let mut calls = 0;
        assert!(wait_until(
            Duration::from_secs(5),
            Duration::from_millis(1),
            || {
                calls += 1;
                calls >= 3
            }
        ));
        assert_eq!(calls, 3);
        // Never-true check is bounded and honest.
        let start = std::time::Instant::now();
        assert!(!wait_until(
            Duration::from_millis(30),
            Duration::from_millis(5),
            || false
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
        // Already-true returns without sleeping.
        assert!(wait_until(Duration::ZERO, Duration::from_millis(5), || {
            true
        }));
    }
}
