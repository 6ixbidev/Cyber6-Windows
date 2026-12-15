//! Kill-switch policy: pure, platform-free state machine + the exact
//! allowlist specification the Windows WFP implementation installs.
//!
//! Semantics (mirroring Android v3.0.0):
//! - Default OFF. The user opts in per session (`kill_switch` in
//!   `StartTunnel`); with it off, nothing here ever engages.
//! - Arms only once a tunnel is *established* (`Up`). A start failure
//!   never engages it.
//! - Engages only [`GRACE`] (5 s) after an *unexpected* drop of that
//!   established tunnel. The grace window lets a fast reconnect (or a
//!   manual stop) cancel engagement before traffic is blocked.
//! - Manual stop / pause / profile switch (all reach the helper as a
//!   manual stop) never engage it, and cancel a pending grace window.
//! - Releases on: manual stop, explicit user release
//!   (`ReleaseKillSwitch` command), or a new tunnel reaching `Up`
//!   (reconnect). It deliberately stays engaged *during* a reconnect
//!   attempt — the allowlist permits the Cyber6 app, the helper and
//!   the core binaries, so the core can still reach the server while
//!   everything else stays blocked. If the reconnect fails, it stays
//!   engaged until the user releases it or stops manually.
//!
//! The manager drives this with explicit timestamps and performs the
//! returned [`Action`] on the platform layer, then confirms engagement
//! with [`KillSwitchPolicy::confirm_engaged`]. If the platform engage
//! fails, the policy stays in the grace state past its deadline, so
//! the next [`KillSwitchPolicy::tick`] re-requests engagement (retry
//! on every watchdog tick) instead of silently giving up.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Delay between an unexpected drop and engagement (Android: 5 s).
pub const GRACE: Duration = Duration::from_secs(5);

/// What the manager must do on the platform layer after an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    /// Install the WFP filters now; call `confirm_engaged` on success.
    Engage,
    /// Remove the WFP filters now.
    Disengage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// No session, or session has the kill switch disabled.
    Off,
    /// Established tunnel with the kill switch enabled.
    Armed,
    /// Unexpected drop happened; engage at `deadline` unless cancelled.
    /// `engage_requested` is true once an Engage action was handed out
    /// and not yet confirmed (platform failure => tick retries).
    Grace {
        deadline: Instant,
        engage_requested: bool,
    },
    /// Filters confirmed installed on the platform layer.
    Engaged,
}

#[derive(Debug, Clone)]
pub struct KillSwitchPolicy {
    state: State,
}

impl Default for KillSwitchPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl KillSwitchPolicy {
    /// Default OFF (Android default).
    pub fn new() -> Self {
        KillSwitchPolicy { state: State::Off }
    }

    pub fn is_engaged(&self) -> bool {
        self.state == State::Engaged
    }

    /// Grace window pending or engagement requested-but-unconfirmed.
    pub fn is_pending(&self) -> bool {
        matches!(self.state, State::Grace { .. })
    }

    pub fn is_armed(&self) -> bool {
        self.state == State::Armed
    }

    /// A tunnel reached `Up`. Arms iff `enabled`. If filters were
    /// engaged (or pending) from a previous drop, a successful
    /// reconnect releases them.
    pub fn session_established(&mut self, enabled: bool) -> Action {
        let was_blocking = matches!(self.state, State::Engaged | State::Grace { .. });
        self.state = if enabled { State::Armed } else { State::Off };
        if was_blocking {
            Action::Disengage
        } else {
            Action::None
        }
    }

    /// The established tunnel's core died without a manual stop.
    /// Starts the grace window iff armed; otherwise a no-op (in
    /// particular: disabled, or never established, never engages).
    pub fn unexpected_drop(&mut self, now: Instant) -> Action {
        if self.state == State::Armed {
            self.state = State::Grace {
                deadline: now + GRACE,
                engage_requested: false,
            };
        }
        Action::None
    }

    /// Watchdog tick. Hands out `Engage` once the grace deadline has
    /// passed, and again on every later tick until the manager
    /// confirms engagement (so a transient WFP failure is retried,
    /// never silently dropped).
    pub fn tick(&mut self, now: Instant) -> Action {
        if let State::Grace {
            deadline,
            engage_requested,
        } = &mut self.state
        {
            if now >= *deadline {
                *engage_requested = true;
                return Action::Engage;
            }
        }
        Action::None
    }

    /// Platform confirmed the filters are installed.
    pub fn confirm_engaged(&mut self) {
        if matches!(self.state, State::Grace { .. }) {
            self.state = State::Engaged;
        }
    }

    /// Manual stop / pause / switch. Never engages; cancels a pending
    /// grace window; releases engaged filters.
    pub fn manual_stop(&mut self) -> Action {
        self.release()
    }

    /// Explicit user release (`ReleaseKillSwitch` command), e.g. the
    /// "release kill switch" button while `Failed`. Same release
    /// semantics as manual stop, without touching tunnel state.
    pub fn explicit_release(&mut self) -> Action {
        self.release()
    }

    fn release(&mut self) -> Action {
        let was_engaged = self.state == State::Engaged;
        self.state = State::Off;
        if was_engaged {
            Action::Disengage
        } else {
            Action::None
        }
    }
}

// ---------------------------------------------------------------------
// Allowlist specification (single source of truth).
//
// While engaged, the WFP implementation installs, at
// FWPM_LAYER_ALE_AUTH_CONNECT_V4 and _V6, permit filters (higher
// weight) for exactly the rules below plus one block-all filter
// (lower weight) per layer. Anything not listed is blocked for new
// outbound connections. Notes:
// - DNS: no public-DNS permit. DNS is reachable only via the tunnel
//   interface (rule `TunnelInterface`), loopback, or a LAN/private
//   resolver (the private-range rules) — "DNS only via tunnel" for
//   public resolvers, exactly as specified.
// - DHCP: broadcast/multicast server address + UDP server port, plus
//   unicast renewal to a LAN server is covered by the private ranges.
// - Existing established flows are not torn down by
//   ALE_AUTH_CONNECT (it authorizes new connects / reauthorization);
//   that is a known WFP limitation, documented in
//   `windows::killswitch`.
// ---------------------------------------------------------------------

/// One permit rule. The Windows layer translates each rule into one
/// WFP filter per applicable layer (v4 rules on the v4 layer, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowRule {
    /// Outbound to an IPv4 network (address, prefix length).
    Ipv4Network(Ipv4Addr, u8),
    /// Outbound to an IPv6 network (address, prefix length).
    Ipv6Network(Ipv6Addr, u8),
    /// Outbound UDP to an exact IPv4 address + remote port (DHCP).
    Ipv4UdpPort(Ipv4Addr, u16),
    /// Outbound UDP to an exact IPv6 address + remote port (DHCPv6).
    Ipv6UdpPort(Ipv6Addr, u16),
    /// Any outbound connection whose local interface is the Cyber6
    /// tunnel adapter (resolved to its LUID at engage time; skipped
    /// with a log line if the adapter no longer exists after a drop —
    /// the core/app permits below still allow reconnect, and the
    /// filters are released when the new tunnel reaches `Up`).
    TunnelInterface,
    /// Any outbound connection from one of the fixed Cyber6 binaries
    /// (UI, helper, cores), matched by WFP app ID from the fixed
    /// install paths. The concrete paths are supplied by the platform
    /// layer; see [`APP_BINARY_NAMES`] / [`CORE_BINARY_NAMES`].
    Cyber6Apps,
}

/// UI + helper binaries permitted by app ID (install dir).
pub const APP_BINARY_NAMES: [&str; 2] = ["Cyber6.exe", "Cyber6.exe --helper-service"];
/// Core binaries permitted by app ID (`binaries/` under install dir).
/// Must match `cyber6-core`'s `CoreKind::exe_name` values.
pub const CORE_BINARY_NAMES: [&str; 4] = [
    "xray.exe",
    "sing-box.exe",
    "usque.exe",
    "hev-socks5-tunnel.exe",
];

/// The exact permit list, in documentation order. This is the whole
/// allowlist — the Windows implementation installs nothing else.
pub const ALLOWLIST: &[AllowRule] = &[
    // Loopback.
    AllowRule::Ipv4Network(Ipv4Addr::new(127, 0, 0, 0), 8),
    AllowRule::Ipv6Network(Ipv6Addr::LOCALHOST, 128),
    // LAN / private / link-local (also covers LAN DNS + DHCP unicast).
    AllowRule::Ipv4Network(Ipv4Addr::new(10, 0, 0, 0), 8),
    AllowRule::Ipv4Network(Ipv4Addr::new(172, 16, 0, 0), 12),
    AllowRule::Ipv4Network(Ipv4Addr::new(192, 168, 0, 0), 16),
    AllowRule::Ipv4Network(Ipv4Addr::new(169, 254, 0, 0), 16),
    AllowRule::Ipv6Network(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    AllowRule::Ipv6Network(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    // DHCP broadcast / DHCPv6 multicast server.
    AllowRule::Ipv4UdpPort(Ipv4Addr::new(255, 255, 255, 255), 67),
    AllowRule::Ipv6UdpPort(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x1, 0x2), 547),
    // Tunnel interface + Cyber6's own processes.
    AllowRule::TunnelInterface,
    AllowRule::Cyber6Apps,
];

#[cfg(test)]
mod tests {
    use super::*;

    fn armed() -> KillSwitchPolicy {
        let mut p = KillSwitchPolicy::new();
        assert_eq!(p.session_established(true), Action::None);
        p
    }

    fn engaged() -> (KillSwitchPolicy, Instant) {
        let mut p = armed();
        let t0 = Instant::now();
        assert_eq!(p.unexpected_drop(t0), Action::None);
        assert_eq!(p.tick(t0 + GRACE), Action::Engage);
        p.confirm_engaged();
        assert!(p.is_engaged());
        (p, t0)
    }

    #[test]
    fn default_off_never_engages() {
        let mut p = KillSwitchPolicy::new();
        let t0 = Instant::now();
        // Drop without any session, and with a disabled session.
        assert_eq!(p.unexpected_drop(t0), Action::None);
        assert_eq!(p.tick(t0 + GRACE * 2), Action::None);
        assert_eq!(p.session_established(false), Action::None);
        assert_eq!(p.unexpected_drop(t0), Action::None);
        assert_eq!(p.tick(t0 + GRACE * 2), Action::None);
        assert!(!p.is_engaged() && !p.is_pending() && !p.is_armed());
    }

    #[test]
    fn grace_timing_exactly_five_seconds() {
        assert_eq!(GRACE, Duration::from_secs(5));
        let mut p = armed();
        let t0 = Instant::now();
        p.unexpected_drop(t0);
        assert!(p.is_pending());
        assert_eq!(p.tick(t0), Action::None);
        assert_eq!(p.tick(t0 + GRACE - Duration::from_millis(1)), Action::None);
        assert_eq!(p.tick(t0 + GRACE), Action::Engage);
        // Unconfirmed (platform failure): tick retries.
        assert_eq!(p.tick(t0 + GRACE + Duration::from_secs(2)), Action::Engage);
        assert!(!p.is_engaged());
        p.confirm_engaged();
        assert!(p.is_engaged());
        // Once engaged, tick is quiet.
        assert_eq!(p.tick(t0 + GRACE * 3), Action::None);
    }

    #[test]
    fn manual_stop_during_grace_cancels_and_never_engages() {
        let mut p = armed();
        let t0 = Instant::now();
        p.unexpected_drop(t0);
        assert_eq!(p.manual_stop(), Action::None); // nothing installed yet
        assert_eq!(p.tick(t0 + GRACE * 2), Action::None);
        assert!(!p.is_engaged());
    }

    #[test]
    fn manual_stop_while_armed_or_engaged() {
        let mut p = armed();
        assert_eq!(p.manual_stop(), Action::None);
        let (mut p, _) = engaged();
        assert_eq!(p.manual_stop(), Action::Disengage);
        assert!(!p.is_engaged());
        // Idempotent.
        assert_eq!(p.manual_stop(), Action::None);
    }

    #[test]
    fn explicit_release_paths() {
        // Engaged -> disengage.
        let (mut p, _) = engaged();
        assert_eq!(p.explicit_release(), Action::Disengage);
        // Pending grace -> cancelled, nothing to remove.
        let mut p = armed();
        let t0 = Instant::now();
        p.unexpected_drop(t0);
        assert_eq!(p.explicit_release(), Action::None);
        assert_eq!(p.tick(t0 + GRACE * 2), Action::None);
        // Armed/off -> no-op.
        let mut p = armed();
        assert_eq!(p.explicit_release(), Action::None);
        assert!(!p.is_armed());
    }

    #[test]
    fn reconnect_releases_only_when_established() {
        let (mut p, _) = engaged();
        // A failed reconnect attempt does not touch the policy: still
        // engaged (manager only calls session_established on Up).
        assert!(p.is_engaged());
        assert_eq!(p.session_established(true), Action::Disengage);
        assert!(p.is_armed() && !p.is_engaged());
        // Reconnect with the option now disabled: disengage + off.
        let (mut p, _) = engaged();
        assert_eq!(p.session_established(false), Action::Disengage);
        assert!(!p.is_armed());
        // Grace cancelled by a fast reconnect reaching Up.
        let mut p = armed();
        let t0 = Instant::now();
        p.unexpected_drop(t0);
        assert_eq!(p.session_established(true), Action::Disengage);
        assert_eq!(p.tick(t0 + GRACE * 2), Action::None);
    }

    #[test]
    fn second_drop_after_rearm_engages_again() {
        let (mut p, t0) = engaged();
        assert_eq!(p.session_established(true), Action::Disengage);
        let t1 = t0 + Duration::from_secs(60);
        p.unexpected_drop(t1);
        assert_eq!(p.tick(t1 + GRACE), Action::Engage);
        p.confirm_engaged();
        assert!(p.is_engaged());
    }

    #[test]
    fn allowlist_is_exactly_the_documented_rules() {
        // Guard against silent allowlist widening: any change here is
        // a deliberate, reviewed change to this test + docs.
        assert_eq!(ALLOWLIST.len(), 12);
        assert!(ALLOWLIST.contains(&AllowRule::TunnelInterface));
        assert!(ALLOWLIST.contains(&AllowRule::Cyber6Apps));
        assert!(ALLOWLIST.contains(&AllowRule::Ipv4UdpPort(
            Ipv4Addr::new(255, 255, 255, 255),
            67
        )));
        // No public DNS permit, no 0.0.0.0/0, no ::/0.
        for rule in ALLOWLIST {
            match rule {
                AllowRule::Ipv4Network(addr, prefix) => {
                    assert!(*prefix > 0, "wildcard v4 permit {addr}/{prefix}");
                    assert!(
                        addr.is_private() || addr.is_loopback() || addr.is_link_local(),
                        "public v4 permit {addr}/{prefix}"
                    );
                }
                AllowRule::Ipv6Network(addr, prefix) => {
                    assert!(*prefix > 0, "wildcard v6 permit {addr}/{prefix}");
                }
                AllowRule::Ipv4UdpPort(_, port) | AllowRule::Ipv6UdpPort(_, port) => {
                    assert_ne!(*port, 53, "public DNS must not be permitted");
                }
                _ => {}
            }
        }
        assert_eq!(
            APP_BINARY_NAMES,
            ["Cyber6.exe", "Cyber6.exe --helper-service"]
        );
        assert_eq!(CORE_BINARY_NAMES.len(), 4);
    }
}
