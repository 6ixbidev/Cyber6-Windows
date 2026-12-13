//! Tunnel manager state machine (platform-independent core).
//!
//! States: `Idle -> Starting -> Up -> Stopping -> Idle`, with `Failed`
//! reachable from `Starting` (any step error) and from `Up` (core died
//! unexpectedly, detected by [`TunnelManager::poll`]).
//!
//! Start order (each step stage-logged, hard timeouts passed to the
//! platform layer):
//! 1. resolve server host to an IP,
//! 2. pin the loop-prevention exclusion route for that IP via the
//!    physical gateway (before any default route moves),
//! 3. spawn the core via `cyber6-core`'s `Supervisor`,
//! 4. wait for the Wintun adapter, apply tunnel routes, apply DNS,
//! 5. only then report `Up` (no Connected before the tunnel is real).
//!
//! Any start failure tears down the completed steps in reverse and
//! lands in `Failed`. A start failure never engages the kill switch:
//! Android rule is that it arms only after an *established* tunnel
//! drops unexpectedly, and then only after a 5 s grace window (see
//! [`crate::killswitch_policy`]). Manual stop / pause / switch never
//! engages it and releases it; `ReleaseKillSwitch` releases it
//! explicitly; a reconnect reaching `Up` releases it (it stays
//! engaged during the reconnect attempt — the allowlist permits the
//! Cyber6 app/helper/cores, so the core can still dial out).
//!
//! Proxy mode: steps 2/4 are skipped (no TUN). After `Up`, the app
//! sends `SetSystemProxy`; the helper saves the requesting user's
//! previous WinINET values crash-safely and applies the loopback
//! HTTP proxy (see [`crate::system_proxy`] for the hive boundary).
//! Stop, unexpected drop, and helper startup (leftover recovery)
//! restore the previous values.
//!
//! Platform operations live behind [`PlatformOps`]. On non-Windows the
//! only implementation is [`UnsupportedPlatform`], which fails every
//! operation honestly — there is no fake `Up` anywhere.

use crate::cleanup::{is_transient_connect_failure, PrepareOptions};
use crate::killswitch_policy::{Action as KillSwitchAction, KillSwitchPolicy};
use crate::protocol::{validate_request, Command, Counters, Request, Response, TunnelState};
use cyber6_core::models::{Engine, RoutingRule};
use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Wintun adapter name the core config must create (helper owns
/// routes/DNS on it; core configs must not enable `auto_route`).
pub const TUNNEL_ADAPTER_NAME: &str = "Cyber6";
/// Real resolvers applied on the MASQUE (`usque`) adapter:
/// usque has no DNS capture, so system queries must reach a
/// real resolver through the tunnel (Android MASQUE parity:
/// 1.1.1.1 + 8.8.8.8 in Iran mode, 1.1.1.1 + 1.0.0.1
/// otherwise; the helper does not know Iran mode at DNS
/// time, so the pair below is used in both).
pub const TUNNEL_DNS_V4: [&str; 2] = ["1.1.1.1", "1.0.0.1"];
pub const TUNNEL_DNS_V6: &str = "2606:4700:4700::1111";
/// Virtual resolver applied on the Xray/sing-box adapter.
/// Both cores capture port-53 traffic regardless of its
/// destination (Xray `dns-out` rule, sing-box `hijack-dns`)
/// and answer through their split-DNS rules — Iranian names
/// via the Iranian resolver direct, the rest via DoH through
/// the tunnel. A real anycast address here (the old
/// 1.1.1.1) invites Windows' encrypted-DNS auto-upgrade to
/// turn system queries into DoH to that provider, bypassing
/// the capture and the Iran split entirely; a virtual
/// address inside the TUN addressing has no DoH template
/// and is only ever reached as plain DNS into the core.
/// Android Xray uses the same virtual address (172.19.0.2).
pub const VIRTUAL_DNS_V4: [&str; 1] = ["172.19.0.2"];
pub const VIRTUAL_DNS_V6: &str = "fdfe:dcba:9876::2";

#[derive(Debug)]
pub enum HelperError {
    /// Operation not implemented on this platform / yet. Honest stub.
    Unsupported(String),
    Validation(String),
    InvalidState(String),
    Platform(String),
    Timeout {
        stage: Stage,
    },
}

impl std::fmt::Display for HelperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HelperError::Unsupported(m) => write!(f, "unsupported: {m}"),
            HelperError::Validation(m) => write!(f, "validation failed: {m}"),
            HelperError::InvalidState(m) => write!(f, "invalid state: {m}"),
            HelperError::Platform(m) => write!(f, "{m}"),
            HelperError::Timeout { stage } => write!(f, "timed out at stage {stage:?}"),
        }
    }
}
impl std::error::Error for HelperError {}

pub type HelperResult<T> = Result<T, HelperError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Validating,
    ResolvingServer,
    PinningExclusionRoute,
    SpawningCore,
    WaitingAdapter,
    ApplyingRoutes,
    ApplyingDns,
    Up,
    RestoringDns,
    RemovingRoutes,
    StoppingCore,
    RemovingExclusionRoute,
    EngagingKillSwitch,
    DisengagingKillSwitch,
    ApplyingSystemProxy,
    RestoringSystemProxy,
    ApplyingIranExclusions,
    RemovingIranExclusions,
    ApplyingProcessPolicy,
    ClearingProcessPolicy,
    /// Self-healing cleanup / other-VPN disconnect (entry and
    /// before connect). Detail names each item acted on.
    Cleanup,
    Paused,
    Switching,
    Idle,
    Failed,
}

#[derive(Debug, Clone)]
pub struct StageEntry {
    pub stage: Stage,
    pub at: Instant,
    /// Detail must never contain config content or credentials.
    pub detail: String,
}

/// Hard timeouts per stage, handed to the platform layer.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub resolve: Duration,
    pub route_command: Duration,
    pub adapter_wait: Duration,
    pub dns_command: Duration,
    pub stop: Duration,
    /// Whole MASQUE Iran exclusion install/remove budget
    /// (thousands of exact routes).
    pub iran_routes: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            resolve: Duration::from_secs(5),
            route_command: Duration::from_secs(10),
            adapter_wait: Duration::from_secs(20),
            dns_command: Duration::from_secs(10),
            stop: Duration::from_secs(10),
            iran_routes: Duration::from_secs(120),
        }
    }
}

/// Everything that touches the OS. Implementations must enforce the
/// supplied timeouts and must not log `config_json`.
pub trait PlatformOps {
    /// Resolve the server host. Default: system resolver, IPv4
    /// preferred (exclusion-route pinning is IPv4 in Phase 2). The
    /// system resolver offers no cancellation, so `timeout` is
    /// advisory here and documented as such.
    fn resolve_server(
        &mut self,
        host: &str,
        port: u16,
        _timeout: Duration,
    ) -> HelperResult<IpAddr> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(ip);
        }
        let addrs: Vec<IpAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| HelperError::Platform(format!("cannot resolve server host: {e}")))?
            .map(|a| a.ip())
            .collect();
        addrs
            .iter()
            .find(|ip| ip.is_ipv4())
            .or_else(|| addrs.first())
            .copied()
            .ok_or_else(|| HelperError::Platform("server host resolved to no addresses".into()))
    }

    /// Current physical default gateway (before tunnel routes move).
    fn physical_gateway(&mut self, timeout: Duration) -> HelperResult<IpAddr>;
    /// Pin `server_ip/32` via the physical gateway (loop prevention).
    fn pin_exclusion_route(
        &mut self,
        server_ip: IpAddr,
        gateway: IpAddr,
        timeout: Duration,
    ) -> HelperResult<()>;
    fn remove_exclusion_route(&mut self, server_ip: IpAddr, timeout: Duration) -> HelperResult<()>;
    /// Write the config to a helper-owned fixed path and spawn the
    /// fixed binary for `engine` via the core supervisor.
    fn spawn_core(
        &mut self,
        engine: Engine,
        config_json: &str,
        proxy_mode: bool,
        socks_port: u16,
    ) -> HelperResult<()>;
    /// Self-healing prepare (see [`crate::cleanup`]): clean
    /// Cyber6's own stale routes/DNS/adapter/processes when
    /// `own_stale`, disconnect other VPNs completely when
    /// `other_vpns`. Returns human LOG lines naming each item
    /// acted on (and honestly naming anything that could not
    /// be disconnected). Best-effort per item: one failure must
    /// not stop the rest, and must never strand networking.
    /// Default: nothing to do (non-Windows / tests).
    fn prepare(&mut self, _options: PrepareOptions) -> HelperResult<Vec<String>> {
        Ok(Vec::new())
    }
    fn stop_core(&mut self, timeout: Duration) -> HelperResult<()>;
    fn core_running(&mut self) -> bool;
    /// Block until the `Cyber6` adapter exists or `timeout` expires.
    fn wait_adapter(&mut self, timeout: Duration) -> HelperResult<()>;
    /// Install split-default routes into the tunnel adapter:
    /// IPv4 0.0.0.0/1 + 128.0.0.0/1 (must succeed) and IPv6
    /// ::/1 + 8000::/1 (best-effort — an adapter without an
    /// IPv6 stack must not fail the whole connect, but the
    /// outcome is returned as LOG notes either way, because
    /// without the IPv6 pair IPv6 egress bypasses the tunnel).
    fn apply_routes(&mut self, timeout: Duration) -> HelperResult<Vec<String>>;
    fn remove_routes(&mut self, timeout: Duration) -> HelperResult<()>;
    fn apply_dns(&mut self, timeout: Duration) -> HelperResult<()>;
    fn restore_dns(&mut self, timeout: Duration) -> HelperResult<()>;
    fn engage_kill_switch(&mut self) -> HelperResult<()>;
    fn disengage_kill_switch(&mut self) -> HelperResult<()>;
    /// The pipe layer reports the requesting client's user SID
    /// (from impersonation, never client-supplied) before each
    /// request, so system-proxy writes target that user's hive.
    /// Default: ignore (non-Windows / tests that do not care).
    fn note_client_sid(&mut self, _sid: &str) {}
    /// Save previous WinINET values crash-safely, then point the
    /// requesting user's system proxy at `127.0.0.1:http_port`.
    fn set_system_proxy(&mut self, http_port: u16) -> HelperResult<()>;
    /// Restore saved WinINET values; idempotent, and also clears a
    /// leftover saved state from a crashed previous run.
    fn restore_system_proxy(&mut self) -> HelperResult<()>;
    /// Install MASQUE Iran-mode exact exclusion routes via
    /// the physical gateway (helper-owned; usque config cannot
    /// express them). Default: honest Unsupported.
    fn apply_iran_exclusions(&mut self, _gateway: IpAddr, _timeout: Duration) -> HelperResult<()> {
        Err(HelperError::Unsupported(
            "MASQUE Iran exclusion routes are only implemented on Windows".into(),
        ))
    }
    fn remove_iran_exclusions(&mut self, _gateway: IpAddr, _timeout: Duration) -> HelperResult<()> {
        Err(HelperError::Unsupported(
            "MASQUE Iran exclusion routes are only implemented on Windows".into(),
        ))
    }
    /// Install WFP per-process app-id filters for the planned
    /// rules (see `crate::process_policy` for semantics).
    /// Default: honest Unsupported (empty plan is a no-op the
    /// manager never calls).
    fn apply_process_policy(
        &mut self,
        _plan: &[crate::process_policy::PlannedFilter],
    ) -> HelperResult<()> {
        Err(HelperError::Unsupported(
            "per-process WFP filters are only implemented on Windows".into(),
        ))
    }
    fn clear_process_policy(&mut self) -> HelperResult<()> {
        Err(HelperError::Unsupported(
            "per-process WFP filters are only implemented on Windows".into(),
        ))
    }
    /// Raw adapter counters (manager subtracts the Up baseline).
    fn counters(&mut self) -> HelperResult<Counters>;
}

/// Non-Windows platform: every operation fails honestly. Used by the
/// binary on Linux/macOS and by tests.
pub struct UnsupportedPlatform;

fn unsupported<T>(what: &str) -> HelperResult<T> {
    Err(HelperError::Unsupported(format!(
        "{what} is only implemented on Windows (Cyber6Helper service)"
    )))
}

impl PlatformOps for UnsupportedPlatform {
    fn physical_gateway(&mut self, _t: Duration) -> HelperResult<IpAddr> {
        unsupported("physical gateway discovery")
    }
    fn pin_exclusion_route(&mut self, _s: IpAddr, _g: IpAddr, _t: Duration) -> HelperResult<()> {
        unsupported("exclusion route pinning")
    }
    fn remove_exclusion_route(&mut self, _s: IpAddr, _t: Duration) -> HelperResult<()> {
        unsupported("exclusion route removal")
    }
    fn spawn_core(&mut self, _e: Engine, _c: &str, _p: bool, _socks: u16) -> HelperResult<()> {
        unsupported("core spawn")
    }
    fn stop_core(&mut self, _t: Duration) -> HelperResult<()> {
        unsupported("core stop")
    }
    fn core_running(&mut self) -> bool {
        false
    }
    fn wait_adapter(&mut self, _t: Duration) -> HelperResult<()> {
        unsupported("adapter wait")
    }
    fn apply_routes(&mut self, _t: Duration) -> HelperResult<Vec<String>> {
        unsupported("route installation")
    }
    fn remove_routes(&mut self, _t: Duration) -> HelperResult<()> {
        unsupported("route removal")
    }
    fn apply_dns(&mut self, _t: Duration) -> HelperResult<()> {
        unsupported("DNS installation")
    }
    fn restore_dns(&mut self, _t: Duration) -> HelperResult<()> {
        unsupported("DNS restore")
    }
    fn engage_kill_switch(&mut self) -> HelperResult<()> {
        unsupported("kill switch")
    }
    fn disengage_kill_switch(&mut self) -> HelperResult<()> {
        unsupported("kill switch")
    }
    fn set_system_proxy(&mut self, _port: u16) -> HelperResult<()> {
        unsupported("system proxy")
    }
    fn restore_system_proxy(&mut self) -> HelperResult<()> {
        unsupported("system proxy")
    }
    fn counters(&mut self) -> HelperResult<Counters> {
        unsupported("traffic counters")
    }
}

/// One tunnel start request (StartTunnel / SwitchTunnel
/// payload). `config_json` is secret-bearing: kept in memory
/// only while the session intent lives (pause/resume/switch
/// rollback), never logged, dropped on stop.
#[derive(Debug, Clone)]
pub struct StartRequest {
    pub engine: Engine,
    pub config_json: String,
    pub server_host: String,
    pub server_port: u16,
    pub kill_switch: bool,
    pub proxy_mode: bool,
    pub iran_mode: bool,
    pub process_rules: Vec<RoutingRule>,
    pub socks_port: u16,
}

impl StartRequest {
    /// Pre-teardown validation for switch/start: process plan
    /// must be valid and coherent with the mode, so a bad
    /// switch never kills a working tunnel.
    fn validate(&self) -> HelperResult<Vec<crate::process_policy::PlannedFilter>> {
        let plan = crate::process_policy::plan(&self.process_rules)
            .map_err(|e| HelperError::Validation(e.to_string()))?;
        if self.proxy_mode && !plan.is_empty() {
            return Err(HelperError::Validation(
                "process rules need TUN mode (no tunnel adapter in proxy mode);                  sing-box proxy profiles carry process_name in-config instead"
                    .into(),
            ));
        }
        if self.engine == Engine::SingBox && !plan.is_empty() {
            return Err(HelperError::Validation(
                "sing-box process rules belong in the config (process_name),                  not in helper processRules"
                    .into(),
            ));
        }
        Ok(plan)
    }

    fn masque_iran(&self) -> bool {
        self.engine == Engine::Usque && self.iran_mode && !self.proxy_mode
    }
}

/// Session-cumulative adapter counters from raw interface
/// counters. The baseline is captured right after the adapter
/// appears, BEFORE routes/DNS go in, so the burst of traffic
/// the route install unleashes is counted, while any counters
/// a stale same-name adapter carried from a previous session
/// are subtracted. Reported counters never decrease:
/// - baseline capture failed at start (`None`): the first
///   successful read becomes the baseline and reports zero.
///   The old `unwrap_or_default()` baseline reported the
///   adapter's whole lifetime counters as this session's
///   traffic whenever that read failed.
/// - raw counters drop below the baseline / last raw value:
///   the adapter was recreated (its statistics restart at
///   zero), so the bytes already reported become an offset
///   and counting continues from the new adapter's raw value.
///   The old saturating subtraction reported zero until the
///   new adapter's counters climbed past the old baseline —
///   frozen cards, then a jump. Bytes between the last poll
///   and the recreation are unknowable and are not invented.
#[derive(Debug, Clone, Default)]
struct CounterAccumulator {
    baseline: Option<Counters>,
    offset: Counters,
    last_raw: Option<Counters>,
    last_reported: Counters,
}

impl CounterAccumulator {
    fn with_baseline(baseline: Option<Counters>) -> Self {
        CounterAccumulator {
            baseline,
            ..Default::default()
        }
    }

    fn report(&mut self, raw: Counters) -> Counters {
        let Some(mut baseline) = self.baseline else {
            self.baseline = Some(raw);
            self.last_raw = Some(raw);
            return self.last_reported;
        };
        let reset = |raw_dir: u64, baseline_dir: u64, last_raw_dir: Option<u64>| {
            raw_dir < baseline_dir || last_raw_dir.is_some_and(|last| raw_dir < last)
        };
        if reset(
            raw.download_bytes,
            baseline.download_bytes,
            self.last_raw.map(|c| c.download_bytes),
        ) {
            self.offset.download_bytes = self.last_reported.download_bytes;
            baseline.download_bytes = 0;
        }
        if reset(
            raw.upload_bytes,
            baseline.upload_bytes,
            self.last_raw.map(|c| c.upload_bytes),
        ) {
            self.offset.upload_bytes = self.last_reported.upload_bytes;
            baseline.upload_bytes = 0;
        }
        let reported = Counters {
            download_bytes: self
                .offset
                .download_bytes
                .saturating_add(raw.download_bytes.saturating_sub(baseline.download_bytes))
                .max(self.last_reported.download_bytes),
            upload_bytes: self
                .offset
                .upload_bytes
                .saturating_add(raw.upload_bytes.saturating_sub(baseline.upload_bytes))
                .max(self.last_reported.upload_bytes),
        };
        self.baseline = Some(baseline);
        self.last_raw = Some(raw);
        self.last_reported = reported;
        reported
    }
}

#[derive(Debug, Clone)]
struct Session {
    server_ip: IpAddr,
    gateway: Option<IpAddr>,
    kill_switch: bool,
    proxy_mode: bool,
    counters: CounterAccumulator,
    // Which teardown steps are owed (set as start progresses).
    exclusion_pinned: bool,
    core_spawned: bool,
    routes_applied: bool,
    iran_exclusions_applied: bool,
    dns_applied: bool,
    process_policy_applied: bool,
}

pub struct TunnelManager<P: PlatformOps> {
    platform: P,
    state: TunnelState,
    timeouts: Timeouts,
    session: Option<Session>,
    /// Kept session intent for pause/resume and switch
    /// rollback. Set on successful start, cleared on stop.
    intent: Option<StartRequest>,
    kill_switch: KillSwitchPolicy,
    /// Platform filters believed installed (tracks disengage
    /// failures truthfully even if the policy already moved on).
    kill_switch_filters_installed: bool,
    /// WFP per-process filters believed installed (survives a
    /// failed teardown so prepare can clear the leftover).
    process_filters_installed: bool,
    system_proxy_applied: bool,
    /// Temporary ping-test bypass pins (v0.2.11), refcounted by
    /// server IP. Never contains the live session's own server
    /// (already pinned for loop prevention); cleared on unpin
    /// and on every teardown path.
    probe_pins: HashMap<IpAddr, usize>,
    /// Cleanup/other-VPN lines for the next response's
    /// `notices` (drained by `handle_request`).
    pending_notices: Vec<String>,
    /// Manager creation instant; stage-log lines carry a
    /// `+<elapsed>` timestamp so a copied LOG shows the real
    /// order/timing of state transitions, not merge time.
    created_at: Instant,
    pub log: Vec<StageEntry>,
}

impl<P: PlatformOps> TunnelManager<P> {
    pub fn new(platform: P) -> Self {
        TunnelManager {
            platform,
            state: TunnelState::Idle,
            timeouts: Timeouts::default(),
            session: None,
            intent: None,
            kill_switch: KillSwitchPolicy::new(),
            kill_switch_filters_installed: false,
            process_filters_installed: false,
            system_proxy_applied: false,
            probe_pins: HashMap::new(),
            pending_notices: Vec::new(),
            created_at: Instant::now(),
            log: Vec::new(),
        }
    }

    pub fn state(&self) -> TunnelState {
        self.state
    }

    pub fn kill_switch_engaged(&self) -> bool {
        self.kill_switch_filters_installed
    }

    pub fn kill_switch_pending(&self) -> bool {
        self.kill_switch.is_pending()
    }

    pub fn system_proxy_applied(&self) -> bool {
        self.system_proxy_applied
    }

    pub fn process_policy_applied(&self) -> bool {
        self.process_filters_installed
    }

    pub fn iran_exclusions_applied(&self) -> bool {
        self.session
            .as_ref()
            .map(|s| s.iran_exclusions_applied)
            .unwrap_or(false)
    }

    /// A paused/failed session intent is kept for ResumeTunnel.
    pub fn has_intent(&self) -> bool {
        self.intent.is_some()
    }

    /// Pipe layer: requesting client's user SID (impersonation).
    pub fn note_client_sid(&mut self, sid: &str) {
        self.platform.note_client_sid(sid);
    }

    /// Helper startup: restore a leftover system proxy from a
    /// crashed previous run (saved state file). No-op when clean.
    /// Kill-switch filters need no recovery: the WFP session is
    /// dynamic, so they died with the previous helper process.
    pub fn recover_on_startup(&mut self) -> HelperResult<()> {
        self.record(
            Stage::RestoringSystemProxy,
            "startup leftover system-proxy check",
        );
        self.platform.restore_system_proxy()?;
        self.system_proxy_applied = false;
        // Own leftovers from a crashed previous helper (core
        // processes holding 10808/8080, split-default routes,
        // DNS on a dead adapter) are cleaned now so the first
        // connect is not poisoned by them. Other VPNs are NOT
        // touched here: that is ordered for app entry / before
        // connect, not for helper startup at boot.
        self.prepare(PrepareOptions::HELPER_STARTUP);
        Ok(())
    }

    /// Run one prepare pass and record its lines for the LOG /
    /// response notices. Never fails the caller: cleanup is
    /// best-effort per item and a cleanup problem must not
    /// block a connect attempt that might still succeed; the
    /// lines say honestly what could not be done.
    pub fn prepare(&mut self, mut options: PrepareOptions) -> Vec<String> {
        // While Cyber6's own proxy-mode session is live, the
        // loopback system proxy is ours — never clear it as a
        // foreign leftover (entry cleanup while connected).
        if self.state == TunnelState::Up && self.system_proxy_applied {
            options.foreign_system_proxy = false;
        }
        let mut lines = Vec::new();
        if options.own_stale && self.session.is_none() {
            // WFP per-process filters left by a failed teardown
            // would keep filtering with no tunnel up.
            if self.process_filters_installed {
                match self.platform.clear_process_policy() {
                    Ok(()) => {
                        self.process_filters_installed = false;
                        lines.push("cleanup: cleared leftover per-process filters".to_string());
                    }
                    Err(e) => lines.push(format!(
                        "cleanup: clearing leftover per-process filters failed: {e}"
                    )),
                }
            }
            if self.system_proxy_applied {
                self.restore_system_proxy_if_applied();
            }
        }
        match self.platform.prepare(options) {
            Ok(platform_lines) => lines.extend(platform_lines),
            Err(e) => lines.push(format!("cleanup failed: {e}")),
        }
        if lines.is_empty() {
            lines.push("cleanup: no stale Cyber6 state and no other VPN connected".to_string());
        }
        for line in &lines {
            self.record(Stage::Cleanup, line.clone());
            self.pending_notices.push(line.clone());
        }
        lines
    }

    /// App-entry cleanup (user order): own stale state when no
    /// live session, other VPNs always. While Cyber6 is Up the
    /// live tunnel is never touched.
    pub fn entry_cleanup(&mut self) -> Vec<String> {
        let options = if self.state == TunnelState::Up && self.session.is_some() {
            PrepareOptions::ENTRY_WHILE_CONNECTED
        } else {
            PrepareOptions::ENTRY
        };
        self.record(
            Stage::Cleanup,
            format!(
                "app entry cleanup (state {:?}, own_stale {})",
                self.state, options.own_stale
            ),
        );
        self.prepare(options)
    }

    fn record(&mut self, stage: Stage, detail: impl Into<String>) {
        self.log.push(StageEntry {
            stage,
            at: Instant::now(),
            detail: detail.into(),
        });
        // Bounded: a long-lived service must not grow forever.
        const MAX_LOG_ENTRIES: usize = 300;
        if self.log.len() > MAX_LOG_ENTRIES {
            let excess = self.log.len() - MAX_LOG_ENTRIES;
            self.log.drain(..excess);
        }
    }

    /// Single funnel for state changes so the copied LOG always
    /// carries a timestamped state-transition trace
    /// (`state: Up -> Stopping (manual stop)`), whatever path
    /// moved the machine. Stage is derived from the target
    /// state; `why` names the path that caused it.
    fn set_state(&mut self, state: TunnelState, why: &str) {
        if self.state == state {
            return;
        }
        let stage = match state {
            TunnelState::Idle => Stage::Idle,
            TunnelState::Starting => Stage::Validating,
            TunnelState::Up => Stage::Up,
            TunnelState::Stopping => Stage::StoppingCore,
            TunnelState::Paused => Stage::Paused,
            TunnelState::Failed => Stage::Failed,
        };
        self.record(
            stage,
            format!("state: {:?} -> {:?} ({why})", self.state, state),
        );
        self.state = state;
    }

    /// Dispatch one validated IPC request. Never panics on bad input.
    pub fn handle_request(&mut self, req: &Request) -> Response {
        if let Err(e) = validate_request(req) {
            return Response::err(req.id, self.state, e.to_string());
        }
        // A dead core must be noticed even without a watchdog tick.
        self.poll();
        let mut response = self.dispatch(req);
        response.kill_switch_engaged = self.kill_switch_engaged();
        response.kill_switch_pending = self.kill_switch_pending();
        response.system_proxy_applied = self.system_proxy_applied;
        response.process_policy_applied = self.process_policy_applied();
        response.iran_exclusions_applied = self.iran_exclusions_applied();
        response.notices = std::mem::take(&mut self.pending_notices);
        let start = self.log.len().saturating_sub(80);
        response.log = self.log[start..]
            .iter()
            .map(|e| {
                format!(
                    "[+{:.3}s] {:?}: {}",
                    e.at.saturating_duration_since(self.created_at)
                        .as_secs_f64(),
                    e.stage,
                    e.detail
                )
            })
            .collect();
        response
    }

    fn dispatch(&mut self, req: &Request) -> Response {
        fn respond(id: u64, state: TunnelState, result: HelperResult<()>) -> Response {
            match result {
                Ok(()) => Response::ok(id, state),
                Err(e) => Response::err(id, state, e.to_string()),
            }
        }
        match &req.command {
            Command::Ping | Command::Status => Response::ok(req.id, self.state),
            Command::EntryCleanup => {
                self.entry_cleanup();
                Response::ok(req.id, self.state)
            }
            Command::StartTunnel {
                engine,
                config_json,
                server_host,
                server_port,
                kill_switch,
                proxy_mode,
                iran_mode,
                process_rules,
                socks_port,
            } => {
                let request = StartRequest {
                    engine: *engine,
                    config_json: config_json.clone(),
                    server_host: server_host.clone(),
                    server_port: *server_port,
                    kill_switch: *kill_switch,
                    proxy_mode: *proxy_mode,
                    iran_mode: *iran_mode,
                    process_rules: process_rules.clone(),
                    socks_port: *socks_port,
                };
                let result = self.start_with(request);
                respond(req.id, self.state, result)
            }
            Command::SwitchTunnel {
                engine,
                config_json,
                server_host,
                server_port,
                kill_switch,
                proxy_mode,
                iran_mode,
                process_rules,
                socks_port,
            } => {
                let request = StartRequest {
                    engine: *engine,
                    config_json: config_json.clone(),
                    server_host: server_host.clone(),
                    server_port: *server_port,
                    kill_switch: *kill_switch,
                    proxy_mode: *proxy_mode,
                    iran_mode: *iran_mode,
                    process_rules: process_rules.clone(),
                    socks_port: *socks_port,
                };
                let result = self.switch(request);
                respond(req.id, self.state, result)
            }
            Command::StopTunnel => {
                let result = self.stop();
                respond(req.id, self.state, result)
            }
            Command::PauseTunnel => {
                let result = self.pause();
                respond(req.id, self.state, result)
            }
            Command::ResumeTunnel => {
                let result = self.resume();
                respond(req.id, self.state, result)
            }
            Command::ReleaseKillSwitch => {
                let result = self.release_kill_switch();
                respond(req.id, self.state, result)
            }
            Command::SetSystemProxy { http_port } => {
                let result = self.set_system_proxy(*http_port);
                respond(req.id, self.state, result)
            }
            Command::RestoreSystemProxy => {
                let result = self.restore_system_proxy();
                respond(req.id, self.state, result)
            }
            Command::PinProbeRoutes { ips } => {
                let result = self.pin_probe_routes(ips);
                respond(req.id, self.state, result)
            }
            Command::UnpinProbeRoutes { ips } => {
                let result = self.unpin_probe_routes(ips);
                respond(req.id, self.state, result)
            }
            Command::TrafficCounters => match self.counters() {
                Ok(counters) => {
                    let mut resp = Response::ok(req.id, self.state);
                    resp.counters = Some(counters);
                    resp
                }
                Err(e) => Response::err(req.id, self.state, e.to_string()),
            },
        }
    }

    /// Compatibility wrapper (pre-extension signature).
    pub fn start(
        &mut self,
        engine: Engine,
        config_json: &str,
        server_host: &str,
        server_port: u16,
        kill_switch: bool,
        proxy_mode: bool,
    ) -> HelperResult<()> {
        self.start_with(StartRequest {
            engine,
            config_json: config_json.to_string(),
            server_host: server_host.to_string(),
            server_port,
            kill_switch,
            proxy_mode,
            iran_mode: false,
            process_rules: Vec::new(),
            socks_port: crate::protocol::DEFAULT_SOCKS_PORT,
        })
    }

    /// Fresh connect. NEVER rejected for state reasons: a stale
    /// Up/Paused session the UI lost track of (failed stop,
    /// crashed UI, health-fail teardown that did not land) is
    /// force-cleaned here and the connect proceeds — the old
    /// "cannot start while Up; stop first" error surfacing to
    /// the user and blocking every retry was the v0.2.4 bug.
    /// Starting/Stopping cannot be observed by a second request
    /// (dispatch is sequential), but if they ever are, the
    /// session is torn down the same way rather than erroring.
    pub fn start_with(&mut self, request: StartRequest) -> HelperResult<()> {
        // Validate before tearing anything down: a bad request
        // must not kill a working tunnel.
        request.validate()?;
        match self.state {
            TunnelState::Idle | TunnelState::Failed => {}
            stale => {
                let line = format!(
                    "connect: force-cleaning stale helper session ({stale:?}) before start"
                );
                self.record(Stage::Cleanup, line.clone());
                self.pending_notices.push(line);
                self.force_teardown_session();
                self.set_state(TunnelState::Idle, "stale session force-cleaned for connect");
            }
        }
        // Fresh connect: a failure must not leave a previous
        // session's intent resumable behind the Failed UI.
        self.start_validated(request, false)
    }

    /// Tear down whatever session exists (if any) and restore
    /// the system proxy, without touching kill-switch policy
    /// or intent. Shared by stop/pause/switch/force-clean.
    fn force_teardown_session(&mut self) {
        self.restore_system_proxy_if_applied();
        if let Some(session) = self.session.take() {
            self.teardown(&session);
        }
    }

    /// Start from Idle/Failed/Paused-with-intent-cleared-by-caller
    /// states; callers own the state guard. On success the
    /// request becomes the kept intent. On failure the previous
    /// intent is kept only when `preserve_intent_on_failure`
    /// (resume/switch-rollback may retry it); a fresh connect
    /// clears it so Resume cannot resurrect an old profile.
    fn start_validated(
        &mut self,
        request: StartRequest,
        preserve_intent_on_failure: bool,
    ) -> HelperResult<()> {
        // Validate before touching state/platform: a bad process
        // plan must not tear anything down.
        let plan = request.validate()?;
        // An engaged kill switch deliberately stays engaged during a
        // reconnect attempt (allowlist permits Cyber6 app/helper/
        // cores); it is released when the new tunnel reaches Up, or
        // by manual stop / explicit release. A failed reconnect
        // therefore leaves the user protected, not silently online.
        self.set_state(TunnelState::Starting, "connect attempt");
        self.record(
            Stage::Validating,
            format!(
                "engine {:?}, proxy_mode {}, iran_mode {}, process_rules {}, socks_port {}",
                request.engine,
                request.proxy_mode,
                request.iran_mode,
                plan.len(),
                request.socks_port
            ),
        );
        // Self-healing before every connect (incl. switch /
        // resume, which funnel through here): clean Cyber6's
        // own stale state and disconnect other VPNs completely.
        // Session is None here by construction (switch tore the
        // old one down first), so own-stale cleanup cannot kill
        // a live tunnel. An engaged kill switch deliberately
        // stays engaged (see above); cleanup never disengages it.
        self.prepare(PrepareOptions::BEFORE_CONNECT);
        let first_attempt = self.start_inner(&request, &plan);
        let attempt = match first_attempt {
            Err((stage, e)) if is_transient_connect_failure(stage, &e.to_string()) => {
                // One bounded automatic retry on a transient /
                // stale-state stage failure, after re-cleaning.
                // The exact stage is named in the LOG; a second
                // failure is reported as-is, never retried again.
                let line = format!(
                    "connect stage {stage:?} failed ({e}); cleaning stale state and retrying once"
                );
                self.record(Stage::Cleanup, line.clone());
                self.pending_notices.push(line);
                self.prepare(PrepareOptions::BEFORE_CONNECT);
                match self.start_inner(&request, &plan) {
                    Ok(session) => Ok(session),
                    Err((retry_stage, retry_err)) => Err((
                        retry_stage,
                        HelperError::Platform(format!(
                            "{retry_err} (after one automatic retry; first attempt failed at stage {stage:?}: {e})"
                        )),
                    )),
                }
            }
            other => other,
        };
        match attempt {
            Ok(session) => {
                let enabled = session.kill_switch;
                self.session = Some(session);
                self.intent = Some(request);
                self.set_state(TunnelState::Up, "tunnel confirmed");
                self.record(Stage::Up, "adapter + routes + DNS confirmed");
                if self.kill_switch.session_established(enabled) == KillSwitchAction::Disengage {
                    if let Err(e) = self.disengage_kill_switch() {
                        self.record(
                            Stage::DisengagingKillSwitch,
                            format!("release on reconnect failed: {e}"),
                        );
                    }
                }
                Ok(())
            }
            Err((stage, e)) => {
                // Partial teardown already ran inside start_inner.
                // `stage` was captured BEFORE teardown: teardown
                // records its own stages (RemovingRoutes,
                // RemovingExclusionRoute, ...) and its failures are
                // only logged, so deriving the failing stage from
                // the log afterwards misreports e.g. an
                // ApplyingRoutes failure as RemovingExclusionRoute
                // and masks the real connect error.
                self.session = None;
                if !preserve_intent_on_failure {
                    self.intent = None;
                }
                self.set_state(TunnelState::Failed, "connect attempt failed; connectable");
                self.record(Stage::Failed, e.to_string());
                // Name the exact failing stage in the error the UI
                // shows (never a bare generic failure).
                Err(HelperError::Platform(format!(
                    "stage {stage:?} failed: {e}"
                )))
            }
        }
    }

    /// On failure returns the forward stage that failed, captured
    /// before reverse teardown runs (teardown errors are logged
    /// inside [`Self::teardown`], never returned, so they cannot
    /// mask the original connect error).
    fn start_inner(
        &mut self,
        request: &StartRequest,
        plan: &[crate::process_policy::PlannedFilter],
    ) -> Result<Session, (Stage, HelperError)> {
        let t = self.timeouts;
        let mut session = Session {
            server_ip: IpAddr::from([0, 0, 0, 0]),
            gateway: None,
            kill_switch: request.kill_switch,
            proxy_mode: request.proxy_mode,
            counters: CounterAccumulator::default(),
            exclusion_pinned: false,
            core_spawned: false,
            routes_applied: false,
            iran_exclusions_applied: false,
            dns_applied: false,
            process_policy_applied: false,
        };
        // Forward stage in progress; updated before every step so
        // a failure is attributed to the step that actually
        // failed, not to whatever teardown did afterwards.
        let mut forward_stage = Stage::ResolvingServer;
        let step = (|| -> HelperResult<()> {
            forward_stage = Stage::ResolvingServer;
            self.record(Stage::ResolvingServer, "resolving server host");
            session.server_ip = self.platform.resolve_server(
                &request.server_host,
                request.server_port,
                t.resolve,
            )?;

            if !request.proxy_mode {
                forward_stage = Stage::PinningExclusionRoute;
                self.record(
                    Stage::PinningExclusionRoute,
                    format!("pinning {} via physical gateway", session.server_ip),
                );
                let gateway = self.platform.physical_gateway(t.route_command)?;
                session.gateway = Some(gateway);
                self.platform
                    .pin_exclusion_route(session.server_ip, gateway, t.route_command)?;
                session.exclusion_pinned = true;
            }

            forward_stage = Stage::SpawningCore;
            self.record(
                Stage::SpawningCore,
                format!("spawning {:?} core", request.engine),
            );
            self.platform.spawn_core(
                request.engine,
                &request.config_json,
                request.proxy_mode,
                request.socks_port,
            )?;
            session.core_spawned = true;

            if !request.proxy_mode {
                forward_stage = Stage::WaitingAdapter;
                self.record(
                    Stage::WaitingAdapter,
                    format!("waiting for adapter {TUNNEL_ADAPTER_NAME}"),
                );
                self.platform.wait_adapter(t.adapter_wait)?;
                // Counter baseline BEFORE routes/DNS: traffic
                // unleashed by the route install belongs to
                // this session; a stale adapter's lifetime
                // counters do not. A failed read leaves the
                // baseline unset (first poll baselines, reports
                // zero) instead of inventing a zero baseline
                // that would report the adapter's lifetime.
                session.counters = CounterAccumulator::with_baseline(self.platform.counters().ok());
                forward_stage = Stage::ApplyingRoutes;
                self.record(
                    Stage::ApplyingRoutes,
                    "split-default routes (IPv4 + IPv6) into tunnel",
                );
                for note in self.platform.apply_routes(t.route_command)? {
                    self.record(Stage::ApplyingRoutes, note.clone());
                    self.pending_notices.push(note);
                }
                session.routes_applied = true;
                if request.masque_iran() {
                    forward_stage = Stage::ApplyingIranExclusions;
                    // usque cannot express Iran mode; the helper
                    // installs exact exclusion routes via
                    // the physical gateway (domain bypass has no
                    // MASQUE expression — see generate_usque).
                    let gateway = session
                        .gateway
                        .ok_or_else(|| HelperError::Platform("physical gateway unknown".into()))?;
                    self.record(
                        Stage::ApplyingIranExclusions,
                        "MASQUE Iran exact exclusion routes",
                    );
                    self.platform
                        .apply_iran_exclusions(gateway, t.iran_routes)?;
                    session.iran_exclusions_applied = true;
                } else if request.iran_mode {
                    self.record(
                        Stage::ApplyingIranExclusions,
                        "Iran mode inlined in core config; core outbounds bound to physical interface, no helper routes",
                    );
                }
                forward_stage = Stage::ApplyingDns;
                self.record(Stage::ApplyingDns, "tunnel DNS on adapter");
                self.platform.apply_dns(t.dns_command)?;
                session.dns_applied = true;
                if !plan.is_empty() {
                    forward_stage = Stage::ApplyingProcessPolicy;
                    self.record(
                        Stage::ApplyingProcessPolicy,
                        format!("WFP per-process filters ({})", plan.len()),
                    );
                    self.platform.apply_process_policy(plan)?;
                    session.process_policy_applied = true;
                    self.process_filters_installed = true;
                }
            }
            Ok(())
        })();
        if let Err(e) = step {
            // Best-effort teardown: every step is attempted and
            // failures are stage-logged inside; the ORIGINAL
            // error and its forward stage are what return.
            self.teardown(&session);
            return Err((forward_stage, e));
        }
        Ok(session)
    }

    /// Reverse-order teardown of whatever a session set up. Errors are
    /// stage-logged, never fatal: teardown must always run to the end
    /// so the machine is not left with stray routes/DNS/filters.
    fn teardown(&mut self, session: &Session) {
        let t = self.timeouts;
        // Probe pins belong to the live session's gateway; they
        // must not outlive it (a stale /32 would keep that
        // server direct after disconnect).
        self.clear_probe_pins();
        if session.process_policy_applied {
            self.record(Stage::ClearingProcessPolicy, "clearing WFP process filters");
            match self.platform.clear_process_policy() {
                Ok(()) => self.process_filters_installed = false,
                Err(e) => self.record(Stage::ClearingProcessPolicy, format!("clear failed: {e}")),
            }
        }
        if session.dns_applied {
            self.record(Stage::RestoringDns, "restoring DNS");
            if let Err(e) = self.platform.restore_dns(t.dns_command) {
                self.record(Stage::RestoringDns, format!("restore failed: {e}"));
            }
        }
        if session.iran_exclusions_applied {
            self.record(
                Stage::RemovingIranExclusions,
                "removing MASQUE Iran exclusion routes",
            );
            if let Some(gateway) = session.gateway {
                if let Err(e) = self.platform.remove_iran_exclusions(gateway, t.iran_routes) {
                    self.record(
                        Stage::RemovingIranExclusions,
                        format!("removal failed: {e}"),
                    );
                }
            }
        }
        if session.routes_applied {
            self.record(Stage::RemovingRoutes, "removing tunnel routes");
            if let Err(e) = self.platform.remove_routes(t.route_command) {
                self.record(Stage::RemovingRoutes, format!("removal failed: {e}"));
            }
        }
        if session.core_spawned {
            self.record(Stage::StoppingCore, "stopping core");
            if let Err(e) = self.platform.stop_core(t.stop) {
                self.record(Stage::StoppingCore, format!("stop failed: {e}"));
            }
        }
        if session.exclusion_pinned {
            self.record(
                Stage::RemovingExclusionRoute,
                format!("removing exclusion route for {}", session.server_ip),
            );
            if let Err(e) = self
                .platform
                .remove_exclusion_route(session.server_ip, t.route_command)
            {
                self.record(
                    Stage::RemovingExclusionRoute,
                    format!("removal failed: {e}"),
                );
            }
        }
    }

    /// Manual stop. Never engages the kill switch (Android
    /// rule); cancels a pending grace window and releases
    /// engaged filters. Restores the system proxy if applied
    /// and drops the kept intent. Valid from Up, Paused, Idle
    /// and Failed.
    pub fn stop(&mut self) -> HelperResult<()> {
        // Idempotent from every state: stop is the force-clean
        // primitive behind disconnect/cancel/health-fail/retry,
        // so it must never bounce off a state guard and leave a
        // session lingering behind a Disconnected/Failed UI.
        if self.session.is_some() {
            self.set_state(TunnelState::Stopping, "manual stop");
        }
        self.force_teardown_session();
        self.intent = None;
        self.release_kill_switch()?;
        self.set_state(TunnelState::Idle, "manual stop complete");
        Ok(())
    }

    /// Pause: full tunnel teardown, intent kept. Manual action:
    /// never engages the kill switch, releases it like stop.
    pub fn pause(&mut self) -> HelperResult<()> {
        if self.state == TunnelState::Paused {
            return Ok(()); // idempotent double-tap
        }
        if self.state != TunnelState::Up {
            return Err(HelperError::InvalidState(format!(
                "cannot pause while {:?}; only an up tunnel can pause",
                self.state
            )));
        }
        self.set_state(TunnelState::Stopping, "pause");
        self.force_teardown_session();
        self.release_kill_switch()?;
        self.set_state(TunnelState::Paused, "paused; session intent kept");
        Ok(())
    }

    /// Resume the kept intent from Paused (or Failed after a
    /// failed resume/switch rollback, where the intent is also
    /// kept). On failure the state is Failed and the intent
    /// remains for another resume attempt or stop.
    pub fn resume(&mut self) -> HelperResult<()> {
        match self.state {
            TunnelState::Paused | TunnelState::Failed => {}
            // Idempotent: resume landing after the tunnel is
            // already up (double tap / retry race) is success.
            TunnelState::Up => return Ok(()),
            other => {
                return Err(HelperError::InvalidState(format!(
                    "cannot resume while {other:?}"
                )))
            }
        }
        let Some(intent) = self.intent.clone() else {
            return Err(HelperError::InvalidState(
                "no paused session intent to resume".into(),
            ));
        };
        self.start_validated(intent, true)
    }

    /// Switch profile: validate first (a bad request leaves a
    /// working tunnel untouched), then teardown + start as one
    /// command. If the new start fails and a previous intent
    /// exists, one rollback start is attempted; the original
    /// error is reported either way, with the rollback outcome
    /// in the message. Manual action: never engages the kill
    /// switch (teardown is manual; a failed new start is a
    /// start failure, which never arms it).
    pub fn switch(&mut self, request: StartRequest) -> HelperResult<()> {
        // Pre-validate before any teardown.
        request.validate()?;
        let previous_intent = self.intent.clone();
        self.record(Stage::Switching, "switching profile");
        if self.session.is_some() {
            self.set_state(TunnelState::Stopping, "switch teardown");
            self.force_teardown_session();
            self.set_state(TunnelState::Idle, "switch teardown complete");
        }
        // Intent is preserved across a failed switch so the
        // rollback (and a later resume) can retry the previous
        // profile; success replaces it.
        match self.start_validated(request, true) {
            Ok(()) => Ok(()),
            Err(e) => match previous_intent {
                Some(previous) => match self.start_validated(previous, true) {
                    Ok(()) => Err(HelperError::Platform(format!(
                        "switch failed ({e}); rolled back to previous profile"
                    ))),
                    Err(rollback_err) => Err(HelperError::Platform(format!(
                        "switch failed ({e}); rollback also failed ({rollback_err})"
                    ))),
                },
                None => Err(e),
            },
        }
    }

    /// Explicit user release of the kill switch (command or manual
    /// stop). Cancels grace; disengages filters if installed.
    pub fn release_kill_switch(&mut self) -> HelperResult<()> {
        let action = self.kill_switch.explicit_release();
        if action == KillSwitchAction::Disengage || self.kill_switch_filters_installed {
            self.disengage_kill_switch()?;
        }
        Ok(())
    }

    /// Apply the system proxy. Only coherent while a proxy-mode
    /// tunnel is `Up` (the core's HTTP inbound must exist).
    pub fn set_system_proxy(&mut self, http_port: u16) -> HelperResult<()> {
        match (&self.session, self.state) {
            (Some(session), TunnelState::Up) if session.proxy_mode => {}
            _ => {
                return Err(HelperError::InvalidState(
                    "system proxy can only be set while a proxy-mode tunnel is up".into(),
                ))
            }
        }
        self.record(
            Stage::ApplyingSystemProxy,
            format!("system proxy -> 127.0.0.1:{http_port}"),
        );
        self.platform.set_system_proxy(http_port)?;
        self.system_proxy_applied = true;
        Ok(())
    }

    /// Restore saved system-proxy values (idempotent; also clears
    /// crash leftovers). Rejected while this session's proxy is
    /// live — stop the tunnel instead, which restores as part of
    /// teardown.
    pub fn restore_system_proxy(&mut self) -> HelperResult<()> {
        if self.system_proxy_applied && self.state == TunnelState::Up {
            return Err(HelperError::InvalidState(
                "system proxy is live for the running tunnel; stop the tunnel to restore".into(),
            ));
        }
        self.record(Stage::RestoringSystemProxy, "restoring system proxy");
        self.platform.restore_system_proxy()?;
        self.system_proxy_applied = false;
        Ok(())
    }

    /// Best-effort restore during stop/drop: failures are
    /// stage-logged, never block teardown (the saved state file
    /// remains for startup recovery if restore truly failed).
    fn restore_system_proxy_if_applied(&mut self) {
        if !self.system_proxy_applied {
            return;
        }
        self.record(Stage::RestoringSystemProxy, "restoring system proxy");
        match self.platform.restore_system_proxy() {
            Ok(()) => self.system_proxy_applied = false,
            Err(e) => self.record(
                Stage::RestoringSystemProxy,
                format!("system proxy restore failed (saved state kept): {e}"),
            ),
        }
    }

    /// Watchdog tick. If an established tunnel's core died, that is
    /// an unexpected drop: restore system proxy, tear down, land in
    /// `Failed`, and start the kill-switch grace window iff the
    /// session enabled it. Engagement itself happens in this same
    /// tick once the 5 s deadline has passed (and retries on later
    /// ticks if the platform engage fails). Returns true if a drop
    /// was handled on this tick. The pipe server calls this on a
    /// timer and before every request; grace is measured from drop
    /// *detection* (watchdog period adds up to its interval).
    pub fn poll(&mut self) -> bool {
        self.poll_at(Instant::now())
    }

    pub fn poll_at(&mut self, now: Instant) -> bool {
        let mut drop_handled = false;
        if self.state == TunnelState::Up && !self.platform.core_running() {
            self.record(Stage::Failed, "core exited unexpectedly");
            // The proxy target just died; restore before anything.
            self.restore_system_proxy_if_applied();
            let session = self.session.take();
            if let Some(session) = &session {
                // Core is already dead; teardown still restores
                // DNS/routes and removes the exclusion route
                // (stop_core is a no-op for a dead core).
                self.teardown(session);
            }
            self.set_state(TunnelState::Failed, "core exited unexpectedly; connectable");
            // Policy decides: armed (enabled + was established) ->
            // grace window; otherwise never engages.
            self.kill_switch.unexpected_drop(now);
            if self.kill_switch.is_pending() {
                self.record(
                    Stage::EngagingKillSwitch,
                    "unexpected drop; kill switch engages in 5s unless released/reconnected",
                );
            }
            drop_handled = true;
        }
        if self.kill_switch.tick(now) == KillSwitchAction::Engage {
            self.record(Stage::EngagingKillSwitch, "grace elapsed, engaging");
            match self.platform.engage_kill_switch() {
                Ok(()) => {
                    self.kill_switch.confirm_engaged();
                    self.kill_switch_filters_installed = true;
                }
                Err(e) => {
                    // Honest record: traffic is NOT blocked yet.
                    // Policy stays pending, so the next tick retries.
                    self.record(
                        Stage::EngagingKillSwitch,
                        format!("kill switch FAILED to engage (will retry): {e}"),
                    );
                }
            }
        }
        drop_handled
    }

    fn disengage_kill_switch(&mut self) -> HelperResult<()> {
        self.record(Stage::DisengagingKillSwitch, "releasing kill switch");
        self.platform.disengage_kill_switch()?;
        self.kill_switch_filters_installed = false;
        Ok(())
    }

    /// Pin temporary direct routes for ping-test probe servers
    /// while a TUN session is Up (v0.2.11). Without these, a
    /// standalone test core's outbound follows the split-default
    /// routes into the live TUN and the probe measures (or dies
    /// in) the connected tunnel instead of the tested node —
    /// the user-visible "ping fails while connected". The live
    /// session, its routes/DNS/core and its own server pin are
    /// untouched. Partial failure keeps the pins that landed
    /// (tracked for unpin/teardown) and reports the failures.
    pub fn pin_probe_routes(&mut self, ips: &[String]) -> HelperResult<()> {
        let (gateway, server_ip) = match (&self.session, self.state) {
            (Some(session), TunnelState::Up) if !session.proxy_mode => (
                session
                    .gateway
                    .ok_or_else(|| HelperError::Platform("physical gateway unknown".into()))?,
                session.server_ip,
            ),
            (Some(session), TunnelState::Up) if session.proxy_mode => {
                // Proxy mode installs no tunnel routes, so probe
                // cores already egress direct; nothing to pin.
                return Ok(());
            }
            _ => {
                return Err(HelperError::Validation(
                    "probe routes need a connected TUN session".into(),
                ))
            }
        };
        let mut failures: Vec<String> = Vec::new();
        let mut pinned = 0usize;
        for text in ips {
            let ip: IpAddr = match text.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    failures.push(format!("{text}: not an IP"));
                    continue;
                }
            };
            if ip == server_ip {
                continue; // already pinned for loop prevention
            }
            if let Some(count) = self.probe_pins.get_mut(&ip) {
                *count += 1;
                pinned += 1;
                continue;
            }
            match self
                .platform
                .pin_exclusion_route(ip, gateway, self.timeouts.route_command)
            {
                Ok(()) => {
                    self.probe_pins.insert(ip, 1);
                    pinned += 1;
                }
                Err(e) => failures.push(format!("{ip}: {e}")),
            }
        }
        self.record(
            Stage::Cleanup,
            format!(
                "ping probe bypass: pinned {pinned} direct route(s), {} failure(s)",
                failures.len()
            ),
        );
        if failures.is_empty() {
            Ok(())
        } else {
            Err(HelperError::Platform(format!(
                "probe route pin failed for {}",
                failures.join("; ")
            )))
        }
    }

    /// Release probe pins; a pin is removed from the OS only
    /// when its refcount reaches zero. Idempotent: unpinning an
    /// unknown IP (already cleared by teardown) is success.
    pub fn unpin_probe_routes(&mut self, ips: &[String]) -> HelperResult<()> {
        let mut failures: Vec<String> = Vec::new();
        for text in ips {
            let Ok(ip) = text.parse::<IpAddr>() else {
                continue;
            };
            match self.probe_pins.get_mut(&ip) {
                Some(count) if *count > 1 => *count -= 1,
                Some(_) => {
                    self.probe_pins.remove(&ip);
                    if let Err(e) = self
                        .platform
                        .remove_exclusion_route(ip, self.timeouts.route_command)
                    {
                        failures.push(format!("{ip}: {e}"));
                    }
                }
                None => {}
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(HelperError::Platform(format!(
                "probe route unpin failed for {}",
                failures.join("; ")
            )))
        }
    }

    fn clear_probe_pins(&mut self) {
        if self.probe_pins.is_empty() {
            return;
        }
        let pins: Vec<IpAddr> = self.probe_pins.drain().map(|(ip, _)| ip).collect();
        for ip in &pins {
            if let Err(e) = self
                .platform
                .remove_exclusion_route(*ip, self.timeouts.route_command)
            {
                self.record(
                    Stage::RemovingExclusionRoute,
                    format!("probe route removal for {ip} failed: {e}"),
                );
            }
        }
        self.record(
            Stage::RemovingExclusionRoute,
            format!("removed {} ping probe bypass route(s)", pins.len()),
        );
    }

    pub fn counters(&mut self) -> HelperResult<Counters> {
        match (&mut self.session, self.state) {
            // Proxy mode has no tunnel adapter to read counters
            // from; the app reads the core's stats API instead.
            (Some(session), TunnelState::Up) if session.proxy_mode => Ok(Counters::default()),
            (Some(session), TunnelState::Up) => {
                let raw = self.platform.counters()?;
                Ok(session.counters.report(raw))
            }
            _ => Ok(Counters::default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::PROTOCOL_VERSION;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Recording mock platform. `fail_at` names a step to fail;
    /// `core_alive` simulates the core process.
    #[derive(Clone, Default)]
    struct Mock {
        calls: Rc<RefCell<Vec<&'static str>>>,
        fail_at: Option<&'static str>,
        fail_once_at: Rc<RefCell<Option<&'static str>>>,
        core_alive: Rc<RefCell<bool>>,
        prepare_options: Rc<RefCell<Vec<PrepareOptions>>>,
        /// Scripted raw adapter counters, consumed in order;
        /// the constant below is used once the script runs out.
        counter_script: Rc<RefCell<std::collections::VecDeque<Counters>>>,
        /// Number of initial counter reads that fail.
        counter_failures: Rc<RefCell<usize>>,
    }

    impl Mock {
        fn hit(&self, name: &'static str) -> HelperResult<()> {
            self.calls.borrow_mut().push(name);
            if self
                .fail_once_at
                .borrow_mut()
                .take_if(|f| *f == name)
                .is_some()
            {
                return Err(HelperError::Platform(format!(
                    "mock one-shot failure at {name}"
                )));
            }
            if self.fail_at == Some(name) {
                Err(HelperError::Platform(format!("mock failure at {name}")))
            } else {
                Ok(())
            }
        }
        fn calls(&self) -> Vec<&'static str> {
            self.calls.borrow().clone()
        }
    }

    impl PlatformOps for Mock {
        fn resolve_server(&mut self, _h: &str, _p: u16, _t: Duration) -> HelperResult<IpAddr> {
            self.hit("resolve")?;
            Ok(IpAddr::from([203, 0, 113, 7]))
        }
        fn physical_gateway(&mut self, _t: Duration) -> HelperResult<IpAddr> {
            self.hit("gateway")?;
            Ok(IpAddr::from([192, 168, 1, 1]))
        }
        fn pin_exclusion_route(
            &mut self,
            _s: IpAddr,
            _g: IpAddr,
            _t: Duration,
        ) -> HelperResult<()> {
            self.hit("pin")
        }
        fn remove_exclusion_route(&mut self, _s: IpAddr, _t: Duration) -> HelperResult<()> {
            self.hit("unpin")
        }
        fn spawn_core(&mut self, _e: Engine, _c: &str, _p: bool, _socks: u16) -> HelperResult<()> {
            self.hit("spawn")?;
            *self.core_alive.borrow_mut() = true;
            Ok(())
        }
        fn stop_core(&mut self, _t: Duration) -> HelperResult<()> {
            self.hit("stop_core")?;
            *self.core_alive.borrow_mut() = false;
            Ok(())
        }
        fn core_running(&mut self) -> bool {
            *self.core_alive.borrow()
        }
        fn wait_adapter(&mut self, _t: Duration) -> HelperResult<()> {
            self.hit("wait_adapter")
        }
        fn apply_routes(&mut self, _t: Duration) -> HelperResult<Vec<String>> {
            self.hit("routes")?;
            Ok(Vec::new())
        }
        fn remove_routes(&mut self, _t: Duration) -> HelperResult<()> {
            self.hit("remove_routes")
        }
        fn apply_dns(&mut self, _t: Duration) -> HelperResult<()> {
            self.hit("dns")
        }
        fn restore_dns(&mut self, _t: Duration) -> HelperResult<()> {
            self.hit("restore_dns")
        }
        fn engage_kill_switch(&mut self) -> HelperResult<()> {
            self.hit("kill_on")
        }
        fn disengage_kill_switch(&mut self) -> HelperResult<()> {
            self.hit("kill_off")
        }
        fn set_system_proxy(&mut self, _port: u16) -> HelperResult<()> {
            self.hit("proxy_on")
        }
        fn restore_system_proxy(&mut self) -> HelperResult<()> {
            self.hit("proxy_off")
        }
        fn apply_iran_exclusions(&mut self, _g: IpAddr, _t: Duration) -> HelperResult<()> {
            self.hit("iran_on")
        }
        fn remove_iran_exclusions(&mut self, _g: IpAddr, _t: Duration) -> HelperResult<()> {
            self.hit("iran_off")
        }
        fn apply_process_policy(
            &mut self,
            _plan: &[crate::process_policy::PlannedFilter],
        ) -> HelperResult<()> {
            self.hit("process_on")
        }
        fn clear_process_policy(&mut self) -> HelperResult<()> {
            self.hit("process_off")
        }
        fn counters(&mut self) -> HelperResult<Counters> {
            if *self.counter_failures.borrow() > 0 {
                *self.counter_failures.borrow_mut() -= 1;
                return Err(HelperError::Platform("mock counter read failure".into()));
            }
            Ok(self
                .counter_script
                .borrow_mut()
                .pop_front()
                .unwrap_or(Counters {
                    download_bytes: 10_000,
                    upload_bytes: 2_000,
                }))
        }
        fn prepare(&mut self, options: PrepareOptions) -> HelperResult<Vec<String>> {
            self.calls.borrow_mut().push("prepare");
            self.prepare_options.borrow_mut().push(options);
            Ok(vec!["mock cleanup line".to_string()])
        }
    }

    fn manager(mock: Mock) -> TunnelManager<Mock> {
        TunnelManager::new(mock)
    }

    fn start(m: &mut TunnelManager<Mock>, kill_switch: bool, proxy_mode: bool) -> HelperResult<()> {
        m.start(
            Engine::SingBox,
            r#"{"outbounds":[]}"#,
            "example.com",
            443,
            kill_switch,
            proxy_mode,
        )
    }

    #[test]
    fn happy_path_order_and_up_only_at_end() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, true, false).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        assert_eq!(
            mock.calls(),
            [
                "prepare",
                "resolve",
                "gateway",
                "pin",
                "spawn",
                "wait_adapter",
                "routes",
                "dns"
            ]
        );
        // Counters are deltas from the Up baseline (mock is constant).
        assert_eq!(m.counters().unwrap(), Counters::default());
    }

    #[test]
    fn counters_baseline_subtracted_and_adapter_recreation_continues() {
        let mock = Mock::default();
        // Baseline read at adapter-up, then polls; the third
        // poll's raw values restart near zero (adapter
        // recreated mid-session).
        mock.counter_script.borrow_mut().extend([
            Counters {
                download_bytes: 10_000,
                upload_bytes: 2_000,
            },
            Counters {
                download_bytes: 15_000,
                upload_bytes: 2_500,
            },
            Counters {
                download_bytes: 300,
                upload_bytes: 100,
            },
            Counters {
                download_bytes: 800,
                upload_bytes: 150,
            },
        ]);
        let mut m = manager(mock);
        start(&mut m, false, false).unwrap();
        assert_eq!(
            m.counters().unwrap(),
            Counters {
                download_bytes: 5_000,
                upload_bytes: 500
            }
        );
        // Recreation: reported bytes are kept as an offset and
        // the new adapter's raw bytes add on — never frozen at
        // zero, never decreasing, never recounting the old
        // adapter's lifetime.
        assert_eq!(
            m.counters().unwrap(),
            Counters {
                download_bytes: 5_300,
                upload_bytes: 600
            }
        );
        assert_eq!(
            m.counters().unwrap(),
            Counters {
                download_bytes: 5_800,
                upload_bytes: 650
            }
        );
    }

    #[test]
    fn counters_failed_baseline_read_never_reports_adapter_lifetime() {
        let mock = Mock::default();
        // The baseline read at start fails; the adapter already
        // carries 10_000/2_000 lifetime bytes.
        *mock.counter_failures.borrow_mut() = 1;
        mock.counter_script.borrow_mut().extend([
            Counters {
                download_bytes: 10_000,
                upload_bytes: 2_000,
            },
            Counters {
                download_bytes: 11_000,
                upload_bytes: 2_100,
            },
        ]);
        let mut m = manager(mock);
        start(&mut m, false, false).unwrap();
        // First successful read baselines and reports zero
        // instead of the adapter's whole lifetime.
        assert_eq!(m.counters().unwrap(), Counters::default());
        assert_eq!(
            m.counters().unwrap(),
            Counters {
                download_bytes: 1_000,
                upload_bytes: 100
            }
        );
    }

    #[test]
    fn failure_at_dns_tears_down_in_reverse_and_never_kill_switches() {
        let mock = Mock {
            fail_at: Some("dns"),
            ..Default::default()
        };
        let mut m = manager(mock.clone());
        assert!(start(&mut m, true, false).is_err());
        assert_eq!(m.state(), TunnelState::Failed);
        assert!(!m.kill_switch_engaged());
        assert_eq!(
            mock.calls(),
            [
                "prepare",
                "resolve",
                "gateway",
                "pin",
                "spawn",
                "wait_adapter",
                "routes",
                "dns",
                // reverse teardown; dns never applied so no restore_dns
                "remove_routes",
                "stop_core",
                "unpin",
                // one bounded automatic retry after re-cleanup
                "prepare",
                "resolve",
                "gateway",
                "pin",
                "spawn",
                "wait_adapter",
                "routes",
                "dns",
                "remove_routes",
                "stop_core",
                "unpin",
            ]
        );
    }

    #[test]
    fn manual_stop_never_engages_kill_switch() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, true, false).unwrap();
        m.stop().unwrap();
        assert_eq!(m.state(), TunnelState::Idle);
        assert!(!mock.calls().contains(&"kill_on"));
        assert_eq!(
            &mock.calls()[8..],
            ["restore_dns", "remove_routes", "stop_core", "unpin"]
        );
    }

    #[test]
    fn unexpected_drop_engages_after_grace_only_when_enabled() {
        use crate::killswitch_policy::GRACE;
        // Enabled: grace window first, engage at +5s, release via stop.
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, true, false).unwrap();
        *mock.core_alive.borrow_mut() = false; // core crashed
        let t0 = Instant::now();
        assert!(m.poll_at(t0));
        assert_eq!(m.state(), TunnelState::Failed);
        assert!(m.kill_switch_pending());
        assert!(!m.kill_switch_engaged());
        assert!(!mock.calls().contains(&"kill_on"));
        assert!(!m.poll_at(t0 + GRACE - Duration::from_millis(1)));
        assert!(!mock.calls().contains(&"kill_on"));
        assert!(!m.poll_at(t0 + GRACE));
        assert!(m.kill_switch_engaged());
        assert!(mock.calls().contains(&"kill_on"));
        m.stop().unwrap();
        assert_eq!(m.state(), TunnelState::Idle);
        assert!(!m.kill_switch_engaged());
        assert!(mock.calls().contains(&"kill_off"));

        // Disabled: never engages, even long after the drop.
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, false, false).unwrap();
        *mock.core_alive.borrow_mut() = false;
        assert!(m.poll_at(t0));
        assert_eq!(m.state(), TunnelState::Failed);
        assert!(!m.kill_switch_pending());
        m.poll_at(t0 + GRACE * 4);
        assert!(!mock.calls().contains(&"kill_on"));
    }

    #[test]
    fn manual_stop_and_release_during_grace_cancel_engagement() {
        use crate::killswitch_policy::GRACE;
        for release_via_command in [false, true] {
            let mock = Mock::default();
            let mut m = manager(mock.clone());
            start(&mut m, true, false).unwrap();
            *mock.core_alive.borrow_mut() = false;
            let t0 = Instant::now();
            m.poll_at(t0);
            assert!(m.kill_switch_pending());
            if release_via_command {
                let resp = m.handle_request(&Request {
                    version: PROTOCOL_VERSION,
                    id: 5,
                    command: Command::ReleaseKillSwitch,
                });
                assert!(resp.ok);
                assert!(!resp.kill_switch_pending && !resp.kill_switch_engaged);
                assert_eq!(m.state(), TunnelState::Failed);
            } else {
                m.stop().unwrap();
                assert_eq!(m.state(), TunnelState::Idle);
            }
            m.poll_at(t0 + GRACE * 2);
            assert!(!mock.calls().contains(&"kill_on"));
        }
    }

    #[test]
    fn reconnect_keeps_kill_switch_until_up_then_releases() {
        use crate::killswitch_policy::GRACE;
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, true, false).unwrap();
        *mock.core_alive.borrow_mut() = false;
        let t0 = Instant::now();
        m.poll_at(t0);
        m.poll_at(t0 + GRACE);
        assert!(m.kill_switch_engaged());
        // Failed reconnect: still engaged.
        let failing = Mock {
            fail_at: Some("dns"),
            calls: mock.calls.clone(),
            fail_once_at: mock.fail_once_at.clone(),
            core_alive: mock.core_alive.clone(),
            prepare_options: mock.prepare_options.clone(),
            ..Default::default()
        };
        m.platform = failing;
        assert!(start(&mut m, true, false).is_err());
        assert!(m.kill_switch_engaged());
        // Successful reconnect: released on Up, re-armed.
        m.platform = mock.clone();
        start(&mut m, true, false).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        assert!(!m.kill_switch_engaged());
        assert!(mock.calls().contains(&"kill_off"));
    }

    #[test]
    fn engage_failure_retries_on_next_tick() {
        use crate::killswitch_policy::GRACE;
        let mock = Mock {
            fail_at: Some("kill_on"),
            ..Default::default()
        };
        let mut m = manager(mock.clone());
        start(&mut m, true, false).unwrap();
        *mock.core_alive.borrow_mut() = false;
        let t0 = Instant::now();
        m.poll_at(t0);
        m.poll_at(t0 + GRACE);
        assert!(!m.kill_switch_engaged());
        assert!(m.kill_switch_pending());
        // Platform recovers: next tick retries and engages.
        m.platform.fail_at = None;
        m.poll_at(t0 + GRACE + Duration::from_secs(2));
        assert!(m.kill_switch_engaged());
    }

    #[test]
    fn system_proxy_lifecycle_and_guards() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        // Not up / TUN mode: rejected.
        assert!(m.set_system_proxy(8080).is_err());
        start(&mut m, false, false).unwrap();
        assert!(m.set_system_proxy(8080).is_err());
        m.stop().unwrap();
        // Proxy mode: set after Up, restore via stop.
        start(&mut m, false, true).unwrap();
        m.set_system_proxy(8080).unwrap();
        assert!(m.system_proxy_applied());
        // Live restore is rejected; stop restores.
        assert!(m.restore_system_proxy().is_err());
        m.stop().unwrap();
        assert!(!m.system_proxy_applied());
        let calls = mock.calls();
        assert_eq!(calls.iter().filter(|c| **c == "proxy_on").count(), 1);
        assert_eq!(calls.iter().filter(|c| **c == "proxy_off").count(), 1);
        // Idempotent leftover restore while idle (app startup).
        m.restore_system_proxy().unwrap();
        // Unexpected drop restores the proxy too.
        start(&mut m, false, true).unwrap();
        m.set_system_proxy(8080).unwrap();
        *mock.core_alive.borrow_mut() = false;
        assert!(m.poll());
        assert_eq!(m.state(), TunnelState::Failed);
        assert!(!m.system_proxy_applied());
        // Startup recovery delegates to the platform.
        m.recover_on_startup().unwrap();
        assert!(mock.calls().contains(&"proxy_off"));
    }

    #[test]
    fn proxy_mode_skips_routes_dns_adapter_and_exclusion() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, false, true).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        assert_eq!(mock.calls(), ["prepare", "resolve", "spawn"]);
        m.stop().unwrap();
        assert_eq!(mock.calls(), ["prepare", "resolve", "spawn", "stop_core"]);
    }

    #[test]
    fn double_start_force_cleans_stale_session_and_connects() {
        // Regression (v0.2.4): start while Up used to error
        // "cannot start while Up; stop first", surfacing to the
        // user and blocking every retry when the UI had lost
        // track of the session. Now the stale session is
        // force-cleaned and the connect proceeds.
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, false, false).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        start(&mut m, false, false).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        // Old core was stopped before the new spawn.
        let calls = mock.calls();
        let stop_at = calls.iter().position(|c| *c == "stop_core").unwrap();
        let spawns: Vec<usize> = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| **c == "spawn")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(spawns.len(), 2);
        assert!(stop_at < spawns[1], "calls: {calls:?}");
        assert!(m
            .log
            .iter()
            .any(|e| e.detail.contains("force-cleaning stale helper session")));
    }

    #[test]
    fn stop_is_idempotent_from_every_state_and_fail_then_connect() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        m.stop().unwrap(); // Idle
        start(&mut m, false, false).unwrap();
        m.stop().unwrap(); // Up
        m.stop().unwrap(); // Idle again
        assert_eq!(m.state(), TunnelState::Idle);
        // Fail -> connect: a failed start lands Failed and the
        // next start is accepted immediately.
        let failing = Mock {
            fail_at: Some("dns"),
            ..Mock::default()
        };
        let mut m = manager(failing);
        assert!(start(&mut m, false, false).is_err());
        assert_eq!(m.state(), TunnelState::Failed);
        m.stop().unwrap(); // Failed -> Idle, no guard error
        assert_eq!(m.state(), TunnelState::Idle);
        assert!(!m.has_intent(), "fresh-connect failure clears intent");
    }

    #[test]
    fn state_transition_trace_is_logged() {
        let mock = Mock::default();
        let mut m = manager(mock);
        start(&mut m, false, false).unwrap();
        m.stop().unwrap();
        let trace: Vec<&str> = m
            .log
            .iter()
            .map(|e| e.detail.as_str())
            .filter(|d| d.starts_with("state: "))
            .collect();
        assert!(
            trace.iter().any(|d| d.contains("Idle -> Starting")),
            "{trace:?}"
        );
        assert!(
            trace.iter().any(|d| d.contains("Starting -> Up")),
            "{trace:?}"
        );
        assert!(
            trace.iter().any(|d| d.contains("Up -> Stopping")),
            "{trace:?}"
        );
        assert!(
            trace.iter().any(|d| d.contains("Stopping -> Idle")),
            "{trace:?}"
        );
        // Response log lines carry elapsed timestamps.
        let resp = m.handle_request(&Request {
            version: PROTOCOL_VERSION,
            id: 99,
            command: Command::Status,
        });
        assert!(
            resp.log.iter().all(|l| l.starts_with("[+")),
            "{:?}",
            resp.log
        );
        assert!(resp.log.iter().any(|l| l.contains("state: ")));
    }

    #[test]
    fn unsupported_platform_never_fakes_up() {
        let mut m = TunnelManager::new(UnsupportedPlatform);
        let req = Request {
            version: PROTOCOL_VERSION,
            id: 3,
            command: Command::StartTunnel {
                engine: Engine::SingBox,
                config_json: "{}".to_string(),
                server_host: "127.0.0.1".to_string(),
                server_port: 443,
                kill_switch: false,
                proxy_mode: false,
                iran_mode: false,
                process_rules: Vec::new(),
                socks_port: crate::protocol::DEFAULT_SOCKS_PORT,
            },
        };
        let resp = m.handle_request(&req);
        assert!(!resp.ok);
        assert_eq!(resp.state, Some(TunnelState::Failed));
        assert!(resp.error.unwrap().contains("unsupported"));
        // Ping/status still answer honestly.
        let resp = m.handle_request(&Request {
            version: PROTOCOL_VERSION,
            id: 4,
            command: Command::Ping,
        });
        assert!(resp.ok);
        assert_eq!(resp.state, Some(TunnelState::Failed));
    }

    #[test]
    fn handle_request_rejects_wrong_version() {
        let mut m = TunnelManager::new(UnsupportedPlatform);
        let resp = m.handle_request(&Request {
            version: 42,
            id: 9,
            command: Command::Ping,
        });
        assert!(!resp.ok);
        assert_eq!(resp.id, 9);
    }
    fn request(engine: Engine) -> StartRequest {
        StartRequest {
            engine,
            config_json: "{}".to_string(),
            server_host: "example.com".to_string(),
            server_port: 443,
            kill_switch: false,
            proxy_mode: false,
            iran_mode: false,
            process_rules: Vec::new(),
            socks_port: crate::protocol::DEFAULT_SOCKS_PORT,
        }
    }

    #[test]
    fn masque_iran_exclusions_and_process_policy_lifecycle() {
        use cyber6_core::models::{RouteAction, RouteKind};
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        let mut req = request(Engine::Usque);
        req.iran_mode = true;
        req.process_rules = vec![RoutingRule {
            kind: RouteKind::Process,
            value: "chrome.exe".into(),
            action: RouteAction::Proxy,
        }];
        m.start_with(req).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        assert!(m.iran_exclusions_applied());
        assert!(m.process_policy_applied());
        assert_eq!(
            mock.calls(),
            [
                "prepare",
                "resolve",
                "gateway",
                "pin",
                "spawn",
                "wait_adapter",
                "routes",
                "iran_on",
                "dns",
                "process_on"
            ]
        );
        m.stop().unwrap();
        // Reverse teardown: process, dns, iran, routes, core, unpin.
        assert_eq!(
            &mock.calls()[10..],
            [
                "process_off",
                "restore_dns",
                "iran_off",
                "remove_routes",
                "stop_core",
                "unpin"
            ]
        );
        assert!(!m.has_intent());

        // Iran flag on a non-MASQUE engine installs no helper routes.
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        let mut req = request(Engine::Xray);
        req.iran_mode = true;
        m.start_with(req).unwrap();
        assert!(!mock.calls().contains(&"iran_on"));
        assert!(!m.iran_exclusions_applied());
    }

    #[test]
    fn process_rules_rejected_for_singbox_and_proxy_mode() {
        use cyber6_core::models::{RouteAction, RouteKind};
        let rule = RoutingRule {
            kind: RouteKind::Process,
            value: "chrome.exe".into(),
            action: RouteAction::Proxy,
        };
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        let mut req = request(Engine::SingBox);
        req.process_rules = vec![rule.clone()];
        assert!(matches!(m.start_with(req), Err(HelperError::Validation(_))));
        // Nothing touched the platform, state unchanged.
        assert!(mock.calls().is_empty());
        assert_eq!(m.state(), TunnelState::Idle);

        let mut req = request(Engine::Xray);
        req.proxy_mode = true;
        req.process_rules = vec![rule];
        assert!(m.start_with(req).is_err());
        assert!(mock.calls().is_empty());
    }

    #[test]
    fn pause_resume_stop_state_machine() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        // Pause/resume from Idle are invalid.
        assert!(m.pause().is_err());
        assert!(m.resume().is_err());
        m.start_with(request(Engine::Xray)).unwrap();
        assert!(m.has_intent());
        m.pause().unwrap();
        assert_eq!(m.state(), TunnelState::Paused);
        assert!(m.has_intent());
        // Double pause is idempotent; a fresh start while
        // paused force-cleans and dials (connect, not resume),
        // after which pause/resume work from the new session.
        m.pause().unwrap();
        assert_eq!(m.state(), TunnelState::Paused);
        m.start_with(request(Engine::Xray)).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        m.pause().unwrap();
        assert_eq!(m.state(), TunnelState::Paused);
        // Counters while paused are zero, not stale.
        assert_eq!(m.counters().unwrap(), Counters::default());
        m.resume().unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        // Pause then stop drops intent; resume then invalid.
        m.pause().unwrap();
        m.stop().unwrap();
        assert_eq!(m.state(), TunnelState::Idle);
        assert!(!m.has_intent());
        assert!(m.resume().is_err());
        // Pause never engages the kill switch.
        assert!(!mock.calls().contains(&"kill_on"));
    }

    #[test]
    fn failed_resume_keeps_intent_for_retry() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        m.start_with(request(Engine::Xray)).unwrap();
        m.pause().unwrap();
        // Permanent DNS failure (a one-shot failure would now be
        // absorbed by the automatic retry).
        m.platform = Mock {
            fail_at: Some("dns"),
            calls: mock.calls.clone(),
            fail_once_at: mock.fail_once_at.clone(),
            core_alive: mock.core_alive.clone(),
            prepare_options: mock.prepare_options.clone(),
            ..Default::default()
        };
        assert!(m.resume().is_err());
        assert_eq!(m.state(), TunnelState::Failed);
        assert!(m.has_intent());
        // Retry from Failed with the kept intent succeeds.
        m.platform = mock.clone();
        m.resume().unwrap();
        assert_eq!(m.state(), TunnelState::Up);
    }

    #[test]
    fn switch_success_rollback_and_prevalidation() {
        use cyber6_core::models::{RouteAction, RouteKind};
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        m.start_with(request(Engine::Xray)).unwrap();
        // Successful switch to MASQUE+Iran.
        let mut next = request(Engine::Usque);
        next.iran_mode = true;
        m.switch(next).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        assert!(m.iran_exclusions_applied());
        // Invalid switch (sing-box + process rules) leaves the
        // working tunnel untouched.
        let calls_before = mock.calls().len();
        let mut bad = request(Engine::SingBox);
        bad.process_rules = vec![RoutingRule {
            kind: RouteKind::Process,
            value: "chrome.exe".into(),
            action: RouteAction::Proxy,
        }];
        assert!(m.switch(bad).is_err());
        assert_eq!(m.state(), TunnelState::Up);
        assert_eq!(mock.calls().len(), calls_before);
        // Switch whose start fails once rolls back to previous.
        *mock.fail_once_at.borrow_mut() = Some("spawn");
        let err = m.switch(request(Engine::Xray)).unwrap_err();
        assert!(err.to_string().contains("rolled back"), "{err}");
        assert_eq!(m.state(), TunnelState::Up);
        assert!(m.iran_exclusions_applied());
        // Switch from Paused works and replaces intent.
        m.pause().unwrap();
        m.switch(request(Engine::Xray)).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        assert!(!m.iran_exclusions_applied());
        // Switch never engages the kill switch.
        assert!(!mock.calls().contains(&"kill_on"));
    }

    #[test]
    fn connect_error_is_not_masked_by_teardown_failure_or_stage() {
        // Regression: DNS (forward) fails AND removing the
        // exclusion route (teardown, last step) also fails. The
        // reported error must name the forward stage and the
        // original failure — previously the stage was read back
        // from the log after teardown, so this surfaced as
        // "stage RemovingExclusionRoute failed: <dns error>".
        let mock = Mock {
            fail_at: Some("dns"),
            ..Default::default()
        };
        *mock.fail_once_at.borrow_mut() = Some("unpin");
        let mut m = manager(mock.clone());
        let err = start(&mut m, false, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("stage ApplyingDns failed"), "{msg}");
        assert!(msg.contains("mock failure at dns"), "{msg}");
        assert!(!msg.contains("RemovingExclusionRoute"), "{msg}");
        assert_eq!(m.state(), TunnelState::Failed);
        // Teardown still ran to the end despite its own failure,
        // and that failure is in the stage log for diagnosis.
        assert_eq!(
            &mock.calls()[8..11],
            ["remove_routes", "stop_core", "unpin"]
        );
        assert!(m.log.iter().any(
            |e| e.stage == Stage::RemovingExclusionRoute && e.detail.contains("removal failed")
        ));
    }

    #[test]
    fn entry_cleanup_options_and_notices() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        // Idle entry: own stale + other VPNs.
        let resp = m.handle_request(&Request {
            version: PROTOCOL_VERSION,
            id: 1,
            command: Command::EntryCleanup,
        });
        assert!(resp.ok);
        assert_eq!(resp.state, Some(TunnelState::Idle));
        assert!(resp.notices.iter().any(|n| n.contains("mock cleanup")));
        assert_eq!(
            mock.prepare_options.borrow().last(),
            Some(&PrepareOptions::ENTRY)
        );
        // While Up: other VPNs still disconnected, own live
        // tunnel never cleaned up under itself.
        start(&mut m, false, false).unwrap();
        m.entry_cleanup();
        assert_eq!(m.state(), TunnelState::Up);
        assert_eq!(
            mock.prepare_options.borrow().last(),
            Some(&PrepareOptions::ENTRY_WHILE_CONNECTED)
        );
        // Before-connect prepare ran inside start.
        assert!(mock
            .prepare_options
            .borrow()
            .contains(&PrepareOptions::BEFORE_CONNECT));
    }

    #[test]
    fn transient_stage_failure_retries_once_after_cleanup() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        *mock.fail_once_at.borrow_mut() = Some("dns");
        start(&mut m, false, false).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        // prepare, attempt, prepare, retry.
        assert_eq!(mock.calls().iter().filter(|c| **c == "prepare").count(), 2);
        assert!(m
            .log
            .iter()
            .any(|e| e.stage == Stage::Cleanup && e.detail.contains("retrying once")));
    }

    #[test]
    fn permanent_failure_is_not_retried() {
        let mock = Mock {
            fail_at: Some("spawn"),
            ..Default::default()
        };
        let mut m = manager(mock.clone());
        // "mock failure at spawn" is not a transient signature.
        assert!(start(&mut m, false, false).is_err());
        assert_eq!(mock.calls().iter().filter(|c| **c == "prepare").count(), 1);
        assert_eq!(m.state(), TunnelState::Failed);
    }

    #[test]
    fn probe_pins_while_connected_refcount_and_teardown() {
        // v0.2.11: ping while connected pins direct routes for
        // probe servers; the live server pin is never refcounted
        // or removed by probe unpin, and teardown clears pins.
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        // Not connected: rejected, nothing pinned.
        assert!(m.pin_probe_routes(&["45.33.10.9".into()]).is_err());
        start(&mut m, false, false).unwrap();
        assert_eq!(m.state(), TunnelState::Up);
        let pins_before = mock.calls().iter().filter(|c| **c == "pin").count();
        // 203.0.113.7 is the mock live server: skipped.
        m.pin_probe_routes(&[
            "45.33.10.9".into(),
            "45.33.10.10".into(),
            "203.0.113.7".into(),
        ])
        .unwrap();
        m.pin_probe_routes(&["45.33.10.9".into()]).unwrap();
        assert_eq!(
            mock.calls().iter().filter(|c| **c == "pin").count(),
            pins_before + 2,
            "refcounted second pin must not re-install the route"
        );
        // One unpin of the refcounted IP removes nothing yet;
        // unpinning the live server is a no-op.
        m.unpin_probe_routes(&["45.33.10.9".into(), "203.0.113.7".into()])
            .unwrap();
        assert_eq!(mock.calls().iter().filter(|c| **c == "unpin").count(), 0);
        m.unpin_probe_routes(&["45.33.10.9".into()]).unwrap();
        assert_eq!(mock.calls().iter().filter(|c| **c == "unpin").count(), 1);
        // Session still Up and untouched by probe pin/unpin.
        assert_eq!(m.state(), TunnelState::Up);
        // Teardown clears the remaining probe pin (.10) plus the
        // live server pin: two more unpins.
        m.stop().unwrap();
        assert_eq!(mock.calls().iter().filter(|c| **c == "unpin").count(), 3);
        assert!(m.probe_pins.is_empty());
    }

    #[test]
    fn probe_pins_proxy_mode_is_noop() {
        let mock = Mock::default();
        let mut m = manager(mock.clone());
        start(&mut m, false, true).unwrap();
        m.pin_probe_routes(&["45.33.10.9".into()]).unwrap();
        assert_eq!(mock.calls().iter().filter(|c| **c == "pin").count(), 0);
        m.unpin_probe_routes(&["45.33.10.9".into()]).unwrap();
    }
}
