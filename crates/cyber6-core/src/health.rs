//! Connection state machine + health judgement, ported from the
//! Android rules (v3.0.9; user rules 2026-12-09..13):
//!
//! - Manually cancelling *Connecting*/*Checking*/*Scanning*
//!   returns to blue **Disconnected**, never red Failed.
//! - **V2Ray**: 15 s with no real download (byte leakage
//!   under 10 KB does not count) — right after connect or
//!   mid-session — enters yellow **Checking** and ping-tests
//!   the live config first. No verdict (and no red) until the
//!   ping result is known: a healthy ping stays **Connected**
//!   on the same config; only a failed ping lands red
//!   **Failed**, switching config only when Smart Connect is
//!   on (off = stay on the same config, Failed).
//! - **WireGuard/MASQUE**: a periodic in-tunnel health pulse
//!   (small request bound to the tunnel adapter) verifies the
//!   config while idle, so neither card moving — 10 s right
//!   after connect / 20 s mid-session — never by itself
//!   disconnects, fails, or rescans. Only a real pulse failure
//!   enters orange **Scanning** (AUTO-SCAN on) and re-scans
//!   endpoints (+ SNI for MASQUE) before any red verdict; red
//!   **Failed** only when the scan/reconnect finds nothing
//!   that validates. AUTO-SCAN off lands **Failed** on the
//!   same config, again only on pulse failure. An inconclusive
//!   pulse (tunnel adapter not identifiable) is never a
//!   failure verdict.
//! - Connect-time AUTO-SCAN order (Android v3.0.9): WG/WARP
//!   **Scanning** (`Scanning Endpoints`) then blue
//!   **Connecting**; MASQUE **Scanning** (`Scanning
//!   Endpoint`) then **Scanning** (`Scanning SNI`) then blue
//!   **Connecting**. **Connected** only after helper
//!   confirmation AND real-traffic validation — never on a
//!   dead endpoint.
//! - No Connected state before the tunnel is actually up (Android:
//!   no Connected before the VPN key icon; Windows: no Connected
//!   before the Wintun adapter + routes are confirmed by the helper).
//! - Reopening the app must not show Connected when Cyber6's own
//!   tunnel is not up (state is derived from the helper, not cached UI).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConnState {
    Disconnected,
    Connecting,
    /// Yellow: V2Ray no-download ping verdict in flight.
    /// The tunnel is still up; no red/green verdict yet.
    Checking,
    /// Orange: WG/MASQUE endpoint/SNI scan in flight
    /// (connect-time AUTO-SCAN or recovery rescan). The
    /// exact stage rides in `ConnStatus.scanLabel`.
    Scanning,
    Connected,
    Paused,
    Failed,
}

/// Exact `ConnStatus.scanLabel` values (Android v3.0.8/9
/// hero sub-labels). WireGuard scans endpoints (plural);
/// MASQUE scans one endpoint, then SNI.
pub const SCAN_LABEL_ENDPOINTS: &str = "Scanning Endpoints";
pub const SCAN_LABEL_ENDPOINT: &str = "Scanning Endpoint";
pub const SCAN_LABEL_SNI: &str = "Scanning SNI";

/// Scan label for a family/stage: MASQUE endpoint vs SNI,
/// WireGuard always the plural endpoints label.
pub fn scan_label(family: crate::models::Family, sni_stage: bool) -> &'static str {
    match family {
        crate::models::Family::Masque if sni_stage => SCAN_LABEL_SNI,
        crate::models::Family::Masque => SCAN_LABEL_ENDPOINT,
        _ => SCAN_LABEL_ENDPOINTS,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnEvent {
    ConnectRequested,
    /// Tunnel adapter + routes confirmed up by the privileged helper.
    TunnelConfirmedUp,
    /// User pressed cancel while Connecting.
    ManualCancel,
    /// User pressed disconnect while Connected.
    ManualDisconnect,
    /// Core/helper reported a hard error.
    HardError,
    /// Health rule judged the session dead (see [`HealthTracker`]).
    HealthFailed,
    ManualPause,
    ManualResume,
    /// AUTO-SCAN / recovery rescan started (orange).
    ScanStarted,
    /// Scan finished; dialling the winner (blue Connecting).
    ScanFinished,
    /// V2Ray no-download window: ping verdict in flight (yellow).
    CheckStarted,
    /// Checking ping proved the live config healthy.
    CheckPassed,
}

pub fn transition(state: ConnState, event: ConnEvent) -> ConnState {
    use ConnEvent::*;
    use ConnState::*;
    match (state, event) {
        (Disconnected, ConnectRequested) => Connecting,
        // Retry after any failure is always allowed: Failed is
        // connectable, never a dead end needing a disconnect.
        (Failed, ConnectRequested) => Connecting,
        // Connect while Paused force-cleans and dials fresh
        // (resume is the separate ManualResume path).
        (Paused, ConnectRequested) => Connecting,
        (Failed, ManualCancel) => Disconnected,
        (Connecting, TunnelConfirmedUp) => Connected,
        // Manual cancel is blue, never red.
        (Connecting, ManualCancel) => Disconnected,
        (Connecting, HardError) => Failed,
        (Connecting, HealthFailed) => Failed,
        (Connected, ManualDisconnect) => Disconnected,
        (Connected, HardError) => Failed,
        (Connected, HealthFailed) => Failed,
        (Failed, ManualDisconnect) => Disconnected,
        (Connected, ManualPause) => Paused,
        (Paused, ManualResume) => Connecting,
        (Paused, ManualDisconnect) => Disconnected,
        // Orange Scanning: connect-time AUTO-SCAN and recovery
        // rescan both enter from Connecting/Connected, leave
        // to blue Connecting for the winner dial, blue
        // Disconnected on manual cancel, red only on a real
        // scan/connect failure verdict.
        (Connecting, ScanStarted) => Scanning,
        (Connected, ScanStarted) => Scanning,
        (Checking, ScanStarted) => Scanning,
        (Scanning, ScanFinished) => Connecting,
        (Scanning, TunnelConfirmedUp) => Connected,
        (Scanning, ManualCancel) => Disconnected,
        (Scanning, ManualDisconnect) => Disconnected,
        (Scanning, HardError) => Failed,
        (Scanning, HealthFailed) => Failed,
        // Yellow Checking: ping first, verdict after. Healthy
        // ping returns to Connected on the same config; a
        // switch dial goes through Connecting; failed ping is
        // the only health path to red.
        (Connected, CheckStarted) => Checking,
        (Checking, CheckPassed) => Connected,
        (Checking, TunnelConfirmedUp) => Connected,
        (Checking, ConnectRequested) => Connecting,
        (Checking, ManualCancel) => Disconnected,
        (Checking, ManualDisconnect) => Disconnected,
        (Checking, HardError) => Failed,
        (Checking, HealthFailed) => Failed,
        (other, _) => other,
    }
}

/// What a new connect request must do, given the session state
/// it finds. This is the rule that replaced the old
/// "already connecting/connected; disconnect first" guard
/// (v0.2.4 bug: that error surfaced as a toast and blocked
/// retry whenever a cancel/health-fail/timeout left the state
/// machine in Connecting/Connected behind the UI's back).
/// A connect request NEVER errors for state reasons: it joins
/// the in-flight attempt, returns the live session, or
/// force-cleans the stale session and connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectClaim {
    /// No live attempt: claim a new generation and connect.
    /// From `Failed` the caller first force-cleans any stale
    /// helper session (stop + verify) — failure always leaves
    /// the machine connectable.
    Start,
    /// Another attempt owns `Connecting` right now (double
    /// click, Smart testing, auto-retry racing a manual tap,
    /// or a manual cancel still tearing down). Wait for its
    /// outcome instead of erroring: success is shared, a
    /// failure is reported as that failure, and a cancelled
    /// teardown lets a post-cancel tap start its own attempt.
    JoinInFlight,
    /// Already `Connected` to the requested profile: idempotent
    /// success (double click landing after the tunnel came up).
    AlreadyConnected,
    /// Stale state that must be force-cleaned before connecting:
    /// `Connecting` with no live owner (timed-out/dead attempt),
    /// `Connected` to a different profile, or `Paused` (the user
    /// asked to connect, not resume). Caller stops + verifies
    /// the helper session, then connects.
    ForceCleanStale,
}

/// Decide a connect claim. `owner_active` = a connect attempt
/// task is actually running for the current generation (false
/// after it timed out / died, which is exactly the stale
/// `Connecting` that used to block every retry).
/// `same_profile` = the live/connecting session is for the
/// profile this request wants.
pub fn connect_claim(state: ConnState, owner_active: bool, same_profile: bool) -> ConnectClaim {
    match state {
        ConnState::Disconnected | ConnState::Failed => ConnectClaim::Start,
        ConnState::Connecting | ConnState::Checking | ConnState::Scanning if owner_active => {
            ConnectClaim::JoinInFlight
        }
        ConnState::Connecting | ConnState::Checking | ConnState::Scanning => {
            ConnectClaim::ForceCleanStale
        }
        ConnState::Connected if same_profile => ConnectClaim::AlreadyConnected,
        ConnState::Connected | ConnState::Paused => ConnectClaim::ForceCleanStale,
    }
}

/// What a caller that joined an in-flight attempt does when
/// that attempt lands. `arrived_after_cancel` distinguishes the
/// two joiners that look identical at claim time: a double
/// click during a healthy attempt (share its outcome, never
/// silently dial twice) vs. a fresh tap after the user
/// cancelled (the teardown they joined was the cancel they
/// already superseded — start their attempt).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinOutcome {
    /// Share the in-flight attempt's success.
    Connected,
    /// Share its failure (report the real error, stored by the
    /// owner — never a state-guard error).
    Failed,
    /// The joined attempt was cancelled and this caller tapped
    /// after that cancel: claim and dial now.
    StartOwnAttempt,
    /// The joined attempt was cancelled and this caller was
    /// part of it (double click): report cancelled, blue.
    Cancelled,
}

pub fn join_outcome(landed: ConnState, arrived_after_cancel: bool) -> JoinOutcome {
    match landed {
        ConnState::Connected => JoinOutcome::Connected,
        ConnState::Failed => JoinOutcome::Failed,
        // Disconnected after Connecting = manual cancel landed.
        // Paused cannot be landed on from Connecting; treat any
        // other landing as a cancellation-shaped outcome.
        _ if arrived_after_cancel => JoinOutcome::StartOwnAttempt,
        _ => JoinOutcome::Cancelled,
    }
}

/// Real-download threshold for Smart candidate acceptance
/// (byte-level leakage from a broken config does not count).
pub const MIN_DOWNLOAD_BYTES_FIRST_WINDOW: u64 = 10 * 1024;
/// User rule 2026-12-11: no download through the config for
/// 15 s (V2Ray) / 10 s (WireGuard/MASQUE) triggers recovery
/// (ping+switch / re-scan+reconnect).
pub fn no_download_limit_secs(family: crate::models::Family) -> u64 {
    match family {
        crate::models::Family::V2ray => 15,
        crate::models::Family::WireGuard | crate::models::Family::Masque => 10,
    }
}
/// Meaningful counter movement that resets an idle clock
/// (Android `RecoveryPolicy.MEANINGFUL_TRAFFIC_BYTES`):
/// keepalive/leak bytes under 1 KB on a dead tunnel must not
/// reset the WG/MASQUE both-cards idle clock forever.
pub const MEANINGFUL_BYTES: u64 = 1024;
/// Back-compat alias: real-download floor for the V2Ray rule.
pub const MOVEMENT_BYTES: u64 = MIN_DOWNLOAD_BYTES_FIRST_WINDOW;
/// WG/MASQUE mid-session both-cards idle window (Android
/// `WG_MASQUE_MID_IDLE_MS`); right after connect it is 10 s.
pub const WG_MASQUE_MID_IDLE_SECS: u64 = 20;
/// Recovery-scan budget (Android `RecoveryPolicy`): at most
/// this many recovery re-scans per profile inside
/// [`RECOVERY_SCAN_WINDOW_SECS`], at least
/// [`RECOVERY_COOLDOWN_SECS`] apart — no loops. A real
/// network/operator change bypasses the budget.
pub const MAX_RECOVERIES_PER_SESSION: u32 = 2;
pub const RECOVERY_COOLDOWN_SECS: u64 = 5 * 60;
pub const RECOVERY_SCAN_WINDOW_SECS: u64 = 30 * 60;
/// Android `RETRY_COUNTDOWN_MS`: health verdicts (no internet /
/// config not answering) show this countdown, then re-check.
pub const RETRY_COUNTDOWN_SECS: u64 = 10;
/// Android `PING_OK_GRACE_MS`: a successful recovery ping keeps
/// the session green this long even while idle.
pub const PING_OK_GRACE_SECS: u64 = 60;
/// Android `SWITCH_COOLDOWN_MS`: minimum spacing between
/// recovery config switches.
pub const SWITCH_COOLDOWN_SECS: u64 = 30;
/// WG/MASQUE health-pulse cadence while connected and idle:
/// a small in-tunnel request this often proves the config
/// alive, so an idle-but-healthy tunnel is never rescanned or
/// failed for silence. Shorter than the 20 s mid-session idle
/// window; the 10 s connect window triggers an immediate
/// pulse instead of a verdict.
pub const PULSE_INTERVAL_SECS: u64 = 15;
/// Traffic movement since the last pulse that makes a pulse
/// unnecessary (the tunnel is demonstrably carrying data).
pub const PULSE_SKIP_MOVEMENT_BYTES: u64 = 10 * 1024;
/// Minimum spacing before re-pulsing after an inconclusive
/// pulse, so an unidentifiable adapter cannot spin the poll.
pub const PULSE_RETRY_SECS: u64 = 5;

/// Whether a WG/MASQUE health pulse is due: immediately when
/// the idle window judged the session unhealthy (pulse is the
/// verdict, never the silence), otherwise every
/// [`PULSE_INTERVAL_SECS`] while idle. Real traffic movement
/// since the last pulse skips it.
pub fn pulse_due(
    secs_since_last_pulse: Option<u64>,
    bytes_moved_since_last_pulse: u64,
    idle_unhealthy: bool,
) -> bool {
    if idle_unhealthy {
        return secs_since_last_pulse.is_none_or(|secs| secs >= PULSE_RETRY_SECS);
    }
    match secs_since_last_pulse {
        None => false, // connect validation just proved traffic
        Some(secs) => {
            secs >= PULSE_INTERVAL_SECS && bytes_moved_since_last_pulse < PULSE_SKIP_MOVEMENT_BYTES
        }
    }
}

/// Named health-failure reason shown under the hero title
/// (Android `healthFailReason`): the underlying network is
/// gone (yellow Checking, never switch/scan) vs the config
/// itself is not answering (red Failed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FailReason {
    NoInternet,
    ConfigDead,
}

/// Underlying-internet verdict from the physical adapter
/// (Android `hasUnderlyingInternet`, which defaults to true
/// when the platform query itself fails): a physical gateway
/// + IPv4 means internet is present; an honestly-offline
/// adapter set means it is not; anything else (enumeration
/// hiccup / unknown adapter type) must not block a switch.
pub fn underlying_internet(has_gateway: bool, has_ipv4: bool, offline: bool) -> bool {
    if has_gateway && has_ipv4 {
        return true;
    }
    !offline
}

/// Recovery re-scan budget from the ages (seconds ago) of
/// earlier recovery scans for one profile (Android
/// `recoveryScanAllowed`).
pub fn recovery_scan_allowed(previous_ages_secs: &[u64]) -> bool {
    let recent: Vec<u64> = previous_ages_secs
        .iter()
        .copied()
        .filter(|age| *age < RECOVERY_SCAN_WINDOW_SECS)
        .collect();
    if recent.len() >= MAX_RECOVERIES_PER_SESSION as usize {
        return false;
    }
    match recent.iter().min() {
        Some(last_age) => *last_age >= RECOVERY_COOLDOWN_SECS,
        None => true,
    }
}

/// Seconds until a recovery re-scan is allowed again, for the
/// countdown UI (Android `recoveryScanRetryAt`); 0 = now.
pub fn recovery_scan_retry_in_secs(previous_ages_secs: &[u64]) -> u64 {
    if recovery_scan_allowed(previous_ages_secs) {
        return 0;
    }
    let mut recent: Vec<u64> = previous_ages_secs
        .iter()
        .copied()
        .filter(|age| *age < RECOVERY_SCAN_WINDOW_SECS)
        .collect();
    recent.sort_unstable(); // youngest first
    let mut wait = 0u64;
    if let Some(last_age) = recent.first() {
        wait = wait.max(RECOVERY_COOLDOWN_SECS.saturating_sub(*last_age));
    }
    if recent.len() >= MAX_RECOVERIES_PER_SESSION as usize {
        // The oldest scan in the window must age out.
        let oldest_age = *recent.last().unwrap();
        wait = wait.max(RECOVERY_SCAN_WINDOW_SECS.saturating_sub(oldest_age));
    }
    wait
}

/// What recovery does next, decided purely from the trigger
/// context so the policy is unit-testable without a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    /// In-tunnel probe proved life (idle user): stay Connected.
    KeepConnected,
    /// V2Ray: ping current + candidates, switch if current failed.
    PingAndMaybeSwitch,
    /// WireGuard/MASQUE: re-scan endpoints (+SNI) and reconnect.
    RescanAndReconnect,
    /// Recovery budget exhausted: red Connection Failed.
    Fail,
}

pub fn recovery_action(
    family: crate::models::Family,
    probe_alive: bool,
    // SMART toggle (V2Ray) / AUTO-SCAN toggle (WG/MASQUE).
    // User rule 2026-12-11: «age smart roshan bood switch
    // kone vagarna ro hamoon config ghabli bemoone» — auto
    // switch/rescan only when the toggle is ON; OFF stays on
    // the same config and shows Connection Failed.
    toggle_on: bool,
    recoveries_done: u32,
    secs_since_last_recovery: Option<u64>,
) -> RecoveryAction {
    if probe_alive {
        return RecoveryAction::KeepConnected;
    }
    // V2Ray always enters yellow Checking and ping-tests the
    // live config first — SMART only decides whether a failed
    // ping may switch config, never whether the verdict is
    // measured. The recovery budget likewise cannot turn a
    // stall red without a ping verdict.
    if family == crate::models::Family::V2ray {
        return RecoveryAction::PingAndMaybeSwitch;
    }
    if !toggle_on {
        return RecoveryAction::Fail;
    }
    if recoveries_done >= MAX_RECOVERIES_PER_SESSION {
        return RecoveryAction::Fail;
    }
    if let Some(secs) = secs_since_last_recovery {
        if secs < RECOVERY_COOLDOWN_SECS {
            return RecoveryAction::Fail;
        }
    }
    RecoveryAction::RescanAndReconnect
}

/// Pure, clock-injected health tracker (seconds since session
/// start, cumulative download/upload bytes). Testable without
/// a real tunnel.
///
/// Two judgement modes (Android `RecoveryPolicy`):
/// - V2Ray (`Download`): real download is >= 10 KB effective;
///   under that floor the session is judged by age (15 s),
///   above it by download-movement freeze (15 s). Upload
///   never substitutes.
/// - WG/MASQUE (`BothDirections`): neither card moving
///   meaningfully (>= 1 KB) for 10 s right after connect (no
///   real traffic yet) / 20 s mid-session is due a rescan.
///
/// Counter-late-start hardening (v0.2.4): windows anchor at
/// the first counter sample, not tracker creation. A first
/// sample already at/over 10 KB (reopen sync onto a live
/// tunnel) counts as real download immediately. A counter
/// reset (adapter recreated, cumulative value drops) rebases
/// and re-anchors instead of looking frozen forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HealthMode {
    Download,
    BothDirections,
}

#[derive(Debug, Clone)]
pub struct HealthTracker {
    session_start_secs: u64,
    mode: HealthMode,
    /// First observed cumulative values; effective totals are
    /// measured from here. `None` until the first sample.
    /// Signed so a counter reset can keep the effective total
    /// continuous.
    baseline_down: Option<i64>,
    baseline_up: i64,
    window_start_secs: u64,
    last_down: u64,
    last_up: u64,
    /// Cumulative values at the last meaningful movement.
    down_anchor: u64,
    up_anchor: u64,
    last_download_movement_secs: u64,
    last_traffic_movement_secs: u64,
    saw_real_download: bool,
    had_real_traffic: bool,
    /// A recovery ping proved the config alive until this
    /// second (Android `PING_OK_GRACE_MS`): idle samples stay
    /// healthy inside the grace instead of re-entering
    /// Checking 15 s later.
    probe_ok_until_secs: u64,
    limit_secs: u64,
    mid_limit_secs: u64,
}

impl HealthTracker {
    pub fn new(now_secs: u64) -> Self {
        Self::with_limit(now_secs, 15)
    }

    pub fn for_family(now_secs: u64, family: crate::models::Family) -> Self {
        match family {
            crate::models::Family::V2ray => Self::with_limit(now_secs, 15),
            crate::models::Family::WireGuard | crate::models::Family::Masque => {
                let mut tracker = Self::with_limit(now_secs, 10);
                tracker.mode = HealthMode::BothDirections;
                tracker.mid_limit_secs = WG_MASQUE_MID_IDLE_SECS;
                tracker
            }
        }
    }

    pub fn with_limit(now_secs: u64, limit_secs: u64) -> Self {
        HealthTracker {
            session_start_secs: now_secs,
            mode: HealthMode::Download,
            baseline_down: None,
            baseline_up: 0,
            window_start_secs: now_secs,
            last_down: 0,
            last_up: 0,
            down_anchor: 0,
            up_anchor: 0,
            last_download_movement_secs: now_secs,
            last_traffic_movement_secs: now_secs,
            saw_real_download: false,
            had_real_traffic: false,
            probe_ok_until_secs: 0,
            limit_secs,
            mid_limit_secs: limit_secs,
        }
    }

    /// Real download (>= 10 KB effective) has been observed.
    /// Smart Connect's candidate health probe uses this to
    /// accept a candidate early instead of waiting out the
    /// whole first window.
    pub fn saw_real_download(&self) -> bool {
        self.saw_real_download
    }

    /// Seconds since download last moved meaningfully (LOG).
    pub fn frozen_secs(&self, now_secs: u64) -> u64 {
        now_secs.saturating_sub(self.last_download_movement_secs)
    }

    /// An in-tunnel probe / recovery ping just proved the
    /// tunnel carries traffic. That is movement for health
    /// purposes: reset the idle clocks instead of failing a
    /// live tunnel.
    pub fn note_probe_success(&mut self, now_secs: u64) {
        self.last_download_movement_secs = now_secs;
        self.last_traffic_movement_secs = now_secs;
        self.down_anchor = self.last_down;
        self.up_anchor = self.last_up;
        self.saw_real_download = true;
        self.had_real_traffic = true;
        self.probe_ok_until_secs = now_secs.saturating_add(PING_OK_GRACE_SECS);
    }

    /// A health pulse / probe just failed for real: any
    /// earlier probe-ok grace no longer protects the session,
    /// so the idle verdict can land.
    pub fn note_probe_failure(&mut self) {
        self.probe_ok_until_secs = 0;
    }

    fn effective_down(&self) -> u64 {
        match self.baseline_down {
            Some(baseline) => (self.last_down as i64).saturating_sub(baseline).max(0) as u64,
            None => 0,
        }
    }

    fn effective_up(&self) -> u64 {
        (self.last_up as i64)
            .saturating_sub(self.baseline_up)
            .max(0) as u64
    }

    /// Feed a download-only sample; returns `true` while healthy.
    pub fn sample(&mut self, now_secs: u64, download_bytes_total: u64) -> bool {
        let up = self.last_up;
        self.sample_both(now_secs, download_bytes_total, up)
    }

    /// Feed a download+upload sample; returns `true` while
    /// healthy (no Checking/Scanning verdict due).
    pub fn sample_both(
        &mut self,
        now_secs: u64,
        download_bytes_total: u64,
        upload_bytes_total: u64,
    ) -> bool {
        if self.baseline_down.is_none() {
            self.baseline_down = Some(download_bytes_total as i64);
            self.baseline_up = upload_bytes_total as i64;
            self.window_start_secs = now_secs.max(self.session_start_secs);
            self.last_down = download_bytes_total;
            self.last_up = upload_bytes_total;
            self.down_anchor = download_bytes_total;
            self.up_anchor = upload_bytes_total;
            self.last_download_movement_secs = now_secs;
            self.last_traffic_movement_secs = now_secs;
            if download_bytes_total >= MIN_DOWNLOAD_BYTES_FIRST_WINDOW {
                // Reopen sync onto a live tunnel: existing
                // download is real, judge by freeze from here.
                self.saw_real_download = true;
                self.had_real_traffic = true;
                self.baseline_down = Some(
                    (download_bytes_total as i64)
                        .saturating_sub(MIN_DOWNLOAD_BYTES_FIRST_WINDOW as i64),
                );
            }
            return true;
        }
        // Counter resets (adapter recreated / helper baseline
        // moved): keep effective totals continuous, re-anchor
        // the windows, never read as a frozen tunnel.
        if download_bytes_total < self.last_down {
            let effective_before = self.effective_down();
            self.baseline_down =
                Some((download_bytes_total as i64).saturating_sub(effective_before as i64));
            self.down_anchor = download_bytes_total;
            self.window_start_secs = now_secs;
            self.last_download_movement_secs = now_secs;
            self.last_traffic_movement_secs = now_secs;
        }
        if upload_bytes_total < self.last_up {
            let effective_before = self.effective_up();
            self.baseline_up = (upload_bytes_total as i64).saturating_sub(effective_before as i64);
            self.up_anchor = upload_bytes_total;
            self.last_traffic_movement_secs = now_secs;
        }
        self.last_down = download_bytes_total;
        self.last_up = upload_bytes_total;
        if download_bytes_total.saturating_sub(self.down_anchor) >= MEANINGFUL_BYTES {
            self.down_anchor = download_bytes_total;
            self.last_download_movement_secs = now_secs;
            self.last_traffic_movement_secs = now_secs;
        }
        if upload_bytes_total.saturating_sub(self.up_anchor) >= MEANINGFUL_BYTES {
            self.up_anchor = upload_bytes_total;
            self.last_traffic_movement_secs = now_secs;
        }
        if self.effective_down() >= MIN_DOWNLOAD_BYTES_FIRST_WINDOW {
            self.saw_real_download = true;
        }
        if self.effective_down().saturating_add(self.effective_up())
            >= MIN_DOWNLOAD_BYTES_FIRST_WINDOW
        {
            self.had_real_traffic = true;
        }
        if now_secs < self.probe_ok_until_secs {
            return true;
        }
        match self.mode {
            HealthMode::Download => {
                if self.effective_down() >= MIN_DOWNLOAD_BYTES_FIRST_WINDOW {
                    now_secs.saturating_sub(self.last_download_movement_secs) < self.limit_secs
                } else {
                    // No real download yet: leaked bytes under
                    // the floor do not extend the grace.
                    now_secs.saturating_sub(self.window_start_secs) < self.limit_secs
                }
            }
            HealthMode::BothDirections => {
                if self.had_real_traffic {
                    now_secs.saturating_sub(self.last_traffic_movement_secs) < self.mid_limit_secs
                } else {
                    // Due only when BOTH the session is past
                    // the connect window AND neither card has
                    // moved for that long (Android
                    // wgMasqueRescanDue).
                    !(now_secs.saturating_sub(self.window_start_secs) >= self.limit_secs
                        && now_secs.saturating_sub(self.last_traffic_movement_secs)
                            >= self.limit_secs)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_cancel_is_disconnected_never_failed() {
        assert_eq!(
            transition(ConnState::Connecting, ConnEvent::ManualCancel),
            ConnState::Disconnected
        );
    }

    #[test]
    fn no_connected_before_tunnel_confirmed() {
        // ConnectRequested alone can never yield Connected.
        assert_eq!(
            transition(ConnState::Disconnected, ConnEvent::ConnectRequested),
            ConnState::Connecting
        );
        assert_eq!(
            transition(ConnState::Connecting, ConnEvent::TunnelConfirmedUp),
            ConnState::Connected
        );
    }

    #[test]
    fn connect_claim_never_blocks_retry() {
        use ConnectClaim::*;
        // Fail -> connect, health-fail -> connect: Failed is
        // always immediately connectable.
        assert_eq!(connect_claim(ConnState::Failed, false, true), Start);
        assert_eq!(connect_claim(ConnState::Failed, false, false), Start);
        assert_eq!(connect_claim(ConnState::Disconnected, false, false), Start);
        // Timeout/dead owner -> connect: Connecting with nobody
        // running it is stale, force-cleaned, never an error.
        assert_eq!(
            connect_claim(ConnState::Connecting, false, true),
            ForceCleanStale
        );
        // Double click / retry race / Smart testing: join the
        // live attempt instead of erroring.
        assert_eq!(
            connect_claim(ConnState::Connecting, true, true),
            JoinInFlight
        );
        assert_eq!(
            connect_claim(ConnState::Connecting, true, false),
            JoinInFlight
        );
        // Double click landing after success: idempotent.
        assert_eq!(
            connect_claim(ConnState::Connected, false, true),
            AlreadyConnected
        );
        // Connected elsewhere / paused stale session: clean + dial.
        assert_eq!(
            connect_claim(ConnState::Connected, false, false),
            ForceCleanStale
        );
        assert_eq!(
            connect_claim(ConnState::Paused, false, true),
            ForceCleanStale
        );
    }

    #[test]
    fn join_outcome_double_click_vs_cancel_retap() {
        // Double click shares the attempt's outcome.
        assert_eq!(
            join_outcome(ConnState::Connected, false),
            JoinOutcome::Connected
        );
        assert_eq!(join_outcome(ConnState::Failed, false), JoinOutcome::Failed);
        assert_eq!(
            join_outcome(ConnState::Disconnected, false),
            JoinOutcome::Cancelled
        );
        // Cancel, then immediately tap connect again: the tap
        // joined the cancel teardown and must dial its own
        // attempt once teardown lands (the v0.2.4 toast race).
        assert_eq!(
            join_outcome(ConnState::Disconnected, true),
            JoinOutcome::StartOwnAttempt
        );
        // But a post-cancel tap still shares a success/failure
        // landing — it never dials over a live tunnel.
        assert_eq!(
            join_outcome(ConnState::Connected, true),
            JoinOutcome::Connected
        );
        assert_eq!(join_outcome(ConnState::Failed, true), JoinOutcome::Failed);
    }

    #[test]
    fn failed_is_always_connectable() {
        assert_eq!(
            transition(ConnState::Failed, ConnEvent::ConnectRequested),
            ConnState::Connecting
        );
        assert_eq!(
            transition(ConnState::Paused, ConnEvent::ConnectRequested),
            ConnState::Connecting
        );
    }

    #[test]
    fn no_download_window_triggers() {
        // Only the full window with NO download triggers
        // recovery; anything shorter stays Connected.
        let mut h = HealthTracker::with_limit(0, 30);
        assert!(h.sample(0, 0));
        assert!(h.sample(10, 900)); // old 10s rule would fail here
        assert!(h.sample(29, 900));
        assert!(!h.sample(30, 900));
        // Real movement resets the clock.
        let mut h = HealthTracker::with_limit(0, 30);
        assert!(h.sample(0, 0));
        assert!(h.sample(25, 50_000));
        assert!(h.sample(54, 50_000));
        assert!(!h.sample(55, 50_000));
    }

    #[test]
    fn late_first_counter_sample_anchors_window() {
        let mut h = HealthTracker::with_limit(0, 30);
        assert!(h.sample(30, 0));
        assert!(h.sample(59, 900));
        assert!(!h.sample(60, 900));
    }

    #[test]
    fn reopen_onto_live_tunnel_counts_existing_download() {
        let mut h = HealthTracker::with_limit(0, 30);
        assert!(h.sample(1, 5_000_000));
        assert!(h.sample(30, 5_000_000));
        assert!(!h.sample(31, 5_000_000));
    }

    #[test]
    fn counter_reset_rebases_instead_of_freezing() {
        let mut h = HealthTracker::with_limit(0, 30);
        assert!(h.sample(0, 0));
        assert!(h.sample(3, 50_000));
        assert!(h.sample(20, 100)); // counter reset = movement
        assert!(h.sample(49, 100));
        assert!(!h.sample(50, 100));
    }

    #[test]
    fn idle_5min_with_probe_success_stays_healthy() {
        // Idle user: counter frozen, but each stall judgement is
        // preceded by an in-tunnel probe; success keeps the
        // session green for the 60 s ping-ok grace, so 5+ idle
        // minutes never trigger recovery.
        let mut h = HealthTracker::with_limit(0, 30);
        assert!(h.sample(0, 0));
        assert!(h.sample(3, 50_000));
        let mut t = 33;
        while t <= 393 {
            assert!(!h.sample(t, 50_000), "window judgement at {t}s");
            h.note_probe_success(t);
            assert!(h.sample(t, 50_000), "probe success revives at {t}s");
            assert!(h.sample(t + 59, 50_000), "grace holds at {}s", t + 59);
            t += 60;
        }
    }

    #[test]
    fn family_no_download_windows() {
        use crate::models::Family;
        assert_eq!(no_download_limit_secs(Family::V2ray), 15);
        assert_eq!(no_download_limit_secs(Family::WireGuard), 10);
        assert_eq!(no_download_limit_secs(Family::Masque), 10);
        let mut h = HealthTracker::for_family(0, Family::Masque);
        assert!(h.sample(0, 0));
        assert!(h.sample(9, 0));
        assert!(!h.sample(10, 0));
    }

    #[test]
    fn recovery_action_policy() {
        use crate::models::Family;
        // Idle-but-alive never triggers, whatever the family.
        assert_eq!(
            recovery_action(Family::V2ray, true, true, 0, None),
            RecoveryAction::KeepConnected
        );
        assert_eq!(
            recovery_action(Family::Masque, true, true, 99, Some(0)),
            RecoveryAction::KeepConnected
        );
        // Dead download: V2Ray ping+switch, WG/MASQUE rescan.
        assert_eq!(
            recovery_action(Family::V2ray, false, true, 0, None),
            RecoveryAction::PingAndMaybeSwitch
        );
        assert_eq!(
            recovery_action(Family::WireGuard, false, true, 0, None),
            RecoveryAction::RescanAndReconnect
        );
        assert_eq!(
            recovery_action(Family::Masque, false, true, 1, Some(3600)),
            RecoveryAction::RescanAndReconnect
        );
        // SMART off: V2Ray still enters Checking and pings
        // first; only the switch is gated by the toggle.
        assert_eq!(
            recovery_action(Family::V2ray, false, false, 0, None),
            RecoveryAction::PingAndMaybeSwitch
        );
        // AUTO-SCAN off: WG/MASQUE stay on the same config,
        // red Connection Failed, never auto-rescan.
        assert_eq!(
            recovery_action(Family::Masque, false, false, 0, None),
            RecoveryAction::Fail
        );
        // Bounded WG/MASQUE rescans fail red instead of
        // looping; the V2Ray ping verdict is never budgeted
        // away (no red without a failed ping).
        assert_eq!(
            recovery_action(Family::V2ray, false, true, MAX_RECOVERIES_PER_SESSION, None),
            RecoveryAction::PingAndMaybeSwitch
        );
        assert_eq!(
            recovery_action(
                Family::Masque,
                false,
                true,
                MAX_RECOVERIES_PER_SESSION,
                None
            ),
            RecoveryAction::Fail
        );
        assert_eq!(
            recovery_action(
                Family::WireGuard,
                false,
                true,
                1,
                Some(RECOVERY_COOLDOWN_SECS - 1)
            ),
            RecoveryAction::Fail
        );
    }

    #[test]
    fn moving_download_stays_healthy() {
        let mut h = HealthTracker::new(0);
        assert!(h.sample(0, 0));
        for t in 1..60u64 {
            assert!(h.sample(t, t * 20_000));
        }
    }
    #[test]
    fn checking_and_scanning_transitions() {
        use ConnEvent::*;
        use ConnState::*;
        // V2Ray: Connected -> Checking -> Connected (healthy
        // ping, same config) / Failed (failed ping) /
        // Connecting (Smart switch dial) / Disconnected (cancel).
        assert_eq!(transition(Connected, CheckStarted), Checking);
        assert_eq!(transition(Checking, CheckPassed), Connected);
        assert_eq!(transition(Checking, HealthFailed), Failed);
        assert_eq!(transition(Checking, ConnectRequested), Connecting);
        assert_eq!(transition(Checking, ManualCancel), Disconnected);
        // WG/MASQUE: Scanning -> Connecting (winner dial) ->
        // Connected only on confirmation; cancel is blue.
        assert_eq!(transition(Connecting, ScanStarted), Scanning);
        assert_eq!(transition(Connected, ScanStarted), Scanning);
        assert_eq!(transition(Scanning, ScanFinished), Connecting);
        assert_eq!(transition(Scanning, ManualCancel), Disconnected);
        assert_eq!(transition(Scanning, HealthFailed), Failed);
        // A connect tap joins a live Checking/Scanning owner.
        assert_eq!(
            connect_claim(Checking, true, true),
            ConnectClaim::JoinInFlight
        );
        assert_eq!(
            connect_claim(Scanning, true, false),
            ConnectClaim::JoinInFlight
        );
        assert_eq!(
            connect_claim(Scanning, false, false),
            ConnectClaim::ForceCleanStale
        );
        // Exact scan labels.
        use crate::models::Family;
        assert_eq!(scan_label(Family::WireGuard, false), "Scanning Endpoints");
        assert_eq!(scan_label(Family::Masque, false), "Scanning Endpoint");
        assert_eq!(scan_label(Family::Masque, true), "Scanning SNI");
        // Serde wire names for the frontend contract.
        assert_eq!(serde_json::to_string(&Checking).unwrap(), "\"checking\"");
        assert_eq!(serde_json::to_string(&Scanning).unwrap(), "\"scanning\"");
    }

    #[test]
    fn wg_masque_both_cards_idle_windows() {
        use crate::models::Family;
        // Right after connect: both unmoved 10 s -> due.
        // Upload movement alone keeps it alive (both-cards rule).
        let mut h = HealthTracker::for_family(0, Family::WireGuard);
        assert!(h.sample_both(0, 0, 0));
        assert!(h.sample_both(9, 0, 5_000));
        assert!(h.sample_both(18, 0, 5_000));
        assert!(!h.sample_both(19, 0, 5_000));
        // Keepalive leak bytes (< 1 KB) never reset the clock.
        let mut h = HealthTracker::for_family(0, Family::Masque);
        assert!(h.sample_both(0, 0, 0));
        assert!(h.sample_both(5, 400, 300));
        assert!(h.sample_both(9, 700, 500));
        assert!(!h.sample_both(10, 900, 600));
        // Mid-session (real traffic seen): 20 s both frozen.
        let mut h = HealthTracker::for_family(0, Family::WireGuard);
        assert!(h.sample_both(0, 0, 0));
        assert!(h.sample_both(2, 50_000, 5_000));
        assert!(h.sample_both(21, 50_000, 5_000));
        assert!(!h.sample_both(22, 50_000, 5_000));
    }

    #[test]
    fn v2ray_leakage_under_floor_still_stalls_at_15s() {
        use crate::models::Family;
        let mut h = HealthTracker::for_family(0, Family::V2ray);
        assert!(h.sample(0, 0));
        // Meaningful-looking trickle, still under 10 KB total:
        // the age rule fires at 15 s regardless.
        assert!(h.sample(7, 4_000));
        assert!(h.sample(14, 8_000));
        assert!(!h.sample(15, 9_000));
        // Upload never substitutes for download.
        let mut h = HealthTracker::for_family(0, Family::V2ray);
        assert!(h.sample_both(0, 0, 0));
        assert!(h.sample_both(14, 0, 500_000));
        assert!(!h.sample_both(15, 0, 900_000));
    }

    #[test]
    fn fail_reason_and_retry_policy() {
        // Wire names for the frontend contract.
        assert_eq!(
            serde_json::to_string(&FailReason::NoInternet).unwrap(),
            "\"noInternet\""
        );
        assert_eq!(
            serde_json::to_string(&FailReason::ConfigDead).unwrap(),
            "\"configDead\""
        );
        assert_eq!(RETRY_COUNTDOWN_SECS, 10);
        // Underlying internet: gateway+IPv4 = present; honestly
        // offline = absent; unknown enumeration never blocks.
        assert!(underlying_internet(true, true, false));
        assert!(!underlying_internet(false, false, true));
        assert!(underlying_internet(false, false, false));
        assert!(underlying_internet(true, false, false));
    }

    #[test]
    fn recovery_scan_budget_and_countdown() {
        // No previous scan / old scans: allowed now.
        assert!(recovery_scan_allowed(&[]));
        assert_eq!(recovery_scan_retry_in_secs(&[]), 0);
        assert!(recovery_scan_allowed(&[RECOVERY_SCAN_WINDOW_SECS + 5]));
        // One scan 60 s ago: 5 min cooldown, 240 s to wait.
        assert!(!recovery_scan_allowed(&[60]));
        assert_eq!(recovery_scan_retry_in_secs(&[60]), 240);
        assert!(recovery_scan_allowed(&[RECOVERY_COOLDOWN_SECS]));
        // Two scans in the window: cap until the oldest ages out.
        assert!(!recovery_scan_allowed(&[400, 1000]));
        assert_eq!(
            recovery_scan_retry_in_secs(&[400, 1000]),
            RECOVERY_SCAN_WINDOW_SECS - 1000
        );
    }

    #[test]
    fn ping_ok_grace_keeps_idle_session_green() {
        use crate::models::Family;
        let mut h = HealthTracker::for_family(0, Family::V2ray);
        assert!(h.sample(0, 0));
        assert!(!h.sample(15, 0)); // stall -> Checking
        h.note_probe_success(15); // ping proved it alive
                                  // Idle inside the 60 s grace: no re-Checking at +15 s.
        assert!(h.sample(30, 0));
        assert!(h.sample(74, 0));
        // Grace over and still frozen: stall verdict returns.
        assert!(!h.sample(75, 0));
    }
    #[test]
    fn pulse_due_policy() {
        // Idle verdict due: pulse now (it decides, not silence),
        // but do not spin after an inconclusive pulse.
        assert!(pulse_due(None, 0, true));
        assert!(pulse_due(Some(PULSE_RETRY_SECS), 0, true));
        assert!(!pulse_due(Some(1), 0, true));
        // Periodic idle pulse every interval.
        assert!(!pulse_due(None, 0, false));
        assert!(!pulse_due(Some(PULSE_INTERVAL_SECS - 1), 0, false));
        assert!(pulse_due(Some(PULSE_INTERVAL_SECS), 0, false));
        // Real traffic movement makes the pulse unnecessary.
        assert!(!pulse_due(
            Some(PULSE_INTERVAL_SECS),
            PULSE_SKIP_MOVEMENT_BYTES,
            false
        ));
    }

    #[test]
    fn wg_masque_idle_pulse_success_never_fails() {
        use crate::models::Family;
        // Idle WG session: silence alone reaches the pulse
        // gate, a successful pulse keeps it green indefinitely.
        let mut h = HealthTracker::for_family(0, Family::WireGuard);
        assert!(h.sample_both(0, 0, 0));
        assert!(!h.sample_both(10, 0, 0)); // idle window: pulse, not verdict
        h.note_probe_success(10);
        for t in [25u64, 40, 55, 70] {
            assert!(h.sample_both(t, 0, 0), "pulse grace at {t}s");
            h.note_probe_success(t);
        }
        // A real pulse failure removes the grace protection.
        h.note_probe_failure();
        assert!(!h.sample_both(90, 0, 0));
    }
}
