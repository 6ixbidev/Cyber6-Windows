//! Cyber6 Windows — Tauri 2 shell.
//!
//! Phase 2: connect flow is wired to the real privileged helper
//! (`Cyber6Helper` service over its ACL'd named pipe) and the pinned
//! official core binaries. There is **no fake Connected state**:
//! Connected is shown only after the helper confirms adapter +
//! routes + DNS are up, health is then judged by download movement
//! (Android rule), and manual cancel returns to blue Disconnected.
//! On non-Windows (dev rig) the helper call fails honestly.

use cyber6_core::generate::{generate_singbox, generate_usque, generate_xray, server_endpoint};
use cyber6_core::health::{
    connect_claim, join_outcome, pulse_due, recovery_action, recovery_scan_allowed,
    recovery_scan_retry_in_secs, scan_label, underlying_internet, ConnState, ConnectClaim,
    FailReason, HealthTracker, JoinOutcome, RecoveryAction, RETRY_COUNTDOWN_SECS,
    SWITCH_COOLDOWN_SECS,
};
use cyber6_core::models::{AppData, Engine, Family, Profile, Settings};
use cyber6_core::ping::{self, CorePaths, PingOutcome};
use cyber6_core::scanner::{self, ScanCandidate, ScanHit};
use cyber6_core::smart;
use cyber6_core::speedtest::{self, CurlStream, SpeedResult, TransportKind};
use cyber6_core::storage;
use cyber6_core::usage::{parse_clash_connections, parse_xray_stats, CounterTracker, UsageSession};
use cyber6_core::{GenOptions, Mode};
use cyber6_helper::protocol::{Command, Request, Response, TunnelState, PROTOCOL_VERSION};
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager, State};

mod app_picker;
mod net;

// ---------------------------------------------------------------------
// Startup diagnostics: a GUI-subsystem app that dies before its
// window appears must never fail silently (v1.0.0 field report:
// clicking did nothing). Every stage is appended to
// %APPDATA%\Cyber6\startup.log, panics are logged AND shown in a
// native dialog, and no helper/network work runs before the
// window is shown.
// ---------------------------------------------------------------------

pub fn startup_log_path() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("Cyber6").join("startup.log");
        }
    }
    std::env::temp_dir().join("Cyber6-startup.log")
}

pub fn startup_log(message: &str) {
    use std::io::Write;
    let path = startup_log_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // Keep the log bounded: rotate at ~256 KiB.
    if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > 256 * 1024 {
        let _ = std::fs::rename(&path, path.with_extension("log.old"));
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(
            f,
            "[{:02}:{:02}:{:02} UTC pid={}] {}",
            (secs / 3600) % 24,
            (secs / 60) % 60,
            secs % 60,
            std::process::id(),
            message
        );
    }
}

#[cfg(windows)]
pub fn show_fatal_dialog(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let text = wide(&format!(
        "{message}\n\nDetails were written to:\n{}",
        startup_log_path().display()
    ));
    let title = wide("Cyber6 failed to start");
    // SAFETY: NUL-terminated UTF-16 buffers outlive the call.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
pub fn show_fatal_dialog(message: &str) {
    eprintln!("Cyber6 failed to start: {message}");
}

fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = format!("PANIC: {info}");
            startup_log(&msg);
            previous(info);
            // Only the UI process shows a dialog; the service
            // (SYSTEM, session 0) must never block on one.
            let service = std::env::args().any(|a| a == "--helper-service");
            if !service {
                show_fatal_dialog(&format!("Cyber6 hit an internal error.\n\n{msg}"));
            }
        }));
    });
}

/// Single-binary dual mode: Cyber6.exe is both the UI and, with
/// `--helper-service`, the privileged Windows service (no
/// separate Cyber6Helper.exe ships anymore). Returns Some(exit
/// code) when a helper mode was requested.
pub fn run_helper_mode() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let mode = if args.iter().any(|a| a == "--helper-service") {
        "service"
    } else if args.iter().any(|a| a == "--install-service") {
        "install"
    } else if args.iter().any(|a| a == "--helper-console") {
        "console"
    } else {
        return None;
    };
    install_panic_hook();
    startup_log(&format!(
        "helper mode start: {mode} v{}",
        env!("CARGO_PKG_VERSION")
    ));
    #[cfg(windows)]
    {
        let result = match mode {
            "install" => cyber6_helper::windows::service::install_service(),
            "console" => cyber6_helper::windows::service::run_console(),
            _ => cyber6_helper::windows::service::run_service(),
        };
        match result {
            Ok(()) => Some(0),
            Err(e) => {
                startup_log(&format!("helper mode {mode} failed: {e}"));
                // --quiet: the NSIS installer retries and reports
                // the exact failure itself; no popup per attempt.
                if mode == "install" && !args.iter().any(|a| a == "--quiet") {
                    show_fatal_dialog(&format!("Cyber6 helper service install failed:\n{e}"));
                }
                Some(1)
            }
        }
    }
    #[cfg(not(windows))]
    {
        startup_log("helper mode unsupported on this platform");
        Some(1)
    }
}

/// What a health-verdict retry does when its countdown
/// expires (or the user taps Retry, which skips the countdown
/// and, for WG/MASQUE, scans/reconnects on demand like
/// Android `onHealthRetry`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryKind {
    /// V2Ray: yellow Checking + ping the live config again;
    /// switch only on a confirmed failed ping (SMART on).
    V2rayRecheck,
    /// WG/MASQUE tunnel still up: re-evaluate traffic /
    /// internet / AUTO-SCAN budget; scan only when allowed.
    WgReevaluate,
    /// Tunnel is down (switch/scan candidates exhausted):
    /// dial again (Smart for V2Ray when SMART on, AUTO-SCAN
    /// connect path for WG/MASQUE).
    Reconnect,
}

struct ConnInfo {
    state: ConnState,
    /// Exact orange-Scanning stage label while
    /// `state == Scanning`: "Scanning Endpoints" (WG) |
    /// "Scanning Endpoint" | "Scanning SNI" (MASQUE).
    /// `None` in every other state.
    scan_label: Option<String>,
    profile_id: Option<String>,
    proxy_mode: bool,
    health: Option<HealthTracker>,
    started_at: Option<Instant>,
    download_bytes: u64,
    upload_bytes: u64,
    cancel_requested: bool,
    kill_switch_engaged: bool,
    kill_switch_pending: bool,
    system_proxy_applied: bool,
    /// Reopen rule: helper state is queried once on first status poll
    /// instead of trusting cached UI state.
    synced_with_helper: bool,
    /// Local inbound ports of the live session (normally
    /// 10808/8080; free-port fallback when held by another
    /// program). Network-info/speed/system-proxy must use the
    /// session's real ports, never assume the defaults.
    socks_port: u16,
    http_port: u16,
    /// Consecutive transient status-poll failures while
    /// Connected; one pipe hiccup must not flash red Failed.
    status_errors: u32,
    /// Session generation. Every connect/smart/switch/resume
    /// claim, disconnect, and health-fail transition bumps it;
    /// async completions (connect owner, status poll, teardown)
    /// apply their result only if their generation is still
    /// current, so a stale completion can never overwrite a
    /// newer session or stop its tunnel.
    generation: u64,
    /// A connect/smart/switch/resume attempt task is actually
    /// running for `generation`. `Connecting` without an owner
    /// is stale (timed-out/dead attempt) and is force-cleaned
    /// by the next connect instead of blocking it.
    owner_active: bool,
    /// The live owner is in Smart's ping-testing phase (state
    /// is Connecting from the claim, so manual taps join and
    /// cancel works during testing).
    smart_testing: bool,
    /// Real error of the last failed attempt, shared with
    /// callers that joined it (double click) instead of a
    /// state-guard error.
    last_error: Option<String>,
    connecting_since: Option<Instant>,
    /// Live usage recording for the current session (v0.2.7:
    /// usage was never recorded before — record_daily had no
    /// caller). Begun on every successful connect/switch/
    /// resume, finalized on disconnect/pause/switch/failure.
    usage: Option<ActiveUsage>,
    /// Loopback stats API port of the live core (Xray
    /// StatsService / sing-box clash_api); proxy-mode counters.
    api_port: u16,
    /// Recovery re-scan times per profile (Android
    /// `recoveryScanAts`): budget 2 per 30 min, 5 min apart;
    /// a network/operator change bypasses it. Persists across
    /// sessions like Android's in-memory map.
    recovery_scan_ats: HashMap<String, Vec<Instant>>,
    /// Last recovery config switch (Android
    /// `recoverySwitchAt` + 30 s switch cooldown).
    last_switch_at: Option<Instant>,
    /// Named health verdict under the hero title (Android
    /// `healthFailReason`): no-internet (yellow Checking,
    /// never switch/scan) vs config-not-answering (red
    /// Failed). `None` outside a health verdict.
    fail_reason: Option<FailReason>,
    /// When the countdown expires and the retry re-checks
    /// (Android `healthRetryAt`); `None` = manual Retry only.
    retry_at: Option<Instant>,
    retry_kind: Option<RetryKind>,
    /// Card byte total (down+up) when the verdict landed;
    /// meaningful movement past it proves the tunnel alive.
    retry_bytes: u64,
    /// The tunnel is still up behind a Failed verdict
    /// (Android keeps it up; hero button = Disconnect).
    fail_tunnel_up: bool,
    /// Last network/operator-change recovery trigger (cooldown
    /// so a flapping link cannot rescan in a loop).
    last_network_change_at: Option<Instant>,
    /// Core stats API failure already logged for this session
    /// (cards/usage freeze honestly instead of mixing in TUN
    /// adapter bytes, which are a different accounting).
    core_counters_failed: bool,
    /// WG/MASQUE health pulse bookkeeping, scoped to
    /// `pulse_generation`: last pulse time, TUN byte total at
    /// that pulse, one pulse in flight at most, and a
    /// confirmed pulse failure waiting for the status poll to
    /// land the rescan/Failed verdict. Idle silence alone
    /// never lands that verdict.
    pulse_generation: u64,
    last_pulse_at: Option<Instant>,
    pulse_bytes: u64,
    pulse_in_flight: bool,
    pulse_failed: bool,
}

/// One in-progress usage session being recorded incrementally.
struct ActiveUsage {
    family: Family,
    /// Engine of the session being recorded. Counter-source
    /// selection must use THIS, not `conn.profile_id`: during a
    /// switch the claim has already overwritten profile_id with
    /// the target while the old core is still the one counting.
    engine: Engine,
    profile_id: Option<String>,
    tracker: CounterTracker,
    started_ms: i64,
    last_persist: Instant,
}

impl Default for ConnInfo {
    fn default() -> Self {
        ConnInfo {
            state: ConnState::Disconnected,
            scan_label: None,
            profile_id: None,
            proxy_mode: false,
            health: None,
            started_at: None,
            download_bytes: 0,
            upload_bytes: 0,
            cancel_requested: false,
            kill_switch_engaged: false,
            kill_switch_pending: false,
            system_proxy_applied: false,
            synced_with_helper: false,
            socks_port: 10808,
            http_port: 8080,
            status_errors: 0,
            generation: 0,
            owner_active: false,
            smart_testing: false,
            last_error: None,
            connecting_since: None,
            usage: None,
            api_port: 10085,
            recovery_scan_ats: HashMap::new(),
            last_switch_at: None,
            fail_reason: None,
            retry_at: None,
            retry_kind: None,
            retry_bytes: 0,
            fail_tunnel_up: false,
            last_network_change_at: None,
            core_counters_failed: false,
            pulse_generation: 0,
            last_pulse_at: None,
            pulse_bytes: 0,
            pulse_in_flight: false,
            pulse_failed: false,
        }
    }
}

struct AppState {
    data: Mutex<AppData>,
    data_path: PathBuf,
    conn: Mutex<ConnInfo>,
    /// Cooperative cancellation for the long-running Phase 3
    /// operations (ping batch / Smart testing / scan / speed).
    ping_cancel: Arc<AtomicBool>,
    smart_cancel: Arc<AtomicBool>,
    scan_cancel: Arc<AtomicBool>,
    speed_cancel: Arc<AtomicBool>,
}

impl AppState {
    fn persist(&self, data: &AppData) -> Result<(), String> {
        storage::save(&self.data_path, data)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnStatus {
    state: ConnState,
    /// "Scanning Endpoints" | "Scanning Endpoint" |
    /// "Scanning SNI" while state == "scanning", else null.
    scan_label: Option<String>,
    profile_id: Option<String>,
    download_bytes: u64,
    upload_bytes: u64,
    proxy_mode: bool,
    kill_switch_engaged: bool,
    kill_switch_pending: bool,
    system_proxy_applied: bool,
    /// Authoritative connect-timer seconds. `started_at` is
    /// re-anchored on EVERY successful connect/switch/smart
    /// re-pick/resume, so the UI timer resets on protocol or
    /// server change instead of carrying over (v0.2.7).
    session_elapsed_secs: u64,
    /// Named health reason (`noInternet` / `configDead`)
    /// while Checking/Failed on a health verdict, else null.
    fail_reason: Option<FailReason>,
    /// Seconds until the auto-retry re-check; null = no
    /// countdown (manual Retry only / no verdict).
    retry_in_secs: Option<u64>,
    /// Tunnel still up behind a red Failed verdict.
    fail_tunnel_up: bool,
    /// Smart ping-testing phase (hero title); false while
    /// dialling the ranked candidate (plain Connecting).
    smart_testing: bool,
}

impl From<&ConnInfo> for ConnStatus {
    fn from(c: &ConnInfo) -> Self {
        ConnStatus {
            state: c.state,
            scan_label: if c.state == ConnState::Scanning {
                c.scan_label.clone()
            } else {
                None
            },
            profile_id: c.profile_id.clone(),
            download_bytes: c.download_bytes,
            upload_bytes: c.upload_bytes,
            proxy_mode: c.proxy_mode,
            kill_switch_engaged: c.kill_switch_engaged,
            kill_switch_pending: c.kill_switch_pending,
            system_proxy_applied: c.system_proxy_applied,
            // Scanning/Failed-with-tunnel-up keep the session
            // clock (recovery rescan / health verdict on a live
            // session); connect-time Scanning has no started_at
            // yet and honestly reads 0.
            session_elapsed_secs: if matches!(
                c.state,
                ConnState::Connected | ConnState::Checking | ConnState::Scanning
            ) || (c.state == ConnState::Failed && c.fail_tunnel_up)
            {
                c.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0)
            } else {
                0
            },
            fail_reason: c.fail_reason,
            retry_in_secs: c.retry_at.map(|t| {
                let ms = t.saturating_duration_since(Instant::now()).as_millis() as u64;
                ms.div_ceil(1000)
            }),
            fail_tunnel_up: c.fail_tunnel_up,
            smart_testing: c.smart_testing,
        }
    }
}

// ---------------------------------------------------------------------
// Copyable stage log (Android LOG parity)
// ---------------------------------------------------------------------

/// App-side stage log shown in the UI LOG view and copyable for
/// bug reports. Lines are timestamped (UTC) and must never
/// contain subscription links, config credentials, or keys —
/// only stage names, engines, counts, and error text.
static STAGE_LOG: std::sync::OnceLock<Mutex<Vec<String>>> = std::sync::OnceLock::new();

fn log_stage(message: impl Into<String>) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!(
        "[{:02}:{:02}:{:02} UTC] {}",
        (secs / 3600) % 24,
        (secs / 60) % 60,
        secs % 60,
        message.into()
    );
    let log = STAGE_LOG.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut lines) = log.lock() {
        lines.push(line);
        const MAX_LINES: usize = 500;
        if lines.len() > MAX_LINES {
            let excess = lines.len() - MAX_LINES;
            lines.drain(..excess);
        }
    }
}

/// Merge helper stage lines from a response (deduped against the
/// tail so repeated Status polls do not flood the log).
fn merge_helper_log(lines: &[String]) {
    for line in lines {
        let formatted = format!("[helper] {line}");
        let log = STAGE_LOG.get_or_init(|| Mutex::new(Vec::new()));
        let already = log
            .lock()
            .map(|l| l.iter().rev().take(120).any(|x| x.ends_with(&formatted)))
            .unwrap_or(false);
        if !already {
            log_stage(formatted);
        }
    }
}

/// Single funnel for connection-state changes: every change
/// lands in the copyable LOG as a timestamped trace line with
/// the stage that caused it and the session generation, so a
/// user-sent LOG shows exactly how the machine moved (and
/// which attempt owned it) instead of only the final error.
fn set_conn_state(conn: &mut ConnInfo, new_state: ConnState, stage: &str) {
    if new_state != ConnState::Scanning {
        conn.scan_label = None;
    }
    // Any state transition clears the previous health verdict;
    // a fresh verdict is recorded after landing (set_fail_verdict).
    if conn.state != new_state {
        conn.fail_reason = None;
        conn.retry_at = None;
        conn.retry_kind = None;
        conn.fail_tunnel_up = false;
    }
    if conn.state == new_state {
        return;
    }
    log_stage(format!(
        "state: {:?} -> {:?} (stage: {stage}; gen {}; profile {}; owner {}; smart_testing {})",
        conn.state,
        new_state,
        conn.generation,
        conn.profile_id.as_deref().unwrap_or("-"),
        conn.owner_active,
        conn.smart_testing
    ));
    conn.state = new_state;
}

/// Enter orange Scanning with its exact stage label
/// (Android v3.0.9 single-stage hero label). Re-entering
/// Scanning with a new label (Endpoint -> SNI) updates the
/// label even though the state itself does not change.
fn set_scanning(conn: &mut ConnInfo, label: &str, stage: &str) {
    conn.scan_label = Some(label.to_string());
    if conn.state == ConnState::Scanning {
        log_stage(format!(
            "state: Scanning label -> {label} (stage: {stage}; gen {})",
            conn.generation
        ));
        return;
    }
    set_conn_state(conn, ConnState::Scanning, stage);
    conn.scan_label = Some(label.to_string());
}

/// Record a health verdict on the landed state (call AFTER
/// the state transition, which clears any previous verdict):
/// named reason + retry countdown + what the retry does.
fn set_fail_verdict(
    conn: &mut ConnInfo,
    reason: FailReason,
    retry_in_secs: Option<u64>,
    kind: RetryKind,
    tunnel_up: bool,
) {
    conn.fail_reason = Some(reason);
    conn.retry_at = retry_in_secs.map(|secs| Instant::now() + Duration::from_secs(secs));
    conn.retry_kind = Some(kind);
    conn.retry_bytes = conn.download_bytes.saturating_add(conn.upload_bytes);
    conn.fail_tunnel_up = tunnel_up;
    log_stage(format!(
        "health verdict: {reason:?}, retry_in {retry_in_secs:?}s, kind {kind:?}, tunnel_up {tunnel_up}"
    ));
}

/// Ages (seconds ago) of earlier recovery scans for a profile.
fn recovery_scan_ages(conn: &ConnInfo, profile_id: &str) -> Vec<u64> {
    conn.recovery_scan_ats
        .get(profile_id)
        .map(|ats| ats.iter().map(|t| t.elapsed().as_secs()).collect())
        .unwrap_or_default()
}

/// Stamp a recovery re-scan against the Android budget
/// (keeps only the newest MAX entries, like Android).
fn record_recovery_scan(conn: &mut ConnInfo, profile_id: &str) {
    let ats = conn
        .recovery_scan_ats
        .entry(profile_id.to_string())
        .or_default();
    ats.push(Instant::now());
    let excess = ats.len().saturating_sub(2);
    if excess > 0 {
        ats.drain(..excess);
    }
}

/// Android `hasUnderlyingInternet`: is there a physical
/// network under the tunnel? No internet = never switch
/// config / never scan; wait yellow Checking + countdown.
/// Enumeration failure defaults to true (never block a switch
/// on a hiccup); non-Windows dev rig has no adapter probe.
async fn has_underlying_internet() -> bool {
    #[cfg(not(windows))]
    {
        return true;
    }
    #[cfg(windows)]
    {
        let adapters = tauri::async_runtime::spawn_blocking(adapter_info)
            .await
            .unwrap_or_default();
        underlying_internet(
            adapters.physical_gateway.is_some(),
            adapters.physical_ipv4.is_some(),
            adapters.mode.as_deref() == Some("Offline"),
        )
    }
}

// ---------------------------------------------------------------------
// Traffic usage recording. Every counter sample feeds a
// CounterTracker; deltas fold into today's per-family bucket
// incrementally (persisted throttled + on finalize), so hero
// cards, usage chart and persisted history always agree and a
// crash loses at most the 15 s persist throttle window.
//
// Counter source per engine (one source per session, never
// mixed — mixing accountings double-counts):
// - Xray (TUN and proxy): the core's `proxy` OUTBOUND stats,
//   exactly like Android's /debug/vars reader. Only bytes that
//   actually egress through the proxy node count: Iran/custom
//   direct traffic, blocked QUIC and the DNS module are
//   excluded, while TUN traffic (hev -> SOCKS), Share VPN
//   clients and the app's own SOCKS probes are included once.
//   The TUN adapter counters used before counted direct
//   traffic as VPN usage and missed Share VPN entirely.
// - sing-box (WireGuard/HY2/TUIC, TUN and proxy): clash_api
//   totals, like Android's libbox status totals. Includes
//   direct-routed connections (the API exposes no per-outbound
//   cumulative), includes Share VPN, excludes TUN headers.
// - MASQUE/usque: TUN adapter counters from the helper (usque
//   has no stats API); Iran exclusions bypass the adapter, so
//   this is proxied traffic only.
// The helper TUN counters still drive the download-health
// rule in TUN mode (movement, not accounting).
// ---------------------------------------------------------------------

fn usage_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Local calendar date key for the usage bucket.
#[cfg(windows)]
fn local_date_key() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay)
}

#[cfg(not(windows))]
fn local_date_key() -> String {
    cyber6_core::usage::date_key_from_epoch_ms(usage_now_ms(), 0)
}

/// Start recording a fresh usage session (finalizing any
/// previous one first). Called on every successful connect /
/// switch / smart re-pick / resume — the same points that
/// re-anchor the connect timer.
fn begin_usage(state: &AppState, profile: &Profile) {
    finalize_usage(state, None);
    let mut conn = state.conn.lock().expect("conn lock");
    conn.usage = Some(ActiveUsage {
        family: profile.family,
        engine: profile.engine(),
        profile_id: Some(profile.id.clone()),
        tracker: CounterTracker::new(),
        started_ms: usage_now_ms(),
        last_persist: Instant::now(),
    });
    conn.download_bytes = 0;
    conn.upload_bytes = 0;
    conn.core_counters_failed = false;
}

/// Feed one session-cumulative counter sample: fold the delta
/// into today's bucket, mirror session totals onto the hero
/// counters, persist throttled (or immediately when forced).
fn record_usage_sample(state: &AppState, download: u64, upload: u64, force_persist: bool) {
    let (family, delta, persist_due) = {
        let mut conn = state.conn.lock().expect("conn lock");
        let Some(active) = conn.usage.as_mut() else {
            // No recording session (reopen sync: helper session
            // the app did not start, family unknown). Mirror
            // the counters onto the cards monotonically — a
            // stale sample must not move them backwards.
            conn.download_bytes = conn.download_bytes.max(download);
            conn.upload_bytes = conn.upload_bytes.max(upload);
            return;
        };
        let delta = active.tracker.feed(download, upload);
        let totals = active.tracker.session_totals();
        let due = force_persist || active.last_persist.elapsed() >= Duration::from_secs(15);
        if due {
            active.last_persist = Instant::now();
        }
        let family = active.family;
        conn.download_bytes = totals.download_bytes;
        conn.upload_bytes = totals.upload_bytes;
        (family, delta, due)
    };
    if delta.total() == 0 && !persist_due {
        return;
    }
    let mut data = state.data.lock().expect("state lock");
    if delta.total() > 0 {
        data.usage.record_daily(
            &local_date_key(),
            family,
            delta.download_bytes,
            delta.upload_bytes,
        );
    }
    if persist_due {
        if let Err(e) = state.persist(&data) {
            log_stage(format!("usage: persist failed: {e}"));
        }
    }
}

/// Close the active usage session: optional final counter
/// sample, session record appended (daily already folded
/// incrementally), persisted immediately.
fn finalize_usage(state: &AppState, final_counters: Option<(u64, u64)>) {
    if let Some((down, up)) = final_counters {
        record_usage_sample(state, down, up, true);
    }
    let session = {
        let mut conn = state.conn.lock().expect("conn lock");
        conn.usage.take().map(|active| {
            let totals = active.tracker.session_totals();
            UsageSession {
                profile_id: active.profile_id,
                family: active.family,
                started_at_ms: active.started_ms,
                ended_at_ms: Some(usage_now_ms()),
                download_bytes: totals.download_bytes,
                upload_bytes: totals.upload_bytes,
            }
        })
    };
    if let Some(session) = session {
        if session.total_bytes() > 0 {
            log_stage(format!(
                "usage: session recorded {:?} down {} up {}",
                session.family, session.download_bytes, session.upload_bytes
            ));
        }
        let mut data = state.data.lock().expect("state lock");
        data.usage.push_session(session);
        if let Err(e) = state.persist(&data) {
            log_stage(format!("usage: persist failed: {e}"));
        }
    }
}

/// Session counters from the core's loopback stats API (both
/// TUN and proxy mode). Xray: `xray api statsquery`
/// (StatsService) `proxy` outbound uplink/downlink. sing-box:
/// clash_api `/connections` downloadTotal/uploadTotal. MASQUE
/// has no stats API (`None`; the helper TUN counters are its
/// source). A failed/unparseable read is `None`, never zero:
/// zero would look like a counter reset and freeze the cards
/// at a fake value.
fn fetch_core_counters(engine: Engine, api_port: u16) -> Option<(u64, u64)> {
    match engine {
        Engine::Xray => {
            let xray = core_paths().xray?;
            let mut cmd = std::process::Command::new(xray);
            cmd.args([
                "api",
                "statsquery",
                &format!("--server=127.0.0.1:{api_port}"),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
            cyber6_core::process::hide_console(&mut cmd);
            // Bounded wait: this runs every status poll, so a
            // hung statsquery must not pile up blocking tasks
            // behind it. Output is a few KB of counters, far
            // under the pipe buffer, so reading after exit
            // cannot deadlock.
            let mut child = cmd.spawn().ok()?;
            let deadline = Instant::now() + Duration::from_secs(3);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                }
            };
            if !status.success() {
                return None;
            }
            use std::io::Read;
            let mut stdout = String::new();
            child.stdout.take()?.read_to_string(&mut stdout).ok()?;
            parse_xray_stats(&stdout)
        }
        Engine::SingBox => {
            use std::io::{Read, Write};
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], api_port));
            let mut stream =
                std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
            stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .ok()?;
            stream
                .write_all(b"GET /connections HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
                .ok()?;
            let mut body = String::new();
            stream.read_to_string(&mut body).ok()?;
            parse_clash_connections(&body)
        }
        Engine::Usque => None,
    }
}

/// Engine whose counters the live session must read: the
/// recording session's engine first (switch-safe, see
/// [`ActiveUsage::engine`]), else the connected profile's.
fn session_engine(state: &AppState) -> Option<Engine> {
    let (active_engine, profile_id) = {
        let conn = state.conn.lock().expect("conn lock");
        (
            conn.usage.as_ref().map(|u| u.engine),
            conn.profile_id.clone(),
        )
    };
    if let Some(engine) = active_engine {
        return Some(engine);
    }
    let data = state.data.lock().expect("state lock");
    profile_id
        .as_ref()
        .and_then(|id| data.profiles.iter().find(|p| &p.id == id))
        .map(|p| p.engine())
}

/// One session-cumulative counter sample from the session's
/// single source (core stats for Xray/sing-box in both modes,
/// helper TUN counters for MASQUE / unknown reopen sessions).
/// Used for the live poll, the Smart health probe and the
/// final sample before teardown, so they can never disagree
/// about what a byte is.
async fn fetch_session_counters(state: &AppState) -> Option<(u64, u64)> {
    let api_port = state.conn.lock().expect("conn lock").api_port;
    match session_engine(state) {
        Some(engine @ (Engine::Xray | Engine::SingBox)) => {
            tauri::async_runtime::spawn_blocking(move || fetch_core_counters(engine, api_port))
                .await
                .ok()
                .flatten()
        }
        _ => match helper_call_async(Command::TrafficCounters).await {
            Ok(r) if r.ok => r.counters.map(|c| (c.download_bytes, c.upload_bytes)),
            _ => None,
        },
    }
}

/// Best-effort final counter sample before teardown, so the
/// last poll interval is not lost from usage history.
async fn fetch_final_counters(state: &AppState) -> Option<(u64, u64)> {
    fetch_session_counters(state).await
}

/// Record one live poll sample, generation-guarded: a poll
/// that was in flight across a disconnect/switch must never
/// feed the old session's cumulative counters into the new
/// session's tracker (that inflated the new session by the
/// old one's whole total). `tun_counters` is the helper sample
/// the TUN poll already fetched; it is the recording source
/// only for MASQUE/unknown sessions — Xray/sing-box read their
/// core stats here, and a failed core read records nothing
/// (logged once per session) rather than mixing TUN bytes in.
async fn record_live_sample(state: &AppState, generation: u64, tun_counters: Option<(u64, u64)>) {
    let current = |state: &AppState| {
        let conn = state.conn.lock().expect("conn lock");
        conn.generation == generation && conn.state == ConnState::Connected
    };
    if !current(state) {
        return;
    }
    match session_engine(state) {
        Some(engine @ (Engine::Xray | Engine::SingBox)) => {
            let api_port = state.conn.lock().expect("conn lock").api_port;
            let sample =
                tauri::async_runtime::spawn_blocking(move || fetch_core_counters(engine, api_port))
                    .await
                    .ok()
                    .flatten();
            match sample {
                Some((down, up)) => {
                    if current(state) {
                        record_usage_sample(state, down, up, false);
                    }
                }
                None => {
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation == generation && !conn.core_counters_failed {
                        conn.core_counters_failed = true;
                        drop(conn);
                        log_stage(format!(
                            "traffic: {engine:?} core stats unavailable; \
                             cards/usage frozen at last sample (no TUN fallback)"
                        ));
                    }
                }
            }
        }
        _ => {
            if let Some((down, up)) = tun_counters {
                if current(state) {
                    record_usage_sample(state, down, up, false);
                }
            } else if let Some((down, up)) = fetch_session_counters(state).await {
                if current(state) {
                    record_usage_sample(state, down, up, false);
                }
            }
        }
    }
}

#[tauri::command]
fn get_stage_log(state: State<'_, AppState>) -> Vec<String> {
    let mut lines = STAGE_LOG
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .map(|l| l.clone())
        .unwrap_or_default();
    // Header so a copied LOG is self-describing even when the
    // trace lines scrolled: current state + generation + the
    // last real error. The trace itself is the `state: ...`
    // lines interleaved below (app) and `[helper] [+...s]`
    // lines (helper, elapsed-timestamped).
    if let Ok(conn) = state.conn.lock() {
        lines.insert(
            0,
            format!(
                "=== Cyber6 LOG: state {:?}, gen {}, profile {}, owner_active {},                  smart_testing {}, last_error {} ===",
                conn.state,
                conn.generation,
                conn.profile_id.as_deref().unwrap_or("-"),
                conn.owner_active,
                conn.smart_testing,
                conn.last_error.as_deref().unwrap_or("-")
            ),
        );
    }
    lines
}

#[tauri::command]
fn clear_stage_log() {
    if let Some(log) = STAGE_LOG.get() {
        if let Ok(mut lines) = log.lock() {
            lines.clear();
        }
    }
}

// ---------------------------------------------------------------------
// Helper IPC client (named pipe on Windows; honest error elsewhere)
// ---------------------------------------------------------------------

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Ping => "Ping",
        Command::Status => "Status",
        Command::EntryCleanup => "EntryCleanup",
        Command::StartTunnel { .. } => "StartTunnel",
        Command::SwitchTunnel { .. } => "SwitchTunnel",
        Command::StopTunnel => "StopTunnel",
        Command::PauseTunnel => "PauseTunnel",
        Command::ResumeTunnel => "ResumeTunnel",
        Command::ReleaseKillSwitch => "ReleaseKillSwitch",
        Command::SetSystemProxy { .. } => "SetSystemProxy",
        Command::RestoreSystemProxy => "RestoreSystemProxy",
        Command::TrafficCounters => "TrafficCounters",
        Command::PinProbeRoutes { .. } => "PinProbeRoutes",
        Command::UnpinProbeRoutes { .. } => "UnpinProbeRoutes",
    }
}

/// Per-command helper timeout. There was NO read timeout
/// before: a helper stuck inside StartTunnel (or a pipe held
/// by a long cleanup) left the app in Connecting forever and
/// every later tap hit the "already connecting" guard. Bounds
/// are generous vs. the helper's own stage timeouts (prepare
/// other-VPN disconnect + two start attempts incl. MASQUE
/// Iran routes is the long pole) — they exist to guarantee
/// the state machine always lands connectable, not to race
/// legit work. On timeout the attempt fails honestly, state
/// resets, and the next connect force-cleans whatever the
/// helper eventually did.
fn helper_timeout(command: &Command) -> Duration {
    match command {
        Command::StartTunnel { .. } | Command::SwitchTunnel { .. } | Command::ResumeTunnel => {
            Duration::from_secs(300)
        }
        Command::EntryCleanup => Duration::from_secs(180),
        Command::StopTunnel | Command::PauseTunnel => Duration::from_secs(60),
        Command::SetSystemProxy { .. }
        | Command::RestoreSystemProxy
        | Command::ReleaseKillSwitch => Duration::from_secs(30),
        Command::Ping | Command::Status | Command::TrafficCounters => Duration::from_secs(15),
        // Up to ~1000 host-route installs/deletes via IP Helper.
        Command::PinProbeRoutes { .. } | Command::UnpinProbeRoutes { .. } => {
            Duration::from_secs(60)
        }
    }
}

fn helper_call(command: Command) -> Result<Response, String> {
    let timeout = helper_timeout(&command);
    helper_call_timeout(command, timeout)
}

fn helper_call_timeout(command: Command, timeout: Duration) -> Result<Response, String> {
    let name = command_name(&command);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let request = Request {
            version: PROTOCOL_VERSION,
            id: NEXT_REQUEST_ID.fetch_add(1, Ordering::SeqCst),
            command,
        };
        let result = helper_call_inner(&request, timeout);
        if let Ok(response) = &result {
            merge_helper_log(&response.log);
            // Cleanup / other-VPN disconnect results: exact LOG
            // lines naming each item (no frontend change needed).
            for notice in &response.notices {
                log_stage(notice.clone());
            }
        }
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(_) => {
            // The worker thread may still complete later; its
            // log lines still merge (deduped), but its result
            // is discarded — the caller's generation guard
            // decides state, and the next connect force-cleans
            // any session the helper eventually brought up.
            log_stage(format!(
                "helper-timeout: {name} did not answer within {}s;                  attempt reset to connectable, next connect force-cleans",
                timeout.as_secs()
            ));
            Err(format!(
                "helper-timeout: {name} did not answer within {}s; see LOG",
                timeout.as_secs()
            ))
        }
    }
}

#[cfg(windows)]
fn helper_call_inner(request: &Request, timeout: Duration) -> Result<Response, String> {
    use cyber6_helper::protocol::{read_message, write_frame, PIPE_NAME};
    use std::fs::OpenOptions;
    // One connection per request; the helper serves clients
    // sequentially, so a StopTunnel sent while StartTunnel is in
    // flight waits for it — cancel is therefore flag-based (see
    // request_connect/request_disconnect).
    // The helper serves one client at a time; a long entry
    // cleanup / connect start makes the pipe busy
    // (ERROR_PIPE_BUSY 231) for other callers. Wait within this
    // call's timeout budget instead of failing instantly
    // (which used to flash Failed or even trigger a needless
    // UAC helper reinstall).
    let deadline = Instant::now() + timeout;
    let mut pipe = loop {
        match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(pipe) => break pipe,
            Err(e) if e.raw_os_error() == Some(231) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) if e.raw_os_error() == Some(231) => {
                return Err(
                    "helper-timeout: Cyber6Helper pipe stayed busy (another operation                      in flight); see LOG"
                        .to_string(),
                );
            }
            Err(e) => {
                return Err(format!(
                    "helper-unavailable: cannot reach Cyber6Helper service ({e}); \
                     is it installed and running?"
                ));
            }
        }
    };
    write_frame(&mut pipe, request).map_err(|e| format!("helper-unavailable: {e}"))?;
    match read_message::<_, Response>(&mut pipe) {
        Ok(Some(response)) => Ok(response),
        Ok(None) => Err("helper-unavailable: helper closed the pipe".to_string()),
        Err(e) => Err(format!("helper-unavailable: {e}")),
    }
}

#[cfg(not(windows))]
fn helper_call_inner(_request: &Request, _timeout: Duration) -> Result<Response, String> {
    Err("helper-unavailable: Cyber6Helper only exists on Windows".to_string())
}

async fn helper_call_async(command: Command) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || helper_call(command))
        .await
        .map_err(|e| format!("helper task failed: {e}"))?
}

async fn helper_call_async_timeout(
    command: Command,
    timeout: Duration,
) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || helper_call_timeout(command, timeout))
        .await
        .map_err(|e| format!("helper task failed: {e}"))?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HelperStatus {
    reachable: bool,
    detail: String,
    /// True when this call auto-installed/repaired the service.
    repaired: bool,
}

/// Is the Cyber6Helper service reachable over its pipe right now?
#[tauri::command]
async fn helper_status() -> HelperStatus {
    match helper_call_async(Command::Status).await {
        Ok(_) => HelperStatus {
            reachable: true,
            detail: "Cyber6Helper service is running".to_string(),
            repaired: false,
        },
        Err(e) => HelperStatus {
            reachable: false,
            detail: e,
            repaired: false,
        },
    }
}

/// Single-binary: the helper service IS this exe, relaunched
/// with `--helper-service`. No Cyber6Helper.exe exists anymore.
fn helper_exe_path() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("cannot locate app exe: {e}"))
}

/// Elevated one-click install+start of the helper service via UAC
/// (ShellExecuteExW "runas" -> Cyber6.exe --install-service,
/// hidden window, wait for exit). Re-registers a stale service
/// pointing at an old folder to the current path. No CMD, no
/// manual sc.exe steps for the user.
#[cfg(windows)]
fn install_helper_elevated() -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let helper = helper_exe_path()?;
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(std::iter::once(0)).collect() };
    let verb = wide("runas");
    let file = wide(&helper.to_string_lossy());
    let params = wide("--install-service");
    let dir = wide(
        &helper
            .parent()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    // SAFETY: SHELLEXECUTEINFOW is fully initialised below; all
    // string buffers are NUL-terminated UTF-16 and outlive the
    // call; the process handle is waited on and closed.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.lpDirectory = dir.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            let err = GetLastError();
            return Err(if err == 1223 {
                // ERROR_CANCELLED: user declined the UAC prompt.
                "helper install cancelled at the Windows permission (UAC) prompt".to_string()
            } else {
                format!("cannot start elevated helper install (error {err})")
            });
        }
        if info.hProcess.is_null() {
            return Err("elevated helper install returned no process handle".to_string());
        }
        let waited = WaitForSingleObject(info.hProcess, INFINITE);
        let mut exit_code: u32 = 1;
        let got_code = GetExitCodeProcess(info.hProcess, &mut exit_code);
        CloseHandle(info.hProcess);
        if waited != WAIT_OBJECT_0 || got_code == 0 {
            return Err("elevated helper install did not finish cleanly".to_string());
        }
        if exit_code != 0 {
            return Err(format!(
                "helper service install failed (exit code {exit_code}); see LOG"
            ));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
fn install_helper_elevated() -> Result<(), String> {
    Err("Cyber6Helper only exists on Windows".to_string())
}

/// Hang up active Windows RAS/VPN connections from the user
/// session (user order: entering the app disconnects other
/// VPNs completely, no prompt). The helper does the same from
/// SYSTEM plus services/adapters; RAS enumeration can be
/// session-scoped, so both contexts run it. Idempotent; lines
/// go to the LOG. No console window: in-process rasapi32.
#[cfg(windows)]
fn hang_up_ras_connections() {
    use windows_sys::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, RasHangUpW, RASCONNW};
    fn connections() -> Vec<(windows_sys::Win32::Foundation::HANDLE, String)> {
        let mut count: u32 = 0;
        let mut size = std::mem::size_of::<RASCONNW>() as u32;
        for _ in 0..4 {
            let slots = (size as usize)
                .div_ceil(std::mem::size_of::<RASCONNW>())
                .max(1);
            let mut buf: Vec<RASCONNW> = vec![RASCONNW::default(); slots];
            buf[0].dwSize = std::mem::size_of::<RASCONNW>() as u32;
            let mut needed = size;
            // SAFETY: buf sized as documented, first dwSize set.
            let code = unsafe { RasEnumConnectionsW(buf.as_mut_ptr(), &mut needed, &mut count) };
            if code == 603 {
                // ERROR_BUFFER_TOO_SMALL
                size = needed.max(size + 1);
                continue;
            }
            if code != 0 {
                return Vec::new();
            }
            return buf
                .into_iter()
                .take(count as usize)
                .map(|conn| {
                    let end = conn
                        .szEntryName
                        .iter()
                        .position(|u| *u == 0)
                        .unwrap_or(conn.szEntryName.len());
                    (
                        conn.hrasconn,
                        String::from_utf16_lossy(&conn.szEntryName[..end]),
                    )
                })
                .collect();
        }
        Vec::new()
    }
    for (handle, entry) in connections() {
        // SAFETY: handle from RasEnumConnectionsW.
        let code = unsafe { RasHangUpW(handle) };
        if code == 0 {
            log_stage(format!(
                "other VPN: disconnected RAS connection '{entry}' (user session)"
            ));
        } else {
            log_stage(format!(
                "other VPN: hanging up RAS connection '{entry}' failed (error {code})"
            ));
        }
    }
}

#[cfg(not(windows))]
fn hang_up_ras_connections() {}

/// App-entry cleanup: disconnect other VPNs + clean Cyber6's
/// own stale state via the helper. Best-effort at entry (the
/// helper may not be installed yet; the same prepare runs
/// inside the helper before every connect, after ensure).
fn run_entry_cleanup() {
    hang_up_ras_connections();
    match helper_call(Command::EntryCleanup) {
        Ok(response) if response.ok => {
            broadcast_proxy_change();
            log_stage("entry cleanup done (see cleanup lines above)");
        }
        Ok(response) => {
            log_stage(format!(
                "entry cleanup not completed: {}",
                response.error.unwrap_or_else(|| "helper refused".into())
            ));
            // Older helper without EntryCleanup: at least clear
            // a system-proxy leftover like before.
            if helper_call(Command::RestoreSystemProxy).is_ok() {
                broadcast_proxy_change();
            }
        }
        Err(e) => {
            log_stage(format!(
                "entry cleanup deferred: helper unreachable ({e});                  it will run before connect"
            ));
        }
    }
}

/// Why a reachable helper still needs auto-repair, if it does:
/// version differs from this app build (incl. pre-v0.2.13 helpers
/// that report none) or the running exe is not the one beside
/// this app (stale registration from an old install folder).
fn helper_repair_reason(resp: &Response) -> Option<String> {
    let want_version = env!("CARGO_PKG_VERSION");
    match resp.helper_version.as_deref() {
        Some(v) if v == want_version => {}
        other => {
            return Some(format!(
                "helper version {} != app {want_version}",
                other.unwrap_or("(unreported, pre-v0.2.13)")
            ))
        }
    }
    if let Ok(want_path) = helper_exe_path() {
        let norm = |p: &str| {
            p.trim_start_matches(r"\\?\")
                .replace('/', "\\")
                .to_lowercase()
        };
        match resp.helper_exe_path.as_deref() {
            Some(got) if norm(got) == norm(&want_path.to_string_lossy()) => {}
            other => {
                return Some(format!(
                    "helper running from {} instead of {}",
                    other.unwrap_or("(unreported)"),
                    want_path.display()
                ))
            }
        }
    }
    None
}

/// Single-flight guard for helper auto-install: app entry, the
/// frontend's first-run call and a connect tap can all ask at
/// once, but the user must see at most ONE UAC prompt. A failed
/// automatic attempt (e.g. UAC declined) is remembered for the
/// session so entry paths never re-prompt; an explicit connect
/// may retry.
#[derive(Clone, Copy, PartialEq)]
enum HelperEnsurePhase {
    Idle,
    Running,
    Failed,
}
static HELPER_ENSURE: Mutex<(HelperEnsurePhase, Option<String>)> =
    Mutex::new((HelperEnsurePhase::Idle, None));

/// Auto-install/repair the helper if missing, stopped or stale,
/// then wait for the pipe. Returns Ok(true) when a repair ran.
/// `retry_after_failure` is for explicit connect attempts only.
async fn ensure_helper_inner(retry_after_failure: bool) -> Result<bool, String> {
    // Claim the single flight, or join the in-flight attempt.
    loop {
        {
            let mut guard = HELPER_ENSURE.lock().expect("helper ensure lock");
            match guard.0 {
                HelperEnsurePhase::Idle => {
                    guard.0 = HelperEnsurePhase::Running;
                    break;
                }
                HelperEnsurePhase::Failed if retry_after_failure => {
                    guard.0 = HelperEnsurePhase::Running;
                    guard.1 = None;
                    break;
                }
                HelperEnsurePhase::Failed => {
                    return Err(guard
                        .1
                        .clone()
                        .unwrap_or_else(|| "helper install failed".to_string()));
                }
                HelperEnsurePhase::Running => {}
            }
        }
        tokio_sleep_100ms().await;
    }
    let result = ensure_helper_claimed().await;
    {
        let mut guard = HELPER_ENSURE.lock().expect("helper ensure lock");
        match &result {
            Ok(_) => {
                guard.0 = HelperEnsurePhase::Idle;
                guard.1 = None;
            }
            Err(e) => {
                guard.0 = HelperEnsurePhase::Failed;
                guard.1 = Some(e.clone());
            }
        }
    }
    result
}

async fn ensure_helper_claimed() -> Result<bool, String> {
    // Long status budget: entry cleanup / another operation
    // may legitimately hold the pipe (other-VPN disconnect).
    // A busy/timeout answer means the helper EXISTS — never
    // trigger a UAC reinstall for it (that was a v0.2.4
    // failure amplifier); only a truly unreachable, stopped
    // or stale helper gets (re)installed.
    match helper_call_async_timeout(Command::Status, Duration::from_secs(90)).await {
        Ok(resp) => match helper_repair_reason(&resp) {
            None => return Ok(false),
            Some(reason)
                if matches!(
                    resp.state,
                    Some(TunnelState::Up | TunnelState::Paused | TunnelState::Starting)
                ) =>
            {
                // Never kill a live tunnel to repair the helper;
                // the next entry/connect from Idle repairs it.
                log_stage(format!(
                    "helper repair deferred while tunnel is up: {reason}"
                ));
                return Ok(false);
            }
            Some(reason) => {
                log_stage(format!("helper stale ({reason}); auto-repairing (UAC)"));
            }
        },
        Err(e) if e.contains("helper-timeout") => {
            log_stage(format!(
                "helper busy (pipe held by another operation), not reinstalling: {e}"
            ));
            return Err(e);
        }
        Err(e) => {
            log_stage(format!(
                "helper missing/stopped ({e}); auto-installing with the app (UAC)"
            ));
        }
    }
    tauri::async_runtime::spawn_blocking(install_helper_elevated)
        .await
        .map_err(|e| format!("helper install task failed: {e}"))??;
    log_stage("helper install finished; waiting for service pipe");
    for _ in 0..100 {
        if let Ok(resp) = helper_call_async_timeout(Command::Status, Duration::from_secs(5)).await {
            if helper_repair_reason(&resp).is_none() {
                log_stage("helper service installed and reachable");
                return Ok(true);
            }
        }
        tokio_sleep_100ms().await;
    }
    Err("helper service installed but its pipe did not answer in time".to_string())
}

/// Explicit-action ensure (connect paths): may retry after a
/// declined/failed automatic attempt.
async fn ensure_helper() -> Result<(), String> {
    ensure_helper_inner(true).await.map(|_| ())
}

/// First-run/entry ensure: automatic, at most one UAC prompt
/// per session, no manual step and no banner.
async fn ensure_helper_auto() -> Result<bool, String> {
    ensure_helper_inner(false).await
}

async fn tokio_sleep_100ms() {
    // No tokio dependency in the shell: a blocking sleep on a
    // spawn_blocking thread is the honest equivalent here.
    let _ = tauri::async_runtime::spawn_blocking(|| {
        std::thread::sleep(Duration::from_millis(100));
    })
    .await;
}

/// Frontend first-run call: auto-install/repair the helper.
/// Entry cleanup is owned by the setup thread below, which
/// joins this same single flight before cleaning up.
#[tauri::command]
async fn install_helper() -> Result<HelperStatus, String> {
    match ensure_helper_auto().await {
        Ok(repaired) => Ok(HelperStatus {
            reachable: true,
            detail: "Cyber6Helper service is running".to_string(),
            repaired,
        }),
        Err(e) => {
            log_stage(format!("helper auto-install failed: {e}"));
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------
// Data commands (Phase 1 surface, unchanged)
// ---------------------------------------------------------------------

#[tauri::command]
fn get_state(state: State<'_, AppState>) -> AppData {
    state.data.lock().expect("state lock").clone()
}

#[tauri::command]
fn import_link(state: State<'_, AppState>, link: String) -> Result<Profile, String> {
    let profile = cyber6_core::parse_link(&link).map_err(|e| e.to_string())?;
    let mut data = state.data.lock().expect("state lock");
    if !data.profiles.iter().any(|p| p.id == profile.id) {
        data.profiles.push(profile.clone());
    }
    data.selected.set_if_empty(profile.family, &profile.id);
    state.persist(&data)?;
    Ok(profile)
}

#[tauri::command]
fn import_wireguard_conf(
    state: State<'_, AppState>,
    name: String,
    text: String,
) -> Result<Profile, String> {
    let profile = cyber6_core::parse_wireguard_conf(&name, &text).map_err(|e| e.to_string())?;
    let mut data = state.data.lock().expect("state lock");
    if !data.profiles.iter().any(|p| p.id == profile.id) {
        data.profiles.push(profile.clone());
    }
    data.selected.set_if_empty(profile.family, &profile.id);
    state.persist(&data)?;
    Ok(profile)
}

#[tauri::command]
fn select_profile(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut data = state.data.lock().expect("state lock");
    let family = data
        .profiles
        .iter()
        .find(|p| p.id == id)
        .map(|p| p.family)
        .ok_or("profile not found")?;
    data.selected.set(family, Some(id));
    state.persist(&data)
}

/// Toggle the user pin on a config (Android v3.0.8 pin
/// icon). Pinned configs sort right after the selected one.
/// Built-in-sub configs are pinnable; pinning never makes
/// them exportable. Returns the updated profile (with its
/// new `pinned` value) and persists immediately, so the pin
/// survives restart, backup/restore and subscription update.
#[tauri::command]
fn toggle_pin(state: State<'_, AppState>, id: String) -> Result<Profile, String> {
    let mut data = state.data.lock().expect("state lock");
    let profile = data
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or("profile not found")?;
    profile.pinned = !profile.pinned;
    let updated = profile.clone();
    state.persist(&data)?;
    Ok(updated)
}

#[tauri::command]
fn delete_profile(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut data = state.data.lock().expect("state lock");
    data.profiles.retain(|p| p.id != id);
    data.selected.clear_id(&id);
    state.persist(&data)
}

#[tauri::command]
fn update_settings(state: State<'_, AppState>, mut settings: Settings) -> Result<(), String> {
    settings.migrate_iran_sites();
    apply_autostart(settings.autostart);
    let mut data = state.data.lock().expect("state lock");
    data.settings = settings;
    state.persist(&data)
}

/// Title bar follows the app theme (user rule): caption painted
/// with the exact app background — dark navy #030B16 / light
/// #E6EDF4 (styles.css --bg) — text/border from the same palette,
/// updated live whenever the resolved theme changes (System
/// included, resolved frontend-side). Native min/max/close stay.
/// DWM caption/text/border colors are Windows 11; on Windows 10
/// they fail harmlessly and immersive dark mode still applies.
#[tauri::command]
fn set_titlebar_theme(window: tauri::Window, dark: bool) {
    let _ = window.set_theme(Some(if dark {
        tauri::Theme::Dark
    } else {
        tauri::Theme::Light
    }));
    #[cfg(windows)]
    {
        use windows_sys::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
        };
        // COLORREF is 0x00BBGGRR.
        let (caption, text, border): (u32, u32, u32) = if dark {
            (0x00_16_0B_03, 0x00_FF_FF_FF, 0x00_73_4A_17)
        } else {
            (0x00_F4_ED_E6, 0x00_43_2A_10, 0x00_DC_CC_B7)
        };
        if let Ok(hwnd) = window.hwnd() {
            let hwnd = hwnd.0 as windows_sys::Win32::Foundation::HWND;
            let dark_mode: i32 = i32::from(dark);
            unsafe {
                for (attr, value) in [
                    (
                        DWMWA_USE_IMMERSIVE_DARK_MODE,
                        &dark_mode as *const i32 as *const core::ffi::c_void,
                    ),
                    (
                        DWMWA_CAPTION_COLOR,
                        &caption as *const u32 as *const core::ffi::c_void,
                    ),
                    (
                        DWMWA_TEXT_COLOR,
                        &text as *const u32 as *const core::ffi::c_void,
                    ),
                    (
                        DWMWA_BORDER_COLOR,
                        &border as *const u32 as *const core::ffi::c_void,
                    ),
                ] {
                    let _ = DwmSetWindowAttribute(hwnd, attr as u32, value, 4);
                }
            }
        }
    }
}

/// Autostart via the per-user Run key (no elevation needed).
/// Best-effort: failure is logged, never blocks saving settings.
#[cfg(windows)]
fn apply_autostart(enabled: bool) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let mut cmd = std::process::Command::new("reg.exe");
    cyber6_core::process::hide_console(&mut cmd);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if enabled {
        cmd.args([
            "add",
            key,
            "/v",
            "Cyber6",
            "/t",
            "REG_SZ",
            "/d",
            &format!("\"{}\"", exe.display()),
            "/f",
        ]);
    } else {
        cmd.args(["delete", key, "/v", "Cyber6", "/f"]);
    }
    match cmd.output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => eprintln!(
            "Cyber6: autostart registry update failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => eprintln!("Cyber6: autostart registry update failed: {e}"),
    }
}

#[cfg(not(windows))]
fn apply_autostart(_enabled: bool) {}

#[tauri::command]
fn export_backup(state: State<'_, AppState>) -> Result<String, String> {
    let data = state.data.lock().expect("state lock");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    serde_json::to_string_pretty(&storage::export_backup(&data, now)).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_backup(state: State<'_, AppState>, text: String) -> Result<usize, String> {
    let (restored, skipped) = storage::import_backup(&text)?;
    let mut data = state.data.lock().expect("state lock");
    *data = restored;
    state.persist(&data)?;
    Ok(skipped)
}

// ---------------------------------------------------------------------
// Connect flow (Phase 2)
// ---------------------------------------------------------------------

/// Is `port` bindable right now (loopback, or all interfaces
/// when sharing)? A leftover core or another program holding
/// 10808/8080 was a root cause of "Connection Failed and then
/// it will not connect at all": the core exited on bind every
/// time. Prefer the fixed ports; fall back to a free port and
/// log it, instead of failing forever.
fn port_bindable(port: u16, share: bool) -> bool {
    let addr = if share {
        format!("0.0.0.0:{port}")
    } else {
        format!("127.0.0.1:{port}")
    };
    std::net::TcpListener::bind(&addr).is_ok()
}

fn pick_local_port(preferred: u16, share: bool, avoid: u16, what: &str) -> u16 {
    if preferred != avoid && port_bindable(preferred, share) {
        return preferred;
    }
    // Ephemeral free port from the OS.
    if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
        if let Ok(addr) = listener.local_addr() {
            let port = addr.port();
            if port != avoid {
                log_stage(format!(
                    "connect: {what} port {preferred} is held by another program;                      using free port {port} for this session"
                ));
                return port;
            }
        }
    }
    preferred
}

/// Returns (command, socks_port, http_port) actually generated.
fn build_start_command(
    profile: &Profile,
    settings: &Settings,
) -> Result<(Command, u16, u16, u16), String> {
    build_start_command_reusing(profile, settings, None)
}

/// `reuse_ports`: switch keeps the live session's ports — the
/// old core still holds them while the new config is built, so
/// a bind test would always "fall back", yet teardown frees
/// them before the new core spawns.
fn build_start_command_reusing(
    profile: &Profile,
    settings: &Settings,
    reuse_ports: Option<(u16, u16, u16)>,
) -> Result<(Command, u16, u16, u16), String> {
    let (socks_port, http_port, api_port) = match reuse_ports {
        Some(ports) => ports,
        None => {
            let socks = pick_local_port(10808, settings.share_vpn, 0, "SOCKS");
            let http = pick_local_port(8080, settings.share_http, socks, "HTTP proxy");
            let api = pick_local_port(10085, false, socks.max(http), "stats API");
            (socks, http, api)
        }
    };
    let opts = GenOptions {
        mode: if settings.proxy_mode {
            Mode::Proxy
        } else {
            Mode::Tun
        },
        socks_port,
        http_port,
        api_port,
        iran_mode: settings.iran_mode,
        block_ads: settings.block_ads,
        routing_rules: settings.routing_rules.clone(),
        dns: String::new(),
        share_lan: settings.share_vpn,
        share_http: settings.share_http,
        tls_fragment: profile.tls_fragment,
        process_selection: cyber6_core::generate::ProcessSelection {
            mode: match settings.per_process_mode {
                cyber6_core::models::PerProcessMode::All => {
                    cyber6_core::generate::ProcessSelectionMode::All
                }
                cyber6_core::models::PerProcessMode::Only => {
                    cyber6_core::generate::ProcessSelectionMode::OnlySelected
                }
                cyber6_core::models::PerProcessMode::Except => {
                    cyber6_core::generate::ProcessSelectionMode::ExceptSelected
                }
            },
            processes: settings.tunnel_processes.clone(),
        },
    };
    let engine = profile.engine();
    // Xray/MASQUE cannot express process rules in-config: split
    // them out for helper WFP enforcement. sing-box carries them.
    let (opts, process_rules) = match engine {
        Engine::SingBox => (opts, Vec::new()),
        _ => cyber6_core::generate::split_process_rules(&opts)?,
    };
    let config = match engine {
        Engine::Xray => generate_xray(profile, &opts)?,
        Engine::SingBox => generate_singbox(profile, &opts)?,
        Engine::Usque => generate_usque(profile)?,
    };
    let (server_host, server_port) = server_endpoint(profile);
    if server_host.trim().is_empty() || server_port == 0 {
        return Err("profile has no server endpoint".to_string());
    }
    Ok((
        Command::StartTunnel {
            engine,
            // Secret-bearing: goes only to the helper pipe, never logged.
            config_json: config.to_string(),
            server_host,
            server_port,
            kill_switch: settings.kill_switch,
            proxy_mode: settings.proxy_mode,
            iran_mode: settings.iran_mode,
            process_rules,
            socks_port,
        },
        socks_port,
        http_port,
        api_port,
    ))
}

fn build_switch_command(
    profile: &Profile,
    settings: &Settings,
    reuse_ports: Option<(u16, u16, u16)>,
) -> Result<(Command, u16, u16, u16), String> {
    match build_start_command_reusing(profile, settings, reuse_ports)? {
        (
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
            },
            socks,
            http,
            api,
        ) => Ok((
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
            },
            socks,
            http,
            api,
        )),
        _ => unreachable!(),
    }
}

fn gen_is_current(state: &AppState, generation: u64) -> bool {
    state
        .conn
        .lock()
        .map(|conn| conn.generation == generation)
        .unwrap_or(false)
}

/// Force-stop the helper session and VERIFY it landed (Status
/// poll until Idle/Failed), retrying bounded. A silently
/// ignored stop failure left the helper Up while the UI
/// showed Disconnected/Failed, and every later connect then
/// collided with the lingering session — one root cause of
/// "will not connect at all". `guard_gen`: abort if a newer
/// session claimed meanwhile, so a slow teardown can never
/// stop the new tunnel (the new owner's own force-clean owns
/// cleanup then). Returns true only when verified stopped
/// (or superseded by a newer generation).
async fn force_stop_helper(state: &AppState, context: &str, guard_gen: Option<u64>) -> bool {
    for attempt in 1..=3 {
        if let Some(gen) = guard_gen {
            if !gen_is_current(state, gen) {
                log_stage(format!(
                    "{context}: teardown superseded by newer session gen; \
                     leaving cleanup to its force-clean"
                ));
                return true;
            }
        }
        match helper_call_async(Command::StopTunnel).await {
            Ok(resp) if resp.ok => {}
            Ok(resp) => log_stage(format!(
                "{context}: helper stop attempt {attempt} failed: {}",
                resp.error.unwrap_or_else(|| "helper refused".into())
            )),
            Err(e) => log_stage(format!(
                "{context}: helper stop attempt {attempt} failed: {e}"
            )),
        }
        // Verify, don't assume: poll Status until the helper
        // session is actually cleared (Idle/Failed).
        for verify_round in 0..20 {
            if let Some(gen) = guard_gen {
                if !gen_is_current(state, gen) {
                    return true;
                }
            }
            match helper_call_async_timeout(Command::Status, Duration::from_secs(10)).await {
                Ok(resp) => match resp.state {
                    Some(TunnelState::Idle) | Some(TunnelState::Failed) | None => {
                        log_stage(format!(
                            "{context}: verified helper session cleared ({:?})",
                            resp.state
                        ));
                        return true;
                    }
                    other => {
                        // Session still clearing: keep polling
                        // within this attempt's verify window.
                        if verify_round == 19 {
                            log_stage(format!(
                                "{context}: helper still {:?} after stop attempt {attempt}",
                                other
                            ));
                        }
                        tokio_sleep_100ms().await;
                        tokio_sleep_100ms().await;
                    }
                },
                Err(e) => {
                    log_stage(format!("{context}: stop verification failed: {e}"));
                    break;
                }
            }
        }
        tokio_sleep_100ms().await;
    }
    log_stage(format!(
        "{context}: WARNING helper session could not be verified cleared; \
         next connect will force-clean it"
    ));
    false
}

/// Before connect: if the helper still holds a live/paused
/// session the UI lost track of (failed stop, crashed UI,
/// health-fail teardown that did not land, timed-out attempt
/// that later came up), force-clean it first. A Failed helper
/// state is left alone: starting from Failed is valid and an
/// engaged kill switch must stay engaged during the reconnect
/// attempt. Starting/Stopping are waited out (bounded) — the
/// helper is sequential, so they resolve to a landed state.
async fn force_clean_stale_helper(state: &AppState, generation: u64) -> Result<(), String> {
    for _ in 0..40 {
        let Ok(response) =
            helper_call_async_timeout(Command::Status, Duration::from_secs(30)).await
        else {
            return Ok(()); // ensure_helper already proved reachability
        };
        match response.state {
            Some(TunnelState::Up) | Some(TunnelState::Paused) => {
                log_stage(format!(
                    "connect: helper still holds a stale {:?} session; \
                     force-cleaning it first (gen {generation})",
                    response.state
                ));
                if force_stop_helper(state, "connect stale-session force-clean", Some(generation))
                    .await
                {
                    return Ok(());
                }
                return Err(
                    "helper still holds a previous tunnel session and stopping it \
                     could not be verified; see LOG (tap connect to retry)"
                        .to_string(),
                );
            }
            Some(TunnelState::Starting) | Some(TunnelState::Stopping) => {
                log_stage(format!(
                    "connect: helper is {:?}; waiting for it to land before force-clean",
                    response.state
                ));
                tokio_sleep_100ms().await;
            }
            _ => return Ok(()),
        }
    }
    Err("helper session did not land from Starting/Stopping in time; see LOG".to_string())
}

// ---------------------------------------------------------------------
// Session claim gate: connect NEVER errors for state reasons.
// Double click / Smart testing / auto-retry racing a manual
// tap joins the in-flight attempt; cancel-then-retap joins the
// teardown then dials; Failed/stale/timed-out state is
// force-cleaned and dialled. (Replaces the v0.2.4
// "already connecting/connected; disconnect first" guard.)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimMode {
    Connect,
    Smart,
    Resume,
    Switch,
}

enum ClaimResult {
    /// Caller owns this generation and must finish it.
    Owner { generation: u64 },
    /// Already connected (idempotent success).
    AlreadyConnected(ConnStatus),
}

async fn claim_session(
    state: &AppState,
    profile_id: &str,
    mode: ClaimMode,
) -> Result<ClaimResult, String> {
    // Bounded join wait: longer than the helper StartTunnel
    // timeout, so a live owner always lands first; only a
    // truly wedged owner is superseded.
    const JOIN_WAIT: Duration = Duration::from_secs(360);
    loop {
        let (joined_gen, arrived_after_cancel) = {
            let mut conn = state.conn.lock().expect("conn lock");
            let same_profile = conn.profile_id.as_deref() == Some(profile_id);
            let decision = match mode {
                ClaimMode::Connect | ClaimMode::Smart => {
                    connect_claim(conn.state, conn.owner_active, same_profile)
                }
                ClaimMode::Resume => match conn.state {
                    ConnState::Connected => ConnectClaim::AlreadyConnected,
                    ConnState::Connecting | ConnState::Checking | ConnState::Scanning
                        if conn.owner_active =>
                    {
                        ConnectClaim::JoinInFlight
                    }
                    ConnState::Connecting
                    | ConnState::Checking
                    | ConnState::Scanning
                    | ConnState::Paused
                    | ConnState::Failed => ConnectClaim::Start,
                    ConnState::Disconnected => {
                        return Err("no paused session to resume".to_string())
                    }
                },
                ClaimMode::Switch => match conn.state {
                    ConnState::Connected if same_profile => ConnectClaim::AlreadyConnected,
                    ConnState::Connecting | ConnState::Checking | ConnState::Scanning
                        if conn.owner_active =>
                    {
                        ConnectClaim::JoinInFlight
                    }
                    _ => ConnectClaim::Start,
                },
            };
            match decision {
                ConnectClaim::AlreadyConnected => {
                    log_stage(format!(
                        "connect: already connected (gen {}); idempotent success, no guard error",
                        conn.generation
                    ));
                    return Ok(ClaimResult::AlreadyConnected(ConnStatus::from(&*conn)));
                }
                ConnectClaim::Start | ConnectClaim::ForceCleanStale => {
                    if decision == ConnectClaim::ForceCleanStale {
                        log_stage(format!(
                            "connect: stale state {:?} (owner_active {}); \
                             force-cleaning and connecting, no guard error",
                            conn.state, conn.owner_active
                        ));
                    }
                    conn.generation += 1;
                    let generation = conn.generation;
                    // Reset here, not in the owner: a cancel
                    // landing between claim and owner start
                    // must not be cleared. Fresh attempt only;
                    // a previous tap-cancel must not poison it.
                    state.smart_cancel.store(false, Ordering::SeqCst);
                    state.scan_cancel.store(false, Ordering::SeqCst);
                    conn.owner_active = true;
                    conn.smart_testing = mode == ClaimMode::Smart;
                    if mode != ClaimMode::Resume {
                        conn.profile_id = Some(profile_id.to_string());
                    }
                    conn.cancel_requested = false;
                    conn.last_error = None;
                    conn.connecting_since = Some(Instant::now());
                    conn.status_errors = 0;
                    if matches!(mode, ClaimMode::Connect | ClaimMode::Smart) {
                        conn.download_bytes = 0;
                        conn.upload_bytes = 0;
                        conn.health = None;
                        conn.started_at = None;
                    }
                    set_conn_state(
                        &mut conn,
                        ConnState::Connecting,
                        match mode {
                            ClaimMode::Connect => "connect claim",
                            ClaimMode::Smart => "smart claim (testing)",
                            ClaimMode::Resume => "resume claim",
                            ClaimMode::Switch => "switch claim",
                        },
                    );
                    return Ok(ClaimResult::Owner { generation });
                }
                ConnectClaim::JoinInFlight => {
                    log_stage(format!(
                        "connect: joining in-flight attempt gen {} \
                         (double click / smart testing / retry race; cancel_requested {})",
                        conn.generation, conn.cancel_requested
                    ));
                    (conn.generation, conn.cancel_requested)
                }
            }
        };
        // Wait for the joined attempt to land (owner releases
        // at finish; candidate retries keep owner_active).
        let deadline = Instant::now() + JOIN_WAIT;
        let landed = loop {
            tokio_sleep_100ms().await;
            let snapshot = {
                let conn = state.conn.lock().expect("conn lock");
                (conn.generation, conn.state, conn.owner_active)
            };
            if snapshot.0 != joined_gen || !snapshot.2 {
                break Some(snapshot.1);
            }
            if Instant::now() >= deadline {
                break None;
            }
        };
        match landed {
            None => {
                // Wedged owner beyond every timeout: supersede
                // it. Its completion is generation-guarded and
                // cannot overwrite this claim; force-clean in
                // the owner path clears any session it left.
                log_stage(format!(
                    "connect: in-flight attempt gen {joined_gen} wedged beyond {}s; \
                     superseding it and force-cleaning",
                    JOIN_WAIT.as_secs()
                ));
                let mut conn = state.conn.lock().expect("conn lock");
                if conn.generation == joined_gen
                    && matches!(
                        conn.state,
                        ConnState::Connecting | ConnState::Checking | ConnState::Scanning
                    )
                {
                    conn.owner_active = false;
                    conn.smart_testing = false;
                }
                continue;
            }
            Some(landed_state) => {
                let (landed_profile, last_error) = {
                    let conn = state.conn.lock().expect("conn lock");
                    (conn.profile_id.clone(), conn.last_error.clone())
                };
                match join_outcome(landed_state, arrived_after_cancel) {
                    JoinOutcome::Connected => {
                        if mode == ClaimMode::Resume
                            || landed_profile.as_deref() == Some(profile_id)
                        {
                            let conn = state.conn.lock().expect("conn lock");
                            return Ok(ClaimResult::AlreadyConnected(ConnStatus::from(&*conn)));
                        }
                        // Connected to a different profile than
                        // this caller wants: loop and claim
                        // (force-clean / switch handles it).
                        continue;
                    }
                    JoinOutcome::Failed => {
                        return Err(
                            last_error.unwrap_or_else(|| "connection failed; see LOG".to_string())
                        )
                    }
                    JoinOutcome::Cancelled => return Err("cancelled".to_string()),
                    JoinOutcome::StartOwnAttempt => {
                        log_stage("connect: joined cancel teardown landed; dialling own attempt");
                        continue;
                    }
                }
            }
        }
    }
}

/// Release ownership for `generation`, landing on
/// `landed_state`. No-op if a newer generation superseded us.
fn finish_owner(
    state: &AppState,
    generation: u64,
    landed_state: ConnState,
    stage: &str,
    error: Option<String>,
) {
    let mut conn = state.conn.lock().expect("conn lock");
    if conn.generation != generation {
        log_stage(format!(
            "connect: stale owner gen {generation} finished ({stage}); \
             newer gen {} owns state, ignoring",
            conn.generation
        ));
        return;
    }
    conn.owner_active = false;
    conn.smart_testing = false;
    conn.connecting_since = None;
    conn.cancel_requested = false;
    if let Some(error) = error {
        conn.last_error = Some(error);
    }
    if landed_state == ConnState::Connected {
        conn.last_error = None;
    }
    set_conn_state(&mut conn, landed_state, stage);
}

/// Land the owner on Failed (connectable) with the real error,
/// without releasing ownership (Smart may dial the next
/// candidate under the same generation).
fn land_failed(state: &AppState, generation: u64, stage: &str, error: &str) {
    let mut conn = state.conn.lock().expect("conn lock");
    if conn.generation != generation {
        return;
    }
    conn.last_error = Some(error.to_string());
    conn.health = None;
    set_conn_state(&mut conn, ConnState::Failed, stage);
}

fn owner_cancelled(state: &AppState, generation: u64) -> bool {
    state
        .conn
        .lock()
        .map(|conn| conn.generation == generation && conn.cancel_requested)
        .unwrap_or(false)
}

#[tauri::command]
async fn request_connect(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<ConnStatus, String> {
    connect_inner(&state, profile_id).await
}

async fn connect_inner(state: &AppState, profile_id: String) -> Result<ConnStatus, String> {
    let generation = match claim_session(state, &profile_id, ClaimMode::Connect).await? {
        ClaimResult::AlreadyConnected(status) => return Ok(status),
        ClaimResult::Owner { generation } => generation,
    };
    let result = connect_owner(state, generation, &profile_id).await;
    match &result {
        Ok(_) => finish_owner(state, generation, ConnState::Connected, "connect", None),
        Err(e) if e == "cancelled" => finish_owner(
            state,
            generation,
            ConnState::Disconnected,
            "connect cancelled",
            None,
        ),
        Err(e) => finish_owner(
            state,
            generation,
            ConnState::Failed,
            "connect failed; connectable",
            Some(e.clone()),
        ),
    }
    result
}

/// Dial one profile as the claimed owner of `generation`,
/// honouring connect-time AUTO-SCAN (Android v3.0.9):
/// MASQUE with AUTO-SCAN on always scans first (Scanning
/// Endpoint -> Scanning SNI -> blue Connecting -> Connected
/// on real-traffic validation); WARP scans first only when
/// its last completed scan is >= 24 h old, otherwise dials
/// direct (traffic-validated) and scans only after that
/// direct attempt fails. Every other profile dials direct.
/// Does not release ownership — the caller finishes.
async fn connect_owner(
    state: &AppState,
    generation: u64,
    profile_id: &str,
) -> Result<ConnStatus, String> {
    let (profile, settings) = {
        let data = state.data.lock().expect("state lock");
        let profile = data
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or("profile not found")?;
        (profile, data.settings.clone())
    };
    if !settings.auto_scan || !scanner::is_scanner_profile(&profile) {
        return connect_owner_direct(state, generation, profile_id, false).await;
    }
    if profile.family == Family::Masque {
        return scan_and_connect(state, generation, profile_id, false).await;
    }
    // WARP 24 h direct-first cadence.
    let scan_due = scanner::auto_scan::should_scan_before_connect(
        profile.last_scan_at_ms.unwrap_or(0),
        now_ms(),
    );
    if scan_due {
        return scan_and_connect(state, generation, profile_id, false).await;
    }
    log_stage("auto-scan: WARP inside 24h window; direct attempt first (validated)");
    match connect_owner_direct(
        state,
        generation,
        profile_id,
        validation_required(&settings),
    )
    .await
    {
        Ok(status) => Ok(status),
        Err(e) if e == "cancelled" => Err(e),
        Err(e) => {
            if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
                return Err("cancelled".to_string());
            }
            log_stage(format!(
                "auto-scan: direct WARP attempt failed ({e}); scanning endpoints"
            ));
            scan_and_connect(state, generation, profile_id, false).await
        }
    }
}

/// Real-traffic validation is skipped only when the app's own
/// traffic deliberately does not ride the tunnel (per-process
/// Only mode) or custom routing could divert/block the probe
/// (Android direct/scan validation exemptions).
fn validation_required(settings: &Settings) -> bool {
    settings.per_process_mode != cyber6_core::models::PerProcessMode::Only
        && settings.routing_rules.is_empty()
}

/// Orange Scanning phase + winner dial(s), shared by
/// connect-time AUTO-SCAN and WG/MASQUE recovery rescan.
/// Order is fixed (Android v3.0.9): endpoint scan first
/// (WG label "Scanning Endpoints", MASQUE "Scanning
/// Endpoint"), MASQUE SNI scan second ("Scanning SNI"), then
/// blue Connecting, then Connected only after helper
/// confirmation AND real-traffic validation. A dead winner
/// silently tries the next scanned endpoint (orange across
/// the retry); red Failed only when nothing validates.
/// Recovery (`recovery = true`) never redials the dead
/// original when the scan finds nothing; connect-time falls
/// back to the current endpoint once, honestly.
async fn scan_and_connect(
    state: &AppState,
    generation: u64,
    profile_id: &str,
    recovery: bool,
) -> Result<ConnStatus, String> {
    let (profile, settings) = {
        let data = state.data.lock().expect("state lock");
        let profile = data
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or("profile not found")?;
        (profile, data.settings.clone())
    };
    let is_masque = profile.family == Family::Masque;
    // Scanner probes must egress direct: clear any stale
    // helper session first (recovery already tore its tunnel
    // down; this is then a status no-op).
    hang_up_ras_connections();
    if let Err(e) = ensure_helper().await {
        land_failed(state, generation, "auto-scan helper stage failed", &e);
        return Err(e);
    }
    if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    if let Err(e) = force_clean_stale_helper(state, generation).await {
        if owner_cancelled(state, generation) {
            return Err("cancelled".to_string());
        }
        land_failed(
            state,
            generation,
            "auto-scan stale-session stage failed",
            &e,
        );
        return Err(e);
    }
    // A tap-cancel landing during helper prep/force-clean must
    // survive: never clear scan_cancel over a requested cancel
    // (that ran the full scan and connected anyway).
    if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    state.scan_cancel.store(false, Ordering::SeqCst);
    {
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation != generation || conn.cancel_requested {
            return Err("cancelled".to_string());
        }
        conn.profile_id = Some(profile_id.to_string());
        set_scanning(
            &mut conn,
            scan_label(profile.family, false),
            if recovery {
                "recovery rescan: endpoint scan"
            } else {
                "auto-scan: endpoint scan"
            },
        );
    }
    log_stage(format!(
        "auto-scan: {} endpoint scan started (recovery {recovery})",
        if is_masque { "MASQUE" } else { "WARP" }
    ));
    let ranked = run_endpoint_scan(state, generation, &profile).await;
    if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    log_stage(format!(
        "auto-scan: endpoint scan done, {} responder(s)",
        ranked.len()
    ));
    // MASQUE: SNI scan SECOND, always (on the winning
    // endpoint, else the current one), before Connecting.
    let mut sni_winner: Option<String> = None;
    if is_masque {
        {
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                set_scanning(
                    &mut conn,
                    scan_label(Family::Masque, true),
                    "auto-scan: SNI scan",
                );
            }
        }
        let endpoint = ranked.first().cloned().unwrap_or(ScanCandidate {
            ip: profile.server.clone(),
            port: profile.port,
        });
        sni_winner = run_sni_scan(state, generation, &profile, &endpoint).await;
        if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
            return Err("cancelled".to_string());
        }
        // The Windows MASQUE probe is transport-only: for h2
        // the TLS handshake really validates the SNI, for h3
        // QUIC version-negotiation does not test SNI at all.
        // Applying an unvalidated SNI could break the real
        // CONNECT-IP handshake, so h3 keeps its current SNI
        // (Android's library probe validates; ours cannot).
        let is_h2 = profile
            .params
            .get("transport")
            .is_some_and(|v| v.eq_ignore_ascii_case("h2"));
        match (&sni_winner, is_h2) {
            (Some(sni), true) => log_stage(format!(
                "auto-scan: MASQUE SNI winner {sni} (TLS-validated)"
            )),
            (Some(sni), false) => {
                log_stage(format!(
                    "auto-scan: MASQUE SNI scan fastest {sni} not applied                      (h3 transport probe cannot validate SNI; keeping current)"
                ));
                sni_winner = None;
            }
            (None, _) => log_stage("auto-scan: MASQUE SNI scan found no responder"),
        }
    }
    // A completed scan starts the next 24 h direct window,
    // whether or not any endpoint answered (Android).
    stamp_last_scan(state, profile_id);
    if ranked.is_empty() && recovery {
        let message = "connection failed: rescan found no working endpoint".to_string();
        land_failed(state, generation, "recovery rescan found nothing", &message);
        return Err(message);
    }
    // Blue Connecting, then Connected on validation proof.
    // Attempt = (endpoint to apply, SNI to apply). A scanned
    // SNI only proved a TLS ServerHello (h2) — the real
    // CONNECT-IP handshake can still reject it, so after the
    // scanned attempts we retry the best endpoint with the
    // profile's original SNI, then the original endpoint+SNI
    // (connect-time only): a scan must never leave MASQUE
    // less connectable than before it ran.
    let original_sni = profile
        .params
        .get("sni")
        .cloned()
        .filter(|v| !v.trim().is_empty());
    let mut attempts: Vec<(Option<ScanCandidate>, Option<String>)> = if ranked.is_empty() {
        log_stage("auto-scan: no responder; dialling current endpoint once");
        vec![(None, sni_winner.clone())]
    } else {
        ranked
            .iter()
            .take(3)
            .cloned()
            .map(|c| (Some(c), sni_winner.clone()))
            .collect()
    };
    if is_masque && sni_winner.is_some() && sni_winner != original_sni {
        // Explicit SNI (default when the profile had none):
        // apply_winner leaves the stored SNI untouched on
        // None, which would keep the scanned SNI here.
        let restore_sni = Some(
            original_sni
                .clone()
                .unwrap_or_else(|| "consumer-masque.cloudflareclient.com".to_string()),
        );
        if let Some(best) = ranked.first() {
            attempts.push((Some(best.clone()), restore_sni.clone()));
        }
        if !recovery {
            attempts.push((
                Some(ScanCandidate {
                    ip: profile.server.clone(),
                    port: profile.port,
                }),
                restore_sni,
            ));
        }
    }
    // Connect-time fallback to the pre-scan endpoint ALWAYS
    // (not only when a scanned SNI was applied): the MASQUE
    // probe is transport-only, so scanned responders can all
    // fail the real CONNECT-IP handshake/validation — for H3
    // the SNI winner is dropped above, which previously left
    // no fallback at all and the scan made MASQUE strictly
    // less connectable than before it ran. Recovery never
    // redials the stalled original.
    if !recovery && !ranked.is_empty() {
        let original = ScanCandidate {
            ip: profile.server.clone(),
            port: profile.port,
        };
        let restore_sni = if is_masque {
            Some(
                original_sni
                    .clone()
                    .unwrap_or_else(|| "consumer-masque.cloudflareclient.com".to_string()),
            )
        } else {
            None
        };
        if !attempts
            .iter()
            .any(|(c, s)| c.as_ref() == Some(&original) && s == &restore_sni)
        {
            attempts.push((Some(original), restore_sni));
        }
    }
    let mut last_error = String::new();
    for (index, (candidate, attempt_sni)) in attempts.iter().enumerate() {
        if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
            return Err("cancelled".to_string());
        }
        if let Some(candidate) = candidate {
            apply_scan_result(state, profile_id, candidate, attempt_sni.as_deref());
            log_stage(format!(
                "auto-scan: dialling scanned endpoint {}:{} (attempt {})",
                candidate.ip,
                candidate.port,
                index + 1
            ));
        } else if let Some(sni) = attempt_sni {
            // No endpoint winner but a validated SNI: apply it
            // to the current endpoint.
            let current = ScanCandidate {
                ip: profile.server.clone(),
                port: profile.port,
            };
            apply_scan_result(state, profile_id, &current, Some(sni));
        }
        match connect_owner_direct(
            state,
            generation,
            profile_id,
            validation_required(&settings),
        )
        .await
        {
            Ok(status) => return Ok(status),
            Err(e) if e == "cancelled" => return Err(e),
            Err(e) => {
                log_stage(format!(
                    "auto-scan: endpoint attempt {} failed: {e}",
                    index + 1
                ));
                last_error = e;
                if index + 1 < attempts.len() {
                    // Orange Scanning across the silent retry to
                    // the next scanned endpoint (Android v3.0.8).
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation == generation {
                        set_scanning(
                            &mut conn,
                            scan_label(profile.family, false),
                            "auto-scan: next scanned endpoint",
                        );
                    }
                }
            }
        }
    }
    let message = if recovery {
        format!("connection failed: rescan/reconnect failed ({last_error})")
    } else {
        format!("connection failed: auto-scan connect failed ({last_error})")
    };
    land_failed(state, generation, "auto-scan connect failed", &message);
    Err(message)
}

/// Stamp `last_scan_at_ms` on a completed scan (persisted).
fn stamp_last_scan(state: &AppState, profile_id: &str) {
    let mut data = state.data.lock().expect("state lock");
    if let Some(profile) = data.profiles.iter_mut().find(|p| p.id == profile_id) {
        profile.last_scan_at_ms = Some(now_ms());
        let _ = state.persist(&data);
    }
}

/// Persist a scanned endpoint (+ validated SNI) into the profile.
fn apply_scan_result(
    state: &AppState,
    profile_id: &str,
    candidate: &ScanCandidate,
    sni: Option<&str>,
) {
    let mut data = state.data.lock().expect("state lock");
    if let Some(index) = data.profiles.iter().position(|p| p.id == profile_id) {
        let mut updated = scanner::apply_winner(&data.profiles[index], candidate, sni);
        updated.last_scan_at_ms = Some(now_ms());
        data.profiles[index] = updated;
        let _ = state.persist(&data);
    }
}

/// Adaptive endpoint scan (Android waves): wave 1 pins the
/// current endpoint first, follow-up waves run while fewer
/// than 3 responders and budget remains, early stop at 5
/// responders, top-3 retest scoring. 30 s auto budget total.
/// Returns responders ranked best-first.
async fn run_endpoint_scan(
    state: &AppState,
    generation: u64,
    profile: &Profile,
) -> Vec<ScanCandidate> {
    let cancel = state.scan_cancel.clone();
    let cores = core_paths();
    let scan_profile = profile.clone();
    let ranked = tauri::async_runtime::spawn_blocking(move || {
        use std::collections::{HashMap, HashSet};
        let started = Instant::now();
        let budget = Duration::from_millis(scanner::adaptive::AUTO_BUDGET_MS);
        let is_masque = scan_profile.family == Family::Masque;
        let current = ScanCandidate {
            ip: scan_profile.server.clone(),
            port: scan_profile.port,
        };
        let mut planned: HashSet<ScanCandidate> = HashSet::new();
        let mut hits: HashMap<ScanCandidate, u32> = HashMap::new();
        for wave in 1..=scanner::adaptive::MAX_WAVES {
            if cancel.load(Ordering::SeqCst) || started.elapsed() >= budget {
                break;
            }
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0xC6)
                ^ (wave as u64).wrapping_mul(0x9E37_79B9);
            let mut rng = scanner::Rng::new(seed);
            let responders: Vec<ScanCandidate> = hits.keys().cloned().collect();
            let count = scanner::adaptive::auto_wave_count(wave);
            let candidates = if is_masque {
                scanner::masque_wave(
                    wave,
                    count,
                    &mut rng,
                    "",
                    &planned,
                    std::slice::from_ref(&current),
                    &responders,
                )
            } else {
                scanner::warp_wave(
                    wave,
                    count,
                    &mut rng,
                    "",
                    &planned,
                    std::slice::from_ref(&current),
                    &responders,
                )
            };
            if candidates.is_empty() {
                break;
            }
            planned.extend(candidates.iter().cloned());
            let timeout_ms = if is_masque {
                scanner::adaptive::masque_timeout_ms(wave, true)
            } else {
                scanner::adaptive::wireguard_timeout_ms(wave, true)
            };
            let remaining = budget.saturating_sub(started.elapsed());
            let wave_hits = if is_masque {
                scanner::scan_wave(
                    &scanner::UsqueProbe,
                    &scan_profile,
                    &candidates,
                    None,
                    timeout_ms,
                    remaining,
                    &cancel,
                )
            } else {
                let probe = scanner::SingBoxProbe {
                    cores: cores.clone(),
                };
                scanner::scan_wave(
                    &probe,
                    &scan_profile,
                    &candidates,
                    None,
                    timeout_ms,
                    remaining,
                    &cancel,
                )
            };
            for hit in wave_hits {
                if let Some(ms) = hit.outcome.delay_ms() {
                    hits.entry(hit.candidate).or_insert(ms);
                }
            }
            if hits.len() >= scanner::adaptive::AUTO_EARLY_STOP_RESPONDERS {
                break;
            }
            if !scanner::adaptive::should_run_next_wave(
                wave,
                hits.len(),
                started.elapsed().as_millis() as u64,
                scanner::adaptive::AUTO_BUDGET_MS,
            ) {
                break;
            }
        }
        let mut ranked: Vec<(u32, ScanCandidate)> =
            hits.into_iter().map(|(c, ms)| (ms, c)).collect();
        ranked.sort_by_key(|(ms, _)| *ms);
        // Retest the top 3 and rank by the penalised score.
        if scanner::adaptive::should_retest(
            ranked.len(),
            started.elapsed().as_millis() as u64,
            scanner::adaptive::AUTO_BUDGET_MS,
        ) && !cancel.load(Ordering::SeqCst)
        {
            let top: Vec<ScanCandidate> = ranked.iter().take(3).map(|(_, c)| c.clone()).collect();
            let timeout_ms = if is_masque {
                scanner::adaptive::masque_timeout_ms(1, true)
            } else {
                scanner::adaptive::wireguard_timeout_ms(1, true)
            };
            let remaining = budget.saturating_sub(started.elapsed());
            let retest = if is_masque {
                scanner::scan_wave(
                    &scanner::UsqueProbe,
                    &scan_profile,
                    &top,
                    None,
                    timeout_ms,
                    remaining,
                    &cancel,
                )
            } else {
                let probe = scanner::SingBoxProbe { cores };
                scanner::scan_wave(
                    &probe,
                    &scan_profile,
                    &top,
                    None,
                    timeout_ms,
                    remaining,
                    &cancel,
                )
            };
            let retest_ms: std::collections::HashMap<ScanCandidate, Option<u32>> = retest
                .into_iter()
                .map(|h| (h.candidate, h.outcome.delay_ms()))
                .collect();
            for (ms, candidate) in ranked.iter_mut().take(3) {
                if let Some(outcome) = retest_ms.get(candidate) {
                    *ms = scanner::adaptive::retest_score(*ms, *outcome);
                }
            }
            ranked.sort_by_key(|(ms, _)| *ms);
        }
        ranked.into_iter().map(|(_, c)| c).collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    let _ = generation;
    ranked
}

/// MASQUE SNI scan: every candidate SNI probed against the
/// endpoint, fastest responder wins (Android auto SNI scan).
async fn run_sni_scan(
    state: &AppState,
    generation: u64,
    profile: &Profile,
    endpoint: &ScanCandidate,
) -> Option<String> {
    let cancel = state.scan_cancel.clone();
    let scan_profile = profile.clone();
    let endpoint = endpoint.clone();
    let winner = tauri::async_runtime::spawn_blocking(move || {
        let snis = scanner::sni_candidates(scan_profile.params.get("sni").map(|s| s.as_str()));
        let rows = scanner::scan_sni_progress(
            &scanner::UsqueProbe,
            &scan_profile,
            &endpoint,
            &snis,
            6_000,
            &cancel,
            &|_, _| {},
        );
        rows.into_iter()
            .find(|(_, outcome)| outcome.delay_ms().is_some())
            .map(|(sni, _)| sni)
    })
    .await
    .unwrap_or_default();
    let _ = generation;
    winner
}

/// Real HTTPS traffic through the just-started tunnel
/// (Android `directTunnelTrafficOk`): generate_204 must
/// answer 204 via the tunnel transport. Helper "Up" alone
/// is not proof — WireGuard reports up with a dead peer.
async fn tunnel_traffic_ok(state: &AppState, generation: u64) -> bool {
    if owner_cancelled(state, generation) {
        return false;
    }
    let (profile_id, socks_port, proxy_mode) = {
        let conn = state.conn.lock().expect("conn lock");
        (conn.profile_id.clone(), conn.socks_port, conn.proxy_mode)
    };
    let engine = profile_id.as_ref().and_then(|id| {
        let data = state.data.lock().expect("state lock");
        data.profiles
            .iter()
            .find(|p| &p.id == id)
            .map(|p| p.engine())
    });
    let via_socks = proxy_mode || engine == Some(Engine::Xray);
    let adapters = tauri::async_runtime::spawn_blocking(adapter_info)
        .await
        .unwrap_or_default();
    let mut transports: Vec<Option<String>> = Vec::new();
    if !via_socks {
        if let Some(ip) = &adapters.tunnel_ipv4 {
            transports.push(Some(ip.clone()));
        }
        if let Some(name) = &adapters.tunnel_name {
            if !transports
                .iter()
                .any(|t| t.as_deref() == Some(name.as_str()))
            {
                transports.push(Some(name.clone()));
            }
        }
    }
    transports.push(None);
    let cancel = state.scan_cancel.clone();
    tauri::async_runtime::spawn_blocking(move || {
        // MASQUE/WG session establishment lags adapter-up:
        // retry rounds for ~15 s before declaring the endpoint
        // dead (a single 2.5 s pass tore down healthy tunnels).
        for round in 0..5 {
            if cancel.load(Ordering::SeqCst) {
                return false;
            }
            if round > 0 {
                std::thread::sleep(Duration::from_millis(1500));
            }
            for transport in &transports {
                // IP-literal first: no DNS involved, so a
                // resolver still answering on the physical
                // adapter (or a filtered answer) cannot make a
                // healthy tunnel look dead. 1.1.1.1's cert is
                // valid for the literal; trace answers 200.
                for (url, expected) in [
                    ("https://1.1.1.1/cdn-cgi/trace", 200u16),
                    ("https://www.gstatic.com/generate_204", 204),
                    ("https://cp.cloudflare.com/generate_204", 204),
                ] {
                    let req = net::HttpRequest {
                        method: "GET".to_string(),
                        url: url.to_string(),
                        headers: vec![("User-Agent".to_string(), "Cyber6-Windows".to_string())],
                        body: None,
                        timeout: Duration::from_millis(2_500),
                        proxy: Some(if via_socks {
                            format!("socks5h://127.0.0.1:{socks_port}")
                        } else {
                            String::new()
                        }),
                        follow_redirects: false,
                        ipv4_only: true,
                        interface: transport.clone(),
                    };
                    match net::https(&req) {
                        Ok((status, _)) if status == expected => {
                            log_stage(format!(
                                "validation: real tunnel traffic OK via {} ({url})",
                                transport.as_deref().unwrap_or("unbound")
                            ));
                            return true;
                        }
                        Ok((status, _)) => {
                            if round == 4 {
                                log_stage(format!(
                                    "validation: {url} via {} answered HTTP {status}, \
                                     expected {expected}",
                                    transport.as_deref().unwrap_or("unbound")
                                ));
                            }
                        }
                        Err(e) => {
                            if round == 4 {
                                log_stage(format!(
                                    "validation: {url} via {} failed: {e}",
                                    transport.as_deref().unwrap_or("unbound")
                                ));
                            }
                        }
                    }
                }
            }
        }
        log_stage("validation: no real traffic through tunnel on any transport");
        false
    })
    .await
    .unwrap_or(false)
}

/// WG/MASQUE health-pulse verdict. `Dead` requires every
/// bound-transport request to fail; `Inconclusive` (tunnel
/// adapter not identifiable) must never fail/rescan a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PulseOutcome {
    Alive,
    Dead,
    Inconclusive,
}

/// One small in-tunnel request, bound to the tunnel adapter
/// only (never unbound, so it cannot egress direct and fake
/// health). IP-literal first: no DNS can make a healthy
/// tunnel look dead. Two independent endpoints must both
/// fail before the pulse calls the config dead.
async fn tunnel_pulse() -> PulseOutcome {
    let adapters = tauri::async_runtime::spawn_blocking(adapter_info)
        .await
        .unwrap_or_default();
    let mut transports: Vec<String> = Vec::new();
    if let Some(ip) = &adapters.tunnel_ipv4 {
        transports.push(ip.clone());
    }
    if let Some(name) = &adapters.tunnel_name {
        if !transports.iter().any(|t| t == name) {
            transports.push(name.clone());
        }
    }
    if transports.is_empty() {
        return PulseOutcome::Inconclusive;
    }
    tauri::async_runtime::spawn_blocking(move || {
        for transport in &transports {
            for (url, expected) in [
                ("https://1.1.1.1/cdn-cgi/trace", 200u16),
                ("https://cp.cloudflare.com/generate_204", 204),
            ] {
                let req = net::HttpRequest {
                    method: "GET".to_string(),
                    url: url.to_string(),
                    headers: vec![("User-Agent".to_string(), "Cyber6-Windows".to_string())],
                    body: None,
                    timeout: Duration::from_millis(2_500),
                    proxy: Some(String::new()),
                    follow_redirects: false,
                    ipv4_only: true,
                    interface: Some(transport.clone()),
                };
                if matches!(net::https(&req), Ok((status, _)) if status == expected) {
                    return PulseOutcome::Alive;
                }
            }
        }
        PulseOutcome::Dead
    })
    .await
    .unwrap_or(PulseOutcome::Inconclusive)
}

/// Claim and spawn a health pulse for `generation` if none is
/// in flight. Success resets the idle clocks (session stays
/// Connected, however long the user idles); a confirmed
/// failure only *arms* `pulse_failed` — the next status poll
/// lands the existing rescan/Failed verdict, so all verdict
/// ordering (no-internet yellow, AUTO-SCAN gating, budget)
/// stays in one place.
fn spawn_health_pulse(app: tauri::AppHandle, generation: u64, tun_bytes: u64) {
    {
        let state = app.state::<AppState>();
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation != generation || conn.state != ConnState::Connected {
            return;
        }
        if conn.pulse_generation == generation && conn.pulse_in_flight {
            return;
        }
        conn.pulse_generation = generation;
        conn.pulse_in_flight = true;
        conn.pulse_failed = false;
        conn.last_pulse_at = Some(Instant::now());
        conn.pulse_bytes = tun_bytes;
    }
    tauri::async_runtime::spawn(async move {
        let outcome = tunnel_pulse().await;
        let state = app.state::<AppState>();
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation != generation || conn.pulse_generation != generation {
            return;
        }
        conn.pulse_in_flight = false;
        conn.last_pulse_at = Some(Instant::now());
        match outcome {
            PulseOutcome::Alive => {
                let elapsed = conn.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                if let Some(health) = conn.health.as_mut() {
                    health.note_probe_success(elapsed);
                }
            }
            PulseOutcome::Dead => {
                if let Some(health) = conn.health.as_mut() {
                    health.note_probe_failure();
                }
                conn.pulse_failed = true;
                log_stage(
                    "health pulse: in-tunnel request failed on every endpoint;                      config judged dead (idle silence alone never does this)"
                        .to_string(),
                );
            }
            PulseOutcome::Inconclusive => {
                log_stage(
                    "health pulse: tunnel adapter not identifiable;                      inconclusive, session kept Connected"
                        .to_string(),
                );
            }
        }
    });
}

/// Dial one profile directly as the claimed owner of
/// `generation`. Sets Connected/Failed but does not release
/// ownership — the caller finishes (Smart probes health and
/// may fall back to the next candidate under the same gen).
/// With `validate`, Connected is shown only after real
/// tunnel traffic proves the endpoint alive; a validation
/// failure tears the tunnel down and errors without landing
/// red, so the caller can try the next scanned endpoint.
async fn connect_owner_direct(
    state: &AppState,
    generation: u64,
    profile_id: &str,
    validate: bool,
) -> Result<ConnStatus, String> {
    let (profile, settings) = {
        let data = state.data.lock().expect("state lock");
        let profile = data
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or("profile not found")?;
        (profile, data.settings.clone())
    };
    {
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation != generation {
            return Err("cancelled".to_string());
        }
        conn.profile_id = Some(profile_id.to_string());
        conn.proxy_mode = settings.proxy_mode;
        conn.download_bytes = 0;
        conn.upload_bytes = 0;
        conn.health = None;
        conn.started_at = None;
        conn.status_errors = 0;
        // Smart candidate retry lands here from Failed.
        set_conn_state(&mut conn, ConnState::Connecting, "connect attempt");
    }
    let (command, socks_port, http_port, api_port) = match build_start_command(&profile, &settings)
    {
        Ok(built) => built,
        Err(e) => {
            land_failed(state, generation, "connect build failed", &e);
            return Err(e);
        }
    };
    {
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation == generation {
            conn.socks_port = socks_port;
            conn.http_port = http_port;
            conn.api_port = api_port;
        }
    }

    log_stage(format!(
        "connect: engine {:?}, proxy_mode {}, gen {generation}",
        profile.engine(),
        settings.proxy_mode
    ));
    // Other VPNs are disconnected before connect (user order):
    // RAS from the user session here, services/adapters/own
    // stale state inside the helper's pre-connect prepare.
    hang_up_ras_connections();
    if let Err(e) = ensure_helper().await {
        log_stage(format!("connect failed at helper stage: {e}"));
        if owner_cancelled(state, generation) {
            return Err("cancelled".to_string());
        }
        land_failed(state, generation, "connect helper stage failed", &e);
        return Err(e);
    }
    if owner_cancelled(state, generation) {
        // Manual cancel while preparing: blue, never red, and
        // nothing was started by this attempt.
        return Err("cancelled".to_string());
    }
    if !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    if let Err(e) = force_clean_stale_helper(state, generation).await {
        log_stage(format!("connect failed at stale-session stage: {e}"));
        if owner_cancelled(state, generation) {
            return Err("cancelled".to_string());
        }
        land_failed(state, generation, "connect stale-session stage failed", &e);
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation == generation {
            conn.synced_with_helper = false;
        }
        return Err(e);
    }
    if owner_cancelled(state, generation) {
        return Err("cancelled".to_string());
    }
    let result = helper_call_async(command).await;
    match &result {
        Ok(r) if r.ok => log_stage("connect: helper confirmed tunnel up"),
        Ok(r) => log_stage(format!(
            "connect failed: {}",
            r.error
                .clone()
                .unwrap_or_else(|| "helper did not confirm".into())
        )),
        Err(e) => log_stage(format!("connect failed: {e}")),
    }
    if !gen_is_current(state, generation) {
        // Superseded while the helper worked: whatever it
        // brought up belongs to the newer owner's force-clean.
        log_stage(format!(
            "connect: owner gen {generation} superseded during StartTunnel; \
             not touching state or tunnel"
        ));
        return Err("cancelled".to_string());
    }
    let cancelled = owner_cancelled(state, generation);

    match result {
        Ok(response) if response.ok && response.state == Some(TunnelState::Up) => {
            if cancelled {
                // Manual cancel while Connecting: tear down what
                // just came up and land blue, never red.
                let stopped = force_stop_helper(state, "connect cancel", Some(generation)).await;
                if !stopped {
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation == generation {
                        conn.synced_with_helper = false;
                    }
                }
                return Err("cancelled".to_string());
            }
            // Proxy mode: point the Windows system proxy at the
            // core's HTTP inbound; failure tears the tunnel down
            // honestly instead of claiming Connected.
            if settings.proxy_mode {
                let proxy_result = helper_call_async(Command::SetSystemProxy { http_port }).await;
                let proxy_error = match proxy_result {
                    Ok(resp) if resp.ok => None,
                    Ok(resp) => Some(
                        resp.error
                            .unwrap_or_else(|| "system proxy apply failed".to_string()),
                    ),
                    Err(e) => Some(e),
                };
                if let Some(e) = proxy_error {
                    force_stop_helper(state, "connect system-proxy failure", Some(generation))
                        .await;
                    land_failed(state, generation, "connect system-proxy failed", &e);
                    return Err(e);
                }
            }
            // A foreign system-proxy leftover may have been
            // cleared in the helper's prepare; tell running
            // apps to re-read WinINET settings.
            broadcast_proxy_change();
            if validate {
                // No false Connected: helper Up + real tunnel
                // traffic, or this endpoint is dead and the
                // caller tries the next scanned one. State
                // stays Connecting/Scanning throughout.
                if !tunnel_traffic_ok(state, generation).await {
                    force_stop_helper(
                        state,
                        "connect validation failure teardown",
                        Some(generation),
                    )
                    .await;
                    if owner_cancelled(state, generation) {
                        return Err("cancelled".to_string());
                    }
                    return Err(
                        "tunnel validation failed: no real traffic through tunnel".to_string()
                    );
                }
                if owner_cancelled(state, generation) {
                    force_stop_helper(state, "connect cancel", Some(generation)).await;
                    return Err("cancelled".to_string());
                }
            }
            begin_usage(state, &profile);
            let mut conn = state.conn.lock().expect("conn lock");
            conn.kill_switch_engaged = response.kill_switch_engaged;
            conn.kill_switch_pending = response.kill_switch_pending;
            conn.system_proxy_applied = settings.proxy_mode;
            conn.started_at = Some(Instant::now());
            conn.health = Some(HealthTracker::for_family(0, profile.family));
            conn.last_error = None;
            set_conn_state(
                &mut conn,
                ConnState::Connected,
                "helper confirmed tunnel up",
            );
            Ok(ConnStatus::from(&*conn))
        }
        Ok(response) => {
            let message = response
                .error
                .unwrap_or_else(|| "helper did not confirm tunnel up".to_string());
            // Partial session left behind (Up/Paused/transient):
            // force-clean it so Failed is truly connectable.
            // Failed helper state already tore down inside the
            // helper — stopping it would release an engaged
            // kill switch / drop resume intent, so leave it.
            if matches!(
                response.state,
                Some(TunnelState::Up)
                    | Some(TunnelState::Paused)
                    | Some(TunnelState::Starting)
                    | Some(TunnelState::Stopping)
            ) {
                force_stop_helper(
                    state,
                    "connect failure partial-session cleanup",
                    Some(generation),
                )
                .await;
            }
            if cancelled {
                return Err("cancelled".to_string());
            }
            land_failed(state, generation, "connect failed; connectable", &message);
            Err(message)
        }
        Err(message) => {
            // Unknown helper state (timeout/unavailable): try
            // to force-clean whatever may have come up. Bounded
            // by force_stop_helper's own timeouts; failure is
            // logged and the next connect reconciles again.
            if !message.contains("helper-unavailable") {
                force_stop_helper(
                    state,
                    "connect error unknown-state cleanup",
                    Some(generation),
                )
                .await;
            }
            if cancelled {
                return Err("cancelled".to_string());
            }
            land_failed(state, generation, "connect failed; connectable", &message);
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                conn.synced_with_helper = false;
            }
            Err(message)
        }
    }
}

#[tauri::command]
async fn request_disconnect(state: State<'_, AppState>) -> Result<ConnStatus, String> {
    state.smart_cancel.store(true, Ordering::SeqCst);
    state.scan_cancel.store(true, Ordering::SeqCst);
    let generation = {
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.owner_active && conn.state != ConnState::Connected {
            // Owner is mid-attempt (incl. Smart testing): flag
            // cancel and let the owner tear down + land blue.
            // State stays Connecting until it lands — flipping
            // to Disconnected here was the race where a retap
            // overwrote the cancel and two attempts collided.
            // A retap now joins this teardown, then dials.
            conn.cancel_requested = true;
            log_stage(format!(
                "disconnect: cancel requested for in-flight gen {} \
                 (smart_testing {})",
                conn.generation, conn.smart_testing
            ));
            return Ok(ConnStatus::from(&*conn));
        }
        // Bump generation first: in-flight status polls and
        // stale owners can no longer apply results or stop a
        // newer tunnel after this point.
        conn.generation += 1;
        conn.owner_active = false;
        conn.smart_testing = false;
        conn.cancel_requested = false;
        conn.system_proxy_applied = false;
        conn.health = None;
        conn.started_at = None;
        conn.connecting_since = None;
        set_conn_state(&mut conn, ConnState::Disconnected, "manual disconnect");
        conn.generation
    };
    let final_counters = fetch_final_counters(&state).await;
    finalize_usage(&state, final_counters);
    let stopped = force_stop_helper(&state, "disconnect", Some(generation)).await;
    broadcast_proxy_change();
    let mut conn = state.conn.lock().expect("conn lock");
    if !stopped && conn.generation == generation {
        // Do not fake a clean disconnect: next status poll
        // resyncs against the helper, and the next connect
        // force-cleans a stale session first.
        conn.synced_with_helper = false;
        log_stage("disconnect: helper stop not verified; state will resync/force-clean");
    }
    Ok(ConnStatus::from(&*conn))
}

/// Health tracker with the family no-download window
/// (15 s V2Ray / 10 s WireGuard/MASQUE).
fn health_for_profile(state: &AppState, profile_id: Option<&str>) -> HealthTracker {
    let family = profile_id.and_then(|id| {
        let data = state.data.lock().expect("state lock");
        data.profiles.iter().find(|p| p.id == id).map(|p| p.family)
    });
    match family {
        Some(family) => HealthTracker::for_family(0, family),
        None => HealthTracker::new(0),
    }
}

/// Auto-recovery owner (user rule 2026-12-11): 30 s with no
/// download and the in-tunnel probe dead. V2Ray ping-tests the
/// current config + Smart candidates (probe routes pinned
/// direct, tunnel still up); current alive keeps the session,
/// current failed switches to the best responder. WG/MASQUE
/// tear down, re-scan endpoints (+SNI for MASQUE), reconnect
/// with the winner (original as fallback). Red Failed only
/// when nothing works; manual cancel lands blue Disconnected.
/// Bounded by MAX_RECOVERIES_PER_SESSION + cooldown in
/// `recovery_action`; this owner runs once per trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryTrigger {
    NoDownload,
    NetworkChange,
}

/// Typed recovery verdict (Android health state machine):
/// no-internet waits yellow without switching/scanning;
/// config-dead lands red with a named reason + countdown,
/// keeping the tunnel up when it still is.
enum RecoveryOutcome {
    Connected,
    Cancelled,
    NoInternet,
    ConfigDead {
        error: String,
        /// Auto-retry at countdown expiry (false = manual
        /// Retry only, e.g. a rescan that found nothing).
        auto_retry: bool,
        tunnel_up: bool,
    },
}

async fn recovery_owner(
    app: tauri::AppHandle,
    generation: u64,
    profile_id: String,
    action: RecoveryAction,
    trigger: RecoveryTrigger,
) {
    let state = app.state::<AppState>();
    let family = {
        let data = state.data.lock().expect("state lock");
        data.profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.family)
    };
    let recheck_kind = if family == Some(Family::V2ray) {
        RetryKind::V2rayRecheck
    } else {
        RetryKind::WgReevaluate
    };
    match recovery_run(&state, generation, &profile_id, action, trigger).await {
        RecoveryOutcome::Connected => finish_owner(
            &state,
            generation,
            ConnState::Connected,
            "auto-recovery succeeded",
            None,
        ),
        RecoveryOutcome::Cancelled => {
            force_stop_helper(&state, "auto-recovery cancel", Some(generation)).await;
            finish_owner(
                &state,
                generation,
                ConnState::Disconnected,
                "auto-recovery cancelled; blue, never red",
                None,
            );
        }
        RecoveryOutcome::NoInternet => {
            // Yellow Checking, tunnel stays up, no switch/scan
            // while the network is gone; countdown re-checks.
            finish_owner(
                &state,
                generation,
                ConnState::Checking,
                "checking: no internet, waiting for network",
                None,
            );
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation && conn.state == ConnState::Checking {
                set_fail_verdict(
                    &mut conn,
                    FailReason::NoInternet,
                    Some(RETRY_COUNTDOWN_SECS),
                    recheck_kind,
                    true,
                );
            }
        }
        RecoveryOutcome::ConfigDead {
            error,
            auto_retry,
            tunnel_up,
        } => {
            if !tunnel_up {
                force_stop_helper(&state, "auto-recovery failure", Some(generation)).await;
                finalize_usage(&state, None);
            }
            finish_owner(
                &state,
                generation,
                ConnState::Failed,
                "connection failed: config not answering",
                Some(error),
            );
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation && conn.state == ConnState::Failed {
                set_fail_verdict(
                    &mut conn,
                    FailReason::ConfigDead,
                    auto_retry.then_some(RETRY_COUNTDOWN_SECS),
                    if tunnel_up {
                        recheck_kind
                    } else {
                        RetryKind::Reconnect
                    },
                    tunnel_up,
                );
            }
        }
    }
}

async fn recovery_run(
    state: &AppState,
    generation: u64,
    profile_id: &str,
    action: RecoveryAction,
    trigger: RecoveryTrigger,
) -> RecoveryOutcome {
    let profile = {
        let data = state.data.lock().expect("state lock");
        match data.profiles.iter().find(|p| p.id == profile_id).cloned() {
            Some(profile) => profile,
            None => {
                return RecoveryOutcome::ConfigDead {
                    error: "profile not found".to_string(),
                    auto_retry: false,
                    tunnel_up: false,
                }
            }
        }
    };
    // No underlying internet: never switch, never scan
    // (Android) — yellow Checking + countdown, tunnel up.
    // Checked before any teardown/ping verdict.
    if !has_underlying_internet().await {
        log_stage("recovery: no underlying internet; waiting, no switch/scan".to_string());
        return RecoveryOutcome::NoInternet;
    }
    match action {
        RecoveryAction::PingAndMaybeSwitch => {
            log_stage(
                match trigger {
                    RecoveryTrigger::NoDownload => {
                        "recovery: no-download window (V2Ray) — auto ping test current + candidates"
                    }
                    RecoveryTrigger::NetworkChange => {
                        "network change: V2Ray Smart re-check — ping test current + candidates"
                    }
                }
                .to_string(),
            );
            let (selected, group, smart_on) = {
                let data = state.data.lock().expect("state lock");
                let group: Vec<Profile> = smart::group_of(&profile, &data.profiles)
                    .into_iter()
                    .cloned()
                    .collect();
                (profile.clone(), group, data.settings.smart_connect)
            };
            // Yellow Checking ping-tests the live config first;
            // switch candidates are measured only after a
            // confirmed failed ping (SMART on), in next-rank
            // batches of 20 (below).
            let down_at_start = fetch_session_counters(state).await.map(|(down, _)| down);
            if owner_cancelled(state, generation) {
                return RecoveryOutcome::Cancelled;
            }
            state.smart_cancel.store(false, Ordering::SeqCst);
            let outcome_map = ping_and_persist(
                state,
                std::slice::from_ref(&selected),
                smart::budget_for(1),
                true,
            )
            .await;
            if owner_cancelled(state, generation) {
                return RecoveryOutcome::Cancelled;
            }
            // Healthy verdict helpers: a passing ping, or real
            // download movement during Checking, keeps the
            // session Connected on the SAME config (never
            // switch a working config).
            let keep_connected = |state: &AppState, why: &str| {
                log_stage(format!("recovery: {why}; keeping session Connected"));
                let mut conn = state.conn.lock().expect("conn lock");
                if conn.generation == generation {
                    let elapsed = conn.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                    if let Some(health) = conn.health.as_mut() {
                        health.note_probe_success(elapsed);
                    }
                    set_conn_state(
                        &mut conn,
                        ConnState::Connected,
                        "checking: current config alive",
                    );
                }
            };
            if let Some(PingOutcome::Delay { ms }) = outcome_map.get(profile_id) {
                keep_connected(state, &format!("current config ping OK ({ms} ms)"));
                return RecoveryOutcome::Connected;
            }
            // Download moved during the ping: config is alive.
            if let (Some(before), Some((after, _))) =
                (down_at_start, fetch_session_counters(state).await)
            {
                if after.saturating_sub(before) >= 10 * 1024 {
                    keep_connected(state, "download moved during Checking");
                    return RecoveryOutcome::Connected;
                }
            }
            // One failed ping is not a verdict: confirm once
            // more after a short beat (Android v3.0.5) while
            // the hero stays yellow Checking.
            log_stage("recovery: current config ping failed once; confirming before any verdict");
            for _ in 0..15 {
                tokio_sleep_100ms().await;
                if owner_cancelled(state, generation) {
                    return RecoveryOutcome::Cancelled;
                }
            }
            let confirm = ping_and_persist(
                state,
                std::slice::from_ref(&selected),
                smart::budget_for(1),
                true,
            )
            .await;
            if owner_cancelled(state, generation) {
                return RecoveryOutcome::Cancelled;
            }
            if let Some(PingOutcome::Delay { ms }) = confirm.get(profile_id) {
                keep_connected(state, &format!("current config confirm ping OK ({ms} ms)"));
                return RecoveryOutcome::Connected;
            }
            if let (Some(before), Some((after, _))) =
                (down_at_start, fetch_session_counters(state).await)
            {
                if after.saturating_sub(before) >= 10 * 1024 {
                    keep_connected(state, "download moved during Checking");
                    return RecoveryOutcome::Connected;
                }
            }
            // Confirmed failed ping: the only red verdict.
            // Internet may have dropped during Checking:
            // re-check before any switch (Android).
            if !has_underlying_internet().await {
                return RecoveryOutcome::NoInternet;
            }
            if !smart_on {
                // SMART off: stay on the same config, red
                // Failed + countdown, tunnel stays up.
                return RecoveryOutcome::ConfigDead {
                    error: "connection failed: config not answering; Smart Connect off, staying on same config".to_string(),
                    auto_retry: true,
                    tunnel_up: true,
                };
            }
            // Switch cooldown (Android 30 s): a just-switched
            // session is not switched again immediately.
            {
                let conn = state.conn.lock().expect("conn lock");
                if conn
                    .last_switch_at
                    .is_some_and(|t| t.elapsed().as_secs() < SWITCH_COOLDOWN_SECS)
                {
                    return RecoveryOutcome::ConfigDead {
                        error: "connection failed: config not answering; switch cooldown"
                            .to_string(),
                        auto_retry: true,
                        tunnel_up: true,
                    };
                }
            }
            log_stage(
                "recovery: current config ping failed twice; switching to next ping rank"
                    .to_string(),
            );
            // Switch order: next stored-ping rank after the
            // current config, wrapping, duplicates skipped,
            // re-pinged in batches of 20. No stored ping in
            // the group -> initial whole-group test first,
            // exactly like Smart Connect.
            let ranked_group = if smart::needs_initial_full_test(&group) {
                log_stage(format!(
                    "recovery switch: no stored ping in group; initial full test of {} config(s)",
                    group.len()
                ));
                let outcomes =
                    ping_and_persist(state, &group, smart::budget_for(group.len()), true).await;
                if owner_cancelled(state, generation) {
                    return RecoveryOutcome::Cancelled;
                }
                smart::ping_ranked(&group, Some(&outcomes))
            } else {
                smart::ping_ranked(&group, None)
            };
            let switch_batches = smart::switch_batches(&ranked_group, profile_id);
            let mut attempts = 0usize;
            let mut last_error = String::new();
            let mut usage_finalized = false;
            for (index, batch) in switch_batches.iter().enumerate() {
                if attempts >= smart::MAX_ATTEMPTS {
                    break;
                }
                if owner_cancelled(state, generation) {
                    return RecoveryOutcome::Cancelled;
                }
                log_stage(format!(
                    "recovery switch: re-pinging next-rank batch {}/{} ({} config(s))",
                    index + 1,
                    switch_batches.len(),
                    batch.len()
                ));
                let outcomes =
                    ping_and_persist(state, batch, smart::budget_for(batch.len()), attempts == 0)
                        .await;
                if owner_cancelled(state, generation) {
                    return RecoveryOutcome::Cancelled;
                }
                // Responders in next-rank order (batch order),
                // not re-sorted: Switch means the next rank.
                let responders: Vec<(u32, String)> = batch
                    .iter()
                    .filter_map(|p| {
                        outcomes
                            .get(&p.id)
                            .and_then(|o| o.delay_ms())
                            .map(|ms| (ms, p.id.clone()))
                    })
                    .collect();
                if responders.is_empty() {
                    log_stage(format!(
                        "recovery switch: batch {} silent; moving to next 20",
                        index + 1
                    ));
                    continue;
                }
                for (ms, id) in responders {
                    if attempts >= smart::MAX_ATTEMPTS {
                        break;
                    }
                    if owner_cancelled(state, generation) {
                        return RecoveryOutcome::Cancelled;
                    }
                    if !usage_finalized {
                        {
                            let mut conn = state.conn.lock().expect("conn lock");
                            if conn.generation == generation {
                                conn.last_switch_at = Some(Instant::now());
                            }
                        }
                        // Close the dead session's usage with a
                        // final sample before the first dial
                        // replaces its core.
                        let final_counters = fetch_final_counters(state).await;
                        finalize_usage(state, final_counters);
                        usage_finalized = true;
                    }
                    attempts += 1;
                    log_stage(format!(
                        "recovery: switching to next-rank candidate {attempts} (ping {ms} ms)"
                    ));
                    match connect_owner_direct(state, generation, &id, false).await {
                        Ok(_) => match smart_health_probe(state, generation, attempts).await {
                            Ok(true) => {
                                let mut data = state.data.lock().expect("state lock");
                                data.selected.set(selected.family, Some(id.clone()));
                                let _ = state.persist(&data);
                                log_stage("recovery: switched config and connected".to_string());
                                return RecoveryOutcome::Connected;
                            }
                            Ok(false) => {
                                let final_counters = fetch_final_counters(state).await;
                                finalize_usage(state, final_counters);
                                force_stop_helper(
                                    state,
                                    "recovery candidate health failure",
                                    Some(generation),
                                )
                                .await;
                                last_error =
                                    "recovery candidate failed download health check".to_string();
                            }
                            Err(e) if e == "cancelled" => return RecoveryOutcome::Cancelled,
                            Err(e) => {
                                return RecoveryOutcome::ConfigDead {
                                    error: e,
                                    auto_retry: true,
                                    tunnel_up: false,
                                }
                            }
                        },
                        Err(e) if e == "cancelled" => return RecoveryOutcome::Cancelled,
                        Err(e) => {
                            log_stage(format!("recovery: candidate failed: {e}"));
                            last_error = e;
                        }
                    }
                }
            }
            if attempts == 0 {
                // No batch answered; tunnel still up on the
                // current config behind the red verdict.
                return RecoveryOutcome::ConfigDead {
                    error:
                        "connection failed: config not answering; ping test found no working config"
                            .to_string(),
                    auto_retry: true,
                    tunnel_up: true,
                };
            }
            RecoveryOutcome::ConfigDead {
                error: format!(
                    "connection failed: config not answering; switch candidates failed ({last_error})"
                ),
                auto_retry: true,
                tunnel_up: false,
            }
        }
        RecoveryAction::RescanAndReconnect => {
            log_stage(match trigger {
                RecoveryTrigger::NoDownload => format!(
                    "recovery: both-cards idle window ({:?}) — orange Scanning rescan",
                    profile.family
                ),
                RecoveryTrigger::NetworkChange => format!(
                    "network change: {:?} rescan from scratch (24h rule ignored)",
                    profile.family
                ),
            });
            // Close the dead session's usage first, then tear
            // it down: scanner probes must egress direct. The
            // shared scan flow owns the exact state order
            // (Scanning Endpoint[s] -> [Scanning SNI] ->
            // Connecting -> Connected on validation) and lands
            // red Failed only when nothing validates — it
            // never redials the dead original endpoint.
            let final_counters = fetch_final_counters(state).await;
            finalize_usage(state, final_counters);
            force_stop_helper(state, "recovery rescan teardown", Some(generation)).await;
            if owner_cancelled(state, generation) {
                return RecoveryOutcome::Cancelled;
            }
            match scan_and_connect(state, generation, profile_id, true).await {
                Ok(_) => RecoveryOutcome::Connected,
                Err(e) if e == "cancelled" => RecoveryOutcome::Cancelled,
                // Scan found nothing that validates: red
                // Failed, manual Retry scans again (Android
                // scanFailed has no auto-retry loop).
                Err(e) => RecoveryOutcome::ConfigDead {
                    error: e,
                    auto_retry: false,
                    tunnel_up: false,
                },
            }
        }
        RecoveryAction::KeepConnected | RecoveryAction::Fail => RecoveryOutcome::ConfigDead {
            error: "connection failed: config not answering".to_string(),
            auto_retry: true,
            tunnel_up: true,
        },
    }
}

/// Claim + spawn a health-verdict retry (countdown expiry
/// from the status poll, or the manual Retry button which
/// skips the countdown). Returns true when a retry claimed
/// the session. Manual WG/MASQUE Retry scans on demand
/// (scanner profile) or reconnects (generic), Android
/// `onHealthRetry`; the auto expiry only re-evaluates.
async fn start_health_retry(app: tauri::AppHandle, manual: bool) -> bool {
    #[derive(Clone, Copy)]
    enum Act {
        V2rayRecheck,
        WgReevaluate,
        WgScanNow,
        Reconnect,
    }
    let state = app.state::<AppState>();
    let claim = {
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.owner_active || conn.fail_reason.is_none() {
            return false;
        }
        if !manual {
            match conn.retry_at {
                Some(at) if at <= Instant::now() => {}
                _ => return false,
            }
        }
        let (Some(profile_id), Some(kind)) = (conn.profile_id.clone(), conn.retry_kind) else {
            return false;
        };
        let (family, scanner_profile, smart_on) = {
            let data = state.data.lock().expect("state lock");
            let profile = data.profiles.iter().find(|p| p.id == profile_id);
            (
                profile.map(|p| p.family),
                profile.is_some_and(scanner::is_scanner_profile),
                data.settings.smart_connect,
            )
        };
        conn.generation += 1;
        let generation = conn.generation;
        conn.owner_active = true;
        conn.cancel_requested = false;
        conn.connecting_since = Some(Instant::now());
        // Effective action: manual WG Retry scans/reconnects
        // now; everything else follows its retry kind.
        let act = match (kind, manual) {
            (RetryKind::V2rayRecheck, _) => Act::V2rayRecheck,
            (RetryKind::WgReevaluate, true) if scanner_profile => Act::WgScanNow,
            (RetryKind::WgReevaluate, true) => Act::Reconnect,
            (RetryKind::WgReevaluate, false) => Act::WgReevaluate,
            (RetryKind::Reconnect, _) => Act::Reconnect,
        };
        match act {
            Act::V2rayRecheck => {
                conn.smart_testing = true;
                state.smart_cancel.store(false, Ordering::SeqCst);
                set_conn_state(
                    &mut conn,
                    ConnState::Checking,
                    "checking: retry countdown expired / Retry tapped",
                );
            }
            Act::WgScanNow => {
                conn.smart_testing = false;
                record_recovery_scan(&mut conn, &profile_id);
                set_scanning(
                    &mut conn,
                    scan_label(family.unwrap_or(Family::WireGuard), false),
                    "scanning: manual Retry rescan",
                );
            }
            Act::Reconnect => {
                conn.smart_testing = family == Some(Family::V2ray) && smart_on;
                if conn.smart_testing {
                    state.smart_cancel.store(false, Ordering::SeqCst);
                }
                set_conn_state(
                    &mut conn,
                    ConnState::Connecting,
                    "connecting: health retry reconnect",
                );
            }
            Act::WgReevaluate => {
                conn.smart_testing = false;
                // State stays Failed/Checking during the brief
                // re-evaluation; the verdict is re-recorded by
                // the owner if it still holds.
                conn.fail_reason = None;
                conn.retry_at = None;
                conn.retry_kind = None;
            }
        }
        (generation, profile_id, act)
    };
    let (generation, profile_id, act) = claim;
    log_stage(format!(
        "health retry claimed gen {generation} (manual {manual})"
    ));
    match act {
        Act::V2rayRecheck => {
            tauri::async_runtime::spawn(async move {
                recovery_owner(
                    app,
                    generation,
                    profile_id,
                    RecoveryAction::PingAndMaybeSwitch,
                    RecoveryTrigger::NoDownload,
                )
                .await;
            });
        }
        Act::WgScanNow => {
            tauri::async_runtime::spawn(async move {
                recovery_owner(
                    app,
                    generation,
                    profile_id,
                    RecoveryAction::RescanAndReconnect,
                    RecoveryTrigger::NoDownload,
                )
                .await;
            });
        }
        Act::WgReevaluate => {
            tauri::async_runtime::spawn(async move {
                wg_reevaluate_owner(app, generation, profile_id).await;
            });
        }
        Act::Reconnect => {
            tauri::async_runtime::spawn(async move {
                reconnect_retry_owner(app, generation, profile_id).await;
            });
        }
    }
    true
}

/// WG/MASQUE countdown expiry: traffic movement proves the
/// tunnel alive (never rescan a working config); no internet
/// waits yellow; AUTO-SCAN + scanner + budget scans orange;
/// otherwise the red config verdict re-arms its countdown.
async fn wg_reevaluate_owner(app: tauri::AppHandle, generation: u64, profile_id: String) {
    let state = app.state::<AppState>();
    record_live_sample(&state, generation, None).await;
    if owner_cancelled(&state, generation) {
        force_stop_helper(&state, "health retry cancel", Some(generation)).await;
        finish_owner(
            &state,
            generation,
            ConnState::Disconnected,
            "health retry cancelled; blue, never red",
            None,
        );
        return;
    }
    let (moved, family, scanner_profile, auto_scan, ages) = {
        let conn = state.conn.lock().expect("conn lock");
        let data = state.data.lock().expect("state lock");
        let profile = data.profiles.iter().find(|p| p.id == profile_id);
        (
            conn.download_bytes
                .saturating_add(conn.upload_bytes)
                .saturating_sub(conn.retry_bytes),
            profile.map(|p| p.family),
            profile.is_some_and(scanner::is_scanner_profile),
            data.settings.auto_scan,
            recovery_scan_ages(&conn, &profile_id),
        )
    };
    if moved >= 1024 {
        log_stage(format!(
            "health retry: traffic moved {moved} B; tunnel alive, Connected"
        ));
        {
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                conn.health = family.map(|f| HealthTracker::for_family(0, f));
            }
        }
        finish_owner(
            &state,
            generation,
            ConnState::Connected,
            "health retry: traffic moving again",
            None,
        );
        return;
    }
    // Health pulse before any rescan/Failed verdict: an
    // idle-but-healthy tunnel goes back to Connected here,
    // whatever AUTO-SCAN says. Only a real pulse failure (or
    // an inconclusive pulse with the verdict already landed)
    // continues below.
    if tunnel_pulse().await == PulseOutcome::Alive {
        log_stage("health retry: pulse OK; tunnel alive, Connected".to_string());
        {
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                conn.health = family.map(|f| HealthTracker::for_family(0, f));
                conn.pulse_generation = generation;
                conn.last_pulse_at = Some(Instant::now());
                conn.pulse_failed = false;
            }
        }
        finish_owner(
            &state,
            generation,
            ConnState::Connected,
            "health retry: pulse proved tunnel alive",
            None,
        );
        return;
    }
    if !has_underlying_internet().await {
        finish_owner(
            &state,
            generation,
            ConnState::Checking,
            "checking: no internet, waiting for network",
            None,
        );
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation == generation && conn.state == ConnState::Checking {
            set_fail_verdict(
                &mut conn,
                FailReason::NoInternet,
                Some(RETRY_COUNTDOWN_SECS),
                RetryKind::WgReevaluate,
                true,
            );
        }
        return;
    }
    if auto_scan && scanner_profile && recovery_scan_allowed(&ages) {
        {
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation != generation {
                return;
            }
            record_recovery_scan(&mut conn, &profile_id);
            set_scanning(
                &mut conn,
                scan_label(family.unwrap_or(Family::WireGuard), false),
                "scanning: retry rescan",
            );
        }
        recovery_owner(
            app,
            generation,
            profile_id,
            RecoveryAction::RescanAndReconnect,
            RecoveryTrigger::NoDownload,
        )
        .await;
        return;
    }
    let retry_in = if auto_scan && scanner_profile {
        recovery_scan_retry_in_secs(&ages).max(1)
    } else {
        RETRY_COUNTDOWN_SECS
    };
    finish_owner(
        &state,
        generation,
        ConnState::Failed,
        "connection failed: config not answering",
        Some("connection failed: config not answering".to_string()),
    );
    let mut conn = state.conn.lock().expect("conn lock");
    if conn.generation == generation && conn.state == ConnState::Failed {
        set_fail_verdict(
            &mut conn,
            FailReason::ConfigDead,
            Some(retry_in),
            RetryKind::WgReevaluate,
            true,
        );
    }
}

/// Tunnel-down health retry: dial again through the normal
/// connect paths (Smart / AUTO-SCAN gating inside).
async fn reconnect_retry_owner(app: tauri::AppHandle, generation: u64, profile_id: String) {
    let state = app.state::<AppState>();
    let (family, smart_on) = {
        let data = state.data.lock().expect("state lock");
        (
            data.profiles
                .iter()
                .find(|p| p.id == profile_id)
                .map(|p| p.family),
            data.settings.smart_connect,
        )
    };
    if !has_underlying_internet().await {
        // Never dial/switch while the network is gone. The
        // tunnel is down here, so no live session clock/cards.
        {
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                conn.started_at = None;
            }
        }
        finish_owner(
            &state,
            generation,
            ConnState::Checking,
            "checking: no internet, waiting for network",
            None,
        );
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation == generation && conn.state == ConnState::Checking {
            set_fail_verdict(
                &mut conn,
                FailReason::NoInternet,
                Some(RETRY_COUNTDOWN_SECS),
                RetryKind::Reconnect,
                false,
            );
        }
        return;
    }
    let result = if family == Some(Family::V2ray) && smart_on {
        smart_owner(&state, generation, &profile_id).await
    } else {
        connect_owner(&state, generation, &profile_id).await
    };
    match result {
        Ok(_) => finish_owner(
            &state,
            generation,
            ConnState::Connected,
            "health retry reconnected",
            None,
        ),
        Err(e) if e == "cancelled" => finish_owner(
            &state,
            generation,
            ConnState::Disconnected,
            "health retry cancelled; blue, never red",
            None,
        ),
        Err(e) => {
            finish_owner(
                &state,
                generation,
                ConnState::Failed,
                "connection failed: config not answering",
                Some(e),
            );
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation && conn.state == ConnState::Failed {
                set_fail_verdict(
                    &mut conn,
                    FailReason::ConfigDead,
                    Some(RETRY_COUNTDOWN_SECS),
                    RetryKind::Reconnect,
                    false,
                );
            }
        }
    }
}

/// Manual Retry button (Android `onHealthRetry`): act now,
/// skip the countdown. No-op without a health verdict.
#[tauri::command]
async fn retry_connection(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnStatus, String> {
    start_health_retry(app, true).await;
    let conn = state.conn.lock().expect("conn lock");
    Ok(ConnStatus::from(&*conn))
}

/// Polled by the UI while Connected: traffic counters + the
/// download-health rule. Also performs the one-time reopen sync
/// against the helper so stale Connected is never shown.
/// Every await is generation-guarded: a poll that was in
/// flight across a disconnect/reconnect applies nothing.
#[tauri::command]
async fn connection_status(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnStatus, String> {
    let (generation, conn_state, proxy_mode, needs_sync, owner_active) = {
        let conn = state.conn.lock().expect("conn lock");
        (
            conn.generation,
            conn.state,
            conn.proxy_mode,
            !conn.synced_with_helper,
            conn.owner_active,
        )
    };

    if needs_sync && conn_state == ConnState::Disconnected && !owner_active {
        if let Ok(response) =
            helper_call_async_timeout(Command::Status, Duration::from_secs(30)).await
        {
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation != generation {
                return Ok(ConnStatus::from(&*conn));
            }
            conn.synced_with_helper = true;
            conn.kill_switch_engaged = response.kill_switch_engaged;
            conn.kill_switch_pending = response.kill_switch_pending;
            conn.system_proxy_applied = response.system_proxy_applied;
            let synced = match response.state {
                Some(TunnelState::Up) => ConnState::Connected,
                Some(TunnelState::Failed) => ConnState::Failed,
                Some(TunnelState::Paused) => ConnState::Paused,
                _ => ConnState::Disconnected,
            };
            if synced == ConnState::Connected {
                conn.started_at = Some(Instant::now());
                let pid = conn.profile_id.clone();
                drop(conn);
                let tracker = health_for_profile(&state, pid.as_deref());
                let mut conn = state.conn.lock().expect("conn lock");
                conn.health = Some(tracker);
                set_conn_state(&mut conn, synced, "reopen sync with helper");
                return Ok(ConnStatus::from(&*conn));
            }
            set_conn_state(&mut conn, synced, "reopen sync with helper");
            return Ok(ConnStatus::from(&*conn));
        }
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation == generation {
            conn.synced_with_helper = true;
        }
        return Ok(ConnStatus::from(&*conn));
    }

    // Health-verdict countdown expiry: claim the retry
    // re-check (Android watchdog tick). Manual Retry uses the
    // same path via `retry_connection`.
    if matches!(conn_state, ConnState::Checking | ConnState::Failed)
        && !owner_active
        && start_health_retry(app.clone(), false).await
    {
        let conn = state.conn.lock().expect("conn lock");
        return Ok(ConnStatus::from(&*conn));
    }
    if conn_state == ConnState::Checking
        || (conn_state == ConnState::Failed
            && state.conn.lock().map(|c| c.fail_tunnel_up).unwrap_or(false))
    {
        // Tunnel still up behind Checking / a red health
        // verdict: keep cards/usage live. Real download
        // movement clears the verdict back to Connected
        // (never switch/rescan a working config).
        record_live_sample(&state, generation, None).await;
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation == generation
            && !conn.owner_active
            && conn.fail_reason.is_some()
            && conn
                .download_bytes
                .saturating_add(conn.upload_bytes)
                .saturating_sub(conn.retry_bytes)
                >= 10 * 1024
        {
            let family = {
                let data = state.data.lock().expect("state lock");
                conn.profile_id
                    .as_ref()
                    .and_then(|id| data.profiles.iter().find(|p| &p.id == id).map(|p| p.family))
            };
            conn.health = family.map(|f| HealthTracker::for_family(0, f));
            conn.last_error = None;
            set_conn_state(
                &mut conn,
                ConnState::Connected,
                "health verdict cleared: traffic moving again",
            );
        }
        return Ok(ConnStatus::from(&*conn));
    }
    if conn_state != ConnState::Connected {
        let conn = state.conn.lock().expect("conn lock");
        return Ok(ConnStatus::from(&*conn));
    }
    // Health-rule exemptions (Android): proxy mode (except
    // MASQUE, which is always a tunnel) and per-process Only
    // mode have no own-traffic download to judge by.
    let (live_family, per_process_only, custom_routing) = {
        let conn = state.conn.lock().expect("conn lock");
        let data = state.data.lock().expect("state lock");
        let family = conn
            .profile_id
            .as_ref()
            .and_then(|id| data.profiles.iter().find(|p| &p.id == id).map(|p| p.family));
        (
            family,
            data.settings.per_process_mode == cyber6_core::models::PerProcessMode::Only,
            !data.settings.routing_rules.is_empty(),
        )
    };
    // Custom routing can divert/block the pulse endpoints
    // inside sing-box, so a WG pulse there would not prove
    // tunnel health (Android validation exemption). MASQUE
    // has no routing layer; its pulse stays valid.
    if per_process_only
        || (proxy_mode && live_family != Some(Family::Masque))
        || (custom_routing && live_family == Some(Family::WireGuard))
    {
        record_live_sample(&state, generation, None).await;
        let conn = state.conn.lock().expect("conn lock");
        return Ok(ConnStatus::from(&*conn));
    }

    match helper_call_async(Command::TrafficCounters).await {
        Ok(response) if response.ok => {
            if response.state != Some(TunnelState::Up) {
                // Helper is authoritative: tunnel is really
                // down. Its poll already tore the session down
                // (kill-switch grace may be pending — do not
                // stop, that would release it).
                log_stage(format!(
                    "connection failed: helper reports tunnel state {:?}",
                    response.state
                ));
                let transitioned = {
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation == generation && conn.state == ConnState::Connected {
                        conn.generation += 1;
                        conn.health = None;
                        conn.last_error = Some(format!(
                            "tunnel dropped (helper state {:?})",
                            response.state
                        ));
                        set_conn_state(
                            &mut conn,
                            ConnState::Failed,
                            "helper reports tunnel down; connectable",
                        );
                        true
                    } else {
                        false
                    }
                };
                if transitioned {
                    // Close the usage session now; leaving it
                    // open folded its totals into whatever
                    // session connected next.
                    finalize_usage(&state, None);
                }
                let conn = state.conn.lock().expect("conn lock");
                return Ok(ConnStatus::from(&*conn));
            }
            // TUN adapter counters drive ONLY the health rule
            // here; cards/usage record from the session's own
            // source (core stats / MASQUE TUN) in
            // record_live_sample. Generation is checked before
            // anything is recorded.
            let counters = response.counters.unwrap_or_default();
            let healthy = {
                let mut conn = state.conn.lock().expect("conn lock");
                if conn.generation != generation || conn.state != ConnState::Connected {
                    return Ok(ConnStatus::from(&*conn));
                }
                conn.status_errors = 0;
                let elapsed = conn.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                match conn.health.as_mut() {
                    // V2Ray judges download only; WG/MASQUE
                    // judge both cards (tracker mode by family).
                    Some(health) => {
                        health.sample_both(elapsed, counters.download_bytes, counters.upload_bytes)
                    }
                    None => true,
                }
            };
            record_live_sample(
                &state,
                generation,
                Some((counters.download_bytes, counters.upload_bytes)),
            )
            .await;
            // WG/MASQUE health pulse: idle silence is never a
            // verdict. Periodic pulses while idle keep a
            // healthy config Connected indefinitely; when the
            // idle window expires the pulse runs first and
            // only its confirmed failure reaches the
            // rescan/Failed verdict below.
            if matches!(live_family, Some(Family::WireGuard | Family::Masque)) {
                let tun_bytes = counters
                    .download_bytes
                    .saturating_add(counters.upload_bytes);
                let (pulse_failed, secs_since_pulse, moved_since_pulse) = {
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation == generation && healthy {
                        // Traffic/health is fine: a stale pulse
                        // failure must not verdict a live tunnel.
                        conn.pulse_failed = false;
                    }
                    let same_gen = conn.pulse_generation == generation;
                    let secs = if same_gen {
                        conn.last_pulse_at.map(|t| t.elapsed().as_secs())
                    } else {
                        conn.started_at.map(|t| t.elapsed().as_secs())
                    };
                    let moved = if same_gen && conn.last_pulse_at.is_some() {
                        tun_bytes.saturating_sub(conn.pulse_bytes)
                    } else {
                        conn.download_bytes.saturating_add(conn.upload_bytes)
                    };
                    (same_gen && conn.pulse_failed, secs, moved)
                };
                if healthy {
                    if pulse_due(secs_since_pulse, moved_since_pulse, false) {
                        spawn_health_pulse(app.clone(), generation, tun_bytes);
                    } else if secs_since_pulse
                        .is_some_and(|secs| secs >= cyber6_core::health::PULSE_INTERVAL_SECS)
                    {
                        // Real traffic moved: re-baseline so the
                        // next idle stretch pulses on schedule.
                        let mut conn = state.conn.lock().expect("conn lock");
                        if conn.generation == generation && !conn.pulse_in_flight {
                            conn.pulse_generation = generation;
                            conn.last_pulse_at = Some(Instant::now());
                            conn.pulse_bytes = tun_bytes;
                        }
                    }
                } else if !pulse_failed {
                    if pulse_due(secs_since_pulse, moved_since_pulse, true) {
                        spawn_health_pulse(app.clone(), generation, tun_bytes);
                    }
                    // Stay Connected while the pulse decides.
                    let conn = state.conn.lock().expect("conn lock");
                    return Ok(ConnStatus::from(&*conn));
                } else {
                    // Confirmed pulse failure: consume the flag
                    // and land the verdict below.
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation == generation {
                        conn.pulse_failed = false;
                    }
                }
            }
            if !healthy {
                // Android v3.0.9 verdict order, no geo-probe
                // shortcut and no red flash:
                // - V2Ray: yellow Checking immediately, ping
                //   verdict decides (healthy stays Connected
                //   same config; failed ping -> Failed, Smart
                //   switch only when SMART on).
                // - WG/MASQUE: orange Scanning immediately
                //   (AUTO-SCAN on, scanner profile), rescan
                //   verdict decides; AUTO-SCAN off / generic
                //   WG lands Failed on the same config.
                let (family, profile_id, scanner_profile, settings) = {
                    let conn = state.conn.lock().expect("conn lock");
                    let data = state.data.lock().expect("state lock");
                    let profile = conn
                        .profile_id
                        .as_ref()
                        .and_then(|id| data.profiles.iter().find(|p| &p.id == id));
                    (
                        profile.map(|p| p.family),
                        conn.profile_id.clone(),
                        profile.is_some_and(scanner::is_scanner_profile),
                        data.settings.clone(),
                    )
                };
                let ages = profile_id
                    .as_deref()
                    .map(|id| {
                        let conn = state.conn.lock().expect("conn lock");
                        recovery_scan_ages(&conn, id)
                    })
                    .unwrap_or_default();
                let (action, fail_retry_in) = match family {
                    Some(Family::V2ray) => {
                        (RecoveryAction::PingAndMaybeSwitch, RETRY_COUNTDOWN_SECS)
                    }
                    Some(family @ (Family::WireGuard | Family::Masque))
                        if settings.auto_scan && scanner_profile =>
                    {
                        let count_in_window =
                            ages.iter().filter(|age| **age < 30 * 60).count() as u32;
                        (
                            recovery_action(
                                family,
                                false,
                                true,
                                count_in_window,
                                ages.iter().min().copied(),
                            ),
                            recovery_scan_retry_in_secs(&ages).max(1),
                        )
                    }
                    // AUTO-SCAN off / generic WG: honest red
                    // verdict on the same config + countdown.
                    _ => (RecoveryAction::Fail, RETRY_COUNTDOWN_SECS),
                };
                if action == RecoveryAction::Fail || profile_id.is_none() {
                    log_stage(
                        "connection failed: config not answering; staying on same config (AUTO-SCAN off, generic WireGuard, or rescan budget/cooldown)"
                            .to_string(),
                    );
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation != generation || conn.state != ConnState::Connected {
                        return Ok(ConnStatus::from(&*conn));
                    }
                    conn.generation += 1;
                    conn.health = None;
                    conn.last_error = Some(
                        "connection failed: config not answering; no rescan available".to_string(),
                    );
                    set_conn_state(
                        &mut conn,
                        ConnState::Failed,
                        "health rule failed; tunnel stays up",
                    );
                    // Android keeps the tunnel up behind the
                    // red verdict; Retry scans/reconnects on
                    // demand, countdown re-evaluates.
                    set_fail_verdict(
                        &mut conn,
                        FailReason::ConfigDead,
                        Some(fail_retry_in),
                        RetryKind::WgReevaluate,
                        true,
                    );
                    return Ok(ConnStatus::from(&*conn));
                }
                // No underlying internet: yellow Checking +
                // named reason + countdown, never switch/scan
                // (Android) — checked before any orange/red.
                if !has_underlying_internet().await {
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation != generation || conn.state != ConnState::Connected {
                        return Ok(ConnStatus::from(&*conn));
                    }
                    conn.generation += 1;
                    set_conn_state(
                        &mut conn,
                        ConnState::Checking,
                        "checking: no internet, waiting for network",
                    );
                    set_fail_verdict(
                        &mut conn,
                        FailReason::NoInternet,
                        Some(RETRY_COUNTDOWN_SECS),
                        if family == Some(Family::V2ray) {
                            RetryKind::V2rayRecheck
                        } else {
                            RetryKind::WgReevaluate
                        },
                        true,
                    );
                    return Ok(ConnStatus::from(&*conn));
                }
                let profile_id = profile_id.expect("checked above");
                let recovery_gen = {
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation != generation || conn.state != ConnState::Connected {
                        return Ok(ConnStatus::from(&*conn));
                    }
                    conn.generation += 1;
                    if action == RecoveryAction::RescanAndReconnect {
                        record_recovery_scan(&mut conn, &profile_id);
                    }
                    conn.owner_active = true;
                    conn.smart_testing = action == RecoveryAction::PingAndMaybeSwitch;
                    conn.cancel_requested = false;
                    conn.connecting_since = Some(Instant::now());
                    // Yellow Checking (V2Ray ping verdict) or
                    // orange Scanning (WG/MASQUE rescan) from
                    // the first poll — never Connecting, never
                    // a red flash before the verdict.
                    match action {
                        RecoveryAction::PingAndMaybeSwitch => set_conn_state(
                            &mut conn,
                            ConnState::Checking,
                            "checking: no real download 15s, ping verdict pending",
                        ),
                        _ => set_scanning(
                            &mut conn,
                            scan_label(family.unwrap_or(Family::WireGuard), false),
                            "scanning: both cards idle, rescan verdict pending",
                        ),
                    }
                    conn.generation
                };
                log_stage(format!(
                    "recovery: claimed gen {recovery_gen} action {action:?}"
                ));
                let app_for_recovery = app.clone();
                tauri::async_runtime::spawn(async move {
                    recovery_owner(
                        app_for_recovery,
                        recovery_gen,
                        profile_id,
                        action,
                        RecoveryTrigger::NoDownload,
                    )
                    .await;
                });
                let conn = state.conn.lock().expect("conn lock");
                return Ok(ConnStatus::from(&*conn));
            }
            let conn = state.conn.lock().expect("conn lock");
            Ok(ConnStatus::from(&*conn))
        }
        other => {
            // Transient poll failure (pipe hiccup, counter read
            // error): do not flash red Failed on one sample, and
            // do not leave the tunnel running behind a Failed UI
            // either — after 3 consecutive failures, fail honestly
            // and force-stop the tunnel.
            let detail = match &other {
                Ok(response) => response
                    .error
                    .clone()
                    .unwrap_or_else(|| "helper counter read failed".into()),
                Err(e) => e.clone(),
            };
            let errors = {
                let mut conn = state.conn.lock().expect("conn lock");
                if conn.generation != generation || conn.state != ConnState::Connected {
                    return Ok(ConnStatus::from(&*conn));
                }
                conn.status_errors += 1;
                conn.status_errors
            };
            if errors < 3 {
                log_stage(format!(
                    "status poll transient failure {errors}/3 (staying Connected): {detail}"
                ));
                let conn = state.conn.lock().expect("conn lock");
                return Ok(ConnStatus::from(&*conn));
            }
            log_stage(format!(
                "connection failed at status stage after 3 poll failures: {detail}"
            ));
            let fail_gen = {
                let mut conn = state.conn.lock().expect("conn lock");
                if conn.generation != generation || conn.state != ConnState::Connected {
                    return Ok(ConnStatus::from(&*conn));
                }
                conn.generation += 1;
                conn.health = None;
                conn.status_errors = 0;
                conn.last_error = Some(format!("connection failed: {detail}"));
                set_conn_state(
                    &mut conn,
                    ConnState::Failed,
                    "status poll failed; connectable",
                );
                conn.generation
            };
            finalize_usage(&state, None);
            let stopped = force_stop_helper(&state, "status failure", Some(fail_gen)).await;
            let mut conn = state.conn.lock().expect("conn lock");
            if !stopped && conn.generation == fail_gen {
                conn.synced_with_helper = false;
            }
            Ok(ConnStatus::from(&*conn))
        }
    }
}

// ---------------------------------------------------------------------
// Network info for the home info card (Android GeoIp / DirectInfo /
// ExitInfo + NETWORK column). Disconnected/connecting/failed shows
// the DIRECT network; connected/paused shows the tunnel EXIT. The
// transport is what makes the answer honest: an Xray session (or
// proxy mode) is queried through the live core's SOCKS inbound,
// sing-box/usque TUN sessions route the plain fetch through the TUN.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkInfo {
    country: Option<String>,
    country_code: Option<String>,
    ip: Option<String>,
    /// IP cleanliness score 0..=100 for `ip` (direct when
    /// disconnected, exit when connected; Android "IP Point:
    /// N"). `None` while the check is still running (UI
    /// shows `…`) or after it failed (UI shows `—`); never a
    /// fabricated score.
    ip_point: Option<i64>,
    operator: Option<String>,
    /// Physical network mode: "Wi-Fi" / "Ethernet" / "Mobile" /
    /// "Offline", or null when it cannot be determined honestly
    /// (non-Windows, enumeration failure, unknown adapter type).
    mode: Option<String>,
}

/// Default SOCKS inbound port; the live session may use a
/// free-port fallback, so callers pass the session's real port.
/// Android GeoIp per-endpoint timeout.
const GEO_TIMEOUT: Duration = Duration::from_secs(4);
/// Android DirectInfo freshness window.
const DIRECT_FRESH: Duration = Duration::from_secs(300);
/// Failed lookups retry soon (Android DirectInfo 30 s; the exit
/// lookup right after connect can race tunnel warm-up, so 10 s).
const DIRECT_RETRY: Duration = Duration::from_secs(30);
const EXIT_RETRY: Duration = Duration::from_secs(10);
/// An exit success is revalidated after this long instead of
/// being cached for the whole session (v0.2.6 MASQUE fix): the
/// first fetch after Connected can race route installation and
/// egress DIRECT, and session-long caching then pinned the
/// direct country on the COUNTRY card forever — the frontend's
/// 2.5 s / 7.5 s retries only ever read the cached wrong answer.
/// The frontend now also retries at 15/30/60 s, so a revalidated
/// answer replaces a raced one live.
const EXIT_FRESH: Duration = Duration::from_secs(20);

struct NetworkInfoCacheEntry {
    /// "direct" or "exit:<profile id>:<socks|plain>".
    key: String,
    /// `None` = every endpoint failed (honest nulls, short TTL).
    geo: Option<cyber6_core::geo::GeoInfo>,
    fetched_at: Instant,
    /// IP Point for `ip_point_ip` (the geo IP it was scored
    /// for); a different IP invalidates it.
    ip_point: Option<i64>,
    ip_point_ip: Option<String>,
    ip_point_in_flight: bool,
    ip_point_failed_at: Option<Instant>,
}

struct NetworkInfoCache {
    entry: Option<NetworkInfoCacheEntry>,
    /// Last known DIRECT public IP (from a disconnected lookup).
    /// An "exit" answer carrying this exact IP did not egress via
    /// the tunnel — it raced route installation or leaked direct
    /// (the MASQUE COUNTRY bug) — so it is rejected and retried
    /// instead of being shown/cached as the exit country.
    direct_ip: Option<String>,
    /// Last known DIRECT operator/ISP. The NETWORK column always
    /// describes the physical link (Android), so this persists
    /// across connect and is shown under Wi-Fi/Ethernet while the
    /// COUNTRY column shows the tunnel exit. v0.2.7 read the
    /// operator from the EXIT lookup instead, so MASQUE (whose
    /// exit answer often carries no operator) showed none.
    direct_operator: Option<String>,
}

/// Single-entry cache: a state/profile change changes the key, so
/// the stale entry is naturally ignored and overwritten. The lock is
/// never held across the network fetch.
static NETWORK_INFO_CACHE: std::sync::OnceLock<Mutex<NetworkInfoCache>> =
    std::sync::OnceLock::new();

fn network_info_cache() -> &'static Mutex<NetworkInfoCache> {
    NETWORK_INFO_CACHE.get_or_init(|| {
        Mutex::new(NetworkInfoCache {
            entry: None,
            direct_ip: None,
            direct_operator: None,
        })
    })
}

/// Try each geolocation endpoint through the chosen transport.
/// Blocking; call from spawn_blocking. `via_socks` routes through
/// the live core; otherwise proxying is explicitly disabled so an
/// environment proxy cannot fake the answer. For a TUN exit lookup
/// the socket is bound to the tunnel adapter (`interface`) so it
/// cannot egress direct; if every bound attempt fails the caller
/// retries unbound. Every attempt is logged (endpoint host +
/// outcome) so a copied LOG shows exactly why COUNTRY is blank.
fn fetch_geo(
    via_socks: bool,
    socks_port: u16,
    exit: bool,
    interface: Option<String>,
) -> Option<cyber6_core::geo::GeoInfo> {
    fetch_geo_logged(via_socks, socks_port, exit, interface, true)
}

fn fetch_geo_logged(
    via_socks: bool,
    socks_port: u16,
    exit: bool,
    interface: Option<String>,
    log: bool,
) -> Option<cyber6_core::geo::GeoInfo> {
    let proxy = if via_socks {
        format!("socks5h://127.0.0.1:{socks_port}")
    } else {
        String::new()
    };
    let urls: &[&str] = if exit {
        &cyber6_core::geo::EXIT_LOOKUP_URLS
    } else {
        &cyber6_core::geo::LOOKUP_URLS
    };
    for url in urls {
        let host = url.split('/').nth(2).unwrap_or(url);
        let req = net::HttpRequest {
            method: "GET".to_string(),
            url: url.to_string(),
            headers: vec![("User-Agent".to_string(), "Cyber6-Windows".to_string())],
            body: None,
            timeout: GEO_TIMEOUT,
            proxy: Some(proxy.clone()),
            follow_redirects: true,
            ipv4_only: true,
            interface: interface.clone(),
        };
        match net::https(&req) {
            Ok((200, body)) => match cyber6_core::geo::parse_geo(&body) {
                // (bind target logged by caller per transport)
                Some(geo) => {
                    if log {
                        log_stage(format!(
                            "network info: {} lookup via {host} -> {}",
                            if exit { "exit" } else { "direct" },
                            geo.country_code.as_deref().unwrap_or("??")
                        ));
                    }
                    return Some(geo);
                }
                None => {
                    if log {
                        log_stage(format!(
                            "network info: {} lookup via {host} -> unusable payload",
                            if exit { "exit" } else { "direct" }
                        ))
                    }
                }
            },
            Ok((status, _)) => {
                if log {
                    log_stage(format!(
                        "network info: {} lookup via {host} -> HTTP {status}",
                        if exit { "exit" } else { "direct" }
                    ))
                }
            }
            Err(e) => {
                if log {
                    log_stage(format!(
                        "network info: {} lookup via {host} -> {e}",
                        if exit { "exit" } else { "direct" }
                    ))
                }
            }
        }
    }
    None
}

/// Adapter snapshot for the info card: physical mode label, the
/// physical adapter's IPv4 (bind target for a direct lookup while
/// connected) and the Cyber6/usque tunnel adapter's IPv4 (bind
/// target for the exit lookup).
#[derive(Default)]
struct AdapterInfo {
    mode: Option<String>,
    physical_ipv4: Option<String>,
    /// Physical adapter friendly name + default gateway, for
    /// the network/operator-change fingerprint (netwatch).
    /// Own TUN adapter never contributes to these.
    physical_name: Option<String>,
    physical_gateway: Option<String>,
    tunnel_ipv4: Option<String>,
    /// Friendly name of the chosen tunnel adapter (bind target
    /// by name when source-IP binding cannot egress).
    tunnel_name: Option<String>,
}

#[cfg(windows)]
fn adapter_info() -> AdapterInfo {
    use cyber6_core::geo::{is_tunnel_adapter, network_mode, AdapterCandidate};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    fn pwstr_to_string(ptr: *mut u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut units = Vec::new();
        for i in 0..512 {
            let unit = unsafe { *ptr.add(i) };
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        String::from_utf16_lossy(&units)
    }

    fn has_gateway(adapter: &IP_ADAPTER_ADDRESSES_LH) -> bool {
        let mut cur = adapter.FirstGatewayAddress;
        let mut guard = 0;
        while !cur.is_null() && guard < 16 {
            guard += 1;
            let gateway = unsafe { &*cur };
            let sockaddr = gateway.Address.lpSockaddr;
            if !sockaddr.is_null() {
                let family = unsafe { (*sockaddr).sa_family };
                if family == AF_INET || family == AF_INET6 {
                    return true;
                }
            }
            cur = gateway.Next;
        }
        false
    }

    fn first_gateway_ipv4(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<String> {
        let mut cur = adapter.FirstGatewayAddress;
        let mut guard = 0;
        while !cur.is_null() && guard < 16 {
            guard += 1;
            let gateway = unsafe { &*cur };
            let sockaddr = gateway.Address.lpSockaddr;
            if !sockaddr.is_null() && unsafe { (*sockaddr).sa_family } == AF_INET {
                let bytes = unsafe { std::slice::from_raw_parts(sockaddr as *const u8, 8) };
                let ip = std::net::Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
                if !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
            cur = gateway.Next;
        }
        None
    }

    fn first_ipv4(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<String> {
        let mut cur = adapter.FirstUnicastAddress;
        let mut guard = 0;
        while !cur.is_null() && guard < 32 {
            guard += 1;
            let unicast = unsafe { &*cur };
            let sockaddr = unicast.Address.lpSockaddr;
            if !sockaddr.is_null() && unsafe { (*sockaddr).sa_family } == AF_INET {
                // sockaddr_in: family(2) port(2) addr(4).
                let bytes = unsafe { std::slice::from_raw_parts(sockaddr as *const u8, 8) };
                let ip = std::net::Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
                if !ip.is_unspecified() && !ip.is_loopback() {
                    return Some(ip.to_string());
                }
            }
            cur = unicast.Next;
        }
        None
    }

    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const AF_UNSPEC: u32 = 0;
    let mut size: u32 = 15_000;
    for _ in 0..3 {
        let mut buf = vec![0u8; size as usize];
        let mut size_out = size;
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size_out,
            )
        };
        if ret == ERROR_BUFFER_OVERFLOW {
            size = size_out.max(size + 1);
            continue;
        }
        if ret != 0 {
            return AdapterInfo::default();
        }
        let mut candidates = Vec::new();
        let mut info = AdapterInfo::default();
        let mut physical_metric = u32::MAX;
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut guard = 0;
        while !cur.is_null() && guard < 256 {
            guard += 1;
            let adapter = unsafe { &*cur };
            let name = pwstr_to_string(adapter.FriendlyName);
            let desc = pwstr_to_string(adapter.Description);
            let tunnel = is_tunnel_adapter(&name, &desc);
            let up = adapter.OperStatus == IfOperStatusUp;
            candidates.push(AdapterCandidate {
                if_type: adapter.IfType,
                up,
                has_gateway: has_gateway(adapter),
                tunnel,
            });
            if up {
                if tunnel {
                    // Prefer OUR adapter (Cyber6 sing-box/hev,
                    // usque MASQUE) over any foreign/stale Wintun
                    // adapter: binding the exit lookup to the
                    // wrong tunnel was a MASQUE COUNTRY blanker.
                    let own =
                        name.eq_ignore_ascii_case("cyber6") || name.eq_ignore_ascii_case("usque");
                    let chosen_own = info.tunnel_name.as_deref().is_some_and(|n| {
                        n.eq_ignore_ascii_case("cyber6") || n.eq_ignore_ascii_case("usque")
                    });
                    if info.tunnel_name.is_none() || (own && !chosen_own) {
                        info.tunnel_name = Some(name.clone());
                        info.tunnel_ipv4 = first_ipv4(adapter);
                    } else if info.tunnel_ipv4.is_none() {
                        info.tunnel_ipv4 = first_ipv4(adapter);
                    }
                } else if has_gateway(adapter) && adapter.Ipv4Metric < physical_metric {
                    // The physical link carrying traffic: lowest
                    // IPv4 metric among non-tunnel gateway adapters.
                    physical_metric = adapter.Ipv4Metric;
                    info.physical_ipv4 = first_ipv4(adapter);
                    info.physical_name = Some(name.clone());
                    info.physical_gateway = first_gateway_ipv4(adapter);
                }
            }
            cur = adapter.Next;
        }
        info.mode = network_mode(&candidates).map(str::to_string);
        return info;
    }
    AdapterInfo::default()
}

#[cfg(not(windows))]
fn adapter_info() -> AdapterInfo {
    AdapterInfo::default()
}

/// Network/operator-change watcher (user rule, Android parity):
/// whenever the physical network or operator changes while
/// connected, WG/MASQUE re-scan from scratch ignoring the 24 h
/// rule and reconnect (AUTO-SCAN on), V2Ray re-checks Smart
/// (SMART on); toggles off = stay. Detection is debounced
/// (netwatch) over the PHYSICAL adapter only — own TUN never
/// contributes — plus the direct operator resolved bound to
/// the physical adapter every 60 s while connected. Every
/// trigger/decision is logged with old -> new fingerprint.
fn spawn_network_watcher(app: tauri::AppHandle) {
    use cyber6_core::netwatch::{
        network_change_action, NetworkChangeAction, NetworkFingerprint, NetworkWatch,
    };
    std::thread::spawn(move || {
        let mut watch = NetworkWatch::new(2);
        let mut operator: Option<String> = None;
        let mut last_operator_fetch: Option<Instant> = None;
        let mut last_physical: Option<NetworkFingerprint> = None;
        loop {
            std::thread::sleep(Duration::from_secs(3));
            let Some(state) = app.try_state::<AppState>() else {
                continue;
            };
            let adapters = adapter_info();
            let mut fp = NetworkFingerprint {
                mode: adapters.mode.clone(),
                adapter: adapters.physical_name.clone(),
                gateway: adapters.physical_gateway.clone(),
                local_ipv4: adapters.physical_ipv4.clone(),
                operator: operator.clone(),
            };
            if fp.gateway.is_none() && fp.mode.as_deref() != Some("Offline") {
                // No physical gateway resolved: treat as offline
                // only if mode says so; otherwise skip the sample
                // (enumeration hiccup must not fire a rescan).
                if fp.mode.is_some() {
                    continue;
                }
                fp.mode = Some("Offline".to_string());
            }
            let connected = {
                let conn = state.conn.lock().expect("conn lock");
                conn.state == ConnState::Connected && !conn.owner_active
            };
            // Operator refresh: bound to the physical adapter so
            // it measures the direct ISP even while tunneled.
            let physical_changed = last_physical
                .as_ref()
                .is_some_and(|prev| fp.differs_from(prev));
            let operator_due =
                last_operator_fetch.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
            if !fp.is_offline()
                && adapters.physical_ipv4.is_some()
                && (physical_changed || (connected && operator_due))
            {
                if let Some(geo) =
                    fetch_geo_logged(false, 0, false, adapters.physical_ipv4.clone(), false)
                {
                    if geo.operator.is_some() {
                        operator = geo.operator.clone();
                        fp.operator = operator.clone();
                        let mut cache = network_info_cache()
                            .lock()
                            .expect("network info cache lock");
                        cache.direct_operator = operator.clone();
                        if geo.ip.is_some() {
                            cache.direct_ip = geo.ip.clone();
                        }
                    }
                }
                last_operator_fetch = Some(Instant::now());
            }
            last_physical = Some(fp.clone());
            let Some((old, new)) = watch.sample(fp) else {
                continue;
            };
            // Confirmed, debounced change.
            let (family, profile_id, settings, cooldown_ok, scanner_profile) = {
                let conn = state.conn.lock().expect("conn lock");
                let data = state.data.lock().expect("state lock");
                let profile = conn
                    .profile_id
                    .as_ref()
                    .and_then(|id| data.profiles.iter().find(|p| &p.id == id));
                (
                    profile.map(|p| p.family),
                    conn.profile_id.clone(),
                    data.settings.clone(),
                    conn.last_network_change_at
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(30)),
                    profile.is_some_and(scanner::is_scanner_profile),
                )
            };
            let action = match family {
                Some(family) => network_change_action(
                    family,
                    settings.smart_connect,
                    settings.auto_scan,
                    connected,
                    &new,
                ),
                None => NetworkChangeAction::Stay,
            };
            log_stage(format!(
                "network change detected: {} -> {} (action {action:?})",
                old.describe(),
                new.describe()
            ));
            match action {
                NetworkChangeAction::WaitForNetwork => {
                    log_stage("network change: network gone; waiting for it to return".to_string());
                }
                NetworkChangeAction::Stay => {
                    if connected {
                        log_stage(
                            "network change: staying on same config (SMART/AUTO-SCAN off)"
                                .to_string(),
                        );
                    }
                }
                NetworkChangeAction::RescanAndReconnect | NetworkChangeAction::SmartRecheck => {
                    if action == NetworkChangeAction::RescanAndReconnect && !scanner_profile {
                        log_stage(
                            "network change: generic WireGuard has no scan ranges; staying"
                                .to_string(),
                        );
                        continue;
                    }
                    if !cooldown_ok {
                        log_stage(
                            "network change: recovery cooldown active; not rescanning again yet"
                                .to_string(),
                        );
                        continue;
                    }
                    let Some(profile_id) = profile_id else {
                        continue;
                    };
                    let recovery_action = match action {
                        NetworkChangeAction::RescanAndReconnect => {
                            RecoveryAction::RescanAndReconnect
                        }
                        _ => RecoveryAction::PingAndMaybeSwitch,
                    };
                    if recovery_action == RecoveryAction::RescanAndReconnect {
                        // Android v3.0.7: a network/operator
                        // change gets a 10 s grace — traffic
                        // moving meaningfully (>= 1 KB) on the
                        // new network proves the tunnel alive
                        // and it is never rescanned. Only a
                        // silent tunnel enters orange Scanning.
                        let (gen_at_change, bytes_at_change) = {
                            let mut conn = state.conn.lock().expect("conn lock");
                            if conn.state != ConnState::Connected || conn.owner_active {
                                continue;
                            }
                            conn.last_network_change_at = Some(Instant::now());
                            (
                                conn.generation,
                                conn.download_bytes.saturating_add(conn.upload_bytes),
                            )
                        };
                        log_stage(
                            "network change: WG/MASQUE 10s traffic grace before rescan".to_string(),
                        );
                        let app_for_recovery = app.clone();
                        tauri::async_runtime::spawn(async move {
                            for _ in 0..100 {
                                tokio_sleep_100ms().await;
                            }
                            let generation = {
                                let state = app_for_recovery.state::<AppState>();
                                let mut conn = state.conn.lock().expect("conn lock");
                                if conn.generation != gen_at_change
                                    || conn.state != ConnState::Connected
                                    || conn.owner_active
                                    || conn.profile_id.as_deref() != Some(profile_id.as_str())
                                {
                                    return;
                                }
                                let moved = conn
                                    .download_bytes
                                    .saturating_add(conn.upload_bytes)
                                    .saturating_sub(bytes_at_change);
                                if moved >= 1024 {
                                    log_stage(format!(
                                        "network change: traffic moved {moved} B on new                                          network; tunnel alive, no rescan"
                                    ));
                                    return;
                                }
                                conn.generation += 1;
                                record_recovery_scan(&mut conn, &profile_id);
                                conn.owner_active = true;
                                conn.smart_testing = false;
                                conn.cancel_requested = false;
                                conn.connecting_since = Some(Instant::now());
                                set_scanning(
                                    &mut conn,
                                    scan_label(family.unwrap_or(Family::WireGuard), false),
                                    "network/operator change rescan",
                                );
                                conn.generation
                            };
                            log_stage(format!(
                                "network change: claimed gen {generation} rescan                                  (24h auto-scan rule ignored)"
                            ));
                            recovery_owner(
                                app_for_recovery,
                                generation,
                                profile_id,
                                RecoveryAction::RescanAndReconnect,
                                RecoveryTrigger::NetworkChange,
                            )
                            .await;
                        });
                        continue;
                    }
                    // V2Ray Smart re-check: yellow Checking
                    // immediately, ping verdict decides.
                    let generation = {
                        let mut conn = state.conn.lock().expect("conn lock");
                        if conn.state != ConnState::Connected || conn.owner_active {
                            continue;
                        }
                        conn.generation += 1;
                        conn.last_network_change_at = Some(Instant::now());
                        conn.owner_active = true;
                        conn.smart_testing = true;
                        conn.cancel_requested = false;
                        conn.connecting_since = Some(Instant::now());
                        set_conn_state(
                            &mut conn,
                            ConnState::Checking,
                            "network/operator change: Smart re-check",
                        );
                        conn.generation
                    };
                    log_stage(format!(
                        "network change: claimed gen {generation} Smart re-check (Checking)"
                    ));
                    let app_for_recovery = app.clone();
                    tauri::async_runtime::spawn(async move {
                        recovery_owner(
                            app_for_recovery,
                            generation,
                            profile_id,
                            recovery_action,
                            RecoveryTrigger::NetworkChange,
                        )
                        .await;
                    });
                }
            }
        }
    });
}

/// Cached IP Point for `ip` under cache `key`, spawning the
/// background score fetch (proxycheck.io + ipapi.is, <= 3
/// attempts 2.5 s apart, Android `IpClean` retries) when
/// needed. Returns `None` while checking / after failure.
#[allow(clippy::too_many_arguments)]
fn ensure_ip_point(
    key: &str,
    ip: &str,
    via_socks: bool,
    socks_port: u16,
    exit: bool,
    tunnel_ipv4: Option<String>,
    tunnel_name: Option<String>,
    paused: bool,
) -> Option<i64> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    {
        let mut cache = network_info_cache()
            .lock()
            .expect("network info cache lock");
        let entry = cache.entry.as_mut()?;
        if entry.key != key {
            return None;
        }
        if entry.ip_point_ip.as_deref() == Some(ip) {
            if let Some(point) = entry.ip_point {
                return Some(point);
            }
            if entry.ip_point_in_flight {
                return None;
            }
            if let Some(failed_at) = entry.ip_point_failed_at {
                if failed_at.elapsed() < Duration::from_secs(60) {
                    return None;
                }
            }
        }
        if paused {
            return None;
        }
        entry.ip_point = None;
        entry.ip_point_ip = Some(ip.to_string());
        entry.ip_point_in_flight = true;
        entry.ip_point_failed_at = None;
    }
    let key = key.to_string();
    let ip = ip.to_string();
    std::thread::spawn(move || {
        let mut transports: Vec<Option<String>> = Vec::new();
        if exit && !via_socks {
            if let Some(ipv4) = &tunnel_ipv4 {
                transports.push(Some(ipv4.clone()));
            }
            if let Some(name) = &tunnel_name {
                if !transports
                    .iter()
                    .any(|t| t.as_deref() == Some(name.as_str()))
                {
                    transports.push(Some(name.clone()));
                }
            }
        }
        transports.push(None);
        let mut found: Option<i64> = None;
        for attempt in 0..3 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(2_500));
            }
            for transport in &transports {
                let result = cyber6_core::ipclean::query(&ip, |url| {
                    let req = net::HttpRequest {
                        method: "GET".to_string(),
                        url: url.to_string(),
                        headers: vec![("User-Agent".to_string(), "Cyber6-Windows".to_string())],
                        body: None,
                        timeout: Duration::from_secs(8),
                        proxy: Some(if via_socks {
                            format!("socks5h://127.0.0.1:{socks_port}")
                        } else {
                            String::new()
                        }),
                        follow_redirects: true,
                        ipv4_only: true,
                        interface: transport.clone(),
                    };
                    net::https(&req).ok()
                });
                if let Some(result) = result {
                    found = Some(result.score);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        log_stage(format!(
            "network info: IP Point {} for {} IP",
            found
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unavailable".to_string()),
            if exit { "exit" } else { "direct" }
        ));
        let mut cache = network_info_cache()
            .lock()
            .expect("network info cache lock");
        if let Some(entry) = cache.entry.as_mut() {
            if entry.key == key && entry.ip_point_ip.as_deref() == Some(ip.as_str()) {
                entry.ip_point = found;
                entry.ip_point_in_flight = false;
                entry.ip_point_failed_at = if found.is_none() {
                    Some(Instant::now())
                } else {
                    None
                };
            }
        }
    });
    None
}

/// Home info card data: `{ country, countryCode, ip, operator,
/// mode }`, every field nullable and honest — all-null geo fields
/// mean every endpoint failed, never a fabricated location.
/// Direct results cache 5 min, exit results cache per live profile
/// until the state/profile changes, failures retry after 10–30 s.
/// `mode` is read fresh on every call (the physical link can change
/// under a cached geo answer).
#[tauri::command]
async fn network_info(state: State<'_, AppState>) -> Result<NetworkInfo, String> {
    // Snapshot conn first, then look the profile up without nesting
    // the locks (other commands lock data before conn).
    let (conn_state, profile_id, proxy_mode, socks_port) = {
        let conn = state.conn.lock().expect("conn lock");
        (
            conn.state,
            conn.profile_id.clone(),
            conn.proxy_mode,
            conn.socks_port,
        )
    };
    let (key, via_socks, exit) = match conn_state {
        ConnState::Connected | ConnState::Checking | ConnState::Paused => {
            let engine = profile_id.as_ref().and_then(|id| {
                let data = state.data.lock().expect("state lock");
                data.profiles
                    .iter()
                    .find(|p| &p.id == id)
                    .map(|p| p.engine())
            });
            // Xray / proxy mode: query through the live SOCKS
            // inbound. sing-box/usque TUN: the plain fetch already
            // routes through the tunnel.
            let via_socks = proxy_mode || engine == Some(Engine::Xray);
            let profile = profile_id.as_deref().unwrap_or("unknown");
            (
                format!(
                    "exit:{profile}:{}:{socks_port}",
                    if via_socks { "socks" } else { "plain" }
                ),
                via_socks,
                true,
            )
        }
        _ => ("direct".to_string(), false, false),
    };

    // Paused: the tunnel is down, so a fresh fetch would measure
    // the DIRECT network and mislabel it as exit. Serve the last
    // exit answer for this profile (any age), else honest nulls.
    let paused = conn_state == ConnState::Paused;
    let cached = {
        let cache = network_info_cache()
            .lock()
            .expect("network info cache lock");
        cache.entry.as_ref().and_then(|entry| {
            if entry.key != key {
                return None;
            }
            if paused {
                return Some(entry.geo.clone());
            }
            let age = entry.fetched_at.elapsed();
            let fresh = match (&entry.geo, exit) {
                // Exit success: short revalidation window, never
                // session-long (see EXIT_FRESH).
                (Some(_), true) => age < EXIT_FRESH,
                (Some(_), false) => age < DIRECT_FRESH,
                (None, true) => age < EXIT_RETRY,
                (None, false) => age < DIRECT_RETRY,
            };
            fresh.then(|| entry.geo.clone())
        })
    };

    let adapters = tauri::async_runtime::spawn_blocking(adapter_info)
        .await
        .unwrap_or_default();
    let geo = match cached {
        Some(geo) => geo,
        None if paused => None,
        None => {
            // TUN exit (MASQUE/WireGuard), v0.2.9 third attempt:
            // try every egress binding in turn — tunnel source
            // IPv4, tunnel adapter NAME, then unbound (routes
            // alone) — because curl --interface <ip> only binds
            // the source address and Windows may still route the
            // socket out the physical adapter (or drop it), which
            // left MASQUE COUNTRY blank. A direct-egress answer
            // (same public IP as the direct network) is rejected
            // PER ATTEMPT and the next binding is tried, instead
            // of discarding the whole lookup. Every attempt and
            // its outcome is LOGged.
            let direct_ip = network_info_cache()
                .lock()
                .expect("network info cache lock")
                .direct_ip
                .clone();
            let mut transports: Vec<Option<String>> = Vec::new();
            if exit && !via_socks {
                log_stage(format!(
                    "network info: exit lookup transports: tunnel adapter {:?} ipv4 {:?}",
                    adapters.tunnel_name, adapters.tunnel_ipv4
                ));
                if let Some(ip) = &adapters.tunnel_ipv4 {
                    transports.push(Some(ip.clone()));
                }
                if let Some(name) = &adapters.tunnel_name {
                    if !transports
                        .iter()
                        .any(|t| t.as_deref() == Some(name.as_str()))
                    {
                        transports.push(Some(name.clone()));
                    }
                }
            }
            transports.push(None);
            let fetched = tauri::async_runtime::spawn_blocking(move || {
                for transport in &transports {
                    log_stage(format!(
                        "network info: {} lookup transport {}",
                        if exit { "exit" } else { "direct" },
                        transport.as_deref().unwrap_or("unbound")
                    ));
                    let got = fetch_geo(via_socks, socks_port, exit, transport.clone());
                    match got {
                        Some(geo)
                            if exit
                                && direct_ip.is_some()
                                && geo.ip.as_deref() == direct_ip.as_deref() =>
                        {
                            log_stage(
                                "network info: exit answer egressed direct \
                                 (same IP as direct network); trying next transport",
                            );
                            continue;
                        }
                        Some(geo) => return Some(geo),
                        None => continue,
                    }
                }
                None
            })
            .await
            .map_err(|e| format!("network info task failed: {e}"))?;
            if exit {
                if let Some(geo) = &fetched {
                    log_stage(format!(
                        "network info: exit country {}",
                        geo.country_code.as_deref().unwrap_or("??")
                    ));
                }
            }
            if fetched.is_none() {
                log_stage(format!(
                    "network info: all geolocation endpoints failed ({})",
                    if exit { "exit" } else { "direct" }
                ));
            }
            let mut cache = network_info_cache()
                .lock()
                .expect("network info cache lock");
            if !exit {
                if let Some(ip) = fetched.as_ref().and_then(|g| g.ip.clone()) {
                    cache.direct_ip = Some(ip);
                }
                if let Some(op) = fetched.as_ref().and_then(|g| g.operator.clone()) {
                    cache.direct_operator = Some(op);
                }
            }
            let (ip_point, ip_point_ip, ip_point_in_flight, ip_point_failed_at) = match &cache.entry
            {
                Some(old)
                    if old.key == key
                        && old.ip_point_ip.is_some()
                        && old.ip_point_ip == fetched.as_ref().and_then(|g| g.ip.clone()) =>
                {
                    (
                        old.ip_point,
                        old.ip_point_ip.clone(),
                        old.ip_point_in_flight,
                        old.ip_point_failed_at,
                    )
                }
                _ => (None, None, false, None),
            };
            cache.entry = Some(NetworkInfoCacheEntry {
                key: key.clone(),
                geo: fetched.clone(),
                fetched_at: Instant::now(),
                ip_point,
                ip_point_ip,
                ip_point_in_flight,
                ip_point_failed_at,
            });
            fetched
        }
    };

    // IP Point for the displayed IP (direct or exit), scored
    // in the background with Android's <=3 retries through
    // the same transport as the geo lookup; this call returns
    // the cached score or null (UI `…`/`—`) and never blocks
    // on the score endpoints. Paused serves only an already
    // computed score (a fresh fetch would measure direct).
    let ip_point = geo.as_ref().and_then(|g| g.ip.clone()).and_then(|ip| {
        ensure_ip_point(
            &key,
            &ip,
            via_socks,
            socks_port,
            exit,
            adapters.tunnel_ipv4.clone(),
            adapters.tunnel_name.clone(),
            paused,
        )
    });

    // Operator = physical ISP, always. While connected it comes
    // from the persisted direct answer; if the app opened already
    // connected (auto-connect) and none is known yet, measure the
    // direct network bound to the physical adapter.
    let mut operator = {
        let cache = network_info_cache()
            .lock()
            .expect("network info cache lock");
        cache.direct_operator.clone()
    };
    if operator.is_none() && !exit {
        operator = geo.as_ref().and_then(|g| g.operator.clone());
    }
    if operator.is_none() && exit && !paused {
        if let Some(physical) = adapters.physical_ipv4.clone() {
            let direct = tauri::async_runtime::spawn_blocking(move || {
                fetch_geo(false, 0, false, Some(physical))
            })
            .await
            .ok()
            .flatten();
            if let Some(direct) = direct {
                operator = direct.operator.clone();
                let mut cache = network_info_cache()
                    .lock()
                    .expect("network info cache lock");
                if cache.direct_ip.is_none() {
                    cache.direct_ip = direct.ip.clone();
                }
                if operator.is_some() {
                    cache.direct_operator = operator.clone();
                }
            }
        }
    }
    let mode = adapters.mode;
    Ok(match geo {
        Some(geo) => NetworkInfo {
            country: Some(geo.country),
            country_code: geo.country_code,
            ip: geo.ip,
            ip_point,
            operator,
            mode,
        },
        None => NetworkInfo {
            operator,
            mode,
            ..NetworkInfo::default()
        },
    })
}

// ---------------------------------------------------------------------
// Country per config row (user request v0.2.6: «country also in the
// config lists»). Resolution order, honest at every step:
//   1. country declared in the config name (flag emoji / country
//      name / [NL] — cyber6_core::geo::country_code_from_name);
//   2. persistent per-host cache (country-cache.json next to
//      data.json, 30-day TTL, 1-day negative TTL);
//   3. GeoIP lookup of the server address (hostname resolved
//      first), streamed back per profile via `country-progress`
//      events so the list never blocks, throttled and deduped by
//      host.
// MASQUE profiles and fetched-WARP profiles are name-only: their
// endpoint is a Cloudflare anycast address whose GeoIP country
// says nothing about the exit country, and showing it would be a
// fabricated country. Unknown stays a dash in the UI.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileCountryDto {
    id: String,
    code: Option<String>,
    country: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CountryCacheEntry {
    code: Option<String>,
    country: Option<String>,
    at_ms: i64,
}

const COUNTRY_CACHE_TTL_MS: i64 = 30 * 24 * 3600 * 1000;
const COUNTRY_NEGATIVE_TTL_MS: i64 = 3600 * 1000;
/// Hosts resolved per invocation; the frontend re-invokes when the
/// list changes, and cached hosts are free, so a 400-config sub
/// converges over a few list opens instead of hammering GeoIP.
const COUNTRY_LOOKUP_CAP: usize = 120;

fn country_cache_path(state: &AppState) -> PathBuf {
    state
        .data_path
        .parent()
        .map(|p| p.join("country-cache.json"))
        .unwrap_or_else(|| PathBuf::from("country-cache.json"))
}

fn load_country_cache(path: &PathBuf) -> HashMap<String, CountryCacheEntry> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save_country_cache(path: &PathBuf, cache: &HashMap<String, CountryCacheEntry>) {
    if let Ok(text) = serde_json::to_string(cache) {
        let _ = std::fs::write(path, text);
    }
}

/// Hosts currently being GeoIP-resolved, so overlapping list opens
/// never resolve the same host twice concurrently.
static COUNTRY_IN_FLIGHT: std::sync::OnceLock<Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn country_in_flight() -> &'static Mutex<std::collections::HashSet<String>> {
    COUNTRY_IN_FLIGHT.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

fn is_private_or_reserved(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique-local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local
        }
    }
}

/// Fake-IP ranges other VPN clients hand out from their DNS
/// (198.18.0.0/15 benchmarking block): GeoIP of such an address is
/// meaningless, so resolve the real address over DoH instead.
fn is_fake_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] & 0xfe) == 18
        }
        std::net::IpAddr::V6(_) => false,
    }
}

/// Resolve a hostname's A record over DNS-over-HTTPS (Cloudflare
/// JSON API). Used when the system resolver fails or returns a
/// fake-IP from another VPN's DNS — the usual reason config-list
/// countries stayed blank on the user's machine.
fn resolve_via_doh(host: &str) -> Option<std::net::IpAddr> {
    let req = net::HttpRequest {
        method: "GET".to_string(),
        url: format!("https://cloudflare-dns.com/dns-query?name={host}&type=A"),
        headers: vec![
            ("User-Agent".to_string(), "Cyber6-Windows".to_string()),
            ("Accept".to_string(), "application/dns-json".to_string()),
        ],
        body: None,
        timeout: GEO_TIMEOUT,
        proxy: Some(String::new()),
        follow_redirects: true,
        ipv4_only: true,
        interface: None,
    };
    let (status, body) = net::https(&req).ok()?;
    if status != 200 {
        return None;
    }
    let json: serde_json::Value = serde_json::from_str(&body).ok()?;
    json.get("Answer")?.as_array()?.iter().find_map(|a| {
        if a.get("type").and_then(|t| t.as_u64()) != Some(1) {
            return None;
        }
        a.get("data")?.as_str()?.parse().ok()
    })
}

/// GeoIP country for one server host. Blocking; background thread
/// only. Returns (answer, cacheable): a DNS/private/fake-IP failure
/// is not negative-cached for long, since the network that caused
/// it (another VPN, filtering) may be gone next list open.
fn fetch_host_country(host: &str) -> (Option<(String, String)>, bool) {
    use std::net::ToSocketAddrs;
    let ip: std::net::IpAddr = match host.parse() {
        Ok(ip) => ip,
        Err(_) => {
            let system = (host, 443)
                .to_socket_addrs()
                .ok()
                .map(|addrs| addrs.collect::<Vec<_>>())
                .and_then(|addrs| {
                    addrs
                        .iter()
                        .find(|a| a.is_ipv4())
                        .or_else(|| addrs.first())
                        .map(|a| a.ip())
                })
                .filter(|ip| !is_fake_ip(ip) && !is_private_or_reserved(ip));
            match system.or_else(|| resolve_via_doh(host)) {
                Some(ip) => ip,
                None => {
                    log_stage(format!(
                        "config country: cannot resolve {host} (system DNS + DoH)"
                    ));
                    return (None, false);
                }
            }
        }
    };
    if is_private_or_reserved(&ip) || is_fake_ip(&ip) {
        return (None, false);
    }
    let ip_text = ip.to_string();
    for url in cyber6_core::geo::host_lookup_urls(&ip_text) {
        let endpoint = url.split('/').nth(2).unwrap_or("").to_string();
        let req = net::HttpRequest {
            method: "GET".to_string(),
            url,
            headers: vec![("User-Agent".to_string(), "Cyber6-Windows".to_string())],
            body: None,
            timeout: GEO_TIMEOUT,
            proxy: Some(String::new()),
            follow_redirects: true,
            ipv4_only: true,
            interface: None,
        };
        match net::https(&req) {
            Ok((200, body)) => {
                if let Some(geo) = cyber6_core::geo::parse_geo(&body) {
                    if let Some(code) = geo.country_code {
                        return (Some((code, geo.country)), true);
                    }
                }
            }
            Ok((status, _)) => log_stage(format!(
                "config country: {endpoint} HTTP {status} for {host}"
            )),
            Err(e) => log_stage(format!("config country: {endpoint} failed for {host}: {e}")),
        }
    }
    (None, true)
}

/// Countries for the given profiles: name/cache answers return
/// immediately; GeoIP answers stream via `country-progress`
/// (`{ id, code, country }`, code null = honestly unknown).
#[tauri::command]
async fn profile_countries(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<Vec<ProfileCountryDto>, String> {
    use cyber6_core::models::Family;
    let profiles: Vec<Profile> = {
        let data = state.data.lock().expect("state lock");
        data.profiles
            .iter()
            .filter(|p| ids.contains(&p.id))
            .cloned()
            .collect()
    };
    let cache_path = country_cache_path(&state);
    let cache = load_country_cache(&cache_path);
    let now = now_ms();

    let mut out: Vec<ProfileCountryDto> = Vec::new();
    // host -> profile ids waiting on its GeoIP answer
    let mut pending: Vec<(String, Vec<String>)> = Vec::new();
    for profile in &profiles {
        if let Some(code) = cyber6_core::geo::country_code_from_name(&profile.name) {
            out.push(ProfileCountryDto {
                id: profile.id.clone(),
                country: Some(cyber6_core::geo::country_name(&code).to_string()),
                code: Some(code),
            });
            continue;
        }
        // Anycast endpoints: GeoIP would fabricate a country.
        let anycast = profile.family == Family::Masque || profile.name.starts_with("WARP · auto");
        let host = profile
            .server
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_lowercase();
        if anycast || host.is_empty() {
            out.push(ProfileCountryDto {
                id: profile.id.clone(),
                code: None,
                country: None,
            });
            continue;
        }
        if let Some(entry) = cache.get(&host) {
            let ttl = if entry.code.is_some() {
                COUNTRY_CACHE_TTL_MS
            } else {
                COUNTRY_NEGATIVE_TTL_MS
            };
            if now - entry.at_ms < ttl {
                out.push(ProfileCountryDto {
                    id: profile.id.clone(),
                    code: entry.code.clone(),
                    country: entry.country.clone(),
                });
                continue;
            }
        }
        match pending.iter_mut().find(|(h, _)| *h == host) {
            Some((_, waiting)) => waiting.push(profile.id.clone()),
            None => pending.push((host, vec![profile.id.clone()])),
        }
    }

    if !pending.is_empty() {
        // Resolve in parallel (8 workers): sequential lookups over a
        // 400-config subscription took minutes at 150 ms throttle
        // plus per-endpoint timeouts, so flags never appeared.
        std::thread::spawn(move || {
            let queue = std::sync::Arc::new(Mutex::new(
                pending
                    .into_iter()
                    .take(COUNTRY_LOOKUP_CAP)
                    .collect::<Vec<_>>(),
            ));
            let mut workers = Vec::new();
            for _ in 0..8 {
                let queue = queue.clone();
                let app = app.clone();
                let cache_path = cache_path.clone();
                workers.push(std::thread::spawn(move || loop {
                    let item = queue.lock().expect("country queue lock").pop();
                    let Some((host, waiting)) = item else { break };
                    {
                        let mut in_flight = country_in_flight().lock().expect("country lock");
                        if !in_flight.insert(host.clone()) {
                            continue;
                        }
                    }
                    let (answer, cacheable) = fetch_host_country(&host);
                    if cacheable {
                        let mut cache = load_country_cache(&cache_path);
                        cache.insert(
                            host.clone(),
                            CountryCacheEntry {
                                code: answer.as_ref().map(|(c, _)| c.clone()),
                                country: answer.as_ref().map(|(_, n)| n.clone()),
                                at_ms: now_ms(),
                            },
                        );
                        save_country_cache(&cache_path, &cache);
                    }
                    for id in &waiting {
                        let _ = app.emit(
                            "country-progress",
                            ProfileCountryDto {
                                id: id.clone(),
                                code: answer.as_ref().map(|(c, _)| c.clone()),
                                country: answer.as_ref().map(|(_, n)| n.clone()),
                            },
                        );
                    }
                    country_in_flight()
                        .lock()
                        .expect("country lock")
                        .remove(&host);
                }));
            }
            for w in workers {
                let _ = w.join();
            }
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Phase 3: ping / Smart Connect / scanner / speed test
// ---------------------------------------------------------------------

/// Locate the pinned core binaries: CYBER6_CORES_DIR override,
/// beside the exe (installed layout), or the dev tree.
fn core_paths() -> CorePaths {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("CYBER6_CORES_DIR") {
        dirs.push(PathBuf::from(dir));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            // Portable ZIP / installed layout: cores in binaries/
            // beside Cyber6.exe. v0.2.0 missed this dir, so ping
            // reported every test failed (cores never found).
            dirs.push(parent.join("binaries"));
            dirs.push(parent.join("resources").join("cores").join("bin"));
            dirs.push(parent.join("cores").join("bin"));
            dirs.push(parent.to_path_buf());
        }
    }
    dirs.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("resources")
            .join("cores")
            .join("bin"),
    );
    for dir in dirs {
        let paths = CorePaths::from_dir(&dir);
        if paths.xray.is_some() || paths.singbox.is_some() {
            return paths;
        }
    }
    CorePaths::default()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PingResultDto {
    id: String,
    outcome: PingOutcome,
}

/// Progressive ping event payload, emitted as `ping-progress`
/// for EACH profile the moment its result lands (not batch-end):
/// `{ id, ms, error }` — `ms` set on a measured delay, `error`
/// set on failure/skip/cancel, the other always null.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PingProgressDto {
    id: String,
    ms: Option<u32>,
    error: Option<String>,
}

impl PingProgressDto {
    fn new(id: &str, outcome: &PingOutcome) -> Self {
        match outcome {
            PingOutcome::Delay { ms } => PingProgressDto {
                id: id.to_string(),
                ms: Some(*ms),
                error: None,
            },
            PingOutcome::Failed { reason } | PingOutcome::Skipped { reason } => PingProgressDto {
                id: id.to_string(),
                ms: None,
                error: Some(reason.clone()),
            },
        }
    }
}

/// Persist one ping result (Delay stores it, Failed clears it,
/// Skipped leaves it — Android rules) and emit `ping-progress`.
/// Called per result as it completes, so the list updates
/// instantly and a cancel/crash mid-batch keeps landed results.
fn record_ping_result(app: &tauri::AppHandle, id: &str, outcome: &PingOutcome) {
    match outcome {
        PingOutcome::Delay { ms } => log_stage(format!("ping {id}: {ms} ms")),
        PingOutcome::Failed { reason } => log_stage(format!("ping {id} failed: {reason}")),
        PingOutcome::Skipped { reason } => log_stage(format!("ping {id} skipped: {reason}")),
    }
    if !matches!(outcome, PingOutcome::Skipped { .. }) {
        let state = app.state::<AppState>();
        let mut data = state.data.lock().expect("state lock");
        if let Some(profile) = data.profiles.iter_mut().find(|p| p.id == id) {
            match outcome {
                PingOutcome::Delay { ms } => profile.ping_ms = Some(*ms),
                PingOutcome::Failed { .. } => profile.ping_ms = None,
                PingOutcome::Skipped { .. } => unreachable!(),
            }
        }
        if let Err(e) = state.persist(&data) {
            log_stage(format!("ping {id}: persist failed: {e}"));
        }
    }
    let _ = app.emit("ping-progress", PingProgressDto::new(id, outcome));
}

/// Resolve probe server hosts to public IPv4 addresses for the
/// helper's direct-route pins (v0.2.11). System DNS first (all A
/// records, so whichever address the test core picks is pinned),
/// DoH added for hostname hosts (the core may resolve a
/// different A than the system did while tunnel DNS is up).
/// Fake-IP/private answers are dropped — pinning those would be
/// rejected by the helper anyway. Blocking; background only.
fn resolve_probe_ips(profiles: &[Profile]) -> Vec<String> {
    use std::net::ToSocketAddrs;
    let mut hosts: Vec<String> = profiles
        .iter()
        .map(|p| p.server.trim().to_string())
        .filter(|h| !h.is_empty())
        .collect();
    hosts.sort();
    hosts.dedup();
    let resolve_one = |host: &str| -> Vec<std::net::Ipv4Addr> {
        let mut ips: Vec<std::net::Ipv4Addr> = Vec::new();
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            ips.push(ip);
        } else {
            if let Ok(addrs) = (host, 443).to_socket_addrs() {
                for addr in addrs {
                    if let std::net::IpAddr::V4(v4) = addr.ip() {
                        ips.push(v4);
                    }
                }
            }
            if let Some(std::net::IpAddr::V4(v4)) = resolve_via_doh(host) {
                ips.push(v4);
            }
        }
        ips.retain(|ip| {
            let addr = std::net::IpAddr::V4(*ip);
            !is_fake_ip(&addr) && !is_private_or_reserved(&addr)
        });
        ips.sort();
        ips.dedup();
        ips
    };
    // Bounded parallelism: a 400-config list is usually a
    // handful of distinct hosts, but DNS must not serialise.
    let mut out: Vec<String> = Vec::new();
    for chunk in hosts.chunks(16) {
        let resolved: Vec<Vec<std::net::Ipv4Addr>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|host| scope.spawn(|| resolve_one(host)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        for ips in resolved {
            out.extend(ips.iter().map(|ip| ip.to_string()));
        }
    }
    out.sort();
    out.dedup();
    out.truncate(1024);
    out
}

/// Ping the given profiles. **V2Ray family only** (user rule,
/// Android v0.9.4): WireGuard/MASQUE profiles are skipped
/// server-side with a reason and never spawn a core, whatever
/// ids the UI sends; Hysteria2/TUIC are V2Ray-section profiles
/// and test via sing-box, the rest via Xray only. Results
/// stream via `ping-progress` events and are persisted as each
/// lands; the returned vec is the same set, for callers that
/// only await completion. Cancel (`cancel_ping`) stops
/// unstarted profiles (they stream a `cancelled` error event);
/// in-flight probes finish within their hard timeout and
/// stream their real outcome.
#[tauri::command]
async fn ping_profiles(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<Vec<PingResultDto>, String> {
    let (profiles, connected, proxy_mode, live_engine, live_id) = {
        let data = state.data.lock().expect("state lock");
        let profiles: Vec<Profile> = data
            .profiles
            .iter()
            .filter(|p| ids.contains(&p.id))
            .cloned()
            .collect();
        let conn = state.conn.lock().expect("conn lock");
        let live_engine = conn.profile_id.as_ref().and_then(|id| {
            data.profiles
                .iter()
                .find(|p| &p.id == id)
                .map(|p| p.engine())
        });
        (
            profiles,
            conn.state == ConnState::Connected,
            conn.proxy_mode,
            live_engine,
            conn.profile_id.clone(),
        )
    };
    let targets: Vec<(String, cyber6_core::Family, Engine)> = profiles
        .iter()
        .map(|p| (p.id.clone(), p.family, p.engine()))
        .collect();
    let partition = ping::partition(&targets, connected, live_engine, live_id.as_deref());
    let testable: Vec<Profile> = profiles
        .iter()
        .filter(|p| partition.testable.contains(&p.id))
        .cloned()
        .collect();

    // Skipped (non-V2Ray / connected-state rules) stream now.
    let mut out: Vec<PingResultDto> = Vec::new();
    for (id, reason) in &partition.skipped {
        let outcome = PingOutcome::Skipped {
            reason: reason.clone(),
        };
        record_ping_result(&app, id, &outcome);
        out.push(PingResultDto {
            id: id.clone(),
            outcome,
        });
    }

    state.ping_cancel.store(false, Ordering::SeqCst);
    let cancel = state.ping_cancel.clone();
    let cores = core_paths();
    log_stage(format!(
        "ping: {} profile(s), xray core {}, sing-box core {}",
        testable.len(),
        cores
            .xray
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT FOUND".into()),
        cores
            .singbox
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT FOUND".into()),
    ));
    // v0.2.11: ping while connected. Probe cores must egress
    // direct, not into the live TUN: resolve every testable
    // server and ask the helper to pin temporary /32 routes via
    // the physical gateway for the batch duration. The live
    // session (routes/DNS/core/health/timer/usage) is untouched;
    // pins are removed right after, and helper teardown clears
    // them on any disconnect path. A pin failure is logged and
    // the batch still runs (the connected config's own server
    // is already pinned, so at least it measures).
    let probe_ips: Vec<String> = if connected && !proxy_mode && !testable.is_empty() {
        let to_resolve = testable.clone();
        let ips = tauri::async_runtime::spawn_blocking(move || resolve_probe_ips(&to_resolve))
            .await
            .unwrap_or_default();
        if ips.is_empty() {
            log_stage(
                "ping: connected, but no probe server resolved to a public IPv4; \
                 probes may loop into the tunnel"
                    .to_string(),
            );
            Vec::new()
        } else {
            match helper_call_async(Command::PinProbeRoutes { ips: ips.clone() }).await {
                Ok(resp) if resp.ok => {
                    log_stage(format!(
                        "ping: connected — pinned {} direct probe route(s) via physical gateway",
                        ips.len()
                    ));
                    ips
                }
                Ok(resp) => {
                    log_stage(format!(
                        "ping: probe route pin failed: {}",
                        resp.error.unwrap_or_else(|| "unknown helper error".into())
                    ));
                    ips
                }
                Err(e) => {
                    log_stage(format!("ping: probe route pin failed: {e}"));
                    Vec::new()
                }
            }
        }
    } else {
        Vec::new()
    };

    let app_for_results = app.clone();
    let results = tauri::async_runtime::spawn_blocking(move || {
        ping::test_batch_streaming(
            &testable,
            &cores,
            ping::TIMEOUT_MS,
            Duration::from_millis(ping::waves::watchdog_ms(testable.len(), ping::TIMEOUT_MS)),
            &cancel,
            &|id, outcome| record_ping_result(&app_for_results, id, outcome),
        )
    })
    .await
    .map_err(|e| format!("ping task failed: {e}"))?;

    if !probe_ips.is_empty() {
        match helper_call_async(Command::UnpinProbeRoutes { ips: probe_ips }).await {
            Ok(resp) if resp.ok => {
                log_stage("ping: direct probe routes removed".to_string());
            }
            Ok(resp) => log_stage(format!(
                "ping: probe route removal failed: {}",
                resp.error.unwrap_or_else(|| "unknown helper error".into())
            )),
            Err(e) => log_stage(format!("ping: probe route removal failed: {e}")),
        }
    }

    out.extend(
        results
            .into_iter()
            .map(|(id, outcome)| PingResultDto { id, outcome }),
    );
    Ok(out)
}

#[tauri::command]
fn cancel_ping(state: State<'_, AppState>) {
    state.ping_cancel.store(true, Ordering::SeqCst);
}

/// Smart candidate health probe (Android fallback rule): a
/// candidate that came up but moves no download is a failed
/// candidate, not a red Connection Failed for the user — tear
/// it down and dial the next ranked candidate. Probes the
/// download-health rule's first window (10 KB / 10 s), accepting
/// early on real download. Judged on the session counter
/// source (Xray `proxy` outbound / sing-box clash totals), so
/// direct-routed Iran traffic can no longer false-pass a dead
/// node the way TUN adapter counters did; every sample is
/// recorded into usage, so a failed candidate's real bytes
/// are not lost either. Proxy mode is accepted as-is (no
/// TUN traffic is generated for it to judge). Returns
/// Ok(true) healthy, Ok(false) dead candidate,
/// Err("cancelled").
async fn smart_health_probe(
    state: &AppState,
    generation: u64,
    attempt: usize,
) -> Result<bool, String> {
    let proxy_mode = state
        .conn
        .lock()
        .map(|conn| conn.proxy_mode)
        .unwrap_or(false);
    if proxy_mode {
        log_stage(format!(
            "smart: candidate {attempt} health probe skipped (proxy mode)"
        ));
        return Ok(true);
    }
    let started = Instant::now();
    let mut tracker = HealthTracker::new(0);
    loop {
        if state.smart_cancel.load(Ordering::SeqCst) || owner_cancelled(state, generation) {
            return Err("cancelled".to_string());
        }
        if !gen_is_current(state, generation) {
            return Err("cancelled".to_string());
        }
        let elapsed = started.elapsed().as_secs();
        match fetch_session_counters(state).await {
            Some((down, up)) => {
                if gen_is_current(state, generation) {
                    record_usage_sample(state, down, up, false);
                }
                if !tracker.sample(elapsed, down) {
                    log_stage(format!(
                        "smart: candidate {attempt} health-check failed \
                         (proxied download {down} bytes in {elapsed}s); \
                         falling back to next candidate"
                    ));
                    return Ok(false);
                }
                if tracker.saw_real_download() {
                    log_stage(format!(
                        "smart: candidate {attempt} health-check passed \
                         (proxied download {down} bytes in {elapsed}s)"
                    ));
                    // Re-anchor the session health tracker so
                    // the status poll judges from now, not from
                    // before the probe window. Cards already
                    // mirror the usage tracker totals via
                    // record_usage_sample — never overwrite them
                    // with a raw sample here.
                    let mut conn = state.conn.lock().expect("conn lock");
                    if conn.generation == generation {
                        conn.started_at = Some(Instant::now());
                        conn.health = Some(HealthTracker::new(0));
                    }
                    return Ok(true);
                }
            }
            None => {
                log_stage(format!(
                    "smart: candidate {attempt} health-check counters unavailable; \
                     falling back to next candidate"
                ));
                return Ok(false);
            }
        }
        if elapsed >= 10 {
            return Ok(false);
        }
        tokio_sleep_100ms().await;
        tokio_sleep_100ms().await;
        tokio_sleep_100ms().await;
        tokio_sleep_100ms().await;
        tokio_sleep_100ms().await;
    }
}

/// Ping-test one Smart phase (initial whole group or one
/// 20-batch) and persist fresh pings. `pin_direct` pins
/// direct probe routes while a tunnel is up (recovery), so
/// probes measure each node, not the live tunnel.
async fn ping_and_persist(
    state: &AppState,
    profiles: &[Profile],
    budget: Duration,
    pin_direct: bool,
) -> HashMap<String, PingOutcome> {
    let probe_ips = if pin_direct {
        let to_resolve = profiles.to_vec();
        let ips = tauri::async_runtime::spawn_blocking(move || resolve_probe_ips(&to_resolve))
            .await
            .unwrap_or_default();
        if !ips.is_empty() {
            match helper_call_async(Command::PinProbeRoutes { ips: ips.clone() }).await {
                Ok(resp) if resp.ok => {
                    log_stage(format!("smart: pinned {} direct probe route(s)", ips.len()))
                }
                Ok(resp) => log_stage(format!(
                    "smart: probe pin failed: {}",
                    resp.error.unwrap_or_else(|| "unknown".into())
                )),
                Err(e) => log_stage(format!("smart: probe pin failed: {e}")),
            }
        }
        ips
    } else {
        Vec::new()
    };
    let cancel = state.smart_cancel.clone();
    let cores = core_paths();
    let ping_profiles = profiles.to_vec();
    let outcomes = tauri::async_runtime::spawn_blocking(move || {
        ping::test_batch(&ping_profiles, &cores, ping::TIMEOUT_MS, budget, &cancel)
    })
    .await
    .unwrap_or_default();
    if !probe_ips.is_empty() {
        let _ = helper_call_async(Command::UnpinProbeRoutes { ips: probe_ips }).await;
    }
    let outcome_map: HashMap<String, PingOutcome> = outcomes.into_iter().collect();
    {
        let mut data = state.data.lock().expect("state lock");
        for (id, outcome) in &outcome_map {
            if let Some(profile) = data.profiles.iter_mut().find(|p| &p.id == id) {
                match outcome {
                    PingOutcome::Delay { ms } => profile.ping_ms = Some(*ms),
                    PingOutcome::Failed { .. } => profile.ping_ms = None,
                    PingOutcome::Skipped { .. } => {}
                }
            }
        }
        let _ = state.persist(&data);
    }
    outcome_map
}

/// Smart Connect: with no stored ping in the group, ping-test
/// the whole group once; then re-ping ping-ranked batches of
/// 20 (stored pings skip the initial test), dial the
/// lowest-ping responder of the first answering batch (it
/// becomes the selection), fall back through up to 3 ranked
/// candidates — including when a candidate comes up but fails
/// the download-health probe; nobody answering in any batch
/// dials the original. The session is claimed BEFORE testing
/// (state Connecting + smart_testing), so a manual tap joins
/// instead of racing, and cancel during testing lands blue
/// Disconnected.
#[tauri::command]
async fn smart_connect(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<ConnStatus, String> {
    let generation = match claim_session(&state, &profile_id, ClaimMode::Smart).await? {
        ClaimResult::AlreadyConnected(status) => return Ok(status),
        ClaimResult::Owner { generation } => generation,
    };
    let result = smart_owner(&state, generation, &profile_id).await;
    match &result {
        Ok(_) => finish_owner(
            &state,
            generation,
            ConnState::Connected,
            "smart connect",
            None,
        ),
        Err(e) if e == "cancelled" => finish_owner(
            &state,
            generation,
            ConnState::Disconnected,
            "smart cancelled",
            None,
        ),
        Err(e) => finish_owner(
            &state,
            generation,
            ConnState::Failed,
            "smart connect failed; connectable",
            Some(e.clone()),
        ),
    }
    result
}

async fn smart_owner(
    state: &AppState,
    generation: u64,
    profile_id: &str,
) -> Result<ConnStatus, String> {
    let (selected, group) = {
        let data = state.data.lock().expect("state lock");
        let selected = data
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or("profile not found")?;
        let group: Vec<Profile> = smart::group_of(&selected, &data.profiles)
            .into_iter()
            .cloned()
            .collect();
        (selected, group)
    };
    // Phase 1: no stored ping anywhere in the group -> test
    // the whole group once to establish the ranking.
    let ranked_group = if smart::needs_initial_full_test(&group) {
        log_stage(format!(
            "smart: no stored ping in group; initial full test of {} config(s), gen {generation}",
            group.len()
        ));
        let outcomes = ping_and_persist(state, &group, smart::budget_for(group.len()), false).await;
        if state.smart_cancel.load(Ordering::SeqCst) || owner_cancelled(state, generation) {
            log_stage("smart: cancelled during initial test; landing Disconnected");
            return Err("cancelled".to_string());
        }
        smart::ping_ranked(&group, Some(&outcomes))
    } else {
        smart::ping_ranked(&group, None)
    };
    // Phase 2: re-ping batches of 20 in ping order; first
    // answering batch decides, silent batch -> next 20.
    let batches = smart::batches(&ranked_group);
    let mut session = smart::SmartSession::new(&selected.id);
    let mut next: Option<String> = None;
    for (index, batch) in batches.iter().enumerate() {
        log_stage(format!(
            "smart: re-pinging batch {}/{} ({} config(s)), gen {generation}",
            index + 1,
            batches.len(),
            batch.len()
        ));
        let outcomes = ping_and_persist(state, batch, smart::budget_for(batch.len()), false).await;
        if state.smart_cancel.load(Ordering::SeqCst) || owner_cancelled(state, generation) {
            log_stage("smart: cancelled during testing; landing Disconnected");
            return Err("cancelled".to_string());
        }
        if !smart::ranked(batch, &outcomes).is_empty() {
            next = session.on_outcomes(batch, &outcomes);
            break;
        }
        log_stage(format!(
            "smart: batch {} silent; moving to next 20",
            index + 1
        ));
    }
    if next.is_none() {
        // Nobody answered in any batch: original selection.
        next = session.on_outcomes(&[], &HashMap::new());
    }
    if !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    {
        let mut conn = state.conn.lock().expect("conn lock");
        if conn.generation == generation {
            conn.smart_testing = false;
        }
    }
    let mut last_error = "smart connect failed".to_string();
    let mut attempt = 0usize;
    while let Some(id) = next {
        attempt += 1;
        if state.smart_cancel.load(Ordering::SeqCst) || owner_cancelled(state, generation) {
            return Err("cancelled".to_string());
        }
        log_stage(format!(
            "smart: dialling candidate {attempt} (gen {generation})"
        ));
        match connect_owner(state, generation, &id).await {
            Ok(status) => match smart_health_probe(state, generation, attempt).await {
                Ok(true) => {
                    session.on_connect_succeeded();
                    // The winner becomes the selection (Android rule).
                    let mut data = state.data.lock().expect("state lock");
                    data.selected.set(selected.family, Some(id));
                    state.persist(&data)?;
                    return Ok(status);
                }
                Ok(false) => {
                    // Dead candidate: record its final bytes,
                    // tear down fully, then the next ranked
                    // candidate — never immediate red fail
                    // while candidates remain.
                    let final_counters = fetch_final_counters(state).await;
                    finalize_usage(state, final_counters);
                    force_stop_helper(state, "smart candidate health failure", Some(generation))
                        .await;
                    last_error = "smart candidate failed download health check".to_string();
                    next = session.on_connect_failed();
                    if next.is_some() {
                        let mut conn = state.conn.lock().expect("conn lock");
                        if conn.generation == generation {
                            set_conn_state(
                                &mut conn,
                                ConnState::Connecting,
                                "smart fallback to next candidate",
                            );
                        }
                    }
                }
                Err(e) => {
                    // Cancelled during probe: record its final
                    // bytes, tear the candidate down, land blue.
                    let final_counters = fetch_final_counters(state).await;
                    finalize_usage(state, final_counters);
                    force_stop_helper(state, "smart probe cancel", Some(generation)).await;
                    return Err(e);
                }
            },
            Err(e) if e == "cancelled" => return Err(e),
            Err(e) => {
                // Name the exact stage per candidate; an
                // infrastructure failure (helper unreachable /
                // timed out) will fail every candidate the same
                // way, so stop instead of burning the whole list.
                // Stale-session errors no longer exist: connect
                // force-cleans and retries internally.
                log_stage(format!("smart: candidate {attempt} failed: {e}"));
                let infra = e.contains("helper-unavailable") || e.contains("helper-timeout");
                last_error = e;
                if infra {
                    log_stage("smart: infrastructure failure, not trying more candidates");
                    break;
                }
                next = session.on_connect_failed();
            }
        }
    }
    Err(last_error)
}

#[tauri::command]
fn cancel_smart(state: State<'_, AppState>) {
    state.smart_cancel.store(true, Ordering::SeqCst);
    let mut conn = state.conn.lock().expect("conn lock");
    if conn.owner_active
        && matches!(
            conn.state,
            ConnState::Connecting | ConnState::Checking | ConnState::Scanning
        )
    {
        conn.cancel_requested = true;
        log_stage(format!(
            "smart: cancel requested for gen {} (smart_testing {})",
            conn.generation, conn.smart_testing
        ));
    }
}

/// Live scanner event (`scan-progress`), Android
/// ScannerActivity/MasqueScannerActivity parity: each outcome
/// streams as it lands so responders appear ranked mid-scan and
/// the tested/found counter advances. `kind` is the page:
/// "wg" | "masqueEndpoints" | "masqueSni".
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ScanProgressDto {
    profile_id: String,
    kind: String,
    total: usize,
    hit: Option<ScanHit>,
    sni: Option<String>,
    outcome: Option<PingOutcome>,
}

fn scan_refusal(state: &AppState) -> Option<String> {
    let conn = state.conn.lock().expect("conn lock");
    match conn.state {
        ConnState::Connected | ConnState::Paused => Some(
            "The VPN is connected. Disconnect it first — the scanner runs its own test core and cannot run alongside a live connection."
                .to_string(),
        ),
        ConnState::Connecting | ConnState::Checking | ConnState::Scanning => {
            Some("The core is busy — try again in a moment.".to_string())
        }
        _ => None,
    }
}

/// Manual endpoint scan for a WireGuard/MASQUE profile (Android
/// ScannerActivity / MasqueScannerActivity): real-handshake
/// candidates, responders only listed, live `scan-progress`
/// events, tap-to-apply in the UI. WG `mode`: "warp" (built-in
/// ranges + custom extras, `count` first-wave candidates) or
/// "generic" (typed IPs/CIDRs, bare IPs on port 2408).
#[tauri::command]
async fn scan_endpoints(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    custom_text: String,
    mode: Option<String>,
    count: Option<usize>,
    generic_text: Option<String>,
) -> Result<Vec<ScanHit>, String> {
    if let Some(refusal) = scan_refusal(&state) {
        return Err(refusal);
    }
    let profile = {
        let data = state.data.lock().expect("state lock");
        data.profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or("profile not found")?
    };
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xC6);
    let mut rng = scanner::Rng::new(seed);
    let is_masque = profile.family == cyber6_core::Family::Masque;
    let candidates = if is_masque {
        let current = ScanCandidate {
            ip: profile.server.clone(),
            port: profile.port,
        };
        scanner::masque(Some(&current), &mut rng, &custom_text)
    } else if profile.family == cyber6_core::Family::WireGuard {
        if mode.as_deref() == Some("generic") {
            let cands = scanner::generic(generic_text.as_deref().unwrap_or(""));
            if cands.is_empty() {
                return Err(
                    "No candidates — in Generic mode, enter at least one IP or CIDR".to_string(),
                );
            }
            cands
        } else {
            scanner::warp(
                count.unwrap_or(scanner::MAX_CANDIDATES),
                &mut rng,
                &custom_text,
            )
        }
    } else {
        return Err("endpoint scanner is for WireGuard/MASQUE profiles".to_string());
    };
    let timeout_ms = if is_masque {
        scanner::adaptive::masque_timeout_ms(1, false)
    } else {
        scanner::adaptive::wireguard_timeout_ms(1, false)
    };
    state.scan_cancel.store(false, Ordering::SeqCst);
    let cancel = state.scan_cancel.clone();
    let cores = core_paths();
    let total = candidates.len();
    let kind = if is_masque { "masqueEndpoints" } else { "wg" }.to_string();
    tauri::async_runtime::spawn_blocking(move || {
        let budget = Duration::from_millis(scanner::adaptive::MANUAL_BUDGET_MS);
        let emit = |hit: &ScanHit| {
            let _ = app.emit(
                "scan-progress",
                ScanProgressDto {
                    profile_id: profile_id.clone(),
                    kind: kind.clone(),
                    total,
                    hit: Some(hit.clone()),
                    sni: None,
                    outcome: None,
                },
            );
        };
        if is_masque {
            scanner::scan_wave_progress(
                &scanner::UsqueProbe,
                &profile,
                &candidates,
                None,
                timeout_ms,
                budget,
                &cancel,
                &emit,
            )
        } else {
            let probe = scanner::SingBoxProbe { cores };
            scanner::scan_wave_progress(
                &probe,
                &profile,
                &candidates,
                None,
                timeout_ms,
                budget,
                &cancel,
                &emit,
            )
        }
    })
    .await
    .map_err(|e| format!("scan task failed: {e}"))
}

/// MASQUE SNI scan (its own page, like the endpoint page):
/// real transport handshake per candidate SNI against the
/// current endpoint, live `scan-progress` events, responders
/// only listed, tap applies that SNI.
#[tauri::command]
async fn scan_sni(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Vec<(String, PingOutcome)>, String> {
    if let Some(refusal) = scan_refusal(&state) {
        return Err(refusal);
    }
    let profile = {
        let data = state.data.lock().expect("state lock");
        data.profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or("profile not found")?
    };
    if profile.family != cyber6_core::Family::Masque {
        return Err("SNI scanner is for MASQUE profiles".to_string());
    }
    let snis = scanner::sni_candidates(profile.params.get("sni").map(|s| s.as_str()));
    let candidate = ScanCandidate {
        ip: profile.server.clone(),
        port: profile.port,
    };
    state.scan_cancel.store(false, Ordering::SeqCst);
    let cancel = state.scan_cancel.clone();
    let total = snis.len();
    tauri::async_runtime::spawn_blocking(move || {
        scanner::scan_sni_progress(
            &scanner::UsqueProbe,
            &profile,
            &candidate,
            &snis,
            6_000,
            &cancel,
            &|sni, outcome| {
                let _ = app.emit(
                    "scan-progress",
                    ScanProgressDto {
                        profile_id: profile_id.clone(),
                        kind: "masqueSni".to_string(),
                        total,
                        hit: None,
                        sni: Some(sni.to_string()),
                        outcome: Some(outcome.clone()),
                    },
                );
            },
        )
    })
    .await
    .map_err(|e| format!("scan task failed: {e}"))
}

/// Apply a tapped scan winner to the profile and persist it.
#[tauri::command]
fn apply_scan_winner(
    state: State<'_, AppState>,
    profile_id: String,
    ip: String,
    port: u16,
    sni: Option<String>,
) -> Result<Profile, String> {
    let mut data = state.data.lock().expect("state lock");
    let index = data
        .profiles
        .iter()
        .position(|p| p.id == profile_id)
        .ok_or("profile not found")?;
    let updated = scanner::apply_winner(
        &data.profiles[index],
        &ScanCandidate { ip, port },
        sni.as_deref(),
    );
    let mut updated = updated;
    updated.last_scan_at_ms = Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0),
    );
    data.profiles[index] = updated.clone();
    state.persist(&data)?;
    Ok(updated)
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.scan_cancel.store(true, Ordering::SeqCst);
    // Tap-cancel while Scanning/Connecting (WireGuard/MASQUE):
    // flag the owner too, so after the scan wave stops it
    // lands blue Disconnected instead of dialling the winner.
    let mut conn = state.conn.lock().expect("conn lock");
    if conn.owner_active
        && matches!(
            conn.state,
            ConnState::Connecting | ConnState::Checking | ConnState::Scanning
        )
    {
        conn.cancel_requested = true;
        log_stage(format!(
            "scan: cancel requested for gen {}",
            conn.generation
        ));
    }
}

/// 24 h + direct-first auto-scan decision for a profile.
/// `last_scan_at_ms` is supplied by the caller until the model
/// gains a persisted field (coordinator note); 0 = never scanned.
#[tauri::command]
fn auto_scan_decision(last_scan_at_ms: i64, direct_ok: Option<bool>) -> String {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    match scanner::auto_scan::decide(last_scan_at_ms, now_ms, direct_ok) {
        scanner::auto_scan::Decision::ScanBeforeConnect => "scanBeforeConnect",
        scanner::auto_scan::Decision::DirectFirst => "directFirst",
        scanner::auto_scan::Decision::ScanAfterDirectFailure => "scanAfterDirectFailure",
        scanner::auto_scan::Decision::Done => "done",
    }
    .to_string()
}

/// Cloudflare speed test with honest path labelling (direct vs
/// through-tunnel), hard per-phase deadlines, cancellable.
#[tauri::command]
async fn speed_test(state: State<'_, AppState>) -> Result<SpeedResult, String> {
    let (connected, engine, session_socks_port) = {
        let data = state.data.lock().expect("state lock");
        let conn = state.conn.lock().expect("conn lock");
        let engine = conn.profile_id.as_ref().and_then(|id| {
            data.profiles
                .iter()
                .find(|p| &p.id == id)
                .map(|p| p.engine())
        });
        (conn.state == ConnState::Connected, engine, conn.socks_port)
    };
    // Xray sessions expose the loopback SOCKS inbound on the
    // session's port (normally 10808, free-port fallback
    // otherwise); other engines' traffic rides the TUN.
    let socks_port = if engine == Some(Engine::Xray) {
        session_socks_port
    } else {
        0
    };
    let (transport, path) = speedtest::decide(connected, engine, socks_port);
    let stream = CurlStream {
        socks_port: match transport {
            TransportKind::Socks => Some(socks_port),
            TransportKind::DirectHttp => None,
        },
        ..CurlStream::default()
    };
    state.speed_cancel.store(false, Ordering::SeqCst);
    let cancel = state.speed_cancel.clone();
    tauri::async_runtime::spawn_blocking(move || {
        speedtest::run_speed_test(&stream, speedtest::BASE, path, &cancel, |_| {})
    })
    .await
    .map_err(|e| format!("speed test task failed: {e}"))?
}

#[tauri::command]
fn cancel_speed_test(state: State<'_, AppState>) {
    state.speed_cancel.store(true, Ordering::SeqCst);
}

/// Tell desktop apps the WinINET proxy settings changed. Must run
/// in the user session (the SYSTEM helper cannot notify them).
#[cfg(windows)]
fn broadcast_proxy_change() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(not(windows))]
fn broadcast_proxy_change() {}

#[tauri::command]
async fn release_kill_switch(state: State<'_, AppState>) -> Result<ConnStatus, String> {
    let response = helper_call_async(Command::ReleaseKillSwitch).await?;
    let mut conn = state.conn.lock().expect("conn lock");
    conn.kill_switch_engaged = response.kill_switch_engaged;
    conn.kill_switch_pending = response.kill_switch_pending;
    Ok(ConnStatus::from(&*conn))
}

// ---------------------------------------------------------------------
// Subscriptions / Cloudflare fetch / profile actions / update / usage
// ---------------------------------------------------------------------

const BUILTIN_SUB_URL: &str = env!("CYBER6_BUILTIN_SUBSCRIPTION_URL");

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn exec_spec(spec: &cyber6_core::cloudflare::HttpRequestSpec) -> Result<String, String> {
    exec_spec_proxy(spec, None)
}

fn exec_spec_proxy(
    spec: &cyber6_core::cloudflare::HttpRequestSpec,
    proxy: Option<String>,
) -> Result<String, String> {
    let timeout = Duration::from_millis(spec.connect_timeout_ms + spec.read_timeout_ms);
    let (status, body) = net::https(&net::HttpRequest {
        method: spec.method.clone(),
        url: spec.url.clone(),
        headers: spec.headers.clone(),
        body: spec.body.clone(),
        timeout,
        proxy,
        follow_redirects: false,
        ipv4_only: false,
        interface: None,
    })?;
    if body.len() > spec.max_response_bytes {
        return Err("response too large".to_string());
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    Ok(body)
}

async fn exec_spec_async(spec: cyber6_core::cloudflare::HttpRequestSpec) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || exec_spec(&spec))
        .await
        .map_err(|e| format!("request task failed: {e}"))?
}

fn insert_profile(state: &AppState, profile: Profile) -> Result<Profile, String> {
    let mut data = state.data.lock().expect("state lock");
    if let Some(existing) = data.profiles.iter().find(|p| p.id == profile.id) {
        return Ok(existing.clone());
    }
    data.selected.set_if_empty(profile.family, &profile.id);
    data.profiles.push(profile.clone());
    state.persist(&data)?;
    Ok(profile)
}

/// Update one subscription (built-in included: its link comes only
/// from the packaging-time injection, never from stored data/UI).
async fn update_subscription_inner(state: &AppState, id: &str) -> Result<usize, String> {
    let subscription = {
        let data = state.data.lock().expect("state lock");
        data.subscriptions
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .ok_or("subscription not found")?
    };
    let url = if subscription.locked {
        if BUILTIN_SUB_URL.trim().is_empty() {
            return Err("built-in Cyber6 subscription is not configured in this build".to_string());
        }
        BUILTIN_SUB_URL.to_string()
    } else {
        subscription
            .url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .ok_or("subscription has no URL")?
    };
    log_stage(format!(
        "subscription update: {} (locked={})",
        subscription.name, subscription.locked
    ));
    let body =
        tauri::async_runtime::spawn_blocking(move || net::get(&url, Duration::from_secs(30)))
            .await
            .map_err(|e| format!("request task failed: {e}"))?
            .and_then(|(status, body)| {
                if (200..300).contains(&status) {
                    Ok(body)
                } else {
                    Err(format!("HTTP {status} from subscription"))
                }
            })?;
    let mut data = state.data.lock().expect("state lock");
    let update = cyber6_core::subscriptions::apply_subscription_body(
        &data.profiles,
        &data.selected,
        &subscription,
        &body,
        now_ms(),
    )?;
    data.profiles = update.profiles;
    data.selected = update.selected;
    if let Some(slot) = data.subscriptions.iter_mut().find(|s| s.id == id) {
        *slot = update.subscription;
    }
    state.persist(&data)?;
    Ok(update.imported)
}

#[tauri::command]
async fn update_subscription(state: State<'_, AppState>, id: String) -> Result<usize, String> {
    match update_subscription_inner(&state, &id).await {
        Ok(n) => {
            log_stage(format!("subscription update ok: {n} config(s)"));
            Ok(n)
        }
        Err(e) => {
            log_stage(format!("subscription update failed: {e}"));
            Err(e)
        }
    }
}

#[tauri::command]
async fn add_subscription(
    state: State<'_, AppState>,
    name: String,
    url: String,
) -> Result<usize, String> {
    let url = url.trim().to_string();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("subscription URL must start with https://".to_string());
    }
    let id = cyber6_core::parser::stable_id(&url);
    {
        let mut data = state.data.lock().expect("state lock");
        if !data.subscriptions.iter().any(|s| s.id == id) {
            data.subscriptions.push(cyber6_core::models::Subscription {
                id: id.clone(),
                name: if name.trim().is_empty() {
                    "Subscription".to_string()
                } else {
                    name.trim().to_string()
                },
                url: Some(url),
                auto_update: false,
                locked: false,
                last_updated_at: None,
            });
            state.persist(&data)?;
        }
    }
    update_subscription_inner(&state, &id).await
}

#[tauri::command]
fn delete_subscription(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut data = state.data.lock().expect("state lock");
    let sub = data
        .subscriptions
        .iter()
        .find(|s| s.id == id)
        .ok_or("subscription not found")?;
    if sub.locked {
        return Err("the built-in Cyber6 subscription cannot be deleted".to_string());
    }
    data.subscriptions.retain(|s| s.id != id);
    data.profiles
        .retain(|p| p.subscription_id.as_deref() != Some(id.as_str()));
    state.persist(&data)
}

#[tauri::command]
fn set_subscription_auto_update(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> Result<(), String> {
    let mut data = state.data.lock().expect("state lock");
    let sub = data
        .subscriptions
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or("subscription not found")?;
    sub.auto_update = enabled;
    state.persist(&data)
}

/// «دریافت WARP رایگان» — WireGuard import panel only (UI rule).
#[tauri::command]
async fn fetch_warp(state: State<'_, AppState>) -> Result<Profile, String> {
    use cyber6_core::cloudflare as cf;
    let prepared =
        cf::prepare_warp_registration(&cf::format_tos_utc(now_ms())).map_err(|e| e.to_string())?;
    let body = exec_spec_async(prepared.request.clone()).await?;
    let reg = cf::parse_warp_registration_response(&body).map_err(|e| e.to_string())?;
    let name = {
        let data = state.data.lock().expect("state lock");
        cf::next_warp_auto_name(data.profiles.iter().map(|p| p.name.as_str()))
    };
    let profile = cf::build_warp_profile(&prepared.keypair.private_key_b64, &reg, &name, now_ms())
        .map_err(|e| e.to_string())?;
    insert_profile(&state, profile)
}

/// MASQUE H3/H2 fetch: anonymous Cloudflare registration +
/// enrollment, exactly the Android two-step flow.
#[tauri::command]
async fn fetch_masque(state: State<'_, AppState>, transport: String) -> Result<Profile, String> {
    use cyber6_core::cloudflare as cf;
    let transport = cf::MasqueTransport::parse(&transport).map_err(|e| e.to_string())?;
    let plan = cf::prepare_masque_registration(transport, &cf::format_tos_with_offset(now_ms(), 0))
        .map_err(|e| e.to_string())?;
    let account_body = exec_spec_async(plan.register_request.clone()).await?;
    let account =
        cf::parse_masque_registration_response(&account_body).map_err(|e| e.to_string())?;
    let enroll = plan.enroll_request(&account).map_err(|e| e.to_string())?;
    let enroll_body = exec_spec_async(enroll).await?;
    let enrollment =
        cf::parse_masque_enrollment_response(&enroll_body).map_err(|e| e.to_string())?;
    let token = account.token.clone().unwrap_or_default();
    let name = {
        let data = state.data.lock().expect("state lock");
        cf::next_masque_auto_name(transport, data.profiles.iter().map(|p| p.name.as_str()))
    };
    let profile = cf::build_masque_profile(
        transport,
        &plan.keypair.private_key_b64,
        &token,
        &enrollment,
        &name,
        now_ms(),
        None,
    )
    .map_err(|e| e.to_string())?;
    insert_profile(&state, profile)
}

#[tauri::command]
fn export_profile(state: State<'_, AppState>, id: String) -> Result<String, String> {
    let data = state.data.lock().expect("state lock");
    let profile = data
        .profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or("profile not found")?;
    // Built-in-sub profiles are never exportable (user rule).
    cyber6_core::export::export_profile_text(profile).map_err(|e| e.to_string())
}

#[tauri::command]
fn rename_profile(state: State<'_, AppState>, id: String, name: String) -> Result<(), String> {
    let mut data = state.data.lock().expect("state lock");
    let profile = data
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or("profile not found")?;
    if cyber6_core::export::is_builtin_profile(profile) {
        return Err("built-in Cyber6 configs cannot be renamed".to_string());
    }
    if name.trim().is_empty() {
        return Err("name is empty".to_string());
    }
    profile.name = name.trim().to_string();
    state.persist(&data)
}

#[tauri::command]
fn set_tls_fragment(state: State<'_, AppState>, id: String, mode: String) -> Result<(), String> {
    let mut data = state.data.lock().expect("state lock");
    let profile = data
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or("profile not found")?;
    profile.tls_fragment = cyber6_core::models::TlsFragmentMode::from_stored(Some(mode.as_str()));
    state.persist(&data)
}

#[tauri::command]
fn set_masque_sni(state: State<'_, AppState>, id: String, sni: String) -> Result<(), String> {
    let mut data = state.data.lock().expect("state lock");
    let profile = data
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or("profile not found")?;
    if profile.protocol != cyber6_core::models::Protocol::Masque {
        return Err("SNI only applies to MASQUE profiles".to_string());
    }
    let sni = if sni.trim().is_empty() {
        "consumer-masque.cloudflareclient.com".to_string()
    } else {
        sni.trim().to_string()
    };
    profile.params.insert("sni".to_string(), sni.clone());
    if let Some(raw) = profile.raw_link.clone() {
        if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&raw) {
            value["sni"] = serde_json::json!(sni);
            profile.raw_link = Some(value.to_string());
        }
    }
    state.persist(&data)
}

#[tauri::command]
fn cleanup_duplicates(state: State<'_, AppState>) -> Result<usize, String> {
    let mut data = state.data.lock().expect("state lock");
    let outcome =
        cyber6_core::subscriptions::remove_duplicate_profiles(&data.profiles, &data.selected);
    let removed = outcome.removed_ids.len();
    data.profiles = outcome.profiles;
    data.selected = outcome.selected;
    state.persist(&data)?;
    Ok(removed)
}

#[tauri::command]
fn cleanup_broken(state: State<'_, AppState>) -> Result<usize, String> {
    let mut data = state.data.lock().expect("state lock");
    let outcome =
        cyber6_core::subscriptions::remove_broken_profiles(&data.profiles, &data.selected);
    let removed = outcome.removed_ids.len();
    data.profiles = outcome.profiles;
    data.selected = outcome.selected;
    state.persist(&data)?;
    Ok(removed)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInfoDto {
    available: bool,
    version: Option<String>,
    /// Arch-matched installer download URL when an update is
    /// available (release page only if no such asset exists).
    url: Option<String>,
    /// Same arch-matched installer URL (frontend-preferred
    /// field names).
    download_url: Option<String>,
    asset_url: Option<String>,
    current_version: String,
    /// Installer asset file name, when one was matched.
    asset_name: Option<String>,
    release_url: Option<String>,
}

fn current_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86"
    }
}

/// SOCKS proxy of the live session, when update traffic can
/// ride the tunnel (Xray/proxy mode). Direct api.github.com
/// is filtered or API-rate-limited on many Iranian/shared
/// exits, which silently killed the on-open check; the
/// tunnel transport is one of the fallbacks below.
fn live_socks_proxy(state: &AppState) -> Option<String> {
    let (conn_state, profile_id, proxy_mode, socks_port) = {
        let conn = state.conn.lock().expect("conn lock");
        (
            conn.state,
            conn.profile_id.clone(),
            conn.proxy_mode,
            conn.socks_port,
        )
    };
    if !matches!(conn_state, ConnState::Connected | ConnState::Checking) {
        return None;
    }
    let engine = profile_id.as_ref().and_then(|id| {
        let data = state.data.lock().expect("state lock");
        data.profiles
            .iter()
            .find(|p| &p.id == id)
            .map(|p| p.engine())
    });
    if proxy_mode || engine == Some(Engine::Xray) {
        Some(format!("socks5h://127.0.0.1:{socks_port}"))
    } else {
        None
    }
}

/// Update check (on app open + manual). Root-cause fixes for
/// "auto-update check on open doesn't work" / "Download does
/// nothing":
/// 1. The only path used to be one direct api.github.com
///    request whose error the frontend swallowed. The API is
///    unauthenticated-rate-limited (60/h per IP — shared
///    CGNAT/VPN exits exhaust it) and often filtered direct.
///    Now: API direct -> API via live tunnel SOCKS ->
///    `releases/latest` redirect tag discovery (not
///    rate-limited) direct -> via tunnel. Every attempt is
///    LOGged; an error returns only when all paths fail.
/// 2. The installer pick is arch-strict
///    (`-Setup-{arch}.exe`); the old substring+`.exe`
///    fallback could return another arch's installer.
/// 3. `url` is the matched installer's browser download URL;
///    `download_update`/`open_url` open it with ShellExecuteW
///    and report failure instead of silently spawning
///    rundll32 (see below).
#[tauri::command]
async fn check_update(state: State<'_, AppState>) -> Result<UpdateInfoDto, String> {
    check_update_inner(&state).await
}

async fn check_update_inner(state: &AppState) -> Result<UpdateInfoDto, String> {
    let current = env!("CARGO_PKG_VERSION");
    let arch = current_arch();
    let socks = live_socks_proxy(state);
    let mut errors: Vec<String> = Vec::new();

    // Path 1+2: GitHub API, direct then via tunnel.
    let mut proxies: Vec<Option<String>> = vec![None];
    if let Some(proxy) = &socks {
        proxies.push(Some(proxy.clone()));
    }
    for proxy in &proxies {
        let spec = cyber6_core::update::github_latest_release_request("6ixbidev", "Cyber6-Windows");
        let via = if proxy.is_some() { "tunnel" } else { "direct" };
        let result = tauri::async_runtime::spawn_blocking({
            let proxy = proxy.clone();
            move || exec_spec_proxy(&spec, proxy)
        })
        .await
        .map_err(|e| format!("request task failed: {e}"))
        .and_then(|r| r);
        match result {
            Ok(body) => match cyber6_core::update::check_for_update(&body, current) {
                Ok(check) => {
                    let asset = cyber6_core::update::pick_installer_asset(&check.release, arch);
                    log_stage(format!(
                        "update check via API/{via}: current {current}, latest {}, \
                         available {}, asset {}",
                        check.latest_version,
                        check.update_available,
                        asset.map(|a| a.name.as_str()).unwrap_or("-")
                    ));
                    let download_url = asset
                        .map(|a| a.browser_download_url.clone())
                        .unwrap_or_else(|| check.release.html_url.clone());
                    return Ok(UpdateInfoDto {
                        available: check.update_available,
                        version: Some(check.latest_version),
                        url: Some(download_url.clone()),
                        download_url: Some(download_url.clone()),
                        asset_url: Some(download_url),
                        current_version: current.to_string(),
                        asset_name: asset.map(|a| a.name.clone()),
                        release_url: Some(check.release.html_url.clone()),
                    });
                }
                Err(e) => {
                    log_stage(format!("update check via API/{via} parse failed: {e}"));
                    errors.push(format!("api/{via}: {e}"));
                }
            },
            Err(e) => {
                log_stage(format!("update check via API/{via} failed: {e}"));
                errors.push(format!("api/{via}: {e}"));
            }
        }
    }

    // Path 3+4: releases/latest redirect -> tag -> canonical
    // arch installer URL (published naming, verified v1.0.3).
    for proxy in &proxies {
        let via = if proxy.is_some() { "tunnel" } else { "direct" };
        let proxy = proxy.clone();
        let result = tauri::async_runtime::spawn_blocking(move || {
            net::https_final_url(&net::HttpRequest {
                method: "GET".to_string(),
                url: "https://github.com/6ixbidev/Cyber6-Windows/releases/latest".to_string(),
                headers: vec![(
                    "User-Agent".to_string(),
                    format!("Cyber6/{}", env!("CARGO_PKG_VERSION")),
                )],
                body: None,
                timeout: Duration::from_secs(15),
                proxy,
                follow_redirects: true,
                ipv4_only: false,
                interface: None,
            })
        })
        .await
        .map_err(|e| format!("request task failed: {e}"))
        .and_then(|r| r);
        match result {
            Ok((_status, _body, final_url)) => {
                match cyber6_core::update::tag_from_release_redirect(&final_url) {
                    Some(tag) => {
                        let version = tag.trim_start_matches(['v', 'V']).to_string();
                        let available = cyber6_core::update::is_newer(&version, current);
                        let url = cyber6_core::update::installer_download_url(
                            "6ixbidev",
                            "Cyber6-Windows",
                            &tag,
                            arch,
                        );
                        log_stage(format!(
                            "update check via redirect/{via}: current {current}, \
                             latest {version}, available {available}"
                        ));
                        return Ok(UpdateInfoDto {
                            available,
                            version: Some(version.clone()),
                            url: Some(url.clone()),
                            download_url: Some(url.clone()),
                            asset_url: Some(url),
                            current_version: current.to_string(),
                            asset_name: Some(format!("Cyber6-Windows-v{version}-Setup-{arch}.exe")),
                            release_url: Some(final_url),
                        });
                    }
                    None => {
                        log_stage(format!(
                            "update check via redirect/{via}: no tag in final URL"
                        ));
                        errors.push(format!("redirect/{via}: no tag"));
                    }
                }
            }
            Err(e) => {
                log_stage(format!("update check via redirect/{via} failed: {e}"));
                errors.push(format!("redirect/{via}: {e}"));
            }
        }
    }
    Err(format!("update check failed ({})", errors.join("; ")))
}

/// Download-button command: re-check, then open the
/// arch-matched installer download in the default browser.
/// Returns the update info either way; errors honestly when
/// the browser open fails (never a silent no-op).
#[tauri::command]
async fn download_update(state: State<'_, AppState>) -> Result<UpdateInfoDto, String> {
    let info = check_update_inner(&state).await?;
    if info.available {
        let url = info
            .url
            .clone()
            .ok_or("update available but no download URL")?;
        log_stage(format!(
            "update download: opening {} ({})",
            info.asset_name.as_deref().unwrap_or("release page"),
            info.version.as_deref().unwrap_or("?")
        ));
        open_url_internal(&url)?;
    }
    Ok(info)
}

/// Open an https URL in the default browser. window.open is a
/// no-op inside the Tauri webview, so update downloads and
/// support links must go through here. Restricted to https
/// github.com / t.me to avoid an arbitrary-command surface.
/// No Tauri opener/shell plugin or capability is involved:
/// this is an app command (registered in the invoke handler)
/// calling ShellExecuteW directly — the old rundll32
/// `url.dll,FileProtocolHandler` spawn reported success even
/// when nothing opened, which was the dead Download button.
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    open_url_internal(&url)
}

fn open_url_internal(url: &str) -> Result<(), String> {
    let ok = url.starts_with("https://github.com/") || url.starts_with("https://t.me/");
    if !ok {
        return Err("url not allowed".to_string());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let verb = wide("open");
        let file = wide(url);
        // SAFETY: NUL-terminated UTF-16 buffers outlive the
        // call; hwnd/params/dir are null (default browser).
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        // ShellExecuteW returns > 32 on success; <= 32 is an
        // error code (no association, access denied, ...).
        if result as isize <= 32 {
            let code = result as isize;
            log_stage(format!("open_url failed: ShellExecuteW code {code}"));
            return Err(format!(
                "could not open browser (ShellExecuteW code {code})"
            ));
        }
        log_stage("open_url: browser open requested via ShellExecuteW");
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UsageDayDto {
    day: String,
    family: String,
    down: u64,
    up: u64,
}

/// Per-day per-family usage rows (Android chart shape:
/// daily/weekly/monthly stacked per protocol + total).
#[tauri::command]
fn usage_stats(state: State<'_, AppState>) -> Vec<UsageDayDto> {
    let data = state.data.lock().expect("state lock");
    let mut rows: Vec<UsageDayDto> = data
        .usage
        .daily
        .iter()
        .map(|entry| UsageDayDto {
            day: entry.date.clone(),
            family: entry.family.as_str().to_string(),
            down: entry.download_bytes,
            up: entry.upload_bytes,
        })
        .collect();
    rows.sort_by(|a, b| a.day.cmp(&b.day).then(a.family.cmp(&b.family)));
    rows
}

#[tauri::command]
async fn pause_connection(state: State<'_, AppState>) -> Result<ConnStatus, String> {
    let generation = {
        let mut conn = state.conn.lock().expect("conn lock");
        match conn.state {
            ConnState::Paused => return Ok(ConnStatus::from(&*conn)), // idempotent
            // Checking: tunnel still up, pause is valid; the
            // recovery owner is superseded by the pause claim.
            ConnState::Connected | ConnState::Checking => {}
            other => {
                return Err(format!(
                    "cannot pause while {other:?}; only a connected tunnel can pause"
                ))
            }
        }
        // Claim a generation so in-flight polls cannot apply
        // over the pause, and a racing disconnect/connect
        // supersedes us cleanly.
        conn.generation += 1;
        conn.owner_active = true;
        conn.generation
    };
    let final_counters = fetch_final_counters(&state).await;
    finalize_usage(&state, final_counters);
    let result = helper_call_async(Command::PauseTunnel).await;
    let outcome = match result {
        Ok(response) if response.ok => Ok(()),
        Ok(response) => Err(response.error.unwrap_or_else(|| "pause failed".to_string())),
        Err(e) => Err(e),
    };
    match outcome {
        Ok(()) => {
            broadcast_proxy_change();
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                conn.owner_active = false;
                conn.system_proxy_applied = false;
                conn.health = None;
                set_conn_state(&mut conn, ConnState::Paused, "pause confirmed");
            }
            Ok(ConnStatus::from(&*conn))
        }
        Err(e) => {
            log_stage(format!("pause failed: {e}"));
            finish_owner(
                &state,
                generation,
                ConnState::Failed,
                "pause failed; connectable",
                Some(e.clone()),
            );
            Err(e)
        }
    }
}

#[tauri::command]
async fn resume_connection(state: State<'_, AppState>) -> Result<ConnStatus, String> {
    let profile_id = state
        .conn
        .lock()
        .expect("conn lock")
        .profile_id
        .clone()
        .unwrap_or_default();
    let generation = match claim_session(&state, &profile_id, ClaimMode::Resume).await? {
        ClaimResult::AlreadyConnected(status) => return Ok(status),
        ClaimResult::Owner { generation } => generation,
    };
    let result = resume_owner(&state, generation).await;
    match &result {
        Ok(_) => finish_owner(&state, generation, ConnState::Connected, "resume", None),
        Err(e) if e == "cancelled" => finish_owner(
            &state,
            generation,
            ConnState::Disconnected,
            "resume cancelled",
            None,
        ),
        Err(e) => finish_owner(
            &state,
            generation,
            ConnState::Failed,
            "resume failed; connectable",
            Some(e.clone()),
        ),
    }
    result
}

async fn resume_owner(state: &AppState, generation: u64) -> Result<ConnStatus, String> {
    let (proxy_mode, http_port) = {
        let conn = state.conn.lock().expect("conn lock");
        (conn.proxy_mode, conn.http_port)
    };
    hang_up_ras_connections();
    if let Err(e) = ensure_helper().await {
        land_failed(state, generation, "resume helper stage failed", &e);
        return Err(e);
    }
    if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    let response = match helper_call_async(Command::ResumeTunnel).await {
        Ok(response) => response,
        Err(e) => {
            log_stage(format!("resume failed: {e}"));
            land_failed(state, generation, "resume failed; connectable", &e);
            return Err(e);
        }
    };
    if !response.ok || response.state != Some(TunnelState::Up) {
        let message = response
            .error
            .unwrap_or_else(|| "resume failed".to_string());
        log_stage(format!("resume failed: {message}"));
        land_failed(state, generation, "resume failed; connectable", &message);
        return Err(message);
    }
    if owner_cancelled(state, generation) {
        force_stop_helper(state, "resume cancel", Some(generation)).await;
        return Err("cancelled".to_string());
    }
    if proxy_mode {
        let proxy_result = helper_call_async(Command::SetSystemProxy { http_port }).await;
        let proxy_error = match proxy_result {
            Ok(resp) if resp.ok => None,
            Ok(resp) => Some(
                resp.error
                    .unwrap_or_else(|| "system proxy apply failed".to_string()),
            ),
            Err(e) => Some(e),
        };
        if let Some(e) = proxy_error {
            force_stop_helper(state, "resume system-proxy failure", Some(generation)).await;
            land_failed(state, generation, "resume system-proxy failed", &e);
            return Err(e);
        }
        broadcast_proxy_change();
    }
    let tracker = {
        let profile = {
            let data = state.data.lock().expect("state lock");
            let pid = state.conn.lock().expect("conn lock").profile_id.clone();
            pid.and_then(|id| data.profiles.iter().find(|p| p.id == id).cloned())
        };
        match &profile {
            Some(profile) => {
                begin_usage(state, profile);
                HealthTracker::for_family(0, profile.family)
            }
            None => HealthTracker::new(0),
        }
    };
    let mut conn = state.conn.lock().expect("conn lock");
    conn.system_proxy_applied = proxy_mode;
    conn.started_at = Some(Instant::now());
    conn.health = Some(tracker);
    conn.status_errors = 0;
    conn.last_error = None;
    set_conn_state(&mut conn, ConnState::Connected, "resume confirmed");
    Ok(ConnStatus::from(&*conn))
}

#[tauri::command]
async fn switch_profile(state: State<'_, AppState>, id: String) -> Result<ConnStatus, String> {
    let generation = match claim_session(&state, &id, ClaimMode::Switch).await? {
        ClaimResult::AlreadyConnected(status) => return Ok(status),
        ClaimResult::Owner { generation } => generation,
    };
    let result = switch_owner(&state, generation, &id).await;
    match &result {
        Ok(_) => finish_owner(&state, generation, ConnState::Connected, "switch", None),
        Err(e) if e == "cancelled" => finish_owner(
            &state,
            generation,
            ConnState::Disconnected,
            "switch cancelled",
            None,
        ),
        Err(e) => {
            // Rollback may have landed Connected on the previous
            // profile (switch_owner set that state); finish on
            // whatever state it truthfully landed, never force
            // Failed over a live rollback tunnel.
            let landed = state.conn.lock().expect("conn lock").state;
            let landed = if landed == ConnState::Connected {
                ConnState::Connected
            } else {
                ConnState::Failed
            };
            finish_owner(
                &state,
                generation,
                landed,
                "switch failed; landed state kept",
                Some(e.clone()),
            );
        }
    }
    result
}

async fn switch_owner(state: &AppState, generation: u64, id: &str) -> Result<ConnStatus, String> {
    let (profile, settings) = {
        let data = state.data.lock().expect("state lock");
        let profile = data
            .profiles
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or("profile not found")?;
        (profile, data.settings.clone())
    };
    // Switching TO a WG/MASQUE scanner profile with AUTO-SCAN
    // on takes the same scan-first connect path as a fresh
    // connect (MASQUE always; WARP 24 h cadence inside
    // connect_owner). Scanner probes must egress direct, so
    // the old session is torn down first — no rollback for
    // this branch, exactly like Android disconnect-then-scan.
    if settings.auto_scan && scanner::is_scanner_profile(&profile) {
        let final_counters = fetch_final_counters(state).await;
        finalize_usage(state, final_counters);
        force_stop_helper(
            state,
            "switch to scanner profile teardown",
            Some(generation),
        )
        .await;
        if owner_cancelled(state, generation) {
            return Err("cancelled".to_string());
        }
        let status = connect_owner(state, generation, id).await?;
        let mut data = state.data.lock().expect("state lock");
        data.selected.set(profile.family, Some(id.to_string()));
        let _ = state.persist(&data);
        return Ok(status);
    }
    // Ports of the session being switched away from are reused
    // (teardown frees them before the new core spawns). The
    // claim already moved state to Connecting, so read the
    // stored ports unconditionally.
    let reuse_ports = {
        let conn = state.conn.lock().expect("conn lock");
        Some((conn.socks_port, conn.http_port, conn.api_port))
    };
    let (command, socks_port, http_port, api_port) =
        match build_switch_command(&profile, &settings, reuse_ports) {
            Ok(built) => built,
            Err(e) => {
                land_failed(state, generation, "switch build failed", &e);
                return Err(e);
            }
        };
    hang_up_ras_connections();
    // Previous profile for a possible rollback: the claim has
    // already overwritten conn.profile_id with the target, so
    // the recording session is the only place it survives.
    let (previous_profile, previous_proxy_mode) = {
        let conn = state.conn.lock().expect("conn lock");
        let previous_id = conn.usage.as_ref().and_then(|u| u.profile_id.clone());
        let previous = previous_id.and_then(|pid| {
            let data = state.data.lock().expect("state lock");
            data.profiles.iter().find(|p| p.id == pid).cloned()
        });
        (previous, conn.proxy_mode)
    };
    let final_counters = fetch_final_counters(state).await;
    finalize_usage(state, final_counters);
    if let Err(e) = ensure_helper().await {
        land_failed(state, generation, "switch helper stage failed", &e);
        return Err(e);
    }
    if owner_cancelled(state, generation) || !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    let response = match helper_call_async(command).await {
        Ok(response) => response,
        Err(e) => {
            log_stage(format!("switch failed: {e}"));
            land_failed(state, generation, "switch failed; connectable", &e);
            return Err(e);
        }
    };
    if !gen_is_current(state, generation) {
        return Err("cancelled".to_string());
    }
    if !response.ok || response.state != Some(TunnelState::Up) {
        let message = response
            .error
            .unwrap_or_else(|| "switch failed".to_string());
        log_stage(format!("switch failed: {message}"));
        if response.state == Some(TunnelState::Up) {
            // Rollback succeeded: previous profile is connected
            // again on a fresh core. Showing Failed would be a
            // lie and the next connect would collide with the
            // live session — and usage recording must restart
            // for the rollback session (it was finalized above;
            // without this its whole traffic was missing from
            // the usage chart while the cards kept counting).
            if let Some(previous) = &previous_profile {
                begin_usage(state, previous);
            }
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                if let Some(previous) = &previous_profile {
                    conn.profile_id = Some(previous.id.clone());
                    conn.health = Some(HealthTracker::for_family(0, previous.family));
                }
                conn.proxy_mode = previous_proxy_mode;
                if let Some((socks, http, api)) = reuse_ports {
                    conn.socks_port = socks;
                    conn.http_port = http;
                    conn.api_port = api;
                }
                conn.started_at = Some(Instant::now());
                conn.status_errors = 0;
                set_conn_state(
                    &mut conn,
                    ConnState::Connected,
                    "switch rollback restored previous profile",
                );
            }
        } else {
            let mut conn = state.conn.lock().expect("conn lock");
            if conn.generation == generation {
                conn.last_error = Some(message.clone());
                set_conn_state(&mut conn, ConnState::Failed, "switch failed; connectable");
            }
        }
        return Err(message);
    }
    if owner_cancelled(state, generation) {
        force_stop_helper(state, "switch cancel", Some(generation)).await;
        return Err("cancelled".to_string());
    }
    let mut proxy_applied = false;
    if settings.proxy_mode {
        match helper_call_async(Command::SetSystemProxy { http_port }).await {
            Ok(resp) if resp.ok => {
                broadcast_proxy_change();
                proxy_applied = true;
            }
            Ok(resp) => log_stage(format!(
                "switch: system proxy apply failed: {}",
                resp.error.unwrap_or_else(|| "helper refused".into())
            )),
            Err(e) => log_stage(format!("switch: system proxy apply failed: {e}")),
        }
    } else {
        broadcast_proxy_change();
    }
    {
        let mut data = state.data.lock().expect("state lock");
        data.selected.set(profile.family, Some(id.to_string()));
        let _ = state.persist(&data);
    }
    begin_usage(state, &profile);
    let mut conn = state.conn.lock().expect("conn lock");
    conn.profile_id = Some(id.to_string());
    conn.proxy_mode = settings.proxy_mode;
    conn.system_proxy_applied = proxy_applied;
    conn.socks_port = socks_port;
    conn.http_port = http_port;
    conn.api_port = api_port;
    conn.download_bytes = 0;
    conn.upload_bytes = 0;
    conn.started_at = Some(Instant::now());
    conn.health = Some(HealthTracker::for_family(0, profile.family));
    conn.status_errors = 0;
    conn.last_error = None;
    set_conn_state(&mut conn, ConnState::Connected, "switch confirmed");
    Ok(ConnStatus::from(&*conn))
}

/// QR import from an image (data URL from the file picker).
/// Decodes with rqrr; the decoded text goes through the normal
/// import parsers (link or WireGuard conf or MASQUE JSON).
#[tauri::command]
fn import_qr_image(state: State<'_, AppState>, data_url: String) -> Result<Profile, String> {
    use base64::Engine as _;
    let b64 = data_url
        .split_once(',')
        .map(|(_, rest)| rest)
        .unwrap_or(data_url.as_str());
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| "invalid image data".to_string())?;
    let img = image::load_from_memory(&bytes).map_err(|e| format!("cannot read image: {e}"))?;
    let gray = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    let mut decoded: Option<String> = None;
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            decoded = Some(content);
            break;
        }
    }
    let text = decoded.ok_or("no QR code found in image")?;
    let profile = if text.contains("[Interface]") {
        cyber6_core::parse_wireguard_conf("", &text).map_err(|e| e.to_string())?
    } else if let Ok(info) = cyber6_core::cloudflare::parse_masque_profile_json(&text) {
        let transport = info.transport;
        cyber6_core::cloudflare::build_masque_profile(
            transport,
            &info.private_key,
            &info.access_token,
            &cyber6_core::cloudflare::CloudflareRegistration {
                device_id: info.device_id.clone(),
                token: None,
                address_v4: Some(info.ipv4.clone()),
                address_v6: Some(info.ipv6.clone()),
                peer_public_key: info.endpoint_pub_key.clone(),
                peer_endpoint_host: None,
                peer_endpoint_v4: Some(info.endpoint_v4.clone()),
                peer_endpoint_v6: Some(info.endpoint_v6.clone()),
                peer_endpoint_ports: Vec::new(),
                client_id: None,
            },
            transport.label(),
            now_ms(),
            Some(info.effective_sni()),
        )
        .map_err(|e| e.to_string())?
    } else {
        cyber6_core::parse_link(&text).map_err(|e| e.to_string())?
    };
    insert_profile(&state, profile)
}

// ---------------------------------------------------------------------
// Tray + app entry
// ---------------------------------------------------------------------

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::TrayIconBuilder;

    let show = MenuItem::with_id(app, "show", "Show Cyber6", true, None::<&str>)?;
    let disconnect = MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &disconnect, &quit])?;

    let mut builder = TrayIconBuilder::with_id("cyber6-tray")
        .menu(&menu)
        .tooltip("Cyber6")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            "disconnect" => {
                std::thread::spawn(|| {
                    let _ = helper_call(Command::StopTunnel);
                });
            }
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    install_panic_hook();
    startup_log(&format!(
        "ui start v{} exe={}",
        env!("CARGO_PKG_VERSION"),
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "?".into())
    ));
    let result = std::panic::catch_unwind(run_inner);
    match result {
        Ok(()) => startup_log("ui exit: clean"),
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            startup_log(&format!("ui exit: panic caught at top level: {msg}"));
            // Panic hook already showed the dialog.
        }
    }
}

fn run_inner() {
    tauri::Builder::default()
        .setup(|app| {
            startup_log("setup: begin");
            // Window FIRST: nothing (helper repair, cleanup,
            // network watcher) may run before it is visible.
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
                startup_log("setup: main window shown");
            } else {
                startup_log("setup: WARNING main window not found");
            }
            let data_dir = match app.path().app_data_dir() {
                Ok(dir) => dir,
                Err(e) => {
                    startup_log(&format!("setup: app_data_dir failed ({e}); using startup log dir"));
                    startup_log_path()
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(std::env::temp_dir)
                }
            };
            let data_path = data_dir.join("data.json");
            let mut data = storage::load(&data_path).unwrap_or_else(|_| storage::default_data());
            // Android rule: Share VPN never survives a full close /
            // cold start.
            if data.settings.share_vpn || data.settings.share_http {
                data.settings.share_vpn = false;
                data.settings.share_http = false;
                let _ = storage::save(&data_path, &data);
            }
            // App entry: the helper service installs/repairs
            // itself automatically if missing, stopped or stale
            // (single UAC prompt, no manual step, no banner),
            // then other VPNs are disconnected completely +
            // Cyber6's own stale state cleaned (user order).
            // Runs off the UI thread; the frontend's first-run
            // install_helper call joins the same single flight.
            std::thread::spawn(
                || match tauri::async_runtime::block_on(ensure_helper_auto()) {
                    Ok(_) => run_entry_cleanup(),
                    Err(e) => log_stage(format!(
                        "entry cleanup deferred: helper auto-install failed ({e}); \
                         connect will retry"
                    )),
                },
            );
            app.manage(AppState {
                data: Mutex::new(data),
                data_path,
                conn: Mutex::new(ConnInfo::default()),
                ping_cancel: Arc::new(AtomicBool::new(false)),
                smart_cancel: Arc::new(AtomicBool::new(false)),
                scan_cancel: Arc::new(AtomicBool::new(false)),
                speed_cancel: Arc::new(AtomicBool::new(false)),
            });
            // Subscription auto-update: hourly check for due
            // subscriptions (Android SubAutoUpdate parity).
            {
                let handle = app.handle().clone();
                std::thread::spawn(move || loop {
                    std::thread::sleep(Duration::from_secs(3600));
                    let Some(state) = handle.try_state::<AppState>() else {
                        continue;
                    };
                    let due: Vec<String> = {
                        let data = state.data.lock().expect("state lock");
                        data.subscriptions
                            .iter()
                            .filter(|sub| {
                                sub.auto_update
                                    && sub
                                        .last_updated_at
                                        .map(|t| now_ms() - t >= 3_600_000)
                                        .unwrap_or(true)
                            })
                            .map(|sub| sub.id.clone())
                            .collect()
                    };
                    for id in due {
                        let state_ref = &*state;
                        let _ = tauri::async_runtime::block_on(update_subscription_inner(
                            state_ref, &id,
                        ));
                    }
                });
            }
            if let Err(e) = build_tray(app) {
                // Tray failure must never take the window down.
                startup_log(&format!("setup: tray build failed (non-fatal): {e}"));
            }
            spawn_network_watcher(app.handle().clone());
            startup_log("setup: done");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            import_link,
            import_wireguard_conf,
            select_profile,
            toggle_pin,
            delete_profile,
            update_settings,
            set_titlebar_theme,
            export_backup,
            import_backup,
            request_connect,
            request_disconnect,
            retry_connection,
            connection_status,
            network_info,
            profile_countries,
            ping_profiles,
            cancel_ping,
            smart_connect,
            cancel_smart,
            scan_endpoints,
            scan_sni,
            apply_scan_winner,
            cancel_scan,
            auto_scan_decision,
            speed_test,
            cancel_speed_test,
            release_kill_switch,
            update_subscription,
            add_subscription,
            delete_subscription,
            set_subscription_auto_update,
            fetch_warp,
            fetch_masque,
            export_profile,
            rename_profile,
            set_tls_fragment,
            set_masque_sni,
            cleanup_duplicates,
            cleanup_broken,
            check_update,
            download_update,
            open_url,
            usage_stats,
            pause_connection,
            resume_connection,
            switch_profile,
            import_qr_image,
            helper_status,
            install_helper,
            get_stage_log,
            clear_stage_log,
            app_picker::pick_tunnel_apps,
            app_picker::app_icon
        ])
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| {
            startup_log(&format!("tauri build failed: {e}"));
            show_fatal_dialog(&format!(
                "Cyber6 could not create its window.\n\n{e}\n\n                 If this keeps happening, reinstall Cyber6 and make sure                  the Microsoft Edge WebView2 Runtime is installed."
            ));
            std::process::exit(1);
        })
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                // Full close: Share VPN off completely (Android rule).
                if let Some(state) = app.try_state::<AppState>() {
                    let mut data = state.data.lock().expect("state lock");
                    if data.settings.share_vpn || data.settings.share_http {
                        data.settings.share_vpn = false;
                        data.settings.share_http = false;
                        let _ = state.persist(&data);
                    }
                }
            }
        });
}
