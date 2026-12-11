//! Connection state machine + health judgement, ported from the
//! Android rules (user-confirmed 2026-12-09):
//!
//! - Manually cancelling *Connecting* returns to blue **Disconnected**,
//!   never red Failed.
//! - While connected, health is judged **only by download movement**,
//!   ignoring ping (user rule 2026-12-11, superseding the
//!   10 KB/10 s + frozen-15 s thresholds): **15 s (V2Ray) / 10 s (WireGuard/MASQUE) with no
//!   download** through the config triggers recovery — V2Ray
//!   auto ping-tests and switches config if the current one
//!   failed; WireGuard/MASQUE re-scan and reconnect. Red
//!   **Connection failed** only when recovery finds nothing
//!   that works. An in-tunnel probe proving the tunnel alive
//!   (user simply idle) resets the clock and never triggers.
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
    Connected,
    Paused,
    Failed,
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
        ConnState::Connecting if owner_active => ConnectClaim::JoinInFlight,
        ConnState::Connecting => ConnectClaim::ForceCleanStale,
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
/// Download movement that resets the no-download clock — the Android
/// rule: byte-level leakage under 10 KB is not real download,
/// and upload never substitutes (only the Download card is
/// judged).
pub const MOVEMENT_BYTES: u64 = MIN_DOWNLOAD_BYTES_FIRST_WINDOW;
/// Recovery bounds: at most this many auto-recoveries per
/// connected session, at least this far apart — no loops.
pub const MAX_RECOVERIES_PER_SESSION: u32 = 3;
pub const RECOVERY_COOLDOWN_SECS: u64 = 60;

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
    match family {
        crate::models::Family::V2ray => RecoveryAction::PingAndMaybeSwitch,
        crate::models::Family::WireGuard | crate::models::Family::Masque => {
            RecoveryAction::RescanAndReconnect
        }
    }
}

/// Pure, clock-injected health tracker (seconds since session start,
/// cumulative download bytes). Testable without a real tunnel.
///
/// Counter-late-start hardening (v0.2.4): the first 10 s window is
/// anchored at the first counter sample, not at tracker creation.
/// Adapter counters can start late (adapter still settling, first
/// status poll delayed, reopen sync), and judging "under 10 KB in
/// the first 10 s" from a start time before any counter existed
/// produced false Connection Failed on working tunnels. A first
/// sample already at/over 10 KB (reopen sync onto a live tunnel)
/// counts as real download immediately. A counter reset (adapter
/// recreated, cumulative value drops) rebases instead of looking
/// frozen forever.
#[derive(Debug, Clone)]
pub struct HealthTracker {
    session_start_secs: u64,
    /// First observed cumulative value; effective download is
    /// measured from here. `None` until the first sample.
    baseline_bytes: Option<u64>,
    window_start_secs: u64,
    last_download_bytes: u64,
    /// Cumulative value at the last real movement.
    movement_anchor_bytes: u64,
    last_movement_secs: u64,
    saw_real_download: bool,
    limit_secs: u64,
}

impl HealthTracker {
    pub fn new(now_secs: u64) -> Self {
        Self::with_limit(now_secs, 15)
    }

    pub fn for_family(now_secs: u64, family: crate::models::Family) -> Self {
        Self::with_limit(now_secs, no_download_limit_secs(family))
    }

    pub fn with_limit(now_secs: u64, limit_secs: u64) -> Self {
        HealthTracker {
            session_start_secs: now_secs,
            baseline_bytes: None,
            window_start_secs: now_secs,
            last_download_bytes: 0,
            movement_anchor_bytes: 0,
            last_movement_secs: now_secs,
            saw_real_download: false,
            limit_secs,
        }
    }

    /// Real download (>= 10 KB effective) has been observed.
    /// Smart Connect's candidate health probe uses this to
    /// accept a candidate early instead of waiting out the
    /// whole first window.
    pub fn saw_real_download(&self) -> bool {
        self.saw_real_download
    }

    /// Seconds since download last moved (for LOG trigger detail).
    pub fn frozen_secs(&self, now_secs: u64) -> u64 {
        now_secs.saturating_sub(self.last_movement_secs)
    }

    /// An in-tunnel probe just proved the tunnel carries traffic
    /// even though the download counter is frozen (user idle —
    /// nothing downloading — or the counter source stalled).
    /// That is movement for health purposes: reset the frozen
    /// clock instead of red-failing a live tunnel (v0.2.9: the
    /// ~5-minute Connection failed on an idle-but-alive session).
    pub fn note_probe_success(&mut self, now_secs: u64) {
        self.last_movement_secs = now_secs;
        self.movement_anchor_bytes = self.last_download_bytes;
        self.saw_real_download = true;
    }

    /// Feed a traffic sample; returns `true` while healthy.
    pub fn sample(&mut self, now_secs: u64, download_bytes_total: u64) -> bool {
        let baseline = match self.baseline_bytes {
            Some(baseline) => baseline,
            None => {
                self.baseline_bytes = Some(download_bytes_total);
                self.window_start_secs = now_secs.max(self.session_start_secs);
                self.last_download_bytes = download_bytes_total;
                self.movement_anchor_bytes = download_bytes_total;
                self.last_movement_secs = now_secs;
                if download_bytes_total >= MIN_DOWNLOAD_BYTES_FIRST_WINDOW {
                    self.saw_real_download = true;
                }
                return true;
            }
        };
        if download_bytes_total < self.last_download_bytes {
            // Counter reset (adapter recreated / helper baseline
            // moved): keep the effective total continuous and
            // treat it as movement, never as a frozen tunnel.
            let effective_before = self.last_download_bytes.saturating_sub(baseline);
            self.baseline_bytes = Some(download_bytes_total.saturating_sub(effective_before));
            self.last_download_bytes = download_bytes_total;
            self.movement_anchor_bytes = download_bytes_total;
            self.last_movement_secs = now_secs;
            return true;
        }
        if download_bytes_total > self.last_download_bytes {
            self.last_download_bytes = download_bytes_total;
            if download_bytes_total.saturating_sub(self.movement_anchor_bytes) >= MOVEMENT_BYTES {
                self.movement_anchor_bytes = download_bytes_total;
                self.last_movement_secs = now_secs;
            }
            if download_bytes_total.saturating_sub(baseline) >= MIN_DOWNLOAD_BYTES_FIRST_WINDOW {
                self.saw_real_download = true;
            }
        }
        // No download movement for the family window (15 s
        // V2Ray / 10 s WG/MASQUE) from the first observed
        // sample, last movement, or successful probe:
        // trigger recovery.
        now_secs.saturating_sub(self.last_movement_secs) < self.limit_secs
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
        // Idle user: counter frozen, but each window judgement is
        // preceded by an in-tunnel probe; success resets the
        // clock, so 5+ idle minutes never trigger recovery.
        let mut h = HealthTracker::with_limit(0, 30);
        assert!(h.sample(0, 0));
        assert!(h.sample(3, 50_000));
        let mut t = 33;
        while t <= 333 {
            assert!(!h.sample(t, 50_000), "window judgement at {t}s");
            assert_eq!(h.frozen_secs(t), 30);
            h.note_probe_success(t);
            assert!(h.sample(t, 50_000), "probe success revives at {t}s");
            t += 30;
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
        // SMART/AUTO-SCAN off: stay on the same config, red
        // Connection Failed, never auto-switch/rescan.
        assert_eq!(
            recovery_action(Family::V2ray, false, false, 0, None),
            RecoveryAction::Fail
        );
        assert_eq!(
            recovery_action(Family::Masque, false, false, 0, None),
            RecoveryAction::Fail
        );
        // Bounded: max recoveries and cooldown both fail red
        // instead of looping forever.
        assert_eq!(
            recovery_action(Family::V2ray, false, true, MAX_RECOVERIES_PER_SESSION, None),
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
}
