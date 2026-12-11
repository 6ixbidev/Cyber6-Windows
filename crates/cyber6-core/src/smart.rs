//! Smart Connect (Android `SmartConnect.kt` /
//! `SmartConnectPolicy` parity, v1.9.0).
//!
//! When the hero SMART toggle is on and the user presses Connect,
//! up to [`MAX_CANDIDATES`] profiles from the selected profile's
//! group are ping-tested (selected always included, the rest
//! prioritised by last stored ping), the lowest-ping responder
//! becomes the new selection and is dialled, and a failed connect
//! falls back through at most [`MAX_ATTEMPTS`] ranked candidates.
//! The test phase is capped by [`BUDGET_MS`] (accuracy first —
//! candidates are never cut for speed inside that budget), nobody
//! answering keeps the original selection, tapping during testing
//! cancels, and a manual selection/connect bypasses Smart.
//!
//! The policy and session state machine are pure and unit-tested
//! with fake ping/connect closures; the Tauri layer supplies the
//! real ping batch ([`crate::ping::test_batch`]) and connect call.

use crate::models::{Family, Profile};
use crate::ping::PingOutcome;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const MAX_CANDIDATES: usize = 20;
pub const MAX_ATTEMPTS: usize = 3;
pub const BUDGET_MS: u64 = 15_000;

/// Profiles in the selected profile's group: same family and same
/// subscription (manual profiles form their own group), matching
/// Android's group-filtered candidate pool.
pub fn group_of<'a>(selected: &Profile, all: &'a [Profile]) -> Vec<&'a Profile> {
    all.iter()
        .filter(|p| p.family == selected.family && p.subscription_id == selected.subscription_id)
        .collect()
}

/// Candidates: selected first, then stored-ping ascending,
/// untested/failed (no stored ping) last — capped at
/// [`MAX_CANDIDATES`]. Android distinguishes untested (-1) from
/// failed (<-1); the Windows model stores only `Option<u32>`, so
/// both share the tail, in stable list order.
pub fn candidates(selected: &Profile, group: &[Profile]) -> Vec<Profile> {
    let mut others: Vec<&Profile> = group.iter().filter(|p| p.id != selected.id).collect();
    others.sort_by_key(|p| match p.ping_ms {
        Some(ms) => (0u8, ms),
        None => (1u8, u32::MAX),
    });
    let mut out = vec![selected.clone()];
    out.extend(others.into_iter().cloned());
    out.truncate(MAX_CANDIDATES);
    out
}

/// Responders ranked by measured delay, fastest first. Ties keep
/// candidate order (selected first), as on Android.
pub fn ranked(
    candidates: &[Profile],
    outcomes: &HashMap<String, PingOutcome>,
) -> Vec<(String, u32)> {
    let mut responders: Vec<(usize, String, u32)> = candidates
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            outcomes
                .get(&p.id)
                .and_then(|o| o.delay_ms())
                .map(|ms| (i, p.id.clone(), ms))
        })
        .collect();
    responders.sort_by_key(|(i, _, ms)| (*ms, *i));
    responders.into_iter().map(|(_, id, ms)| (id, ms)).collect()
}

/// Connect attempts in order: the ranked responders (at most
/// [`MAX_ATTEMPTS`]), or the original selection when nobody
/// answered.
pub fn attempt_plan(ranked: &[(String, u32)], selected_id: &str) -> Vec<String> {
    if ranked.is_empty() {
        return vec![selected_id.to_string()];
    }
    ranked
        .iter()
        .take(MAX_ATTEMPTS)
        .map(|(id, _)| id.clone())
        .collect()
}

/// Whether a connect press goes through Smart at all. A manual
/// selection (tapping a config / explicit connect-this) bypasses
/// Smart even when the toggle is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectPath {
    Direct,
    Smart,
}

pub fn decide(smart_on: bool, family: Family, manual_selection: bool) -> ConnectPath {
    if smart_on && family == Family::V2ray && !manual_selection {
        ConnectPath::Smart
    } else {
        ConnectPath::Direct
    }
}

/// Pure session state machine: Testing → Connecting(attempt n) →
/// Connected / Exhausted, with cancel honoured during testing
/// (returns to Disconnected, never Failed — Android rule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "camelCase")]
pub enum SmartPhase {
    Testing,
    Connecting { profile_id: String, attempt: usize },
    Connected { profile_id: String },
    Exhausted,
    Cancelled,
}

#[derive(Debug, Clone)]
pub struct SmartSession {
    selected_id: String,
    attempts: Vec<String>,
    attempt_index: usize,
    pub phase: SmartPhase,
}

impl SmartSession {
    pub fn new(selected_id: &str) -> Self {
        SmartSession {
            selected_id: selected_id.to_string(),
            attempts: Vec::new(),
            attempt_index: 0,
            phase: SmartPhase::Testing,
        }
    }

    /// Ping outcomes arrived: build the attempt plan and move to
    /// the first connect. Returns the profile to dial.
    pub fn on_outcomes(
        &mut self,
        candidates: &[Profile],
        outcomes: &HashMap<String, PingOutcome>,
    ) -> Option<String> {
        if self.phase != SmartPhase::Testing {
            return None;
        }
        self.attempts = attempt_plan(&ranked(candidates, outcomes), &self.selected_id);
        self.attempt_index = 0;
        self.current_attempt()
    }

    fn current_attempt(&mut self) -> Option<String> {
        match self.attempts.get(self.attempt_index) {
            Some(id) => {
                self.phase = SmartPhase::Connecting {
                    profile_id: id.clone(),
                    attempt: self.attempt_index + 1,
                };
                Some(id.clone())
            }
            None => {
                self.phase = SmartPhase::Exhausted;
                None
            }
        }
    }

    /// The current connect failed: next ranked candidate, or
    /// Exhausted after [`MAX_ATTEMPTS`].
    pub fn on_connect_failed(&mut self) -> Option<String> {
        if !matches!(self.phase, SmartPhase::Connecting { .. }) {
            return None;
        }
        self.attempt_index += 1;
        self.current_attempt()
    }

    pub fn on_connect_succeeded(&mut self) {
        if let SmartPhase::Connecting { profile_id, .. } = &self.phase {
            self.phase = SmartPhase::Connected {
                profile_id: profile_id.clone(),
            };
        }
    }

    /// Tap during testing (or connecting) cancels the whole flow.
    pub fn cancel(&mut self) {
        if matches!(
            self.phase,
            SmartPhase::Testing | SmartPhase::Connecting { .. }
        ) {
            self.phase = SmartPhase::Cancelled;
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.phase == SmartPhase::Cancelled
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartResult {
    /// Profile that connected, if any.
    pub connected_id: Option<String>,
    /// Ranked responders (id, ms), fastest first.
    pub ranked: Vec<(String, u32)>,
    /// Attempts actually dialled, in order.
    pub attempted: Vec<String>,
    pub cancelled: bool,
    /// Last connect error when every attempt failed.
    pub last_error: Option<String>,
}

/// Orchestration over injected ping/connect closures (real ones
/// in the Tauri layer, fakes in tests). `ping` receives the
/// candidate list and the remaining budget and must honour both
/// the budget and `cancel`; `connect` dials one profile and
/// reports success/failure. The winner is reported in
/// `connected_id` so the caller can persist it as the selection.
pub fn run_smart<P, C>(
    selected: &Profile,
    group: &[Profile],
    cancel: &AtomicBool,
    mut ping: P,
    mut connect: C,
) -> SmartResult
where
    P: FnMut(&[Profile], Duration, &AtomicBool) -> HashMap<String, PingOutcome>,
    C: FnMut(&str) -> Result<(), String>,
{
    let cands = candidates(selected, group);
    let mut session = SmartSession::new(&selected.id);
    if cancel.load(Ordering::SeqCst) {
        session.cancel();
        return SmartResult {
            connected_id: None,
            ranked: Vec::new(),
            attempted: Vec::new(),
            cancelled: true,
            last_error: None,
        };
    }
    let outcomes = ping(&cands, Duration::from_millis(BUDGET_MS), cancel);
    let ranked_list = ranked(&cands, &outcomes);
    if cancel.load(Ordering::SeqCst) {
        session.cancel();
        return SmartResult {
            connected_id: None,
            ranked: ranked_list,
            attempted: Vec::new(),
            cancelled: true,
            last_error: None,
        };
    }
    let mut attempted = Vec::new();
    let mut last_error = None;
    let mut next = session.on_outcomes(&cands, &outcomes);
    while let Some(id) = next {
        if cancel.load(Ordering::SeqCst) {
            session.cancel();
            break;
        }
        attempted.push(id.clone());
        match connect(&id) {
            Ok(()) => {
                session.on_connect_succeeded();
                return SmartResult {
                    connected_id: Some(id),
                    ranked: ranked_list,
                    attempted,
                    cancelled: false,
                    last_error: None,
                };
            }
            Err(e) => {
                last_error = Some(e);
                next = session.on_connect_failed();
            }
        }
    }
    SmartResult {
        connected_id: None,
        ranked: ranked_list,
        attempted,
        cancelled: session.is_cancelled(),
        last_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Protocol;
    use std::collections::BTreeMap;

    fn profile(id: &str, ping_ms: Option<u32>, sub: Option<&str>) -> Profile {
        Profile {
            id: id.into(),
            name: id.into(),
            family: Family::V2ray,
            protocol: Protocol::Vless,
            server: "srv.example.com".into(),
            port: 443,
            credential: None,
            params: BTreeMap::new(),
            raw_link: None,
            subscription_id: sub.map(|s| s.to_string()),
            ping_ms,
            created_at: 0,
            tls_fragment: Default::default(),
            last_scan_at_ms: None,
        }
    }

    fn outcomes(pairs: &[(&str, Option<u32>)]) -> HashMap<String, PingOutcome> {
        pairs
            .iter()
            .map(|(id, ms)| {
                (
                    id.to_string(),
                    match ms {
                        Some(ms) => PingOutcome::Delay { ms: *ms },
                        None => PingOutcome::Failed {
                            reason: "timeout".into(),
                        },
                    },
                )
            })
            .collect()
    }

    #[test]
    fn candidates_selected_first_stored_ping_priority_capped() {
        let selected = profile("sel", Some(900), Some("s1"));
        let mut group = vec![selected.clone()];
        for i in 0..30 {
            group.push(profile(&format!("p{i}"), Some(100 + i), Some("s1")));
        }
        group.push(profile("untested", None, Some("s1")));
        let cands = candidates(&selected, &group);
        assert_eq!(cands.len(), MAX_CANDIDATES);
        assert_eq!(cands[0].id, "sel");
        assert_eq!(cands[1].id, "p0"); // lowest stored ping next
        assert!(cands.iter().all(|p| p.id != "untested")); // tail cut by cap
    }

    #[test]
    fn group_is_same_family_and_subscription() {
        let selected = profile("sel", None, Some("s1"));
        let mut wg = profile("wg", None, Some("s1"));
        wg.family = Family::WireGuard;
        let all = vec![
            selected.clone(),
            profile("a", None, Some("s1")),
            profile("b", None, Some("s2")),
            wg,
        ];
        let ids: Vec<&str> = group_of(&selected, &all)
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(ids, vec!["sel", "a"]);
    }

    #[test]
    fn ranked_and_attempt_plan() {
        let cands = vec![
            profile("sel", None, None),
            profile("a", None, None),
            profile("b", None, None),
            profile("c", None, None),
            profile("d", None, None),
        ];
        let out = outcomes(&[
            ("sel", Some(300)),
            ("a", Some(100)),
            ("b", None),
            ("c", Some(200)),
            ("d", Some(50)),
        ]);
        let r = ranked(&cands, &out);
        assert_eq!(
            r,
            vec![
                ("d".to_string(), 50),
                ("a".to_string(), 100),
                ("c".to_string(), 200),
                ("sel".to_string(), 300),
            ]
        );
        assert_eq!(attempt_plan(&r, "sel"), vec!["d", "a", "c"]);
        // Nobody answered -> original selection.
        assert_eq!(attempt_plan(&[], "sel"), vec!["sel"]);
    }

    #[test]
    fn decide_manual_bypasses_smart() {
        assert_eq!(decide(true, Family::V2ray, false), ConnectPath::Smart);
        assert_eq!(decide(true, Family::V2ray, true), ConnectPath::Direct);
        assert_eq!(decide(false, Family::V2ray, false), ConnectPath::Direct);
        assert_eq!(decide(true, Family::WireGuard, false), ConnectPath::Direct);
    }

    #[test]
    fn run_smart_picks_lowest_and_falls_back() {
        let selected = profile("sel", None, None);
        let group = vec![
            selected.clone(),
            profile("a", None, None),
            profile("b", None, None),
        ];
        let cancel = AtomicBool::new(false);
        let result = run_smart(
            &selected,
            &group,
            &cancel,
            |_, budget, _| {
                assert_eq!(budget, Duration::from_millis(BUDGET_MS));
                outcomes(&[("sel", Some(300)), ("a", Some(100)), ("b", Some(200))])
            },
            |id| {
                if id == "a" {
                    Err("boom".to_string())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result.connected_id.as_deref(), Some("b"));
        assert_eq!(result.attempted, vec!["a", "b"]);
        assert!(!result.cancelled);
    }

    #[test]
    fn run_smart_none_answered_dials_original() {
        let selected = profile("sel", None, None);
        let group = vec![selected.clone(), profile("a", None, None)];
        let cancel = AtomicBool::new(false);
        let result = run_smart(
            &selected,
            &group,
            &cancel,
            |_, _, _| outcomes(&[("sel", None), ("a", None)]),
            |_| Ok(()),
        );
        assert_eq!(result.connected_id.as_deref(), Some("sel"));
        assert_eq!(result.attempted, vec!["sel"]);
    }

    #[test]
    fn run_smart_cancel_during_testing() {
        let selected = profile("sel", None, None);
        let group = vec![selected.clone()];
        let cancel = AtomicBool::new(false);
        let result = run_smart(
            &selected,
            &group,
            &cancel,
            |_, _, cancel| {
                cancel.store(true, Ordering::SeqCst); // tap mid-test
                outcomes(&[("sel", Some(10))])
            },
            |_| panic!("must not dial after cancel"),
        );
        assert!(result.cancelled);
        assert!(result.attempted.is_empty());
    }

    #[test]
    fn session_exhausts_after_three_attempts() {
        let cands: Vec<Profile> = ["sel", "a", "b", "c", "d"]
            .iter()
            .map(|id| profile(id, None, None))
            .collect();
        let out = outcomes(&[
            ("sel", Some(500)),
            ("a", Some(100)),
            ("b", Some(200)),
            ("c", Some(300)),
            ("d", Some(400)),
        ]);
        let mut session = SmartSession::new("sel");
        assert_eq!(session.on_outcomes(&cands, &out).as_deref(), Some("a"));
        assert_eq!(session.on_connect_failed().as_deref(), Some("b"));
        assert_eq!(session.on_connect_failed().as_deref(), Some("c"));
        assert_eq!(session.on_connect_failed(), None);
        assert_eq!(session.phase, SmartPhase::Exhausted);
    }
}
