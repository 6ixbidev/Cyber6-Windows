//! Smart Connect (Android `SmartConnect.kt` /
//! `SmartConnectPolicy` parity, v1.9.0).
//!
//! When the hero SMART toggle is on and the user presses Connect:
//! if no profile in the selected profile's group has a stored
//! ping, the whole group is ping-tested once first. Profiles are
//! then ordered by ping and re-tested in batches of
//! [`BATCH_SIZE`]; the lowest-ping responder in the first batch
//! that answers becomes the new selection and is dialled. A batch
//! with no responder moves to the next 20, and a failed connect
//! falls back through at most [`MAX_ATTEMPTS`] ranked candidates.
//! Existing stored pings skip the initial full-group test. Nobody
//! answering in any batch keeps the original selection, tapping
//! during testing cancels, and a manual selection/connect
//! bypasses Smart. A recovery Switch starts at the next stored
//! ping rank after the current config and wraps around.
//!
//! The policy and session state machine are pure and unit-tested
//! with fake ping/connect closures; the Tauri layer supplies the
//! real ping batch ([`crate::ping::test_batch`]) and connect call.

use crate::models::{Family, Profile};
use crate::ping::PingOutcome;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const BATCH_SIZE: usize = 20;
/// Back-compat name: one Smart batch is 20 candidates.
pub const MAX_CANDIDATES: usize = BATCH_SIZE;
pub const MAX_ATTEMPTS: usize = 3;
/// Per-batch re-ping budget (accuracy first inside a batch).
pub const BUDGET_MS: u64 = 15_000;

/// Budget for a ping phase of `count` profiles: one
/// [`BUDGET_MS`] window per 20 profiles, so an initial
/// whole-group test is never cut short just for being large.
pub fn budget_for(count: usize) -> Duration {
    let windows = count.div_ceil(BATCH_SIZE).max(1) as u64;
    Duration::from_millis(BUDGET_MS.saturating_mul(windows))
}

/// True when the group has no stored ping at all, so Smart
/// must measure the whole group once before it can rank
/// batches. Any stored ping means ranking already exists and
/// the initial full test is skipped.
pub fn needs_initial_full_test(group: &[Profile]) -> bool {
    !group.is_empty() && group.iter().all(|p| p.ping_ms.is_none())
}

/// Identity of the actual config, ignoring display/selection
/// metadata (name, ping, pin). Duplicate rows of one config
/// must not consume batch slots or connect attempts. The key
/// can contain the credential: memory only, never log it.
fn duplicate_key(p: &Profile) -> String {
    if let Some(raw) = p
        .raw_link
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        return format!("raw\0{raw}");
    }
    let params = p
        .params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\0");
    format!(
        "{:?}\0{}\0{}\0{}\0{}",
        p.protocol,
        p.server.to_ascii_lowercase(),
        p.port,
        p.credential.as_deref().unwrap_or_default(),
        params
    )
}

/// Drop duplicate configs (and duplicate ids), keeping the
/// first occurrence in the given order.
pub fn dedupe_profiles(profiles: &[Profile]) -> Vec<Profile> {
    let mut ids = HashSet::new();
    let mut keys = HashSet::new();
    profiles
        .iter()
        .filter(|p| ids.insert(p.id.clone()) && keys.insert(duplicate_key(p)))
        .cloned()
        .collect()
}

/// Whole group ordered by ping (stored, or `fresh` outcomes
/// when given), fastest first, no-ping last in stable list
/// order, duplicates removed after sorting so the best-ranked
/// copy of a config is the one kept.
pub fn ping_ranked(
    group: &[Profile],
    fresh: Option<&HashMap<String, PingOutcome>>,
) -> Vec<Profile> {
    let mut indexed: Vec<(usize, Profile)> = group.iter().cloned().enumerate().collect();
    indexed.sort_by_key(|(i, p)| {
        let ms = match fresh {
            Some(outcomes) => outcomes.get(&p.id).and_then(|o| o.delay_ms()),
            None => p.ping_ms,
        };
        match ms {
            Some(ms) => (0u8, ms, *i),
            None => (1u8, u32::MAX, *i),
        }
    });
    dedupe_profiles(&indexed.into_iter().map(|(_, p)| p).collect::<Vec<_>>())
}

/// Ranked profiles split into Smart batches of [`BATCH_SIZE`].
pub fn batches(ranked: &[Profile]) -> Vec<Vec<Profile>> {
    ranked.chunks(BATCH_SIZE).map(|c| c.to_vec()).collect()
}

/// Switch order: start at the next ping rank after `current_id`
/// in the ping-ranked group, wrap to the top, and skip the
/// current config and its duplicates. When the current config
/// is not ranked (no stored ping / not in group), the order is
/// simply best-first excluding it.
pub fn next_rank_order(ranked: &[Profile], current_id: &str) -> Vec<Profile> {
    let current_key = ranked
        .iter()
        .find(|p| p.id == current_id)
        .map(duplicate_key);
    let start = ranked
        .iter()
        .position(|p| p.id == current_id)
        .map(|i| i + 1)
        .unwrap_or(0);
    ranked
        .iter()
        .cycle()
        .skip(start)
        .take(ranked.len())
        .filter(|p| p.id != current_id && current_key.as_deref() != Some(duplicate_key(p).as_str()))
        .cloned()
        .collect()
}

/// Switch batches: [`next_rank_order`] split into 20s.
pub fn switch_batches(ranked: &[Profile], current_id: &str) -> Vec<Vec<Profile>> {
    batches(&next_rank_order(ranked, current_id))
}

/// Profiles in the selected profile's group: same family and same
/// subscription (manual profiles form their own group), matching
/// Android's group-filtered candidate pool.
pub fn group_of<'a>(selected: &Profile, all: &'a [Profile]) -> Vec<&'a Profile> {
    all.iter()
        .filter(|p| p.family == selected.family && p.subscription_id == selected.subscription_id)
        .collect()
}

/// First Smart batch for `selected`'s group by stored ping.
/// (The config list UI keeps the selected config first; Smart
/// testing itself is purely ping-ranked batches.)
pub fn candidates(_selected: &Profile, group: &[Profile]) -> Vec<Profile> {
    ping_ranked(group, None)
        .into_iter()
        .take(BATCH_SIZE)
        .collect()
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
    let mut seen = HashSet::new();
    responders
        .into_iter()
        .filter(|(_, id, _)| seen.insert(id.clone()))
        .map(|(_, id, ms)| (id, ms))
        .collect()
}

/// Connect attempts in order: the ranked responders (at most
/// [`MAX_ATTEMPTS`]), or the original selection when nobody
/// answered.
pub fn attempt_plan(ranked: &[(String, u32)], selected_id: &str) -> Vec<String> {
    if ranked.is_empty() {
        return vec![selected_id.to_string()];
    }
    let mut seen = HashSet::new();
    ranked
        .iter()
        .filter(|(id, _)| seen.insert(id.clone()))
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
/// in the Tauri layer, fakes in tests). `ping` receives one
/// phase's profile list and its budget and must honour both the
/// budget and `cancel`; it is called once for the initial
/// whole-group test (only when no stored ping exists), then
/// once per 20-profile batch until a batch answers. `connect`
/// dials one profile and reports success/failure. The winner
/// is reported in `connected_id` so the caller can persist it
/// as the selection.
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
    let cancelled_result = |ranked_list: Vec<(String, u32)>| SmartResult {
        connected_id: None,
        ranked: ranked_list,
        attempted: Vec::new(),
        cancelled: true,
        last_error: None,
    };
    if cancel.load(Ordering::SeqCst) {
        return cancelled_result(Vec::new());
    }
    // Phase 1 (only with no stored ping anywhere): measure the
    // whole group once so batches can be ping-ranked.
    let ranked_group = if needs_initial_full_test(group) {
        let outcomes = ping(group, budget_for(group.len()), cancel);
        if cancel.load(Ordering::SeqCst) {
            return cancelled_result(Vec::new());
        }
        ping_ranked(group, Some(&outcomes))
    } else {
        ping_ranked(group, None)
    };
    // Phase 2: re-ping batches of 20 in ping order; the first
    // batch with a responder decides, a silent batch moves on.
    let mut session = SmartSession::new(&selected.id);
    let mut ranked_list: Vec<(String, u32)> = Vec::new();
    let mut next: Option<String> = None;
    for batch in batches(&ranked_group) {
        let outcomes = ping(&batch, budget_for(batch.len()), cancel);
        if cancel.load(Ordering::SeqCst) {
            session.cancel();
            return cancelled_result(ranked(&batch, &outcomes));
        }
        ranked_list = ranked(&batch, &outcomes);
        if !ranked_list.is_empty() {
            next = session.on_outcomes(&batch, &outcomes);
            break;
        }
    }
    if next.is_none() && ranked_list.is_empty() {
        // No batch answered: dial the original selection.
        next = session.on_outcomes(&[], &HashMap::new());
    }
    let mut attempted = Vec::new();
    let mut last_error = None;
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
            credential: Some(id.into()),
            params: BTreeMap::new(),
            raw_link: None,
            subscription_id: sub.map(|s| s.to_string()),
            ping_ms,
            created_at: 0,
            tls_fragment: Default::default(),
            last_scan_at_ms: None,
            pinned: false,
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
    fn candidates_first_batch_by_stored_ping_capped() {
        let selected = profile("sel", Some(900), Some("s1"));
        let mut group = vec![selected.clone()];
        for i in 0..30 {
            group.push(profile(&format!("p{i}"), Some(100 + i), Some("s1")));
        }
        group.push(profile("untested", None, Some("s1")));
        let cands = candidates(&selected, &group);
        assert_eq!(cands.len(), MAX_CANDIDATES);
        assert_eq!(cands[0].id, "p0"); // lowest stored ping first
        assert_eq!(cands[1].id, "p1");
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
    #[test]
    fn initial_full_test_only_when_no_stored_ping() {
        assert!(needs_initial_full_test(&[profile("a", None, None)]));
        assert!(!needs_initial_full_test(&[
            profile("a", None, None),
            profile("b", Some(10), None)
        ]));
        assert!(!needs_initial_full_test(&[]));
        assert_eq!(budget_for(1), Duration::from_millis(BUDGET_MS));
        assert_eq!(budget_for(41), Duration::from_millis(BUDGET_MS * 3));
    }

    #[test]
    fn run_smart_initial_full_then_top20_repings_next_batch() {
        // 45 configs, no stored ping: initial test ranks p44
        // best .. p0 worst; top-20 batch all fail on re-ping,
        // second batch answers and its fastest wins.
        let selected = profile("p0", None, None);
        let group: Vec<Profile> = (0..45)
            .map(|i| profile(&format!("p{i}"), None, None))
            .collect();
        let cancel = AtomicBool::new(false);
        let mut calls: Vec<Vec<String>> = Vec::new();
        let result = run_smart(
            &selected,
            &group,
            &cancel,
            |profiles, _, _| {
                calls.push(profiles.iter().map(|p| p.id.clone()).collect());
                if calls.len() == 1 {
                    // Initial: p44 fastest.
                    profiles
                        .iter()
                        .map(|p| {
                            let n: u32 = p.id[1..].parse().unwrap();
                            (p.id.clone(), PingOutcome::Delay { ms: 1000 - n })
                        })
                        .collect()
                } else if calls.len() == 2 {
                    profiles
                        .iter()
                        .map(|p| (p.id.clone(), PingOutcome::Failed { reason: "x".into() }))
                        .collect()
                } else {
                    profiles
                        .iter()
                        .map(|p| {
                            let n: u32 = p.id[1..].parse().unwrap();
                            (p.id.clone(), PingOutcome::Delay { ms: 500 - n })
                        })
                        .collect()
                }
            },
            |_| Ok(()),
        );
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].len(), 45); // whole group first
        assert_eq!(calls[1][0], "p44"); // top 20 by initial ping
        assert_eq!(calls[1].len(), 20);
        assert_eq!(calls[2].len(), 20); // next batch
        assert_eq!(result.connected_id.as_deref(), Some("p24"));
    }

    #[test]
    fn run_smart_stored_pings_skip_initial_and_batch_by_rank() {
        let selected = profile("sel", Some(900), None);
        let mut group = vec![selected.clone()];
        for i in 0..25 {
            group.push(profile(&format!("p{i}"), Some(100 + i), None));
        }
        let cancel = AtomicBool::new(false);
        let mut calls = 0;
        let result = run_smart(
            &selected,
            &group,
            &cancel,
            |profiles, _, _| {
                calls += 1;
                assert_eq!(profiles.len(), 20);
                assert_eq!(profiles[0].id, "p0");
                outcomes(&[("p0", Some(50)), ("p1", Some(60))])
            },
            |_| Ok(()),
        );
        assert_eq!(calls, 1); // no initial full test
        assert_eq!(result.connected_id.as_deref(), Some("p0"));
    }

    #[test]
    fn switch_next_rank_wraps_and_skips_duplicates() {
        let mut dup = profile("dup", Some(150), None);
        dup.credential = Some("b".into());
        dup.server = "srv.example.com".into();
        let group = vec![
            profile("a", Some(100), None),
            profile("b", Some(200), None),
            dup,
            profile("c", Some(300), None),
        ];
        let ranked_group = ping_ranked(&group, None);
        // dup is the same config as b (kept, better ping); b dropped.
        let ids: Vec<&str> = ranked_group.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "dup", "c"]);
        // Switch from c wraps to a, then dup; never c itself.
        let order: Vec<String> = next_rank_order(&ranked_group, "c")
            .iter()
            .map(|p| p.id.clone())
            .collect();
        assert_eq!(order, vec!["a", "dup"]);
        // Switch from a goes to next rank, not back to best.
        let order: Vec<String> = next_rank_order(&ranked_group, "a")
            .iter()
            .map(|p| p.id.clone())
            .collect();
        assert_eq!(order, vec!["dup", "c"]);
        assert_eq!(switch_batches(&ranked_group, "a").len(), 1);
    }
}
