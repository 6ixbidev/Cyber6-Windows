//! Per-process tunnel policy: pure validation + WFP filter plan.
//!
//! Input is the helper protocol's `processRules`: ordered
//! `RouteKind::Process` rules extracted by
//! `cyber6_core::generate::split_process_rules` for engines that
//! cannot see the originating process (Xray via tun2socks,
//! MASQUE via usque nativetun). sing-box profiles must NOT send
//! these: their in-config `process_name` rules are real routing.
//!
//! # What WFP enforcement can and cannot do (honest limits)
//! The Windows layer installs app-id filters on
//! `ALE_AUTH_CONNECT_V4/V6` in a dynamic session (same pattern
//! as the kill switch):
//! - `Proxy` rule -> block the app on every interface *except*
//!   the tunnel adapter. The app can only egress via the
//!   tunnel: leak prevention for a must-tunnel app. It does not
//!   force other apps direct (routes still capture them), so
//!   ONLY_SELECTED as a whole is only fully realised on
//!   sing-box; on Xray/MASQUE the selected apps are guaranteed
//!   tunnelled and the rest follow the normal tunnel routes.
//! - `Direct` rule -> block the app *on* the tunnel adapter.
//!   WFP cannot reroute an already-routed connection to the
//!   physical interface (connect redirection needs a kernel
//!   callout driver, which Cyber6 does not ship), so a Direct
//!   app's tunnel-routed connects fail rather than bypass.
//!   This is enforcement of "never via tunnel", not bypass
//!   routing; true EXCEPT_SELECTED bypass exists on sing-box.
//! - `Block` rule -> block the app on all interfaces.
//!
//! The coordinator/UI must present those semantics as-is for
//! Xray/MASQUE instead of claiming Android-identical per-app
//! routing. Nothing here silently drops a rule: conflicts and
//! malformed names are validation errors before any filter is
//! installed.
//!
//! Process identity: a rule value is either a basename
//! (`chrome.exe`, resolved against running processes at apply
//! time by the Windows layer) or a full exe path
//! (`C:\...\chrome.exe`, preferred: it also covers future
//! launches). A basename that matches no running process fails
//! the start honestly rather than installing nothing.

use cyber6_core::models::{RouteAction, RouteKind, RoutingRule};

/// Cap on process rules per session (filter-count sanity).
pub const MAX_PROCESS_RULES: usize = 64;
/// Cap for a rule value: generous enough for long Windows
/// paths picked in File Explorer (matches cyber6-core's
/// `validate_process_value`).
pub const MAX_PROCESS_LEN: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterKind {
    /// Block on the tunnel adapter only (Direct rule).
    BlockOnTunnel,
    /// Block on every interface except the tunnel (Proxy rule).
    BlockOffTunnel,
    /// Block everywhere (Block rule).
    BlockAll,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFilter {
    /// Rule value as supplied (basename or full path).
    pub process: String,
    pub action: RouteAction,
    pub kind: FilterKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessPolicyError {
    TooManyRules { len: usize },
    NotProcessRule,
    InvalidProcess(String),
    ConflictingRules(String),
}

impl std::fmt::Display for ProcessPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProcessPolicyError::TooManyRules { len } => {
                write!(f, "too many process rules: {len} (max {MAX_PROCESS_RULES})")
            }
            ProcessPolicyError::NotProcessRule => {
                write!(f, "processRules must all be process-kind rules")
            }
            ProcessPolicyError::InvalidProcess(v) => {
                write!(f, "invalid process name/path: {v:?}")
            }
            ProcessPolicyError::ConflictingRules(v) => {
                write!(f, "conflicting process rules for {v:?}")
            }
        }
    }
}
impl std::error::Error for ProcessPolicyError {}

/// Validate one process value: basename or full path, no
/// wildcards/quotes/control characters, non-empty basename.
/// Returns the trimmed value.
pub fn validate_process_value(raw: &str) -> Result<String, ProcessPolicyError> {
    let value = raw.trim();
    let basename = value.rsplit(['\\', '/']).next().unwrap_or("");
    if value.is_empty()
        || value.len() > MAX_PROCESS_LEN
        || basename.is_empty()
        || basename == "."
        || basename == ".."
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '*' | '?' | '<' | '>' | '|' | '"'))
    {
        return Err(ProcessPolicyError::InvalidProcess(raw.to_string()));
    }
    Ok(value.to_string())
}

/// True when the value carries a directory part (WFP app-id can
/// be derived directly; basenames need running-process lookup).
pub fn is_path(value: &str) -> bool {
    value.contains('\\') || value.contains('/')
}

/// Basename of a process value, for name matching.
pub fn basename(value: &str) -> &str {
    value.rsplit(['\\', '/']).next().unwrap_or(value)
}

/// Same-app test for two rule values, case-insensitive:
/// identical values, or a bare name against a path with that
/// basename (the name matches that exe wherever it lives).
/// Two paths with the same basename in different folders are
/// different apps (distinct WFP app-ids).
fn same_app(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    match (is_path(a), is_path(b)) {
        (false, true) => a.eq_ignore_ascii_case(basename(b)),
        (true, false) => basename(a).eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// Validate + plan: deduplicates same-app rules
/// (case-insensitive; a path wins over a bare name for the
/// same app, since it also covers future launches), rejects
/// the same app with two different actions. Order is
/// first-seen.
pub fn plan(rules: &[RoutingRule]) -> Result<Vec<PlannedFilter>, ProcessPolicyError> {
    if rules.len() > MAX_PROCESS_RULES {
        return Err(ProcessPolicyError::TooManyRules { len: rules.len() });
    }
    let mut out: Vec<PlannedFilter> = Vec::new();
    for rule in rules {
        if rule.kind != RouteKind::Process {
            return Err(ProcessPolicyError::NotProcessRule);
        }
        let process = validate_process_value(&rule.value)?;
        if let Some(existing) = out.iter_mut().find(|f| same_app(&f.process, &process)) {
            if existing.action != rule.action {
                return Err(ProcessPolicyError::ConflictingRules(process));
            }
            if is_path(&process) && !is_path(&existing.process) {
                existing.process = process;
            }
            continue;
        }
        let kind = match rule.action {
            RouteAction::Direct => FilterKind::BlockOnTunnel,
            RouteAction::Proxy => FilterKind::BlockOffTunnel,
            RouteAction::Block => FilterKind::BlockAll,
        };
        out.push(PlannedFilter {
            process,
            action: rule.action,
            kind,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(value: &str, action: RouteAction) -> RoutingRule {
        RoutingRule {
            kind: RouteKind::Process,
            value: value.to_string(),
            action,
        }
    }

    #[test]
    fn plan_maps_actions_to_filter_kinds() {
        let planned = plan(&[
            rule("chrome.exe", RouteAction::Direct),
            rule(r"C:\Games\game.exe", RouteAction::Proxy),
            rule("bad.exe", RouteAction::Block),
        ])
        .unwrap();
        assert_eq!(planned[0].kind, FilterKind::BlockOnTunnel);
        assert_eq!(planned[1].kind, FilterKind::BlockOffTunnel);
        assert_eq!(planned[2].kind, FilterKind::BlockAll);
        assert!(is_path(&planned[1].process));
        assert!(!is_path(&planned[0].process));
        assert_eq!(basename(&planned[1].process), "game.exe");
        assert!(plan(&[]).unwrap().is_empty());
    }

    #[test]
    fn plan_dedupes_and_rejects_conflicts_and_junk() {
        let planned = plan(&[
            rule("chrome.exe", RouteAction::Proxy),
            rule("CHROME.EXE", RouteAction::Proxy),
        ])
        .unwrap();
        assert_eq!(planned.len(), 1);
        assert!(matches!(
            plan(&[
                rule("chrome.exe", RouteAction::Proxy),
                rule("chrome.exe", RouteAction::Direct),
            ]),
            Err(ProcessPolicyError::ConflictingRules(_))
        ));
        for bad in ["", "  ", "*.exe", "a|b.exe", r"C:\dir\", ".."] {
            assert!(
                plan(&[rule(bad, RouteAction::Proxy)]).is_err(),
                "{bad:?} must be rejected"
            );
        }
        let domain = RoutingRule {
            kind: RouteKind::Domain,
            value: "example.com".into(),
            action: RouteAction::Direct,
        };
        assert!(matches!(
            plan(&[domain]),
            Err(ProcessPolicyError::NotProcessRule)
        ));
        let many: Vec<_> = (0..=MAX_PROCESS_RULES)
            .map(|i| rule(&format!("p{i}.exe"), RouteAction::Proxy))
            .collect();
        assert!(matches!(
            plan(&many),
            Err(ProcessPolicyError::TooManyRules { .. })
        ));
    }

    #[test]
    fn plan_name_and_path_same_app_dedupe_path_wins() {
        // Bare name + picked path for the same exe, same action:
        // one filter, and the path (future launches) wins.
        let planned = plan(&[
            rule("game.exe", RouteAction::Proxy),
            rule(r"C:\Games\GAME.EXE", RouteAction::Proxy),
            rule(r"D:\Other\game.exe", RouteAction::Proxy),
        ])
        .unwrap();
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].process, r"C:\Games\GAME.EXE");
        assert_eq!(planned[1].process, r"D:\Other\game.exe");
        // Same app, different actions: conflict, not a silent pick.
        assert!(matches!(
            plan(&[
                rule("game.exe", RouteAction::Direct),
                rule(r"C:\Games\game.exe", RouteAction::Proxy),
            ]),
            Err(ProcessPolicyError::ConflictingRules(_))
        ));
    }
}
