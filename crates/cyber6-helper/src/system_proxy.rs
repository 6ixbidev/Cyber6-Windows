//! System-proxy (WinINET) save/apply/restore decision logic — pure
//! and platform-free; the registry mechanics live in
//! `windows::system_proxy` (cfg(windows)).
//!
//! # Hive boundary (why this is not plain HKCU)
//! The helper runs as SYSTEM, so its HKCU is the SYSTEM profile, not
//! the desktop user's. Writing there would silently do nothing for
//! the user. The correct target is the *requesting* user's hive:
//! `HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\
//! Internet Settings`, where the SID comes from impersonating the
//! named-pipe client (`ImpersonateNamedPipeClient` -> thread token ->
//! `TokenUser`), never from client-supplied data. The pipe ACL
//! already restricts clients to Interactive Logon; the SID is
//! additionally validated ([`is_plausible_user_sid`]) so a service
//! account can never be targeted. Impersonation is reverted
//! immediately after reading the SID — no tunnel operation ever runs
//! as the user.
//!
//! One step the helper cannot do from session 0: notifying running
//! apps. The app must broadcast the WinINET settings change after a
//! successful set/restore (see `windows::system_proxy` docs for the
//! exact call); newly started apps pick the registry values up
//! regardless.
//!
//! # Crash safety
//! Before any registry value is changed, the previous values are
//! persisted to a state file (helper runtime dir, SYSTEM-writable)
//! and fsynced ([`persist_saved_state`]). Restore writes the saved
//! values back and only then deletes the state file. If the helper
//! or machine dies mid-proxy-mode, the leftover state file is found
//! on next helper startup and restored then
//! (`TunnelManager::recover_on_startup`). If the user's hive is not
//! loaded yet at boot, restore fails honestly and the file is kept
//! for the next attempt (app startup sends `RestoreSystemProxy`).

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

/// Registry values under `...\Internet Settings` that Cyber6 touches.
/// `None` = value absent (restore deletes it again, byte-for-byte
/// the previous state, including "was absent").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyValues {
    /// `ProxyEnable` (DWORD).
    pub proxy_enable: Option<u32>,
    /// `ProxyServer` (string, e.g. `127.0.0.1:8080`).
    pub proxy_server: Option<String>,
    /// `ProxyOverride` (string, bypass list).
    pub proxy_override: Option<String>,
}

/// Persisted crash-recovery record: whose hive, and what was there
/// before Cyber6 applied its proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedProxyState {
    /// String SID of the user whose hive was modified.
    pub user_sid: String,
    pub previous: ProxyValues,
    /// The `ProxyServer` value Cyber6 applied, so restore can tell
    /// "still ours" from "user changed it meanwhile" (see
    /// [`restore_decision`]).
    pub applied_server: String,
}

/// Values Cyber6 applies for proxy mode: HTTP proxy on loopback,
/// bypassing local addresses. WinINET `ProxyServer` plain
/// `host:port` form applies to HTTP/HTTPS/FTP; SOCKS stays available
/// on its own port for apps configured manually.
pub fn applied_values(http_port: u16) -> ProxyValues {
    ProxyValues {
        proxy_enable: Some(1),
        proxy_server: Some(format!("127.0.0.1:{http_port}")),
        proxy_override: Some("<local>".to_string()),
    }
}

/// What a restore should do, given the saved state and what is in
/// the registry right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreDecision {
    /// Registry still holds exactly what we applied: write the
    /// previous values back.
    RestorePrevious,
    /// Registry no longer holds our values (user or another app
    /// changed the proxy meanwhile): do not clobber their change;
    /// just drop the saved state.
    AlreadyChangedByOther,
    /// No saved state: nothing to restore.
    NothingSaved,
}

pub fn restore_decision(saved: Option<&SavedProxyState>, current: &ProxyValues) -> RestoreDecision {
    match saved {
        None => RestoreDecision::NothingSaved,
        Some(saved) => {
            let ours = applied_values_from_server(&saved.applied_server);
            if *current == ours {
                RestoreDecision::RestorePrevious
            } else {
                RestoreDecision::AlreadyChangedByOther
            }
        }
    }
}

fn applied_values_from_server(server: &str) -> ProxyValues {
    ProxyValues {
        proxy_enable: Some(1),
        proxy_server: Some(server.to_string()),
        proxy_override: Some("<local>".to_string()),
    }
}

/// Whether applying now is safe. Re-applying over our own leftover
/// (e.g. helper restarted, app re-sends `SetSystemProxy`) must not
/// overwrite the saved *original* values with our own applied ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyDecision {
    /// No saved state: save current values, then apply.
    SaveThenApply,
    /// Saved state exists for the same user and the registry still
    /// holds our applied values: keep the original saved state,
    /// just re-apply (idempotent).
    ReapplyKeepingSaved,
    /// Saved state exists but for a different user, or the registry
    /// was changed by someone else: restore the old state first,
    /// then save+apply fresh. The caller performs restore, then
    /// re-evaluates.
    RestoreFirst,
}

pub fn apply_decision(
    saved: Option<&SavedProxyState>,
    user_sid: &str,
    current: &ProxyValues,
) -> ApplyDecision {
    match saved {
        None => ApplyDecision::SaveThenApply,
        Some(saved) if saved.user_sid == user_sid => {
            if restore_decision(Some(saved), current) == RestoreDecision::RestorePrevious {
                ApplyDecision::ReapplyKeepingSaved
            } else {
                ApplyDecision::RestoreFirst
            }
        }
        Some(_) => ApplyDecision::RestoreFirst,
    }
}

/// Is the current WinINET proxy a foreign system-proxy-mode
/// VPN leftover (v2rayN/Clash/etc. set `ProxyEnable=1` +
/// `ProxyServer=127.0.0.1:<port>` and died without clearing
/// it, so browsers keep egressing through the dead/other
/// client)? Returns the server value to name in the LOG.
///
/// Only loopback servers qualify: a non-loopback proxy is a
/// user/corporate setting and is never touched. Cyber6's own
/// applied value (from the saved state) is excluded — that is
/// restored through the normal save/restore path, and while a
/// Cyber6 proxy-mode session is live it must stay. Per-protocol
/// forms (`http=127.0.0.1:10809;https=...`) qualify when every
/// listed endpoint is loopback.
pub fn foreign_loopback_proxy(
    current: &ProxyValues,
    own_applied_server: Option<&str>,
) -> Option<String> {
    if current.proxy_enable != Some(1) {
        return None;
    }
    let server = current.proxy_server.as_deref()?.trim();
    if server.is_empty() || Some(server) == own_applied_server {
        return None;
    }
    let endpoints: Vec<&str> = server
        .split(';')
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .map(|part| part.split_once('=').map(|(_, v)| v.trim()).unwrap_or(part))
        .collect();
    if endpoints.is_empty() || !endpoints.iter().all(|e| is_loopback_endpoint(e)) {
        return None;
    }
    Some(server.to_string())
}

fn is_loopback_endpoint(endpoint: &str) -> bool {
    // host:port, [::1]:port, or bare host. Port must be numeric
    // when present (a bare word is not a proxy endpoint).
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        match rest.split_once(']') {
            Some((host, tail)) => (host, tail.strip_prefix(':').map(|p| p.trim())),
            None => return false,
        }
    } else {
        match endpoint.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port.trim())),
            _ => (endpoint, None),
        }
    };
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Plausible interactive-user SID check. Accepts `S-1-5-21-...`
/// (domain/local account) and `S-1-12-1-...` (Microsoft account)
/// shapes; rejects well-known service SIDs (SYSTEM `S-1-5-18`,
/// LocalService `S-1-5-19`, NetworkService `S-1-5-20`), empty, and
/// anything with characters outside `[0-9-]` after the `S-` prefix.
/// The SID normally comes from the OS token, so this is defence in
/// depth against targeting a service hive.
pub fn is_plausible_user_sid(sid: &str) -> bool {
    if matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-") else {
        return false;
    };
    if rest.is_empty()
        || !rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        || rest.starts_with('-')
        || rest.ends_with('-')
        || rest.contains("--")
    {
        return false;
    }
    // S-1-5-21-<subauth...>-<rid> or S-1-12-1-<subauth...>
    sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")
}

/// Persist the saved state atomically-enough for crash recovery:
/// write to a sibling temp file, fsync, rename over the target,
/// fsync the file again. Called *before* the registry is touched.
pub fn persist_saved_state(path: &Path, state: &SavedProxyState) -> std::io::Result<()> {
    let json = serde_json::to_vec(state).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    // Best-effort directory fsync (not available everywhere).
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Load a leftover saved state. `Ok(None)` = no file (clean).
/// A corrupt file is an error, never silently ignored-and-deleted:
/// the caller logs it and keeps the file for manual inspection.
pub fn load_saved_state(path: &Path) -> std::io::Result<Option<SavedProxyState>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let state: SavedProxyState = serde_json::from_slice(&bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            Ok(Some(state))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn clear_saved_state(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    fn previous() -> ProxyValues {
        ProxyValues {
            proxy_enable: Some(0),
            proxy_server: Some("10.0.0.2:3128".to_string()),
            proxy_override: None,
        }
    }

    fn saved() -> SavedProxyState {
        SavedProxyState {
            user_sid: SID.to_string(),
            previous: previous(),
            applied_server: "127.0.0.1:8080".to_string(),
        }
    }

    #[test]
    fn applied_values_shape() {
        let v = applied_values(8080);
        assert_eq!(v.proxy_enable, Some(1));
        assert_eq!(v.proxy_server.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(v.proxy_override.as_deref(), Some("<local>"));
    }

    #[test]
    fn restore_decision_all_paths() {
        let s = saved();
        assert_eq!(
            restore_decision(None, &previous()),
            RestoreDecision::NothingSaved
        );
        assert_eq!(
            restore_decision(Some(&s), &applied_values(8080)),
            RestoreDecision::RestorePrevious
        );
        // User changed proxy meanwhile: never clobber.
        let mut changed = applied_values(8080);
        changed.proxy_server = Some("192.168.1.5:8888".to_string());
        assert_eq!(
            restore_decision(Some(&s), &changed),
            RestoreDecision::AlreadyChangedByOther
        );
        // User disabled the proxy meanwhile: also theirs to keep.
        let mut disabled = applied_values(8080);
        disabled.proxy_enable = Some(0);
        assert_eq!(
            restore_decision(Some(&s), &disabled),
            RestoreDecision::AlreadyChangedByOther
        );
    }

    #[test]
    fn apply_decision_all_paths() {
        let s = saved();
        assert_eq!(
            apply_decision(None, SID, &previous()),
            ApplyDecision::SaveThenApply
        );
        // Re-apply over our own values keeps the original saved state.
        assert_eq!(
            apply_decision(Some(&s), SID, &applied_values(8080)),
            ApplyDecision::ReapplyKeepingSaved
        );
        // Different user with leftover state: restore theirs first.
        assert_eq!(
            apply_decision(Some(&s), "S-1-5-21-1-2-3-1002", &applied_values(8080)),
            ApplyDecision::RestoreFirst
        );
        // Same user but registry changed by other: restore first.
        assert_eq!(
            apply_decision(Some(&s), SID, &previous()),
            ApplyDecision::RestoreFirst
        );
    }

    #[test]
    fn foreign_loopback_proxy_classification() {
        let values = |enable: Option<u32>, server: Option<&str>| ProxyValues {
            proxy_enable: enable,
            proxy_server: server.map(str::to_string),
            proxy_override: None,
        };
        // Foreign proxy-mode VPN leftovers.
        for server in [
            "127.0.0.1:10809",
            "localhost:7890",
            "[::1]:1080",
            "http=127.0.0.1:10809;https=127.0.0.1:10809",
        ] {
            assert_eq!(
                foreign_loopback_proxy(&values(Some(1), Some(server)), None).as_deref(),
                Some(server),
                "{server}"
            );
        }
        // Ours, disabled, absent, corporate/non-loopback, mixed:
        // never touched.
        assert_eq!(
            foreign_loopback_proxy(
                &values(Some(1), Some("127.0.0.1:8080")),
                Some("127.0.0.1:8080")
            ),
            None
        );
        assert_eq!(
            foreign_loopback_proxy(&values(Some(0), Some("127.0.0.1:10809")), None),
            None
        );
        assert_eq!(
            foreign_loopback_proxy(&values(None, Some("127.0.0.1:10809")), None),
            None
        );
        assert_eq!(foreign_loopback_proxy(&values(Some(1), None), None), None);
        assert_eq!(
            foreign_loopback_proxy(&values(Some(1), Some("proxy.corp.example:3128")), None),
            None
        );
        assert_eq!(
            foreign_loopback_proxy(&values(Some(1), Some("192.168.1.5:8888")), None),
            None
        );
        assert_eq!(
            foreign_loopback_proxy(
                &values(Some(1), Some("http=127.0.0.1:10809;https=10.0.0.2:3128")),
                None
            ),
            None
        );
        assert_eq!(
            foreign_loopback_proxy(&values(Some(1), Some("127.0.0.1:notaport")), None),
            None
        );
    }

    #[test]
    fn sid_validation() {
        assert!(is_plausible_user_sid(SID));
        assert!(is_plausible_user_sid(
            "S-1-12-1-1234567890-1234567890-1234567890-1234567890"
        ));
        for bad in [
            "",
            "S-1-5-18",     // SYSTEM
            "S-1-5-19",     // LocalService
            "S-1-5-20",     // NetworkService
            "S-1-5-32-544", // Administrators group
            "S-1-1-0",      // Everyone
            "not-a-sid",
            "S-1-5-21-",
            "S-1-5-21-abc",
            "S-1-5-21-1-2-3-1001\\..\\evil",
            "S--1-5-21-1",
        ] {
            assert!(!is_plausible_user_sid(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn saved_state_persist_load_clear_roundtrip() {
        let dir = std::env::temp_dir().join(format!("cyber6-proxy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("system-proxy-saved.json");
        assert_eq!(load_saved_state(&path).unwrap(), None);
        let s = saved();
        persist_saved_state(&path, &s).unwrap();
        assert_eq!(load_saved_state(&path).unwrap(), Some(s.clone()));
        // Overwrite (re-save) works via rename.
        let mut s2 = s;
        s2.applied_server = "127.0.0.1:18080".to_string();
        persist_saved_state(&path, &s2).unwrap();
        assert_eq!(load_saved_state(&path).unwrap(), Some(s2));
        clear_saved_state(&path).unwrap();
        assert_eq!(load_saved_state(&path).unwrap(), None);
        // Clearing again is a no-op; corrupt file is an honest error.
        clear_saved_state(&path).unwrap();
        std::fs::write(&path, b"{not json").unwrap();
        assert!(load_saved_state(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
