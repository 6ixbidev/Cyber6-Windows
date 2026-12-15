//! Persistence + backup/restore.
//!
//! - App data is one JSON document in the per-user app-data directory
//!   (`%APPDATA%\Cyber6\data.json` on Windows), written atomically
//!   (temp file + rename) so a crash mid-write cannot corrupt it.
//! - Phase 2 wraps the file with Windows DPAPI (current-user scope);
//!   until then it must be treated as secret-bearing and never logged
//!   or copied into reports.
//! - Backup export is a versioned JSON file. Locked subscriptions are
//!   exported **without** any URL (the built-in link never leaves the
//!   release packaging), matching the Android locked-subscription rule.
//!   Built-in-subscription **profiles are excluded entirely** (user
//!   rule: builtin configs are non-exportable; after a restore they
//!   are re-fetched from the subscription itself, whose
//!   `last_updated_at` is reset in the backup so the fetch runs).
//!   Import likewise drops any builtin-sub profiles an older backup
//!   may carry.
//! - Import is tolerant: it accepts this format and, for Android
//!   backup compatibility, objects whose profile list lives under
//!   `profiles`/`configs` with link text under `rawLink`/`link`/`url`
//!   style keys, re-parsing links through [`crate::parser`]. Exact
//!   Android field mapping is finalised against the v3.0.0 source
//!   audit (docs/PARITY.md).

use crate::export::{is_builtin_profile, is_builtin_subscription};
use crate::models::{AppData, Language, Profile, SelectedProfiles, Settings, Subscription, Theme};
use crate::parser::parse_link;
use crate::usage::UsageData;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const BACKUP_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupFile {
    pub app: String,
    pub version: u32,
    pub exported_at: i64,
    pub profiles: Vec<Profile>,
    pub subscriptions: Vec<Subscription>,
    pub settings: Settings,
    /// Usage history; absent in older/Android backups.
    #[serde(default)]
    pub usage: UsageData,
}

pub fn export_backup(data: &AppData, exported_at: i64) -> BackupFile {
    let subscriptions = data
        .subscriptions
        .iter()
        .map(|s| {
            let mut s = s.clone();
            if is_builtin_subscription(&s) {
                s.url = None; // locked link never enters a backup
                              // Builtin profiles are excluded below; reset so
                              // the first fetch after restore re-populates them.
                s.last_updated_at = None;
            }
            s
        })
        .collect();
    BackupFile {
        app: "Cyber6".to_string(),
        version: BACKUP_VERSION,
        exported_at,
        // Built-in Cyber6 configs never enter a backup.
        profiles: data
            .profiles
            .iter()
            .filter(|p| !is_builtin_profile(p))
            .cloned()
            .collect(),
        subscriptions,
        settings: {
            let mut settings = data.settings.clone();
            settings.migrate_iran_sites();
            settings
        },
        usage: data.usage.clone(),
    }
}

/// Import a backup (ours or Android-shaped). Returns the restored
/// data plus a count of entries that could not be understood.
pub fn import_backup(text: &str) -> Result<(AppData, usize), String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("invalid backup json: {e}"))?;

    // Fast path: our own versioned format. Android backups also carry
    // app="Cyber6" + version, so only take it when the document
    // actually matches our typed format; otherwise fall through to
    // the tolerant Android path below.
    if value.get("app").and_then(|a| a.as_str()) == Some("Cyber6")
        && value.get("version").is_some()
        && serde_json::from_value::<BackupFile>(value.clone()).is_ok()
    {
        let backup: BackupFile = serde_json::from_value(value).expect("checked above");
        // Older backups may carry built-in configs; drop them on
        // restore too — they are re-fetched (Android Backup.kt).
        let profiles: Vec<Profile> = backup
            .profiles
            .into_iter()
            .filter(|p| !is_builtin_profile(p))
            .collect();
        let mut selected = SelectedProfiles::default();
        for p in &profiles {
            selected.set_if_empty(p.family, &p.id);
        }
        let mut settings = backup.settings;
        settings.migrate_iran_sites();
        return Ok((
            AppData {
                profiles,
                subscriptions: ensure_builtin(backup.subscriptions),
                settings,
                selected,
                usage: backup.usage,
            },
            0,
        ));
    }

    // Tolerant path (Android backup compatibility): find a profile /
    // config array and re-parse any link text it carries.
    let mut profiles = Vec::new();
    let mut skipped = 0usize;
    for key in ["profiles", "configs", "servers", "items"] {
        if let Some(arr) = value.get(key).and_then(|v| v.as_array()) {
            for entry in arr {
                // Built-in Cyber6 configs never import: Android
                // group 6006, or our builtin subscription id.
                let android_builtin = entry.get("group").and_then(|g| g.as_i64()) == Some(6006);
                let windows_builtin = entry.get("subscriptionId").and_then(|g| g.as_str())
                    == Some(crate::models::BUILTIN_SUBSCRIPTION_ID);
                if android_builtin || windows_builtin {
                    skipped += 1;
                    continue;
                }
                // Fully-typed profile objects import directly.
                if let Ok(p) = serde_json::from_value::<Profile>(entry.clone()) {
                    if is_builtin_profile(&p) {
                        skipped += 1;
                    } else {
                        profiles.push(p);
                    }
                    continue;
                }
                let link = [
                    "raw",
                    "rawLink",
                    "raw_link",
                    "link",
                    "url",
                    "config",
                    "shareLink",
                ]
                .iter()
                .find_map(|k| entry.get(k).and_then(|v| v.as_str()));
                match link.map(parse_link) {
                    Some(Ok(mut p)) => {
                        if let Some(name) = entry.get("name").and_then(|v| v.as_str()) {
                            if !name.is_empty() {
                                p.name = name.to_string();
                            }
                        }
                        // Android backup entries carry the pin
                        // (ProfileJson); restore it.
                        p.pinned = entry
                            .get("pinned")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        profiles.push(p);
                    }
                    _ => skipped += 1,
                }
            }
            break;
        }
    }
    // Android v3.0.0 backup shape (Backup.kt): top-level app/version/
    // createdAt/profiles/subscriptions/settings, where settings uses
    // lang/theme/iranMode/smartConnect/autoScan/killSwitch/
    // autoConnectBoot/perAppMode/perAppPackages/customRouting and
    // profile entries carry their link under "raw".
    let settings = value
        .get("settings")
        .map(|s| {
            serde_json::from_value::<Settings>(s.clone()).unwrap_or_else(|_| android_settings(s))
        })
        .unwrap_or_default();
    let subscriptions = value
        .get("subscriptions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|e| {
                    let locked = e.get("locked").and_then(|v| v.as_bool()).unwrap_or(false)
                        || e.get("id").and_then(|v| v.as_i64()) == Some(6006);
                    if locked {
                        // Normalise any built-in entry to the
                        // placeholder (no link ever imports).
                        let mut builtin = Subscription::built_in_placeholder();
                        builtin.auto_update = e
                            .get("autoUpdate")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        return builtin;
                    }
                    Subscription {
                        id: e
                            .get("id")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| {
                                crate::parser::stable_id(
                                    e.get("name").and_then(|v| v.as_str()).unwrap_or("sub"),
                                )
                            }),
                        name: e
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Subscription")
                            .to_string(),
                        // A locked subscription's link never imports.
                        url: if locked {
                            None
                        } else {
                            e.get("url").and_then(|v| v.as_str()).map(|s| s.to_string())
                        },
                        auto_update: e
                            .get("autoUpdate")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        locked,
                        last_updated_at: e.get("lastUpdated").and_then(|v| v.as_i64()),
                    }
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut selected = SelectedProfiles::default();
    for p in &profiles {
        selected.set_if_empty(p.family, &p.id);
    }
    Ok((
        AppData {
            profiles,
            subscriptions: ensure_builtin(subscriptions),
            settings,
            selected,
            usage: UsageData::default(),
        },
        skipped,
    ))
}

fn android_settings(v: &serde_json::Value) -> Settings {
    let b = |k: &str| v.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
    Settings {
        language: match v.get("lang").and_then(|x| x.as_str()) {
            Some("en") => Language::En,
            _ => Language::Fa,
        },
        theme: match v.get("theme").and_then(|x| x.as_str()) {
            Some("light") => Theme::Light,
            _ => Theme::Dark,
        },
        iran_mode: b("iranMode"),
        block_ads: b("blockAds"),
        smart_connect: b("smartConnect"),
        auto_scan: b("autoScan"),
        kill_switch: b("killSwitch"),
        auto_connect_on_boot: b("autoConnectBoot"),
        ..Settings::default()
    }
}

fn ensure_builtin(mut subs: Vec<Subscription>) -> Vec<Subscription> {
    if !subs.iter().any(|s| s.locked) {
        subs.insert(0, Subscription::built_in_placeholder());
    }
    subs
}

pub fn default_data() -> AppData {
    AppData {
        profiles: Vec::new(),
        subscriptions: vec![Subscription::built_in_placeholder()],
        settings: Settings::default(),
        selected: SelectedProfiles::default(),
        usage: UsageData::default(),
    }
}

pub fn load(path: &Path) -> Result<AppData, String> {
    if !path.exists() {
        return Ok(default_data());
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut data: AppData = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    data.subscriptions = ensure_builtin(data.subscriptions);
    data.settings.migrate_iran_sites();
    Ok(data)
}

/// Atomic save: write temp file in the same directory, then rename.
pub fn save(path: &Path, data: &AppData) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp: PathBuf = path.with_extension("json.tmp");
    let text = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Family, Protocol};
    use std::collections::BTreeMap;

    fn sample_data() -> AppData {
        let profile = Profile {
            id: "p1".into(),
            name: "One".into(),
            family: Family::V2ray,
            protocol: Protocol::Vless,
            server: "example.com".into(),
            port: 443,
            credential: Some("uuid".into()),
            params: BTreeMap::new(),
            raw_link: Some("vless://uuid@example.com:443#One".into()),
            subscription_id: None,
            ping_ms: None,
            created_at: 0,
            tls_fragment: Default::default(),
            last_scan_at_ms: None,
            pinned: false,
        };
        AppData {
            profiles: vec![profile],
            subscriptions: vec![Subscription::built_in_placeholder()],
            settings: Settings::default(),
            selected: SelectedProfiles {
                v2ray: Some("p1".into()),
                ..Default::default()
            },
            usage: UsageData::default(),
        }
    }

    #[test]
    fn backup_round_trip_and_locked_url_stripped() {
        let mut data = sample_data();
        data.profiles[0].pinned = true;
        data.subscriptions[0].url = Some("https://should-not-export.invalid/".into());
        let backup = export_backup(&data, 123);
        assert!(backup.subscriptions[0].url.is_none());
        let text = serde_json::to_string(&backup).unwrap();
        assert!(!text.contains("should-not-export"));
        let (restored, skipped) = import_backup(&text).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(restored.profiles.len(), 1);
        assert!(
            restored.profiles[0].pinned,
            "pin must survive backup/restore"
        );
        assert!(restored.subscriptions.iter().any(|s| s.locked));
    }

    #[test]
    fn backup_excludes_builtin_profiles_entirely() {
        let mut data = sample_data();
        let mut builtin = data.profiles[0].clone();
        builtin.id = "builtin-1".into();
        builtin.name = "Cyber6 - secret".into();
        builtin.raw_link = Some("vless://u@hidden.example.com:443#Hidden".into());
        builtin.subscription_id = Some(crate::models::BUILTIN_SUBSCRIPTION_ID.into());
        data.profiles.push(builtin);
        data.subscriptions[0].url = Some("https://should-not-export.invalid/".into());
        data.subscriptions[0].last_updated_at = Some(999);
        let backup = export_backup(&data, 123);
        assert_eq!(backup.profiles.len(), 1);
        assert_eq!(backup.profiles[0].id, "p1");
        assert!(backup.subscriptions[0].url.is_none());
        assert_eq!(backup.subscriptions[0].last_updated_at, None);
        let text = serde_json::to_string(&backup).unwrap();
        assert!(!text.contains("hidden.example.com"));
        assert!(!text.contains("should-not-export"));

        // Even a hand-crafted backup carrying a builtin profile
        // drops it on import (typed and Android-group shapes).
        let crafted = text.replace(
            "\"profiles\":[",
            "\"profiles\":[{\"id\":\"b1\",\"name\":\"B\",\"family\":\"v2ray\",\"protocol\":\"vless\",\"server\":\"hidden.example.com\",\"port\":443,\"params\":{},\"rawLink\":\"vless://u@hidden.example.com:443#B\",\"subscriptionId\":\"builtin-cyber6\",\"createdAt\":0},",
        );
        let (restored, _) = import_backup(&crafted).unwrap();
        assert_eq!(restored.profiles.len(), 1);
        assert_eq!(restored.profiles[0].id, "p1");

        let android = r#"{"app":"Cyber6","version":1,"profiles":[{"name":"A","raw":"vless://u@a.example.com:443#A","group":0},{"name":"B","raw":"vless://u@hidden.example.com:443#B","group":6006}],"subscriptions":[{"id":6006,"name":"Cyber6","url":"","locked":true}],"settings":{}}"#;
        let (restored, skipped) = import_backup(android).unwrap();
        assert_eq!(restored.profiles.len(), 1);
        assert_eq!(skipped, 1);
        assert!(restored
            .subscriptions
            .iter()
            .any(|s| s.id == crate::models::BUILTIN_SUBSCRIPTION_ID && s.url.is_none()));
    }

    #[test]
    fn tolerant_android_shaped_import() {
        let text = r#"{"app":"Cyber6","version":1,"profiles":[{"name":"A","raw":"vless://u@a.example.com:443#A","pinned":true},{"name":"broken"}],"subscriptions":[{"name":"S","url":"https://example.com/sub","autoUpdate":true}],"settings":{"lang":"en","theme":"light","iranMode":true}}"#;
        let (data, skipped) = import_backup(text).unwrap();
        assert_eq!(data.profiles.len(), 1);
        assert!(data.profiles[0].pinned, "Android backup pin must restore");
        assert_eq!(skipped, 1);
        assert!(data.settings.iran_mode);
        assert_eq!(data.settings.language, Language::En);
        assert!(data
            .subscriptions
            .iter()
            .any(|s| s.name == "S" && s.auto_update));
    }

    #[test]
    fn legacy_iran_sites_migrate_to_direct_domain_rules() {
        use crate::models::{RouteAction, RouteKind, RoutingRule};
        let mut data = sample_data();
        data.settings.routing_rules = vec![RoutingRule {
            kind: RouteKind::Domain,
            value: "kept.example".into(),
            action: RouteAction::Direct,
        }];
        data.settings.iran_sites = vec![
            "https://New.Example/path".into(),
            "kept.example".into(),
            "  ".into(),
            "new.example".into(),
        ];
        // Export, import and load all fold sites into rules once.
        let backup = export_backup(&data, 123);
        assert!(backup.settings.iran_sites.is_empty());
        let text = serde_json::to_string(&backup).unwrap();
        assert!(!text.contains("iranSites"));
        let (restored, _) = import_backup(&text).unwrap();
        let values: Vec<&str> = restored
            .settings
            .routing_rules
            .iter()
            .map(|r| r.value.as_str())
            .collect();
        assert_eq!(values, ["kept.example", "new.example"]);
        assert!(restored.settings.iran_sites.is_empty());
        assert!(restored
            .settings
            .routing_rules
            .iter()
            .all(|r| { r.kind == RouteKind::Domain && r.action == RouteAction::Direct }));
    }
}
