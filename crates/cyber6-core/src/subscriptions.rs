//! Subscription update + profile cleanup logic (pure).
//!
//! Mirrors Android `SubscriptionParser.applyImport` and the
//! update flows in `MainActivity` / `SubAutoUpdate`:
//! - A fetched body replaces exactly that subscription's
//!   profiles; manual and other subscriptions' profiles are
//!   untouched, in their existing order, fresh profiles after.
//! - An empty/unrecognisable body is an error and the old
//!   profiles stay (never wipe a subscription on garbage).
//! - Per-profile local settings survive a refresh when the
//!   exact same config (same `raw_link`) comes back: TLS
//!   fragmentation, pin, ping and creation time (Android preserves
//!   engine override + TLS fragmentation; engine is fixed by
//!   protocol on Windows).
//! - Selection is preserved by `raw_link` identity: if the
//!   selected profile's config is still present after the
//!   update, the fresh copy stays selected; if it vanished,
//!   selection falls back to the family's first remaining
//!   profile (Android `normalizeSelections`).
//! - Identical raw links inside one body are de-duplicated.
//!
//! Also the duplicate / broken-config cleanup helpers for the
//! profile list maintenance actions.

use crate::generate::{generate_singbox, generate_usque, generate_xray, GenOptions};
use crate::models::{Engine, Family, Profile, SelectedProfiles, Subscription};
use crate::parser::{parse_link, parse_subscription_body, parse_wireguard_conf};
use std::collections::{HashMap, HashSet};

/// Result of applying one subscription body.
#[derive(Debug, Clone, PartialEq)]
pub struct SubscriptionUpdate {
    /// Full profile list after replacement.
    pub profiles: Vec<Profile>,
    /// Selection after preservation/fallback.
    pub selected: SelectedProfiles,
    /// The subscription with `last_updated_at` set.
    pub subscription: Subscription,
    /// Fresh profiles imported from the body.
    pub imported: usize,
    /// Previous profiles of this subscription that were replaced.
    pub replaced: usize,
    /// Non-blank body lines that did not parse.
    pub skipped: usize,
    /// Exact-duplicate raw links dropped from the body.
    pub duplicates_removed: usize,
}

/// Apply a fetched subscription body to the profile list.
/// `now_ms` becomes the subscription's `last_updated_at`.
/// Errors (leaving everything untouched, by construction)
/// when the body contains no recognisable profiles.
pub fn apply_subscription_body(
    existing: &[Profile],
    selected: &SelectedProfiles,
    subscription: &Subscription,
    body: &str,
    now_ms: i64,
) -> Result<SubscriptionUpdate, String> {
    let (parsed, skipped) = parse_subscription_body(body);
    if parsed.is_empty() {
        return Err(if skipped > 0 {
            format!("no profiles recognised in the response ({skipped} lines skipped)")
        } else {
            "no profiles recognised in the response".to_string()
        });
    }
    let (fresh, duplicates_removed) = dedupe_by_raw_link(parsed);

    // Local settings of the outgoing copies, keyed by raw link.
    let local_by_raw: HashMap<&str, &Profile> = existing
        .iter()
        .filter(|p| p.subscription_id.as_deref() == Some(subscription.id.as_str()))
        .filter_map(|p| p.raw_link.as_deref().map(|raw| (raw, p)))
        .collect();

    let replaced = existing
        .iter()
        .filter(|p| p.subscription_id.as_deref() == Some(subscription.id.as_str()))
        .count();
    let mut profiles: Vec<Profile> = existing
        .iter()
        .filter(|p| p.subscription_id.as_deref() != Some(subscription.id.as_str()))
        .cloned()
        .collect();
    for mut profile in fresh {
        if let Some(local) = profile
            .raw_link
            .as_deref()
            .and_then(|raw| local_by_raw.get(raw))
        {
            profile.tls_fragment = local.tls_fragment;
            // Android v3.0.8: a user pin survives a subscription
            // refresh of the exact same config (builtin included).
            profile.pinned = local.pinned;
            profile.ping_ms = local.ping_ms;
            profile.created_at = local.created_at;
            profile.last_scan_at_ms = local.last_scan_at_ms;
        }
        if profile.created_at == 0 {
            profile.created_at = now_ms;
        }
        profile.subscription_id = Some(subscription.id.clone());
        profiles.push(profile);
    }
    let imported = profiles.len() - (existing.len() - replaced);

    let selected = preserve_selection(existing, &profiles, selected);
    let mut subscription = subscription.clone();
    subscription.last_updated_at = Some(now_ms);
    Ok(SubscriptionUpdate {
        profiles,
        selected,
        subscription,
        imported,
        replaced,
        skipped,
        duplicates_removed,
    })
}

/// Selection after a profile-list change: a selection whose
/// profile still exists (by id, else by `raw_link` identity)
/// stays; a vanished selection falls back to the family's
/// first remaining profile; a family with no profiles clears.
pub fn preserve_selection(
    before: &[Profile],
    after: &[Profile],
    selected: &SelectedProfiles,
) -> SelectedProfiles {
    let mut out = SelectedProfiles::default();
    for family in [Family::V2ray, Family::WireGuard, Family::Masque] {
        let kept = selected.get(family).and_then(|id| {
            if after.iter().any(|p| p.id == id && p.family == family) {
                return Some(id.to_string());
            }
            let raw = before
                .iter()
                .find(|p| p.id == id)
                .and_then(|p| p.raw_link.as_deref())?;
            after
                .iter()
                .find(|p| p.family == family && p.raw_link.as_deref() == Some(raw))
                .map(|p| p.id.clone())
        });
        // Fall back only when there was a selection to lose;
        // never invent one for a family that had none (the
        // app's normalize step owns first-selection policy).
        let resolved = kept.or_else(|| {
            selected.get(family)?;
            after
                .iter()
                .find(|p| p.family == family)
                .map(|p| p.id.clone())
        });
        out.set(family, resolved);
    }
    out
}

/// Drop exact-duplicate `raw_link`s, first occurrence wins.
/// Profiles without a raw link are never de-duplicated.
/// Returns the kept profiles and how many were dropped.
pub fn dedupe_by_raw_link(profiles: Vec<Profile>) -> (Vec<Profile>, usize) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut kept = Vec::with_capacity(profiles.len());
    let mut removed = 0;
    for profile in profiles {
        match &profile.raw_link {
            Some(raw) if !seen.insert(raw.trim().to_string()) => removed += 1,
            _ => kept.push(profile),
        }
    }
    (kept, removed)
}

/// Result of a list cleanup (dedupe / broken removal).
#[derive(Debug, Clone, PartialEq)]
pub struct CleanupOutcome {
    pub profiles: Vec<Profile>,
    pub selected: SelectedProfiles,
    /// Ids of the removed profiles, in list order.
    pub removed_ids: Vec<String>,
}

/// Duplicate cleanup over the whole list: same `raw_link`
/// keeps only its first copy. If the selected copy was a
/// dropped duplicate, selection moves to the kept copy (same
/// raw link); other selections are preserved/fallen back via
/// [`preserve_selection`].
pub fn remove_duplicate_profiles(
    profiles: &[Profile],
    selected: &SelectedProfiles,
) -> CleanupOutcome {
    let mut seen: HashSet<String> = HashSet::new();
    let mut kept = Vec::with_capacity(profiles.len());
    let mut removed_ids = Vec::new();
    for profile in profiles {
        match &profile.raw_link {
            Some(raw) if !seen.insert(raw.trim().to_string()) => {
                removed_ids.push(profile.id.clone())
            }
            _ => kept.push(profile.clone()),
        }
    }
    let selected = preserve_selection(profiles, &kept, selected);
    CleanupOutcome {
        profiles: kept,
        selected,
        removed_ids,
    }
}

/// Why a profile cannot work, or `None` when it passes the
/// parse + generate check for its engine. The reason never
/// contains credential material.
pub fn broken_profile_reason(profile: &Profile) -> Option<String> {
    if profile.family != profile.protocol.family() {
        return Some("family does not match protocol".to_string());
    }
    // Stored raw text must still parse as its own kind.
    if let Some(raw) = profile
        .raw_link
        .as_deref()
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
    {
        let parsed: Result<(), String> = match profile.family {
            Family::V2ray => parse_link(raw).map(|_| ()).map_err(|e| e.to_string()),
            Family::WireGuard => parse_wireguard_conf(&profile.name, raw)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Family::Masque => crate::cloudflare::parse_masque_profile_json(raw)
                .map(|_| ())
                .map_err(|e| e.to_string()),
        };
        if let Err(e) = parsed {
            return Some(format!("stored config does not parse: {e}"));
        }
    }
    // The engine generator is the authoritative check (missing
    // credential, bad endpoint, missing MASQUE fields, ...).
    let opts = GenOptions::default();
    let generated = match profile.engine() {
        Engine::Xray => generate_xray(profile, &opts).map(|_| ()),
        Engine::SingBox => generate_singbox(profile, &opts).map(|_| ()),
        Engine::Usque => generate_usque(profile).map(|_| ()),
    };
    generated.err()
}

/// Ids + reasons of every broken profile, in list order.
pub fn find_broken_profiles(profiles: &[Profile]) -> Vec<(String, String)> {
    profiles
        .iter()
        .filter_map(|p| broken_profile_reason(p).map(|reason| (p.id.clone(), reason)))
        .collect()
}

/// Broken-config cleanup: drop every profile failing
/// [`broken_profile_reason`], preserving/falling back
/// selection like a subscription update does.
pub fn remove_broken_profiles(profiles: &[Profile], selected: &SelectedProfiles) -> CleanupOutcome {
    let mut kept = Vec::with_capacity(profiles.len());
    let mut removed_ids = Vec::new();
    for profile in profiles {
        if broken_profile_reason(profile).is_some() {
            removed_ids.push(profile.id.clone());
        } else {
            kept.push(profile.clone());
        }
    }
    let selected = preserve_selection(profiles, &kept, selected);
    CleanupOutcome {
        profiles: kept,
        selected,
        removed_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Protocol, TlsFragmentMode};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use std::collections::BTreeMap;

    fn sub() -> Subscription {
        Subscription {
            id: "sub-1".into(),
            name: "Sub".into(),
            url: Some("https://example.com/sub".into()),
            auto_update: false,
            locked: false,
            last_updated_at: None,
        }
    }

    fn manual() -> Profile {
        let mut p = parse_link("vless://u@manual.example.com:443#Manual").unwrap();
        p.id = "manual".into();
        p
    }

    #[test]
    fn apply_replaces_only_that_subscription() {
        let body1 = "vless://u@a.example.com:443#A\ntrojan://pw@b.example.com:443#B\n";
        let first = apply_subscription_body(
            &[manual()],
            &SelectedProfiles::default(),
            &sub(),
            body1,
            1_000,
        )
        .unwrap();
        assert_eq!(first.imported, 2);
        assert_eq!(first.replaced, 0);
        assert_eq!(first.profiles.len(), 3);
        assert_eq!(first.subscription.last_updated_at, Some(1_000));
        assert!(first
            .profiles
            .iter()
            .filter(|p| p.id != "manual")
            .all(|p| p.subscription_id.as_deref() == Some("sub-1")));

        // Select B, enable fragmentation on it, then refresh
        // with B (same raw) + C, dropping A.
        let mut profiles = first.profiles.clone();
        let b = profiles.iter_mut().find(|p| p.name == "B").unwrap();
        b.tls_fragment = TlsFragmentMode::Strong;
        b.pinned = true;
        b.ping_ms = Some(123);
        let b_id = b.id.clone();
        let selected = SelectedProfiles {
            v2ray: Some(b_id.clone()),
            ..Default::default()
        };
        let body2 = STANDARD.encode(
            "trojan://pw@b.example.com:443#B\nvless://u@c.example.com:443#C\ntrojan://pw@b.example.com:443#B\nbroken-line\n",
        );
        let second = apply_subscription_body(&profiles, &selected, &sub(), &body2, 2_000).unwrap();
        assert_eq!(second.imported, 2);
        assert_eq!(second.replaced, 2);
        assert_eq!(second.skipped, 1);
        assert_eq!(second.duplicates_removed, 1);
        let names: Vec<&str> = second.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["Manual", "B", "C"]);
        // Selection preserved by raw-link identity; local
        // settings carried over.
        assert_eq!(second.selected.v2ray.as_deref(), Some(b_id.as_str()));
        let b2 = second.profiles.iter().find(|p| p.name == "B").unwrap();
        assert_eq!(b2.tls_fragment, TlsFragmentMode::Strong);
        assert!(b2.pinned, "pin must survive subscription update");
        assert_eq!(b2.ping_ms, Some(123));
        assert_eq!(second.subscription.last_updated_at, Some(2_000));
    }

    #[test]
    fn selection_falls_back_when_selected_vanishes() {
        let first = apply_subscription_body(
            &[],
            &SelectedProfiles::default(),
            &sub(),
            "vless://u@a.example.com:443#A\n",
            1,
        )
        .unwrap();
        let a_id = first.profiles[0].id.clone();
        let selected = SelectedProfiles {
            v2ray: Some(a_id),
            ..Default::default()
        };
        let second = apply_subscription_body(
            &first.profiles,
            &selected,
            &sub(),
            "vless://u@z.example.com:443#Z\n",
            2,
        )
        .unwrap();
        assert_eq!(second.selected.v2ray, Some(second.profiles[0].id.clone()));
        assert_eq!(second.profiles[0].name, "Z");
    }

    #[test]
    fn empty_body_is_error_and_keeps_old() {
        let existing = vec![manual()];
        for body in ["", "   \n", "not-a-link\n", "https://example.com/html"] {
            assert!(
                apply_subscription_body(&existing, &SelectedProfiles::default(), &sub(), body, 1)
                    .is_err(),
                "body {body:?} must error"
            );
        }
    }

    #[test]
    fn dedupe_and_duplicate_cleanup() {
        let a = parse_link("vless://u@a.example.com:443#A").unwrap();
        let mut a_copy = a.clone();
        a_copy.id = "a-copy".into();
        let b = parse_link("trojan://pw@b.example.com:443#B").unwrap();
        let profiles = vec![a.clone(), b, a_copy];
        let selected = SelectedProfiles {
            v2ray: Some("a-copy".into()),
            ..Default::default()
        };
        let outcome = remove_duplicate_profiles(&profiles, &selected);
        assert_eq!(outcome.profiles.len(), 2);
        assert_eq!(outcome.removed_ids, vec!["a-copy".to_string()]);
        // Selection moved to the kept copy of the same raw link.
        assert_eq!(outcome.selected.v2ray.as_deref(), Some(a.id.as_str()));

        let (kept, removed) = dedupe_by_raw_link(profiles);
        assert_eq!(kept.len(), 2);
        assert_eq!(removed, 1);
    }

    #[test]
    fn broken_cleanup() {
        let good = parse_link("vless://u@a.example.com:443#A").unwrap();
        let mut no_credential = good.clone();
        no_credential.id = "broken-1".into();
        no_credential.credential = None;
        no_credential.raw_link = Some("vless://a.example.com:443#NoCred".into());
        let mut garbage_raw = good.clone();
        garbage_raw.id = "broken-2".into();
        garbage_raw.raw_link = Some("vless://".into());
        let mut wg_broken = Profile {
            id: "broken-3".into(),
            name: "WG".into(),
            family: Family::WireGuard,
            protocol: Protocol::WireGuard,
            server: "wg.example.com".into(),
            port: 51820,
            credential: None,
            params: BTreeMap::new(),
            raw_link: None,
            subscription_id: None,
            ping_ms: None,
            created_at: 0,
            tls_fragment: TlsFragmentMode::Off,
            last_scan_at_ms: None,
            pinned: false,
        };
        wg_broken.params.insert("privatekey".into(), "PRIV".into());
        let profiles = vec![good.clone(), no_credential, garbage_raw, wg_broken];

        let broken = find_broken_profiles(&profiles);
        assert_eq!(broken.len(), 3);
        assert!(broken.iter().all(|(_, reason)| !reason.is_empty()));

        let selected = SelectedProfiles {
            v2ray: Some("broken-1".into()),
            wire_guard: Some("broken-3".into()),
            ..Default::default()
        };
        let outcome = remove_broken_profiles(&profiles, &selected);
        assert_eq!(outcome.profiles.len(), 1);
        assert_eq!(outcome.profiles[0].id, good.id);
        assert_eq!(outcome.removed_ids.len(), 3);
        // V2Ray selection fell back to the good profile; the
        // WireGuard family is now empty and cleared.
        assert_eq!(outcome.selected.v2ray.as_deref(), Some(good.id.as_str()));
        assert_eq!(outcome.selected.wire_guard, None);
    }
}
