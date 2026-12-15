//! Update-check pure logic: GitHub Releases JSON parsing and
//! version comparison (Android `UpdateChecker` parity, with
//! proper prerelease ordering). No network I/O: the app layer
//! executes [`github_latest_release_request`] and feeds the
//! body to [`check_for_update`].

use crate::cloudflare::HttpRequestSpec;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Android `UpdateChecker` timeouts: 8 s connect + 8 s read.
pub const UPDATE_TIMEOUT_MS: u64 = 8_000;
pub const MAX_RELEASE_RESPONSE_BYTES: usize = 1024 * 1024;

/// `GET https://api.github.com/repos/{owner}/{repo}/releases/latest`
/// request spec. Owner/repo are parameters so core hard-codes
/// no release channel; the app passes its own.
pub fn github_latest_release_request(owner: &str, repo: &str) -> HttpRequestSpec {
    HttpRequestSpec {
        method: "GET".to_string(),
        url: format!("https://api.github.com/repos/{owner}/{repo}/releases/latest"),
        headers: vec![
            (
                "Accept".to_string(),
                "application/vnd.github+json".to_string(),
            ),
            ("User-Agent".to_string(), "Cyber6".to_string()),
        ],
        body: None,
        connect_timeout_ms: UPDATE_TIMEOUT_MS,
        read_timeout_ms: UPDATE_TIMEOUT_MS,
        max_response_bytes: MAX_RELEASE_RESPONSE_BYTES,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GithubRelease {
    /// Raw tag, e.g. `v3.0.1`.
    pub tag_name: String,
    /// Tag without the leading `v`, e.g. `3.0.1`.
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// Parse a GitHub `releases/latest` response body. Requires a
/// non-blank `tag_name` that parses as a version.
pub fn parse_github_release(text: &str) -> Result<GithubRelease, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("invalid release json: {e}"))?;
    let tag_name = value
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .ok_or_else(|| "release has no tag_name".to_string())?
        .to_string();
    let version = tag_name
        .strip_prefix('v')
        .or_else(|| tag_name.strip_prefix('V'))
        .unwrap_or(&tag_name)
        .to_string();
    if parse_version(&version).is_none() {
        return Err(format!("release tag {tag_name:?} is not a version"));
    }
    let assets = value
        .get("assets")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|asset| {
                    let name = asset.get("name")?.as_str()?.to_string();
                    let url = asset.get("browser_download_url")?.as_str()?.to_string();
                    Some(ReleaseAsset {
                        name,
                        browser_download_url: url,
                        size: asset.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                        content_type: asset
                            .get("content_type")
                            .and_then(|c| c.as_str())
                            .map(str::to_string),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(GithubRelease {
        tag_name,
        version,
        name: value
            .get("name")
            .and_then(|n| n.as_str())
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_string),
        html_url: value
            .get("html_url")
            .and_then(|u| u.as_str())
            .unwrap_or_default()
            .to_string(),
        draft: value
            .get("draft")
            .and_then(|d| d.as_bool())
            .unwrap_or(false),
        prerelease: value
            .get("prerelease")
            .and_then(|p| p.as_bool())
            .unwrap_or(false),
        published_at: value
            .get("published_at")
            .and_then(|p| p.as_str())
            .map(str::to_string),
        assets,
    })
}

/// Strict installer pick for this build's architecture:
/// `Cyber6-Windows-v{version}-Setup-{arch}.exe` (the published
/// asset shape, verified against the live v1.0.3 release:
/// Setup-arm64 / Setup-x64 / Setup-x86 + SHA256SUMS.txt).
/// Never returns another architecture's installer or the
/// checksum file — the old substring+extension fallback could
/// hand an x64 user the arm64 setup (assets list arm64
/// first) when the x64 asset was missing. `None` means the
/// caller must fall back to the release page, honestly.
pub fn pick_installer_asset<'a>(
    release: &'a GithubRelease,
    arch: &str,
) -> Option<&'a ReleaseAsset> {
    let arch = arch.trim().to_ascii_lowercase();
    if arch.is_empty() {
        return None;
    }
    let exact_suffix = format!("-setup-{arch}.exe");
    if let Some(asset) = release
        .assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().ends_with(&exact_suffix))
    {
        return Some(asset);
    }
    // Looser shape: a Setup .exe naming this arch as a token.
    release.assets.iter().find(|a| {
        let name = a.name.to_ascii_lowercase();
        name.ends_with(".exe")
            && name.contains("setup")
            && name.split(['-', '_', '.']).any(|token| token == arch)
    })
}

/// Canonical installer download URL for a release tag +
/// architecture, matching the published asset naming. Used
/// by the no-API fallback (redirect tag discovery) when
/// api.github.com is unreachable or rate-limited (60 req/h
/// per IP unauthenticated — shared CGNAT/VPN exits hit it,
/// which silently killed the on-open check).
pub fn installer_download_url(owner: &str, repo: &str, tag: &str, arch: &str) -> String {
    let tag = tag.trim();
    let version = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag);
    format!(
        "https://github.com/{owner}/{repo}/releases/download/{tag}/Cyber6-Windows-v{version}-Setup-{arch}.exe"
    )
}

/// Extract the release tag from a `releases/latest` redirect
/// target (`.../releases/tag/v1.0.3`). The redirect endpoint
/// is not API-rate-limited, so it is the fallback discovery
/// path when the API check fails.
pub fn tag_from_release_redirect(final_url: &str) -> Option<String> {
    let marker = "/releases/tag/";
    let start = final_url.find(marker)? + marker.len();
    let tag = final_url[start..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if tag.is_empty() || parse_version(tag).is_none() {
        return None;
    }
    Some(tag.to_string())
}

/// Pick a download asset: first asset whose name contains any
/// of `preferred` substrings (in preference order,
/// case-insensitive), else the first asset whose name ends
/// with one of `extensions`, else `None`. Mirrors Android's
/// ABI-then-universal-then-first APK choice, generalised:
/// e.g. `pick_asset(&release, &["x64", "universal"], &[".exe", ".msi"])`.
pub fn pick_asset<'a>(
    release: &'a GithubRelease,
    preferred: &[&str],
    extensions: &[&str],
) -> Option<&'a ReleaseAsset> {
    for needle in preferred {
        let needle = needle.to_ascii_lowercase();
        if let Some(asset) = release
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().contains(&needle))
        {
            return Some(asset);
        }
    }
    for extension in extensions {
        let extension = extension.to_ascii_lowercase();
        if let Some(asset) = release
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(&extension))
        {
            return Some(asset);
        }
    }
    None
}

/// Parsed version: numeric core + prerelease identifiers.
/// Build metadata (`+...`) is ignored, per semver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub core: Vec<u64>,
    pub prerelease: Vec<String>,
}

/// Parse `v1.2.3`, `1.2`, `0.1.1-alpha.1`, ... `None` when the
/// numeric core is missing or non-numeric. Missing core parts
/// compare as 0 (`1.2` == `1.2.0`).
pub fn parse_version(text: &str) -> Option<Version> {
    let text = text.trim();
    let text = text
        .strip_prefix('v')
        .or_else(|| text.strip_prefix('V'))
        .unwrap_or(text);
    let without_build = text.split('+').next().unwrap_or(text);
    let (core_text, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) => (
            core,
            pre.split('.')
                .filter(|part| !part.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>(),
        ),
        None => (without_build, Vec::new()),
    };
    if core_text.is_empty() {
        return None;
    }
    let mut core = Vec::new();
    for part in core_text.split('.') {
        core.push(part.parse::<u64>().ok()?);
    }
    Some(Version { core, prerelease })
}

/// Semver-style ordering: numeric core first (missing parts
/// are 0), then a release outranks its prereleases
/// (`0.1.1` > `0.1.1-alpha`), prerelease identifiers compare
/// numerically when both numeric, numeric < alphanumeric,
/// shorter prerelease list < longer when prefix-equal.
/// Unparseable versions order as `0.0.0` (Android treated
/// non-numeric parts as 0; a wholly unparseable "latest" is
/// rejected earlier by [`parse_github_release`]).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let zero = Version {
        core: vec![0],
        prerelease: Vec::new(),
    };
    let va = parse_version(a).unwrap_or_else(|| zero.clone());
    let vb = parse_version(b).unwrap_or(zero);
    for i in 0..va.core.len().max(vb.core.len()) {
        let x = va.core.get(i).copied().unwrap_or(0);
        let y = vb.core.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    match (va.prerelease.is_empty(), vb.prerelease.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for i in 0..va.prerelease.len().max(vb.prerelease.len()) {
                let (Some(x), Some(y)) = (va.prerelease.get(i), vb.prerelease.get(i)) else {
                    return va.prerelease.len().cmp(&vb.prerelease.len());
                };
                let ordering = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            Ordering::Equal
        }
    }
}

/// True when `latest` is strictly newer than `current`
/// (Android `isNewer`, plus prerelease ordering).
pub fn is_newer(latest: &str, current: &str) -> bool {
    compare_versions(latest, current) == Ordering::Greater
}

/// Outcome of one update check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheck {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release: GithubRelease,
}

/// Parse the release body and compare against the running
/// version. Drafts never count as an update.
pub fn check_for_update(release_json: &str, current_version: &str) -> Result<UpdateCheck, String> {
    let release = parse_github_release(release_json)?;
    let update_available = !release.draft && is_newer(&release.version, current_version);
    Ok(UpdateCheck {
        current_version: current_version.to_string(),
        latest_version: release.version.clone(),
        update_available,
        release,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE_JSON: &str = r#"{
        "tag_name": "v0.2.0",
        "name": "Cyber6 Windows v0.2.0",
        "html_url": "https://github.com/example/Cyber6-Windows/releases/tag/v0.2.0",
        "draft": false,
        "prerelease": false,
        "published_at": "2026-12-10T00:00:00Z",
        "assets": [
            {"name": "Cyber6_0.2.0_arm64-setup.exe",
             "browser_download_url": "https://example.com/arm64.exe",
             "size": 123, "content_type": "application/octet-stream"},
            {"name": "Cyber6_0.2.0_x64-setup.exe",
             "browser_download_url": "https://example.com/x64.exe",
             "size": 456, "content_type": "application/octet-stream"},
            {"name": "checksums.txt",
             "browser_download_url": "https://example.com/sums.txt",
             "size": 10}
        ]
    }"#;

    #[test]
    fn parse_release_and_pick_asset() {
        let release = parse_github_release(RELEASE_JSON).unwrap();
        assert_eq!(release.tag_name, "v0.2.0");
        assert_eq!(release.version, "0.2.0");
        assert_eq!(release.assets.len(), 3);
        let picked = pick_asset(&release, &["x64", "universal"], &[".exe"]).unwrap();
        assert_eq!(picked.browser_download_url, "https://example.com/x64.exe");
        // Preference order wins over asset order.
        let picked = pick_asset(&release, &["arm64", "x64"], &[".exe"]).unwrap();
        assert!(picked.name.contains("arm64"));
        // Extension fallback.
        let picked = pick_asset(&release, &["universal"], &[".exe"]).unwrap();
        assert!(picked.name.contains("arm64"));
        assert!(pick_asset(&release, &[], &[".msi"]).is_none());

        assert!(parse_github_release("{}").is_err());
        assert!(parse_github_release(r#"{"tag_name":"nightly"}"#).is_err());
        assert!(parse_github_release("not json").is_err());
    }

    #[test]
    fn version_comparison() {
        assert!(is_newer("3.0.1", "3.0.0"));
        assert!(is_newer("v3.1", "3.0.9"));
        assert!(!is_newer("3.0.0", "3.0.0"));
        assert!(!is_newer("2.9.9", "3.0.0"));
        assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(compare_versions("v1.2.3+build5", "1.2.3"), Ordering::Equal);
        // Prerelease ordering (semver).
        assert!(is_newer("0.1.1", "0.1.1-alpha"));
        assert!(is_newer("0.1.1-beta", "0.1.1-alpha"));
        assert!(is_newer("0.1.1-alpha.1", "0.1.1-alpha"));
        assert!(is_newer("0.1.1-alpha.beta", "0.1.1-alpha.1"));
        assert!(!is_newer("0.1.1-alpha", "0.1.1"));
        assert!(parse_version("").is_none());
        assert!(parse_version("v").is_none());
        assert!(parse_version("1.x.0").is_none());
    }

    #[test]
    fn check_for_update_outcomes() {
        let check = check_for_update(RELEASE_JSON, "0.1.1").unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.2.0");
        let check = check_for_update(RELEASE_JSON, "0.2.0").unwrap();
        assert!(!check.update_available);
        let check = check_for_update(RELEASE_JSON, "0.3.0-alpha").unwrap();
        assert!(!check.update_available);
        let draft = RELEASE_JSON.replace("\"draft\": false", "\"draft\": true");
        assert!(!check_for_update(&draft, "0.1.0").unwrap().update_available);
    }

    #[test]
    fn installer_pick_is_arch_strict_v103_shape() {
        // Live v1.0.3 asset order/names (arm64 listed first).
        let json = r#"{
            "tag_name": "v1.0.3",
            "html_url": "https://github.com/6ixbidev/Cyber6-Windows/releases/tag/v1.0.3",
            "assets": [
                {"name": "Cyber6-Windows-v1.0.3-Setup-arm64.exe",
                 "browser_download_url": "https://github.com/6ixbidev/Cyber6-Windows/releases/download/v1.0.3/Cyber6-Windows-v1.0.3-Setup-arm64.exe"},
                {"name": "Cyber6-Windows-v1.0.3-Setup-x64.exe",
                 "browser_download_url": "https://github.com/6ixbidev/Cyber6-Windows/releases/download/v1.0.3/Cyber6-Windows-v1.0.3-Setup-x64.exe"},
                {"name": "Cyber6-Windows-v1.0.3-Setup-x86.exe",
                 "browser_download_url": "https://github.com/6ixbidev/Cyber6-Windows/releases/download/v1.0.3/Cyber6-Windows-v1.0.3-Setup-x86.exe"},
                {"name": "Cyber6-Windows-v1.0.3-SHA256SUMS.txt",
                 "browser_download_url": "https://github.com/6ixbidev/Cyber6-Windows/releases/download/v1.0.3/Cyber6-Windows-v1.0.3-SHA256SUMS.txt"}
            ]
        }"#;
        let release = parse_github_release(json).unwrap();
        for arch in ["x64", "x86", "arm64"] {
            let picked = pick_installer_asset(&release, arch).unwrap();
            assert!(
                picked.name.ends_with(&format!("-Setup-{arch}.exe")),
                "{arch}"
            );
            assert_eq!(
                picked.browser_download_url,
                installer_download_url("6ixbidev", "Cyber6-Windows", "v1.0.3", arch)
            );
        }
        // Missing arch asset: None, never another arch / sums.
        let mut no_x64 = release.clone();
        no_x64.assets.retain(|a| !a.name.contains("x64"));
        assert!(pick_installer_asset(&no_x64, "x64").is_none());
        assert!(pick_installer_asset(&release, "").is_none());
        // Redirect fallback tag discovery.
        assert_eq!(
            tag_from_release_redirect(
                "https://github.com/6ixbidev/Cyber6-Windows/releases/tag/v1.0.3"
            )
            .as_deref(),
            Some("v1.0.3")
        );
        assert!(tag_from_release_redirect("https://github.com/x/y/releases").is_none());
        assert!(is_newer("1.0.3", "1.0.2"));
        assert!(!is_newer("1.0.3", "1.0.3"));
    }

    #[test]
    fn request_spec() {
        let spec = github_latest_release_request("example", "Cyber6-Windows");
        assert_eq!(spec.method, "GET");
        assert_eq!(
            spec.url,
            "https://api.github.com/repos/example/Cyber6-Windows/releases/latest"
        );
        assert_eq!(spec.connect_timeout_ms, 8_000);
        assert!(spec.body.is_none());
    }
}
