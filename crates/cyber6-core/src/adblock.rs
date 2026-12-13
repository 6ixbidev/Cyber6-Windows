//! Lightweight built-in ad-domain list for the Routing &
//! tunnel "Ad blocker" toggle — exact port of Android
//! `AdBlock.kt` (user request 2026-12-13: YouTube,
//! SoundCloud, Spotify and other sites — ads only, main
//! traffic untouched).
//!
//! Deliberately a short curated suffix list, not a huge
//! blocklist file. Only ad-serving / ad-tracking domains are
//! listed; content domains are NEVER included:
//!  - YouTube video: googlevideo.com, youtube.com, ytimg.com
//!  - Spotify audio/API: spotifycdn.com, scdn.co,
//!    spclient.wg.spotify.com, audio-ak-*.akamaized.net
//!  - SoundCloud audio: sndcdn.com, soundcloud.com
//! In-stream ads served from the same content domain (some
//! YouTube/Spotify ads) cannot be separated by domain and
//! are not blocked — that is the honest limit of DNS/domain
//! level blocking without breaking playback.
//!
//! Matching is domain-suffix on both cores, so subdomains
//! (pagead2.googlesyndication.com etc.) are covered.
//! MASQUE has no routing layer, so the toggle does not
//! apply there (stated in the settings subtitle).

/// Ad-serving / ad-tracking domain suffixes (Android list,
/// same order).
pub const DOMAINS: &[&str] = &[
    // Google / YouTube ads
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "googletagservices.com",
    "adservice.google.com",
    "2mdn.net",
    // Spotify ads/tracking (not audio/API)
    "adeventtracker.spotify.com",
    "ads-fa.spotify.com",
    // SoundCloud ads (Adswizz audio ads)
    "adswizz.com",
    // Common ad networks / exchanges
    "adnxs.com",
    "adsrvr.org",
    "amazon-adsystem.com",
    "criteo.com",
    "criteo.net",
    "taboola.com",
    "outbrain.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "smartadserver.com",
    "casalemedia.com",
    "adform.net",
    "yieldmo.com",
    "sharethrough.com",
    "triplelift.com",
    "bidswitch.net",
    "serving-sys.com",
    "adsafeprotected.com",
    "moatads.com",
    "scorecardresearch.com",
    "quantserve.com",
];

/// Xray field-rule syntax (`domain:<suffix>` per entry).
pub fn xray_rules() -> Vec<String> {
    DOMAINS.iter().map(|d| format!("domain:{d}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_domains_never_listed() {
        for content in [
            "googlevideo.com",
            "youtube.com",
            "ytimg.com",
            "spotifycdn.com",
            "scdn.co",
            "spclient.wg.spotify.com",
            "sndcdn.com",
            "soundcloud.com",
            "spotify.com",
        ] {
            assert!(
                !DOMAINS.contains(&content),
                "content domain {content} must never be blocked"
            );
        }
    }

    #[test]
    fn xray_rules_are_domain_suffixes() {
        let rules = xray_rules();
        assert_eq!(rules.len(), DOMAINS.len());
        assert!(rules.iter().all(|r| r.starts_with("domain:")));
        assert!(rules.contains(&"domain:doubleclick.net".to_string()));
    }
}
