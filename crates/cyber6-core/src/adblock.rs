//! Lightweight built-in ad-domain list for the Routing &
//! tunnel "Ad blocker" toggle — exact port of Android
//! `AdBlock.kt` as of v3.0.9 (user request 2026-12-13:
//! YouTube, SoundCloud, Spotify and other sites — ads only,
//! main traffic untouched; v3.0.5 stronger list).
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
//!
//! Sync rule: this list is Android `AdBlock.DOMAINS` after
//! its `.distinct()` — same entries, same order, duplicates
//! in the Kotlin source (amazon-adsystem.com,
//! casalemedia.com, advertising.com) collapsed to their
//! first occurrence, exactly as Android evaluates it.

/// Ad-serving / ad-tracking domain suffixes (Android list,
/// same order, distinct-collapsed).
pub const DOMAINS: &[&str] = &[
    // Google / YouTube ads
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "googletagservices.com",
    "adservice.google.com",
    "2mdn.net",
    // v3.0.5: more Google/YouTube ad endpoints (still
    // never googlevideo/youtube/ytimg content domains)
    "googletagmanager.com",
    "google-analytics.com",
    "analytics.google.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "securepubads.g.doubleclick.net",
    "static.doubleclick.net",
    "ad.doubleclick.net",
    "cm.g.doubleclick.net",
    "googleads.g.doubleclick.net",
    "fundingchoicesmessages.google.com",
    "imasdk.googleapis.com",
    "s0.2mdn.net",
    "ade.googlesyndication.com",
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
    // v3.0.5: more common ad/tracker networks
    "scorecardresearch.com",
    "quantserve.com",
    "adsystem.com",
    "adservice.google.co.uk",
    "c.amazon-adsystem.com",
    "media.net",
    "ads.yahoo.com",
    "advertising.com",
    "adtech.de",
    "yieldlab.net",
    "improvedigital.com",
    "33across.com",
    "gumgum.com",
    "teads.tv",
    "spotxchange.com",
    "springserve.com",
    "innovid.com",
    "flashtalking.com",
    "sizmek.com",
    "eyeota.net",
    "lotame.com",
    "bluekai.com",
    "demdex.net",
    "everesttech.net",
    "agkn.com",
    "rlcdn.com",
    "crwdcntrl.net",
    "mathtag.com",
    "turn.com",
    "mxptint.net",
    "adsymptotic.com",
    "tapad.com",
    "w55c.net",
    "contextweb.com",
    "lijit.com",
    "sovrn.com",
    "indexww.com",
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
    fn exact_android_v309_list() {
        // Android AdBlock.kt v3.0.9 after .distinct(): 80
        // entries, first/last and the v3.0.5 additions pinned
        // so a future edit cannot silently drift.
        assert_eq!(DOMAINS.len(), 80);
        assert_eq!(DOMAINS.first(), Some(&"doubleclick.net"));
        assert_eq!(DOMAINS.last(), Some(&"indexww.com"));
        for expected in [
            "googletagmanager.com",
            "google-analytics.com",
            "imasdk.googleapis.com",
            "fundingchoicesmessages.google.com",
            "media.net",
            "teads.tv",
            "demdex.net",
            "crwdcntrl.net",
        ] {
            assert!(DOMAINS.contains(&expected), "missing {expected}");
        }
        // Distinct-collapsed: no duplicates survive.
        let mut seen = std::collections::HashSet::new();
        assert!(DOMAINS.iter().all(|d| seen.insert(d)));
    }

    #[test]
    fn xray_rules_are_domain_suffixes() {
        let rules = xray_rules();
        assert_eq!(rules.len(), DOMAINS.len());
        assert!(rules.iter().all(|r| r.starts_with("domain:")));
        assert!(rules.contains(&"domain:doubleclick.net".to_string()));
    }
}
