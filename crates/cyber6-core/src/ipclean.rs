//! Exit/direct IP cleanliness score — exact port of Android
//! `IpClean.kt` (v3.0.5..v3.0.7): 0..=100 where 100 is
//! cleanest, shown as `IP Point: N` under the IP in the
//! COUNTRY card (colour band is the UI's job).
//!
//! cleanip.io (the user's reference) has an API but its score
//! needs an account API key — there is no keyless score
//! endpoint, and embedding a personal key in a public build
//! would leak it. So this combines two free keyless public
//! checks, exactly as Android:
//!  - proxycheck.io (no key): proxy/VPN flag, type
//!    (Business/Hosting/Residential…), risk 0..100.
//!  - ipapi.is (no key): is_bogon, company/ASN type hints.
//! The score is an honest estimate from those signals, not a
//! paid fraud database verdict. `None` when neither source
//! answered — the UI shows `…` while checking and `—` on
//! failure, never a fabricated score.

/// Scoring result (Android `IpClean.Result`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCleanResult {
    pub score: i64,
    pub is_proxy_or_vpn: Option<bool>,
    pub kind: Option<String>,
    pub risk: Option<i64>,
}

/// Colour band for the `IP Point: N` line (Android
/// `pointBand`): green/yellow/orange/red by score.
pub fn point_band(score: i64) -> &'static str {
    if score >= 80 {
        "green"
    } else if score >= 55 {
        "yellow"
    } else if score >= 35 {
        "orange"
    } else {
        "red"
    }
}

/// Pure scoring (Android `IpClean.score`, JVM-tested there).
pub fn score(
    proxy_or_vpn: Option<bool>,
    kind: Option<&str>,
    risk: Option<i64>,
    bogon: Option<bool>,
) -> IpCleanResult {
    let mut s: i64 = 100;
    if proxy_or_vpn == Some(true) {
        s -= 35;
    }
    match kind.map(|k| k.to_ascii_lowercase()).as_deref() {
        Some("hosting") | Some("datacenter") | Some("data center") => s -= 25,
        Some("business") => s -= 10,
        Some("residential") | Some("isp") | Some("mobile") => {}
        None | Some("") => s -= 5,
        Some(_) => s -= 8,
    }
    if let Some(risk) = risk {
        s -= risk.clamp(0, 100) * 40 / 100;
    }
    if bogon == Some(true) {
        s -= 40;
    }
    IpCleanResult {
        score: s.clamp(0, 100),
        is_proxy_or_vpn: proxy_or_vpn,
        kind: kind.map(str::to_string),
        risk,
    }
}

/// Parse a proxycheck.io body for `ip` (Android
/// `parseProxyCheck`). `None` on a non-ok / unusable body.
pub fn parse_proxy_check(
    body: &str,
    ip: &str,
) -> Option<(Option<bool>, Option<String>, Option<i64>)> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    if json.get("status").and_then(|v| v.as_str()) != Some("ok") {
        return None;
    }
    let node = json.get(ip)?;
    let proxy = match node
        .get("proxy")
        .and_then(|v| v.as_str())
        .map(|v| v.to_ascii_lowercase())
        .as_deref()
    {
        Some("yes") => Some(true),
        Some("no") => Some(false),
        _ => None,
    };
    let kind = node
        .get("type")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let risk = node.get("risk").and_then(|v| v.as_i64());
    Some((proxy, kind, risk))
}

/// Parse an ipapi.is body: bogon flag + company hint
/// (Android `parseIpApiIs`).
pub fn parse_ip_api_is(body: &str) -> Option<(Option<bool>, Option<String>)> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let bogon = json.get("is_bogon").and_then(|v| v.as_bool());
    let company = json
        .get("company")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    Some((bogon, company))
}

/// proxycheck.io URL for `ip` (Android query shape).
pub fn proxy_check_url(ip: &str) -> String {
    format!("https://proxycheck.io/v2/{ip}?vpn=1&risk=1")
}

/// ipapi.is URL for `ip` (Android query shape).
pub fn ip_api_is_url(ip: &str) -> String {
    format!("https://api.ipapi.is/?q={ip}")
}

/// Fetch both checks for `ip` through `fetch` (direct or
/// tunnel transport, injected by the caller so the checked
/// IP is the one being displayed). Blocking; call off the UI
/// thread. `None` when neither source answered.
pub fn query<F>(ip: &str, fetch: F) -> Option<IpCleanResult>
where
    F: Fn(&str) -> Option<(u16, String)>,
{
    // The IP goes into a URL path/query: only ever interpolate
    // a real parsed address, never arbitrary endpoint text.
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let mut proxy = None;
    let mut kind: Option<String> = None;
    let mut risk = None;
    let mut bogon = None;
    let mut answered = false;
    if let Some((200, body)) = fetch(&proxy_check_url(ip)) {
        if let Some((p, k, r)) = parse_proxy_check(&body, ip) {
            proxy = p;
            kind = k;
            risk = r;
            answered = true;
        }
    }
    if let Some((200, body)) = fetch(&ip_api_is_url(ip)) {
        if let Some((b, _company)) = parse_ip_api_is(&body) {
            bogon = b;
            answered = true;
        }
    }
    if !answered {
        return None;
    }
    Some(score(proxy, kind.as_deref(), risk, bogon))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoring_matches_android() {
        // Clean residential, no risk.
        assert_eq!(
            score(Some(false), Some("Residential"), Some(0), Some(false)).score,
            100
        );
        // VPN + hosting + risk 50: 100-35-25-20 = 20.
        assert_eq!(
            score(Some(true), Some("Hosting"), Some(50), Some(false)).score,
            20
        );
        // Unknown everything: only the missing-type penalty.
        assert_eq!(score(None, None, None, None).score, 95);
        // Bogon is heavily penalised; score clamps at 0.
        assert_eq!(
            score(Some(true), Some("Hosting"), Some(100), Some(true)).score,
            0
        );
        assert_eq!(point_band(80), "green");
        assert_eq!(point_band(79), "yellow");
        assert_eq!(point_band(55), "yellow");
        assert_eq!(point_band(35), "orange");
        assert_eq!(point_band(34), "red");
    }

    #[test]
    fn parsers_and_query() {
        let pc = r#"{"status":"ok","1.2.3.4":{"proxy":"yes","type":"Hosting","risk":66}}"#;
        assert_eq!(
            parse_proxy_check(pc, "1.2.3.4"),
            Some((Some(true), Some("Hosting".to_string()), Some(66)))
        );
        assert!(parse_proxy_check(r#"{"status":"error"}"#, "1.2.3.4").is_none());
        assert_eq!(
            parse_ip_api_is(r#"{"is_bogon":false,"company":"Example ISP"}"#),
            Some((Some(false), Some("Example ISP".to_string())))
        );
        // Query combines both; neither answering is None.
        let result = query("1.2.3.4", |url| {
            if url.contains("proxycheck") {
                Some((200, pc.to_string()))
            } else {
                Some((200, r#"{"is_bogon":false}"#.to_string()))
            }
        })
        .unwrap();
        // 100-35-25-(66*40/100=26) = 14.
        assert_eq!(result.score, 14);
        assert!(query("1.2.3.4", |_| None).is_none());
        assert!(query("not-an-ip", |_| panic!("must not fetch")).is_none());
    }
}
