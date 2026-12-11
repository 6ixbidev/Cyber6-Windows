//! Geolocation + physical-network-mode logic for the home info card,
//! mirroring Android's `GeoIp` (LiveStats.kt) and
//! `MainActivity.shortenOperator` exactly: same endpoints in the
//! same order, same payload acceptance rules, same operator
//! shortening. Everything here is pure and unit-tested; the actual
//! fetching (direct vs through-the-tunnel SOCKS) and the Windows
//! adapter enumeration live in the Tauri shell, which feeds bodies /
//! adapter candidates into these functions.
//!
//! Honesty rule (Android parity): a payload that does not yield a
//! country is rejected and the caller tries the next endpoint; if
//! every endpoint fails the UI shows dashes, never a guessed value.

/// Lookup endpoints, Android order. HTTPS only.
pub const LOOKUP_URLS: [&str; 4] = [
    "https://ipwho.is/",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://ipapi.co/json/",
    "https://ipinfo.io/json",
];

/// Exit-country endpoints, tunnel-first order: Cloudflare trace is
/// native to a WARP/MASQUE exit and answers even when third-party
/// GeoIP hosts are filtered or rate-limited; the IP-literal trace
/// also skips DNS, which may not ride the tunnel yet.
pub const EXIT_LOOKUP_URLS: [&str; 8] = [
    "https://1.1.1.1/cdn-cgi/trace",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://ipwho.is/",
    "https://api.country.is/",
    "https://get.geojs.io/v1/ip/country.json",
    "https://ipapi.co/json/",
    "https://ipinfo.io/json",
    // Plain-HTTP trace last: no TLS/DNS dependence at all, for
    // tunnels where only raw IPv4 egress is healthy.
    "http://1.1.1.1/cdn-cgi/trace",
];

/// Per-host GeoIP endpoints for config-list countries. Several
/// independent providers: in filtered networks some are unreachable,
/// and a single provider's failure must not blank every flag.
pub fn host_lookup_urls(ip: &str) -> [String; 5] {
    [
        format!("https://ipwho.is/{ip}"),
        format!("https://api.country.is/{ip}"),
        format!("https://get.geojs.io/v1/ip/country/{ip}.json"),
        format!("https://ipapi.co/{ip}/json/"),
        format!("https://ipinfo.io/{ip}/json"),
    ]
}

/// ISO alpha-2 codes with an English name above.
pub const COUNTRY_CODES: [&str; 249] = [
    "AF", "AX", "AL", "DZ", "AS", "AD", "AO", "AI", "AQ", "AG", "AR", "AM", "AW", "AU", "AT", "AZ",
    "BS", "BH", "BD", "BB", "BY", "BE", "BZ", "BJ", "BM", "BT", "BO", "BQ", "BA", "BW", "BV", "BR",
    "IO", "BN", "BG", "BF", "BI", "CV", "KH", "CM", "CA", "KY", "CF", "TD", "CL", "CN", "CX", "CC",
    "CO", "KM", "CG", "CD", "CK", "CR", "CI", "HR", "CU", "CW", "CY", "CZ", "DK", "DJ", "DM", "DO",
    "EC", "EG", "SV", "GQ", "ER", "EE", "SZ", "ET", "FK", "FO", "FJ", "FI", "FR", "GF", "PF", "TF",
    "GA", "GM", "GE", "DE", "GH", "GI", "GR", "GL", "GD", "GP", "GU", "GT", "GG", "GN", "GW", "GY",
    "HT", "HM", "HN", "HK", "HU", "IS", "IN", "ID", "IR", "IQ", "IE", "IM", "IL", "IT", "JM", "JP",
    "JE", "JO", "KZ", "KE", "KI", "KP", "KR", "KW", "KG", "LA", "LV", "LB", "LS", "LR", "LY", "LI",
    "LT", "LU", "MO", "MG", "MW", "MY", "MV", "ML", "MT", "MH", "MQ", "MR", "MU", "YT", "MX", "FM",
    "MD", "MC", "MN", "ME", "MS", "MA", "MZ", "MM", "NA", "NR", "NP", "NL", "NC", "NZ", "NI", "NE",
    "NG", "NU", "NF", "MK", "MP", "NO", "OM", "PK", "PW", "PS", "PA", "PG", "PY", "PE", "PH", "PN",
    "PL", "PT", "PR", "QA", "RE", "RO", "RU", "RW", "BL", "SH", "KN", "LC", "MF", "PM", "VC", "WS",
    "SM", "ST", "SA", "SN", "RS", "SC", "SL", "SG", "SX", "SK", "SI", "SB", "SO", "ZA", "GS", "SS",
    "ES", "LK", "SD", "SR", "SJ", "SE", "CH", "SY", "TW", "TJ", "TZ", "TH", "TL", "TG", "TK", "TO",
    "TT", "TN", "TR", "TM", "TC", "TV", "UG", "UA", "AE", "GB", "US", "UM", "UY", "UZ", "VU", "VA",
    "VE", "VN", "VG", "VI", "WF", "EH", "YE", "ZM", "ZW",
];

/// One successful lookup. `country` is always present (a payload
/// without one is rejected); the rest are honestly optional.
/// `operator` is the shortened ISP when the payload carried one
/// (meaningful for the direct lookup; still returned for an exit
/// lookup when present, as Android keeps `GeoIp.lastIsp` either way).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoInfo {
    pub country: String,
    pub country_code: Option<String>,
    pub ip: Option<String>,
    pub operator: Option<String>,
}

/// Parse one endpoint payload. PURE. Returns `None` for failure
/// payloads (`success=false`, `error=true`), malformed bodies, and
/// payloads with no usable country — the caller then tries the next
/// endpoint, exactly like Android's `GeoIp.query`.
pub fn parse_geo(body: &str) -> Option<GeoInfo> {
    let text = body.trim();
    // Cloudflare trace is key=value lines: ip=... / loc=DE.
    if !text.starts_with('{') {
        let mut loc: Option<String> = None;
        let mut ip: Option<String> = None;
        for line in text.lines() {
            let Some(idx) = line.find('=') else { continue };
            if idx == 0 {
                continue;
            }
            let key = line[..idx].trim();
            let value = line[idx + 1..].trim();
            // Later duplicates win, like Kotlin's toMap().
            match key {
                "loc" => loc = Some(value.to_string()),
                "ip" => ip = Some(value.to_string()),
                _ => {}
            }
        }
        let code = valid_country_code(&loc?)?;
        return Some(GeoInfo {
            country: country_name(&code).to_string(),
            country_code: Some(code),
            ip: ip.filter(|s| !s.is_empty()),
            operator: None,
        });
    }

    let json: serde_json::Value = serde_json::from_str(text).ok()?;
    let obj = json.as_object()?;
    // ipwho.is signals failure with success=false; ipapi.co with
    // error=true (e.g. rate-limited).
    if let Some(success) = obj.get("success") {
        if !opt_bool(success) {
            return None;
        }
    }
    if obj.get("error").map(opt_bool).unwrap_or(false) {
        return None;
    }

    let country_field = opt_string(obj.get("country")).trim().to_string();
    let code = valid_country_code(
        &[
            opt_string(obj.get("country_code")),
            opt_string(obj.get("countryCode")),
            if country_field.chars().count() == 2 {
                country_field.clone()
            } else {
                String::new()
            },
        ]
        .into_iter()
        .find(|s| !s.trim().is_empty())
        .unwrap_or_default(),
    );
    let name = if country_field.chars().count() > 2 {
        country_field
    } else {
        String::new()
    };
    let name = if !name.is_empty() {
        name
    } else {
        opt_string(obj.get("country_name")).trim().to_string()
    };
    let name = if !name.is_empty() {
        name
    } else {
        code.as_deref().map(country_name).unwrap_or("").to_string()
    };
    if name.is_empty() {
        return None;
    }

    let ip = {
        let ip = opt_string(obj.get("ip"));
        let ip = if ip.trim().is_empty() {
            opt_string(obj.get("query"))
        } else {
            ip
        };
        let ip = ip.trim().to_string();
        if ip.is_empty() {
            None
        } else {
            Some(ip)
        }
    };

    let isp = obj
        .get("connection")
        .and_then(|c| c.as_object())
        .map(|c| opt_string(c.get("isp")).trim().to_string())
        .unwrap_or_default();
    let isp = if isp.is_empty() {
        opt_string(obj.get("org")).trim().to_string()
    } else {
        isp
    };
    let isp = strip_as_prefix(&isp);
    let operator = if isp.is_empty() {
        None
    } else {
        Some(shorten_operator(&isp))
    };

    Some(GeoInfo {
        country: name,
        country_code: code,
        ip,
        operator,
    })
}

/// Uppercase and validate an ISO alpha-2 code (`DE`), else `None`.
fn valid_country_code(raw: &str) -> Option<String> {
    let code = raw.trim().to_uppercase();
    if code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(code)
    } else {
        None
    }
}

/// `JSONObject.optBoolean` semantics: a JSON boolean as-is, the
/// string "true" (any case) as true, everything else false.
fn opt_bool(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::String(s) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// `JSONObject.optString` semantics: strings as-is, numbers and
/// booleans coerced, anything else (incl. missing/null) empty.
fn opt_string(value: Option<&serde_json::Value>) -> String {
    match value {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Strip a leading `AS#### ` autonomous-system prefix from an `org`
/// string (Android: `Regex("^AS\\d+\\s+")`). No whitespace after the
/// digits means no strip, exactly like the regex.
fn strip_as_prefix(isp: &str) -> String {
    let rest = match isp.strip_prefix("AS") {
        Some(rest) => rest,
        None => return isp.to_string(),
    };
    let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return isp.to_string();
    }
    let after = &rest[digits..];
    if after.is_empty() || !after.starts_with(char::is_whitespace) {
        return isp.to_string();
    }
    after.trim_start().to_string()
}

/// Android `MainActivity.shortenOperator`, verbatim: known Iranian
/// operators collapse to their short names (checked in this order,
/// case-insensitive substring), anything else over 18 chars is
/// truncated to 18 and trimmed, otherwise returned as-is.
pub fn shorten_operator(name: &str) -> String {
    let n = name.to_lowercase();
    let known = [
        ("mobile communication", "MCI"),
        ("irancell", "Irancell"),
        ("rightel", "Rightel"),
        ("shatel", "Shatel"),
        ("asiatech", "Asiatech"),
        ("pars online", "Pars Online"),
        ("mobin", "MobinNet"),
        ("afranet", "Afranet"),
        ("telecommunication company", "TCI"),
        ("data communication", "DCI"),
    ];
    for (needle, short) in known {
        if n.contains(needle) {
            return short.to_string();
        }
    }
    if name.chars().count() > 18 {
        name.chars().take(18).collect::<String>().trim().to_string()
    } else {
        name.to_string()
    }
}

/// English display name for an ISO alpha-2 code, like Android's
/// `Locale("", code).getDisplayCountry(Locale.ENGLISH)`; an unknown
/// code is returned as-is (which is also what Java does).
pub fn country_name(code: &str) -> &str {
    match code {
        "AF" => "Afghanistan",
        "AX" => "Åland Islands",
        "AL" => "Albania",
        "DZ" => "Algeria",
        "AS" => "American Samoa",
        "AD" => "Andorra",
        "AO" => "Angola",
        "AI" => "Anguilla",
        "AQ" => "Antarctica",
        "AG" => "Antigua & Barbuda",
        "AR" => "Argentina",
        "AM" => "Armenia",
        "AW" => "Aruba",
        "AU" => "Australia",
        "AT" => "Austria",
        "AZ" => "Azerbaijan",
        "BS" => "Bahamas",
        "BH" => "Bahrain",
        "BD" => "Bangladesh",
        "BB" => "Barbados",
        "BY" => "Belarus",
        "BE" => "Belgium",
        "BZ" => "Belize",
        "BJ" => "Benin",
        "BM" => "Bermuda",
        "BT" => "Bhutan",
        "BO" => "Bolivia",
        "BQ" => "Caribbean Netherlands",
        "BA" => "Bosnia & Herzegovina",
        "BW" => "Botswana",
        "BV" => "Bouvet Island",
        "BR" => "Brazil",
        "IO" => "British Indian Ocean Territory",
        "BN" => "Brunei",
        "BG" => "Bulgaria",
        "BF" => "Burkina Faso",
        "BI" => "Burundi",
        "CV" => "Cabo Verde",
        "KH" => "Cambodia",
        "CM" => "Cameroon",
        "CA" => "Canada",
        "KY" => "Cayman Islands",
        "CF" => "Central African Republic",
        "TD" => "Chad",
        "CL" => "Chile",
        "CN" => "China",
        "CX" => "Christmas Island",
        "CC" => "Cocos (Keeling) Islands",
        "CO" => "Colombia",
        "KM" => "Comoros",
        "CG" => "Congo - Brazzaville",
        "CD" => "Congo - Kinshasa",
        "CK" => "Cook Islands",
        "CR" => "Costa Rica",
        "CI" => "Côte d’Ivoire",
        "HR" => "Croatia",
        "CU" => "Cuba",
        "CW" => "Curaçao",
        "CY" => "Cyprus",
        "CZ" => "Czechia",
        "DK" => "Denmark",
        "DJ" => "Djibouti",
        "DM" => "Dominica",
        "DO" => "Dominican Republic",
        "EC" => "Ecuador",
        "EG" => "Egypt",
        "SV" => "El Salvador",
        "GQ" => "Equatorial Guinea",
        "ER" => "Eritrea",
        "EE" => "Estonia",
        "SZ" => "Eswatini",
        "ET" => "Ethiopia",
        "FK" => "Falkland Islands",
        "FO" => "Faroe Islands",
        "FJ" => "Fiji",
        "FI" => "Finland",
        "FR" => "France",
        "GF" => "French Guiana",
        "PF" => "French Polynesia",
        "TF" => "French Southern Territories",
        "GA" => "Gabon",
        "GM" => "Gambia",
        "GE" => "Georgia",
        "DE" => "Germany",
        "GH" => "Ghana",
        "GI" => "Gibraltar",
        "GR" => "Greece",
        "GL" => "Greenland",
        "GD" => "Grenada",
        "GP" => "Guadeloupe",
        "GU" => "Guam",
        "GT" => "Guatemala",
        "GG" => "Guernsey",
        "GN" => "Guinea",
        "GW" => "Guinea-Bissau",
        "GY" => "Guyana",
        "HT" => "Haiti",
        "HM" => "Heard & McDonald Islands",
        "HN" => "Honduras",
        "HK" => "Hong Kong",
        "HU" => "Hungary",
        "IS" => "Iceland",
        "IN" => "India",
        "ID" => "Indonesia",
        "IR" => "Iran",
        "IQ" => "Iraq",
        "IE" => "Ireland",
        "IM" => "Isle of Man",
        "IL" => "Israel",
        "IT" => "Italy",
        "JM" => "Jamaica",
        "JP" => "Japan",
        "JE" => "Jersey",
        "JO" => "Jordan",
        "KZ" => "Kazakhstan",
        "KE" => "Kenya",
        "KI" => "Kiribati",
        "KP" => "North Korea",
        "KR" => "South Korea",
        "KW" => "Kuwait",
        "KG" => "Kyrgyzstan",
        "LA" => "Laos",
        "LV" => "Latvia",
        "LB" => "Lebanon",
        "LS" => "Lesotho",
        "LR" => "Liberia",
        "LY" => "Libya",
        "LI" => "Liechtenstein",
        "LT" => "Lithuania",
        "LU" => "Luxembourg",
        "MO" => "Macao",
        "MG" => "Madagascar",
        "MW" => "Malawi",
        "MY" => "Malaysia",
        "MV" => "Maldives",
        "ML" => "Mali",
        "MT" => "Malta",
        "MH" => "Marshall Islands",
        "MQ" => "Martinique",
        "MR" => "Mauritania",
        "MU" => "Mauritius",
        "YT" => "Mayotte",
        "MX" => "Mexico",
        "FM" => "Micronesia",
        "MD" => "Moldova",
        "MC" => "Monaco",
        "MN" => "Mongolia",
        "ME" => "Montenegro",
        "MS" => "Montserrat",
        "MA" => "Morocco",
        "MZ" => "Mozambique",
        "MM" => "Myanmar",
        "NA" => "Namibia",
        "NR" => "Nauru",
        "NP" => "Nepal",
        "NL" => "Netherlands",
        "NC" => "New Caledonia",
        "NZ" => "New Zealand",
        "NI" => "Nicaragua",
        "NE" => "Niger",
        "NG" => "Nigeria",
        "NU" => "Niue",
        "NF" => "Norfolk Island",
        "MK" => "North Macedonia",
        "MP" => "Northern Mariana Islands",
        "NO" => "Norway",
        "OM" => "Oman",
        "PK" => "Pakistan",
        "PW" => "Palau",
        "PS" => "Palestinian Territories",
        "PA" => "Panama",
        "PG" => "Papua New Guinea",
        "PY" => "Paraguay",
        "PE" => "Peru",
        "PH" => "Philippines",
        "PN" => "Pitcairn Islands",
        "PL" => "Poland",
        "PT" => "Portugal",
        "PR" => "Puerto Rico",
        "QA" => "Qatar",
        "RE" => "Réunion",
        "RO" => "Romania",
        "RU" => "Russia",
        "RW" => "Rwanda",
        "BL" => "St. Barthélemy",
        "SH" => "St. Helena",
        "KN" => "St. Kitts & Nevis",
        "LC" => "St. Lucia",
        "MF" => "St. Martin",
        "PM" => "St. Pierre & Miquelon",
        "VC" => "St. Vincent & Grenadines",
        "WS" => "Samoa",
        "SM" => "San Marino",
        "ST" => "São Tomé & Príncipe",
        "SA" => "Saudi Arabia",
        "SN" => "Senegal",
        "RS" => "Serbia",
        "SC" => "Seychelles",
        "SL" => "Sierra Leone",
        "SG" => "Singapore",
        "SX" => "Sint Maarten",
        "SK" => "Slovakia",
        "SI" => "Slovenia",
        "SB" => "Solomon Islands",
        "SO" => "Somalia",
        "ZA" => "South Africa",
        "GS" => "South Georgia & South Sandwich Islands",
        "SS" => "South Sudan",
        "ES" => "Spain",
        "LK" => "Sri Lanka",
        "SD" => "Sudan",
        "SR" => "Suriname",
        "SJ" => "Svalbard & Jan Mayen",
        "SE" => "Sweden",
        "CH" => "Switzerland",
        "SY" => "Syria",
        "TW" => "Taiwan",
        "TJ" => "Tajikistan",
        "TZ" => "Tanzania",
        "TH" => "Thailand",
        "TL" => "Timor-Leste",
        "TG" => "Togo",
        "TK" => "Tokelau",
        "TO" => "Tonga",
        "TT" => "Trinidad & Tobago",
        "TN" => "Tunisia",
        "TR" => "Türkiye",
        "TM" => "Turkmenistan",
        "TC" => "Turks & Caicos Islands",
        "TV" => "Tuvalu",
        "UG" => "Uganda",
        "UA" => "Ukraine",
        "AE" => "United Arab Emirates",
        "GB" => "United Kingdom",
        "US" => "United States",
        "UM" => "U.S. Outlying Islands",
        "UY" => "Uruguay",
        "UZ" => "Uzbekistan",
        "VU" => "Vanuatu",
        "VA" => "Vatican City",
        "VE" => "Venezuela",
        "VN" => "Vietnam",
        "VG" => "British Virgin Islands",
        "VI" => "U.S. Virgin Islands",
        "WF" => "Wallis & Futuna",
        "EH" => "Western Sahara",
        "YE" => "Yemen",
        "ZM" => "Zambia",
        "ZW" => "Zimbabwe",
        other => other,
    }
}

// ---------------------------------------------------------------------
// Country embedded in a config name (subscription rows are commonly
// named «Cyber6 - 🇳🇱», «Netherlands 1», «[DE] Frankfurt» or with the
// Persian country name). Pure; `None` means the name honestly does
// not say, and the caller falls back to a GeoIP lookup of the
// server address — never a guess.
// ---------------------------------------------------------------------

/// Aliases subscriptions use that are not the canonical English
/// name in [`country_name`].
const COUNTRY_ALIASES: [(&str, &str); 24] = [
    ("holland", "NL"),
    ("uk", "GB"),
    ("united kingdom", "GB"),
    ("england", "GB"),
    ("scotland", "GB"),
    ("wales", "GB"),
    ("usa", "US"),
    ("u.s.a", "US"),
    ("america", "US"),
    ("korea", "KR"),
    ("czech republic", "CZ"),
    ("uae", "AE"),
    ("emirates", "AE"),
    ("hongkong", "HK"),
    ("viet nam", "VN"),
    ("turkey", "TR"),
    ("moldova", "MD"),
    ("brunei", "BN"),
    ("laos", "LA"),
    ("syria", "SY"),
    ("bolivia", "BO"),
    ("venezuela", "VE"),
    ("tanzania", "TZ"),
    ("macedonia", "MK"),
];

/// Persian country names as they appear in Iranian subscriptions.
const COUNTRY_NAMES_FA: [(&str, &str); 64] = [
    ("هلند", "NL"),
    ("آلمان", "DE"),
    ("فرانسه", "FR"),
    ("انگلیس", "GB"),
    ("بریتانیا", "GB"),
    ("آمریکا", "US"),
    ("کانادا", "CA"),
    ("ترکیه", "TR"),
    ("امارات", "AE"),
    ("فنلاند", "FI"),
    ("سوئد", "SE"),
    ("سوئیس", "CH"),
    ("اتریش", "AT"),
    ("لهستان", "PL"),
    ("اسپانیا", "ES"),
    ("ایتالیا", "IT"),
    ("ژاپن", "JP"),
    ("سنگاپور", "SG"),
    ("استرالیا", "AU"),
    ("روسیه", "RU"),
    ("اوکراین", "UA"),
    ("رومانی", "RO"),
    ("بلغارستان", "BG"),
    ("مجارستان", "HU"),
    ("چک", "CZ"),
    ("دانمارک", "DK"),
    ("نروژ", "NO"),
    ("ایرلند", "IE"),
    ("بلژیک", "BE"),
    ("لوکزامبورگ", "LU"),
    ("پرتغال", "PT"),
    ("یونان", "GR"),
    ("قبرس", "CY"),
    ("گرجستان", "GE"),
    ("ارمنستان", "AM"),
    ("آذربایجان", "AZ"),
    ("قزاقستان", "KZ"),
    ("هند", "IN"),
    ("کره", "KR"),
    ("تایوان", "TW"),
    ("هنگ‌کنگ", "HK"),
    ("ایران", "IR"),
    ("عراق", "IQ"),
    ("قطر", "QA"),
    ("عمان", "OM"),
    ("بحرین", "BH"),
    ("کویت", "KW"),
    ("اسرائیل", "IL"),
    ("مصر", "EG"),
    ("برزیل", "BR"),
    ("مکزیک", "MX"),
    ("آرژانتین", "AR"),
    ("شیلی", "CL"),
    ("استونی", "EE"),
    ("لتونی", "LV"),
    ("لیتوانی", "LT"),
    ("اسلواکی", "SK"),
    ("اسلوونی", "SI"),
    ("کرواسی", "HR"),
    ("صربستان", "RS"),
    ("مولداوی", "MD"),
    ("ایسلند", "IS"),
    ("مالت", "MT"),
    ("چین", "CN"),
];

/// Word-boundary, case-insensitive containment: the needle must not
/// be glued to other letters on either side («Niger» must not match
/// inside «Nigeria», «Iran» not inside a longer word).
fn contains_word(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack_lower[start..].find(needle_lower) {
        let at = start + pos;
        let before_ok = haystack_lower[..at]
            .chars()
            .next_back()
            .map(|c| !c.is_alphabetic())
            .unwrap_or(true);
        let after_ok = haystack_lower[at + needle_lower.len()..]
            .chars()
            .next()
            .map(|c| !c.is_alphabetic())
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        start = at + needle_lower.len();
    }
    false
}

/// Country a config name declares, as an ISO alpha-2 code.
/// Priority: flag emoji (regional-indicator pair) first — that is
/// what subscriptions actually embed — then the longest English /
/// alias / Persian country name appearing as whole words, then an
/// explicit bracketed or dash-delimited code (`[NL]`, `(DE)`,
/// `NL-1`, `server-NL`). A bare two-letter word is never enough
/// («US» the pronoun, «IN» the preposition).
pub fn country_code_from_name(name: &str) -> Option<String> {
    // 1) Flag emoji: two regional indicators U+1F1E6..=U+1F1FF.
    let mut indicators = name.chars().filter_map(|c| {
        let v = c as u32;
        (0x1F1E6..=0x1F1FF)
            .contains(&v)
            .then(|| (b'A' + (v - 0x1F1E6) as u8) as char)
    });
    if let (Some(a), Some(b)) = (indicators.next(), indicators.next()) {
        let code = format!("{a}{b}");
        if COUNTRY_CODES.contains(&code.as_str()) {
            return Some(code);
        }
    }

    // 2) Longest whole-word country name (English canonical, alias,
    //    or Persian). Longest wins so «United States» beats a stray
    //    shorter name and «South Korea» beats the «Korea» alias.
    let lower = name.to_lowercase();
    let mut best: Option<(usize, &str)> = None;
    let mut consider = |needle: &str, code: &'static str| {
        let n = needle.to_lowercase();
        if contains_word(&lower, &n) && best.map(|(len, _)| n.len() > len).unwrap_or(true) {
            best = Some((n.len(), code));
        }
    };
    for code in COUNTRY_CODES {
        consider(country_name(code), code);
    }
    for (alias, code) in COUNTRY_ALIASES {
        consider(alias, code);
    }
    for (fa, code) in COUNTRY_NAMES_FA {
        consider(fa, code);
    }
    if let Some((_, code)) = best {
        return Some(code.to_string());
    }

    // 3) Explicit code forms only: [NL] (NL) {NL}, leading NL-/NL_,
    //    trailing -NL/_NL. Uppercase in the original, valid code.
    let bytes = name.as_bytes();
    let is_code_at = |i: usize| -> Option<String> {
        if i + 2 > bytes.len() {
            return None;
        }
        let pair = &name[i..i + 2];
        (pair.bytes().all(|b| b.is_ascii_uppercase()) && COUNTRY_CODES.contains(&pair))
            .then(|| pair.to_string())
    };
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'[' | b'(' | b'{') {
            if let Some(code) = is_code_at(i + 1) {
                let close = match b {
                    b'[' => b']',
                    b'(' => b')',
                    _ => b'}',
                };
                if bytes.get(i + 3) == Some(&close) {
                    return Some(code);
                }
            }
        }
    }
    if bytes.len() > 3 && matches!(bytes[2], b'-' | b'_') {
        if let Some(code) = is_code_at(0) {
            return Some(code);
        }
    }
    let trimmed = name.trim_end();
    let tb = trimmed.as_bytes();
    if tb.len() > 3 && matches!(tb[tb.len() - 3], b'-' | b'_') {
        if let Some(code) = is_code_at(tb.len() - 2) {
            return Some(code);
        }
    }
    None
}

// ---------------------------------------------------------------------
// Physical network mode (Android NETWORK column: Wi-Fi / Ethernet /
// Mobile / Offline). The Windows shell enumerates adapters via IP
// Helper and hands candidates here; selection is pure.
// ---------------------------------------------------------------------

/// IANA ifType values that map to a NETWORK-column label.
pub const IF_TYPE_ETHERNET: u32 = 6;
pub const IF_TYPE_WIFI: u32 = 71; // IEEE 802.11
pub const IF_TYPE_WWAN_PP: u32 = 243; // 3GPP WWAN
pub const IF_TYPE_WWAN_PP2: u32 = 244; // 3GPP2 WWAN
/// Never a physical mode: software loopback and tunnel interfaces.
pub const IF_TYPE_LOOPBACK: u32 = 24;
pub const IF_TYPE_TUNNEL: u32 = 131;
pub const IF_TYPE_PROP_VIRTUAL: u32 = 53;

/// One enumerated adapter, reduced to what mode selection needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterCandidate {
    pub if_type: u32,
    /// OperStatus == IfOperStatusUp.
    pub up: bool,
    /// Has at least one gateway address.
    pub has_gateway: bool,
    /// Cyber6/Wintun (or other VPN TUN) adapter by name/description.
    pub tunnel: bool,
}

/// Label for a single ifType, `None` when it is not a physical mode
/// we can honestly name.
pub fn mode_label(if_type: u32) -> Option<&'static str> {
    match if_type {
        IF_TYPE_WIFI => Some("Wi-Fi"),
        IF_TYPE_ETHERNET => Some("Ethernet"),
        IF_TYPE_WWAN_PP | IF_TYPE_WWAN_PP2 => Some("Mobile"),
        _ => None,
    }
}

/// Is this adapter one of ours / a VPN TUN, by friendly name or
/// description? Wintun adapters report a tunnel/virtual ifType on
/// most builds, but the name check is the belt to that suspenders —
/// the NETWORK column must describe the physical link under the
/// tunnel, never the tunnel itself.
pub fn is_tunnel_adapter(friendly_name: &str, description: &str) -> bool {
    let name = friendly_name.trim().to_lowercase();
    let desc = description.trim().to_lowercase();
    name == "cyber6"
        || name.contains("wintun")
        || desc.contains("wintun")
        || desc.contains("wireguard tunnel")
        || desc.contains("sing-box")
        || desc.contains("usque")
}

/// Pick the physical network mode from enumerated adapters.
/// Loopback, down, tunnel/virtual adapters are ignored. Among the
/// rest, an adapter with a default gateway wins; ties break by
/// Android's transport priority (Wi-Fi, then Ethernet, then
/// Mobile). No usable adapter at all is an honest "Offline";
/// usable adapters of only unknown types yield `None` (unknown —
/// the UI falls back to a dash rather than guessing).
pub fn network_mode(candidates: &[AdapterCandidate]) -> Option<&'static str> {
    let usable: Vec<&AdapterCandidate> = candidates
        .iter()
        .filter(|c| {
            c.up && !c.tunnel
                && !matches!(
                    c.if_type,
                    IF_TYPE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
                )
        })
        .collect();
    if usable.is_empty() {
        return Some("Offline");
    }
    let priority = |if_type: u32| match if_type {
        IF_TYPE_WIFI => 0,
        IF_TYPE_ETHERNET => 1,
        IF_TYPE_WWAN_PP | IF_TYPE_WWAN_PP2 => 2,
        _ => 3,
    };
    usable
        .iter()
        .filter(|c| mode_label(c.if_type).is_some())
        .min_by_key(|c| (!c.has_gateway, priority(c.if_type)))
        .and_then(|c| mode_label(c.if_type))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geo(country: &str, code: Option<&str>, ip: Option<&str>, op: Option<&str>) -> GeoInfo {
        GeoInfo {
            country: country.to_string(),
            country_code: code.map(str::to_string),
            ip: ip.map(str::to_string),
            operator: op.map(str::to_string),
        }
    }

    #[test]
    fn cloudflare_trace() {
        assert_eq!(
            parse_geo("fl=1\nip=203.0.113.9\nloc=DE\n"),
            Some(geo("Germany", Some("DE"), Some("203.0.113.9"), None))
        );
        // Tor / unknown loc values are not alpha-2: rejected.
        assert_eq!(parse_geo("ip=203.0.113.9\nloc=T1\n"), None);
        assert_eq!(parse_geo("ip=203.0.113.9\n"), None);
        assert_eq!(parse_geo(""), None);
        // Lowercase loc still resolves.
        assert_eq!(
            parse_geo("loc=ir\nip=192.0.2.1"),
            Some(geo("Iran", Some("IR"), Some("192.0.2.1"), None))
        );
    }

    #[test]
    fn ipwho_json_with_isp() {
        let body = r#"{"success":true,"country":"Germany","country_code":"DE",
            "ip":"203.0.113.7","connection":{"isp":"Hetzner Online GmbH","org":"Hetzner"}}"#;
        assert_eq!(
            parse_geo(body),
            Some(geo(
                "Germany",
                Some("DE"),
                Some("203.0.113.7"),
                // 19 chars: shortened to 18 like Android.
                Some("Hetzner Online Gmb")
            ))
        );
        // connection.isp wins over org; MCI shortening applies.
        let body = r#"{"success":true,"country":"Iran","country_code":"IR","ip":"192.0.2.4",
            "connection":{"isp":"Mobile Communication Company of Iran"},
            "org":"AS44244 Iran Cell Service and Communication Company"}"#;
        assert_eq!(
            parse_geo(body),
            Some(geo("Iran", Some("IR"), Some("192.0.2.4"), Some("MCI")))
        );
    }

    #[test]
    fn ipapi_country_name_and_query_ip() {
        let body = r#"{"country_name":"Iran","country_code":"IR","ip":"192.0.2.4",
            "org":"AS58224 Telecommunication Company of Iran"}"#;
        assert_eq!(
            parse_geo(body),
            Some(geo("Iran", Some("IR"), Some("192.0.2.4"), Some("TCI")))
        );
        // ip-api style: query carries the IP, countryCode the code.
        let body = r#"{"country":"Netherlands","countryCode":"NL","query":"203.0.113.8",
            "org":"AS9009 M247 Europe"}"#;
        assert_eq!(
            parse_geo(body),
            Some(geo(
                "Netherlands",
                Some("NL"),
                Some("203.0.113.8"),
                Some("M247 Europe")
            ))
        );
    }

    #[test]
    fn ipinfo_country_code_only() {
        // ipinfo: country is the alpha-2 code, org carries the AS.
        let body = r#"{"ip":"192.0.2.8","country":"NL","org":"AS1101 XS4ALL Internet BV"}"#;
        assert_eq!(
            parse_geo(body),
            Some(geo(
                "Netherlands",
                Some("NL"),
                Some("192.0.2.8"),
                Some("XS4ALL Internet BV")
            ))
        );
    }

    #[test]
    fn country_is_and_geojs_payloads() {
        assert_eq!(
            parse_geo(r#"{"ip":"203.0.113.8","country":"NL"}"#),
            Some(geo("Netherlands", Some("NL"), Some("203.0.113.8"), None))
        );
        assert_eq!(
            parse_geo(r#"{"country":"DE","country_3":"DEU","ip":"203.0.113.9","name":"Germany"}"#),
            Some(geo("Germany", Some("DE"), Some("203.0.113.9"), None))
        );
    }

    #[test]
    fn failure_payloads_rejected() {
        assert_eq!(
            parse_geo(r#"{"success":false,"message":"Invalid IP"}"#),
            None
        );
        assert_eq!(parse_geo(r#"{"error":true,"reason":"RateLimited"}"#), None);
        assert_eq!(parse_geo(r#"{"success":true}"#), None);
        assert_eq!(parse_geo("not json"), None);
        assert_eq!(parse_geo(r#"{"country":"","country_code":""}"#), None);
    }

    #[test]
    fn org_as_prefix_stripped() {
        assert_eq!(strip_as_prefix("AS44244 Irancell"), "Irancell");
        assert_eq!(strip_as_prefix("AS1  Example"), "Example");
        // No whitespace after the digits: not an AS prefix.
        assert_eq!(strip_as_prefix("AS44244Irancell"), "AS44244Irancell");
        assert_eq!(strip_as_prefix("AS Irancell"), "AS Irancell");
        assert_eq!(strip_as_prefix("Irancell"), "Irancell");
    }

    #[test]
    fn shorten_operator_cases() {
        assert_eq!(
            shorten_operator("Mobile Communication Company of Iran"),
            "MCI"
        );
        assert_eq!(shorten_operator("MTN Irancell"), "Irancell");
        assert_eq!(shorten_operator("Rightel Communication"), "Rightel");
        assert_eq!(shorten_operator("Shatel"), "Shatel");
        assert_eq!(shorten_operator("AsiaTech"), "Asiatech");
        assert_eq!(shorten_operator("Pars Online"), "Pars Online");
        assert_eq!(shorten_operator("Mobin Net"), "MobinNet");
        assert_eq!(shorten_operator("Afranet"), "Afranet");
        assert_eq!(shorten_operator("Telecommunication Company of Iran"), "TCI");
        assert_eq!(shorten_operator("Data Communication Company"), "DCI");
        // Order matters: mobile communication beats later matches.
        assert_eq!(
            shorten_operator("Mobile Communication / Data Communication"),
            "MCI"
        );
        // Unknown long names truncate to 18 chars, trimmed.
        assert_eq!(
            shorten_operator("A Very Long Provider Name Here"),
            "A Very Long Provid"
        );
        assert_eq!(
            shorten_operator("12345678901234567 89"),
            "12345678901234567"
        );
        // Short unknown names pass through as-is.
        assert_eq!(shorten_operator("Hetzner"), "Hetzner");
        assert_eq!(shorten_operator(""), "");
    }

    #[test]
    fn mode_label_mapping() {
        assert_eq!(mode_label(71), Some("Wi-Fi"));
        assert_eq!(mode_label(6), Some("Ethernet"));
        assert_eq!(mode_label(243), Some("Mobile"));
        assert_eq!(mode_label(244), Some("Mobile"));
        assert_eq!(mode_label(24), None);
        assert_eq!(mode_label(131), None);
        assert_eq!(mode_label(23), None);
    }

    fn cand(if_type: u32, up: bool, gw: bool, tunnel: bool) -> AdapterCandidate {
        AdapterCandidate {
            if_type,
            up,
            has_gateway: gw,
            tunnel,
        }
    }

    #[test]
    fn network_mode_selection() {
        // Wi-Fi with gateway, tunnel + loopback ignored.
        assert_eq!(
            network_mode(&[
                cand(24, true, false, false),
                cand(131, true, true, true),
                cand(71, true, true, false),
            ]),
            Some("Wi-Fi")
        );
        // Gateway beats Android priority: Ethernet routed, Wi-Fi not.
        assert_eq!(
            network_mode(&[cand(71, true, false, false), cand(6, true, true, false)]),
            Some("Ethernet")
        );
        // No gateways: Android priority Wi-Fi > Ethernet > Mobile.
        assert_eq!(
            network_mode(&[cand(243, true, false, false), cand(6, true, false, false)]),
            Some("Ethernet")
        );
        assert_eq!(
            network_mode(&[cand(244, true, true, false)]),
            Some("Mobile")
        );
        // Down / tunnel only: honestly Offline.
        assert_eq!(
            network_mode(&[cand(71, false, true, false), cand(6, true, true, true)]),
            Some("Offline")
        );
        assert_eq!(network_mode(&[]), Some("Offline"));
        // Up but unnameable type only: unknown, not a guess.
        assert_eq!(network_mode(&[cand(23, true, true, false)]), None);
    }

    #[test]
    fn country_from_config_name() {
        // Flag emoji, as subscriptions embed it.
        assert_eq!(country_code_from_name("Cyber6 - 🇳🇱"), Some("NL".into()));
        assert_eq!(country_code_from_name("🇩🇪 Frankfurt 1"), Some("DE".into()));
        // English names, longest whole-word match.
        assert_eq!(country_code_from_name("Netherlands 2"), Some("NL".into()));
        assert_eq!(
            country_code_from_name("United States - NY"),
            Some("US".into())
        );
        assert_eq!(country_code_from_name("South Korea"), Some("KR".into()));
        assert_eq!(country_code_from_name("Holland server"), Some("NL".into()));
        // Whole-word only: Niger must not fire inside Nigeria.
        assert_eq!(country_code_from_name("Nigeria"), Some("NG".into()));
        // Persian names.
        assert_eq!(country_code_from_name("هلند ۱"), Some("NL".into()));
        assert_eq!(country_code_from_name("سرور آلمان"), Some("DE".into()));
        // Explicit code forms.
        assert_eq!(country_code_from_name("[NL] Amsterdam"), Some("NL".into()));
        assert_eq!(country_code_from_name("(DE) fra1"), Some("DE".into()));
        assert_eq!(country_code_from_name("NL-1"), Some("NL".into()));
        assert_eq!(country_code_from_name("server-NL"), Some("NL".into()));
        // Honest unknowns: bare words / no country at all.
        assert_eq!(country_code_from_name("WARP · auto"), None);
        assert_eq!(country_code_from_name("Cyber6"), None);
        assert_eq!(country_code_from_name("US server"), None);
        assert_eq!(country_code_from_name(""), None);
    }

    #[test]
    fn tunnel_adapter_names() {
        assert!(is_tunnel_adapter("Cyber6", "Wintun Userspace Tunnel"));
        assert!(is_tunnel_adapter("WireGuard Tunnel", "WireGuard Tunnel"));
        assert!(is_tunnel_adapter("Local Area Connection", "sing-box TUN"));
        assert!(!is_tunnel_adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201"));
        assert!(!is_tunnel_adapter("Ethernet", "Realtek PCIe GbE"));
    }
}
