//! Endpoint scanner (Android `ScanCandidates.kt`, `ScanTester.kt`,
//! `ScannerActivity.kt`, `MasqueScannerActivity.kt`,
//! `ScanHistory.kt` parity).
//!
//! Candidate generation is ported faithfully: the exact twelve
//! built-in WARP /24s and two MASQUE /24s (user directive — no
//! other built-in ranges, no hardcoded seed IPs), wave port sets,
//! round-robin sampling across (range × port) combinations,
//! custom-range parsing, adaptive follow-up waves focused ~60% on
//! ranges/ports that answered, and the MASQUE SNI candidate list.
//!
//! Testing is a **real handshake probe**, never plain ping: a
//! candidate is dialled through a standalone sing-box core built
//! from the profile's own keys with only the endpoint swapped, and
//! a Delay means handshake + traffic through that endpoint
//! ([`SingBoxProbe`], reusing [`crate::ping`]).
//!
//! MASQUE is the exception, honestly labelled: the bundled
//! usque.exe CLI has no probe subcommand (its shape is
//! `-c <config> nativetun`/`socks`; the real CONNECT-IP probe
//! exists only in the Android usque *library* fork,
//! `masquelib.Probe`), and a full QUIC/TLS CONNECT-IP handshake
//! cannot be reproduced here without a QUIC+TLS stack. So
//! [`UsqueProbe`] measures the transport handshake only —
//! QUIC Version Negotiation response time for h3, TLS
//! ClientHello -> ServerHello time for h2 (see
//! [`MasqueProbeKind::label`]). A Delay therefore proves the
//! endpoint speaks QUIC/TLS at that address:port (and, for h2,
//! accepts the SNI); it does NOT prove the authenticated
//! CONNECT-IP handshake will succeed. The UI must label MASQUE
//! scan delays with that kind, never as a full handshake ping.
//!
//! Auto-scan cadence (Android `AutoScanPolicy`, v1.8.1): inside
//! the profile's 24-hour scan window the current endpoint connects
//! directly first and a scan runs only after that direct attempt
//! fails; outside it, scan before connecting.

use crate::generate::DEFAULT_MASQUE_SNI;
use crate::models::{Family, Profile, Protocol};
use crate::ping::{test_profile, CorePaths, PingOutcome};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanCandidate {
    pub ip: String,
    pub port: u16,
}

impl std::fmt::Display for ScanCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

/// Default scan port; also Generic mode's port for bare IPs/CIDRs.
pub const PORT: u16 = 2408;
pub const WARP_PORTS: &[u16] = &[2408, 500];
pub const WARP_WAVE2_PORTS: &[u16] = &[2408, 500, 4500];
pub const WARP_WAVE3_PORTS: &[u16] = &[2408, 500, 4500, 1701, 4443, 8443, 8095];
/// Cap on one wave's first pass (real-handshake tests are not free).
pub const MAX_CANDIDATES: usize = 48;

/// The full and only built-in WARP range set (user directive
/// 2026-12-04; the 162.159.* ranges are deliberately absent).
pub const WARP_RANGES: &[&str] = &[
    "8.35.211.0/24",
    "8.47.69.0/24",
    "8.39.204.0/24",
    "8.6.112.0/24",
    "8.34.146.0/24",
    "8.39.214.0/24",
    "8.39.125.0/24",
    "8.34.70.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
];

/// Built-in MASQUE ranges (user evidence 2026-12-04).
pub const MASQUE_RANGES: &[&str] = &["162.159.198.0/24", "162.159.199.0/24"];
pub const MASQUE_PORTS: &[u16] = &[443, 500, 1701, 4443, 4500, 8095, 8443];
pub const MASQUE_MAX_CANDIDATES: usize = MAX_CANDIDATES;

/// MASQUE SNI candidates (Android `MasqueProfile.SNI_CANDIDATES`).
/// The default SNI stays `consumer-masque.cloudflareclient.com`.
pub const SNI_CANDIDATES: &[&str] = &[
    "chatgpt.com",
    "tgju.org",
    "grok.com",
    "hcaptcha.com",
    "github.com",
    "sciencedirect.com",
    "elsevier.com",
    "researchgate.net",
    "hyundai.com",
    "verizon.com",
    "scopus.com",
    "sourceforge.net",
    "speedtest.net",
    "npmjs.com",
    "tandfonline.com",
    "speedtest.org",
    "qaraati.ir",
    "iranva.ir",
    "yahoo.com",
];

/// SNI scan list: the profile's effective SNI first, then the
/// candidates, deduplicated (Android auto/manual SNI scan order).
pub fn sni_candidates(current: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let first = current
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MASQUE_SNI);
    out.push(first.to_string());
    for sni in SNI_CANDIDATES {
        if !out.iter().any(|s| s == sni) {
            out.push(sni.to_string());
        }
    }
    out
}

pub fn warp_ports_for_wave(wave: u32) -> &'static [u16] {
    match wave {
        0 | 1 => WARP_PORTS,
        2 => WARP_WAVE2_PORTS,
        _ => WARP_WAVE3_PORTS,
    }
}

// ---------------------------------------------------------------------
// Deterministic RNG (seeded by caller; tests pin the seed)
// ---------------------------------------------------------------------

/// Small xorshift64* — candidate sampling needs no crypto RNG,
/// and a seedable generator keeps scans reproducible in tests.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as u32
        }
    }
}

// ---------------------------------------------------------------------
// CIDR helpers + custom-range parsing
// ---------------------------------------------------------------------

fn parse_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (ip, prefix) = cidr.split_once('/')?;
    let base: Ipv4Addr = ip.trim().parse().ok()?;
    let prefix: u32 = prefix.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((u32::from(base) & mask, prefix))
}

fn range_size(prefix: u32) -> u32 {
    1u32 << (32 - prefix).min(24)
}

fn is_valid_ipv4(host: &str) -> bool {
    host.parse::<Ipv4Addr>().is_ok()
}

fn split_explicit_port(token: &str) -> (&str, Option<u16>) {
    match token.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => match port.parse::<u16>() {
            Ok(p) if p > 0 => (host, Some(p)),
            _ => (token, None),
        },
        _ => (token, None),
    }
}

fn tokens(text: &str) -> Vec<&str> {
    text.split(['\n', ',', ';'])
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect()
}

/// WARP custom ranges: bare IPs become /32, explicit ports are
/// stripped (WARP candidates always test on the wave ports).
pub fn parse_custom_warp(text: &str) -> Vec<String> {
    let mut ranges: Vec<String> = Vec::new();
    for tok in tokens(text) {
        let (host, _) = split_explicit_port(tok);
        let range = if host.contains('/') {
            parse_cidr(host).map(|_| host.to_string())
        } else if is_valid_ipv4(host) {
            Some(format!("{host}/32"))
        } else {
            None
        };
        if let Some(r) = range {
            if !ranges.contains(&r) {
                ranges.push(r);
            }
        }
    }
    ranges
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MasqueCustom {
    pub ranges: Vec<String>,
    pub pinned: Vec<ScanCandidate>,
}

impl MasqueCustom {
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty() && self.pinned.is_empty()
    }
}

/// MASQUE custom field: CIDRs/bare IPs join the (range × port)
/// rotation; an explicit `ip:port` is pinned as-is.
pub fn parse_masque_custom(text: &str) -> MasqueCustom {
    let mut custom = MasqueCustom::default();
    for tok in tokens(text) {
        let (host, port) = split_explicit_port(tok);
        match port {
            Some(p) if p != PORT && is_valid_ipv4(host) => {
                let cand = ScanCandidate {
                    ip: host.to_string(),
                    port: p,
                };
                if !custom.pinned.contains(&cand) {
                    custom.pinned.push(cand);
                }
            }
            _ => {
                let range = if host.contains('/') {
                    parse_cidr(host).map(|_| host.to_string())
                } else if is_valid_ipv4(host) {
                    Some(format!("{host}/32"))
                } else {
                    None
                };
                if let Some(r) = range {
                    if !custom.ranges.contains(&r) {
                        custom.ranges.push(r);
                    }
                }
            }
        }
    }
    custom
}

/// Generic mode: user IPs/CIDRs, explicit port kept, bare entries
/// get [`PORT`]; CIDRs expand to every host (clamped to 1024).
pub fn generic(text: &str) -> Vec<ScanCandidate> {
    let mut out: Vec<ScanCandidate> = Vec::new();
    for tok in tokens(text) {
        let (host, port) = split_explicit_port(tok);
        let port = port.unwrap_or(PORT);
        if let Some((base, prefix)) = parse_cidr(host) {
            let size = range_size(prefix).min(1024);
            for i in 0..size {
                let cand = ScanCandidate {
                    ip: Ipv4Addr::from(base + i).to_string(),
                    port,
                };
                if !out.contains(&cand) {
                    out.push(cand);
                }
            }
        } else if is_valid_ipv4(host) {
            let cand = ScanCandidate {
                ip: host.to_string(),
                port,
            };
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------

/// Round-robin across every (range × port) combination so quotas
/// differ by at most one and no combination can starve.
fn sample_combos(
    ranges: &[String],
    ports: &[u16],
    wanted: usize,
    rng: &mut Rng,
    exclude: &HashSet<ScanCandidate>,
) -> Vec<ScanCandidate> {
    if ranges.is_empty() || ports.is_empty() || wanted == 0 {
        return Vec::new();
    }
    let combos: Vec<(&String, u16)> = ranges
        .iter()
        .flat_map(|r| ports.iter().map(move |p| (r, *p)))
        .collect();
    let mut out: Vec<ScanCandidate> = Vec::new();
    let mut seen: HashSet<ScanCandidate> = exclude.clone();
    // Bounded attempts: tiny custom ranges can run dry.
    let max_attempts = wanted.saturating_mul(64).max(256);
    let mut attempts = 0usize;
    let mut idx = 0usize;
    while out.len() < wanted && attempts < max_attempts {
        let (range, port) = combos[idx % combos.len()];
        idx += 1;
        attempts += 1;
        let Some((base, prefix)) = parse_cidr(range) else {
            continue;
        };
        let ip = Ipv4Addr::from(base + rng.below(range_size(prefix))).to_string();
        let cand = ScanCandidate { ip, port };
        if seen.insert(cand.clone()) {
            out.push(cand);
        }
    }
    out
}

fn candidate_in_range(cand: &ScanCandidate, range: &str) -> bool {
    let (Ok(ip), Some((base, prefix))) = (cand.ip.parse::<Ipv4Addr>(), parse_cidr(range)) else {
        return false;
    };
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(ip) & mask == base
}

/// Adaptive sampling: with responders, ~60% of the wave focuses on
/// their ranges/ports and 40% keeps exploring broadly.
fn adaptive_sample(
    ranges: &[String],
    ports: &[u16],
    wanted: usize,
    rng: &mut Rng,
    exclude: &HashSet<ScanCandidate>,
    responders: &[ScanCandidate],
) -> Vec<ScanCandidate> {
    if wanted == 0 || ranges.is_empty() || ports.is_empty() {
        return Vec::new();
    }
    let focus_ranges: Vec<String> = ranges
        .iter()
        .filter(|r| responders.iter().any(|c| candidate_in_range(c, r)))
        .cloned()
        .collect();
    let focus_ports: Vec<u16> = ports
        .iter()
        .copied()
        .filter(|p| responders.iter().any(|c| c.port == *p))
        .collect();
    if focus_ranges.is_empty() && focus_ports.is_empty() {
        return sample_combos(ranges, ports, wanted, rng, exclude);
    }
    let focused = wanted * 60 / 100;
    let range_focused = if focus_ranges.is_empty() {
        0
    } else {
        focused / 2
    };
    let port_focused = if focus_ports.is_empty() {
        0
    } else {
        focused - range_focused
    };
    let mut out: Vec<ScanCandidate> = Vec::new();
    let mut seen = exclude.clone();
    fn add(
        part: Vec<ScanCandidate>,
        seen: &mut HashSet<ScanCandidate>,
        out: &mut Vec<ScanCandidate>,
    ) {
        for cand in part {
            if seen.insert(cand.clone()) {
                out.push(cand);
            }
        }
    }
    if range_focused > 0 {
        let part = sample_combos(&focus_ranges, ports, range_focused, rng, &seen);
        add(part, &mut seen, &mut out);
    }
    if port_focused > 0 {
        let part = sample_combos(ranges, &focus_ports, port_focused, rng, &seen);
        add(part, &mut seen, &mut out);
    }
    if out.len() < wanted {
        let part = sample_combos(ranges, ports, wanted - out.len(), rng, &seen);
        add(part, &mut seen, &mut out);
    }
    out.truncate(wanted);
    out
}

/// WARP wave 1: `count` (1..=48) candidates across the built-in
/// ranges plus custom extras, on wave-1 ports.
pub fn warp(count: usize, rng: &mut Rng, custom_text: &str) -> Vec<ScanCandidate> {
    let wanted = count.clamp(1, MAX_CANDIDATES);
    let mut ranges: Vec<String> = WARP_RANGES.iter().map(|s| s.to_string()).collect();
    ranges.extend(parse_custom_warp(custom_text));
    sample_combos(&ranges, WARP_PORTS, wanted, rng, &HashSet::new())
}

/// One adaptive WARP wave. `pinned` (current + learned endpoints)
/// leads wave 1; `exclude` holds everything already tested.
pub fn warp_wave(
    wave: u32,
    count: usize,
    rng: &mut Rng,
    custom_text: &str,
    exclude: &HashSet<ScanCandidate>,
    pinned: &[ScanCandidate],
    responders: &[ScanCandidate],
) -> Vec<ScanCandidate> {
    if count == 0 {
        return Vec::new();
    }
    let mut out: Vec<ScanCandidate> = Vec::new();
    if wave <= 1 {
        for cand in pinned {
            if out.len() < count && !exclude.contains(cand) && !out.contains(cand) {
                out.push(cand.clone());
            }
        }
    }
    let mut ranges: Vec<String> = WARP_RANGES.iter().map(|s| s.to_string()).collect();
    for r in parse_custom_warp(custom_text) {
        if !ranges.contains(&r) {
            ranges.push(r);
        }
    }
    let mut seen = exclude.clone();
    seen.extend(out.iter().cloned());
    let sampled = adaptive_sample(
        &ranges,
        warp_ports_for_wave(wave),
        count - out.len(),
        rng,
        &seen,
        responders,
    );
    out.extend(sampled);
    out.truncate(count);
    out
}

/// MASQUE first pass: current endpoint pinned first, custom
/// entries replace the built-in ranges when present.
pub fn masque(
    current: Option<&ScanCandidate>,
    rng: &mut Rng,
    custom_text: &str,
) -> Vec<ScanCandidate> {
    let mut out: Vec<ScanCandidate> = Vec::new();
    if let Some(c) = current {
        out.push(c.clone());
    }
    let custom = parse_masque_custom(custom_text);
    for cand in &custom.pinned {
        if !out.contains(cand) {
            out.push(cand.clone());
        }
    }
    let ranges: Vec<String> = if custom.is_empty() {
        MASQUE_RANGES.iter().map(|s| s.to_string()).collect()
    } else {
        custom.ranges.clone()
    };
    if out.len() < MASQUE_MAX_CANDIDATES && !ranges.is_empty() {
        let seen: HashSet<ScanCandidate> = out.iter().cloned().collect();
        out.extend(sample_combos(
            &ranges,
            MASQUE_PORTS,
            MASQUE_MAX_CANDIDATES - out.len(),
            rng,
            &seen,
        ));
    }
    out.truncate(MASQUE_MAX_CANDIDATES);
    out
}

/// One adaptive MASQUE wave, mirroring [`warp_wave`].
pub fn masque_wave(
    wave: u32,
    count: usize,
    rng: &mut Rng,
    custom_text: &str,
    exclude: &HashSet<ScanCandidate>,
    pinned: &[ScanCandidate],
    responders: &[ScanCandidate],
) -> Vec<ScanCandidate> {
    if count == 0 {
        return Vec::new();
    }
    let custom = parse_masque_custom(custom_text);
    let mut out: Vec<ScanCandidate> = Vec::new();
    if wave <= 1 {
        for cand in pinned.iter().chain(custom.pinned.iter()) {
            if out.len() < count && !exclude.contains(cand) && !out.contains(cand) {
                out.push(cand.clone());
            }
        }
    }
    let ranges: Vec<String> = if custom.is_empty() {
        MASQUE_RANGES.iter().map(|s| s.to_string()).collect()
    } else {
        custom.ranges.clone()
    };
    if !ranges.is_empty() && out.len() < count {
        let mut seen = exclude.clone();
        seen.extend(out.iter().cloned());
        out.extend(adaptive_sample(
            &ranges,
            MASQUE_PORTS,
            count - out.len(),
            rng,
            &seen,
            responders,
        ));
    }
    out.truncate(count);
    out
}

// ---------------------------------------------------------------------
// Adaptive + auto-scan policy (pure)
// ---------------------------------------------------------------------

pub mod adaptive {
    pub const MANUAL_BUDGET_MS: u64 = 90_000;
    pub const AUTO_BUDGET_MS: u64 = 30_000;
    pub const TARGET_RESPONDERS: usize = 3;
    pub const MANUAL_EARLY_STOP_RESPONDERS: usize = 10;
    pub const AUTO_EARLY_STOP_RESPONDERS: usize = 5;
    pub const MAX_WAVES: u32 = 3;

    pub fn should_run_next_wave(
        wave: u32,
        responders: usize,
        elapsed_ms: u64,
        budget_ms: u64,
    ) -> bool {
        (1..MAX_WAVES).contains(&wave)
            && responders < TARGET_RESPONDERS
            && budget_ms.saturating_sub(elapsed_ms) >= 8_000
    }

    pub fn should_retest(responders: usize, elapsed_ms: u64, budget_ms: u64) -> bool {
        responders > 0 && budget_ms.saturating_sub(elapsed_ms) >= 4_000
    }

    pub fn manual_wave_count(base_count: usize, wave: u32) -> usize {
        let base = base_count.clamp(1, super::MAX_CANDIDATES);
        match wave {
            0 | 1 => base,
            2 => (base * 2).min(96),
            _ => (base * 3).min(144),
        }
    }

    pub fn auto_wave_count(wave: u32) -> usize {
        if wave <= 1 {
            48
        } else {
            72
        }
    }

    pub fn wireguard_timeout_ms(wave: u32, auto: bool) -> u64 {
        match (wave, auto) {
            (0 | 1, _) => 3_000,
            (2, _) => 4_000,
            (_, true) => 4_000,
            _ => 5_000,
        }
    }

    pub fn masque_timeout_ms(wave: u32, auto: bool) -> u64 {
        match (wave, auto) {
            (0 | 1, _) => 4_000,
            (2, _) => 5_000,
            (_, true) => 5_000,
            _ => 6_000,
        }
    }

    /// Confirmation score: average on success, penalised on failure.
    pub fn retest_score(first_delay_ms: u32, retest_delay_ms: Option<u32>) -> u32 {
        match retest_delay_ms {
            None => first_delay_ms + 750,
            Some(ms) => (first_delay_ms + ms) / 2,
        }
    }
}

/// 24-hour + direct-first auto-scan rule (pure).
pub mod auto_scan {
    pub const REFRESH_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;

    /// A fresh scan is due when the profile never completed one or
    /// the last completed scan is at least 24 hours old (clock
    /// going backwards also counts as due, as on Android).
    pub fn should_scan_before_connect(last_scan_at_ms: i64, now_ms: i64) -> bool {
        last_scan_at_ms <= 0
            || now_ms < last_scan_at_ms
            || now_ms - last_scan_at_ms >= REFRESH_INTERVAL_MS
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Decision {
        /// Scan first, then connect to the winner.
        ScanBeforeConnect,
        /// Inside the 24 h window: dial the current endpoint first.
        DirectFirst,
        /// Direct attempt failed inside the window: scan now.
        ScanAfterDirectFailure,
        /// Direct attempt succeeded: done, no scan.
        Done,
    }

    /// `direct_ok`: None = not attempted yet.
    pub fn decide(last_scan_at_ms: i64, now_ms: i64, direct_ok: Option<bool>) -> Decision {
        match direct_ok {
            Some(true) => Decision::Done,
            Some(false) => Decision::ScanAfterDirectFailure,
            None => {
                if should_scan_before_connect(last_scan_at_ms, now_ms) {
                    Decision::ScanBeforeConnect
                } else {
                    Decision::DirectFirst
                }
            }
        }
    }

    // -------------------------------------------------------------
    // Connect sequencing state machine (pure; coordinator wires
    // the actions to the real scan/connect calls and feeds the
    // outcomes back as events).
    //
    // Flow: Start -> (fresh: TryDirect | stale/never: StartScan).
    // Direct success ends it (no scan, and the scan timestamp is
    // NOT refreshed — no scan happened). Direct failure scans.
    // A scan winner is connected; winner-connect failure falls
    // back to the current endpoint unless direct already failed.
    // A scan with no winner falls back to direct when it ran
    // before any direct attempt (the stale endpoint may still
    // work), and fails when direct already failed. Cancel from
    // any active phase lands in Cancelled with Abort (the
    // coordinator stops the scan/connect; manual cancel is never
    // a failure). Unexpected events are ignored, never panics.
    // -------------------------------------------------------------

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum State {
        Idle,
        DirectAttempt,
        Scanning { after_direct_failure: bool },
        ConnectingWinner { after_direct_failure: bool },
        Connected,
        Failed,
        Cancelled,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Event {
        Start {
            enabled: bool,
            last_scan_at_ms: i64,
            now_ms: i64,
        },
        DirectSucceeded,
        DirectFailed,
        ScanFinished {
            winner: bool,
        },
        WinnerConnectSucceeded,
        WinnerConnectFailed,
        Cancel,
        Reset,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Action {
        None,
        /// Connect to the profile's current endpoint.
        TryDirect,
        /// Run the endpoint/SNI scan (coordinator stamps
        /// last_scan_at_ms when the scan completes).
        StartScan,
        /// Apply the scan winner and connect to it.
        ConnectWinner,
        /// Stop the in-flight scan/connect (manual cancel).
        Abort,
    }

    /// Total transition function: every (state, event) pair is
    /// defined; irrelevant events leave the state unchanged.
    pub fn transition(state: State, event: Event) -> (State, Action) {
        use Action as A;
        use Event as E;
        use State as S;
        match (state, event) {
            (_, E::Reset) => (S::Idle, A::None),
            (
                S::Idle | S::Failed | S::Cancelled,
                E::Start {
                    enabled,
                    last_scan_at_ms,
                    now_ms,
                },
            ) => {
                if enabled && should_scan_before_connect(last_scan_at_ms, now_ms) {
                    (
                        S::Scanning {
                            after_direct_failure: false,
                        },
                        A::StartScan,
                    )
                } else {
                    (S::DirectAttempt, A::TryDirect)
                }
            }
            (S::DirectAttempt, E::DirectSucceeded) => (S::Connected, A::None),
            (S::DirectAttempt, E::DirectFailed) => (
                S::Scanning {
                    after_direct_failure: true,
                },
                A::StartScan,
            ),
            (
                S::Scanning {
                    after_direct_failure,
                },
                E::ScanFinished { winner: true },
            ) => (
                S::ConnectingWinner {
                    after_direct_failure,
                },
                A::ConnectWinner,
            ),
            (
                S::Scanning {
                    after_direct_failure: true,
                },
                E::ScanFinished { winner: false },
            ) => (S::Failed, A::None),
            (
                S::Scanning {
                    after_direct_failure: false,
                },
                E::ScanFinished { winner: false },
            ) => (S::DirectAttempt, A::TryDirect),
            (S::ConnectingWinner { .. }, E::WinnerConnectSucceeded) => (S::Connected, A::None),
            (
                S::ConnectingWinner {
                    after_direct_failure: true,
                },
                E::WinnerConnectFailed,
            ) => (S::Failed, A::None),
            (
                S::ConnectingWinner {
                    after_direct_failure: false,
                },
                E::WinnerConnectFailed,
            ) => (S::DirectAttempt, A::TryDirect),
            (S::DirectAttempt | S::Scanning { .. } | S::ConnectingWinner { .. }, E::Cancel) => {
                (S::Cancelled, A::Abort)
            }
            // Double-start, cancel while idle/connected/terminal,
            // and every out-of-phase outcome: ignore.
            _ => (state, A::None),
        }
    }

    /// Stateful wrapper for the coordinator.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Sequencer {
        state: State,
    }

    impl Default for Sequencer {
        fn default() -> Self {
            Sequencer { state: State::Idle }
        }
    }

    impl Sequencer {
        pub fn new() -> Self {
            Sequencer::default()
        }
        pub fn state(&self) -> State {
            self.state
        }
        pub fn is_active(&self) -> bool {
            matches!(
                self.state,
                State::DirectAttempt | State::Scanning { .. } | State::ConnectingWinner { .. }
            )
        }
        /// Feed one event; returns the action to perform now.
        pub fn handle(&mut self, event: Event) -> Action {
            let (state, action) = transition(self.state, event);
            self.state = state;
            action
        }
    }
}

// ---------------------------------------------------------------------
// Real-handshake probes
// ---------------------------------------------------------------------

/// One candidate test. Implementations must run a real handshake
/// with the profile's own credentials — plain ICMP/TCP ping of
/// the candidate is explicitly not a scan result.
pub trait Probe: Sync {
    fn probe(
        &self,
        profile: &Profile,
        candidate: &ScanCandidate,
        sni: Option<&str>,
        timeout_ms: u64,
    ) -> PingOutcome;
}

/// WireGuard/AmneziaWG (and HY2/TUIC-shaped) probe: clone the
/// profile with only the endpoint swapped and run the standalone
/// sing-box test core; the probe traffic forces the handshake.
pub struct SingBoxProbe {
    pub cores: CorePaths,
}

impl Probe for SingBoxProbe {
    fn probe(
        &self,
        profile: &Profile,
        candidate: &ScanCandidate,
        _sni: Option<&str>,
        timeout_ms: u64,
    ) -> PingOutcome {
        if profile.family == Family::Masque {
            // MASQUE has its own transport probe; never Skipped.
            return UsqueProbe.probe(profile, candidate, _sni, timeout_ms);
        }
        let mut swapped = profile.clone();
        swapped.server = candidate.ip.clone();
        swapped.port = candidate.port;
        test_profile(&swapped, &self.cores, timeout_ms)
    }
}

/// What a MASQUE scan Delay actually measured. The UI must show
/// [`MasqueProbeKind::label`] beside MASQUE delays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasqueProbeKind {
    /// h3: UDP QUIC long-header packet with a grease version;
    /// Delay = time to the server's Version Negotiation reply.
    /// Proves a QUIC endpoint answers at ip:port. Does not test
    /// SNI, TLS, or the authenticated CONNECT-IP handshake.
    QuicVersionNegotiation,
    /// h2: TCP + TLS ClientHello (with SNI, ALPN h2); Delay =
    /// time to ServerHello. Proves TLS + SNI acceptance. Does
    /// not test the authenticated CONNECT-IP handshake.
    TlsClientHello,
}

impl MasqueProbeKind {
    pub fn label(self) -> &'static str {
        match self {
            MasqueProbeKind::QuicVersionNegotiation => {
                "QUIC transport response (not a full MASQUE handshake; SNI untested)"
            }
            MasqueProbeKind::TlsClientHello => {
                "TLS handshake response (not a full MASQUE handshake)"
            }
        }
    }
}

/// Probe kind for a profile's transport (`transport` param,
/// default h3, mirroring `generate_usque`).
pub fn masque_probe_kind(profile: &Profile) -> MasqueProbeKind {
    match profile
        .params
        .get("transport")
        .map(|t| t.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("h2") => MasqueProbeKind::TlsClientHello,
        _ => MasqueProbeKind::QuicVersionNegotiation,
    }
}

/// MASQUE transport probe (see module docs for the honest
/// limits). Never returns Skipped for a MASQUE candidate: every
/// candidate is really probed and yields Delay or Failed.
pub struct UsqueProbe;

impl Probe for UsqueProbe {
    fn probe(
        &self,
        profile: &Profile,
        candidate: &ScanCandidate,
        sni: Option<&str>,
        timeout_ms: u64,
    ) -> PingOutcome {
        if profile.family != Family::Masque {
            return PingOutcome::Failed {
                reason: "MASQUE probe used for a non-MASQUE profile".to_string(),
            };
        }
        let Ok(ip) = candidate.ip.trim().parse::<IpAddr>() else {
            return PingOutcome::Failed {
                reason: format!("invalid candidate IP: {}", candidate.ip),
            };
        };
        if candidate.port == 0 {
            return PingOutcome::Failed {
                reason: "invalid candidate port: 0".to_string(),
            };
        }
        let timeout = Duration::from_millis(timeout_ms.max(1));
        let result = match masque_probe_kind(profile) {
            MasqueProbeKind::QuicVersionNegotiation => {
                quic_version_negotiation_probe(ip, candidate.port, timeout)
            }
            MasqueProbeKind::TlsClientHello => {
                let sni = sni
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        profile
                            .params
                            .get("sni")
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or(DEFAULT_MASQUE_SNI);
                tls_client_hello_probe(ip, candidate.port, sni, timeout)
            }
        };
        match result {
            Ok(ms) => PingOutcome::Delay { ms },
            Err(reason) => PingOutcome::Failed { reason },
        }
    }
}

/// SplitMix64 stream seeded from time + pid, for connection IDs
/// and TLS random (not security-critical: probe packets only).
fn probe_random() -> u64 {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = nanos
        ^ (std::process::id() as u64).rotate_left(32)
        ^ COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// QUIC long-header packet with a grease version (RFC 9000
/// §15 / version negotiation trigger), padded to 1200 bytes so
/// it is not dropped as an undersized Initial. Returns the
/// packet plus (dcid, scid) for response validation.
fn quic_vn_trigger() -> (Vec<u8>, [u8; 8], [u8; 8]) {
    let dcid = probe_random().to_be_bytes();
    let scid = probe_random().to_be_bytes();
    let mut pkt = Vec::with_capacity(1200);
    pkt.push(0xc0); // long header, Initial type bits
    pkt.extend_from_slice(&0x0a0a_0a0au32.to_be_bytes()); // grease version
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(&dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(&scid);
    pkt.resize(1200, 0);
    (pkt, dcid, scid)
}

/// Validate a Version Negotiation reply to our trigger: long
/// header, version 0, connection IDs swapped, at least one
/// supported version listed.
fn is_version_negotiation_reply(pkt: &[u8], dcid: &[u8; 8], scid: &[u8; 8]) -> bool {
    if pkt.len() < 7 || pkt[0] & 0x80 == 0 {
        return false;
    }
    if pkt[1..5] != [0, 0, 0, 0] {
        return false;
    }
    let mut i = 5;
    let read_cid = |pkt: &[u8], i: &mut usize| -> Option<Vec<u8>> {
        let len = *pkt.get(*i)? as usize;
        *i += 1;
        let cid = pkt.get(*i..*i + len)?.to_vec();
        *i += len;
        Some(cid)
    };
    let Some(reply_dcid) = read_cid(pkt, &mut i) else {
        return false;
    };
    let Some(reply_scid) = read_cid(pkt, &mut i) else {
        return false;
    };
    reply_dcid == scid
        && reply_scid == dcid
        && pkt.len() - i >= 4
        && (pkt.len() - i).is_multiple_of(4)
}

fn quic_version_negotiation_probe(ip: IpAddr, port: u16, timeout: Duration) -> Result<u32, String> {
    let bind: SocketAddr = if ip.is_ipv6() {
        "[::]:0".parse().expect("literal")
    } else {
        "0.0.0.0:0".parse().expect("literal")
    };
    let socket = UdpSocket::bind(bind).map_err(|e| format!("QUIC probe bind failed: {e}"))?;
    socket
        .connect(SocketAddr::new(ip, port))
        .map_err(|e| format!("QUIC probe connect failed: {e}"))?;
    let (pkt, dcid, scid) = quic_vn_trigger();
    let start = Instant::now();
    let deadline = start + timeout;
    socket
        .send(&pkt)
        .map_err(|e| format!("QUIC probe send failed: {e}"))?;
    let mut buf = [0u8; 2048];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("QUIC version-negotiation probe timed out".to_string());
        }
        socket
            .set_read_timeout(Some(remaining))
            .map_err(|e| format!("QUIC probe timeout setup failed: {e}"))?;
        match socket.recv(&mut buf) {
            Ok(n) => {
                if is_version_negotiation_reply(&buf[..n], &dcid, &scid) {
                    return Ok(start.elapsed().as_millis() as u32);
                }
                // Unrelated/malformed datagram: keep waiting
                // until the deadline rather than failing fast on
                // noise.
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err("QUIC version-negotiation probe timed out".to_string());
            }
            Err(e) => return Err(format!("QUIC probe receive failed: {e}")),
        }
    }
}

/// Minimal TLS 1.3-capable ClientHello record with SNI + ALPN
/// h2. The key_share is a syntactically valid x25519 point
/// derived from `random`; the probe never completes the
/// handshake, it only needs ServerHello vs alert.
fn build_client_hello(sni: &str, random: &[u8; 32]) -> Vec<u8> {
    fn ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
        out.extend_from_slice(&ty.to_be_bytes());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    }
    let mut extensions = Vec::new();
    // server_name
    let mut sni_body = Vec::new();
    let entry_len = 1 + 2 + sni.len();
    sni_body.extend_from_slice(&(entry_len as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());
    ext(&mut extensions, 0, &sni_body);
    // supported_versions: TLS 1.3, TLS 1.2
    ext(&mut extensions, 43, &[4, 0x03, 0x04, 0x03, 0x03]);
    // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256,
    // rsa_pkcs1_sha256
    ext(
        &mut extensions,
        13,
        &[0, 6, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01],
    );
    // supported_groups: x25519, secp256r1
    ext(&mut extensions, 10, &[0, 4, 0x00, 0x1d, 0x00, 0x17]);
    // key_share: x25519, 32 bytes
    let mut ks = Vec::new();
    ks.extend_from_slice(&36u16.to_be_bytes());
    ks.extend_from_slice(&0x001du16.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    // x25519 basepoint as the share: a syntactically valid
    // point (random bytes could be a rejected low-order point).
    let mut share = [0u8; 32];
    share[0] = 9;
    ks.extend_from_slice(&share);
    ext(&mut extensions, 51, &ks);
    // ALPN: h2
    ext(&mut extensions, 16, &[0, 3, 2, b'h', b'2']);
    // ec_point_formats: uncompressed
    ext(&mut extensions, 11, &[1, 0]);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]); // legacy_version
    hello.extend_from_slice(random);
    hello.push(32); // session id length
    hello.extend_from_slice(random);
    let suites: [u16; 5] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f];
    hello.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for suite in suites {
        hello.extend_from_slice(&suite.to_be_bytes());
    }
    hello.extend_from_slice(&[1, 0]); // compression: null
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut record = Vec::with_capacity(5 + 4 + hello.len());
    record.push(22); // handshake
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&((4 + hello.len()) as u16).to_be_bytes());
    record.push(1); // ClientHello
    let len = hello.len();
    record.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    record.extend_from_slice(&hello);
    record
}

/// Classify the first TLS record from the server: ServerHello
/// is success, alert/EOF/garbage is a named failure.
fn classify_tls_response(record: &[u8]) -> Result<(), String> {
    if record.len() < 6 {
        return Err("TLS probe: short response".to_string());
    }
    match record[0] {
        22 if record[5] == 2 => Ok(()), // handshake ServerHello
        21 => Err(format!(
            "TLS probe: server alert (level {}, description {})",
            record.get(5).copied().unwrap_or(0),
            record.get(6).copied().unwrap_or(0)
        )),
        other => Err(format!("TLS probe: unexpected record type {other}")),
    }
}

fn tls_client_hello_probe(
    ip: IpAddr,
    port: u16,
    sni: &str,
    timeout: Duration,
) -> Result<u32, String> {
    if sni.is_empty() || sni.len() > 253 || !sni.is_ascii() {
        return Err(format!("TLS probe: invalid SNI {sni:?}"));
    }
    let start = Instant::now();
    let deadline = start + timeout;
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout)
        .map_err(|e| format!("TLS probe connect failed: {e}"))?;
    let mut random = [0u8; 32];
    for chunk in random.chunks_mut(8) {
        chunk.copy_from_slice(&probe_random().to_be_bytes()[..chunk.len()]);
    }
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("TLS probe timeout setup failed: {e}"))?;
    stream
        .write_all(&build_client_hello(sni, &random))
        .map_err(|e| format!("TLS probe send failed: {e}"))?;
    // Read one record (header + payload, capped).
    let mut header = [0u8; 5];
    read_exact_deadline(&mut stream, &mut header, deadline)
        .map_err(|e| format!("TLS probe: {e}"))?;
    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if payload_len > 16_384 {
        return Err("TLS probe: oversized record".to_string());
    }
    let mut record = header.to_vec();
    let mut payload = vec![0u8; payload_len];
    read_exact_deadline(&mut stream, &mut payload, deadline)
        .map_err(|e| format!("TLS probe: {e}"))?;
    record.extend_from_slice(&payload);
    classify_tls_response(&record)?;
    Ok(start.elapsed().as_millis() as u32)
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), String> {
    let mut filled = 0;
    while filled < buf.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out waiting for ServerHello".to_string());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| format!("timeout setup failed: {e}"))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err("server closed connection".to_string()),
            Ok(n) => filled += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err("timed out waiting for ServerHello".to_string());
            }
            Err(e) => return Err(format!("read failed: {e}")),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHit {
    pub candidate: ScanCandidate,
    pub outcome: PingOutcome,
}

/// Run one wave with bounded parallelism, an overall deadline,
/// and cooperative cancellation. Responders come first, fastest
/// first; untested candidates are reported Skipped, not dropped.
pub fn scan_wave<P: Probe>(
    probe: &P,
    profile: &Profile,
    candidates: &[ScanCandidate],
    sni: Option<&str>,
    timeout_ms: u64,
    budget: Duration,
    cancel: &AtomicBool,
) -> Vec<ScanHit> {
    scan_wave_progress(
        probe,
        profile,
        candidates,
        sni,
        timeout_ms,
        budget,
        cancel,
        &|_| {},
    )
}

/// Like [`scan_wave`], but `on_hit` fires the moment each
/// candidate's outcome lands (Android ScannerActivity live
/// results: responders appear ranked while the scan still runs,
/// failures only advance the tested counter).
#[allow(clippy::too_many_arguments)]
pub fn scan_wave_progress<P: Probe>(
    probe: &P,
    profile: &Profile,
    candidates: &[ScanCandidate],
    sni: Option<&str>,
    timeout_ms: u64,
    budget: Duration,
    cancel: &AtomicBool,
    on_hit: &(dyn Fn(&ScanHit) + Sync),
) -> Vec<ScanHit> {
    let deadline = Instant::now() + budget;
    let mut hits: Vec<ScanHit> = Vec::with_capacity(candidates.len());
    for chunk in candidates.chunks(crate::ping::MAX_PARALLEL) {
        if cancel.load(Ordering::SeqCst) || Instant::now() >= deadline {
            for cand in chunk {
                let hit = ScanHit {
                    candidate: cand.clone(),
                    outcome: PingOutcome::Skipped {
                        reason: if cancel.load(Ordering::SeqCst) {
                            "cancelled".to_string()
                        } else {
                            "scan budget exhausted".to_string()
                        },
                    },
                };
                on_hit(&hit);
                hits.push(hit);
            }
            continue;
        }
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        let per_probe = timeout_ms.min(remaining_ms.max(1));
        let chunk_hits: Vec<ScanHit> = std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel::<ScanHit>();
            for cand in chunk {
                let tx = tx.clone();
                scope.spawn(move || {
                    let hit = ScanHit {
                        candidate: cand.clone(),
                        outcome: probe.probe(profile, cand, sni, per_probe),
                    };
                    let _ = tx.send(hit);
                });
            }
            drop(tx);
            let mut out = Vec::with_capacity(chunk.len());
            for hit in rx {
                on_hit(&hit);
                out.push(hit);
            }
            out
        });
        hits.extend(chunk_hits);
    }
    hits.sort_by_key(|h| match h.outcome.delay_ms() {
        Some(ms) => (0u8, ms),
        None => (1u8, u32::MAX),
    });
    hits
}

/// MASQUE SNI scan (Android MasqueScannerActivity SNI mode):
/// every candidate SNI gets a real transport handshake against
/// the profile's current endpoint, in parallel, streaming each
/// outcome via `on_hit` as (sni, outcome). Responders only are
/// listed by the UI, fastest first; tap applies that SNI.
pub fn scan_sni_progress<P: Probe>(
    probe: &P,
    profile: &Profile,
    candidate: &ScanCandidate,
    snis: &[String],
    timeout_ms: u64,
    cancel: &AtomicBool,
    on_hit: &(dyn Fn(&str, &PingOutcome) + Sync),
) -> Vec<(String, PingOutcome)> {
    let mut out: Vec<(String, PingOutcome)> = Vec::with_capacity(snis.len());
    for chunk in snis.chunks(crate::ping::MAX_PARALLEL) {
        if cancel.load(Ordering::SeqCst) {
            for sni in chunk {
                let outcome = PingOutcome::Skipped {
                    reason: "cancelled".to_string(),
                };
                on_hit(sni, &outcome);
                out.push((sni.clone(), outcome));
            }
            continue;
        }
        let chunk_out: Vec<(String, PingOutcome)> = std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel::<(String, PingOutcome)>();
            for sni in chunk {
                let tx = tx.clone();
                scope.spawn(move || {
                    let outcome = probe.probe(profile, candidate, Some(sni), timeout_ms);
                    let _ = tx.send((sni.clone(), outcome));
                });
            }
            drop(tx);
            let mut v = Vec::with_capacity(chunk.len());
            for (sni, outcome) in rx {
                on_hit(&sni, &outcome);
                v.push((sni, outcome));
            }
            v
        });
        out.extend(chunk_out);
    }
    out.sort_by_key(|(_, o)| match o.delay_ms() {
        Some(ms) => (0u8, ms),
        None => (1u8, u32::MAX),
    });
    out
}

/// Scanner-bearing profiles: the only ones AUTO-SCAN touches
/// (Android `isScannerProfile`: WARP or MASQUE). Windows has
/// no badge field, so a WARP profile is recognised by its
/// fetched name, the canonical Cloudflare endpoint, a
/// `reserved` peer param (WARP client_id bytes), or a server
/// already inside the built-in WARP ranges (a previously
/// scanned winner). Generic WireGuard/AmneziaWG is never
/// auto-scanned — it has no scan ranges.
pub fn is_scanner_profile(profile: &Profile) -> bool {
    match profile.family {
        Family::Masque => true,
        Family::WireGuard => {
            profile.name.starts_with("WARP · auto")
                || profile
                    .server
                    .eq_ignore_ascii_case("engage.cloudflareclient.com")
                || profile.params.contains_key("reserved")
                || WARP_RANGES.iter().any(|range| {
                    candidate_in_range(
                        &ScanCandidate {
                            ip: profile.server.clone(),
                            port: profile.port,
                        },
                        range,
                    )
                })
        }
        Family::V2ray => false,
    }
}

/// Apply a winning candidate (and optional SNI) to a profile.
/// WireGuard: server/port plus the `Endpoint =` line of the
/// stored conf (Android `applyAutoEndpoint` rewrites raw too,
/// so export/subscription identity never points at the dead
/// endpoint). MASQUE: the active-transport endpoint params +
/// `sni` param that `generate_usque` reads, mirrored into
/// the registration JSON raw.
pub fn apply_winner(profile: &Profile, candidate: &ScanCandidate, sni: Option<&str>) -> Profile {
    let mut out = profile.clone();
    match profile.protocol {
        Protocol::Masque => {
            let is_h2 = out
                .params
                .get("transport")
                .map(|t| t.eq_ignore_ascii_case("h2"))
                .unwrap_or(false);
            if is_h2 {
                out.params
                    .insert("endpoint_h2_v4".into(), candidate.ip.clone());
                out.params
                    .insert("endpoint_h2_port".into(), candidate.port.to_string());
            } else {
                out.params
                    .insert("endpoint_v4".into(), candidate.ip.clone());
                out.params
                    .insert("endpoint_port".into(), candidate.port.to_string());
            }
            if let Some(sni) = sni {
                out.params.insert("sni".into(), sni.to_string());
            }
            out.server = candidate.ip.clone();
            out.port = candidate.port;
            if let Some(raw) = out.raw_link.clone() {
                if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(sni) = sni {
                        value["sni"] = serde_json::json!(sni);
                    }
                    out.raw_link = Some(value.to_string());
                }
            }
        }
        _ => {
            out.server = candidate.ip.clone();
            out.port = candidate.port;
            if let Some(raw) = out.raw_link.clone() {
                let endpoint = format!("{}:{}", candidate.ip, candidate.port);
                let mut replaced = false;
                let lines: Vec<String> = raw
                    .lines()
                    .map(|line| {
                        let trimmed = line.trim_start();
                        if !replaced
                            && trimmed
                                .split('=')
                                .next()
                                .is_some_and(|k| k.trim().eq_ignore_ascii_case("endpoint"))
                        {
                            replaced = true;
                            format!("Endpoint = {endpoint}")
                        } else {
                            line.to_string()
                        }
                    })
                    .collect();
                if replaced {
                    out.raw_link = Some(lines.join("\n"));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn wg_profile() -> Profile {
        Profile {
            id: "wg".into(),
            name: "wg".into(),
            family: Family::WireGuard,
            protocol: Protocol::WireGuard,
            server: "engage.cloudflareclient.com".into(),
            port: 2408,
            credential: None,
            params: BTreeMap::new(),
            raw_link: None,
            subscription_id: None,
            ping_ms: None,
            created_at: 0,
            tls_fragment: Default::default(),
            last_scan_at_ms: None,
            pinned: false,
        }
    }

    #[test]
    fn warp_wave1_shape_and_quotas() {
        let mut rng = Rng::new(42);
        let cands = warp(48, &mut rng, "");
        assert_eq!(cands.len(), 48);
        let unique: HashSet<_> = cands.iter().collect();
        assert_eq!(unique.len(), 48);
        assert!(cands.iter().all(|c| WARP_PORTS.contains(&c.port)));
        assert!(cands
            .iter()
            .all(|c| WARP_RANGES.iter().any(|r| candidate_in_range(c, r))));
        // 12 ranges x 2 ports = 24 combos, exactly 2 each.
        for range in WARP_RANGES {
            for port in WARP_PORTS {
                let n = cands
                    .iter()
                    .filter(|c| c.port == *port && candidate_in_range(c, range))
                    .count();
                assert_eq!(n, 2, "{range}:{port}");
            }
        }
        // Deterministic for a pinned seed.
        let mut rng2 = Rng::new(42);
        assert_eq!(warp(48, &mut rng2, ""), cands);
    }

    #[test]
    fn custom_parsing_rules() {
        assert_eq!(
            parse_custom_warp("203.0.113.7:51820\n198.51.100.0/24, junk"),
            vec!["203.0.113.7/32", "198.51.100.0/24"]
        );
        let custom = parse_masque_custom("203.0.113.7:8443\n198.51.100.9");
        assert_eq!(
            custom.pinned,
            vec![ScanCandidate {
                ip: "203.0.113.7".into(),
                port: 8443
            }]
        );
        assert_eq!(custom.ranges, vec!["198.51.100.9/32"]);
        let generic = generic("203.0.113.0/30:51820\n198.51.100.9");
        assert_eq!(generic.len(), 5);
        assert_eq!(generic[0].port, 51820);
        assert_eq!(generic[4].port, PORT);
    }

    #[test]
    fn masque_candidates_pin_current_and_replace_ranges() {
        let current = ScanCandidate {
            ip: "162.159.198.2".into(),
            port: 443,
        };
        let mut rng = Rng::new(7);
        let cands = masque(Some(&current), &mut rng, "");
        assert_eq!(cands.len(), MASQUE_MAX_CANDIDATES);
        assert_eq!(cands[0], current);
        assert!(cands.iter().all(|c| MASQUE_PORTS.contains(&c.port)));

        let mut rng = Rng::new(7);
        let cands = masque(None, &mut rng, "203.0.113.0/24");
        assert!(cands
            .iter()
            .all(|c| candidate_in_range(c, "203.0.113.0/24")));
    }

    #[test]
    fn wave_ports_and_exclude() {
        assert_eq!(warp_ports_for_wave(1), WARP_PORTS);
        assert_eq!(warp_ports_for_wave(2), WARP_WAVE2_PORTS);
        assert_eq!(warp_ports_for_wave(3), WARP_WAVE3_PORTS);
        let mut rng = Rng::new(1);
        let first = warp_wave(1, 48, &mut rng, "", &HashSet::new(), &[], &[]);
        let exclude: HashSet<_> = first.iter().cloned().collect();
        let second = warp_wave(2, 48, &mut rng, "", &exclude, &[], &[]);
        assert!(second.iter().all(|c| !exclude.contains(c)));
        assert!(second.iter().all(|c| WARP_WAVE2_PORTS.contains(&c.port)));
    }

    #[test]
    fn sni_list_current_first_default() {
        let list = sni_candidates(None);
        assert_eq!(list[0], DEFAULT_MASQUE_SNI);
        assert_eq!(list.len(), SNI_CANDIDATES.len() + 1);
        let list = sni_candidates(Some("github.com"));
        assert_eq!(list[0], "github.com");
        assert_eq!(list.iter().filter(|s| *s == "github.com").count(), 1);
    }

    #[test]
    fn adaptive_and_auto_scan_policy() {
        assert!(adaptive::should_run_next_wave(1, 2, 0, 30_000));
        assert!(!adaptive::should_run_next_wave(1, 3, 0, 30_000));
        assert!(!adaptive::should_run_next_wave(3, 0, 0, 30_000));
        assert!(!adaptive::should_run_next_wave(1, 0, 25_000, 30_000));
        assert!(adaptive::should_retest(1, 0, 30_000));
        assert_eq!(adaptive::manual_wave_count(48, 2), 96);
        assert_eq!(adaptive::manual_wave_count(48, 3), 144);
        assert_eq!(adaptive::auto_wave_count(2), 72);
        assert_eq!(adaptive::wireguard_timeout_ms(1, true), 3_000);
        assert_eq!(adaptive::masque_timeout_ms(3, false), 6_000);
        assert_eq!(adaptive::retest_score(100, Some(200)), 150);
        assert_eq!(adaptive::retest_score(100, None), 850);

        let day = auto_scan::REFRESH_INTERVAL_MS;
        assert!(auto_scan::should_scan_before_connect(0, 1_000));
        assert!(!auto_scan::should_scan_before_connect(
            1_000,
            1_000 + day - 1
        ));
        assert!(auto_scan::should_scan_before_connect(1_000, 1_000 + day));
        assert_eq!(
            auto_scan::decide(1_000, 2_000, None),
            auto_scan::Decision::DirectFirst
        );
        assert_eq!(
            auto_scan::decide(1_000, 2_000, Some(false)),
            auto_scan::Decision::ScanAfterDirectFailure
        );
        assert_eq!(
            auto_scan::decide(0, 2_000, Some(true)),
            auto_scan::Decision::Done
        );
        assert_eq!(
            auto_scan::decide(0, 2_000, None),
            auto_scan::Decision::ScanBeforeConnect
        );
    }

    struct FakeProbe;
    impl Probe for FakeProbe {
        fn probe(
            &self,
            _profile: &Profile,
            candidate: &ScanCandidate,
            _sni: Option<&str>,
            _timeout_ms: u64,
        ) -> PingOutcome {
            if candidate.ip.ends_with(".1") {
                PingOutcome::Delay { ms: 120 }
            } else if candidate.ip.ends_with(".2") {
                PingOutcome::Delay { ms: 80 }
            } else {
                PingOutcome::Failed {
                    reason: "handshake timeout".into(),
                }
            }
        }
    }

    #[test]
    fn scan_wave_ranks_responders_and_honours_cancel() {
        let profile = wg_profile();
        let cands = vec![
            ScanCandidate {
                ip: "203.0.113.3".into(),
                port: 2408,
            },
            ScanCandidate {
                ip: "203.0.113.1".into(),
                port: 2408,
            },
            ScanCandidate {
                ip: "203.0.113.2".into(),
                port: 500,
            },
        ];
        let cancel = AtomicBool::new(false);
        let hits = scan_wave(
            &FakeProbe,
            &profile,
            &cands,
            None,
            1_000,
            Duration::from_secs(10),
            &cancel,
        );
        assert_eq!(hits[0].candidate.ip, "203.0.113.2");
        assert_eq!(hits[1].candidate.ip, "203.0.113.1");
        assert!(matches!(hits[2].outcome, PingOutcome::Failed { .. }));

        let cancel = AtomicBool::new(true);
        let hits = scan_wave(
            &FakeProbe,
            &profile,
            &cands,
            None,
            1_000,
            Duration::from_secs(10),
            &cancel,
        );
        assert!(hits
            .iter()
            .all(|h| matches!(h.outcome, PingOutcome::Skipped { .. })));
    }

    #[test]
    fn scan_progress_streams_every_outcome_live() {
        let profile = wg_profile();
        let cands: Vec<ScanCandidate> = (1..=3)
            .map(|i| ScanCandidate {
                ip: format!("203.0.113.{i}"),
                port: 2408,
            })
            .collect();
        let seen = std::sync::Mutex::new(Vec::new());
        let hits = scan_wave_progress(
            &FakeProbe,
            &profile,
            &cands,
            None,
            1_000,
            Duration::from_secs(10),
            &AtomicBool::new(false),
            &|hit| seen.lock().unwrap().push(hit.candidate.ip.clone()),
        );
        assert_eq!(seen.lock().unwrap().len(), 3);
        // Responders only rank first, fastest first.
        assert_eq!(hits[0].candidate.ip, "203.0.113.2");
        assert!(hits[2].outcome.delay_ms().is_none());

        let sni_seen = std::sync::Mutex::new(Vec::new());
        let rows = scan_sni_progress(
            &FakeProbe,
            &profile,
            &cands[0],
            &["a.example".to_string(), "b.example".to_string()],
            1_000,
            &AtomicBool::new(false),
            &|sni, _| sni_seen.lock().unwrap().push(sni.to_string()),
        );
        assert_eq!(sni_seen.lock().unwrap().len(), 2);
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn scanner_profile_and_winner_raw_rewrite() {
        // WARP by canonical endpoint; generic WG is not scanned.
        assert!(is_scanner_profile(&wg_profile()));
        let mut generic = wg_profile();
        generic.name = "Home WG".into();
        generic.server = "vpn.example.com".into();
        assert!(!is_scanner_profile(&generic));
        generic.params.insert("reserved".into(), "0, 1, 2".into());
        assert!(is_scanner_profile(&generic));
        // Winner rewrites the stored conf Endpoint line.
        let mut wg = wg_profile();
        wg.raw_link = Some(
            "[Interface]\nPrivateKey = K\n[Peer]\nEndpoint = engage.cloudflareclient.com:2408\n"
                .into(),
        );
        let out = apply_winner(
            &wg,
            &ScanCandidate {
                ip: "8.35.211.9".into(),
                port: 500,
            },
            None,
        );
        assert_eq!(out.server, "8.35.211.9");
        assert!(out
            .raw_link
            .as_deref()
            .unwrap()
            .contains("Endpoint = 8.35.211.9:500"));
        assert!(is_scanner_profile(&out));
    }

    #[test]
    fn apply_winner_wg_and_masque() {
        let cand = ScanCandidate {
            ip: "8.35.211.9".into(),
            port: 500,
        };
        let out = apply_winner(&wg_profile(), &cand, None);
        assert_eq!(out.server, "8.35.211.9");
        assert_eq!(out.port, 500);

        let mut masque = wg_profile();
        masque.family = Family::Masque;
        masque.protocol = Protocol::Masque;
        let out = apply_winner(&masque, &cand, Some("github.com"));
        assert_eq!(out.params["endpoint_v4"], "8.35.211.9");
        assert_eq!(out.params["endpoint_port"], "500");
        assert_eq!(out.params["sni"], "github.com");
    }

    fn masque_profile(transport: &str) -> Profile {
        let mut p = wg_profile();
        p.family = Family::Masque;
        p.protocol = Protocol::Masque;
        p.params.insert("transport".into(), transport.to_string());
        p
    }

    #[test]
    fn auto_scan_sequencer_flow() {
        use auto_scan::{Action as A, Event as E, Sequencer, State as S};
        let day = auto_scan::REFRESH_INTERVAL_MS;
        // Fresh window: direct first, success ends without scan.
        let mut seq = Sequencer::new();
        assert_eq!(
            seq.handle(E::Start {
                enabled: true,
                last_scan_at_ms: 1_000,
                now_ms: 2_000
            }),
            A::TryDirect
        );
        assert_eq!(seq.state(), S::DirectAttempt);
        // Double start ignored.
        assert_eq!(
            seq.handle(E::Start {
                enabled: true,
                last_scan_at_ms: 0,
                now_ms: 2_000
            }),
            A::None
        );
        assert_eq!(seq.handle(E::DirectSucceeded), A::None);
        assert_eq!(seq.state(), S::Connected);
        // Cancel while connected is not the sequencer's business.
        assert_eq!(seq.handle(E::Cancel), A::None);
        assert_eq!(seq.state(), S::Connected);

        // Fresh window, direct fails -> scan -> winner -> connect.
        let mut seq = Sequencer::new();
        seq.handle(E::Start {
            enabled: true,
            last_scan_at_ms: 1_000,
            now_ms: 2_000,
        });
        assert_eq!(seq.handle(E::DirectFailed), A::StartScan);
        assert_eq!(
            seq.state(),
            S::Scanning {
                after_direct_failure: true
            }
        );
        assert_eq!(
            seq.handle(E::ScanFinished { winner: true }),
            A::ConnectWinner
        );
        assert_eq!(seq.handle(E::WinnerConnectFailed), A::None);
        assert_eq!(seq.state(), S::Failed);

        // Stale (>=24h): scan before connect; no winner falls
        // back to direct; winner-connect failure also falls back.
        let mut seq = Sequencer::new();
        assert_eq!(
            seq.handle(E::Start {
                enabled: true,
                last_scan_at_ms: 1_000,
                now_ms: 1_000 + day
            }),
            A::StartScan
        );
        assert_eq!(seq.handle(E::ScanFinished { winner: false }), A::TryDirect);
        assert_eq!(seq.handle(E::DirectFailed), A::StartScan);
        assert_eq!(seq.handle(E::ScanFinished { winner: false }), A::None);
        assert_eq!(seq.state(), S::Failed);
        // Restart from Failed is allowed.
        assert_eq!(
            seq.handle(E::Start {
                enabled: false,
                last_scan_at_ms: 0,
                now_ms: 5
            }),
            A::TryDirect
        );

        // Never scanned + enabled: scan first. Disabled: direct.
        let mut seq = Sequencer::new();
        assert_eq!(
            seq.handle(E::Start {
                enabled: true,
                last_scan_at_ms: 0,
                now_ms: 5
            }),
            A::StartScan
        );
        // Cancel during scan: Abort + Cancelled, never Failed.
        assert_eq!(seq.handle(E::Cancel), A::Abort);
        assert_eq!(seq.state(), S::Cancelled);
        assert!(!seq.is_active());
        // Out-of-phase events ignored; Reset returns to Idle.
        assert_eq!(seq.handle(E::ScanFinished { winner: true }), A::None);
        assert_eq!(seq.handle(E::Reset), A::None);
        assert_eq!(seq.state(), S::Idle);
    }

    #[test]
    fn masque_probe_kind_and_labels() {
        assert_eq!(
            masque_probe_kind(&masque_profile("h3")),
            MasqueProbeKind::QuicVersionNegotiation
        );
        assert_eq!(
            masque_probe_kind(&masque_profile("h2")),
            MasqueProbeKind::TlsClientHello
        );
        assert!(MasqueProbeKind::QuicVersionNegotiation
            .label()
            .contains("not a full MASQUE handshake"));
        // Non-MASQUE profile: Failed, never Skipped.
        let cand = ScanCandidate {
            ip: "127.0.0.1".into(),
            port: 443,
        };
        assert!(matches!(
            UsqueProbe.probe(&wg_profile(), &cand, None, 100),
            PingOutcome::Failed { .. }
        ));
        // Invalid candidate: Failed, never Skipped.
        let bad = ScanCandidate {
            ip: "nope".into(),
            port: 443,
        };
        assert!(matches!(
            UsqueProbe.probe(&masque_profile("h3"), &bad, None, 100),
            PingOutcome::Failed { .. }
        ));
    }

    #[test]
    fn quic_vn_packet_and_reply_validation() {
        let (pkt, dcid, scid) = quic_vn_trigger();
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[0] & 0x80, 0x80);
        // Crafted Version Negotiation reply: IDs swapped.
        let mut reply = vec![0x80, 0, 0, 0, 0, 8];
        reply.extend_from_slice(&scid);
        reply.push(8);
        reply.extend_from_slice(&dcid);
        reply.extend_from_slice(&1u32.to_be_bytes());
        assert!(is_version_negotiation_reply(&reply, &dcid, &scid));
        // Wrong IDs / non-zero version / truncated: rejected.
        assert!(!is_version_negotiation_reply(&reply, &scid, &dcid));
        let mut bad = reply.clone();
        bad[4] = 1;
        assert!(!is_version_negotiation_reply(&bad, &dcid, &scid));
        assert!(!is_version_negotiation_reply(&reply[..10], &dcid, &scid));
    }

    #[test]
    fn quic_vn_probe_against_local_udp_server() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, peer) = server.recv_from(&mut buf).unwrap();
            assert!(n >= 1200);
            // Parse trigger IDs and answer Version Negotiation.
            let dcid_len = buf[5] as usize;
            let dcid = &buf[6..6 + dcid_len];
            let scid_at = 6 + dcid_len;
            let scid_len = buf[scid_at] as usize;
            let scid = &buf[scid_at + 1..scid_at + 1 + scid_len];
            let mut reply = vec![0x80, 0, 0, 0, 0, scid_len as u8];
            reply.extend_from_slice(scid);
            reply.push(dcid_len as u8);
            reply.extend_from_slice(dcid);
            reply.extend_from_slice(&1u32.to_be_bytes());
            // Connected send (some sandboxes block unconnected UDP replies).
            server.connect(peer).unwrap();
            server.send(&reply).unwrap();
        });
        let cand = ScanCandidate {
            ip: "127.0.0.1".into(),
            port,
        };
        let outcome = UsqueProbe.probe(&masque_profile("h3"), &cand, None, 2_000);
        assert!(matches!(outcome, PingOutcome::Delay { .. }), "{outcome:?}");
        handle.join().unwrap();

        // Silent endpoint: Failed (timeout), never Skipped/Delay.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let cand = ScanCandidate {
            ip: "127.0.0.1".into(),
            port: silent.local_addr().unwrap().port(),
        };
        let outcome = UsqueProbe.probe(&masque_profile("h3"), &cand, None, 200);
        assert!(matches!(outcome, PingOutcome::Failed { .. }), "{outcome:?}");
    }

    #[test]
    fn tls_probe_against_local_tcp_server() {
        use std::io::{Read as _, Write as _};
        // ServerHello path; also verify SNI is in the ClientHello.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            assert_eq!(buf[0], 22);
            assert!(buf[..n]
                .windows(b"github.com".len())
                .any(|w| w == b"github.com"));
            // Minimal ServerHello record.
            let payload = [2u8, 0, 0, 4, 0x03, 0x03, 0, 0];
            let mut record = vec![22, 0x03, 0x03, 0, payload.len() as u8];
            record.extend_from_slice(&payload);
            stream.write_all(&record).unwrap();
        });
        let cand = ScanCandidate {
            ip: "127.0.0.1".into(),
            port,
        };
        let outcome = UsqueProbe.probe(&masque_profile("h2"), &cand, Some("github.com"), 2_000);
        assert!(matches!(outcome, PingOutcome::Delay { .. }), "{outcome:?}");
        handle.join().unwrap();

        // Alert path: Failed with the alert named.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(&[21, 0x03, 0x03, 0, 2, 2, 40]).unwrap();
        });
        let cand = ScanCandidate {
            ip: "127.0.0.1".into(),
            port,
        };
        match UsqueProbe.probe(&masque_profile("h2"), &cand, Some("github.com"), 2_000) {
            PingOutcome::Failed { reason } => assert!(reason.contains("alert"), "{reason}"),
            other => panic!("expected Failed, got {other:?}"),
        }
        handle.join().unwrap();
    }
}
