//! Real per-profile delay tests (Android `PingTester.kt` /
//! `PingPlan.kt` parity).
//!
//! Rules carried over from Android v3.0.0:
//! - V2Ray ping runs **only via Xray** (VLESS/VMess/Trojan/SS spawn
//!   the pinned `xray` binary with a proxy-mode test config; there
//!   is no sing-box fallback and no plain TCP-connect "ping").
//! - Hysteria2/TUIC (the sing-box exception inside the V2Ray
//!   section, exactly as Android) spawn the pinned sing-box-lx
//!   binary the same way.
//! - Ping test is a **V2Ray-family feature only** (Android
//!   v0.9.4, user directive): [partition] and [test_batch] /
//!   [test_batch_streaming] skip WireGuard/AmneziaWG and MASQUE
//!   profiles with a reason and never spawn a core for them.
//!   ([test_profile] stays engine-general because the endpoint
//!   scanner reuses it for real WireGuard handshake probes —
//!   that is the scanner, not the ping test.)
//! - While a tunnel is connected, every V2Ray target is still
//!   measured (v0.2.11, user bug: ping test failed while
//!   connected): the app asks the helper to pin temporary
//!   direct routes for the probe servers, so each test core
//!   egresses via the physical gateway instead of looping into
//!   the live TUN. Skipping Xray targets while connected (the
//!   old Android-parity partition) is what the user saw as
//!   "failed".
//!
//! The probe itself is an HTTP `generate_204` request tunnelled
//! through the test core's loopback SOCKS5 inbound (domain-form
//! CONNECT, so the core resolves the name). Android measures the
//! HTTPS variant through libbox's URL test; the Windows core has
//! no TLS stack dependency, so the plain-HTTP 204 endpoint is used
//! — same through-the-node semantics, hard timeouts everywhere.

use crate::generate::{generate_singbox, generate_xray, GenOptions, Mode};
use crate::models::{Engine, Family, Profile};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Android `PingTester.TEST_LINK` host/path (HTTP form, see above).
pub const TEST_HOST: &str = "www.gstatic.com";
pub const TEST_PATH: &str = "/generate_204";
/// Android `PingTester.TIMEOUT_MS`: per-probe delay budget.
pub const TIMEOUT_MS: u64 = 2_000;
/// Allowance for a test core process to start and open its SOCKS
/// inbound, beyond the probe budget (Android `PingWaves`
/// spin-up allowance is 4 s).
pub const SPINUP_MS: u64 = 4_000;
/// Bounded parallelism for a batch of standalone test cores.
pub const MAX_PARALLEL: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PingOutcome {
    /// Measured delay through the profile's own node.
    Delay {
        ms: u32,
    },
    Failed {
        reason: String,
    },
    Skipped {
        reason: String,
    },
}

impl PingOutcome {
    pub fn delay_ms(&self) -> Option<u32> {
        match self {
            PingOutcome::Delay { ms } => Some(*ms),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------
// Pure planning (Android PingPlan.kt)
// ---------------------------------------------------------------------

/// Android `PingWaves`: libXray batches were five-wide; Windows
/// spawns one process per probe, so waves are a scheduling cap,
/// kept for parity of the watchdog arithmetic.
pub mod waves {
    pub const WAVE_SIZE: usize = 5;
    pub const SPINUP_ALLOWANCE_MS: u64 = 4_000;
    pub const WATCHDOG_TAIL_MS: u64 = 20_000;

    pub fn plan(count: usize, wave_size: usize) -> Vec<usize> {
        if count == 0 || wave_size == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut remaining = count;
        while remaining > 0 {
            let n = remaining.min(wave_size);
            out.push(n);
            remaining -= n;
        }
        out
    }

    pub fn watchdog_ms(count: usize, timeout_ms: u64) -> u64 {
        if count == 0 {
            return WATCHDOG_TAIL_MS;
        }
        let per_wave = timeout_ms + SPINUP_ALLOWANCE_MS;
        plan(count, WAVE_SIZE).len() as u64 * per_wave + WATCHDOG_TAIL_MS
    }
}

/// Workers to start for `target_count` profiles (Android PingPool,
/// capped here by process-spawn cost).
pub fn worker_count(target_count: usize, cap: usize) -> usize {
    target_count.min(cap)
}

/// Exactly-once result accounting for progressive delivery
/// (Android `PingResultLedger`).
#[derive(Debug, Default)]
pub struct ResultLedger {
    reported: HashSet<String>,
}

impl ResultLedger {
    pub fn drain(&mut self, ids: &[String]) -> Vec<String> {
        ids.iter()
            .filter(|id| self.reported.insert((*id).clone()))
            .cloned()
            .collect()
    }
    pub fn remaining(&self, all_ids: &[String]) -> Vec<String> {
        all_ids
            .iter()
            .filter(|id| !self.reported.contains(*id))
            .cloned()
            .collect()
    }
    pub fn reported_count(&self) -> usize {
        self.reported.len()
    }
}

pub const MASQUE_NO_PROBE_REASON: &str =
    "MASQUE ping needs the usque probe integration, which is not verified yet";
/// Ping test is V2Ray-only (Android v0.9.4): WireGuard/MASQUE
/// profiles are never ping-tested, whatever the UI sends.
pub const NOT_V2RAY_REASON: &str = "Ping test is only available for V2Ray profiles";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub testable: Vec<String>,
    pub skipped: Vec<(String, String)>,
}

/// Which targets the ping test may measure. V2Ray family only
/// (WireGuard/MASQUE always `Skipped`, never spawned);
/// disconnected or connected, every V2Ray profile is testable —
/// while connected the caller pins direct probe routes through
/// the helper first (see module docs), so the measurement is
/// through the tested node, never through the live tunnel.
/// `connected`/`live_*` are kept in the signature so callers
/// state the session context explicitly and tests can pin the
/// connected behaviour.
pub fn partition(
    targets: &[(String, Family, Engine)],
    _connected: bool,
    _live_engine: Option<Engine>,
    _live_profile_id: Option<&str>,
) -> Partition {
    let mut testable = Vec::new();
    let mut skipped = Vec::new();
    for (id, family, engine) in targets {
        if *family != Family::V2ray {
            skipped.push((id.clone(), NOT_V2RAY_REASON.to_string()));
        } else if *engine == Engine::Usque {
            skipped.push((id.clone(), MASQUE_NO_PROBE_REASON.to_string()));
        } else {
            testable.push(id.clone());
        }
    }
    Partition { testable, skipped }
}

// ---------------------------------------------------------------------
// Test-core process probe
// ---------------------------------------------------------------------

/// Paths of the pinned core binaries (resources/cores/bin).
#[derive(Debug, Clone, Default)]
pub struct CorePaths {
    pub xray: Option<PathBuf>,
    pub singbox: Option<PathBuf>,
}

impl CorePaths {
    /// Resolve `xray[.exe]` / `sing-box[.exe]` inside a directory.
    pub fn from_dir(dir: &Path) -> Self {
        let find = |stem: &str| {
            for name in [format!("{stem}.exe"), stem.to_string()] {
                let p = dir.join(&name);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        };
        CorePaths {
            xray: find("xray"),
            singbox: find("sing-box"),
        }
    }
}

fn free_port() -> Option<u16> {
    TcpListener::bind(("127.0.0.1", 0))
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

/// Ports handed to in-flight test cores. `free_port` drops its
/// listener immediately, so parallel probes could be handed the
/// same ephemeral port (and the same temp config name derived
/// from it) before the first core binds — one core then fails to
/// bind or probes the wrong profile. Reservations are held for
/// the whole probe.
static RESERVED_PORTS: Mutex<Option<HashSet<u16>>> = Mutex::new(None);

struct PortReservation(u16);

impl PortReservation {
    fn acquire() -> Option<Self> {
        for _ in 0..64 {
            let port = free_port()?;
            let mut guard = RESERVED_PORTS.lock().ok()?;
            if guard.get_or_insert_with(HashSet::new).insert(port) {
                return Some(PortReservation(port));
            }
        }
        None
    }
}

impl Drop for PortReservation {
    fn drop(&mut self) {
        if let Ok(mut guard) = RESERVED_PORTS.lock() {
            if let Some(set) = guard.as_mut() {
                set.remove(&self.0);
            }
        }
    }
}

/// GenOptions for a ping test core: proxy mode on two distinct,
/// reserved, non-zero loopback ports.
///
/// Root-cause fix (v0.2.1 ping still failing): this used to pass
/// `http_port: 0`, so every generated test config carried an
/// HTTP inbound on port 0 — a port neither core is documented
/// to accept as a listen port (the connect path always uses a
/// real port, 8080) — while the core's stderr was discarded, so
/// the early exit was invisible. Both inbounds now get real
/// ports, exactly like the connect config.
fn ping_gen_options() -> Option<(
    GenOptions,
    PortReservation,
    PortReservation,
    PortReservation,
)> {
    let socks = PortReservation::acquire()?;
    let http = PortReservation::acquire()?;
    // Stats API inbound (v0.2.7) also needs its own free port:
    // the default 10085 may be held by the live tunnel's core,
    // and parallel ping cores must not collide with each other.
    let api = PortReservation::acquire()?;
    let opts = GenOptions {
        mode: Mode::Proxy,
        socks_port: socks.0,
        http_port: http.0,
        api_port: api.0,
        ..GenOptions::default()
    };
    Some((opts, socks, http, api))
}

/// A spawned test core; killed and its (secret-bearing) config
/// file removed on drop, whatever path the probe takes. Core
/// stdout/stderr are drained into a small tail buffer so an
/// early exit reports its (sanitized) reason instead of a bare
/// exit status — and so a chatty core can never block on a full
/// pipe.
struct TestCore {
    child: Child,
    config_path: PathBuf,
    socks_port: u16,
    log_tail: Arc<Mutex<Vec<String>>>,
    log_threads: Vec<std::thread::JoinHandle<()>>,
}

impl TestCore {
    fn last_log_line(&mut self) -> Option<String> {
        // Kill first: on the spin-up-timeout path the core is
        // still alive and its log pipes would never reach EOF.
        let _ = self.child.kill();
        let _ = self.child.wait();
        for handle in self.log_threads.drain(..) {
            let _ = handle.join();
        }
        self.log_tail
            .lock()
            .ok()
            .and_then(|lines| lines.last().cloned())
            .map(|line| crate::process::sanitize_core_log(&line))
            .filter(|line| !line.trim().is_empty())
    }
}

impl Drop for TestCore {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for handle in self.log_threads.drain(..) {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.config_path);
    }
}

fn drain_log<R: Read + Send + 'static>(
    reader: R,
    tail: Arc<Mutex<Vec<String>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(reader).lines() {
            let Ok(line) = line else { break };
            if let Ok(mut lines) = tail.lock() {
                lines.push(line);
                if lines.len() > 8 {
                    lines.remove(0);
                }
            }
        }
    })
}

static CONFIG_COUNTER: AtomicU64 = AtomicU64::new(0);

fn spawn_test_core(
    binary: &Path,
    config_json: &str,
    socks_port: u16,
    spinup: Duration,
) -> Result<TestCore, String> {
    // Unique per spawn, not just per port: parallel probes must
    // never overwrite each other's (secret-bearing) config.
    let unique = format!(
        "cyber6-ping-{}-{}-{}.json",
        std::process::id(),
        socks_port,
        CONFIG_COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    let config_path = std::env::temp_dir().join(unique);
    std::fs::write(&config_path, config_json)
        .map_err(|e| format!("cannot write test config: {e}"))?;
    let mut cmd = Command::new(binary);
    crate::process::hide_console(&mut cmd);
    let child = cmd
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&config_path);
            return Err(format!("cannot start {}: {e}", binary.display()));
        }
    };
    let log_tail = Arc::new(Mutex::new(Vec::new()));
    let mut log_threads = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        log_threads.push(drain_log(stdout, Arc::clone(&log_tail)));
    }
    if let Some(stderr) = child.stderr.take() {
        log_threads.push(drain_log(stderr, Arc::clone(&log_tail)));
    }
    let mut core = TestCore {
        child,
        config_path,
        socks_port,
        log_tail,
        log_threads,
    };
    let deadline = Instant::now() + spinup;
    loop {
        if let Ok(Some(status)) = core.child.try_wait() {
            let detail = core
                .last_log_line()
                .map(|line| format!(": {line}"))
                .unwrap_or_default();
            return Err(format!("test core exited early ({status}){detail}"));
        }
        if TcpStream::connect_timeout(
            &format!("127.0.0.1:{}", core.socks_port)
                .parse()
                .expect("loopback addr"),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return Ok(core);
        }
        if Instant::now() >= deadline {
            let detail = core
                .last_log_line()
                .map(|line| format!(": {line}"))
                .unwrap_or_default();
            return Err(format!(
                "test core did not open its SOCKS inbound in time{detail}"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// SOCKS5 CONNECT (domain form) + HTTP GET of the 204 endpoint;
/// returns elapsed ms. Every socket operation is bounded by the
/// remaining budget — no unbounded read or write.
pub fn socks_http_delay(
    socks_port: u16,
    host: &str,
    path: &str,
    budget: Duration,
) -> Result<u32, String> {
    let started = Instant::now();
    let remaining = |started: Instant| -> Result<Duration, String> {
        budget
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| "probe timed out".to_string())
    };
    let addr = format!("127.0.0.1:{socks_port}")
        .parse()
        .map_err(|_| "bad socks address".to_string())?;
    let mut stream = TcpStream::connect_timeout(&addr, remaining(started)?)
        .map_err(|e| format!("socks connect failed: {e}"))?;
    let set_timeouts = |s: &TcpStream, started: Instant| -> Result<(), String> {
        let r = remaining(started)?;
        s.set_read_timeout(Some(r)).map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(r)).map_err(|e| e.to_string())
    };
    set_timeouts(&stream, started)?;
    // Greeting: VER 5, one method, NO-AUTH.
    stream
        .write_all(&[5, 1, 0])
        .map_err(|e| format!("socks greeting failed: {e}"))?;
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .map_err(|e| format!("socks greeting failed: {e}"))?;
    if greeting != [5, 0] {
        return Err("socks core refused no-auth".to_string());
    }
    if host.len() > 255 {
        return Err("test host too long".to_string());
    }
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&80u16.to_be_bytes());
    set_timeouts(&stream, started)?;
    stream
        .write_all(&request)
        .map_err(|e| format!("socks connect request failed: {e}"))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("socks connect reply failed: {e}"))?;
    if head[0] != 5 || head[1] != 0 {
        return Err(format!("socks connect refused (code {})", head[1]));
    }
    // Consume the bound address per ATYP.
    let addr_len = match head[3] {
        1 => 4,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).map_err(|e| e.to_string())?;
            len[0] as usize
        }
        4 => 16,
        other => return Err(format!("socks reply has bad address type {other}")),
    };
    let mut rest = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut rest)
        .map_err(|e| format!("socks connect reply failed: {e}"))?;

    set_timeouts(&stream, started)?;
    let http = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Cyber6-Windows\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(http.as_bytes())
        .map_err(|e| format!("probe request failed: {e}"))?;
    // Read only the status line; the delay is time-to-first-answer
    // through the node, as with Android's URL test.
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n") && buf.len() < 512 {
        set_timeouts(&stream, started)?;
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => buf.push(byte[0]),
            Err(e) => return Err(format!("probe response failed: {e}")),
        }
    }
    let line = String::from_utf8_lossy(&buf);
    let status: u32 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "probe response was not HTTP".to_string())?;
    if status != 204 && status != 200 {
        return Err(format!("probe endpoint answered HTTP {status}"));
    }
    Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

/// Test one profile through its own engine. `timeout_ms` bounds
/// the probe itself; core spin-up gets [`SPINUP_MS`] on top.
///
/// Engine-general on purpose: the endpoint scanner reuses this
/// for WireGuard handshake probes. The V2Ray-only ping rule is
/// enforced by [partition] and [test_batch_streaming], so the
/// ping test can never spawn a WireGuard/MASQUE core.
pub fn test_profile(profile: &Profile, cores: &CorePaths, timeout_ms: u64) -> PingOutcome {
    let engine = profile.engine();
    let binary = match engine {
        Engine::Usque => {
            return PingOutcome::Skipped {
                reason: MASQUE_NO_PROBE_REASON.to_string(),
            }
        }
        Engine::Xray => match &cores.xray {
            Some(binary) => binary.clone(),
            None => {
                return PingOutcome::Failed {
                    reason: "xray core binary not found".to_string(),
                }
            }
        },
        Engine::SingBox => match &cores.singbox {
            Some(binary) => binary.clone(),
            None => {
                return PingOutcome::Failed {
                    reason: "sing-box core binary not found".to_string(),
                }
            }
        },
    };
    let Some((opts, _socks_reservation, _http_reservation, _api_reservation)) = ping_gen_options()
    else {
        return PingOutcome::Failed {
            reason: "no free loopback port".to_string(),
        };
    };
    let socks_port = opts.socks_port;
    let config = match engine {
        Engine::Xray => generate_xray(profile, &opts),
        Engine::SingBox => generate_singbox(profile, &opts),
        Engine::Usque => unreachable!("returned above"),
    };
    let config_json = match config {
        Ok(cfg) => cfg.to_string(),
        Err(reason) => return PingOutcome::Failed { reason },
    };
    let core = match spawn_test_core(
        &binary,
        &config_json,
        socks_port,
        Duration::from_millis(SPINUP_MS),
    ) {
        Ok(c) => c,
        Err(reason) => return PingOutcome::Failed { reason },
    };
    match socks_http_delay(
        core.socks_port,
        TEST_HOST,
        TEST_PATH,
        Duration::from_millis(timeout_ms.max(1)),
    ) {
        Ok(ms) => PingOutcome::Delay { ms },
        Err(reason) => PingOutcome::Failed { reason },
    }
}

/// Batch test with bounded parallelism, an overall budget, and
/// cooperative cancellation, streaming each result to
/// `on_result` **the moment it completes** (Android progressive
/// `onResult` parity) instead of at batch end. The returned vec
/// holds the same results in completion order.
///
/// - V2Ray-only: WireGuard/MASQUE profiles are reported
///   `Skipped` ([NOT_V2RAY_REASON]) immediately, never spawned.
/// - Cancellation / budget: checked before each profile starts;
///   profiles not started are reported `Skipped`
///   ("cancelled" / "ping budget exhausted") through the same
///   callback, so every input id gets exactly one result.
///   In-flight probes are not aborted mid-flight (their core
///   process is bounded by spin-up + the per-probe timeout) and
///   report their real outcome when they land.
/// - Work-conserving pool of at most [`MAX_PARALLEL`] workers: a
///   slow profile never holds up results behind it (the old
///   chunked design delivered a whole wave at its slowest
///   member's pace).
pub fn test_batch_streaming(
    profiles: &[Profile],
    cores: &CorePaths,
    timeout_ms: u64,
    budget: Duration,
    cancel: &AtomicBool,
    on_result: &(dyn Fn(&str, &PingOutcome) + Sync),
) -> Vec<(String, PingOutcome)> {
    let deadline = Instant::now() + budget;
    let mut results: Vec<(String, PingOutcome)> = Vec::with_capacity(profiles.len());
    let mut testable: Vec<&Profile> = Vec::new();
    for profile in profiles {
        if profile.family != Family::V2ray {
            let outcome = PingOutcome::Skipped {
                reason: NOT_V2RAY_REASON.to_string(),
            };
            on_result(&profile.id, &outcome);
            results.push((profile.id.clone(), outcome));
        } else {
            testable.push(profile);
        }
    }
    if testable.is_empty() {
        return results;
    }

    let next = AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel::<(String, PingOutcome)>();
    std::thread::scope(|scope| {
        for _ in 0..worker_count(testable.len(), MAX_PARALLEL) {
            let tx = tx.clone();
            let next = &next;
            let testable = &testable;
            scope.spawn(move || loop {
                let index = next.fetch_add(1, Ordering::SeqCst);
                let Some(profile) = testable.get(index) else {
                    return;
                };
                let outcome = if cancel.load(Ordering::SeqCst) {
                    PingOutcome::Skipped {
                        reason: "cancelled".to_string(),
                    }
                } else if Instant::now() >= deadline {
                    PingOutcome::Skipped {
                        reason: "ping budget exhausted".to_string(),
                    }
                } else {
                    let remaining_ms = deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis() as u64;
                    test_profile(profile, cores, timeout_ms.min(remaining_ms.max(1)))
                };
                if tx.send((profile.id.clone(), outcome)).is_err() {
                    return;
                }
            });
        }
        drop(tx);
        // Collector: stream each result as it lands.
        let mut reported: HashSet<String> = HashSet::new();
        for (id, outcome) in rx {
            on_result(&id, &outcome);
            reported.insert(id.clone());
            results.push((id, outcome));
        }
        // A panicked worker must not silently drop its profile.
        for profile in &testable {
            if !reported.contains(&profile.id) {
                let outcome = PingOutcome::Failed {
                    reason: "ping worker panicked".to_string(),
                };
                on_result(&profile.id, &outcome);
                results.push((profile.id.clone(), outcome));
            }
        }
    });
    results
}

/// Non-streaming batch (Smart Connect): same semantics, results
/// collected only. See [`test_batch_streaming`].
pub fn test_batch(
    profiles: &[Profile],
    cores: &CorePaths,
    timeout_ms: u64,
    budget: Duration,
    cancel: &AtomicBool,
) -> Vec<(String, PingOutcome)> {
    test_batch_streaming(profiles, cores, timeout_ms, budget, cancel, &|_, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Family, Protocol};
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader};

    fn profile(id: &str, protocol: Protocol) -> Profile {
        Profile {
            id: id.into(),
            name: id.into(),
            family: protocol.family(),
            protocol,
            server: "srv.example.com".into(),
            port: 443,
            credential: Some("11111111-2222-3333-4444-555555555555".into()),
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
    fn waves_and_watchdog() {
        assert_eq!(waves::plan(0, 5), Vec::<usize>::new());
        assert_eq!(waves::plan(12, 5), vec![5, 5, 2]);
        assert_eq!(waves::watchdog_ms(0, 2000), 20_000);
        assert_eq!(waves::watchdog_ms(10, 2000), 2 * 6000 + 20_000);
        assert_eq!(worker_count(100, MAX_PARALLEL), MAX_PARALLEL);
        assert_eq!(worker_count(3, MAX_PARALLEL), 3);
    }

    #[test]
    fn ledger_reports_once() {
        let mut ledger = ResultLedger::default();
        let ids = vec!["a".to_string(), "b".to_string()];
        assert_eq!(ledger.drain(&ids), ids);
        assert!(ledger.drain(&ids).is_empty());
        assert_eq!(
            ledger.remaining(&["a".into(), "c".into()]),
            vec!["c".to_string()]
        );
        assert_eq!(ledger.reported_count(), 2);
    }

    #[test]
    fn partition_connected_rules() {
        // HY2 is V2Ray-family on the sing-box engine; WG is
        // sing-box too but must never be ping-tested.
        let targets = vec![
            ("x".to_string(), Family::V2ray, Engine::Xray),
            ("hy2".to_string(), Family::V2ray, Engine::SingBox),
            ("hy2-other".to_string(), Family::V2ray, Engine::SingBox),
            ("wg".to_string(), Family::WireGuard, Engine::SingBox),
            ("m".to_string(), Family::Masque, Engine::Usque),
        ];
        let p = partition(&targets, false, None, None);
        assert_eq!(p.testable, vec!["x", "hy2", "hy2-other"]);
        assert_eq!(p.skipped.len(), 2); // WG + MASQUE, V2Ray-only
        assert!(p.skipped.iter().all(|(_, r)| r == NOT_V2RAY_REASON));

        // v0.2.11: connected changes nothing — probe routes are
        // pinned direct by the helper, so Xray and other HY2
        // profiles measure through their own node while a tunnel
        // is up, including the connected config itself.
        let p = partition(&targets, true, Some(Engine::SingBox), Some("hy2"));
        assert_eq!(p.testable, vec!["x", "hy2", "hy2-other"]);
        assert_eq!(p.skipped.len(), 2);

        let p = partition(&targets, true, Some(Engine::Xray), Some("x"));
        assert_eq!(p.testable, vec!["x", "hy2", "hy2-other"]);
    }

    #[test]
    fn batch_is_v2ray_only_and_streams_every_result() {
        // No cores: V2Ray profiles fail fast, WG/MASQUE are
        // skipped without spawning; every id streams exactly once.
        let profiles = vec![
            profile("v", Protocol::Vless),
            profile("hy2", Protocol::Hysteria2),
            profile("wg", Protocol::WireGuard),
            profile("m", Protocol::Masque),
        ];
        let streamed: Mutex<Vec<(String, PingOutcome)>> = Mutex::new(Vec::new());
        let cancel = AtomicBool::new(false);
        let results = test_batch_streaming(
            &profiles,
            &CorePaths::default(),
            100,
            Duration::from_secs(10),
            &cancel,
            &|id, outcome| {
                streamed
                    .lock()
                    .unwrap()
                    .push((id.to_string(), outcome.clone()))
            },
        );
        assert_eq!(results.len(), 4);
        let streamed = streamed.into_inner().unwrap();
        assert_eq!(streamed.len(), 4);
        for id in ["wg", "m"] {
            let (_, outcome) = streamed.iter().find(|(i, _)| i == id).unwrap();
            assert_eq!(
                outcome,
                &PingOutcome::Skipped {
                    reason: NOT_V2RAY_REASON.to_string()
                }
            );
        }
        // HY2 goes to sing-box (missing here), VLESS to xray.
        let (_, hy2) = streamed.iter().find(|(i, _)| i == "hy2").unwrap();
        assert!(matches!(hy2, PingOutcome::Failed { reason } if reason.contains("sing-box")));
    }

    #[test]
    fn batch_cancel_streams_skipped_for_unstarted() {
        let profiles = vec![
            profile("a", Protocol::Vless),
            profile("b", Protocol::Trojan),
        ];
        let streamed: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let cancel = AtomicBool::new(true);
        let results = test_batch_streaming(
            &profiles,
            &CorePaths::default(),
            100,
            Duration::from_secs(10),
            &cancel,
            &|id, outcome| {
                assert_eq!(
                    outcome,
                    &PingOutcome::Skipped {
                        reason: "cancelled".to_string()
                    }
                );
                streamed.lock().unwrap().push(id.to_string());
            },
        );
        assert_eq!(results.len(), 2);
        assert_eq!(streamed.into_inner().unwrap().len(), 2);
    }

    #[test]
    fn ping_config_inbounds_use_real_distinct_ports() {
        // Regression (v0.2.1): http_port was 0 in every ping
        // config. Both engines' generated inbounds must carry
        // real, distinct, non-zero ports.
        let (opts, _s, _h, _a) = ping_gen_options().expect("ports");
        assert_ne!(opts.socks_port, 0);
        assert_ne!(opts.http_port, 0);
        assert_ne!(opts.socks_port, opts.http_port);
        assert_ne!(opts.api_port, 0);
        assert_ne!(opts.api_port, opts.socks_port);
        assert_ne!(opts.api_port, opts.http_port);

        let xray = generate_xray(&profile("v", Protocol::Vless), &opts).unwrap();
        let ports: Vec<u64> = xray["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["port"].as_u64().unwrap())
            .collect();
        assert_eq!(ports.len(), 3);
        assert!(ports.iter().all(|port| *port > 0));
        assert_ne!(ports[0], ports[1]);
        assert_ne!(ports[0], ports[2]);
        assert_ne!(ports[1], ports[2]);

        let singbox = generate_singbox(&profile("hy2", Protocol::Hysteria2), &opts).unwrap();
        let ports: Vec<u64> = singbox["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["listen_port"].as_u64().unwrap())
            .collect();
        assert_eq!(ports.len(), 2);
        assert!(ports.iter().all(|port| *port > 0));
        assert_ne!(ports[0], ports[1]);
    }

    #[test]
    fn port_reservations_are_distinct_while_held() {
        let held: Vec<PortReservation> = (0..16)
            .map(|_| PortReservation::acquire().expect("port"))
            .collect();
        let unique: HashSet<u16> = held.iter().map(|r| r.0).collect();
        assert_eq!(unique.len(), held.len());
    }

    #[test]
    fn core_log_sanitizer_redacts_credentials() {
        let line = "failed to load user 11111111-2222-3333-4444-555555555555 on port 0";
        let clean = crate::process::sanitize_core_log(line);
        assert!(!clean.contains("11111111"), "{clean}");
        assert!(clean.contains("<redacted>"), "{clean}");
        assert!(clean.contains("port 0"), "{clean}");
    }

    #[test]
    fn masque_and_missing_core_are_honest() {
        let cores = CorePaths::default();
        match test_profile(&profile("m", Protocol::Masque), &cores, 100) {
            PingOutcome::Skipped { .. } => {}
            other => panic!("expected Skipped, got {other:?}"),
        }
        match test_profile(&profile("v", Protocol::Vless), &cores, 100) {
            PingOutcome::Failed { reason } => assert!(reason.contains("xray")),
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(Family::V2ray, Protocol::Vless.family());
    }

    /// Local SOCKS5 rig: accepts one CONNECT and answers the HTTP
    /// request with 204, proving the probe wire format end to end.
    #[test]
    fn socks_probe_against_local_rig() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 5];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut rest = vec![0u8; head[4] as usize + 2];
            stream.read_exact(&mut rest).unwrap();
            // Bound address: IPv4 127.0.0.1:80.
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("/generate_204"), "{line}");
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let ms = socks_http_delay(port, TEST_HOST, TEST_PATH, Duration::from_secs(5))
            .expect("probe should succeed against the rig");
        assert!(ms < 5_000);
        server.join().unwrap();
    }

    #[test]
    fn socks_probe_times_out_hard() {
        // Listener that never answers: budget must bound the probe.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let started = Instant::now();
        let result = socks_http_delay(port, TEST_HOST, TEST_PATH, Duration::from_millis(300));
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        drop(listener);
    }
}
