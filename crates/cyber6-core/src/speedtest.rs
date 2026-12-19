//! Speed test (Android `SpeedTest.kt` parity, v1.5.0): ping, then
//! download Mbps, then upload Mbps against Cloudflare's public
//! speed endpoints (`speed.cloudflare.com/__down?bytes=N` /
//! `__up`), with the Android chunk ladder, warm-up exclusion,
//! soft phase budgets, and hard per-phase deadlines.
//!
//! Path labelling ([`decide`], Android `SpeedPlan`): disconnected
//! measures the direct connection; connected via Xray measures
//! through the session's loopback SOCKS port (the app process is
//! outside the Xray TUN); connected via sing-box/MASQUE a plain
//! fetch rides the TUN. The result states which path was measured
//! — never a tunnel number for a direct measurement or vice versa.
//!
//! Transport: the Windows core has no TLS stack dependency, so
//! HTTPS goes through the in-box `curl.exe` (Windows 10+) as a
//! subprocess with `--max-time` hard caps and kill-on-deadline.
//! Missing curl is an honest error, never invented numbers. The
//! engine runs over the [`SpeedStream`] trait so tests drive it
//! with a scripted fake and a local HTTP rig.

use crate::models::Engine;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const HOST: &str = "speed.cloudflare.com";
pub const BASE: &str = "https://speed.cloudflare.com";

pub fn down_url(base: &str, bytes: u64) -> String {
    format!("{base}/__down?bytes={bytes}")
}
pub fn up_url(base: &str) -> String {
    format!("{base}/__up")
}

/// Pure speed arithmetic (Android `SpeedMath`).
pub fn mbps(bytes: u64, elapsed: Duration) -> f64 {
    if bytes == 0 || elapsed.is_zero() {
        return 0.0;
    }
    bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0
}

pub fn format_mbps(v: f64) -> String {
    if !v.is_finite() || v < 0.0 {
        "—".to_string()
    } else {
        format!("{v:.1}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpeedPath {
    Direct,
    Tunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// Plain HTTPS fetch (direct, or riding a sing-box/MASQUE TUN).
    DirectHttp,
    /// HTTPS via the Xray session's loopback SOCKS port.
    Socks,
}

/// Which transport measures the current state, and what it means.
/// Pure (Android `SpeedPlan.decide`).
pub fn decide(
    connected: bool,
    engine: Option<Engine>,
    socks_port: u16,
) -> (TransportKind, SpeedPath) {
    if !connected {
        return (TransportKind::DirectHttp, SpeedPath::Direct);
    }
    match engine {
        Some(Engine::Xray) => {
            if socks_port > 0 {
                (TransportKind::Socks, SpeedPath::Tunnel)
            } else {
                // Without the SOCKS port the honest measurement is
                // the direct one — labelled as such.
                (TransportKind::DirectHttp, SpeedPath::Direct)
            }
        }
        // App traffic rides these TUNs, so a plain fetch transits
        // the tunnel.
        Some(Engine::SingBox) | Some(Engine::Usque) | None => {
            (TransportKind::DirectHttp, SpeedPath::Tunnel)
        }
    }
}

/// One speed endpoint over one transport. All calls block and are
/// bounded by `deadline`; return bytes moved, or Err(reason).
pub trait SpeedStream: Sync {
    fn download(&self, url: &str, deadline: Duration) -> Result<u64, String>;
    fn upload(&self, url: &str, total_bytes: u64, deadline: Duration) -> Result<u64, String>;
    fn ping_ms(&self, url: &str, deadline: Duration) -> Result<u64, String>;
}

/// HTTPS via in-box curl. `socks_port` routes through
/// `--socks5-hostname` (core-side DNS, as Android's SOCKS stream).
#[derive(Debug, Clone)]
pub struct CurlStream {
    pub curl_path: String,
    pub socks_port: Option<u16>,
}

impl Default for CurlStream {
    fn default() -> Self {
        CurlStream {
            curl_path: crate::process::curl_path(),
            socks_port: None,
        }
    }
}

impl CurlStream {
    fn run_curl(
        &self,
        args: &[String],
        payload: Option<u64>,
        deadline: Duration,
    ) -> Result<(u64, u64, Duration), String> {
        // -w reports: http_code size_download size_upload time_total
        let mut cmd = Command::new(&self.curl_path);
        crate::process::hide_console(&mut cmd);
        cmd.args([
            "-sS",
            "--max-time",
            &crate::process::curl_timeout_arg(deadline),
            "-A",
            "Cyber6-Windows",
            "-w",
            "\n%{http_code} %{size_download} %{size_upload} %{time_total}",
        ]);
        if let Some(port) = self.socks_port {
            cmd.args(["--socks5-hostname", &format!("127.0.0.1:{port}")]);
        }
        cmd.args(args);
        cmd.stdin(if payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let started = Instant::now();
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot run {}: {e}", self.curl_path))?;
        if let Some(total) = payload {
            // Feed the upload payload from a writer thread so a
            // stalled server cannot deadlock against stdout.
            let mut stdin = child.stdin.take().expect("piped stdin");
            std::thread::spawn(move || {
                let chunk = [0x5Au8; 32 * 1024];
                let mut remaining = total;
                while remaining > 0 {
                    let n = remaining.min(chunk.len() as u64) as usize;
                    if stdin.write_all(&chunk[..n]).is_err() {
                        break;
                    }
                    remaining -= n as u64;
                }
            });
        }
        // Hard deadline: kill curl rather than trusting --max-time
        // alone (Android v1.5.1 lesson: bound every transfer).
        let hard = deadline + Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if started.elapsed() > hard {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("speed transfer exceeded its deadline".to_string());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(format!("curl wait failed: {e}")),
            }
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("curl output failed: {e}"))?;
        let text = String::from_utf8_lossy(&output.stdout);
        let report = text.lines().last().unwrap_or("");
        let fields: Vec<&str> = report.split_whitespace().collect();
        if fields.len() != 4 {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "speed endpoint unreachable ({})",
                err.trim().lines().last().unwrap_or("no response")
            ));
        }
        let code: u32 = fields[0].parse().unwrap_or(0);
        if !(200..300).contains(&code) {
            return Err(format!("speed endpoint answered HTTP {code}"));
        }
        let size_download: u64 = fields[1].parse().unwrap_or(0);
        let size_upload: u64 = fields[2].parse().unwrap_or(0);
        // curl prints %{time_total} under the system locale too:
        // accept a comma decimal separator.
        let time_total: f64 = fields[3].replace(',', ".").parse().unwrap_or(0.0);
        Ok((
            size_download,
            size_upload,
            Duration::from_secs_f64(time_total.max(0.0)),
        ))
    }
}

impl SpeedStream for CurlStream {
    fn download(&self, url: &str, deadline: Duration) -> Result<u64, String> {
        // Body to the null device; curl still counts size_download.
        let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let (downloaded, _, _) =
            self.run_curl(&["-o".into(), null.into(), url.into()], None, deadline)?;
        if downloaded == 0 {
            return Err("download moved no bytes".to_string());
        }
        Ok(downloaded)
    }

    fn upload(&self, url: &str, total_bytes: u64, deadline: Duration) -> Result<u64, String> {
        let (_, uploaded, _) = self.run_curl(
            &[
                "-X".into(),
                "POST".into(),
                "-H".into(),
                "Content-Type: application/octet-stream".into(),
                "--data-binary".into(),
                "@-".into(),
                "-o".into(),
                if cfg!(windows) {
                    "NUL".into()
                } else {
                    "/dev/null".into()
                },
                url.into(),
            ],
            Some(total_bytes),
            deadline,
        )?;
        if uploaded == 0 {
            return Err("upload moved no bytes".to_string());
        }
        Ok(uploaded)
    }

    fn ping_ms(&self, url: &str, deadline: Duration) -> Result<u64, String> {
        let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let (_, _, elapsed) =
            self.run_curl(&["-o".into(), null.into(), url.into()], None, deadline)?;
        Ok(elapsed.as_millis() as u64)
    }
}

// ---------------------------------------------------------------------
// Phase engine (Android SpeedTestEngine)
// ---------------------------------------------------------------------

pub const PING_ATTEMPTS: usize = 4;
pub const DOWNLOAD_SIZES: &[u64] = &[1_000_000, 5_000_000, 15_000_000, 40_000_000, 100_000_000];
pub const UPLOAD_SIZES: &[u64] = &[100_000, 1_000_000, 5_000_000, 20_000_000];
pub const DOWNLOAD_BUDGET: Duration = Duration::from_secs(10);
pub const UPLOAD_BUDGET: Duration = Duration::from_secs(8);
/// Hard per-phase deadlines (real time): a phase may not exceed
/// these no matter how a transfer stalls.
pub const PING_DEADLINE: Duration = Duration::from_secs(25);
pub const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(30);
pub const UPLOAD_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpeedPhase {
    Ping,
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedResult {
    pub ping_ms: u64,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub path: SpeedPath,
}

/// Run the three phases. `base` is [`BASE`] in production and a
/// local rig URL in tests. Failures are honest errors naming the
/// phase; cancellation is checked between transfers and every
/// transfer carries the phase's remaining hard deadline.
pub fn run_speed_test<S: SpeedStream>(
    stream: &S,
    base: &str,
    path: SpeedPath,
    cancel: &AtomicBool,
    mut on_phase: impl FnMut(SpeedPhase),
) -> Result<SpeedResult, String> {
    // ---- ping: best of 4 tiny requests ----
    on_phase(SpeedPhase::Ping);
    let ping_started = Instant::now();
    let mut ping: Option<u64> = None;
    for _ in 0..PING_ATTEMPTS {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled".to_string());
        }
        let remaining = PING_DEADLINE.saturating_sub(ping_started.elapsed());
        if remaining.is_zero() {
            break;
        }
        if let Ok(ms) = stream.ping_ms(&down_url(base, 0), remaining) {
            ping = Some(ping.map_or(ms, |p: u64| p.min(ms)));
        }
        if ping_started.elapsed() >= PING_DEADLINE {
            break;
        }
    }
    let ping_ms = ping.ok_or_else(|| "ping phase failed".to_string())?;

    // ---- download / upload ----
    on_phase(SpeedPhase::Download);
    let download_mbps = measure_phase(
        DOWNLOAD_SIZES,
        DOWNLOAD_BUDGET,
        DOWNLOAD_DEADLINE,
        cancel,
        |size, deadline| stream.download(&down_url(base, size), deadline),
    )
    .ok_or_else(|| {
        if cancel.load(Ordering::SeqCst) {
            "cancelled".to_string()
        } else {
            "download phase failed".to_string()
        }
    })?;

    on_phase(SpeedPhase::Upload);
    let upload_mbps = measure_phase(
        UPLOAD_SIZES,
        UPLOAD_BUDGET,
        UPLOAD_DEADLINE,
        cancel,
        |size, deadline| stream.upload(&up_url(base), size, deadline),
    )
    .ok_or_else(|| {
        if cancel.load(Ordering::SeqCst) {
            "cancelled".to_string()
        } else {
            "upload phase failed".to_string()
        }
    })?;

    Ok(SpeedResult {
        ping_ms,
        download_mbps,
        upload_mbps,
        path,
    })
}

/// One throughput phase: chunk ladder, first chunk is warm-up and
/// excluded from the average (unless it is all that completed),
/// soft budget stops starting new chunks, hard deadline bounds
/// every transfer. None when even the first chunk failed.
fn measure_phase(
    sizes: &[u64],
    budget: Duration,
    deadline: Duration,
    cancel: &AtomicBool,
    mut transfer: impl FnMut(u64, Duration) -> Result<u64, String>,
) -> Option<f64> {
    let phase_started = Instant::now();
    let mut counted_bytes: u64 = 0;
    let mut counted_started: Option<Instant> = None;
    let mut counted_elapsed = Duration::ZERO;
    let mut warm_bytes: u64 = 0;
    let mut warm_elapsed = Duration::ZERO;
    let mut chunk_index = 0usize;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return None;
        }
        let size = sizes.get(chunk_index).copied().unwrap_or(*sizes.last()?);
        let remaining = deadline.saturating_sub(phase_started.elapsed());
        if remaining.is_zero() && chunk_index > 0 {
            break;
        }
        let chunk_started = Instant::now();
        let got = transfer(size, remaining.max(Duration::from_millis(1)));
        let chunk_elapsed = chunk_started.elapsed();
        match got {
            Err(_) => {
                return match chunk_index {
                    0 => None,
                    _ if counted_bytes > 0 => Some(mbps(counted_bytes, counted_elapsed)),
                    _ => Some(mbps(warm_bytes, warm_elapsed)),
                };
            }
            Ok(bytes) => {
                if chunk_index == 0 {
                    warm_bytes = bytes;
                    warm_elapsed = chunk_elapsed;
                    counted_started = Some(Instant::now());
                } else {
                    counted_bytes += bytes;
                    counted_elapsed = counted_started
                        .map(|t| t.elapsed())
                        .unwrap_or(chunk_elapsed);
                }
            }
        }
        chunk_index += 1;
        if phase_started.elapsed() >= budget {
            break;
        }
    }
    if counted_bytes > 0 {
        Some(mbps(counted_bytes, counted_elapsed))
    } else {
        Some(mbps(warm_bytes, warm_elapsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::sync::Mutex;

    #[test]
    fn math_and_format() {
        // 1 MB in 1 s = 8 Mbps.
        assert!((mbps(1_000_000, Duration::from_secs(1)) - 8.0).abs() < 1e-9);
        assert_eq!(mbps(0, Duration::from_secs(1)), 0.0);
        assert_eq!(mbps(100, Duration::ZERO), 0.0);
        assert_eq!(format_mbps(12.34), "12.3");
        assert_eq!(format_mbps(f64::NAN), "—");
    }

    #[test]
    fn plan_labelling() {
        assert_eq!(
            decide(false, None, 0),
            (TransportKind::DirectHttp, SpeedPath::Direct)
        );
        assert_eq!(
            decide(true, Some(Engine::Xray), 10808),
            (TransportKind::Socks, SpeedPath::Tunnel)
        );
        // Xray without a SOCKS port: honest direct label.
        assert_eq!(
            decide(true, Some(Engine::Xray), 0),
            (TransportKind::DirectHttp, SpeedPath::Direct)
        );
        assert_eq!(
            decide(true, Some(Engine::SingBox), 0),
            (TransportKind::DirectHttp, SpeedPath::Tunnel)
        );
        assert_eq!(
            decide(true, Some(Engine::Usque), 0),
            (TransportKind::DirectHttp, SpeedPath::Tunnel)
        );
    }

    struct FakeStream {
        downloads: Mutex<Vec<Result<u64, String>>>,
    }
    impl SpeedStream for FakeStream {
        fn download(&self, _url: &str, _d: Duration) -> Result<u64, String> {
            self.downloads.lock().unwrap().remove(0)
        }
        fn upload(&self, _url: &str, total: u64, _d: Duration) -> Result<u64, String> {
            Ok(total)
        }
        fn ping_ms(&self, _url: &str, _d: Duration) -> Result<u64, String> {
            Ok(42)
        }
    }

    #[test]
    fn engine_with_fake_stream() {
        let stream = FakeStream {
            downloads: Mutex::new(vec![Ok(1_000_000), Ok(5_000_000)]),
        };
        let cancel = AtomicBool::new(false);
        // Tiny budgets via the real engine would take 10 s; the
        // fake returns instantly, so the ladder would keep going.
        // Instead verify phase failure + cancel honesty here and
        // ladder math in measure_phase tests below.
        let failing = FakeStream {
            downloads: Mutex::new(vec![Err("boom".into())]),
        };
        let err = run_speed_test(&failing, BASE, SpeedPath::Direct, &cancel, |_| {}).unwrap_err();
        assert!(err.contains("download"), "{err}");
        drop(stream);

        let cancelled = AtomicBool::new(true);
        let err =
            run_speed_test(&failing, BASE, SpeedPath::Direct, &cancelled, |_| {}).unwrap_err();
        assert_eq!(err, "cancelled");
    }

    #[test]
    fn measure_phase_warmup_excluded_and_caps() {
        let cancel = AtomicBool::new(false);
        // Budget zero: only the warm-up chunk runs, and it IS the
        // measurement (very slow link rule).
        let mut calls = 0;
        let result = measure_phase(
            DOWNLOAD_SIZES,
            Duration::ZERO,
            DOWNLOAD_DEADLINE,
            &cancel,
            |size, _| {
                calls += 1;
                Ok(size)
            },
        );
        assert_eq!(calls, 1);
        assert!(result.unwrap() > 0.0);

        // First chunk failure fails the phase.
        let result = measure_phase(
            DOWNLOAD_SIZES,
            DOWNLOAD_BUDGET,
            DOWNLOAD_DEADLINE,
            &cancel,
            |_, _| Err("boom".to_string()),
        );
        assert!(result.is_none());

        // Later chunk failure keeps what was measured.
        let mut n = 0;
        let result = measure_phase(
            DOWNLOAD_SIZES,
            DOWNLOAD_BUDGET,
            DOWNLOAD_DEADLINE,
            &cancel,
            |size, _| {
                n += 1;
                if n <= 2 {
                    Ok(size)
                } else {
                    Err("boom".to_string())
                }
            },
        );
        assert!(result.unwrap() > 0.0);
    }

    /// Local HTTP rig implementing __down/__up; drives the real
    /// curl transport end to end. Skips honestly without curl.
    #[test]
    fn curl_transport_against_local_rig() {
        if Command::new("curl").arg("--version").output().is_err() {
            eprintln!("curl not available; skipping local rig test");
            return;
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                let _ = reader.read_line(&mut request_line);
                let mut content_length: usize = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                if request_line.contains("__down") {
                    let bytes: usize = request_line
                        .split("bytes=")
                        .nth(1)
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&vec![0x5Au8; bytes]);
                } else {
                    // __up: drain the payload, answer 200 empty.
                    let mut remaining = content_length;
                    let mut buf = [0u8; 8192];
                    while remaining > 0 {
                        let want = remaining.min(buf.len());
                        let n = reader.read(&mut buf[..want]).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        remaining -= n;
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });
        let base = format!("http://127.0.0.1:{port}");
        let stream = CurlStream::default();
        let ping = stream
            .ping_ms(&down_url(&base, 0), Duration::from_secs(10))
            .expect("ping against rig");
        assert!(ping < 10_000);
        let downloaded = stream
            .download(&down_url(&base, 100_000), Duration::from_secs(10))
            .expect("download against rig");
        assert_eq!(downloaded, 100_000);
        let uploaded = stream
            .upload(&up_url(&base), 50_000, Duration::from_secs(10))
            .expect("upload against rig");
        assert_eq!(uploaded, 50_000);
        server.join().unwrap();
    }
}
