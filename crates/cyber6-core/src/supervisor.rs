//! Core-process supervisor skeleton for the external Windows core
//! binaries (xray.exe / sing-box.exe / usque.exe / tun2socks).
//!
//! Phase 1 contract:
//! - Binaries are **not bundled** in this repo; they are fetched at
//!   packaging time from the official sources pinned in
//!   docs/ARCHITECTURE.md and verified by SHA-256 before use.
//! - Every start/stop has a hard timeout and a stage log entry, so a
//!   hung core can never hang the UI (Android lesson: silent native
//!   death must always leave a record).
//! - A missing binary is an honest `CoreMissing` error — the UI must
//!   never show Connected when no core is actually running.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreKind {
    Xray,
    SingBox,
    Usque,
    Tun2Socks,
}

impl CoreKind {
    /// Expected executable file name beside the app / in `binaries/`.
    pub fn exe_name(self) -> &'static str {
        match self {
            CoreKind::Xray => "xray.exe",
            CoreKind::SingBox => "sing-box.exe",
            CoreKind::Usque => "usque.exe",
            CoreKind::Tun2Socks => "hev-socks5-tunnel.exe",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CoreSpec {
    pub kind: CoreKind,
    pub exe_path: PathBuf,
    pub args: Vec<String>,
    /// Hard cap for the process to come up (spawn + survive grace).
    pub startup_timeout: Duration,
    /// Hard cap for graceful-then-forced stop.
    pub stop_timeout: Duration,
}

impl CoreSpec {
    pub fn new(kind: CoreKind, exe_path: PathBuf, args: Vec<String>) -> Self {
        CoreSpec {
            kind,
            exe_path,
            args,
            startup_timeout: Duration::from_secs(15),
            stop_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    ResolvingBinary,
    Spawning,
    WaitingReady,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone)]
pub struct StageLog {
    pub stage: Stage,
    pub at: Instant,
    pub detail: String,
}

#[derive(Debug)]
pub enum SupervisorError {
    CoreMissing(PathBuf),
    SpawnFailed(String),
    ExitedEarly(Option<i32>, Option<String>),
    Timeout(Stage),
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SupervisorError::CoreMissing(p) => {
                write!(f, "core binary not found: {}", p.display())
            }
            SupervisorError::SpawnFailed(e) => write!(f, "failed to spawn core: {e}"),
            SupervisorError::ExitedEarly(code, detail) => {
                write!(f, "core exited during startup (code {code:?})")?;
                if let Some(detail) = detail {
                    write!(f, ": {detail}")?;
                }
                Ok(())
            }
            SupervisorError::Timeout(stage) => write!(f, "core timed out at stage {stage:?}"),
        }
    }
}
impl std::error::Error for SupervisorError {}

pub struct Supervisor {
    spec: Option<CoreSpec>,
    child: Option<Child>,
    /// Drained core stdout/stderr tail (sanitized on read).
    /// Draining is load-bearing: an undrained pipe fills after
    /// ~64 KB of core logging and the core then blocks on
    /// write, freezing the tunnel until the health rule kills
    /// it — a "sometimes Connection Failed" root cause.
    log_tail: Arc<Mutex<Vec<String>>>,
    log_threads: Vec<std::thread::JoinHandle<()>>,
    pub log: Vec<StageLog>,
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

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Supervisor {
    pub fn new() -> Self {
        Supervisor {
            spec: None,
            child: None,
            log_tail: Arc::new(Mutex::new(Vec::new())),
            log_threads: Vec::new(),
            log: Vec::new(),
        }
    }

    fn record(&mut self, stage: Stage, detail: impl Into<String>) {
        self.log.push(StageLog {
            stage,
            at: Instant::now(),
            detail: detail.into(),
        });
    }

    pub fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Spawn the core and confirm it survives a short grace window
    /// within the hard startup timeout. Readiness of the tunnel itself
    /// (adapter/routes/DNS) is confirmed separately by the privileged
    /// helper before any Connected state is shown.
    pub fn start(&mut self, spec: CoreSpec) -> Result<(), SupervisorError> {
        // Never leak a previous child (its ports/adapter would
        // poison this start): stop it first, and refuse to
        // spawn over a child that would not die — two cores
        // fighting for 10808/the adapter is exactly the
        // intermittent fail-then-connect shape.
        if self.child.is_some() {
            self.stop()?;
            if self.child.is_some() {
                return Err(SupervisorError::Timeout(Stage::Stopping));
            }
        }
        self.record(
            Stage::ResolvingBinary,
            format!("{:?} at {}", spec.kind, spec.exe_path.display()),
        );
        if !spec.exe_path.is_file() {
            self.record(Stage::Failed, "core binary missing");
            return Err(SupervisorError::CoreMissing(spec.exe_path.clone()));
        }
        self.record(Stage::Spawning, format!("args: {:?}", spec.args));
        let mut cmd = Command::new(&spec.exe_path);
        crate::process::hide_console(&mut cmd);
        let mut child = cmd
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| SupervisorError::SpawnFailed(e.to_string()))?;
        if let Ok(mut lines) = self.log_tail.lock() {
            lines.clear();
        }
        if let Some(stdout) = child.stdout.take() {
            self.log_threads
                .push(drain_log(stdout, Arc::clone(&self.log_tail)));
        }
        if let Some(stderr) = child.stderr.take() {
            self.log_threads
                .push(drain_log(stderr, Arc::clone(&self.log_tail)));
        }

        self.record(Stage::WaitingReady, "grace window");
        let deadline = Instant::now() + spec.startup_timeout;
        let grace_end = Instant::now() + Duration::from_millis(750);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.record(Stage::Failed, format!("exited early: {status}"));
                    // Brief settle so the drain threads capture
                    // the final log line (bind errors etc.).
                    std::thread::sleep(Duration::from_millis(50));
                    let detail = self.last_log_line();
                    self.join_log_threads();
                    return Err(SupervisorError::ExitedEarly(status.code(), detail));
                }
                Ok(None) => {
                    if Instant::now() >= grace_end {
                        break;
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        self.join_log_threads();
                        self.record(Stage::Failed, "startup timeout");
                        return Err(SupervisorError::Timeout(Stage::WaitingReady));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(SupervisorError::SpawnFailed(e.to_string())),
            }
        }
        self.record(Stage::Running, format!("pid {}", child.id()));
        self.spec = Some(spec);
        self.child = Some(child);
        Ok(())
    }

    fn last_log_line(&self) -> Option<String> {
        self.log_tail
            .lock()
            .ok()
            .and_then(|lines| lines.last().cloned())
            .map(|line| crate::process::sanitize_core_log(&line))
            .filter(|line| !line.trim().is_empty())
    }

    fn join_log_threads(&mut self) {
        for handle in self.log_threads.drain(..) {
            let _ = handle.join();
        }
    }

    /// Stop with a hard timeout: kill, then wait bounded by stop_timeout.
    pub fn stop(&mut self) -> Result<(), SupervisorError> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        self.record(Stage::Stopping, format!("pid {}", child.id()));
        let _ = child.kill();
        let timeout = self
            .spec
            .as_ref()
            .map(|s| s.stop_timeout)
            .unwrap_or(Duration::from_secs(5));
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    self.join_log_threads();
                    self.record(Stage::Stopped, "core stopped");
                    self.spec = None;
                    return Ok(());
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        // Kill again and verify death; if the
                        // process still lives, KEEP the child
                        // handle so the next start/prepare can
                        // retry instead of leaking a core that
                        // holds the ports/adapter invisibly.
                        let _ = child.kill();
                        let verify_deadline = Instant::now() + Duration::from_secs(1);
                        loop {
                            match child.try_wait() {
                                Ok(Some(_)) => {
                                    self.join_log_threads();
                                    self.record(Stage::Stopped, "core stopped after re-kill");
                                    self.spec = None;
                                    return Ok(());
                                }
                                Ok(None) if Instant::now() < verify_deadline => {
                                    std::thread::sleep(Duration::from_millis(50));
                                }
                                _ => {
                                    self.record(
                                        Stage::Failed,
                                        "stop timeout; child kept for retry",
                                    );
                                    self.child = Some(child);
                                    return Err(SupervisorError::Timeout(Stage::Stopping));
                                }
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(SupervisorError::SpawnFailed(e.to_string())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_core_is_honest_error() {
        let mut sup = Supervisor::new();
        let spec = CoreSpec::new(
            CoreKind::Xray,
            PathBuf::from("definitely-not-here/xray.exe"),
            vec!["run".into()],
        );
        assert!(matches!(
            sup.start(spec),
            Err(SupervisorError::CoreMissing(_))
        ));
        assert!(!sup.is_running());
    }

    #[cfg(unix)]
    #[test]
    fn chatty_core_does_not_block_on_full_pipe_and_exit_detail_captured() {
        // A core logging >64 KB must not block on an undrained
        // pipe; and an early exit reports its last log line.
        let dir = std::env::temp_dir().join(format!("cyber6-sup-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake-core.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\ni=0\nwhile [ $i -lt 5000 ]; do echo \"log line $i padding padding padding\"; i=$((i+1)); done\necho \"bind: address already in use\" >&2\nexit 3\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut sup = Supervisor::new();
        let spec = CoreSpec::new(CoreKind::Xray, script.clone(), vec![]);
        match sup.start(spec) {
            Err(SupervisorError::ExitedEarly(code, detail)) => {
                assert_eq!(code, Some(3));
                assert!(
                    detail.as_deref().unwrap_or("").contains("already in use"),
                    "{detail:?}"
                );
            }
            other => panic!("expected ExitedEarly, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
