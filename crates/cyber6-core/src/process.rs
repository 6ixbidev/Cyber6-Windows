//! Child-process spawn hygiene for a GUI-subsystem app.
//!
//! Cyber6.exe is built with `windows_subsystem = "windows"` (no
//! console of its own), so every console child it spawns
//! (curl.exe, reg.exe, the cores, netsh/route from the helper)
//! would pop a visible CMD window unless CREATE_NO_WINDOW is
//! set. v0.2.0 shipped without it: adding a subscription /
//! updating one flashed a console window (user report
//! 2026-12-10). EVERY spawn in the workspace must go through
//! [`hide_console`] and use null/piped stdio.

use std::process::Command;
use std::time::Duration;

/// CREATE_NO_WINDOW (Win32 process creation flag).
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Mark `cmd` so Windows never allocates a console window for
/// the child. No-op off Windows.
pub fn hide_console(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Absolute path to the in-box curl. A bare `curl.exe` relies on
/// PATH, which a GUI app launched from Explorer may not inherit
/// the way a terminal does; System32 is the fixed location on
/// Windows 10+. Off Windows, plain `curl` from PATH.
pub fn curl_path() -> String {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let candidate = root.join("System32").join("curl.exe");
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
        "curl.exe".to_string()
    }
    #[cfg(not(windows))]
    {
        "curl".to_string()
    }
}

/// Argument for curl timeout options (`--max-time`,
/// `--connect-timeout`): whole seconds only, rounded up.
///
/// Windows curl parses these numbers with the C runtime under
/// the system locale. On a comma-decimal locale (e.g. fa-IR
/// regional format), `30.000` is rejected with "option
/// --max-time: expected a proper numerical parameter" — every
/// subscription update and Cloudflare import failed on such a
/// machine (user report 2026-12-18). An integer has no decimal
/// separator, so it parses identically in every locale. Never
/// format a fractional timeout for curl.
pub fn curl_timeout_arg(timeout: Duration) -> String {
    // Ceil so a 2.5 s probe keeps at least its budget; min 1 s.
    let secs = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
    secs.max(1).to_string()
}

/// Redact credential-shaped tokens from a core log line before it
/// can reach the UI stage log: any run of 24+ token characters
/// (UUIDs, passwords, keys) becomes `<redacted>`.
pub fn sanitize_core_log(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.chars().count() >= 24 {
            out.push_str("<redacted>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for ch in line.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '+' | '/' | '=' | '.') {
            run.push(ch);
        } else {
            flush(&mut run, &mut out);
            out.push(ch);
        }
    }
    flush(&mut run, &mut out);
    out.chars().take(240).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_value_is_create_no_window() {
        assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);
    }

    /// Simulates a comma-decimal locale's number parser (what
    /// Windows curl's strtod does there): a dot-decimal value
    /// leaves trailing garbage and is rejected, an integer is
    /// accepted. This is the exact 2026-12-18 failure.
    fn comma_locale_parse(s: &str) -> Option<f64> {
        let normalized = s.replace(',', ".");
        if s.contains('.') {
            return None; // dot is not the decimal separator here
        }
        normalized.parse().ok()
    }

    #[test]
    fn curl_timeout_arg_survives_comma_locale() {
        for (timeout, expected) in [
            (Duration::from_millis(100), "1"),
            (Duration::from_millis(2500), "3"),
            (Duration::from_secs(15), "15"),
            (Duration::from_secs(30), "30"),
            (Duration::ZERO, "1"),
        ] {
            let arg = curl_timeout_arg(timeout);
            assert_eq!(arg, expected);
            assert!(!arg.contains('.') && !arg.contains(','));
            assert!(comma_locale_parse(&arg).is_some(), "{arg}");
        }
        // The old fractional format is exactly what broke.
        assert!(comma_locale_parse("30.000").is_none());
    }

    #[test]
    fn hide_console_is_callable_and_chainable() {
        let mut cmd = Command::new("curl");
        hide_console(&mut cmd).arg("--version");
    }
}
