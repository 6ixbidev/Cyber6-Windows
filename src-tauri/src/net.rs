//! HTTPS via the in-box curl.exe (Windows 10+), same approach as
//! the speed test: no extra TLS stack in the app, hard timeouts on
//! every operation, honest errors. Response bodies are capped.
//! URLs and bodies may carry secrets (subscription link, Cloudflare
//! registration): they are passed via stdin/config file where
//! possible and never logged.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub timeout: Duration,
    /// Proxy URL for curl's `proxy` config (e.g.
    /// `socks5h://127.0.0.1:10808` for the exit lookup through the
    /// live core). `Some("")` explicitly disables proxying,
    /// including any environment proxy variables — the direct
    /// lookup must describe the direct network, not an env proxy.
    /// `None` leaves curl's default behaviour untouched.
    pub proxy: Option<String>,
    /// Follow redirects (Android's HttpURLConnection default).
    pub follow_redirects: bool,
    /// Force IPv4 (`curl -4`). Geolocation lookups use this: a TUN
    /// session (usque MASQUE especially) may carry an IPv6 default
    /// route whose path is not ready/broken while IPv4 already
    /// works, and curl's happy-eyeballs then stalls or fails the
    /// whole lookup — the COUNTRY card went blank/wrong on MASQUE.
    /// Country by the IPv4 egress is the honest answer either way.
    pub ipv4_only: bool,
    /// Bind the socket to this interface (curl `--interface <name|ip>`).
    /// Exit-country lookups for TUN engines (MASQUE/WireGuard) bind to
    /// the tunnel adapter so the fetch cannot egress direct even if
    /// route metrics prefer the physical adapter.
    pub interface: Option<String>,
}

/// curl `-K` config text for a request: URL (and proxy when set)
/// travel here, never in argv.
fn curl_config(req: &HttpRequest) -> String {
    let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut config = format!("url = \"{}\"\n", escape(&req.url));
    if let Some(proxy) = &req.proxy {
        config.push_str(&format!("proxy = \"{}\"\n", escape(proxy)));
    }
    config
}

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

fn curl_path() -> String {
    cyber6_core::process::curl_path()
}

/// One HTTPS request. Returns (status, body). The URL is fed to curl
/// through a stdin config (`-K -`) so secret-bearing URLs never
/// appear in the process list; the request body also goes via stdin
/// (`--data-binary @-`) — both cannot share stdin, so when a body
/// exists the URL config is written to a temp file with 0600-ish
/// handling and deleted right after.
pub fn https(req: &HttpRequest) -> Result<(u16, String), String> {
    https_inner(req, false).map(|(status, body, _)| (status, body))
}

/// Like [`https`], but also returns curl's effective URL
/// after redirects (update-check `releases/latest` tag
/// discovery without the rate-limited GitHub API).
pub fn https_final_url(req: &HttpRequest) -> Result<(u16, String, String), String> {
    https_inner(req, true)
}

fn https_inner(req: &HttpRequest, want_final_url: bool) -> Result<(u16, String, String), String> {
    // Whole seconds only: Windows curl parses --max-time under
    // the system locale and rejects "30.000" on comma-decimal
    // locales (see process::curl_timeout_arg).
    let timeout_secs = cyber6_core::process::curl_timeout_arg(req.timeout);
    let connect_secs =
        cyber6_core::process::curl_timeout_arg(req.timeout.min(Duration::from_secs(15)));
    let mut cmd = Command::new(curl_path());
    cyber6_core::process::hide_console(&mut cmd);
    cmd.args([
        "-sS",
        "--max-time",
        &timeout_secs,
        "--connect-timeout",
        &connect_secs,
        "-X",
        &req.method,
        "-w",
        if want_final_url {
            "\n%{http_code}\n%{url_effective}"
        } else {
            "\n%{http_code}"
        },
    ]);
    if req.ipv4_only {
        cmd.arg("-4");
    }
    if let Some(interface) = &req.interface {
        cmd.args(["--interface", interface]);
    }
    for (name, value) in &req.headers {
        cmd.args(["-H", &format!("{name}: {value}")]);
    }
    if req.follow_redirects {
        cmd.args(["-L", "--max-redirs", "3"]);
    }

    let mut temp_config: Option<std::path::PathBuf> = None;
    if req.body.is_some() {
        // Body needs stdin; put the URL in a short-lived config file.
        let path = std::env::temp_dir().join(format!("cyber6-curl-{}.cfg", std::process::id()));
        std::fs::write(&path, curl_config(req))
            .map_err(|e| format!("cannot stage request: {e}"))?;
        cmd.args(["-K", &path.to_string_lossy(), "--data-binary", "@-"]);
        temp_config = Some(path);
    } else {
        cmd.args(["-K", "-"]);
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", curl_path()))?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(body) = &req.body {
            let _ = stdin.write_all(body.as_bytes());
        } else {
            let _ = stdin.write_all(curl_config(req).as_bytes());
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("request failed: {e}"))?;
    if let Some(path) = temp_config {
        let _ = std::fs::remove_file(path);
    }
    if out.stdout.len() > MAX_BODY_BYTES {
        return Err("response too large".to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code, final_url) = if want_final_url {
        match text.rsplit_once('\n') {
            Some((rest, final_url)) => match rest.rsplit_once('\n') {
                Some((body, code)) => (
                    body.to_string(),
                    code.trim().parse::<u16>().unwrap_or(0),
                    final_url.trim().to_string(),
                ),
                None => (rest.to_string(), 0, final_url.trim().to_string()),
            },
            None => (text, 0, String::new()),
        }
    } else {
        match text.rsplit_once('\n') {
            Some((body, code)) => (
                body.to_string(),
                code.trim().parse::<u16>().unwrap_or(0),
                String::new(),
            ),
            None => (text, 0, String::new()),
        }
    };
    if !out.status.success() && code == 0 {
        let err = String::from_utf8_lossy(&out.stderr);
        // curl errors do not echo the URL with -sS config input.
        return Err(format!("network error: {}", err.trim()));
    }
    Ok((code, body, final_url))
}

pub fn get(url: &str, timeout: Duration) -> Result<(u16, String), String> {
    https(&HttpRequest {
        method: "GET".to_string(),
        url: url.to_string(),
        headers: vec![(
            "User-Agent".to_string(),
            format!("Cyber6/{}", env!("CARGO_PKG_VERSION")),
        )],
        body: None,
        timeout,
        proxy: None,
        follow_redirects: false,
        ipv4_only: false,
        interface: None,
    })
}
