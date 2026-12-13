//! Cyber6Helper — privileged helper service for Cyber6 Windows.
//!
//! The Tauri UI never runs elevated. Everything needing admin —
//! Wintun adapter routes, DNS, WFP kill switch, core-process spawn —
//! lives here, in a Windows service running as SYSTEM, reached over
//! an ACL'd named pipe with a closed, versioned command set
//! (see [`protocol`]).
//!
//! Layout:
//! - [`protocol`] — IPC types, validation, framing (platform-free).
//! - [`manager`] — tunnel state machine + [`manager::PlatformOps`]
//!   trait (platform-free; mock-tested on Linux).
//! - [`cleanup`] — pure self-healing / other-VPN disconnect
//!   classification (stale-state cleanup, RAS/service/adapter
//!   coverage, transient-retry policy).
//! - [`route_plan`] — pure route/DNS planning (specs, default
//!   route selection, Win32 error classification) for IP Helper.
//! - [`killswitch_policy`] — pure kill-switch state machine (5 s
//!   grace, manual-vs-unexpected, release paths) + exact WFP
//!   allowlist specification.
//! - [`process_policy`] — pure per-process rule validation +
//!   WFP app-id filter plan (with honest WFP limits).
//! - [`system_proxy`] — pure WinINET save/apply/restore decisions,
//!   crash-safe saved-state persistence, user-SID validation.
//! - `windows` (cfg(windows) only) — SCM service entry, named-pipe
//!   server with real SDDL ACL, routes/DNS/counters via the IP
//!   Helper API (no external console tools in the connect path), and the
//!   WFP kill switch (dynamic session, allowlist from
//!   [`killswitch_policy`]) and system-proxy registry writes into
//!   the requesting user's hive (`HKEY_USERS\<SID>`, SID from pipe
//!   impersonation — never SYSTEM's HKCU).
//!
//! Honesty labels: protocol + state machine are Linux-tested. All
//! Windows runtime behaviour is **unproven** until run on a real
//! Windows machine; on non-Windows every platform operation returns
//! an `Unsupported` error and no `Up` state is ever fabricated.
//!
//! Install (packaging phase, elevated, once):
//! `sc.exe create Cyber6Helper binPath= "<install dir>\Cyber6.exe --helper-service" start= auto`
//! then `sc.exe start Cyber6Helper`. Core binaries are expected in
//! `<install dir>\binaries\` (xray.exe / sing-box.exe), pinned and
//! hash-verified at packaging time per docs/ARCHITECTURE.md.

pub mod cleanup;
pub mod core_bind;
pub mod killswitch_policy;
pub mod manager;
pub mod process_policy;
pub mod protocol;
pub mod route_plan;
pub mod system_proxy;

#[cfg(windows)]
pub mod windows;

pub use manager::{HelperError, HelperResult, PlatformOps, TunnelManager, UnsupportedPlatform};
pub use protocol::{
    Command, Counters, Request, Response, TunnelState, PIPE_NAME, PROTOCOL_VERSION,
};
