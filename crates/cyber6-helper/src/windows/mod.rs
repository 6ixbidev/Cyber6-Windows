//! Windows implementation (cfg(windows) only).
//!
//! Real vs stubbed, honestly:
//! - REAL code (compiles for windows-gnu; runtime unproven):
//!   SCM service entry + control handler ([`service`]), named-pipe
//!   server with SDDL ACL + reject-remote-clients ([`pipe`]),
//!   exclusion-route pinning, split-default routes and DNS via
//!   the IP Helper API (no external console tools), core spawn via
//!   `cyber6-core`'s `Supervisor`, adapter counters via IP Helper
//!   ([`platform`]).
//! - REAL code (runtime unproven): WFP kill switch ([`killswitch`],
//!   dynamic session, allowlist from `crate::killswitch_policy`)
//!   and system-proxy set/restore ([`system_proxy`], requesting
//!   user's `HKEY_USERS\<SID>` hive via pipe impersonation,
//!   crash-safe saved state).
//! - REAL code (runtime unproven): per-process WFP app-id
//!   filters ([`process_filter`], dynamic session; semantics in
//!   `crate::process_policy`) and MASQUE Iran-mode aggregated
//!   exclusion routes in [`platform`] (IP Helper API).
//!   usque `nativetun` spawn and the hev tun2socks companion
//!   for Xray are wired in [`platform`]; MASQUE proxy mode
//!   still fails honestly (usque socks flags unpinned).

pub mod cleanup;
pub mod killswitch;
pub mod pipe;
pub mod platform;
pub mod process_filter;
pub mod service;
pub mod system_proxy;

/// UTF-16 NUL-terminated copy of a string for Win32 `*W` APIs.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Last Win32 error as a message suffix. Call immediately after a
/// failed API call.
pub(crate) fn last_error() -> u32 {
    // SAFETY: GetLastError takes no arguments and cannot fail.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}
