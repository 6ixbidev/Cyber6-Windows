//! Windows system-proxy mechanics (cfg(windows)): WinINET registry
//! values in the *requesting user's* hive.
//!
//! The helper is SYSTEM; its HKCU is the SYSTEM profile and writing
//! there would do nothing for the desktop user. Instead:
//! 1. The pipe layer calls [`client_user_sid`] per request:
//!    `ImpersonateNamedPipeClient` -> thread token -> `TokenUser`
//!    SID string -> `RevertToSelf` immediately. The SID is never
//!    client-supplied, and no other work runs impersonated.
//! 2. [`apply`]/[`restore`] write
//!    `HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\
//!    Internet Settings` (`ProxyEnable`/`ProxyServer`/
//!    `ProxyOverride`), with the pure save/restore decisions and
//!    crash-safe state file from [`crate::system_proxy`]: previous
//!    values are persisted+fsynced *before* the registry changes,
//!    and a leftover file is restored on next helper startup.
//!
//! Notification caveat: running apps learn about WinINET changes
//! from a `WM_SETTINGCHANGE` broadcast / `InternetSetOption`
//! settings-changed call *in the user session*. A session-0 service
//! cannot deliver that to the desktop, so the app must do it after
//! a successful `SetSystemProxy`/`RestoreSystemProxy`/`StopTunnel`
//! response (integration note for the coordinator). We still call
//! `InternetSetOptionW` here (harmless, covers console-mode runs in
//! the user session). Newly started apps read the registry values
//! regardless.
//!
//! Runtime behaviour is unproven until tested on Windows (apply,
//! restore, crash-leftover restore, hive-not-loaded at boot).

use super::{last_error, wide};
use crate::manager::{HelperError, HelperResult};
use crate::system_proxy::{
    applied_values, apply_decision, clear_saved_state, is_plausible_user_sid, load_saved_state,
    persist_saved_state, restore_decision, ApplyDecision, ProxyValues, RestoreDecision,
    SavedProxyState,
};
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, HANDLE};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_USERS, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// RAII revert for pipe impersonation.
struct RevertGuard;
impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: pairs with a successful ImpersonateNamedPipeClient
        // on this thread; reverting is always safe.
        unsafe { RevertToSelf() };
    }
}

/// User SID string of the connected pipe client, via impersonation.
/// `None` if impersonation/token read fails or the SID is not a
/// plausible interactive-user SID (service accounts rejected).
/// Impersonation is reverted before returning, always.
pub(crate) fn client_user_sid(pipe: HANDLE) -> Option<String> {
    // SAFETY: pipe is our connected named-pipe server handle.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        eprintln!(
            "Cyber6Helper: ImpersonateNamedPipeClient failed (error {})",
            last_error()
        );
        return None;
    }
    let _revert = RevertGuard;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: current-thread pseudo-handle; token is a valid
    // out-pointer; open-as-self so the impersonated identity is used.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        eprintln!(
            "Cyber6Helper: OpenThreadToken failed (error {})",
            last_error()
        );
        return None;
    }
    let sid = token_user_sid(token);
    // SAFETY: token from OpenThreadToken, closed exactly once.
    unsafe { CloseHandle(token) };
    match sid {
        Some(sid) if is_plausible_user_sid(&sid) => Some(sid),
        Some(sid) => {
            eprintln!("Cyber6Helper: rejecting non-user client SID {sid}");
            None
        }
        None => None,
    }
}

fn token_user_sid(token: HANDLE) -> Option<String> {
    let mut len: u32 = 0;
    // SAFETY: size probe with null buffer; len is a valid out-pointer.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let mut returned: u32 = 0;
    // SAFETY: buf is len bytes, as the probe reported; returned is a
    // valid out-pointer.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            len,
            &mut returned,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: buf now holds a TOKEN_USER written by the API; the SID
    // pointer references inside buf, which outlives this function.
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_w: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: user.User.Sid is a valid SID from the token; sid_w is a
    // valid out-pointer, freed with LocalFree below.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_w) } == 0 || sid_w.is_null() {
        return None;
    }
    // SAFETY: sid_w is a NUL-terminated UTF-16 string from the API.
    let sid = unsafe {
        let mut n = 0usize;
        while *sid_w.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, n))
    };
    // SAFETY: allocated by ConvertSidToStringSidW, freed once.
    unsafe { LocalFree(sid_w as *mut core::ffi::c_void) };
    Some(sid)
}

/// Open `HKEY_USERS\<sid>\...\Internet Settings` for read+write.
/// Fails honestly if the hive is not loaded (e.g. helper startup
/// before the user logs on) — callers keep the saved state file.
fn open_settings_key(sid: &str) -> HelperResult<HKEY> {
    if !is_plausible_user_sid(sid) {
        return Err(HelperError::Validation(format!(
            "refusing to touch proxy settings for non-user SID {sid}"
        )));
    }
    let subkey = wide(&format!(r"{sid}\{INTERNET_SETTINGS_SUBKEY}"));
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: subkey NUL-terminated UTF-16; key valid out-pointer.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_USERS,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &mut key,
        )
    };
    if status != 0 {
        return Err(HelperError::Platform(format!(
            "cannot open Internet Settings for user (registry error {status}); \
             hive may not be loaded"
        )));
    }
    Ok(key)
}

fn read_dword(key: HKEY, name: &str) -> HelperResult<Option<u32>> {
    let name_w = wide(name);
    let mut ty: u32 = 0;
    let mut data = [0u8; 4];
    let mut len: u32 = 4;
    // SAFETY: name NUL-terminated; ty/len valid out-pointers; data
    // buffer is len bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut ty,
            data.as_mut_ptr(),
            &mut len,
        )
    };
    match status {
        0 if ty == REG_DWORD && len == 4 => Ok(Some(u32::from_le_bytes(data))),
        0 => Err(HelperError::Platform(format!(
            "{name} has unexpected registry type {ty}; refusing to overwrite"
        ))),
        s if s == ERROR_FILE_NOT_FOUND => Ok(None),
        s => Err(HelperError::Platform(format!(
            "cannot read {name} (registry error {s})"
        ))),
    }
}

fn read_string(key: HKEY, name: &str) -> HelperResult<Option<String>> {
    let name_w = wide(name);
    let mut ty: u32 = 0;
    let mut len: u32 = 0;
    // SAFETY: size probe, null data buffer.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut ty,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    match status {
        0 => {}
        s if s == ERROR_FILE_NOT_FOUND => return Ok(None),
        s => {
            return Err(HelperError::Platform(format!(
                "cannot read {name} (registry error {s})"
            )))
        }
    }
    if ty != REG_SZ {
        return Err(HelperError::Platform(format!(
            "{name} has unexpected registry type {ty}; refusing to overwrite"
        )));
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: buf is len bytes as probed; len updated by the API.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut ty,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if status != 0 {
        return Err(HelperError::Platform(format!(
            "cannot read {name} (registry error {status})"
        )));
    }
    buf.truncate(len as usize);
    let units: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let text = String::from_utf16_lossy(&units);
    Ok(Some(text.trim_end_matches('\0').to_string()))
}

fn read_values(key: HKEY) -> HelperResult<ProxyValues> {
    Ok(ProxyValues {
        proxy_enable: read_dword(key, "ProxyEnable")?,
        proxy_server: read_string(key, "ProxyServer")?,
        proxy_override: read_string(key, "ProxyOverride")?,
    })
}

fn write_dword(key: HKEY, name: &str, value: Option<u32>) -> HelperResult<()> {
    let name_w = wide(name);
    let status = match value {
        Some(v) => {
            let data = v.to_le_bytes();
            // SAFETY: name NUL-terminated; data is 4 bytes.
            unsafe { RegSetValueExW(key, name_w.as_ptr(), 0, REG_DWORD, data.as_ptr(), 4) }
        }
        // SAFETY: name NUL-terminated.
        None => unsafe { RegDeleteValueW(key, name_w.as_ptr()) },
    };
    if status != 0 && !(value.is_none() && status == ERROR_FILE_NOT_FOUND) {
        return Err(HelperError::Platform(format!(
            "cannot write {name} (registry error {status})"
        )));
    }
    Ok(())
}

fn write_string(key: HKEY, name: &str, value: Option<&str>) -> HelperResult<()> {
    let name_w = wide(name);
    let status = match value {
        Some(v) => {
            let data = wide(v);
            let bytes = (data.len() * 2) as u32;
            // SAFETY: name NUL-terminated; data is `bytes` bytes of
            // UTF-16 including the NUL terminator REG_SZ expects.
            unsafe {
                RegSetValueExW(
                    key,
                    name_w.as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr() as *const u8,
                    bytes,
                )
            }
        }
        // SAFETY: name NUL-terminated.
        None => unsafe { RegDeleteValueW(key, name_w.as_ptr()) },
    };
    if status != 0 && !(value.is_none() && status == ERROR_FILE_NOT_FOUND) {
        return Err(HelperError::Platform(format!(
            "cannot write {name} (registry error {status})"
        )));
    }
    Ok(())
}

fn write_values(key: HKEY, values: &ProxyValues) -> HelperResult<()> {
    write_dword(key, "ProxyEnable", values.proxy_enable)?;
    write_string(key, "ProxyServer", values.proxy_server.as_deref())?;
    write_string(key, "ProxyOverride", values.proxy_override.as_deref())?;
    Ok(())
}

/// Best-effort WinINET change notification (see module docs: the app
/// must also broadcast from the user session).
fn notify_settings_changed() {
    // SAFETY: null handle = global settings; no buffer for these
    // options per WinINET docs.
    unsafe {
        InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}

fn load_state(state_path: &Path) -> HelperResult<Option<SavedProxyState>> {
    load_saved_state(state_path).map_err(|e| {
        HelperError::Platform(format!(
            "cannot read saved system-proxy state {}: {e}",
            state_path.display()
        ))
    })
}

/// Save-then-apply for `sid`. Crash-safe: the state file is
/// persisted before any registry write.
pub fn apply(state_path: &Path, sid: &str, http_port: u16) -> HelperResult<()> {
    // At most one RestoreFirst round-trip, then SaveThenApply.
    for _ in 0..2 {
        let saved = load_state(state_path)?;
        let key = open_settings_key(sid)?;
        let current = read_values(key);
        let result = current.and_then(|current| {
            match apply_decision(saved.as_ref(), sid, &current) {
                ApplyDecision::RestoreFirst => Ok(false),
                ApplyDecision::SaveThenApply => {
                    let applied = applied_values(http_port);
                    let state = SavedProxyState {
                        user_sid: sid.to_string(),
                        previous: current,
                        applied_server: applied.proxy_server.clone().unwrap_or_default(),
                    };
                    persist_saved_state(state_path, &state).map_err(|e| {
                        HelperError::Platform(format!(
                            "cannot persist saved system-proxy state: {e}"
                        ))
                    })?;
                    match write_values(key, &applied) {
                        Ok(()) => Ok(true),
                        Err(e) => {
                            // Roll back; only drop the saved state if
                            // the rollback actually restored it.
                            if write_values(key, &state.previous).is_ok() {
                                let _ = clear_saved_state(state_path);
                            }
                            Err(e)
                        }
                    }
                }
                ApplyDecision::ReapplyKeepingSaved => {
                    let mut state = saved.clone().expect("decision implies saved state");
                    let applied = applied_values(http_port);
                    if state.applied_server != applied.proxy_server.clone().unwrap_or_default() {
                        // Port changed: update the record first,
                        // keeping the original previous values.
                        state.applied_server = applied.proxy_server.clone().unwrap_or_default();
                        persist_saved_state(state_path, &state).map_err(|e| {
                            HelperError::Platform(format!(
                                "cannot persist saved system-proxy state: {e}"
                            ))
                        })?;
                    }
                    write_values(key, &applied)?;
                    Ok(true)
                }
            }
        });
        // SAFETY: key from RegOpenKeyExW, closed exactly once.
        unsafe { RegCloseKey(key) };
        match result? {
            true => {
                notify_settings_changed();
                return Ok(());
            }
            false => restore(state_path)?,
        }
    }
    Err(HelperError::Platform(
        "system proxy apply did not converge".into(),
    ))
}

/// Restore the saved previous values (whoever's hive they belong
/// to). Idempotent; keeps the state file on failure so startup
/// recovery can retry (e.g. hive not loaded yet at boot).
pub fn restore(state_path: &Path) -> HelperResult<()> {
    let Some(saved) = load_state(state_path)? else {
        return Ok(());
    };
    let key = open_settings_key(&saved.user_sid)?;
    let result = read_values(key).and_then(|current| {
        match restore_decision(Some(&saved), &current) {
            RestoreDecision::RestorePrevious => write_values(key, &saved.previous),
            // User/other app changed it meanwhile: never clobber.
            RestoreDecision::AlreadyChangedByOther | RestoreDecision::NothingSaved => Ok(()),
        }
    });
    // SAFETY: key from RegOpenKeyExW, closed exactly once.
    unsafe { RegCloseKey(key) };
    result?;
    clear_saved_state(state_path).map_err(|e| {
        HelperError::Platform(format!("cannot clear saved system-proxy state: {e}"))
    })?;
    notify_settings_changed();
    Ok(())
}

/// Clear a foreign system-proxy-mode VPN leftover in `sid`'s
/// hive: WinINET proxy enabled pointing at a loopback proxy
/// that is not Cyber6's (see
/// [`crate::system_proxy::foreign_loopback_proxy`]). Only
/// `ProxyEnable` is turned off — server/override values stay,
/// so that client (or the user) can re-enable its own proxy;
/// nothing is stranded. Returns a LOG line naming the
/// leftover, or `None` when there is nothing foreign to clear.
/// Verified by re-reading the values after the write.
pub fn clear_foreign_loopback_proxy(
    state_path: Option<&Path>,
    sid: &str,
) -> HelperResult<Option<String>> {
    let own_applied = match state_path {
        Some(path) => load_state(path)?.map(|saved| saved.applied_server),
        None => None,
    };
    let key = open_settings_key(sid)?;
    let result = (|| -> HelperResult<Option<String>> {
        let current = read_values(key)?;
        let Some(server) =
            crate::system_proxy::foreign_loopback_proxy(&current, own_applied.as_deref())
        else {
            return Ok(None);
        };
        write_dword(key, "ProxyEnable", Some(0))?;
        // Verify: re-read must show the proxy disabled.
        let after = read_values(key)?;
        if after.proxy_enable == Some(1) {
            return Err(HelperError::Platform(format!(
                "foreign system proxy {server} still enabled after clearing"
            )));
        }
        Ok(Some(format!(
            "other VPN: disabled foreign system-proxy leftover {server} \
             (proxy-mode VPN; values kept, only ProxyEnable turned off)"
        )))
    })();
    // SAFETY: key from RegOpenKeyExW, closed exactly once.
    unsafe { RegCloseKey(key) };
    let line = result?;
    if line.is_some() {
        notify_settings_changed();
    }
    Ok(line)
}
