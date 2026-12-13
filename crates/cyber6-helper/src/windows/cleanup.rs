//! Windows implementation of self-healing cleanup + disconnect
//! other VPNs (v0.2.4 B+C). Classification lives in
//! [`crate::cleanup`] (Linux-tested); this file only translates
//! it into Win32 calls. No console tool is spawned anywhere —
//! RAS, SCM, SetupAPI and IP Helper are all in-process APIs, so
//! no console window can ever flash.
//!
//! Runtime behaviour is unproven until tested on a real Windows
//! machine (same honesty label as the rest of the helper).

use super::platform::{
    adapter_iface, create_route, delete_matching, delete_matching_raw, forward_table,
    iface_by_guid, set_dns,
};
use super::system_proxy::clear_foreign_loopback_proxy;
use super::{last_error, wide};
use crate::cleanup::{
    adapters_to_disable, default_route_families, disable_reason, is_foreign_tunnel_adapter,
    is_global_unicast, is_other_vpn_service, is_own_adapter, wait_until, AdapterInfo,
    PrepareOptions,
};
use crate::manager::TUNNEL_ADAPTER_NAME;
use crate::route_plan::{split_default_specs, RouteSpec};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, Instant};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiCallClassInstaller, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiOpenDevRegKey, SetupDiSetClassInstallParamsW, DICS_DISABLE,
    DICS_FLAG_CONFIGSPECIFIC, DICS_FLAG_GLOBAL, DIF_PROPERTYCHANGE, DIGCF_PRESENT, DIREG_DRV,
    GUID_DEVCLASS_NET, SP_CLASSINSTALL_HEADER, SP_DEVINFO_DATA, SP_PROPCHANGE_PARAMS,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetExtendedTcpTable, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, RasHangUpW, RASCONNW};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{RegCloseKey, RegQueryValueExW, KEY_READ};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATE_ALL,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};

const ERROR_MORE_DATA: u32 = 234;
const ERROR_BUFFER_TOO_SMALL: u32 = 603;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

/// One prepare pass. Best-effort per item, verification waits
/// instead of fixed sleeps, every action/failure returned as a
/// LOG line naming the item.
pub fn prepare(
    exe_dir: &Path,
    options: PrepareOptions,
    client_sid: Option<&str>,
    proxy_state_path: Option<&Path>,
) -> Vec<String> {
    let mut lines = Vec::new();
    // Capture physical gateway candidates + which families had
    // a default route before touching anything, so a default
    // that does not come back on its own can be restored
    // instead of stranding networking (either family).
    let physical_candidate = if options.other_vpns {
        capture_physical_candidate()
    } else {
        None
    };

    if options.own_stale {
        clean_own_stale(exe_dir, &mut lines);
    }
    if options.other_vpns {
        let acted = disconnect_other_vpns(&mut lines);
        if options.foreign_system_proxy {
            clear_foreign_proxy(client_sid, proxy_state_path, &mut lines);
        }
        verify_default_routes(physical_candidate, options.own_stale, acted, &mut lines);
    }
    lines
}

/// System-proxy-mode VPN leftover (WinINET loopback proxy that
/// is not Cyber6's). Needs the requesting user's SID: the
/// helper is SYSTEM and its own hive is the wrong one.
fn clear_foreign_proxy(
    client_sid: Option<&str>,
    proxy_state_path: Option<&Path>,
    lines: &mut Vec<String>,
) {
    let Some(sid) = client_sid else {
        lines.push(
            "other VPN: system-proxy leftover check skipped (requesting user unknown)".to_string(),
        );
        return;
    };
    match clear_foreign_loopback_proxy(proxy_state_path, sid) {
        Ok(Some(line)) => lines.push(line),
        Ok(None) => {}
        Err(e) => lines.push(format!(
            "other VPN: clearing foreign system-proxy leftover failed: {e}"
        )),
    }
}

// ---------------------------------------------------------------------
// Own stale state
// ---------------------------------------------------------------------

fn clean_own_stale(exe_dir: &Path, lines: &mut Vec<String>) {
    // 1. Leftover core processes from a crashed helper/app run.
    //    These are what hold 10808/8080 and the adapter name and
    //    made every later connect fail the same way.
    let killed = kill_own_stale_cores(exe_dir, lines);
    if killed > 0 {
        // Verification wait, not a fixed sleep: proceed as soon
        // as the killed cores are actually gone (ports/adapter
        // released), bounded so a stuck process is reported
        // instead of assumed dead.
        let binaries_dir = exe_dir.join("binaries");
        let gone = wait_until(Duration::from_secs(5), Duration::from_millis(100), || {
            enumerate_processes().iter().all(|(pid, _)| {
                *pid == std::process::id()
                    || process_image_path(*pid)
                        .map(|path| !is_own_core_path(&path, &binaries_dir))
                        .unwrap_or(true)
            })
        });
        if gone {
            lines.push("cleanup: verified leftover Cyber6 core processes are gone".to_string());
        } else {
            lines.push(
                "cleanup: WARNING leftover Cyber6 core process still present after 5s;                  it may still hold local ports/the adapter name"
                    .to_string(),
            );
        }
    }

    // 2. Split-default routes (IPv4 + IPv6 pairs) + static DNS
    //    left on Cyber6's own adapters (adapter may outlive
    //    its core). Matched by adapter name -> interface index
    //    per family; the IPv6 pair was previously never cleaned
    //    and could keep steering IPv6 into a dead adapter.
    let split_v4: HashSet<(IpAddr, u8)> = split_default_specs()
        .iter()
        .map(|spec| (spec.destination, spec.prefix_len))
        .collect();
    let split_v6: HashSet<(IpAddr, u8)> = crate::route_plan::split_default_specs_v6()
        .iter()
        .map(|spec| (spec.destination, spec.prefix_len))
        .collect();
    for name in [TUNNEL_ADAPTER_NAME, "usque"] {
        if let Ok(iface) = adapter_iface(name) {
            // The IPv6 stack numbers this adapter separately.
            let index_v6 = enumerate_adapters()
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(name))
                .map(|a| a.interface_index_v6)
                .unwrap_or(0);
            for (ipv4, split) in [(true, &split_v4), (false, &split_v6)] {
                let want_index = if ipv4 { iface.index } else { index_v6 };
                match delete_matching(
                    ipv4,
                    Instant::now() + Duration::from_secs(5),
                    "stale Cyber6 split-default route",
                    |row| {
                        split.contains(&(row.destination, row.prefix_len))
                            && row.interface_index == want_index
                    },
                ) {
                    Ok(0) => {}
                    Ok(n) => lines.push(format!(
                        "cleanup: removed {n} stale Cyber6 {} route(s) from adapter {name}",
                        if ipv4 { "IPv4" } else { "IPv6" }
                    )),
                    Err(e) => lines.push(format!(
                        "cleanup: removing stale Cyber6 {} routes from adapter {name} failed: {e}",
                        if ipv4 { "IPv4" } else { "IPv6" }
                    )),
                }
            }
            // Clear static DNS back to DHCP on the leftover
            // adapter; a dead adapter holding our tunnel DNS
            // as static DNS is harmless only until it is reused.
            let v4 = set_dns(iface, &[], false);
            let _ = set_dns(iface, &[], true);
            match v4 {
                Ok(()) => lines.push(format!(
                    "cleanup: cleared stale Cyber6 DNS on adapter {name}"
                )),
                Err(e) => lines.push(format!(
                    "cleanup: clearing stale Cyber6 DNS on adapter {name} failed: {e}"
                )),
            }
        }
    }
    // Verify own split-default routes are actually gone (both
    // families) before a connect installs fresh ones.
    let routes_gone = wait_until(Duration::from_secs(3), Duration::from_millis(150), || {
        let adapters = enumerate_adapters();
        let own_v4: HashSet<u32> = adapters
            .iter()
            .filter(|a| is_own_adapter(&a.name))
            .map(|a| a.interface_index)
            .collect();
        let own_v6: HashSet<u32> = adapters
            .iter()
            .filter(|a| is_own_adapter(&a.name))
            .map(|a| a.interface_index_v6)
            .collect();
        [true, false].iter().all(|ipv4| {
            let (own, split) = if *ipv4 {
                (&own_v4, &split_v4)
            } else {
                (&own_v6, &split_v6)
            };
            forward_table(*ipv4)
                .map(|table| {
                    table.iter().all(|(row, _)| {
                        !own.contains(&row.interface_index)
                            || !split.contains(&(row.destination, row.prefix_len))
                    })
                })
                .unwrap_or(false)
        })
    });
    if !routes_gone {
        lines.push(
            "cleanup: WARNING stale Cyber6 split-default routes still present after              verification wait"
                .to_string(),
        );
    }

    // 3. MASQUE Iran exclusion routes left by a crash. Signature:
    //    exclusion-set destination + metric 1 + netmgmt
    //    protocol (what Cyber6 installs). The set is the exact
    //    routes this build installs UNION the legacy aggregated
    //    routes an older build installed, so an upgrade does
    //    not strand the old supernets. A user's own static
    //    route to one of these destinations via a gateway
    //    would need the same signature to be touched.
    let (mut v4_routes, mut v6_routes) = cyber6_core::iran_data::iran_exclusions_exact();
    let (legacy_v4, legacy_v6) = cyber6_core::iran_data::masque_iran_exclusions_aggregated();
    v4_routes.extend(legacy_v4);
    v6_routes.extend(legacy_v6);
    for (ipv4, routes) in [(true, &v4_routes), (false, &v6_routes)] {
        let wanted: HashSet<(IpAddr, u8)> = routes
            .iter()
            .filter_map(|route| crate::route_plan::parse_cidr(route).ok())
            .collect();
        match delete_matching_raw(
            ipv4,
            Instant::now() + Duration::from_secs(10),
            "stale Cyber6 Iran exclusion route",
            |row, raw| {
                row.metric == 1
                    && raw.Protocol == MIB_IPPROTO_NETMGMT
                    && wanted.contains(&(row.destination, row.prefix_len))
            },
        ) {
            Ok(0) => {}
            Ok(n) => lines.push(format!(
                "cleanup: removed {n} stale Cyber6 Iran exclusion route(s) ({})",
                if ipv4 { "IPv4" } else { "IPv6" }
            )),
            Err(e) => lines.push(format!(
                "cleanup: removing stale Cyber6 Iran exclusion routes failed: {e}"
            )),
        }
    }

    // 4. Secret-bearing runtime config files from a crashed run.
    for file in ["core-config.json", "hev-config.yaml"] {
        let path = exe_dir.join("runtime").join(file);
        if path.is_file() && std::fs::remove_file(&path).is_ok() {
            lines.push(format!("cleanup: removed leftover runtime file {file}"));
        }
    }

    // 5. Who holds the fixed local ports now? A foreign holder
    //    is named honestly (the app falls back to a free port);
    //    it is never killed — it is not Cyber6's process, and
    //    if it is a VPN the other-VPN pass handles it properly.
    for port in [10808u16, 8080] {
        // If a just-killed own core still shows as holder, wait
        // (bounded) for the port to actually free instead of
        // reporting it held and falling back unnecessarily. A
        // foreign holder is named immediately — waiting on it
        // would tax every prepare for nothing.
        let holder_is_own_core = tcp_listener_owner(port)
            .map(|(_, holder)| {
                crate::killswitch_policy::CORE_BINARY_NAMES
                    .iter()
                    .any(|core| core.eq_ignore_ascii_case(&holder))
            })
            .unwrap_or(false);
        if holder_is_own_core {
            let _ = wait_until(Duration::from_secs(3), Duration::from_millis(150), || {
                tcp_listener_owner(port).is_none()
            });
        }
        if let Some((pid, holder)) = tcp_listener_owner(port) {
            lines.push(format!(
                "cleanup: local port {port} is held by {holder} (pid {pid}); \
                 Cyber6 will use a free port instead if needed"
            ));
        }
    }
}

/// Kill processes whose image is exactly one of Cyber6's core
/// binaries in `<exe dir>\binaries\`. Same-named cores from
/// another app's folder are never touched.
fn kill_own_stale_cores(exe_dir: &Path, lines: &mut Vec<String>) -> usize {
    let binaries_dir = exe_dir.join("binaries");
    let mut killed = 0;
    for (pid, _exe_name) in enumerate_processes() {
        if pid == std::process::id() {
            continue;
        }
        let Some(path) = process_image_path(pid) else {
            continue;
        };
        if !is_own_core_path(&path, &binaries_dir) {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // SAFETY: pid from a fresh snapshot; handle closed below.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            lines.push(format!(
                "cleanup: leftover Cyber6 core {name} (pid {pid}) could not be opened \
                 to stop it (error {})",
                last_error()
            ));
            continue;
        }
        // SAFETY: handle from OpenProcess with TERMINATE access.
        let ok = unsafe { TerminateProcess(handle, 1) } != 0;
        let err = last_error();
        // SAFETY: handle owned by us, closed exactly once.
        unsafe { CloseHandle(handle) };
        if ok {
            killed += 1;
            lines.push(format!(
                "cleanup: stopped leftover Cyber6 core {name} (pid {pid})"
            ));
        } else {
            lines.push(format!(
                "cleanup: stopping leftover Cyber6 core {name} (pid {pid}) failed (error {err})"
            ));
        }
    }
    killed
}

fn is_own_core_path(path: &Path, binaries_dir: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
        return false;
    };
    if !crate::killswitch_policy::CORE_BINARY_NAMES
        .iter()
        .any(|core| core.to_lowercase() == name)
    {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    normalize_path(parent) == normalize_path(binaries_dir)
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
}

fn enumerate_processes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    // SAFETY: snapshot handle checked and closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return out;
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: entry is sized and valid for both calls; the
    // snapshot outlives the loop.
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while ok {
        out.push((entry.th32ProcessID, wide_array_to_string(&entry.szExeFile)));
        // SAFETY: same entry/snapshot as above.
        ok = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: snapshot owned by us, closed exactly once.
    unsafe { CloseHandle(snapshot) };
    out
}

fn process_image_path(pid: u32) -> Option<std::path::PathBuf> {
    // SAFETY: handle checked and closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    // SAFETY: buf/size describe the writable buffer; size is
    // updated to the written length on success.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) } != 0;
    // SAFETY: handle owned by us, closed exactly once.
    unsafe { CloseHandle(handle) };
    if !ok {
        return None;
    }
    buf.truncate(size as usize);
    Some(std::path::PathBuf::from(String::from_utf16_lossy(&buf)))
}

/// Owning process of a TCP listener on `port`, if any.
fn tcp_listener_owner(port: u16) -> Option<(u32, String)> {
    let mut size: u32 = 0;
    // SAFETY: null buffer + size out-pointer is the documented
    // size query.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: buf is size bytes; the API writes at most that.
    let code = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if code != 0 || buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    for i in 0..count {
        let offset = 4 + i * row_size;
        if offset + row_size > buf.len() {
            break;
        }
        // SAFETY: bounds checked above; MIB_TCPROW_OWNER_PID is
        // a plain C struct copied out of the table buffer.
        let row: MIB_TCPROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const _) };
        let local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
        if row.dwState == MIB_TCP_STATE_LISTEN as u32 && local_port == port {
            let holder = process_image_path(row.dwOwningPid)
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "unknown process".to_string());
            return Some((row.dwOwningPid, holder));
        }
    }
    None
}

// ---------------------------------------------------------------------
// Other VPNs
// ---------------------------------------------------------------------

fn disconnect_other_vpns(lines: &mut Vec<String>) -> bool {
    let mut acted = false;
    acted |= hang_up_ras(lines);
    acted |= stop_other_vpn_services(lines);
    if acted {
        // Verification wait, not a fixed sleep: a cleanly
        // disconnected client removes its TUN adapter/routes
        // itself, so poll until no foreign tunnel still
        // carries traffic — only an adapter still qualifying
        // after the grace needs the persistent SetupAPI
        // disable. Exits as soon as the state is clean.
        let clean = wait_until(Duration::from_secs(4), Duration::from_millis(200), || {
            adapters_to_disable(&enumerate_adapters()).is_empty()
        });
        if clean {
            lines.push(
                "other VPN: verified foreign tunnel adapters/routes are gone after                  disconnect"
                    .to_string(),
            );
            return true;
        }
    }
    acted | disable_foreign_tunnel_adapters(lines)
}

/// Enumerate + hang up every active RAS connection. Cyber6
/// never uses RAS, so every entry is another VPN (built-in
/// Windows VPN or a client dialing through RAS).
fn hang_up_ras(lines: &mut Vec<String>) -> bool {
    let connections = ras_connections();
    if connections.is_empty() {
        return false;
    }
    let mut acted = false;
    for (handle, entry, device_type) in &connections {
        // SAFETY: handle came from RasEnumConnectionsW.
        let code = unsafe { RasHangUpW(*handle) };
        if code == 0 {
            acted = true;
            lines.push(format!(
                "other VPN: disconnected RAS connection '{entry}' ({device_type})"
            ));
        } else {
            lines.push(format!(
                "other VPN: hanging up RAS connection '{entry}' failed (error {code})"
            ));
        }
    }
    // Verification wait for the hang-ups to complete.
    let _ = wait_until(Duration::from_secs(3), Duration::from_millis(200), || {
        ras_connections().is_empty()
    });
    let remaining = ras_connections();
    for (_, entry, _) in &remaining {
        lines.push(format!(
            "other VPN: RAS connection '{entry}' is still connected after hang-up"
        ));
    }
    acted
}

fn ras_connections() -> Vec<(HANDLE, String, String)> {
    let mut count: u32 = 0;
    let mut size: u32 = std::mem::size_of::<RASCONNW>() as u32;
    for _ in 0..4 {
        let slots = (size as usize)
            .div_ceil(std::mem::size_of::<RASCONNW>())
            .max(1);
        let mut buf: Vec<RASCONNW> = vec![RASCONNW::default(); slots];
        buf[0].dwSize = std::mem::size_of::<RASCONNW>() as u32;
        let mut needed = size;
        // SAFETY: buf has `slots` entries, first dwSize set as
        // documented; needed/count are valid out-pointers.
        let code = unsafe { RasEnumConnectionsW(buf.as_mut_ptr(), &mut needed, &mut count) };
        if code == ERROR_BUFFER_TOO_SMALL {
            size = needed.max(size + 1);
            continue;
        }
        if code != 0 {
            return Vec::new();
        }
        return buf
            .into_iter()
            .take(count as usize)
            .map(|conn| {
                (
                    conn.hrasconn,
                    wide_array_to_string(&conn.szEntryName),
                    wide_array_to_string(&conn.szDeviceType),
                )
            })
            .collect();
    }
    Vec::new()
}

/// Stop running known third-party tunnel services. Plain stop
/// only — start type untouched, so the other client can start
/// its service again itself.
fn stop_other_vpn_services(lines: &mut Vec<String>) -> bool {
    let services = enumerate_services();
    let mut acted = false;
    let deadline = Instant::now() + Duration::from_secs(20);
    for (name, display, state) in services {
        if !is_other_vpn_service(&name, &display) {
            continue;
        }
        if state != SERVICE_RUNNING && state != SERVICE_START_PENDING {
            continue;
        }
        acted = true;
        match stop_service(&name, deadline) {
            Ok(()) => lines.push(format!("other VPN: stopped service '{display}' ({name})")),
            Err(e) => lines.push(format!(
                "other VPN: stopping service '{display}' ({name}) failed: {e}"
            )),
        }
    }
    acted
}

fn enumerate_services() -> Vec<(String, String, u32)> {
    let mut out = Vec::new();
    // SAFETY: SCM handle checked and closed below.
    let scm = unsafe {
        OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if scm.is_null() {
        return out;
    }
    let mut resume: u32 = 0;
    loop {
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        let mut buf = vec![0u8; 256 * 1024];
        // SAFETY: buf/needed/returned/resume are valid; the API
        // writes at most buf.len() bytes and updates resume.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            )
        } != 0;
        let err = last_error();
        if !ok && err != ERROR_MORE_DATA {
            break;
        }
        let entry_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        for i in 0..returned as usize {
            let offset = i * entry_size;
            if offset + entry_size > buf.len() {
                break;
            }
            // SAFETY: bounds checked; entry copied out, its
            // string pointers reference buf which outlives use.
            let entry: ENUM_SERVICE_STATUS_PROCESSW =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const _) };
            out.push((
                pwstr_to_string(entry.lpServiceName),
                pwstr_to_string(entry.lpDisplayName),
                entry.ServiceStatusProcess.dwCurrentState,
            ));
        }
        if ok || resume == 0 {
            break;
        }
    }
    // SAFETY: SCM handle owned by us, closed exactly once.
    unsafe { CloseServiceHandle(scm) };
    out
}

fn stop_service(name: &str, deadline: Instant) -> Result<(), String> {
    // SAFETY: handles checked and closed on every path.
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return Err(format!("OpenSCManager failed (error {})", last_error()));
        }
        let wide_name = wide(name);
        let service = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS);
        if service.is_null() {
            let err = last_error();
            CloseServiceHandle(scm);
            return Err(format!("OpenService failed (error {err})"));
        }
        let mut status = SERVICE_STATUS::default();
        let ok = ControlService(service, SERVICE_CONTROL_STOP, &mut status) != 0;
        let err = last_error();
        if !ok && err != ERROR_SERVICE_NOT_ACTIVE {
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            return Err(format!("ControlService stop failed (error {err})"));
        }
        // Bounded wait for STOPPED.
        let wait_deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .unwrap_or(deadline)
            .min(deadline.max(Instant::now()));
        let mut stopped = err == ERROR_SERVICE_NOT_ACTIVE;
        while !stopped && Instant::now() < wait_deadline {
            let mut process_status = SERVICE_STATUS_PROCESS::default();
            let mut needed: u32 = 0;
            let queried = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                &mut process_status as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            ) != 0;
            if queried && process_status.dwCurrentState == SERVICE_STOPPED {
                stopped = true;
                break;
            }
            if queried && process_status.dwCurrentState != SERVICE_STOP_PENDING {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        if stopped {
            Ok(())
        } else {
            Err("service did not stop within the wait budget".to_string())
        }
    }
}

/// Disable foreign TUN/TAP/Wintun adapters still carrying
/// traffic (default route either family, global address, or
/// DNS override). Physical adapters and Cyber6's own adapters
/// are excluded by classification. Verified afterwards:
/// adapter gone/down or no longer carrying, by name.
fn disable_foreign_tunnel_adapters(lines: &mut Vec<String>) -> bool {
    let adapters = enumerate_adapters();
    let targets: Vec<(String, String, String, &'static str)> = adapters_to_disable(&adapters)
        .iter()
        .map(|a| {
            (
                a.name.clone(),
                a.description.clone(),
                a.guid.clone(),
                disable_reason(a).unwrap_or("carries traffic"),
            )
        })
        .collect();
    if targets.is_empty() {
        return false;
    }
    for (name, description, guid, reason) in &targets {
        match disable_adapter(guid) {
            Ok(()) => lines.push(format!(
                "other VPN: disabled tunnel adapter '{name}' ({description}) that {reason}"
            )),
            Err(e) => lines.push(format!(
                "other VPN: disabling tunnel adapter '{name}' ({description}) that                  {reason} failed: {e}; it may still carry traffic"
            )),
        }
    }
    // Verification wait: each disabled adapter must stop
    // qualifying (gone, down, or no longer carrying).
    let names: Vec<String> = targets.iter().map(|t| t.0.clone()).collect();
    let verified = wait_until(Duration::from_secs(5), Duration::from_millis(200), || {
        let now = enumerate_adapters();
        names.iter().all(|name| {
            now.iter()
                .find(|a| &a.name == name)
                .map(|a| disable_reason(a).is_none())
                .unwrap_or(true)
        })
    });
    if verified {
        lines.push(
            "other VPN: verified disabled tunnel adapter(s) no longer carry traffic".to_string(),
        );
    } else {
        let now = enumerate_adapters();
        for name in &names {
            if let Some(adapter) = now.iter().find(|a| &a.name == name) {
                if let Some(reason) = disable_reason(adapter) {
                    lines.push(format!(
                        "other VPN: WARNING tunnel adapter '{name}' still {reason}                          after disable + verification wait"
                    ));
                }
            }
        }
    }
    true
}

fn disable_adapter(guid: &str) -> Result<(), String> {
    let want = guid.trim_matches(['{', '}']).to_lowercase();
    // SAFETY: device info set checked; destroyed on every path.
    unsafe {
        let set = SetupDiGetClassDevsW(
            &GUID_DEVCLASS_NET,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT,
        );
        if set == -1 {
            return Err(format!(
                "SetupDiGetClassDevs failed (error {})",
                last_error()
            ));
        }
        let mut result = Err("adapter device not found in SetupAPI enumeration".to_string());
        let mut index: u32 = 0;
        loop {
            let mut data = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiEnumDeviceInfo(set, index, &mut data) == 0 {
                break;
            }
            index += 1;
            if device_netcfg_guid(set, &data).as_deref() != Some(want.as_str()) {
                continue;
            }
            result = disable_device(set, &data);
            break;
        }
        SetupDiDestroyDeviceInfoList(set);
        result
    }
}

/// `NetCfgInstanceId` from the device's driver registry key —
/// the same GUID `GetAdaptersAddresses` reports as AdapterName.
fn device_netcfg_guid(set: isize, data: &SP_DEVINFO_DATA) -> Option<String> {
    // SAFETY: set/data from live enumeration; key closed below.
    unsafe {
        let key = SetupDiOpenDevRegKey(set, data, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
        if key.is_null() || key == INVALID_HANDLE_VALUE {
            return None;
        }
        let value_name = wide("NetCfgInstanceId");
        let mut buf = vec![0u16; 128];
        let mut size = (buf.len() * 2) as u32;
        let mut value_type: u32 = 0;
        let code = RegQueryValueExW(
            key,
            value_name.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );
        RegCloseKey(key);
        if code != 0 {
            return None;
        }
        let units = (size as usize / 2).min(buf.len());
        let text = String::from_utf16_lossy(&buf[..units]);
        Some(text.trim_matches(['{', '}', '\0']).trim().to_lowercase())
    }
}

fn disable_device(set: isize, data: &SP_DEVINFO_DATA) -> Result<(), String> {
    // SAFETY: set/data from live enumeration; params sized.
    unsafe {
        for scope in [DICS_FLAG_GLOBAL, DICS_FLAG_CONFIGSPECIFIC] {
            let params = SP_PROPCHANGE_PARAMS {
                ClassInstallHeader: SP_CLASSINSTALL_HEADER {
                    cbSize: std::mem::size_of::<SP_CLASSINSTALL_HEADER>() as u32,
                    InstallFunction: DIF_PROPERTYCHANGE,
                },
                StateChange: DICS_DISABLE,
                Scope: scope,
                HwProfile: 0,
            };
            if SetupDiSetClassInstallParamsW(
                set,
                data,
                &params.ClassInstallHeader,
                std::mem::size_of::<SP_PROPCHANGE_PARAMS>() as u32,
            ) == 0
            {
                continue;
            }
            if SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set, data) != 0 {
                return Ok(());
            }
        }
        Err(format!(
            "SetupDiCallClassInstaller disable failed (error {})",
            last_error()
        ))
    }
}

// ---------------------------------------------------------------------
// Adapter / route enumeration + default-route verification
// ---------------------------------------------------------------------

struct AdapterRow {
    info: AdapterInfo,
    gateway_v4: Option<Ipv4Addr>,
    gateway_v6: Option<Ipv6Addr>,
}

fn sockaddr_ip(sockaddr: *mut windows_sys::Win32::Networking::WinSock::SOCKADDR) -> Option<IpAddr> {
    if sockaddr.is_null() {
        return None;
    }
    // SAFETY: sockaddr family discriminates the layout;
    // SOCKADDR_IN is family(2)+port(2)+addr(4), SOCKADDR_IN6 is
    // family(2)+port(2)+flowinfo(4)+addr(16)+scope(4).
    unsafe {
        match (*sockaddr).sa_family {
            AF_INET => {
                let bytes = std::slice::from_raw_parts(sockaddr as *const u8, 8);
                Some(IpAddr::V4(Ipv4Addr::new(
                    bytes[4], bytes[5], bytes[6], bytes[7],
                )))
            }
            AF_INET6 => {
                let bytes = std::slice::from_raw_parts(sockaddr as *const u8, 24);
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&bytes[8..24]);
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        }
    }
}

fn enumerate_adapter_rows() -> Vec<AdapterRow> {
    // Default-ish route ownership per interface index, keyed
    // SEPARATELY per family: IPv4 rows carry the IPv4 index,
    // IPv6 rows the IPv6 index, and the two numberings differ.
    // Keying both by the IPv4 index (v0.2.4) made IPv6 default
    // ownership invisible/misattributed — a foreign tunnel
    // kept carrying IPv6 while cleanup verified "default
    // route on physical adapter".
    let mut destinations_v4: HashMap<u32, Vec<(IpAddr, u8)>> = HashMap::new();
    let mut destinations_v6: HashMap<u32, Vec<(IpAddr, u8)>> = HashMap::new();
    for ipv4 in [true, false] {
        if let Ok(table) = forward_table(ipv4) {
            for (row, _) in table {
                let map = if ipv4 {
                    &mut destinations_v4
                } else {
                    &mut destinations_v6
                };
                map.entry(row.interface_index)
                    .or_default()
                    .push((row.destination, row.prefix_len));
            }
        }
    }

    let mut rows = Vec::new();
    let mut size: u32 = 15_000;
    for _ in 0..3 {
        let mut buf = vec![0u8; size as usize];
        let mut size_out = size;
        // SAFETY: buf is size bytes; API writes at most that
        // and reports the needed size on overflow (111).
        let code = unsafe {
            GetAdaptersAddresses(
                0, // AF_UNSPEC
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size_out,
            )
        };
        if code == 111 {
            size = size_out.max(size + 1);
            continue;
        }
        if code != 0 {
            return rows;
        }
        let mut current = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut guard = 0;
        while !current.is_null() && guard < 256 {
            guard += 1;
            // SAFETY: current walks the API-built list inside
            // buf, which outlives this loop.
            let adapter = unsafe { &*current };
            // SAFETY: union arm Anonymous holds Length/IfIndex.
            let interface_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let interface_index_v6 = adapter.Ipv6IfIndex;
            let name = pwstr_to_string(adapter.FriendlyName);
            let description = pwstr_to_string(adapter.Description);
            let guid = cstr_to_string(adapter.AdapterName)
                .trim_matches(['{', '}'])
                .to_lowercase();
            let has_default_route_v4 = destinations_v4
                .get(&interface_index)
                .map(|dests| default_route_families(dests).0)
                .unwrap_or(false);
            let has_default_route_v6 = destinations_v6
                .get(&interface_index_v6)
                .map(|dests| default_route_families(dests).1)
                .unwrap_or(false);
            // Global-unicast address assigned?
            let mut has_global_unicast = false;
            let mut unicast = adapter.FirstUnicastAddress;
            let mut unicast_guard = 0;
            while !unicast.is_null() && unicast_guard < 64 {
                unicast_guard += 1;
                // SAFETY: walks the unicast list inside buf.
                let entry = unsafe { &*unicast };
                if let Some(ip) = sockaddr_ip(entry.Address.lpSockaddr) {
                    if is_global_unicast(ip) {
                        has_global_unicast = true;
                    }
                }
                unicast = entry.Next;
            }
            // DNS servers configured (override signal on a
            // foreign tunnel adapter).
            let mut dns_servers = Vec::new();
            let mut dns = adapter.FirstDnsServerAddress;
            let mut dns_guard = 0;
            while !dns.is_null() && dns_guard < 16 {
                dns_guard += 1;
                // SAFETY: walks the DNS list inside buf.
                let entry = unsafe { &*dns };
                if let Some(ip) = sockaddr_ip(entry.Address.lpSockaddr) {
                    if !ip.is_unspecified() {
                        dns_servers.push(ip);
                    }
                }
                dns = entry.Next;
            }
            let (gateway_v4, gateway_v6) = first_gateways(adapter);
            rows.push(AdapterRow {
                gateway_v4,
                gateway_v6,
                info: AdapterInfo {
                    name,
                    description,
                    if_type: adapter.IfType,
                    up: adapter.OperStatus == IfOperStatusUp,
                    interface_index,
                    interface_index_v6,
                    guid,
                    has_default_route_v4,
                    has_default_route_v6,
                    has_global_unicast,
                    dns_servers,
                },
            });
            current = adapter.Next;
        }
        return rows;
    }
    rows
}

pub(crate) fn enumerate_adapters() -> Vec<AdapterInfo> {
    enumerate_adapter_rows()
        .into_iter()
        .map(|row| row.info)
        .collect()
}

fn first_gateways(adapter: &IP_ADAPTER_ADDRESSES_LH) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut v4 = None;
    let mut v6 = None;
    let mut current = adapter.FirstGatewayAddress;
    let mut guard = 0;
    while !current.is_null() && guard < 16 {
        guard += 1;
        // SAFETY: current walks the gateway list inside the
        // GetAdaptersAddresses buffer.
        let gateway = unsafe { &*current };
        match sockaddr_ip(gateway.Address.lpSockaddr) {
            Some(IpAddr::V4(ip)) if v4.is_none() && !ip.is_unspecified() => v4 = Some(ip),
            Some(IpAddr::V6(ip)) if v6.is_none() && !ip.is_unspecified() => v6 = Some(ip),
            _ => {}
        }
        current = gateway.Next;
    }
    (v4, v6)
}

/// Physical egress remembered before disconnecting other VPNs:
/// the best physical adapter + its gateways, and which
/// families had any default route at all (restore only what
/// existed — never invent an IPv6 default on a v4-only LAN).
struct PhysicalCandidate {
    name: String,
    guid: String,
    interface_index_v6: u32,
    gateway_v4: Option<Ipv4Addr>,
    gateway_v6: Option<Ipv6Addr>,
    had_default_v4: bool,
    had_default_v6: bool,
}

fn capture_physical_candidate() -> Option<PhysicalCandidate> {
    let rows = enumerate_adapter_rows();
    let had_default_v4 = rows
        .iter()
        .any(|r| r.info.up && r.info.has_default_route_v4);
    let had_default_v6 = rows
        .iter()
        .any(|r| r.info.up && r.info.has_default_route_v6);
    let mut physical: Vec<AdapterRow> = rows
        .into_iter()
        .filter(|row| {
            row.info.up
                && !is_own_adapter(&row.info.name)
                && !is_foreign_tunnel_adapter(&row.info)
                && (row.gateway_v4.is_some() || row.gateway_v6.is_some())
        })
        .collect();
    // Prefer the adapter that actually owns a default route
    // over e.g. a Hyper-V/VMware virtual Ethernet that merely
    // has a gateway configured.
    physical.sort_by_key(|row| !(row.info.has_default_route_v4 || row.info.has_default_route_v6));
    physical
        .into_iter()
        .map(|row| PhysicalCandidate {
            name: row.info.name,
            guid: row.info.guid,
            interface_index_v6: row.info.interface_index_v6,
            gateway_v4: row.gateway_v4,
            gateway_v6: row.gateway_v6,
            had_default_v4,
            had_default_v6,
        })
        .next()
}

fn verify_default_routes(
    physical_candidate: Option<PhysicalCandidate>,
    own_stale_cleaned: bool,
    acted: bool,
    lines: &mut Vec<String>,
) {
    // Verification wait (bounded) for the physical default
    // route(s) to reappear after a disconnect, instead of a
    // fixed settle sleep. No wait when nothing was touched or
    // while Cyber6 itself owns the defaults.
    if acted && own_stale_cleaned {
        let _ = wait_until(Duration::from_secs(4), Duration::from_millis(200), || {
            let adapters = enumerate_adapters();
            let physical_default = |v6: bool| {
                adapters.iter().any(|a| {
                    a.up && !is_own_adapter(&a.name)
                        && !is_foreign_tunnel_adapter(a)
                        && if v6 {
                            a.has_default_route_v6
                        } else {
                            a.has_default_route_v4
                        }
                })
            };
            // Done when every family that had a default before
            // has a physical one again (or no candidate info:
            // IPv4 physical default is the baseline).
            match &physical_candidate {
                Some(c) => {
                    (!c.had_default_v4 || physical_default(false))
                        && (!c.had_default_v6 || physical_default(true))
                }
                None => physical_default(false),
            }
        });
    }
    let adapters = enumerate_adapters();
    let owners_v4: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|a| a.up && a.has_default_route_v4)
        .collect();
    let owners_v6: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|a| a.up && a.has_default_route_v6)
        .collect();

    if !own_stale_cleaned {
        // Entry while Cyber6 is connected: Cyber6 owning the
        // defaults is expected; a foreign owner beside it (in
        // either family) is not.
        let mut foreign: Vec<&AdapterInfo> = Vec::new();
        for adapter in owners_v4.iter().chain(owners_v6.iter()) {
            if is_foreign_tunnel_adapter(adapter) && !foreign.iter().any(|a| a.name == adapter.name)
            {
                foreign.push(adapter);
            }
        }
        if foreign.is_empty() {
            lines.push(
                "other VPN: verified no foreign tunnel owns an IPv4/IPv6 default route \
                 (Cyber6 tunnel is up)"
                    .to_string(),
            );
        } else {
            for adapter in foreign {
                lines.push(format!(
                    "other VPN: WARNING adapter '{}' still owns a default route ({})",
                    adapter.name,
                    disable_reason(adapter).unwrap_or("default route")
                ));
            }
        }
        return;
    }

    for (family, owners) in [("IPv4", &owners_v4), ("IPv6", &owners_v6)] {
        for adapter in owners.iter().filter(|a| is_foreign_tunnel_adapter(a)) {
            lines.push(format!(
                "other VPN: WARNING adapter '{}' ({}) still owns the {family} default \
                 route; it could not be disconnected completely",
                adapter.name, adapter.description
            ));
        }
        if let Some(adapter) = owners
            .iter()
            .find(|a| !is_own_adapter(&a.name) && !is_foreign_tunnel_adapter(a))
        {
            lines.push(format!(
                "other VPN: verified {family} default route is on physical adapter '{}'",
                adapter.name
            ));
            continue;
        }
        if owners.iter().any(|a| is_foreign_tunnel_adapter(a)) {
            continue; // Warning above is the honest result.
        }
        // No default route in this family: restore via the
        // physical gateway captured before teardown, but only
        // if this family had a default before — rather than
        // stranding networking, and never inventing one.
        let Some(candidate) = &physical_candidate else {
            lines.push(format!(
                "other VPN: WARNING no {family} default route and no physical gateway \
                 was found; networking may be offline until a physical connection is up"
            ));
            continue;
        };
        let (had_default, gateway) = if family == "IPv4" {
            (
                candidate.had_default_v4,
                candidate.gateway_v4.map(IpAddr::V4),
            )
        } else {
            (
                candidate.had_default_v6,
                candidate.gateway_v6.map(IpAddr::V6),
            )
        };
        if !had_default {
            continue; // Family had no default before; nothing stranded.
        }
        let Some(gateway) = gateway else {
            lines.push(format!(
                "other VPN: WARNING no {family} default route remained and no physical \
                 {family} gateway was captured; networking may be offline in this family"
            ));
            continue;
        };
        let restored = iface_by_guid(&candidate.guid).and_then(|mut iface| {
            if family == "IPv6" {
                // Link-local gateway scope is the IPv6 index.
                iface.index = candidate.interface_index_v6;
            }
            let destination = if family == "IPv4" {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            let spec = RouteSpec::new(destination, 0, gateway, 35)
                .map_err(crate::manager::HelperError::Platform)?;
            create_route(&spec, iface, "physical default route restore")?;
            Ok(())
        });
        match restored {
            Ok(()) => lines.push(format!(
                "other VPN: no {family} default route remained after disconnect; \
                 restored default route via physical adapter '{}' gateway {gateway}",
                candidate.name
            )),
            Err(e) => lines.push(format!(
                "other VPN: WARNING no {family} default route remained and restoring \
                 it via '{}' gateway {gateway} failed: {e}; networking may be \
                 offline in this family until the physical connection renews",
                candidate.name
            )),
        }
    }
}

// ---------------------------------------------------------------------
// String helpers
// ---------------------------------------------------------------------

fn wide_array_to_string(units: &[u16]) -> String {
    let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn pwstr_to_string(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    for i in 0..1024 {
        // SAFETY: NUL-terminated string from a Win32 API;
        // capped defensively.
        let unit = unsafe { *ptr.add(i) };
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16_lossy(&units)
}

fn cstr_to_string(ptr: *mut u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut bytes = Vec::new();
    for i in 0..512 {
        // SAFETY: NUL-terminated string from a Win32 API;
        // capped defensively.
        let byte = unsafe { *ptr.add(i) };
        if byte == 0 {
            break;
        }
        bytes.push(byte);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
