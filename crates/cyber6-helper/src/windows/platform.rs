//! Windows [`PlatformOps`] implementation.
//!
//! Mechanism choices (runtime unproven until tested on Windows):
//! - Routes/DNS: IP Helper API only — `GetIpForwardTable2` for
//!   gateway/table reads, `CreateIpForwardEntry2` /
//!   `DeleteIpForwardEntry2` / `SetIpForwardEntry2` for route
//!   mutation, `ConvertInterface*` for alias/LUID/index/GUID
//!   resolution, `SetInterfaceDnsSettings` for DNS. No external
//!   console tool is spawned anywhere in the connect/teardown
//!   path. The previous shell-out design burned a whole 10 s
//!   stage timeout inside a single hung tool invocation (and
//!   needed one process spawn per Iran exclusion route); an
//!   in-process API call cannot hang that way, and every
//!   already-exists / not-found outcome is classified as the
//!   desired end state (see [`crate::route_plan`]).
//! - Timeouts: a single synchronous IP Helper call cannot be
//!   interrupted, so `timeout` bounds the loops around calls
//!   (adapter wait, Iran install/remove, table-scan deletes are
//!   finite) rather than each call. That is strictly more
//!   bounded than the old per-tool timeouts, which multiplied
//!   across hundreds of spawns.
//! - Helper owns routes/DNS; core configs must NOT enable sing-box
//!   `auto_route`. Split-default 0.0.0.0/1 + 128.0.0.0/1 on-link
//!   routes into the `Cyber6` adapter avoid replacing the physical
//!   default route (which the exclusion pin relies on). Routes
//!   are active-store only (`Publish`/`Immortal` false), never
//!   persistent across reboot.
//! - IPv4 only for route pinning/split-default; an IPv6-only
//!   server fails honestly. IPv6 DNS is set best-effort.
//! - Core config is written to `<exe dir>\runtime\core-config.json`
//!   (helper-owned fixed path, deleted on stop). It is secret-bearing:
//!   TODO at packaging: restrict the runtime dir ACL to SYSTEM +
//!   Administrators (install dir under Program Files normally already
//!   is) and verify on device.
//! - Proxy mode: core runs with local SOCKS/HTTP. On the app's
//!   `SetSystemProxy` command the helper saves the requesting
//!   user's previous WinINET values (crash-safe state file in
//!   `runtime/`) and applies `127.0.0.1:<http_port>` in that user's
//!   `HKEY_USERS\<SID>` hive — never SYSTEM's HKCU (see
//!   [`super::system_proxy`]). Restored on stop/drop/startup.
//! - Xray family (TUN mode): hev-socks5-tunnel companion creates the
//!   `Cyber6` Wintun adapter and feeds the Xray SOCKS inbound
//!   127.0.0.1:10808 (same shape as Android). sing-box creates the
//!   adapter itself (config must use interface_name `Cyber6`,
//!   auto_route off — helper owns routes). MASQUE: usque
//!   `nativetun` (adapter name `usque`, wintun.dll beside the exe);
//!   usque proxy mode is not wired yet and fails honestly.
//! - MASQUE Iran mode: exact exclusion routes from
//!   `cyber6_core::iran_data::iran_exclusions_exact` (full
//!   Iranian set via the physical gateway/interface, v6 via
//!   the physical IPv6 default when one exists), installed after
//!   the split-default routes and removed in teardown. Domain
//!   bypass has no usque expression (see `generate_usque` docs).
//! - Core self-exclusion: in TUN mode the Xray/sing-box config
//!   is rewritten at spawn (`crate::core_bind`) to bind the
//!   core's own outbounds to the physical interface — the
//!   Windows equivalent of Android excluding its own package
//!   from the VPN. Without it, direct/Iran dials and the Iran
//!   DNS exchange re-enter the TUN by destination route and
//!   loop. System DNS on the Xray/sing-box adapter is the
//!   virtual `172.19.0.2` (captured by the core's split DNS;
//!   no encrypted-DNS auto-upgrade), on the MASQUE adapter a
//!   real resolver reached through the tunnel.
//! - Per-process policy: WFP app-id filters via
//!   [`super::process_filter`] (Xray/MASQUE only; sing-box
//!   carries `process_name` in-config).

use super::wide;
use super::{killswitch, process_filter, system_proxy};
use crate::manager::{
    HelperError, HelperResult, PlatformOps, Stage, TUNNEL_ADAPTER_NAME, TUNNEL_DNS_V4,
    TUNNEL_DNS_V6, VIRTUAL_DNS_V4, VIRTUAL_DNS_V6,
};
use crate::protocol::Counters;
use crate::route_plan::{
    classify_create, classify_delete, dns_nameserver_value, exclusion_spec, exclusion_specs,
    select_default_route, split_default_specs, split_default_specs_v6, ForwardRow, RouteOutcome,
    RouteSpec,
};
use cyber6_core::models::Engine;
use cyber6_core::supervisor::{CoreKind, CoreSpec, Supervisor};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToGuid,
    ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
    GetIfEntry2, GetIpForwardTable2, InitializeIpForwardEntry, SetInterfaceDnsSettings,
    SetIpForwardEntry2, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER, IP_ADDRESS_PREFIX, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    NlroManual, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT,
    SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
};

/// A resolved interface: LUID (route-entry identity) + index
/// (table matching, link-local scope).
#[derive(Clone, Copy)]
pub(crate) struct Iface {
    pub(crate) luid: NET_LUID_LH,
    pub(crate) index: u32,
}

/// Physical default route remembered from `physical_gateway` so
/// the pin / Iran installs use the exact interface that owns
/// that gateway (the manager trait passes only the gateway IP).
#[derive(Clone, Copy)]
struct PhysicalRoute {
    gateway: Ipv4Addr,
    iface: Iface,
}

pub struct WindowsPlatform {
    supervisor: Supervisor,
    /// tun2socks companion (Xray TUN mode only).
    companion: Supervisor,
    config_path: Option<PathBuf>,
    companion_config_path: Option<PathBuf>,
    /// Adapter the active engine creates (`Cyber6`, or `usque`).
    adapter_name: &'static str,
    /// Engine of the active/last spawn (DNS choice at
    /// `apply_dns`: virtual for core-captured DNS, real for
    /// MASQUE).
    engine: Option<Engine>,
    /// Requesting client's user SID (pipe impersonation), for
    /// system-proxy writes into that user's hive.
    client_sid: Option<String>,
    physical: Option<PhysicalRoute>,
}

impl Default for WindowsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsPlatform {
    pub fn new() -> Self {
        WindowsPlatform {
            supervisor: Supervisor::new(),
            companion: Supervisor::new(),
            config_path: None,
            companion_config_path: None,
            adapter_name: TUNNEL_ADAPTER_NAME,
            engine: None,
            client_sid: None,
            physical: None,
        }
    }

    fn exe_dir() -> HelperResult<PathBuf> {
        let exe = std::env::current_exe()
            .map_err(|e| HelperError::Platform(format!("cannot locate helper exe: {e}")))?;
        exe.parent()
            .map(|p| p.to_path_buf())
            .ok_or_else(|| HelperError::Platform("helper exe has no parent directory".into()))
    }

    /// Fixed Cyber6 binary paths permitted by the kill switch
    /// (UI + helper in the install dir, cores in `binaries/`).
    fn kill_switch_app_paths() -> HelperResult<Vec<PathBuf>> {
        let dir = Self::exe_dir()?;
        let mut paths: Vec<PathBuf> = crate::killswitch_policy::APP_BINARY_NAMES
            .iter()
            .map(|name| dir.join(name))
            .collect();
        paths.extend(
            crate::killswitch_policy::CORE_BINARY_NAMES
                .iter()
                .map(|name| dir.join("binaries").join(name)),
        );
        Ok(paths)
    }

    /// Crash-safe saved system-proxy state (helper-owned runtime
    /// dir; contains only the previous proxy values + user SID).
    fn proxy_state_path() -> HelperResult<PathBuf> {
        let runtime_dir = Self::exe_dir()?.join("runtime");
        std::fs::create_dir_all(&runtime_dir)
            .map_err(|e| HelperError::Platform(format!("cannot create runtime dir: {e}")))?;
        Ok(runtime_dir.join("system-proxy-saved.json"))
    }

    fn core_path(kind: CoreKind) -> HelperResult<PathBuf> {
        // Fixed location; Supervisor reports CoreMissing honestly if
        // packaging did not place the pinned binary there.
        Ok(Self::exe_dir()?.join("binaries").join(kind.exe_name()))
    }

    fn tunnel_iface(&self) -> HelperResult<Iface> {
        adapter_iface(self.adapter_name)
    }

    /// Interface owning the physical default route via `gateway`:
    /// the cached route when it matches, else a fresh table scan
    /// for a default row with that next hop.
    fn physical_iface(&mut self, gateway: Ipv4Addr) -> HelperResult<Iface> {
        if let Some(physical) = self.physical {
            if physical.gateway == gateway {
                return Ok(physical.iface);
            }
        }
        let table = forward_table(true)?;
        let summaries: Vec<ForwardRow> = table.iter().map(|(row, _)| *row).collect();
        let candidates: Vec<ForwardRow> = summaries
            .into_iter()
            .filter(|row| row.next_hop == IpAddr::V4(gateway))
            .collect();
        let picked = select_default_route(&candidates, true, None).ok_or_else(|| {
            HelperError::Platform(format!(
                "no physical default route via gateway {gateway} (interface gone?)"
            ))
        })?;
        let iface = table
            .iter()
            .find(|(row, _)| *row == picked)
            .map(|(_, raw)| Iface {
                luid: raw.InterfaceLuid,
                index: raw.InterfaceIndex,
            })
            .expect("picked row came from this table");
        self.physical = Some(PhysicalRoute { gateway, iface });
        Ok(iface)
    }
}

/// Resolve an adapter alias (friendly name, e.g. `Cyber6`) to
/// LUID + index. Any failure means "not there (yet)".
pub(crate) fn adapter_iface(name: &str) -> HelperResult<Iface> {
    let alias = wide(name);
    // SAFETY: alias is NUL-terminated UTF-16; luid/index are valid
    // out-pointers; both APIs write only through them.
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        let status = ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid);
        if status != 0 {
            return Err(HelperError::Platform(format!(
                "adapter {name} not found (Win32 error {status})"
            )));
        }
        let mut index: u32 = 0;
        let status = ConvertInterfaceLuidToIndex(&luid, &mut index);
        if status != 0 {
            return Err(HelperError::Platform(format!(
                "adapter {name} has no interface index (Win32 error {status})"
            )));
        }
        Ok(Iface { luid, index })
    }
}

/// Resolve an adapter GUID (as `GetAdaptersAddresses`
/// reports it, braces optional) to LUID + index. Used for
/// default-route restore, where the family-specific interface
/// index alone is ambiguous.
pub(crate) fn iface_by_guid(guid_text: &str) -> HelperResult<Iface> {
    let text = guid_text.trim().trim_matches(['{', '}']);
    let parts: Vec<&str> = text.split('-').collect();
    let parse = |part: &str| u64::from_str_radix(part, 16).ok();
    let guid = (|| -> Option<GUID> {
        if parts.len() != 5 {
            return None;
        }
        let d1 = parse(parts[0])? as u32;
        let d2 = parse(parts[1])? as u16;
        let d3 = parse(parts[2])? as u16;
        let d4a = parse(parts[3])?;
        let d4b = parse(parts[4])?;
        Some(GUID {
            data1: d1,
            data2: d2,
            data3: d3,
            data4: [
                (d4a >> 8) as u8,
                d4a as u8,
                (d4b >> 40) as u8,
                (d4b >> 32) as u8,
                (d4b >> 24) as u8,
                (d4b >> 16) as u8,
                (d4b >> 8) as u8,
                d4b as u8,
            ],
        })
    })()
    .ok_or_else(|| HelperError::Platform(format!("unparsable adapter GUID {guid_text}")))?;
    // SAFETY: guid is a live value; luid/index are valid
    // out-pointers.
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        let status = ConvertInterfaceGuidToLuid(&guid, &mut luid);
        if status != 0 {
            return Err(HelperError::Platform(format!(
                "adapter GUID {guid_text} not found (Win32 error {status})"
            )));
        }
        let mut index: u32 = 0;
        let status = ConvertInterfaceLuidToIndex(&luid, &mut index);
        if status != 0 {
            return Err(HelperError::Platform(format!(
                "adapter GUID {guid_text} has no interface index (Win32 error {status})"
            )));
        }
        Ok(Iface { luid, index })
    }
}

fn iface_guid(iface: Iface) -> HelperResult<GUID> {
    // SAFETY: guid is a valid out-pointer; luid is a live value.
    unsafe {
        let mut guid: GUID = std::mem::zeroed();
        let status = ConvertInterfaceLuidToGuid(&iface.luid, &mut guid);
        if status != 0 {
            return Err(HelperError::Platform(format!(
                "cannot resolve interface GUID (Win32 error {status})"
            )));
        }
        Ok(guid)
    }
}

/// `SOCKADDR_INET` for `ip`. `scope_index` is applied only to a
/// link-local IPv6 next hop, where the scope (interface) is part
/// of the address's meaning.
fn sockaddr_inet(ip: IpAddr, scope_index: u32) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(v4) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        // Memory bytes must be the octets in order.
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(v6) => {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            SOCKADDR_INET {
                Ipv6: SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: v6.octets() },
                    },
                    Anonymous: SOCKADDR_IN6_0 {
                        sin6_scope_id: if link_local { scope_index } else { 0 },
                    },
                },
            }
        }
    }
}

fn ip_of_sockaddr(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: SOCKADDR_INET is a C union discriminated by
    // si_family; we read only the arm the family names.
    unsafe {
        match addr.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(std::net::Ipv6Addr::from(
                addr.Ipv6.sin6_addr.u.Byte,
            ))),
            _ => None,
        }
    }
}

/// Build the `MIB_IPFORWARD_ROW2` for `spec` on `iface`, starting
/// from `InitializeIpForwardEntry` defaults (infinite lifetimes)
/// and pinning every field we depend on: active-store only
/// (Publish/Immortal false), manual origin, netmgmt protocol.
fn make_row(spec: &RouteSpec, iface: Iface) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: row is a plain C struct; InitializeIpForwardEntry
    // writes its documented defaults through the pointer.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = iface.luid;
    row.InterfaceIndex = iface.index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr_inet(spec.destination, 0),
        PrefixLength: spec.prefix_len,
    };
    row.NextHop = sockaddr_inet(spec.next_hop, iface.index);
    row.Metric = spec.metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row.Loopback = false;
    row.AutoconfigureAddress = false;
    row.Publish = false;
    row.Immortal = false;
    row
}

/// Whole forward table for one family as (summary, raw row)
/// pairs. Raw rows are copies, so deletes can pass the exact
/// entry the OS reported.
pub(crate) fn forward_table(ipv4: bool) -> HelperResult<Vec<(ForwardRow, MIB_IPFORWARD_ROW2)>> {
    let family = if ipv4 { AF_INET } else { AF_INET6 };
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: table is a valid out-pointer; on success the API
    // allocates the table and we free it with FreeMibTable below
    // after copying every row out.
    let status = unsafe { GetIpForwardTable2(family, &mut table) };
    if status != 0 || table.is_null() {
        return Err(HelperError::Platform(format!(
            "GetIpForwardTable2 failed (Win32 error {status})"
        )));
    }
    // SAFETY: table points to NumEntries contiguous rows starting
    // at Table[0] per the MIB_IPFORWARD_TABLE2 layout.
    let rows: Vec<MIB_IPFORWARD_ROW2> = unsafe {
        let count = (*table).NumEntries as usize;
        let first = (*table).Table.as_ptr();
        std::slice::from_raw_parts(first, count).to_vec()
    };
    // SAFETY: allocated by GetIpForwardTable2, freed exactly once.
    unsafe { FreeMibTable(table as *const core::ffi::c_void) };
    Ok(rows
        .into_iter()
        .filter_map(|raw| {
            let destination = ip_of_sockaddr(&raw.DestinationPrefix.Prefix)?;
            let next_hop = ip_of_sockaddr(&raw.NextHop)?;
            Some((
                ForwardRow {
                    destination,
                    prefix_len: raw.DestinationPrefix.PrefixLength,
                    next_hop,
                    metric: raw.Metric,
                    interface_index: raw.InterfaceIndex,
                },
                raw,
            ))
        })
        .collect())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Created {
    /// This call installed the route (rollback owes a delete).
    New,
    /// Route was already present (rollback must not delete a
    /// route we did not create).
    AlreadyPresent,
}

/// Idempotent create: already-exists converges the existing
/// entry to our metric/fields via `SetIpForwardEntry2` and is
/// success, not an error.
pub(crate) fn create_route(spec: &RouteSpec, iface: Iface, what: &str) -> HelperResult<Created> {
    let row = make_row(spec, iface);
    // SAFETY: row is fully initialized; the API reads it only.
    let code = unsafe { CreateIpForwardEntry2(&row) };
    match classify_create(code) {
        RouteOutcome::Applied => Ok(Created::New),
        RouteOutcome::AlreadyInDesiredState => {
            // SAFETY: same initialized row.
            let set_code = unsafe { SetIpForwardEntry2(&row) };
            match classify_create(set_code) {
                RouteOutcome::Applied | RouteOutcome::AlreadyInDesiredState => {
                    Ok(Created::AlreadyPresent)
                }
                RouteOutcome::Failed(c) => Err(HelperError::Platform(format!(
                    "{what}: route {}/{} via {} already exists but \
                     SetIpForwardEntry2 failed (Win32 error {c})",
                    spec.destination, spec.prefix_len, spec.next_hop
                ))),
            }
        }
        RouteOutcome::Failed(c) => Err(HelperError::Platform(format!(
            "{what}: CreateIpForwardEntry2 {}/{} via {} failed (Win32 error {c})",
            spec.destination, spec.prefix_len, spec.next_hop
        ))),
    }
}

/// Idempotent delete of one exact table row / constructed row:
/// not-found is the desired end state.
fn delete_row(row: &MIB_IPFORWARD_ROW2, what: &str) -> HelperResult<()> {
    // SAFETY: row is fully initialized; the API reads it only.
    let code = unsafe { DeleteIpForwardEntry2(row) };
    match classify_delete(code) {
        RouteOutcome::Applied | RouteOutcome::AlreadyInDesiredState => Ok(()),
        RouteOutcome::Failed(c) => Err(HelperError::Platform(format!(
            "{what}: DeleteIpForwardEntry2 failed (Win32 error {c})"
        ))),
    }
}

fn delete_spec(spec: &RouteSpec, iface: Iface, what: &str) -> HelperResult<()> {
    delete_row(&make_row(spec, iface), what)
}

/// Delete every table row matching `pred`, attempting all of
/// them (teardown must run to the end) and returning the first
/// failure only after the scan. Absent rows are success.
/// Bounded by the table size and `deadline`.
pub(crate) fn delete_matching(
    ipv4: bool,
    deadline: Instant,
    what: &str,
    pred: impl Fn(&ForwardRow) -> bool,
) -> HelperResult<usize> {
    let table = forward_table(ipv4)?;
    let mut deleted = 0usize;
    let mut first_err: Option<HelperError> = None;
    for (summary, raw) in &table {
        if !pred(summary) {
            continue;
        }
        if Instant::now() >= deadline {
            first_err.get_or_insert_with(|| {
                HelperError::Platform(format!("{what}: cleanup deadline exceeded"))
            });
            break;
        }
        match delete_row(raw, what) {
            Ok(()) => deleted += 1,
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(deleted),
    }
}

/// Like [`delete_matching`] but the predicate also sees the raw
/// row (protocol/metric signature of routes Cyber6 installed).
pub(crate) fn delete_matching_raw(
    ipv4: bool,
    deadline: Instant,
    what: &str,
    pred: impl Fn(&ForwardRow, &MIB_IPFORWARD_ROW2) -> bool,
) -> HelperResult<usize> {
    let table = forward_table(ipv4)?;
    let mut deleted = 0usize;
    let mut first_err: Option<HelperError> = None;
    for (summary, raw) in &table {
        if !pred(summary, raw) {
            continue;
        }
        if Instant::now() >= deadline {
            first_err.get_or_insert_with(|| {
                HelperError::Platform(format!("{what}: cleanup deadline exceeded"))
            });
            break;
        }
        match delete_row(raw, what) {
            Ok(()) => deleted += 1,
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(deleted),
    }
}

/// Flush the Windows DNS client resolver cache (the same
/// cache `ipconfig /flushdns` clears). Best-effort: the
/// export is undocumented but long-stable in dnsapi.dll;
/// failure only means cached answers live out their TTL.
#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

pub(crate) fn flush_dns_cache() {
    // SAFETY: no arguments, no pointers; the call only asks
    // the DNS client service to drop its cache.
    unsafe {
        let _ = DnsFlushResolverCache();
    }
}

/// Set (or, with an empty list, clear back to DHCP) the static
/// DNS servers of one stack on `iface`.
pub(crate) fn set_dns(iface: Iface, servers: &[&str], ipv6: bool) -> HelperResult<()> {
    let value = dns_nameserver_value(servers, ipv6).map_err(HelperError::Platform)?;
    let mut wide_value = wide(&value);
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER)
            | if ipv6 { u64::from(DNS_SETTING_IPV6) } else { 0 },
        NameServer: wide_value.as_mut_ptr(),
        ..Default::default()
    };
    let guid = iface_guid(iface)?;
    // SAFETY: settings is fully initialized for Version1 and
    // NameServer points into wide_value, which outlives the call.
    let code = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if code != 0 {
        return Err(HelperError::Platform(format!(
            "SetInterfaceDnsSettings ({}) failed (Win32 error {code})",
            if ipv6 { "IPv6" } else { "IPv4" }
        )));
    }
    Ok(())
}

impl PlatformOps for WindowsPlatform {
    fn physical_gateway(&mut self, _timeout: Duration) -> HelperResult<IpAddr> {
        let table = forward_table(true)?;
        // Never mistake a tunnel adapter's default (Cyber6's
        // own stale one, or a foreign VPN that could not be
        // disconnected) for the physical egress: pinning the
        // server route into another tunnel would loop.
        let tunnel_indexes: std::collections::HashSet<u32> = super::cleanup::enumerate_adapters()
            .iter()
            .filter(|a| {
                crate::cleanup::is_own_adapter(&a.name)
                    || crate::cleanup::is_foreign_tunnel_adapter(a)
            })
            .map(|a| a.interface_index)
            .collect();
        let summaries: Vec<ForwardRow> = table
            .iter()
            .map(|(row, _)| *row)
            .filter(|row| !tunnel_indexes.contains(&row.interface_index))
            .collect();
        let picked = select_default_route(&summaries, true, None)
            .ok_or_else(|| HelperError::Platform("no usable IPv4 default gateway found".into()))?;
        let IpAddr::V4(gateway) = picked.next_hop else {
            return Err(HelperError::Platform(
                "IPv4 default route has a non-IPv4 gateway".into(),
            ));
        };
        let iface = table
            .iter()
            .find(|(row, _)| *row == picked)
            .map(|(_, raw)| Iface {
                luid: raw.InterfaceLuid,
                index: raw.InterfaceIndex,
            })
            .expect("picked row came from this table");
        self.physical = Some(PhysicalRoute { gateway, iface });
        Ok(IpAddr::V4(gateway))
    }

    fn pin_exclusion_route(
        &mut self,
        server_ip: IpAddr,
        gateway: IpAddr,
        timeout: Duration,
    ) -> HelperResult<()> {
        let (IpAddr::V4(server), IpAddr::V4(gw)) = (server_ip, gateway) else {
            return Err(HelperError::Unsupported(
                "exclusion-route pinning is IPv4-only".into(),
            ));
        };
        let iface = self.physical_iface(gw)?;
        // Clear a stale pin (any interface/gateway) from a
        // previous crashed session first, so exactly one /32 for
        // the server exists afterwards. Best-effort: a leftover
        // via another physical gateway still prevents the loop,
        // and create below is idempotent either way.
        if let Err(e) = delete_matching(
            true,
            Instant::now() + timeout,
            "stale exclusion route",
            |row| row.destination == IpAddr::V4(server) && row.prefix_len == 32,
        ) {
            eprintln!("Cyber6Helper: stale exclusion-route cleanup: {e}");
        }
        create_route(&exclusion_spec(server, gw), iface, "exclusion route pin")?;
        Ok(())
    }

    fn remove_exclusion_route(&mut self, server_ip: IpAddr, timeout: Duration) -> HelperResult<()> {
        let IpAddr::V4(server) = server_ip else {
            return Ok(());
        };
        // Delete by table scan: the exact interface/gateway the
        // pin used need not be reconstructed, an absent route is
        // success, and a stale pin from a crashed session is
        // cleaned too.
        delete_matching(
            true,
            Instant::now() + timeout,
            "exclusion route removal",
            |row| row.destination == IpAddr::V4(server) && row.prefix_len == 32,
        )?;
        Ok(())
    }

    fn spawn_core(
        &mut self,
        engine: Engine,
        config_json: &str,
        proxy_mode: bool,
        socks_port: u16,
    ) -> HelperResult<()> {
        let kind = match engine {
            Engine::Xray => CoreKind::Xray,
            Engine::SingBox => CoreKind::SingBox,
            Engine::Usque => CoreKind::Usque,
        };
        if engine == Engine::Usque && proxy_mode {
            return Err(HelperError::Unsupported(
                "MASQUE proxy mode is not wired yet (usque socks flags unpinned); use TUN mode"
                    .into(),
            ));
        }
        self.adapter_name = if engine == Engine::Usque {
            "usque"
        } else {
            TUNNEL_ADAPTER_NAME
        };
        self.engine = Some(engine);
        // TUN mode: bind the core's own outbounds to the
        // physical interface (see `crate::core_bind` — without
        // it, direct/Iran dials and the Iran DNS exchange loop
        // back into the TUN by destination route). The manager
        // resolved the physical gateway before spawn, so the
        // interface is cached; its alias comes from adapter
        // enumeration by IPv4 interface index. Failing here is
        // honest: an unbound core would connect and then
        // silently blackhole every direct destination.
        let bound_config;
        let config_json = if !proxy_mode && engine != Engine::Usque {
            let physical = self.physical.ok_or_else(|| {
                HelperError::Platform(
                    "physical interface unknown at core spawn; cannot bind core outbounds".into(),
                )
            })?;
            let alias = super::cleanup::enumerate_adapters()
                .into_iter()
                .find(|a| a.interface_index == physical.iface.index)
                .map(|a| a.name)
                .filter(|name| !name.trim().is_empty())
                .ok_or_else(|| {
                    HelperError::Platform(format!(
                        "physical interface (index {}) has no adapter alias; \
                         cannot bind core outbounds",
                        physical.iface.index
                    ))
                })?;
            bound_config = crate::core_bind::bind_core_to_interface(engine, config_json, &alias)
                .map_err(HelperError::Platform)?;
            &bound_config
        } else {
            config_json
        };
        let runtime_dir = Self::exe_dir()?.join("runtime");
        std::fs::create_dir_all(&runtime_dir)
            .map_err(|e| HelperError::Platform(format!("cannot create runtime dir: {e}")))?;
        let config_path = runtime_dir.join("core-config.json");
        // Secret-bearing file; content is never logged.
        std::fs::write(&config_path, config_json)
            .map_err(|e| HelperError::Platform(format!("cannot write core config: {e}")))?;
        let config_arg = config_path.to_string_lossy().into_owned();
        let args = match engine {
            // Fixed argv per engine; nothing client-supplied.
            Engine::Xray | Engine::SingBox => {
                vec!["run".to_string(), "-c".to_string(), config_arg]
            }
            // usque: global -c config, then nativetun with the
            // connect port / SNI / transport as CLI flags —
            // usque ignores those config fields, so a bare
            // `nativetun` always dialled H3/443/default-SNI and
            // a scanned alternate-port endpoint never
            // established (see `usque_nativetun_args`).
            Engine::Usque => {
                let mut args = vec!["-c".to_string(), config_arg];
                args.extend(cyber6_core::generate::usque_nativetun_args(config_json));
                args
            }
        };
        let spec = CoreSpec::new(kind, Self::core_path(kind)?, args);
        if let Err(e) = self.supervisor.start(spec) {
            let _ = std::fs::remove_file(&config_path);
            return Err(HelperError::Platform(e.to_string()));
        }
        self.config_path = Some(config_path);

        // Xray TUN mode needs the tun2socks front-end: hev creates
        // the Cyber6 adapter and forwards to Xray SOCKS 10808.
        if engine == Engine::Xray && !proxy_mode {
            let hev_path = runtime_dir.join("hev-config.yaml");
            let hev_yaml = format!(
                "tunnel:\n  name: {TUNNEL_ADAPTER_NAME}\n  mtu: 8500\n  ipv4: 198.18.0.1\n  ipv6: 'fc00::1'\nsocks5:\n  port: {socks_port}\n  address: 127.0.0.1\n  udp: 'udp'\n"
            );
            let spawn_hev = (|| -> HelperResult<()> {
                std::fs::write(&hev_path, hev_yaml)
                    .map_err(|e| HelperError::Platform(format!("cannot write hev config: {e}")))?;
                let spec = CoreSpec::new(
                    CoreKind::Tun2Socks,
                    Self::core_path(CoreKind::Tun2Socks)?,
                    vec![hev_path.to_string_lossy().into_owned()],
                );
                self.companion
                    .start(spec)
                    .map_err(|e| HelperError::Platform(e.to_string()))
            })();
            match spawn_hev {
                Ok(()) => self.companion_config_path = Some(hev_path),
                Err(e) => {
                    // Roll back the core we just started.
                    let _ = self.stop_core(Duration::from_secs(5));
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn stop_core(&mut self, _timeout: Duration) -> HelperResult<()> {
        // Companion first (adapter down), then the core.
        // Supervisors enforce their own stop timeout (5 s default).
        let companion_result = self
            .companion
            .stop()
            .map_err(|e| HelperError::Platform(e.to_string()));
        let result = self
            .supervisor
            .stop()
            .map_err(|e| HelperError::Platform(e.to_string()));
        if let Some(path) = self.config_path.take() {
            let _ = std::fs::remove_file(path);
        }
        if let Some(path) = self.companion_config_path.take() {
            let _ = std::fs::remove_file(path);
        }
        companion_result.and(result)
    }

    fn core_running(&mut self) -> bool {
        // Companion death is also a tunnel drop when it was spawned.
        self.supervisor.is_running()
            && (self.companion_config_path.is_none() || self.companion.is_running())
    }

    fn wait_adapter(&mut self, timeout: Duration) -> HelperResult<()> {
        let deadline = Instant::now() + timeout;
        loop {
            // A stale adapter from a previous run can satisfy
            // the existence check while the new core already
            // died (bind/adapter-name conflict). Never report
            // the adapter ready for a dead core.
            if !self.core_running() {
                return Err(HelperError::Platform(
                    "core exited while waiting for tunnel adapter".into(),
                ));
            }
            if let Ok(iface) = self.tunnel_iface() {
                // Alias registered AND the interface row readable:
                // routes/DNS applied next must find a real stack.
                // SAFETY: MIB_IF_ROW2 is a plain C struct; zeroed
                // plus InterfaceLuid is its documented input.
                let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
                row.InterfaceLuid = iface.luid;
                // SAFETY: row is a valid in/out pointer.
                if unsafe { GetIfEntry2(&mut row) } == 0 {
                    return Ok(());
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(HelperError::Timeout {
                    stage: Stage::WaitingAdapter,
                });
            }
            std::thread::sleep(remaining.min(Duration::from_millis(250)));
        }
    }

    fn apply_routes(&mut self, timeout: Duration) -> HelperResult<Vec<String>> {
        let iface = self.tunnel_iface()?;
        let deadline = Instant::now() + timeout;
        let mut created: Vec<RouteSpec> = Vec::new();
        // IPv4 pair must succeed (the tunnel's primary path).
        for spec in split_default_specs() {
            if Instant::now() >= deadline {
                rollback_routes(&created, iface, "split-default rollback");
                return Err(HelperError::Platform(
                    "split-default route install deadline exceeded".into(),
                ));
            }
            match create_route(&spec, iface, "split-default route") {
                Ok(Created::New) => created.push(spec),
                Ok(Created::AlreadyPresent) => {}
                Err(e) => {
                    // Roll back only what this call created.
                    rollback_routes(&created, iface, "split-default rollback");
                    return Err(e);
                }
            }
        }
        // IPv6 pair best-effort, outcome always noted for the
        // LOG: without it IPv6 egress bypasses the tunnel via
        // the physical/foreign ::/0 (v0.2.4 FR IPv6 exit), but
        // an adapter without an IPv6 stack must not fail an
        // otherwise working IPv4 connect. Verify by table scan
        // that the pair is actually present afterwards.
        let mut notes = Vec::new();
        let mut v6_error: Option<String> = None;
        // Route rows identify the interface by LUID + index;
        // the IPv6 stack numbers this adapter separately, so
        // present its IPv6 index for the IPv6 pair.
        let iface_v6 = Iface {
            luid: iface.luid,
            index: super::cleanup::enumerate_adapters()
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(self.adapter_name))
                .map(|a| a.interface_index_v6)
                .unwrap_or(iface.index),
        };
        for spec in split_default_specs_v6() {
            if let Err(e) = create_route(&spec, iface_v6, "IPv6 split-default route") {
                v6_error = Some(e.to_string());
                break;
            }
        }
        let v6_present = forward_table(false)
            .map(|table| {
                let dests: Vec<(IpAddr, u8)> = table
                    .iter()
                    .filter(|(_, raw)| {
                        // SAFETY: NET_LUID_LH union read of the
                        // Value arm, as in killswitch.rs.
                        unsafe { raw.InterfaceLuid.Value == iface.luid.Value }
                    })
                    .map(|(row, _)| (row.destination, row.prefix_len))
                    .collect();
                crate::cleanup::default_route_families(&dests).1
            })
            .unwrap_or(false);
        if v6_present {
            notes.push(
                "routes: IPv6 split-default (::/1 + 8000::/1) installed into tunnel;                  IPv6 egress is tunnelled"
                    .to_string(),
            );
        } else {
            notes.push(format!(
                "routes: WARNING IPv6 split-default not installed{};                  IPv6 traffic may bypass the tunnel via the physical default route",
                v6_error
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default()
            ));
        }
        Ok(notes)
    }

    fn remove_routes(&mut self, timeout: Duration) -> HelperResult<()> {
        let iface = match self.tunnel_iface() {
            Ok(iface) => iface,
            Err(e) => {
                // Adapter already gone: its routes died with it.
                eprintln!("Cyber6Helper: split-default removal skipped: {e}");
                return Ok(());
            }
        };
        let deadline = Instant::now() + timeout;
        let split_v4: HashSet<(IpAddr, u8)> = split_default_specs()
            .iter()
            .map(|spec| (spec.destination, spec.prefix_len))
            .collect();
        let split_v6: HashSet<(IpAddr, u8)> = split_default_specs_v6()
            .iter()
            .map(|spec| (spec.destination, spec.prefix_len))
            .collect();
        // Match by LUID, not index: the IPv6 stack numbers the
        // same adapter differently, and index matching missed
        // the IPv6 pair.
        let luid_value = unsafe { iface.luid.Value };
        let mut first_err: Option<HelperError> = None;
        for (ipv4, split) in [(true, &split_v4), (false, &split_v6)] {
            if let Err(e) =
                delete_matching_raw(ipv4, deadline, "split-default route removal", |row, raw| {
                    // SAFETY: Value arm of the LUID union.
                    (unsafe { raw.InterfaceLuid.Value == luid_value })
                        && split.contains(&(row.destination, row.prefix_len))
                })
            {
                first_err.get_or_insert(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn apply_dns(&mut self, _timeout: Duration) -> HelperResult<()> {
        let iface = self.tunnel_iface()?;
        // Xray/sing-box capture port-53 into their split DNS,
        // so the adapter resolver is the virtual address (no
        // encrypted-DNS auto-upgrade bypass). MASQUE has no
        // capture: real resolvers through the tunnel. See the
        // constants in `crate::manager`.
        let (v4, v6): (&[&str], &str) = match self.engine {
            Some(Engine::Usque) => (&TUNNEL_DNS_V4, TUNNEL_DNS_V6),
            _ => (&VIRTUAL_DNS_V4, VIRTUAL_DNS_V6),
        };
        set_dns(iface, v4, false)?;
        // IPv6 DNS best-effort: adapter may have no IPv6 stack bound.
        if let Err(e) = set_dns(iface, &[v6], true) {
            eprintln!("Cyber6Helper: IPv6 tunnel DNS not applied: {e}");
        }
        // Drop answers cached under the pre-tunnel resolver
        // (filtered/block-page replies for foreign names, or
        // foreign CDN answers for domestic ones): they would
        // otherwise outlive the DNS switch by their TTL and
        // present as "some sites don't open" while connected.
        flush_dns_cache();
        Ok(())
    }

    fn restore_dns(&mut self, _timeout: Duration) -> HelperResult<()> {
        let iface = match self.tunnel_iface() {
            Ok(iface) => iface,
            Err(e) => {
                // Adapter gone: no live stack holds our DNS. The
                // manager logs teardown failures; this is the
                // desired end state, so it is not one.
                eprintln!("Cyber6Helper: DNS restore skipped: {e}");
                return Ok(());
            }
        };
        // Attempt both stacks; IPv6 stays best-effort, IPv4
        // failure is reported (teardown logs it, never masks).
        if let Err(e) = set_dns(iface, &[], true) {
            eprintln!("Cyber6Helper: IPv6 DNS restore: {e}");
        }
        let result = set_dns(iface, &[], false);
        // Symmetric with apply: tunnel-era answers (split-DNS
        // domestic replies, DoH foreign replies) must not
        // outlive the tunnel under the restored resolver.
        flush_dns_cache();
        result
    }

    fn engage_kill_switch(&mut self) -> HelperResult<()> {
        killswitch::engage(&Self::kill_switch_app_paths()?, self.adapter_name)
    }

    fn disengage_kill_switch(&mut self) -> HelperResult<()> {
        killswitch::disengage()
    }

    fn note_client_sid(&mut self, sid: &str) {
        self.client_sid = Some(sid.to_string());
    }

    fn set_system_proxy(&mut self, http_port: u16) -> HelperResult<()> {
        let sid = self.client_sid.as_deref().ok_or_else(|| {
            HelperError::Platform(
                "system proxy: requesting user SID unknown (pipe impersonation failed);                  refusing to write SYSTEM's hive"
                    .into(),
            )
        })?;
        system_proxy::apply(&Self::proxy_state_path()?, sid, http_port)
    }

    fn restore_system_proxy(&mut self) -> HelperResult<()> {
        // Saved state carries the SID; no client identity needed.
        system_proxy::restore(&Self::proxy_state_path()?)
    }

    fn apply_iran_exclusions(&mut self, gateway: IpAddr, timeout: Duration) -> HelperResult<()> {
        let IpAddr::V4(gw) = gateway else {
            return Err(HelperError::Unsupported(
                "MASQUE Iran exclusions need an IPv4 physical gateway".into(),
            ));
        };
        let physical = self.physical_iface(gw)?;
        let (v4_routes, v6_routes) = cyber6_core::iran_data::iran_exclusions_exact();
        let (v4_specs, v4_invalid) = exclusion_specs(&v4_routes, IpAddr::V4(gw));
        if v4_invalid > 0 {
            return Err(HelperError::Platform(format!(
                "MASQUE Iran exclusions: {v4_invalid} invalid IPv4 route(s); nothing installed"
            )));
        }
        let mut plan: Vec<(RouteSpec, Iface)> =
            v4_specs.into_iter().map(|spec| (spec, physical)).collect();

        // IPv6 half: only when a physical IPv6 default exists
        // (otherwise there is no v6 egress to bypass to).
        let tunnel_indexes: std::collections::HashSet<u32> = super::cleanup::enumerate_adapters()
            .iter()
            .filter(|a| {
                crate::cleanup::is_own_adapter(&a.name)
                    || crate::cleanup::is_foreign_tunnel_adapter(a)
            })
            .map(|a| a.interface_index_v6)
            .collect();
        let v6_table = forward_table(false)?;
        let v6_summaries: Vec<ForwardRow> = v6_table
            .iter()
            .map(|(row, _)| *row)
            .filter(|row| !tunnel_indexes.contains(&row.interface_index))
            .collect();
        if let Some(default6) = select_default_route(&v6_summaries, false, None) {
            let (v6_specs, v6_invalid) = exclusion_specs(&v6_routes, default6.next_hop);
            if v6_invalid > 0 {
                return Err(HelperError::Platform(format!(
                    "MASQUE Iran exclusions: {v6_invalid} invalid IPv6 route(s); nothing installed"
                )));
            }
            let iface6 = v6_table
                .iter()
                .find(|(row, _)| *row == default6)
                .map(|(_, raw)| Iface {
                    luid: raw.InterfaceLuid,
                    index: raw.InterfaceIndex,
                })
                .ok_or_else(|| {
                    HelperError::Platform(
                        "physical IPv6 default route vanished during Iran exclusion install".into(),
                    )
                })?;
            plan.extend(v6_specs.into_iter().map(|spec| (spec, iface6)));
        }

        let deadline = Instant::now() + timeout;
        let mut created: Vec<(RouteSpec, Iface)> = Vec::new();
        let mut failures = 0usize;
        let mut first_err: Option<HelperError> = None;
        for (spec, iface) in &plan {
            if Instant::now() >= deadline {
                failures += 1;
                first_err.get_or_insert_with(|| {
                    HelperError::Platform("install deadline exceeded".into())
                });
                break;
            }
            match create_route(spec, *iface, "MASQUE Iran exclusion route") {
                Ok(Created::New) => created.push((*spec, *iface)),
                // Stale entry from a crashed session with the same
                // gateway/interface is the desired state; rollback
                // must not delete what we did not create.
                Ok(Created::AlreadyPresent) => {}
                Err(e) => {
                    failures += 1;
                    first_err.get_or_insert(e);
                }
            }
        }
        if failures > 0 {
            // Roll back what was added: a partial exclusion set
            // would silently tunnel some Iranian destinations.
            for (spec, iface) in &created {
                if let Err(e) = delete_spec(spec, *iface, "MASQUE Iran exclusion rollback") {
                    eprintln!("Cyber6Helper: Iran exclusion rollback: {e}");
                }
            }
            return Err(HelperError::Platform(format!(
                "MASQUE Iran exclusions: {failures} route(s) failed to install \
                 (first: {}); rolled back",
                first_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown".into())
            )));
        }
        Ok(())
    }

    fn remove_iran_exclusions(&mut self, gateway: IpAddr, timeout: Duration) -> HelperResult<()> {
        // Best-effort removal of the full exclusion set by table
        // scan; absent routes are the desired end state. The
        // wanted set is the exact set this build installs UNION
        // the legacy aggregated set an older build may have
        // left behind. Every family is attempted; the first
        // failure is returned for the manager's teardown log
        // (never masks a connect error — teardown errors are
        // logged, not returned).
        let deadline = Instant::now() + timeout;
        let (mut v4_routes, mut v6_routes) = cyber6_core::iran_data::iran_exclusions_exact();
        let (legacy_v4, legacy_v6) = cyber6_core::iran_data::masque_iran_exclusions_aggregated();
        v4_routes.extend(legacy_v4);
        v6_routes.extend(legacy_v6);
        let mut first_err: Option<HelperError> = None;

        if let IpAddr::V4(gw) = gateway {
            let (specs, _invalid) = exclusion_specs(&v4_routes, IpAddr::V4(gw));
            let wanted: HashSet<(IpAddr, u8)> = specs
                .iter()
                .map(|spec| (spec.destination, spec.prefix_len))
                .collect();
            if let Err(e) = delete_matching(true, deadline, "MASQUE Iran IPv4 removal", |row| {
                row.next_hop == IpAddr::V4(gw)
                    && wanted.contains(&(row.destination, row.prefix_len))
            }) {
                first_err.get_or_insert(e);
            }
        }

        // Match the tunnel adapter by LUID, not index: IPv6
        // rows carry IPv6-stack indexes, so the alias-resolved
        // (IPv4) index never matched and tunnel-side rows were
        // not excluded from the scan.
        let tunnel_luid = self
            .tunnel_iface()
            .ok()
            .map(|iface| unsafe { iface.luid.Value });
        let wanted6: HashSet<(IpAddr, u8)> = v6_routes
            .iter()
            .filter_map(|route| crate::route_plan::parse_cidr(route).ok())
            .collect();
        if let Err(e) =
            delete_matching_raw(false, deadline, "MASQUE Iran IPv6 removal", |row, raw| {
                // SAFETY: Value arm of the LUID union.
                Some(unsafe { raw.InterfaceLuid.Value }) != tunnel_luid
                    && !row.next_hop.is_unspecified()
                    && wanted6.contains(&(row.destination, row.prefix_len))
            })
        {
            first_err.get_or_insert(e);
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn apply_process_policy(
        &mut self,
        plan: &[crate::process_policy::PlannedFilter],
    ) -> HelperResult<()> {
        process_filter::apply(plan, self.adapter_name)
    }

    fn clear_process_policy(&mut self) -> HelperResult<()> {
        process_filter::clear()
    }

    fn prepare(&mut self, options: crate::cleanup::PrepareOptions) -> HelperResult<Vec<String>> {
        let exe_dir = Self::exe_dir()?;
        let proxy_state = Self::proxy_state_path().ok();
        Ok(super::cleanup::prepare(
            &exe_dir,
            options,
            self.client_sid.as_deref(),
            proxy_state.as_deref(),
        ))
    }

    fn counters(&mut self) -> HelperResult<Counters> {
        // The TUN adapter (`Cyber6` for hev/sing-box, `usque`
        // for MASQUE), never the physical NIC. Direction is the
        // OS stack's view of the virtual adapter, which is the
        // user's view: packets the stack transmits INTO the
        // tunnel (OutOctets, Wintun send ring) are upload;
        // packets the core injects back through the adapter
        // (InOctets, Wintun receive ring) are download. These
        // are L3 wire bytes of everything routed into the TUN
        // (including traffic the core then routes direct), so
        // the app uses them for health/MASQUE only and reads
        // core stats for Xray/sing-box cards + usage.
        let iface = self.tunnel_iface()?;
        // SAFETY: MIB_IF_ROW2 is a plain C struct; zeroed plus
        // InterfaceLuid is its documented input, and GetIfEntry2
        // writes only through the pointer.
        unsafe {
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            row.InterfaceLuid = iface.luid;
            let status = GetIfEntry2(&mut row);
            if status != 0 {
                return Err(HelperError::Platform(format!(
                    "GetIfEntry2 failed (Win32 error {status})"
                )));
            }
            Ok(Counters {
                download_bytes: row.InOctets,
                upload_bytes: row.OutOctets,
            })
        }
    }
}

/// Best-effort rollback of routes this call created; failures
/// are logged, never replace the original error.
fn rollback_routes(created: &[RouteSpec], iface: Iface, what: &str) {
    for spec in created {
        if let Err(e) = delete_spec(spec, iface, what) {
            eprintln!("Cyber6Helper: {what}: {e}");
        }
    }
}
