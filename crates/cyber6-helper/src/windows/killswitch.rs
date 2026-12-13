//! WFP kill switch — real implementation (cfg(windows)).
//!
//! Design:
//! - One *dynamic* WFP session (`FWPM_SESSION_FLAG_DYNAMIC`): every
//!   provider/sublayer/filter installed here vanishes automatically
//!   when the engine handle closes — including helper crash/kill —
//!   so the machine can never be left offline by a dead helper.
//!   [`disengage`] is just closing the handle.
//! - Engagement is atomic: provider + sublayer + all filters are
//!   added inside one `FwpmTransactionBegin0`/`Commit0`; any failure
//!   aborts and closes the session, installing nothing.
//! - Layers: `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `_V6` (outbound
//!   connect authorization). Permit filters (weight 100) for exactly
//!   [`crate::killswitch_policy::ALLOWLIST`], then one block-all
//!   filter (weight 1) per layer. Sublayer weight 0x8000.
//! - App permits use `FwpmGetAppIdFromFileName0` on the fixed
//!   install paths supplied by the platform layer (Cyber6.exe,
//!   Cyber6.exe --helper-service, binaries/{xray,sing-box,usque,
//!   hev-socks5-tunnel}.exe). A missing binary is skipped with a log
//!   line (it cannot run anyway); if *no* app permit could be
//!   installed, engagement fails rather than blocking reconnect.
//! - Tunnel-interface permit resolves the adapter alias to its LUID
//!   at engage time. After a core crash the adapter is usually gone;
//!   then this one permit is skipped (logged) — app permits still
//!   allow the core to reconnect, other apps stay blocked, and all
//!   filters are released when the new tunnel reaches `Up`. DNS is
//!   therefore reachable only via the tunnel interface, loopback, or
//!   a LAN/private resolver; there is no public-DNS permit.
//!
//! Known limitation (honest): `ALE_AUTH_CONNECT` authorizes *new*
//! outbound connections (and reauthorizations). Already-established
//! flows are not torn down by these filters. Blocking those too
//! would need transport/packet-layer filters, which cannot express
//! the per-app permit; that trade-off is documented, not hidden.
//!
//! Runtime behaviour is unproven until tested on a real Windows
//! machine: kill the core mid-session, confirm non-allowlisted
//! egress is blocked after 5 s, manual stop / release / reconnect
//! restore connectivity, and killing Cyber6.exe --helper-service also restores
//! it (dynamic session).

use super::wide;
use crate::killswitch_policy::{AllowRule, ALLOWLIST};
use crate::manager::{HelperError, HelperResult};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Mutex;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FWP_E_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT64,
    FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// Fixed Cyber6 WFP provider GUID (invented for this app; stable so
/// filters are identifiable in WFP filter listings).
const PROVIDER_KEY: GUID = GUID::from_u128(0xc6be_0001_5eed_4a11_9b00_0000_0000_0001);
/// Fixed Cyber6 WFP sublayer GUID.
const SUBLAYER_KEY: GUID = GUID::from_u128(0xc6be_0002_5eed_4a11_9b00_0000_0000_0002);

const PERMIT_WEIGHT: u64 = 100;
const BLOCK_WEIGHT: u64 = 1;
const SUBLAYER_WEIGHT: u16 = 0x8000;
const IPPROTO_UDP: u8 = 17;

/// Open dynamic-session engine handle while engaged. Stored as
/// `isize` because `HANDLE` is a raw pointer (not `Send`); access is
/// serialized by the mutex and the handle is only used as an opaque
/// WFP session token.
static ENGINE: Mutex<Option<isize>> = Mutex::new(None);

fn wfp_err(what: &str, status: u32) -> HelperError {
    HelperError::Platform(format!("{what} failed (WFP status 0x{status:08x})"))
}

/// A filter condition plus the boxed values its pointers reference.
/// The boxes must outlive the `FwpmFilterAdd0` call.
struct OwnedCondition {
    cond: FWPM_FILTER_CONDITION0,
    _v4: Option<Box<FWP_V4_ADDR_AND_MASK>>,
    _v6: Option<Box<FWP_V6_ADDR_AND_MASK>>,
    _u64: Option<Box<u64>>,
    /// App-id blob allocated by WFP; freed with `FwpmFreeMemory0`.
    app_blob: Option<*mut FWP_BYTE_BLOB>,
}

impl OwnedCondition {
    fn new(field: GUID, value: FWP_CONDITION_VALUE0) -> Self {
        OwnedCondition {
            cond: FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: value,
            },
            _v4: None,
            _v6: None,
            _u64: None,
            app_blob: None,
        }
    }

    fn remote_v4(addr: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix as u32)
        };
        let mut boxed = Box::new(FWP_V4_ADDR_AND_MASK {
            // Host byte order, first octet most significant.
            addr: u32::from(addr),
            mask,
        });
        let value = FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v4AddrMask: &mut *boxed,
            },
        };
        let mut owned = Self::new(FWPM_CONDITION_IP_REMOTE_ADDRESS, value);
        owned._v4 = Some(boxed);
        owned
    }

    fn remote_v6(addr: Ipv6Addr, prefix: u8) -> Self {
        let mut boxed = Box::new(FWP_V6_ADDR_AND_MASK {
            addr: addr.octets(),
            prefixLength: prefix,
        });
        let value = FWP_CONDITION_VALUE0 {
            r#type: FWP_V6_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v6AddrMask: &mut *boxed,
            },
        };
        let mut owned = Self::new(FWPM_CONDITION_IP_REMOTE_ADDRESS, value);
        owned._v6 = Some(boxed);
        owned
    }

    fn remote_port(port: u16) -> Self {
        let value = FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        };
        Self::new(FWPM_CONDITION_IP_REMOTE_PORT, value)
    }

    fn protocol(proto: u8) -> Self {
        let value = FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
        };
        Self::new(FWPM_CONDITION_IP_PROTOCOL, value)
    }

    fn local_interface(luid: u64) -> Self {
        let mut boxed = Box::new(luid);
        let value = FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint64: &mut *boxed,
            },
        };
        let mut owned = Self::new(FWPM_CONDITION_IP_LOCAL_INTERFACE, value);
        owned._u64 = Some(boxed);
        owned
    }

    fn app_id(blob: *mut FWP_BYTE_BLOB) -> Self {
        let value = FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        };
        let mut owned = Self::new(FWPM_CONDITION_ALE_APP_ID, value);
        owned.app_blob = Some(blob);
        owned
    }
}

impl Drop for OwnedCondition {
    fn drop(&mut self) {
        if let Some(mut blob) = self.app_blob.take() {
            // SAFETY: blob came from FwpmGetAppIdFromFileName0 and is
            // freed exactly once, after the filter add that used it.
            unsafe { FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void) };
        }
    }
}

/// Add one filter. `conditions` may be empty (block-all).
fn add_filter(
    engine: HANDLE,
    layer: GUID,
    name: &str,
    action: u32,
    weight: u64,
    conditions: &[OwnedCondition],
) -> HelperResult<()> {
    let mut name_w = wide(name);
    let mut weight_box = Box::new(weight);
    let weight_value = FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_VALUE0_0 {
            uint64: &mut *weight_box,
        },
    };
    let mut provider_key = PROVIDER_KEY;
    let conds: Vec<FWPM_FILTER_CONDITION0> = conditions.iter().map(|c| c.cond).collect();
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: name_w.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        providerKey: &mut provider_key,
        layerKey: layer,
        subLayerKey: SUBLAYER_KEY,
        weight: weight_value,
        numFilterConditions: conds.len() as u32,
        filterCondition: if conds.is_empty() {
            std::ptr::null_mut()
        } else {
            conds.as_ptr() as *mut FWPM_FILTER_CONDITION0
        },
        action: FWPM_ACTION0 {
            r#type: action,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut filter_id: u64 = 0;
    // SAFETY: engine is our open dynamic session; filter and every
    // pointer inside it (name, provider key, weight box, condition
    // array and the values conditions reference) are valid for the
    // call; WFP copies what it needs.
    let status = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut filter_id) };
    if status != 0 {
        return Err(wfp_err(&format!("FwpmFilterAdd0({name})"), status));
    }
    Ok(())
}

fn permit(
    engine: HANDLE,
    layer: GUID,
    name: &str,
    conditions: &[OwnedCondition],
) -> HelperResult<()> {
    add_filter(
        engine,
        layer,
        name,
        FWP_ACTION_PERMIT,
        PERMIT_WEIGHT,
        conditions,
    )
}

/// Resolve an adapter alias to its interface LUID, if it exists.
fn adapter_luid(alias: &str) -> Option<u64> {
    let alias_w = wide(alias);
    // SAFETY: NET_LUID_LH is a plain union; zeroed is valid and the
    // API writes through the pointer we pass.
    unsafe {
        let mut luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH = std::mem::zeroed();
        let status = ConvertInterfaceAliasToLuid(alias_w.as_ptr(), &mut luid);
        if status == 0 {
            Some(luid.Value)
        } else {
            None
        }
    }
}

/// Install all filters atomically on an open engine handle.
fn install_filters(
    engine: HANDLE,
    app_paths: &[PathBuf],
    tunnel_adapter: &str,
) -> HelperResult<()> {
    // Provider + sublayer (already-exists is fine: a previous
    // dynamic session may not have been fully reaped yet).
    let mut provider_name = wide("Cyber6");
    let provider = FWPM_PROVIDER0 {
        providerKey: PROVIDER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: provider_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        ..Default::default()
    };
    // SAFETY: provider struct and name are valid for the call.
    let status = unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) };
    if status != 0 && status != FWP_E_ALREADY_EXISTS as u32 {
        return Err(wfp_err("FwpmProviderAdd0", status));
    }
    let mut sublayer_name = wide("Cyber6 kill switch");
    let mut provider_key = PROVIDER_KEY;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: sublayer_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        providerKey: &mut provider_key,
        weight: SUBLAYER_WEIGHT,
        ..Default::default()
    };
    // SAFETY: sublayer struct, name and provider key valid for call.
    let status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
    if status != 0 && status != FWP_E_ALREADY_EXISTS as u32 {
        return Err(wfp_err("FwpmSubLayerAdd0", status));
    }

    let v4 = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    let v6 = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    let mut app_permits = 0usize;

    for rule in ALLOWLIST {
        match *rule {
            AllowRule::Ipv4Network(addr, prefix) => {
                permit(
                    engine,
                    v4,
                    &format!("Cyber6 KS permit {addr}/{prefix}"),
                    &[OwnedCondition::remote_v4(addr, prefix)],
                )?;
            }
            AllowRule::Ipv6Network(addr, prefix) => {
                permit(
                    engine,
                    v6,
                    &format!("Cyber6 KS permit {addr}/{prefix}"),
                    &[OwnedCondition::remote_v6(addr, prefix)],
                )?;
            }
            AllowRule::Ipv4UdpPort(addr, port) => {
                permit(
                    engine,
                    v4,
                    &format!("Cyber6 KS permit DHCP {addr}:{port}/udp"),
                    &[
                        OwnedCondition::remote_v4(addr, 32),
                        OwnedCondition::remote_port(port),
                        OwnedCondition::protocol(IPPROTO_UDP),
                    ],
                )?;
            }
            AllowRule::Ipv6UdpPort(addr, port) => {
                permit(
                    engine,
                    v6,
                    &format!("Cyber6 KS permit DHCPv6 {addr}:{port}/udp"),
                    &[
                        OwnedCondition::remote_v6(addr, 128),
                        OwnedCondition::remote_port(port),
                        OwnedCondition::protocol(IPPROTO_UDP),
                    ],
                )?;
            }
            AllowRule::TunnelInterface => match adapter_luid(tunnel_adapter) {
                Some(luid) => {
                    for layer in [v4, v6] {
                        permit(
                            engine,
                            layer,
                            "Cyber6 KS permit tunnel interface",
                            &[OwnedCondition::local_interface(luid)],
                        )?;
                    }
                }
                None => {
                    eprintln!(
                        "Cyber6Helper: kill switch: tunnel adapter {tunnel_adapter} \
                         not present, tunnel-interface permit skipped (app permits \
                         still allow reconnect)"
                    );
                }
            },
            AllowRule::Cyber6Apps => {
                for path in app_paths {
                    let path_w = wide(&path.to_string_lossy());
                    let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                    // SAFETY: path is NUL-terminated UTF-16; blob is a
                    // valid out-pointer freed via OwnedCondition.
                    let status = unsafe { FwpmGetAppIdFromFileName0(path_w.as_ptr(), &mut blob) };
                    if status != 0 || blob.is_null() {
                        eprintln!(
                            "Cyber6Helper: kill switch: no app id for {} \
                             (status 0x{status:08x}), permit skipped",
                            path.display()
                        );
                        continue;
                    }
                    let cond = [OwnedCondition::app_id(blob)];
                    let name = format!(
                        "Cyber6 KS permit app {}",
                        path.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    );
                    permit(engine, v4, &name, &cond)?;
                    permit(engine, v6, &name, &cond)?;
                    app_permits += 1;
                }
            }
        }
    }
    if app_permits == 0 {
        return Err(HelperError::Platform(
            "kill switch: no Cyber6 app permit could be installed; \
             refusing to block reconnect"
                .into(),
        ));
    }

    // Block-all, lower weight than every permit, both layers.
    add_filter(
        engine,
        v4,
        "Cyber6 KS block outbound IPv4",
        FWP_ACTION_BLOCK,
        BLOCK_WEIGHT,
        &[],
    )?;
    add_filter(
        engine,
        v6,
        "Cyber6 KS block outbound IPv6",
        FWP_ACTION_BLOCK,
        BLOCK_WEIGHT,
        &[],
    )?;
    Ok(())
}

/// Engage: open a dynamic session and install the allowlist +
/// block-all atomically. Idempotent while already engaged.
pub fn engage(app_paths: &[PathBuf], tunnel_adapter: &str) -> HelperResult<()> {
    let mut slot = ENGINE
        .lock()
        .map_err(|_| HelperError::Platform("kill switch lock poisoned".into()))?;
    if slot.is_some() {
        return Ok(());
    }
    let mut session_name = wide("Cyber6 kill switch");
    let session = FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: session_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        ..Default::default()
    };
    let mut engine: HANDLE = std::ptr::null_mut();
    // SAFETY: session struct/name valid for the call; engine is a
    // valid out-pointer. Dynamic session: all objects vanish when
    // the handle closes or this process dies.
    let status = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_WINNT,
            std::ptr::null(),
            &session,
            &mut engine,
        )
    };
    if status != 0 || engine.is_null() {
        return Err(wfp_err("FwpmEngineOpen0", status));
    }
    // Atomic install; on any failure abort + close (nothing stays).
    // SAFETY: engine is our open session handle.
    let status = unsafe { FwpmTransactionBegin0(engine, 0) };
    let result = if status != 0 {
        Err(wfp_err("FwpmTransactionBegin0", status))
    } else {
        match install_filters(engine, app_paths, tunnel_adapter) {
            Ok(()) => {
                // SAFETY: transaction open on our engine handle.
                let status = unsafe { FwpmTransactionCommit0(engine) };
                if status != 0 {
                    Err(wfp_err("FwpmTransactionCommit0", status))
                } else {
                    Ok(())
                }
            }
            Err(e) => {
                // SAFETY: transaction open on our engine handle.
                unsafe { FwpmTransactionAbort0(engine) };
                Err(e)
            }
        }
    };
    match result {
        Ok(()) => {
            *slot = Some(engine as isize);
            Ok(())
        }
        Err(e) => {
            // SAFETY: closing our own session handle; dynamic
            // session drops anything partially installed.
            unsafe { FwpmEngineClose0(engine) };
            Err(e)
        }
    }
}

/// Disengage: close the dynamic session, dropping every filter.
/// Idempotent.
pub fn disengage() -> HelperResult<()> {
    let mut slot = ENGINE
        .lock()
        .map_err(|_| HelperError::Platform("kill switch lock poisoned".into()))?;
    if let Some(engine) = slot.take() {
        // SAFETY: handle came from FwpmEngineOpen0 in engage() and
        // is closed exactly once (slot cleared first).
        let status = unsafe { FwpmEngineClose0(engine as HANDLE) };
        if status != 0 {
            return Err(wfp_err("FwpmEngineClose0", status));
        }
    }
    Ok(())
}
