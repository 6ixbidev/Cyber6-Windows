//! WFP per-process app-id filters (cfg(windows)).
//!
//! One dynamic WFP session (filters vanish if the helper dies),
//! its own provider/sublayer (weight 0x9000, above the kill
//! switch's 0x8000 so a process Block is not overridden by a
//! kill-switch permit), atomic install via transaction.
//! Semantics and limits are documented in
//! [`crate::process_policy`]: Proxy = block off-tunnel,
//! Direct = block on-tunnel, Block = block everywhere. WFP
//! cannot reroute; this is enforcement, not bypass routing.
//!
//! Process identity: full paths go straight to
//! `FwpmGetAppIdFromFileName0`. Basenames are resolved against
//! running processes (ToolHelp snapshot + full image path); a
//! basename with no running match fails the install honestly
//! (nothing is installed) instead of silently protecting
//! nothing. Runtime behaviour is unproven until tested on a
//! real Windows machine.

use super::wide;
use crate::manager::{HelperError, HelperResult};
use crate::process_policy::{basename, is_path, FilterKind, PlannedFilter};
use std::path::PathBuf;
use std::sync::Mutex;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, FWP_E_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_NOT_EQUAL,
    FWP_MATCH_TYPE, FWP_UINT64, FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

const PROVIDER_KEY: GUID = GUID::from_u128(0xc6be_0003_5eed_4a11_9b00_0000_0000_0003);
const SUBLAYER_KEY: GUID = GUID::from_u128(0xc6be_0004_5eed_4a11_9b00_0000_0000_0004);
const SUBLAYER_WEIGHT: u16 = 0x9000;
const BLOCK_WEIGHT: u64 = 200;

static ENGINE: Mutex<Option<isize>> = Mutex::new(None);

fn wfp_err(what: &str, status: u32) -> HelperError {
    HelperError::Platform(format!("{what} failed (WFP status 0x{status:08x})"))
}

/// Resolve a planned process to exe paths. Paths pass through;
/// basenames match running processes (all matches: the same
/// exe name can run from several locations).
fn resolve_paths(process: &str) -> HelperResult<Vec<PathBuf>> {
    if is_path(process) {
        return Ok(vec![PathBuf::from(process)]);
    }
    let want = basename(process);
    let mut out: Vec<PathBuf> = Vec::new();
    // SAFETY: snapshot handle checked against INVALID_HANDLE_VALUE
    // (-1) and closed exactly once below; entry struct is a plain
    // C struct with dwSize set as the API requires.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot.is_null() || snapshot as isize == -1 {
            return Err(HelperError::Platform(
                "process snapshot failed; cannot resolve process name".into(),
            ));
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
            if name.eq_ignore_ascii_case(want) && entry.th32ProcessID != 0 {
                if let Some(path) = process_image_path(entry.th32ProcessID) {
                    if !out.contains(&path) {
                        out.push(path);
                    }
                }
            }
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    if out.is_empty() {
        return Err(HelperError::Platform(format!(
            "process {want} is not running; cannot derive its WFP app id \
             (supply a full exe path to cover future launches)"
        )));
    }
    Ok(out)
}

/// Full image path of a pid, if queryable.
fn process_image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: handle checked for null and closed exactly once;
    // buffer/size pair follows QueryFullProcessImageNameW's
    // contract (size in/out in UTF-16 code units).
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..size as usize],
        )))
    }
}

fn adapter_luid(alias: &str) -> Option<u64> {
    let alias_w = wide(alias);
    // SAFETY: NET_LUID_LH is a plain union; zeroed is valid and
    // the API writes through the pointer we pass.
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

/// One filter condition plus owned backing values.
struct OwnedCondition {
    cond: FWPM_FILTER_CONDITION0,
    _u64: Option<Box<u64>>,
    app_blob: Option<*mut FWP_BYTE_BLOB>,
}

impl OwnedCondition {
    fn app_id(blob: *mut FWP_BYTE_BLOB) -> Self {
        OwnedCondition {
            cond: FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
                },
            },
            _u64: None,
            app_blob: Some(blob),
        }
    }

    fn local_interface(luid: u64, match_type: FWP_MATCH_TYPE) -> Self {
        let mut boxed = Box::new(luid);
        let cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: match_type,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint64: &mut *boxed,
                },
            },
        };
        OwnedCondition {
            cond,
            _u64: Some(boxed),
            app_blob: None,
        }
    }
}

impl Drop for OwnedCondition {
    fn drop(&mut self) {
        if let Some(mut blob) = self.app_blob.take() {
            // SAFETY: blob came from FwpmGetAppIdFromFileName0
            // and is freed exactly once, after the filter add.
            unsafe {
                FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void);
            }
        }
    }
}

fn add_block_filter(
    engine: HANDLE,
    layer: GUID,
    name: &str,
    conditions: &[OwnedCondition],
) -> HelperResult<()> {
    let mut name_w = wide(name);
    let mut weight_box = Box::new(BLOCK_WEIGHT);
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
        filterCondition: conds.as_ptr() as *mut FWPM_FILTER_CONDITION0,
        action: FWPM_ACTION0 {
            r#type: FWP_ACTION_BLOCK,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut filter_id: u64 = 0;
    // SAFETY: engine is our open dynamic session; filter and
    // every pointer inside it are valid for the call.
    let status = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut filter_id) };
    if status != 0 {
        return Err(wfp_err(&format!("FwpmFilterAdd0({name})"), status));
    }
    Ok(())
}

fn install_filters(
    engine: HANDLE,
    plan: &[PlannedFilter],
    tunnel_adapter: &str,
) -> HelperResult<()> {
    let mut provider_name = wide("Cyber6");
    let provider = FWPM_PROVIDER0 {
        providerKey: PROVIDER_KEY,
        displayData: FWPM_DISPLAY_DATA0 {
            name: provider_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        ..Default::default()
    };
    // SAFETY: provider struct and name valid for the call.
    let status = unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) };
    if status != 0 && status != FWP_E_ALREADY_EXISTS as u32 {
        return Err(wfp_err("FwpmProviderAdd0", status));
    }
    let mut sublayer_name = wide("Cyber6 per-process");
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
    // SAFETY: sublayer struct, name and provider key valid.
    let status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
    if status != 0 && status != FWP_E_ALREADY_EXISTS as u32 {
        return Err(wfp_err("FwpmSubLayerAdd0", status));
    }

    // Interface-conditioned kinds need the tunnel LUID; without
    // the adapter the policy cannot be expressed — fail rather
    // than install a partial policy.
    let needs_luid = plan.iter().any(|f| f.kind != FilterKind::BlockAll);
    let tunnel_luid = if needs_luid {
        Some(adapter_luid(tunnel_adapter).ok_or_else(|| {
            HelperError::Platform(format!(
                "tunnel adapter {tunnel_adapter} not found; cannot install process filters"
            ))
        })?)
    } else {
        None
    };

    for planned in plan {
        for path in resolve_paths(&planned.process)? {
            let path_w = wide(&path.to_string_lossy());
            let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            // SAFETY: path is NUL-terminated UTF-16; blob is a
            // valid out-pointer freed via OwnedCondition. The
            // same blob is reused for both layers below and
            // freed once when `app_cond` drops.
            let status = unsafe { FwpmGetAppIdFromFileName0(path_w.as_ptr(), &mut blob) };
            if status != 0 || blob.is_null() {
                return Err(wfp_err(
                    &format!("FwpmGetAppIdFromFileName0({})", path.display()),
                    status,
                ));
            }
            let app_cond = OwnedCondition::app_id(blob);
            let name = format!(
                "Cyber6 process {:?} {}",
                planned.kind,
                basename(&planned.process)
            );
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                let mut conditions = vec![OwnedCondition {
                    cond: app_cond.cond,
                    _u64: None,
                    app_blob: None,
                }];
                match planned.kind {
                    FilterKind::BlockAll => {}
                    FilterKind::BlockOnTunnel => conditions.push(OwnedCondition::local_interface(
                        tunnel_luid.expect("checked above"),
                        FWP_MATCH_EQUAL,
                    )),
                    FilterKind::BlockOffTunnel => conditions.push(OwnedCondition::local_interface(
                        tunnel_luid.expect("checked above"),
                        FWP_MATCH_NOT_EQUAL,
                    )),
                }
                add_block_filter(engine, layer, &name, &conditions)?;
            }
            // app_cond drops here, freeing the blob once.
        }
    }
    Ok(())
}

/// Install the planned filters atomically. Replaces any
/// previous process-policy session.
pub fn apply(plan: &[PlannedFilter], tunnel_adapter: &str) -> HelperResult<()> {
    clear()?;
    if plan.is_empty() {
        return Ok(());
    }
    let mut slot = ENGINE
        .lock()
        .map_err(|_| HelperError::Platform("process filter lock poisoned".into()))?;
    let mut session_name = wide("Cyber6 per-process");
    let session = FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: session_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        ..Default::default()
    };
    let mut engine: HANDLE = std::ptr::null_mut();
    // SAFETY: session struct/name valid; engine is a valid
    // out-pointer. Dynamic session drops filters on close/death.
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
    // SAFETY: engine is our open session handle.
    let status = unsafe { FwpmTransactionBegin0(engine, 0) };
    let result = if status != 0 {
        Err(wfp_err("FwpmTransactionBegin0", status))
    } else {
        match install_filters(engine, plan, tunnel_adapter) {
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
            // SAFETY: closing our own session handle.
            unsafe { FwpmEngineClose0(engine) };
            Err(e)
        }
    }
}

/// Clear installed filters (close the dynamic session).
/// Idempotent.
pub fn clear() -> HelperResult<()> {
    let mut slot = ENGINE
        .lock()
        .map_err(|_| HelperError::Platform("process filter lock poisoned".into()))?;
    if let Some(engine) = slot.take() {
        // SAFETY: handle from FwpmEngineOpen0 in apply(), closed
        // exactly once (slot cleared first).
        let status = unsafe { FwpmEngineClose0(engine as HANDLE) };
        if status != 0 {
            return Err(wfp_err("FwpmEngineClose0", status));
        }
    }
    Ok(())
}
