//! Raw SCM service entry via windows-sys (no windows-service crate:
//! the surface needed is four APIs, and the privileged binary keeps a
//! minimal dependency tree).
//!
//! Lifecycle: `StartServiceCtrlDispatcherW` -> `service_main`
//! registers the control handler, reports RUNNING, serves the pipe
//! until STOP/SHUTDOWN, tears the tunnel down with manual-stop
//! semantics (kill switch disengaged, routes/DNS restored — the
//! machine is never left offline by a service stop), reports STOPPED.
//!
//! Runtime behaviour is unproven until tested on Windows (install,
//! start, stop, shutdown, and crash recovery all need device checks).

use super::pipe;
use super::platform::WindowsPlatform;
use super::{last_error, wide};
use crate::manager::{HelperError, HelperResult, TunnelManager};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::core::PWSTR;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

pub const SERVICE_NAME: &str = "Cyber6Helper";

static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static SHUTDOWN: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn shutdown_flag() -> Arc<AtomicBool> {
    SHUTDOWN
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

fn report(state: u32, controls_accepted: u32, exit_code: u32) {
    let handle = STATUS_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
    if handle.is_null() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: handle came from RegisterServiceCtrlHandlerW; status is
    // a fully-initialised SERVICE_STATUS valid for the call.
    unsafe { SetServiceStatus(handle, &status) };
}

/// SCM control handler. Runs on a system thread; must return quickly,
/// so it only flags shutdown, reports STOP_PENDING, and wakes the
/// pipe loop — teardown happens in `service_main`.
unsafe extern "system" fn control_handler(control: u32) {
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        report(SERVICE_STOP_PENDING, 0, 0);
        shutdown_flag().store(true, Ordering::SeqCst);
        pipe::wake_server();
    }
    // SERVICE_CONTROL_INTERROGATE and others: nothing to do; SCM
    // already has our last reported status.
}

/// Service main, called by the SCM dispatcher thread.
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: name is NUL-terminated UTF-16; control_handler has the
    // exact LPHANDLER_FUNCTION signature.
    let handle = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), Some(control_handler)) };
    if handle.is_null() {
        eprintln!(
            "Cyber6Helper: RegisterServiceCtrlHandlerW failed (error {})",
            last_error()
        );
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0, 0);

    let manager = Arc::new(Mutex::new(TunnelManager::new(WindowsPlatform::new())));
    // Crash recovery: restore a leftover system proxy from a
    // previous run. Failure (e.g. user hive not loaded yet at boot)
    // keeps the saved state; the app's startup RestoreSystemProxy
    // retries it. Kill-switch filters need no recovery (dynamic
    // WFP session died with the previous process).
    if let Ok(mut m) = manager.lock() {
        if let Err(e) = m.recover_on_startup() {
            eprintln!("Cyber6Helper: leftover system-proxy restore deferred: {e}");
        }
    }
    report(
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        0,
    );
    let serve_result = pipe::serve(Arc::clone(&manager), shutdown_flag());

    // Manual-stop semantics on service stop: restore routes/DNS and
    // disengage the kill switch, whatever state we were in.
    if let Ok(mut m) = manager.lock() {
        if let Err(e) = m.stop() {
            eprintln!("Cyber6Helper: teardown on service stop failed: {e}");
        }
    }
    let exit_code = match serve_result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Cyber6Helper: pipe server failed: {e}");
            1
        }
    };
    report(SERVICE_STOPPED, 0, exit_code);
}

/// Entry point when launched by the SCM. Blocks until the service
/// stops. Fails with error 1063 when run interactively — use
/// `--console` for foreground debugging instead.
pub fn run_service() -> HelperResult<()> {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: table is NUL-terminated as the API requires and `name`
    // outlives the blocking dispatcher call.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(HelperError::Platform(format!(
            "StartServiceCtrlDispatcherW failed (error {}); \
             if running interactively, use --console",
            last_error()
        )));
    }
    Ok(())
}

/// Foreground console mode for debugging on a Windows dev machine
/// (still needs elevation for routes/DNS). Not for production: the
/// service is the supported shape.
pub fn run_console() -> HelperResult<()> {
    let manager = Arc::new(Mutex::new(TunnelManager::new(WindowsPlatform::new())));
    if let Ok(mut m) = manager.lock() {
        if let Err(e) = m.recover_on_startup() {
            eprintln!("Cyber6Helper: leftover system-proxy restore deferred: {e}");
        }
    }
    eprintln!(
        "Cyber6Helper console mode: serving {} (Ctrl+C to stop)",
        crate::protocol::PIPE_NAME
    );
    let result = pipe::serve(Arc::clone(&manager), shutdown_flag());
    if let Ok(mut m) = manager.lock() {
        let _ = m.stop();
    }
    result
}

/// One-click self-install, run elevated by the app via UAC
/// (`Cyber6.exe --helper-service --install-service`). Creates the service
/// pointing at THIS exe, or re-registers an existing (possibly
/// stale, old-folder) service to this exe path, then starts it
/// and waits until RUNNING. The user never needs manual sc.exe
/// steps — v0.2.0's manual step is exactly what failed in the
/// field (service absent -> pipe os error 2 on connect).
pub fn install_service() -> HelperResult<()> {
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, CreateServiceW, OpenSCManagerW, OpenServiceW,
        QueryServiceStatus, StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
        SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
    };

    let exe = std::env::current_exe()
        .map_err(|e| HelperError::Platform(format!("cannot locate helper exe: {e}")))?;
    // Quoted binPath so install folders with spaces work.
    let bin_path = wide(&format!("\"{}\" --helper-service", exe.display()));
    let name = wide(SERVICE_NAME);
    let display = wide("Cyber6 Helper");

    // SAFETY: all pointers are NUL-terminated UTF-16 buffers that
    // outlive the calls; handles are closed on every path.
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        );
        if scm.is_null() {
            return Err(HelperError::Platform(format!(
                "OpenSCManager failed (error {}); elevation required",
                last_error()
            )));
        }
        let mut service: SC_HANDLE = CreateServiceW(
            scm,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        if service.is_null() {
            // Already exists (possibly stale, pointing at an old
            // extracted folder): open it and repoint binPath here.
            service = OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS);
            if service.is_null() {
                let err = last_error();
                CloseServiceHandle(scm);
                return Err(HelperError::Platform(format!(
                    "CreateService/OpenService failed (error {err})"
                )));
            }
            let ok = ChangeServiceConfigW(
                service,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_path.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                display.as_ptr(),
            );
            if ok == 0 {
                let err = last_error();
                CloseServiceHandle(service);
                CloseServiceHandle(scm);
                return Err(HelperError::Platform(format!(
                    "ChangeServiceConfig failed (error {err})"
                )));
            }
            // If it is running from the old path, restart it so the
            // new binary takes over. Best-effort stop + wait.
            let mut status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: 0,
                dwControlsAccepted: 0,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 0,
            };
            if QueryServiceStatus(service, &mut status) != 0
                && status.dwCurrentState != SERVICE_STOPPED
            {
                use windows_sys::Win32::System::Services::ControlService;
                let _ = ControlService(service, SERVICE_CONTROL_STOP, &mut status);
                for _ in 0..100 {
                    if QueryServiceStatus(service, &mut status) == 0
                        || status.dwCurrentState == SERVICE_STOPPED
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
        let _ = SERVICE_QUERY_STATUS;
        let _ = SERVICE_START;
        if StartServiceW(service, 0, std::ptr::null()) == 0 {
            let err = last_error();
            // 1056 = already running: fine, that is the goal state.
            if err != 1056 {
                CloseServiceHandle(service);
                CloseServiceHandle(scm);
                return Err(HelperError::Platform(format!(
                    "StartService failed (error {err})"
                )));
            }
        }
        // Wait until RUNNING (bounded) so the app can use the pipe
        // immediately after we exit.
        let mut running = false;
        for _ in 0..150 {
            let mut status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: 0,
                dwControlsAccepted: 0,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 0,
            };
            if QueryServiceStatus(service, &mut status) != 0 {
                if status.dwCurrentState == SERVICE_RUNNING {
                    running = true;
                    break;
                }
                if status.dwCurrentState != SERVICE_START_PENDING {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        if running {
            Ok(())
        } else {
            Err(HelperError::Platform(
                "service installed but did not reach RUNNING in time".into(),
            ))
        }
    }
}
