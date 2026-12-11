//! Named-pipe server: `\\.\pipe\Cyber6Helper` with a real SDDL ACL.
//!
//! ACL (see [`crate::protocol`] module docs for the design):
//! `D:P(A;;GA;;;SY)(A;;GRGW;;;IU)` — SYSTEM generic-all, Interactive
//! Logon generic read/write, protected DACL, nobody else. Plus
//! `PIPE_REJECT_REMOTE_CLIENTS` (no SMB reachability) and
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` (anti-squatting). Tightening `IU`
//! to the single console-session user SID is a documented follow-up.
//!
//! One client at a time (the UI); requests are handled sequentially
//! under the manager mutex. A watchdog thread polls for core death
//! every 2 s so an unexpected drop engages the kill-switch path even
//! with no client connected. Runtime behaviour is unproven until
//! tested on Windows.

use super::{last_error, system_proxy, wide};
use crate::manager::{HelperError, HelperResult, TunnelManager};
use crate::protocol::{read_message, write_frame, Request, PIPE_NAME};
use crate::windows::platform::WindowsPlatform;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};

/// SDDL: protected DACL; SYSTEM generic-all; Interactive Logon
/// generic read/write. No other ACEs.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GRGW;;;IU)";
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// RAII wrapper for a pipe handle (closed on drop).
struct PipeHandle(HANDLE);

impl Drop for PipeHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: handle came from CreateNamedPipeW/CreateFileW
            // and is owned solely by this wrapper.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// `Read`/`Write` over a pipe handle so the platform-independent
/// framing helpers in [`crate::protocol`] can be reused.
struct PipeStream<'a>(&'a PipeHandle);

impl Read for PipeStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read: u32 = 0;
        // SAFETY: buf is a valid writable slice; `read` is a valid
        // out-pointer; synchronous handle, no overlapped struct.
        let ok = unsafe {
            ReadFile(
                self.0 .0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(read as usize)
        } else if last_error() == ERROR_BROKEN_PIPE {
            Ok(0) // client disconnected: clean EOF for framing layer
        } else {
            Err(io::Error::from_raw_os_error(last_error() as i32))
        }
    }
}

impl Write for PipeStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written: u32 = 0;
        // SAFETY: buf is a valid readable slice; `written` is a valid
        // out-pointer; synchronous handle, no overlapped struct.
        let ok = unsafe {
            WriteFile(
                self.0 .0,
                buf.as_ptr(),
                buf.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(written as usize)
        } else {
            Err(io::Error::from_raw_os_error(last_error() as i32))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // SAFETY: owned pipe handle; FlushFileBuffers only reads it.
        let ok = unsafe { FlushFileBuffers(self.0 .0) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(last_error() as i32))
        }
    }
}

/// Build SECURITY_ATTRIBUTES from the SDDL string. Returns the
/// attributes plus the descriptor pointer, which the caller must
/// `LocalFree` after pipe creation.
fn pipe_security() -> HelperResult<(SECURITY_ATTRIBUTES, PSECURITY_DESCRIPTOR)> {
    let sddl = wide(PIPE_SDDL);
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl is NUL-terminated UTF-16; descriptor is a valid
    // out-pointer; size out-pointer may be null per API docs.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || descriptor.is_null() {
        return Err(HelperError::Platform(format!(
            "cannot build pipe security descriptor (error {})",
            last_error()
        )));
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    Ok((attrs, descriptor))
}

fn create_pipe_instance(first: bool) -> HelperResult<PipeHandle> {
    let name = wide(PIPE_NAME);
    let (attrs, descriptor) = pipe_security()?;
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: name is NUL-terminated UTF-16; attrs/descriptor are
    // valid for the duration of the call (the kernel copies the
    // descriptor). Synchronous byte-mode pipe, remote clients
    // rejected.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            4, // max instances (one served at a time; headroom for wake-up client)
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0, // default timeout
            &attrs,
        )
    };
    // SAFETY: descriptor was allocated by
    // ConvertStringSecurityDescriptorToSecurityDescriptorW and is
    // freed exactly once here, after the kernel copied it.
    unsafe { LocalFree(descriptor) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(HelperError::Platform(format!(
            "CreateNamedPipeW failed (error {})",
            last_error()
        )));
    }
    Ok(PipeHandle(handle))
}

/// Connect as a throwaway client to unblock a server thread parked in
/// `ConnectNamedPipe` during shutdown. SYSTEM passes the pipe ACL.
pub fn wake_server() {
    let name = wide(PIPE_NAME);
    // SAFETY: name is NUL-terminated UTF-16; null security/template
    // pointers are explicitly allowed by CreateFileW.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle != INVALID_HANDLE_VALUE {
        // SAFETY: handle from CreateFileW, closed exactly once.
        unsafe { CloseHandle(handle) };
    }
}

/// Serve clients until `shutdown` is set (service stop handler sets
/// it and calls [`wake_server`]). On exit the caller tears the tunnel
/// down with manual-stop semantics.
pub fn serve(
    manager: Arc<Mutex<TunnelManager<WindowsPlatform>>>,
    shutdown: Arc<AtomicBool>,
) -> HelperResult<()> {
    // Watchdog: notice core death (unexpected drop) even with no
    // client connected.
    let watchdog_manager = Arc::clone(&manager);
    let watchdog_shutdown = Arc::clone(&shutdown);
    let watchdog = std::thread::spawn(move || {
        while !watchdog_shutdown.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(2));
            if let Ok(mut m) = watchdog_manager.lock() {
                m.poll();
            }
        }
    });

    let mut first = true;
    let result = (|| -> HelperResult<()> {
        while !shutdown.load(Ordering::SeqCst) {
            let pipe = create_pipe_instance(first)?;
            first = false;
            // SAFETY: owned pipe handle; synchronous connect with a
            // null overlapped pointer.
            let connected = unsafe { ConnectNamedPipe(pipe.0, std::ptr::null_mut()) };
            if connected == 0 && last_error() != ERROR_PIPE_CONNECTED {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                eprintln!(
                    "Cyber6Helper: ConnectNamedPipe failed (error {})",
                    last_error()
                );
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
            if shutdown.load(Ordering::SeqCst) {
                break; // wake-up client during shutdown
            }
            serve_client(&pipe, &manager);
            // SAFETY: owned pipe handle, client session finished.
            unsafe { DisconnectNamedPipe(pipe.0) };
            // pipe handle closed by Drop at end of iteration.
        }
        Ok(())
    })();

    shutdown.store(true, Ordering::SeqCst);
    let _ = watchdog.join();
    result
}

fn serve_client(pipe: &PipeHandle, manager: &Arc<Mutex<TunnelManager<WindowsPlatform>>>) {
    let mut stream = PipeStream(pipe);
    loop {
        match read_message::<_, Request>(&mut stream) {
            Ok(Some(req)) => {
                // Identify the requesting user for system-proxy
                // hive targeting. Impersonation is reverted inside
                // client_user_sid before any request handling, so
                // no tunnel operation ever runs as the user.
                let client_sid = system_proxy::client_user_sid(pipe.0);
                let response = match manager.lock() {
                    Ok(mut m) => {
                        if let Some(sid) = &client_sid {
                            m.note_client_sid(sid);
                        }
                        m.handle_request(&req)
                    }
                    Err(_) => {
                        eprintln!("Cyber6Helper: manager mutex poisoned");
                        return;
                    }
                };
                if write_frame(&mut stream, &response).is_err() {
                    return; // client went away
                }
            }
            Ok(None) => return, // clean disconnect
            Err(e) => {
                // Protocol errors never echo config content.
                eprintln!("Cyber6Helper: dropping client: {e}");
                return;
            }
        }
    }
}
