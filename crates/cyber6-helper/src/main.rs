#![cfg_attr(windows, windows_subsystem = "windows")]
//! Cyber6Helper.exe entry point.
//!
//! GUI subsystem on Windows: the service and the elevated
//! `--install-service` run must never flash a console window
//! (user report 2026-12-10). `--console` debugging therefore
//! has no visible stderr; use the app LOG view instead.
//!
//! - No arguments: run as the `Cyber6Helper` Windows service
//!   (launched by the SCM as SYSTEM).
//! - `--console`: foreground pipe server for debugging on Windows.
//! - Non-Windows: prints an honest unsupported message and exits
//!   non-zero. There is no fake tunnel anywhere.

fn main() {
    #[cfg(windows)]
    {
        let console = std::env::args().any(|a| a == "--console");
        let install = std::env::args().any(|a| a == "--install-service");
        let result = if install {
            cyber6_helper::windows::service::install_service()
        } else if console {
            cyber6_helper::windows::service::run_console()
        } else {
            cyber6_helper::windows::service::run_service()
        };
        if let Err(e) = result {
            eprintln!("Cyber6Helper: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "Cyber6Helper is a Windows service; on this platform every \
             tunnel operation is unsupported and no tunnel exists."
        );
        std::process::exit(1);
    }
}
