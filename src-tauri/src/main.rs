// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Single binary, dual mode: no args = UI; `--helper-service`
//! = privileged Windows service; `--install-service` = elevated
//! self-install of that service. There is no Cyber6Helper.exe.

fn main() {
    if let Some(code) = cyber6_windows_lib::run_helper_mode() {
        std::process::exit(code);
    }
    cyber6_windows_lib::run()
}
