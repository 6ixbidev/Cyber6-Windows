use std::path::PathBuf;

fn main() {
    // Built-in Cyber6 subscription link injection (release packaging).
    // Source of truth, in order:
    //   1. CYBER6_BUILTIN_SUBSCRIPTION_URL environment variable
    //   2. ../release-config.local.json {"builtinSubscriptionUrl": "..."}
    //      (git-ignored, local to the packaging machine)
    // The value is never printed here and never lives in tracked
    // source. Absent = empty string; the app then reports an honest
    // "not configured" error when the built-in sub update is tapped.
    println!("cargo:rerun-if-env-changed=CYBER6_BUILTIN_SUBSCRIPTION_URL");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let local_config = manifest_dir.join("../release-config.local.json");
    println!("cargo:rerun-if-changed={}", local_config.display());

    let mut url = std::env::var("CYBER6_BUILTIN_SUBSCRIPTION_URL").unwrap_or_default();
    if url.trim().is_empty() {
        if let Ok(text) = std::fs::read_to_string(&local_config) {
            // Minimal extraction without a JSON dependency in build.rs:
            // find the builtinSubscriptionUrl string value.
            if let Some(start) = text.find("\"builtinSubscriptionUrl\"") {
                let rest = &text[start..];
                if let Some(colon) = rest.find(':') {
                    let rest = rest[colon + 1..].trim_start();
                    if let Some(stripped) = rest.strip_prefix('"') {
                        if let Some(end) = stripped.find('"') {
                            url = stripped[..end].to_string();
                        }
                    }
                }
            }
        }
    }
    println!(
        "cargo:rustc-env=CYBER6_BUILTIN_SUBSCRIPTION_URL={}",
        url.trim()
    );

    tauri_build::build()
}
