//! Cyber6 core library — platform-independent logic shared by the
//! Tauri desktop app and the future Windows privileged helper service.
//! Everything here is unit-testable without Windows, a tunnel, or the
//! external core binaries.

pub mod adblock;
pub mod cloudflare;
pub mod export;
pub mod generate;
pub mod geo;
pub mod health;
pub mod ipclean;
pub mod iran_data;
pub mod models;
pub mod netwatch;
pub mod parser;
pub mod ping;
pub mod process;
pub mod scanner;
pub mod smart;
pub mod speedtest;
pub mod storage;
pub mod subscriptions;
pub mod supervisor;
pub mod update;
pub mod usage;

pub use generate::{
    generate_singbox, generate_usque, generate_xray, server_endpoint, GenOptions, Mode,
};
pub use health::{transition, ConnEvent, ConnState, HealthTracker};
pub use models::{
    AppData, Engine, Family, Profile, Protocol, Settings, Subscription, TlsFragmentMode,
    BUILTIN_SUBSCRIPTION_ID,
};
pub use parser::{parse_link, parse_subscription_body, parse_wireguard_conf};
