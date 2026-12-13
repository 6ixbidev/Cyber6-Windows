//! Bind the core's own outbound sockets to the physical
//! interface before spawn (TUN mode only).
//!
//! Why this exists: on Android the core process is excluded
//! from its own VPN by UID (`addDisallowedApplication`), so
//! every socket the core opens — the proxy connection, the
//! `direct`/`freedom` dials for Iranian/custom-direct
//! destinations, the Iran/bootstrap/custom-direct DNS
//! exchanges — takes the physical network and can never loop
//! into the TUN it carries. Windows has no per-process route
//! exclusion: the helper's split-default routes capture by
//! destination, so an unbound core dial to an Iranian (or
//! any direct) address re-enters the TUN, comes back into
//! the core as a fresh connection, matches the same direct
//! rule, and loops until it times out. Only the proxy
//! server's own IP was pinned out by route, which is why
//! foreign proxy traffic worked while Iran-mode direct —
//! including the `dns-iran` resolver query itself — did not.
//!
//! The Windows equivalent of Android's self-exclusion is
//! interface binding, applied here at spawn time because
//! only the helper knows which interface owns the physical
//! default route at that moment (the app generates the
//! config before the helper resolves the gateway, and the
//! physical interface can change between sessions):
//! - Xray: `streamSettings.sockopt.interface = <alias>` on
//!   the proxy and freedom outbounds (supported on Windows
//!   by the pinned core; the DNS module's queries ride those
//!   outbounds by routing tag, so they are covered too).
//! - sing-box: `route.default_interface = <alias>`, with
//!   `auto_detect_interface` removed (it would take
//!   precedence, and its detection can pick the TUN adapter
//!   itself once the split-default routes are in). This
//!   binds the direct outbound, the proxy outbound/endpoint
//!   dialer and the no-detour DNS transports (iran /
//!   bootstrap / custom-direct) to the physical NIC.
//!
//! MASQUE (usque) needs no binding: its endpoint IP is
//! pinned by route and direct traffic is OS-routed around
//! the adapter by the Iran exclusion routes. Proxy mode
//! needs none either: no TUN routes exist to loop into.
//!
//! The transform is pure JSON-in/JSON-out so it is unit
//! tested on Linux; the platform layer supplies the alias
//! and writes the result as the core config. Config content
//! is secret-bearing: errors here name shapes, never values.

use cyber6_core::models::Engine;
use serde_json::{json, Map, Value};

/// Return `config_json` with physical-interface binding
/// applied for `engine`. Errors (never a silently unbound
/// config) when the document does not have the shape the
/// generator emits: an unbound TUN core loops its direct
/// traffic, which is worse than a failed connect.
pub fn bind_core_to_interface(
    engine: Engine,
    config_json: &str,
    interface_alias: &str,
) -> Result<String, String> {
    let alias = interface_alias.trim();
    if alias.is_empty() {
        return Err("physical interface alias is empty; cannot bind core outbounds".into());
    }
    let mut root: Value = serde_json::from_str(config_json)
        .map_err(|e| format!("core config is not valid JSON: {e}"))?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "core config root is not an object".to_string())?;
    match engine {
        Engine::Xray => bind_xray(obj, alias)?,
        Engine::SingBox => bind_singbox(obj, alias)?,
        Engine::Usque => {
            return Err("usque config has no outbound binding to apply".into());
        }
    }
    serde_json::to_string(&root).map_err(|e| format!("cannot re-serialise core config: {e}"))
}

fn bind_xray(root: &mut Map<String, Value>, alias: &str) -> Result<(), String> {
    let outbounds = root
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| "xray config has no outbounds array".to_string())?;
    let mut bound = 0usize;
    for outbound in outbounds.iter_mut() {
        let Some(outbound) = outbound.as_object_mut() else {
            continue;
        };
        // Only dialling outbounds get bound. blackhole / dns /
        // loopback never open a physical socket, and putting
        // streamSettings on them is at best noise.
        let protocol = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !matches!(
            protocol,
            "vless" | "vmess" | "trojan" | "shadowsocks" | "freedom"
        ) {
            continue;
        }
        let stream = outbound
            .entry("streamSettings".to_string())
            .or_insert_with(|| json!({}));
        let stream = stream
            .as_object_mut()
            .ok_or_else(|| "xray outbound streamSettings is not an object".to_string())?;
        let sockopt = stream
            .entry("sockopt".to_string())
            .or_insert_with(|| json!({}));
        let sockopt = sockopt
            .as_object_mut()
            .ok_or_else(|| "xray outbound sockopt is not an object".to_string())?;
        sockopt.insert("interface".to_string(), json!(alias));
        bound += 1;
    }
    if bound == 0 {
        return Err("xray config has no dialling outbound to bind".into());
    }
    Ok(())
}

fn bind_singbox(root: &mut Map<String, Value>, alias: &str) -> Result<(), String> {
    let route = root
        .get_mut("route")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "sing-box config has no route object".to_string())?;
    // auto_detect_interface takes precedence over
    // default_interface in the core, and its detection can
    // settle on the TUN adapter once split-default routes
    // exist — remove it so the physical binding is the one
    // that applies.
    route.remove("auto_detect_interface");
    route.insert("default_interface".to_string(), json!(alias));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xray_binds_proxy_and_freedom_preserving_stream_settings() {
        let config = r#"{
            "outbounds": [
                {"tag":"proxy","protocol":"vless",
                 "streamSettings":{"network":"tcp","security":"reality",
                                   "sockopt":{"tcpNoDelay":true}}},
                {"tag":"direct","protocol":"freedom"},
                {"tag":"dns-out","protocol":"dns"},
                {"tag":"block","protocol":"blackhole"},
                {"tag":"api","protocol":"loopback"}
            ]
        }"#;
        let out = bind_core_to_interface(Engine::Xray, config, "Wi-Fi").unwrap();
        let cfg: Value = serde_json::from_str(&out).unwrap();
        let proxy = &cfg["outbounds"][0];
        assert_eq!(proxy["streamSettings"]["sockopt"]["interface"], "Wi-Fi");
        // Existing stream settings survive untouched.
        assert_eq!(proxy["streamSettings"]["network"], "tcp");
        assert_eq!(proxy["streamSettings"]["security"], "reality");
        assert_eq!(proxy["streamSettings"]["sockopt"]["tcpNoDelay"], true);
        assert_eq!(
            cfg["outbounds"][1]["streamSettings"]["sockopt"]["interface"],
            "Wi-Fi"
        );
        // Non-dialling outbounds gain no streamSettings.
        for i in 2..5 {
            assert!(cfg["outbounds"][i].get("streamSettings").is_none());
        }
    }

    #[test]
    fn singbox_sets_default_interface_and_drops_auto_detect() {
        let config = r#"{
            "route": {"rules": [], "final": "proxy",
                      "auto_detect_interface": true,
                      "default_domain_resolver": {"server": "local"}}
        }"#;
        let out = bind_core_to_interface(Engine::SingBox, config, "Ethernet").unwrap();
        let cfg: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(cfg["route"]["default_interface"], "Ethernet");
        assert!(cfg["route"].get("auto_detect_interface").is_none());
        assert_eq!(cfg["route"]["final"], "proxy");
    }

    #[test]
    fn malformed_configs_error_instead_of_spawning_unbound() {
        assert!(bind_core_to_interface(Engine::Xray, "not json", "Wi-Fi").is_err());
        assert!(bind_core_to_interface(Engine::Xray, "{}", "Wi-Fi").is_err());
        assert!(bind_core_to_interface(Engine::Xray, r#"{"outbounds":[]}"#, "Wi-Fi").is_err());
        assert!(bind_core_to_interface(Engine::SingBox, "{}", "Wi-Fi").is_err());
        assert!(bind_core_to_interface(Engine::Usque, "{}", "Wi-Fi").is_err());
        assert!(bind_core_to_interface(Engine::Xray, "{}", "  ").is_err());
    }
}
