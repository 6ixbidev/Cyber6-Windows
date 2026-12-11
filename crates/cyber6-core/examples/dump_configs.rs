//! Rig tool: dump generated core configs for synthetic profiles so
//! they can be validated with the pinned Linux core builds
//! (`xray run -test -config <file>`, `sing-box check -c <file>`).
//! Synthetic data only — no real credentials, keys, or links.
//!
//! Matrix: every family (VLESS Reality, VLESS WS+TLS, VMess,
//! Trojan, Shadowsocks, Hysteria2, TUIC, AmneziaWG) × TUN/Proxy
//! × {Iran on (plain names, as before), Iran off, Iran on +
//! custom routing above it + Share VPN LAN inbounds + TLS
//! fragmentation Strong (Mild for the WS profile)}. MASQUE has
//! no core config to validate here (usque document; Iran/share
//! are helper/app-side, see `iran_data` module docs).
use cyber6_core::generate::{generate_singbox, generate_xray, GenOptions, Mode};
use cyber6_core::models::{RouteAction, RouteKind, RoutingRule, TlsFragmentMode};
use cyber6_core::parser::{parse_link, parse_wireguard_conf};
use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("output dir"));
    std::fs::create_dir_all(&dir).unwrap();
    let uuid = "11111111-2222-3333-4444-555555555555";
    // VMess link body is base64 JSON; build it from a synthetic
    // document so no opaque blob sits in source.
    let vmess_json = format!(
        r#"{{"v":"2","ps":"t","add":"srv.example.com","port":"443","id":"{uuid}","aid":"0","scy":"auto","net":"ws","type":"none","host":"srv.example.com","path":"/ws","tls":"tls","sni":"srv.example.com"}}"#
    );
    let vmess_link = format!("vmess://{}", base64_encode(vmess_json.as_bytes()));
    let links: Vec<(&str, String)> = vec![
        ("vless-reality", format!("vless://{uuid}@srv.example.com:443?security=reality&sni=cdn.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab&flow=xtls-rprx-vision&type=tcp#t")),
        ("vless-ws-tls", format!("vless://{uuid}@srv.example.com:443?security=tls&sni=srv.example.com&type=ws&host=srv.example.com&path=%2Fws#t")),
        ("vmess-ws-tls", vmess_link),
        ("trojan", "trojan://secretpw@srv.example.com:443?sni=srv.example.com#t".into()),
        ("shadowsocks", "ss://YWVzLTI1Ni1nY206c2VjcmV0cHc=@srv.example.com:8388#t".into()),
        ("hysteria2", "hy2://secretpw@srv.example.com:8443?sni=srv.example.com#t".into()),
        ("tuic", format!("tuic://{uuid}:secretpw@srv.example.com:443?congestion_control=bbr&sni=srv.example.com#t")),
    ];
    let custom_rules = vec![
        RoutingRule {
            kind: RouteKind::Domain,
            value: "example.ir".into(),
            action: RouteAction::Proxy,
        },
        RoutingRule {
            kind: RouteKind::Domain,
            value: "bank.example".into(),
            action: RouteAction::Direct,
        },
        RoutingRule {
            kind: RouteKind::Ip,
            value: "203.0.113.0/24".into(),
            action: RouteAction::Block,
        },
    ];
    let mut count = 0;
    for mode in [Mode::Tun, Mode::Proxy] {
        let suffix = if mode == Mode::Tun { "tun" } else { "proxy" };
        // (variant suffix, options template); fragmentation is
        // set per profile below for the full variant.
        let variants: Vec<(&str, GenOptions)> = vec![
            (
                "",
                GenOptions {
                    mode,
                    iran_mode: true,
                    ..Default::default()
                },
            ),
            (
                "-iran-off",
                GenOptions {
                    mode,
                    iran_mode: false,
                    ..Default::default()
                },
            ),
            (
                "-full",
                GenOptions {
                    mode,
                    iran_mode: true,
                    routing_rules: custom_rules.clone(),
                    share_lan: true,
                    share_http: true,
                    tls_fragment: TlsFragmentMode::Strong,
                    ..Default::default()
                },
            ),
        ];
        for (variant, base_opts) in &variants {
            for (name, link) in &links {
                let profile = parse_link(link).unwrap();
                let mut opts = base_opts.clone();
                if *variant == "-full" && *name == "vless-ws-tls" {
                    opts.tls_fragment = TlsFragmentMode::Mild;
                }
                let cfg = match profile.engine() {
                    cyber6_core::Engine::Xray => generate_xray(&profile, &opts),
                    _ => generate_singbox(&profile, &opts),
                }
                .unwrap_or_else(|e| panic!("{name}{variant}-{suffix}: {e}"));
                std::fs::write(
                    dir.join(format!("{name}{variant}-{suffix}.json")),
                    cfg.to_string(),
                )
                .unwrap();
                count += 1;
            }
            let wg = parse_wireguard_conf("wg", "[Interface]\nPrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nS2 = 20\nH1 = 123456\nH2 = 234567\nH3 = 345678\nH4 = 456789\n\n[Peer]\nPublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\nEndpoint = srv.example.com:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n").unwrap();
            let cfg = generate_singbox(&wg, base_opts).unwrap();
            std::fs::write(
                dir.join(format!("awg{variant}-{suffix}.json")),
                cfg.to_string(),
            )
            .unwrap();
            count += 1;
        }
    }
    println!("wrote {count} configs to {}", dir.display());
}

/// Minimal standard base64 encoder (example-only, synthetic data).
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
