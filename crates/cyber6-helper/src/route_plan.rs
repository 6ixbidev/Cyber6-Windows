//! Pure route/DNS planning for the Windows IP Helper layer.
//!
//! Kept platform-independent so route-entry construction, default
//! route selection and Win32 error classification are unit-tested
//! on Linux; the cfg(windows) platform layer only translates a
//! [`RouteSpec`] into a `MIB_IPFORWARD_ROW2` and calls
//! `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` /
//! `SetIpForwardEntry2`, reads the table with
//! `GetIpForwardTable2`, resolves interfaces with the
//! `ConvertInterface*` family and sets DNS with
//! `SetInterfaceDnsSettings`. No external console tool is spawned
//! anywhere in the connect/teardown path: a shell-out per route
//! (hundreds for MASQUE Iran mode) is slow, locale-fragile, and a
//! hung tool previously burned the whole stage timeout and then
//! got misreported as a teardown-stage failure.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Win32 `ERROR_ALREADY_EXISTS`.
pub const ERROR_ALREADY_EXISTS: u32 = 183;
/// Win32 `ERROR_NOT_FOUND`.
pub const ERROR_NOT_FOUND: u32 = 1168;
/// Win32 `ERROR_OBJECT_ALREADY_EXISTS` — documented return of
/// `CreateIpForwardEntry2` when the entry is already present.
pub const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;

/// One route to install/delete, interface resolved separately by
/// the platform layer (LUID + index). `next_hop` unspecified
/// (0.0.0.0 / ::) means on-link into the chosen interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSpec {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub next_hop: IpAddr,
    pub metric: u32,
}

impl RouteSpec {
    /// Validate family coherence and that `destination` really is
    /// the network address for `prefix_len` (host bits zero), so a
    /// malformed spec fails here instead of as an opaque Win32
    /// `ERROR_INVALID_PARAMETER` at connect time.
    pub fn new(
        destination: IpAddr,
        prefix_len: u8,
        next_hop: IpAddr,
        metric: u32,
    ) -> Result<Self, String> {
        let max = match destination {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return Err(format!("prefix /{prefix_len} too long for {destination}"));
        }
        if destination.is_ipv4() != next_hop.is_ipv4() {
            return Err(format!(
                "route {destination}/{prefix_len} next hop {next_hop} is a different family"
            ));
        }
        if masked(destination, prefix_len) != destination {
            return Err(format!(
                "route destination {destination}/{prefix_len} has host bits set"
            ));
        }
        Ok(RouteSpec {
            destination,
            prefix_len,
            next_hop,
            metric,
        })
    }

    pub fn is_ipv4(&self) -> bool {
        self.destination.is_ipv4()
    }
}

/// `addr` with all bits past `prefix_len` zeroed.
pub fn masked(addr: IpAddr, prefix_len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix_len.min(32)))
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix_len.min(128)))
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// Parse `addr/prefix` (the aggregated Iran exclusion lists are
/// strings from cyber6-core). Host bits are rejected by
/// [`RouteSpec::new`] at construction time, not here.
pub fn parse_cidr(text: &str) -> Result<(IpAddr, u8), String> {
    let (addr, prefix) = text
        .split_once('/')
        .ok_or_else(|| format!("route {text:?} has no /prefix"))?;
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| format!("route {text:?} has an unparsable address"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("route {text:?} has an unparsable prefix"))?;
    Ok((addr, prefix))
}

/// Loop-prevention pin: `server/32` via the physical gateway.
/// IPv4-only, as before: an IPv6-only server fails honestly in
/// the platform layer rather than leaking around the tunnel.
pub fn exclusion_spec(server: Ipv4Addr, gateway: Ipv4Addr) -> RouteSpec {
    RouteSpec {
        destination: IpAddr::V4(server),
        prefix_len: 32,
        next_hop: IpAddr::V4(gateway),
        metric: 1,
    }
}

/// Split-default pair installed on-link into the tunnel adapter.
/// Two /1s beat the physical /0 without replacing it (the
/// exclusion pin and Iran exclusions rely on the physical
/// default staying put).
pub fn split_default_specs() -> [RouteSpec; 2] {
    [
        RouteSpec {
            destination: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            prefix_len: 1,
            next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            metric: 1,
        },
        RouteSpec {
            destination: IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
            prefix_len: 1,
            next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            metric: 1,
        },
    ]
}

/// IPv6 split-default pair (::/1 + 8000::/1) on-link into the
/// tunnel adapter. Without it IPv6 egress bypasses Cyber6
/// entirely via the physical/foreign ::/0 even while Connected
/// (v0.2.4 screenshot: FR IPv6 exit). Installed best-effort:
/// an adapter with no IPv6 stack cannot take these routes and
/// must not fail an otherwise working IPv4 connect.
pub fn split_default_specs_v6() -> [RouteSpec; 2] {
    let mut upper = [0u8; 16];
    upper[0] = 0x80;
    [
        RouteSpec {
            destination: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            prefix_len: 1,
            next_hop: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            metric: 1,
        },
        RouteSpec {
            destination: IpAddr::V6(std::net::Ipv6Addr::from(upper)),
            prefix_len: 1,
            next_hop: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            metric: 1,
        },
    ]
}

/// Build specs for one aggregated exclusion list via `gateway`.
/// Unparsable/incoherent entries are counted, not silently
/// dropped: the caller fails the install (and rolls back) when
/// the count is non-zero, because a partial exclusion set would
/// silently tunnel some destinations that must go direct.
pub fn exclusion_specs(routes: &[String], gateway: IpAddr) -> (Vec<RouteSpec>, usize) {
    let mut specs = Vec::with_capacity(routes.len());
    let mut invalid = 0usize;
    for route in routes {
        match parse_cidr(route).and_then(|(destination, prefix_len)| {
            RouteSpec::new(destination, prefix_len, gateway, 1)
        }) {
            Ok(spec) => specs.push(spec),
            Err(_) => invalid += 1,
        }
    }
    (specs, invalid)
}

/// One row of the OS forward table, reduced to what selection
/// logic needs. The platform layer builds these from
/// `GetIpForwardTable2` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardRow {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub next_hop: IpAddr,
    pub metric: u32,
    pub interface_index: u32,
}

/// Pick the physical default route for `family_v4`: a `/0` row
/// with a real (non-unspecified) gateway, lowest metric wins,
/// interface index breaks ties deterministically. Rows on
/// `exclude_interface` (the tunnel adapter, when it exists) are
/// never the physical egress. `None` = no usable default; the
/// caller fails honestly instead of guessing a gateway.
pub fn select_default_route(
    rows: &[ForwardRow],
    family_v4: bool,
    exclude_interface: Option<u32>,
) -> Option<ForwardRow> {
    rows.iter()
        .copied()
        .filter(|row| {
            row.prefix_len == 0
                && row.destination.is_ipv4() == family_v4
                && row.destination.is_unspecified()
                && row.next_hop.is_ipv4() == family_v4
                && !row.next_hop.is_unspecified()
                && Some(row.interface_index) != exclude_interface
        })
        .min_by_key(|row| (row.metric, row.interface_index))
}

/// Outcome of one create/delete call, classified for
/// idempotency: already-in-the-desired-state is success, never
/// an error the user sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    /// The call changed the table.
    Applied,
    /// Already exists (create) / already absent (delete): the
    /// desired end state, e.g. a stale entry from a crashed
    /// session or a route that died with its adapter.
    AlreadyInDesiredState,
    /// A real Win32 error code.
    Failed(u32),
}

impl RouteOutcome {
    pub fn is_success(self) -> bool {
        !matches!(self, RouteOutcome::Failed(_))
    }
}

/// Classify a `CreateIpForwardEntry2` / `SetIpForwardEntry2`
/// return code.
pub fn classify_create(code: u32) -> RouteOutcome {
    match code {
        0 => RouteOutcome::Applied,
        ERROR_OBJECT_ALREADY_EXISTS | ERROR_ALREADY_EXISTS => RouteOutcome::AlreadyInDesiredState,
        other => RouteOutcome::Failed(other),
    }
}

/// Classify a `DeleteIpForwardEntry2` return code. Deleting a
/// non-existent route is the desired end state, not a failure —
/// teardown must never report it (and never mask the real
/// connect error with it).
pub fn classify_delete(code: u32) -> RouteOutcome {
    match code {
        0 => RouteOutcome::Applied,
        ERROR_NOT_FOUND => RouteOutcome::AlreadyInDesiredState,
        other => RouteOutcome::Failed(other),
    }
}

/// `NameServer` value for `SetInterfaceDnsSettings`:
/// comma-separated servers of one family. An empty list yields
/// the empty string, which clears static servers back to DHCP.
pub fn dns_nameserver_value(servers: &[&str], ipv6: bool) -> Result<String, String> {
    let mut parsed = Vec::with_capacity(servers.len());
    for server in servers {
        let addr: IpAddr = server
            .parse()
            .map_err(|_| format!("DNS server {server:?} is not an IP address"))?;
        if addr.is_ipv4() == ipv6 {
            return Err(format!(
                "DNS server {server} is the wrong family for this stack"
            ));
        }
        parsed.push(addr.to_string());
    }
    Ok(parsed.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn exclusion_and_split_default_specs_are_exact() {
        let pin = exclusion_spec(Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(pin.destination, v4(203, 0, 113, 7));
        assert_eq!(pin.prefix_len, 32);
        assert_eq!(pin.next_hop, v4(192, 168, 1, 1));
        assert_eq!(pin.metric, 1);

        let split = split_default_specs();
        assert_eq!(split[0].destination, v4(0, 0, 0, 0));
        assert_eq!(split[1].destination, v4(128, 0, 0, 0));
        for spec in split {
            assert_eq!(spec.prefix_len, 1);
            // On-link into the tunnel adapter.
            assert_eq!(spec.next_hop, v4(0, 0, 0, 0));
            assert_eq!(spec.metric, 1);
            // Both halves together cover the whole v4 space.
            assert_eq!(masked(spec.destination, spec.prefix_len), spec.destination);
        }
    }

    #[test]
    fn spec_validation_rejects_host_bits_family_mix_and_long_prefix() {
        // Host bits set for the prefix.
        assert!(RouteSpec::new(v4(192, 168, 1, 7), 24, v4(192, 168, 1, 1), 1).is_err());
        assert!(RouteSpec::new(v4(192, 168, 1, 0), 24, v4(192, 168, 1, 1), 1).is_ok());
        // /32 host route is fine; /33 is not.
        assert!(RouteSpec::new(v4(192, 168, 1, 7), 32, v4(192, 168, 1, 1), 1).is_ok());
        assert!(RouteSpec::new(v4(192, 168, 1, 7), 33, v4(192, 168, 1, 1), 1).is_err());
        // Family mix.
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(RouteSpec::new(v4(0, 0, 0, 0), 1, v6, 1).is_err());
        assert!(RouteSpec::new(v6, 129, v6, 1).is_err());
        // IPv6 network address check.
        let net: IpAddr = "2001:db8::".parse().unwrap();
        assert!(RouteSpec::new(net, 32, "fe80::1".parse().unwrap(), 1).is_ok());
        assert!(RouteSpec::new(v6, 32, "fe80::1".parse().unwrap(), 1).is_err());
    }

    #[test]
    fn masked_zeroes_host_bits_both_families() {
        assert_eq!(masked(v4(192, 168, 1, 7), 24), v4(192, 168, 1, 0));
        assert_eq!(masked(v4(192, 168, 1, 7), 0), v4(0, 0, 0, 0));
        assert_eq!(masked(v4(192, 168, 1, 7), 32), v4(192, 168, 1, 7));
        let v6: IpAddr = "2001:db8:abcd::1".parse().unwrap();
        assert_eq!(masked(v6, 32), "2001:db8::".parse::<IpAddr>().unwrap());
        assert_eq!(masked(v6, 0), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    }

    #[test]
    fn exclusion_specs_parse_aggregated_lists_and_count_invalid() {
        let routes = vec![
            "5.0.0.0/16".to_string(),
            "185.0.0.0/16".to_string(),
            "not-a-route".to_string(),
            "10.0.0.1/16".to_string(), // host bits: invalid
        ];
        let (specs, invalid) = exclusion_specs(&routes, v4(192, 168, 1, 1));
        assert_eq!(specs.len(), 2);
        assert_eq!(invalid, 2);
        assert!(specs
            .iter()
            .all(|s| s.prefix_len == 16 && s.next_hop == v4(192, 168, 1, 1) && s.metric == 1));

        let v6_routes = vec!["2001:db8::/32".to_string(), "::1/128".to_string()];
        let gw6: IpAddr = "fe80::1".parse().unwrap();
        let (specs, invalid) = exclusion_specs(&v6_routes, gw6);
        assert_eq!(invalid, 0);
        assert_eq!(specs.len(), 2);
        assert!(specs.iter().all(|s| !s.is_ipv4() && s.next_hop == gw6));
    }

    #[test]
    fn default_route_selection_lowest_metric_excludes_tunnel_and_onlink() {
        let rows = [
            ForwardRow {
                destination: v4(0, 0, 0, 0),
                prefix_len: 0,
                next_hop: v4(10, 0, 0, 1),
                metric: 35,
                interface_index: 9,
            },
            ForwardRow {
                destination: v4(0, 0, 0, 0),
                prefix_len: 0,
                next_hop: v4(192, 168, 1, 1),
                metric: 25,
                interface_index: 12,
            },
            // On-link default (no gateway): unusable for pinning.
            ForwardRow {
                destination: v4(0, 0, 0, 0),
                prefix_len: 0,
                next_hop: v4(0, 0, 0, 0),
                metric: 1,
                interface_index: 3,
            },
            // Split-default half must not be mistaken for a default.
            ForwardRow {
                destination: v4(0, 0, 0, 0),
                prefix_len: 1,
                next_hop: v4(0, 0, 0, 0),
                metric: 1,
                interface_index: 20,
            },
        ];
        let picked = select_default_route(&rows, true, None).unwrap();
        assert_eq!(picked.next_hop, v4(192, 168, 1, 1));
        assert_eq!(picked.interface_index, 12);
        // Excluding that interface (tunnel) falls to the next best.
        let picked = select_default_route(&rows, true, Some(12)).unwrap();
        assert_eq!(picked.next_hop, v4(10, 0, 0, 1));
        // No v6 rows at all.
        assert_eq!(select_default_route(&rows, false, None), None);
        assert_eq!(select_default_route(&[], true, None), None);
    }

    #[test]
    fn default_route_selection_ipv6_link_local_gateway() {
        let gw: IpAddr = "fe80::1".parse().unwrap();
        let rows = [ForwardRow {
            destination: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix_len: 0,
            next_hop: gw,
            metric: 256,
            interface_index: 9,
        }];
        let picked = select_default_route(&rows, false, Some(20)).unwrap();
        assert_eq!(picked.next_hop, gw);
        assert_eq!(picked.interface_index, 9);
    }

    #[test]
    fn error_classification_is_idempotent() {
        assert_eq!(classify_create(0), RouteOutcome::Applied);
        assert_eq!(
            classify_create(ERROR_OBJECT_ALREADY_EXISTS),
            RouteOutcome::AlreadyInDesiredState
        );
        assert_eq!(
            classify_create(ERROR_ALREADY_EXISTS),
            RouteOutcome::AlreadyInDesiredState
        );
        assert_eq!(classify_create(87), RouteOutcome::Failed(87));
        assert!(classify_create(ERROR_OBJECT_ALREADY_EXISTS).is_success());
        assert!(!classify_create(5).is_success());

        assert_eq!(classify_delete(0), RouteOutcome::Applied);
        // Deleting a non-existent route: desired end state.
        assert_eq!(
            classify_delete(ERROR_NOT_FOUND),
            RouteOutcome::AlreadyInDesiredState
        );
        assert!(classify_delete(ERROR_NOT_FOUND).is_success());
        assert_eq!(classify_delete(87), RouteOutcome::Failed(87));
        // Not-found is NOT success for create, already-exists is
        // NOT success for delete: classification is per-operation.
        assert_eq!(
            classify_create(ERROR_NOT_FOUND),
            RouteOutcome::Failed(ERROR_NOT_FOUND)
        );
        assert_eq!(
            classify_delete(ERROR_OBJECT_ALREADY_EXISTS),
            RouteOutcome::Failed(ERROR_OBJECT_ALREADY_EXISTS)
        );
    }

    #[test]
    fn dns_nameserver_value_joins_validates_and_clears() {
        assert_eq!(
            dns_nameserver_value(&["1.1.1.1", "1.0.0.1"], false).unwrap(),
            "1.1.1.1,1.0.0.1"
        );
        assert_eq!(
            dns_nameserver_value(&["2606:4700:4700::1111"], true).unwrap(),
            "2606:4700:4700::1111"
        );
        // Empty = clear static servers (back to DHCP).
        assert_eq!(dns_nameserver_value(&[], false).unwrap(), "");
        assert_eq!(dns_nameserver_value(&[], true).unwrap(), "");
        // Wrong family / garbage rejected before any Win32 call.
        assert!(dns_nameserver_value(&["1.1.1.1"], true).is_err());
        assert!(dns_nameserver_value(&["2606:4700:4700::1111"], false).is_err());
        assert!(dns_nameserver_value(&["dns.example"], false).is_err());
    }
}
