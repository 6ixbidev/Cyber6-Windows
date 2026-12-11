//! Physical-network change detection (user rule, Android parity):
//! whenever the network or operator changes, WireGuard/MASQUE
//! re-scan from scratch (ignoring the 24 h auto-scan rule) and
//! V2Ray re-checks Smart — gated on AUTO-SCAN / SMART being on;
//! toggles off = stay on the current config.
//!
//! This module is the pure, testable half: a fingerprint of the
//! PHYSICAL link only (own TUN adapter never contributes), a
//! debouncer so adapter flaps during a switch do not fire, and
//! the policy mapping a confirmed change to an action. The
//! Windows sampling + recovery execution live in the app shell.

use crate::models::Family;

/// Fingerprint of the physical network carrying the tunnel.
/// `operator` is the direct ISP name when known; an unknown
/// operator never counts as a change by itself (a lookup
/// starting to succeed is not a network change).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkFingerprint {
    /// "Wi-Fi" / "Ethernet" / "Mobile" / "Offline".
    pub mode: Option<String>,
    /// Physical adapter friendly name (never the TUN adapter).
    pub adapter: Option<String>,
    /// Default gateway IPv4 of the physical adapter.
    pub gateway: Option<String>,
    /// Local IPv4 of the physical adapter.
    pub local_ipv4: Option<String>,
    /// Direct operator/ISP (shortened), when resolved.
    pub operator: Option<String>,
}

impl NetworkFingerprint {
    pub fn is_offline(&self) -> bool {
        self.mode.as_deref() == Some("Offline") || self.gateway.is_none()
    }

    /// Human-readable one-liner for the LOG trigger line.
    pub fn describe(&self) -> String {
        format!(
            "{} via {} gw {} ip {} operator {}",
            self.mode.as_deref().unwrap_or("?"),
            self.adapter.as_deref().unwrap_or("?"),
            self.gateway.as_deref().unwrap_or("-"),
            self.local_ipv4.as_deref().unwrap_or("-"),
            self.operator.as_deref().unwrap_or("?"),
        )
    }

    /// Meaningful difference vs `other`. Operator counts only
    /// when BOTH sides know it and they differ.
    pub fn differs_from(&self, other: &NetworkFingerprint) -> bool {
        if self.mode != other.mode
            || self.adapter != other.adapter
            || self.gateway != other.gateway
            || self.local_ipv4 != other.local_ipv4
        {
            return true;
        }
        match (&self.operator, &other.operator) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        }
    }
}

/// What a confirmed network/operator change should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkChangeAction {
    /// WG/MASQUE + AUTO-SCAN on: re-scan from scratch
    /// (24 h rule ignored) and reconnect with the winner.
    RescanAndReconnect,
    /// V2Ray + SMART on: Smart re-check (ping current +
    /// candidates; switch only if the current config failed).
    SmartRecheck,
    /// Toggle off (or not connected): stay on the same config.
    Stay,
    /// Network went away: wait for it to come back; the
    /// returning fingerprint is judged against the old one.
    WaitForNetwork,
}

pub fn network_change_action(
    family: Family,
    smart_on: bool,
    auto_scan_on: bool,
    connected: bool,
    new_fingerprint: &NetworkFingerprint,
) -> NetworkChangeAction {
    if new_fingerprint.is_offline() {
        return NetworkChangeAction::WaitForNetwork;
    }
    if !connected {
        return NetworkChangeAction::Stay;
    }
    match family {
        Family::V2ray if smart_on => NetworkChangeAction::SmartRecheck,
        Family::WireGuard | Family::Masque if auto_scan_on => {
            NetworkChangeAction::RescanAndReconnect
        }
        _ => NetworkChangeAction::Stay,
    }
}

/// Debounced change detector: a new fingerprint must be seen
/// `required_samples` times in a row before it replaces the
/// baseline and fires. The first sample only sets the baseline.
/// While offline, the pre-offline baseline is kept so the
/// returning network is compared against it (same network back
/// = no trigger; different network = trigger).
#[derive(Debug, Clone)]
pub struct NetworkWatch {
    baseline: Option<NetworkFingerprint>,
    candidate: Option<NetworkFingerprint>,
    candidate_samples: u32,
    required_samples: u32,
    offline_reported: bool,
}

impl NetworkWatch {
    pub fn new(required_samples: u32) -> Self {
        NetworkWatch {
            baseline: None,
            candidate: None,
            candidate_samples: 0,
            required_samples: required_samples.max(1),
            offline_reported: false,
        }
    }

    pub fn baseline(&self) -> Option<&NetworkFingerprint> {
        self.baseline.as_ref()
    }

    /// Feed one sample. Returns Some((old, new)) exactly once
    /// per confirmed change (including going offline, once).
    pub fn sample(
        &mut self,
        fp: NetworkFingerprint,
    ) -> Option<(NetworkFingerprint, NetworkFingerprint)> {
        let Some(baseline) = self.baseline.clone() else {
            // First sample ever: baseline only, never a trigger.
            // An offline first sample still baselines so a later
            // online network is a (disconnected = Stay) change.
            self.baseline = Some(fp);
            return None;
        };
        if fp.is_offline() {
            self.candidate = None;
            self.candidate_samples = 0;
            if baseline.is_offline() || self.offline_reported {
                return None;
            }
            self.offline_reported = true;
            return Some((baseline, fp));
        }
        self.offline_reported = false;
        if !fp.differs_from(&baseline) {
            // Same network (operator may have just become known:
            // absorb it into the baseline silently).
            if baseline.operator.is_none() && fp.operator.is_some() {
                self.baseline = Some(fp);
            }
            self.candidate = None;
            self.candidate_samples = 0;
            return None;
        }
        match &self.candidate {
            Some(c) if !fp.differs_from(c) => {
                self.candidate_samples += 1;
                // Keep the freshest operator knowledge.
                if fp.operator.is_some() {
                    self.candidate = Some(fp.clone());
                }
            }
            _ => {
                self.candidate = Some(fp.clone());
                self.candidate_samples = 1;
            }
        }
        if self.candidate_samples >= self.required_samples {
            let new = self.candidate.take().expect("candidate set");
            self.candidate_samples = 0;
            self.baseline = Some(new.clone());
            return Some((baseline, new));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(mode: &str, gw: &str, ip: &str, op: Option<&str>) -> NetworkFingerprint {
        NetworkFingerprint {
            mode: Some(mode.to_string()),
            adapter: Some("Wi-Fi".to_string()),
            gateway: Some(gw.to_string()),
            local_ipv4: Some(ip.to_string()),
            operator: op.map(str::to_string),
        }
    }

    #[test]
    fn first_sample_baselines_without_trigger() {
        let mut w = NetworkWatch::new(2);
        assert!(w
            .sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", None))
            .is_none());
        assert!(w
            .sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", None))
            .is_none());
    }

    #[test]
    fn change_fires_once_after_debounce() {
        let mut w = NetworkWatch::new(2);
        w.sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", Some("MCI")));
        // One differing sample = flap, no fire yet.
        assert!(w
            .sample(fp("Wi-Fi", "10.0.0.1", "10.0.0.5", Some("Irancell")))
            .is_none());
        // Second consecutive = confirmed change, fires once.
        let (old, new) = w
            .sample(fp("Wi-Fi", "10.0.0.1", "10.0.0.5", Some("Irancell")))
            .expect("confirmed change");
        assert_eq!(old.gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(new.operator.as_deref(), Some("Irancell"));
        assert!(w
            .sample(fp("Wi-Fi", "10.0.0.1", "10.0.0.5", Some("Irancell")))
            .is_none());
    }

    #[test]
    fn flap_back_to_baseline_never_fires() {
        let mut w = NetworkWatch::new(2);
        w.sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", None));
        assert!(w
            .sample(fp("Ethernet", "10.0.0.1", "10.0.0.5", None))
            .is_none());
        assert!(w
            .sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", None))
            .is_none());
        assert!(w
            .sample(fp("Ethernet", "10.0.0.1", "10.0.0.5", None))
            .is_none());
    }

    #[test]
    fn operator_only_change_fires_but_unknown_does_not() {
        let mut w = NetworkWatch::new(1);
        w.sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", None));
        // Operator becoming known is not a change.
        assert!(w
            .sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", Some("MCI")))
            .is_none());
        // Operator actually changing is.
        assert!(w
            .sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", Some("Shatel")))
            .is_some());
    }

    #[test]
    fn offline_waits_and_returning_network_is_compared() {
        let mut w = NetworkWatch::new(1);
        w.sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", Some("MCI")));
        let offline = NetworkFingerprint {
            mode: Some("Offline".to_string()),
            ..Default::default()
        };
        let (_, new) = w.sample(offline.clone()).expect("offline reported once");
        assert!(new.is_offline());
        assert!(w.sample(offline).is_none());
        // Same network returns: no trigger.
        assert!(w
            .sample(fp("Wi-Fi", "192.168.1.1", "192.168.1.5", Some("MCI")))
            .is_none());
        // Different network after offline: trigger.
        let offline = NetworkFingerprint {
            mode: Some("Offline".to_string()),
            ..Default::default()
        };
        assert!(w.sample(offline).is_some());
        assert!(w
            .sample(fp("Mobile", "172.20.10.1", "172.20.10.2", Some("Irancell")))
            .is_some());
    }

    #[test]
    fn policy_gates_on_toggles_and_connection() {
        let online = fp("Wi-Fi", "10.0.0.1", "10.0.0.5", Some("MCI"));
        assert_eq!(
            network_change_action(Family::WireGuard, false, true, true, &online),
            NetworkChangeAction::RescanAndReconnect
        );
        assert_eq!(
            network_change_action(Family::Masque, false, true, true, &online),
            NetworkChangeAction::RescanAndReconnect
        );
        assert_eq!(
            network_change_action(Family::Masque, false, false, true, &online),
            NetworkChangeAction::Stay
        );
        assert_eq!(
            network_change_action(Family::V2ray, true, false, true, &online),
            NetworkChangeAction::SmartRecheck
        );
        assert_eq!(
            network_change_action(Family::V2ray, false, true, true, &online),
            NetworkChangeAction::Stay
        );
        assert_eq!(
            network_change_action(Family::V2ray, true, true, false, &online),
            NetworkChangeAction::Stay
        );
        let offline = NetworkFingerprint {
            mode: Some("Offline".to_string()),
            ..Default::default()
        };
        assert_eq!(
            network_change_action(Family::Masque, true, true, true, &offline),
            NetworkChangeAction::WaitForNetwork
        );
    }
}
