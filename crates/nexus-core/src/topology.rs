use crate::fingerprint::ServiceFingerprintMatcher;
use crate::models::{HostRecord, HostStatus};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TopologyRole {
    GatewayOrInfrastructure,
    TrustedCoreNode,
    ActiveWorkstationOrServer,
    RogueOrUntrustedAnomaly,
    StaleHistoricalAsset,
}

impl TopologyRole {
    pub fn label(&self) -> &'static str {
        match self {
            TopologyRole::GatewayOrInfrastructure => "GATEWAY & INFRASTRUCTURE",
            TopologyRole::TrustedCoreNode => "TRUSTED SOVEREIGN CORE",
            TopologyRole::ActiveWorkstationOrServer => "ACTIVE SUBNET ASSETS",
            TopologyRole::RogueOrUntrustedAnomaly => "ROGUE / UNTRUSTED ANOMALIES",
            TopologyRole::StaleHistoricalAsset => "STALE / OFFLINE RECORDS",
        }
    }
}

/// Scrubs raw ANSI escape sequences (`\x1b[...`, `\x1b]...`) and unprintable control characters
/// from untrusted network strings (hostnames, vendor strings, banners) to prevent terminal log poisoning.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(&next) = chars.peek() {
                if next == '[' {
                    chars.next();
                    // Consume CSI sequence until final byte (0x40..=0x7E)
                    while let Some(&csi_c) = chars.peek() {
                        chars.next();
                        if ('\x40'..='\x7e').contains(&csi_c) {
                            break;
                        }
                    }
                    continue;
                } else if next == ']' {
                    chars.next();
                    // Consume OSC sequence until BEL (\x07) or ST (\x1b\\)
                    while let Some(osc_c) = chars.next() {
                        if osc_c == '\x07' {
                            break;
                        }
                        if osc_c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                    continue;
                }
            }
            continue;
        }

        if c.is_control() {
            continue;
        }

        out.push(c);
    }

    out
}

/// Classifies a host into its topological tier within the subnet.
pub fn classify_host_role(host: &HostRecord) -> TopologyRole {
    if host.status == HostStatus::Rogue {
        return TopologyRole::RogueOrUntrustedAnomaly;
    }
    if host.status == HostStatus::Stale {
        return TopologyRole::StaleHistoricalAsset;
    }

    let is_gateway_ip = match host.ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[3] == 1 || octets[3] == 254
        }
        IpAddr::V6(_) => false,
    };

    let has_dns_port = host.open_ports.contains(&53);
    if is_gateway_ip || has_dns_port {
        return TopologyRole::GatewayOrInfrastructure;
    }

    if host.status == HostStatus::Trusted {
        return TopologyRole::TrustedCoreNode;
    }

    TopologyRole::ActiveWorkstationOrServer
}

pub struct SubnetTopologyGraph;

impl SubnetTopologyGraph {
    /// Renders a hierarchical, deterministic ASCII/Unicode tree graph of the subnet topology,
    /// grouped by topological role, with sanitized hostnames, MACs, OUI vendors, RTT latencies, and service names.
    pub fn render_ascii_tree(subnet_cidr: &str, node_label: &str, hosts: &[HostRecord]) -> String {
        let clean_cidr = sanitize_terminal_text(subnet_cidr);
        let clean_node = sanitize_terminal_text(node_label);

        let mut out = String::new();
        out.push_str("========================================================================================\n");
        out.push_str(&format!(
            "🕸️  NEXUS-RECON : SUBNET TOPOLOGY GRAPH (Commander: {} | CIDR: {})\n",
            clean_node, clean_cidr
        ));
        out.push_str("========================================================================================\n");
        out.push_str(&format!(
            "📡 [SUBNET ROOT: {}] ({} discovered nodes)\n",
            clean_cidr,
            hosts.len()
        ));

        if hosts.is_empty() {
            out.push_str(" └── (No active hosts discovered in subnet)\n");
            return out;
        }

        let mut grouped: BTreeMap<TopologyRole, Vec<HostRecord>> = BTreeMap::new();
        for h in hosts {
            let role = classify_host_role(h);
            grouped.entry(role).or_default().push(h.clone());
        }

        for list in grouped.values_mut() {
            list.sort_by_key(|h| h.ip);
        }

        let total_groups = grouped.len();
        for (g_idx, (role, group_hosts)) in grouped.iter().enumerate() {
            let is_last_group = g_idx + 1 == total_groups;
            let group_branch = if is_last_group {
                "└──"
            } else {
                "├──"
            };
            let child_prefix = if is_last_group { "    " } else { "│   " };

            out.push_str(&format!(
                " {} [{}] ({})\n",
                group_branch,
                role.label(),
                group_hosts.len()
            ));

            let host_count = group_hosts.len();
            for (h_idx, h) in group_hosts.iter().enumerate() {
                let is_last_host = h_idx + 1 == host_count;
                let host_branch = if is_last_host {
                    "└──"
                } else {
                    "├──"
                };

                let hostname = h
                    .hostname
                    .as_deref()
                    .map(sanitize_terminal_text)
                    .unwrap_or_else(|| "unnamed-host".to_string());
                let mac = h
                    .mac
                    .as_deref()
                    .map(sanitize_terminal_text)
                    .unwrap_or_else(|| "N/A".to_string());
                let vendor = h
                    .vendor
                    .as_deref()
                    .map(sanitize_terminal_text)
                    .unwrap_or_else(|| "Unknown Vendor".to_string());

                let services: Vec<String> = h
                    .open_ports
                    .iter()
                    .map(|&p| format!("{}/{}", p, ServiceFingerprintMatcher::lookup_by_port(p)))
                    .collect();
                let services_str = if services.is_empty() {
                    "no-open-tcp".to_string()
                } else {
                    services.join(", ")
                };

                out.push_str(&format!(
                    " {}{} {} ({}) [MAC: {} | {}] [{:?} | {:.2}ms] -> [{}]\n",
                    child_prefix,
                    host_branch,
                    h.ip,
                    hostname,
                    mac,
                    vendor,
                    h.status,
                    h.latency_ms,
                    services_str
                ));
            }
        }

        out
    }
}
