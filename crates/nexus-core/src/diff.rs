use crate::models::{HostRecord, HostStatus, SubnetAuditSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PortChange {
    pub ip: IpAddr,
    pub port: u16,
    pub state: String, // "Opened" or "Closed"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatusChange {
    pub ip: IpAddr,
    pub old_status: HostStatus,
    pub new_status: HostStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum PresenceEventKind {
    Joined,
    Left,
    PortOpened,
    PortClosed,
    StatusTransition,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PresenceEvent {
    pub snapshot_id: String,
    pub timestamp_rfc3339: String,
    pub ip: IpAddr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub kind: PresenceEventKind,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostPresenceStat {
    pub ip: IpAddr,
    pub join_count: usize,
    pub leave_count: usize,
    pub is_flapping: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PresenceTimeline {
    pub events: Vec<PresenceEvent>,
    pub host_stats: Vec<HostPresenceStat>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkDiff {
    pub new_hosts: Vec<HostRecord>,
    pub missing_hosts: Vec<HostRecord>,
    pub opened_ports: Vec<PortChange>,
    pub closed_ports: Vec<PortChange>,
    pub status_changes: Vec<StatusChange>,
}

pub struct SnapshotDiffEngine;

impl SnapshotDiffEngine {
    pub fn compute_diff(before: &SubnetAuditSnapshot, after: &SubnetAuditSnapshot) -> NetworkDiff {
        let before_map: HashMap<IpAddr, &HostRecord> =
            before.hosts.iter().map(|h| (h.ip, h)).collect();
        let after_map: HashMap<IpAddr, &HostRecord> =
            after.hosts.iter().map(|h| (h.ip, h)).collect();

        let mut new_hosts = Vec::new();
        let mut missing_hosts = Vec::new();
        let mut opened_ports = Vec::new();
        let mut closed_ports = Vec::new();
        let mut status_changes = Vec::new();

        // Check for new hosts and changed hosts in 'after'
        for (ip, after_h) in &after_map {
            if let Some(before_h) = before_map.get(ip) {
                // Check status change
                if before_h.status != after_h.status {
                    status_changes.push(StatusChange {
                        ip: *ip,
                        old_status: before_h.status,
                        new_status: after_h.status,
                    });
                }

                // Check port changes
                let before_ports: HashSet<u16> = before_h.open_ports.iter().copied().collect();
                let after_ports: HashSet<u16> = after_h.open_ports.iter().copied().collect();

                for p in after_ports.difference(&before_ports) {
                    opened_ports.push(PortChange {
                        ip: *ip,
                        port: *p,
                        state: "Opened".to_string(),
                    });
                }

                for p in before_ports.difference(&after_ports) {
                    closed_ports.push(PortChange {
                        ip: *ip,
                        port: *p,
                        state: "Closed".to_string(),
                    });
                }
            } else {
                new_hosts.push((*after_h).clone());
            }
        }

        // Check for missing hosts from 'before'
        for (ip, before_h) in &before_map {
            if !after_map.contains_key(ip) {
                missing_hosts.push((*before_h).clone());
            }
        }

        // Sort deterministically by IP
        new_hosts.sort_by_key(|h| h.ip);
        missing_hosts.sort_by_key(|h| h.ip);
        opened_ports.sort_by_key(|p| (p.ip, p.port));
        closed_ports.sort_by_key(|p| (p.ip, p.port));
        status_changes.sort_by_key(|s| s.ip);

        NetworkDiff {
            new_hosts,
            missing_hosts,
            opened_ports,
            closed_ports,
            status_changes,
        }
    }

    /// Computes a full chronological Join/Leave/Port/Status event timeline across an ordered or unordered slice of snapshots.
    /// Flags any host that joins and leaves repeatedly (`join_count + leave_count >= 3`) as a flapping device.
    pub fn build_presence_timeline(snapshots: &[SubnetAuditSnapshot]) -> PresenceTimeline {
        if snapshots.is_empty() {
            return PresenceTimeline {
                events: Vec::new(),
                host_stats: Vec::new(),
            };
        }

        let mut ordered = snapshots.to_vec();
        ordered.sort_by_key(|s| s.timestamp);

        let mut events = Vec::new();
        let mut join_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
        let mut leave_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();

        // Initial baseline snapshot: all present hosts are recorded as Joined
        let first = &ordered[0];
        let mut first_hosts = first.hosts.clone();
        first_hosts.sort_by_key(|h| h.ip);
        for h in &first_hosts {
            *join_counts.entry(h.ip).or_insert(0) += 1;
            events.push(PresenceEvent {
                snapshot_id: first.id.clone(),
                timestamp_rfc3339: first.timestamp.to_rfc3339(),
                ip: h.ip,
                mac: h.mac.clone(),
                vendor: h.vendor.clone(),
                kind: PresenceEventKind::Joined,
                detail: format!(
                    "Initial baseline discovery (Status: {:?}, Ports: {:?})",
                    h.status, h.open_ports
                ),
            });
        }

        for window in ordered.windows(2) {
            let prev = &window[0];
            let curr = &window[1];
            let diff = Self::compute_diff(prev, curr);

            for h in &diff.new_hosts {
                *join_counts.entry(h.ip).or_insert(0) += 1;
                events.push(PresenceEvent {
                    snapshot_id: curr.id.clone(),
                    timestamp_rfc3339: curr.timestamp.to_rfc3339(),
                    ip: h.ip,
                    mac: h.mac.clone(),
                    vendor: h.vendor.clone(),
                    kind: PresenceEventKind::Joined,
                    detail: format!(
                        "Host joined subnet (Status: {:?}, Ports: {:?})",
                        h.status, h.open_ports
                    ),
                });
            }

            for h in &diff.missing_hosts {
                *leave_counts.entry(h.ip).or_insert(0) += 1;
                events.push(PresenceEvent {
                    snapshot_id: curr.id.clone(),
                    timestamp_rfc3339: curr.timestamp.to_rfc3339(),
                    ip: h.ip,
                    mac: h.mac.clone(),
                    vendor: h.vendor.clone(),
                    kind: PresenceEventKind::Left,
                    detail: "Host left subnet (no response)".to_string(),
                });
            }

            for p in &diff.opened_ports {
                events.push(PresenceEvent {
                    snapshot_id: curr.id.clone(),
                    timestamp_rfc3339: curr.timestamp.to_rfc3339(),
                    ip: p.ip,
                    mac: None,
                    vendor: None,
                    kind: PresenceEventKind::PortOpened,
                    detail: format!("TCP Port {} opened", p.port),
                });
            }

            for p in &diff.closed_ports {
                events.push(PresenceEvent {
                    snapshot_id: curr.id.clone(),
                    timestamp_rfc3339: curr.timestamp.to_rfc3339(),
                    ip: p.ip,
                    mac: None,
                    vendor: None,
                    kind: PresenceEventKind::PortClosed,
                    detail: format!("TCP Port {} closed", p.port),
                });
            }

            for s in &diff.status_changes {
                events.push(PresenceEvent {
                    snapshot_id: curr.id.clone(),
                    timestamp_rfc3339: curr.timestamp.to_rfc3339(),
                    ip: s.ip,
                    mac: None,
                    vendor: None,
                    kind: PresenceEventKind::StatusTransition,
                    detail: format!(
                        "Status transitioned {:?} -> {:?}",
                        s.old_status, s.new_status
                    ),
                });
            }
        }

        let mut all_ips: HashSet<IpAddr> = join_counts.keys().copied().collect();
        all_ips.extend(leave_counts.keys().copied());
        let mut sorted_ips: Vec<IpAddr> = all_ips.into_iter().collect();
        sorted_ips.sort();

        let host_stats = sorted_ips
            .into_iter()
            .map(|ip| {
                let jc = *join_counts.get(&ip).unwrap_or(&0);
                let lc = *leave_counts.get(&ip).unwrap_or(&0);
                HostPresenceStat {
                    ip,
                    join_count: jc,
                    leave_count: lc,
                    is_flapping: (jc >= 2 && lc >= 1) || (lc >= 2),
                }
            })
            .collect();

        PresenceTimeline { events, host_stats }
    }
}
