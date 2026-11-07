use chrono::{Duration, Utc};
use nexus_core::diff::{PresenceEventKind, SnapshotDiffEngine};
use nexus_core::models::{HostRecord, HostStatus, SubnetAuditSnapshot};
use nexus_core::oui::{MacClassification, OuiDatabase};
use nexus_core::topology::{
    classify_host_role, sanitize_terminal_text, SubnetTopologyGraph, TopologyRole,
};
use std::net::IpAddr;

fn build_host(
    ip: &str,
    mac: Option<&str>,
    vendor: Option<&str>,
    hostname: Option<&str>,
    ports: Vec<u16>,
    status: HostStatus,
) -> HostRecord {
    HostRecord {
        ip: ip.parse::<IpAddr>().unwrap(),
        mac: mac.map(|s| s.to_string()),
        vendor: vendor.map(|s| s.to_string()),
        hostname: hostname.map(|s| s.to_string()),
        open_ports: ports,
        first_seen: Utc::now(),
        last_seen: Utc::now(),
        status,
        latency_ms: 0.75,
    }
}

#[test]
fn test_adversarial_proc_net_arp_poisoning_and_classification() {
    let raw_arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         74:83:C2:AA:BB:CC     *        eth0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.55     0x1         0x2         FF:FF:FF:FF:FF:FF     *        eth0
192.168.1.77     0x1         0x2         10-6F-3F-11-22-33     *        eth0
999.999.999.999  0x1         0x2         b8:27:eb:11:22:33     *        eth0
192.168.1.88     0x1         0x2         malformed_mac_str     *        eth0
corrupted_line_without_columns
";

    let map = OuiDatabase::parse_proc_net_arp(raw_arp);
    // Only 192.168.1.1 and 192.168.1.77 are valid complete unicast entries
    assert_eq!(map.len(), 2);
    assert_eq!(
        map.get(&"192.168.1.1".parse::<IpAddr>().unwrap())
            .map(|s| s.as_str()),
        Some("74:83:c2:aa:bb:cc")
    );
    assert_eq!(
        map.get(&"192.168.1.77".parse::<IpAddr>().unwrap())
            .map(|s| s.as_str()),
        Some("10:6f:3f:11:22:33")
    );

    let oui = OuiDatabase::new();
    assert_eq!(oui.lookup("74:83:c2:aa:bb:cc"), "Ubiquiti Networks");
    assert_eq!(
        oui.lookup("10:6f:3f:11:22:33"),
        "Buffalo Inc. (LinkStation NAS)"
    );
    assert_eq!(
        oui.lookup("bc:24:11:00:11:22"),
        "Proxmox Server Solutions GmbH"
    );

    // Locally administered randomized MAC (e.g. second hex char is '2', '6', 'a', 'e')
    assert_eq!(
        OuiDatabase::classify_mac("02:aa:bb:cc:dd:ee"),
        MacClassification::LocallyAdministeredUnicast
    );
    assert_eq!(
        oui.lookup("da:a1:19:00:11:22"),
        "Randomized / Locally Administered MAC"
    );

    // Multicast bit (first octet odd)
    assert_eq!(
        OuiDatabase::classify_mac("01:00:5e:00:00:fb"),
        MacClassification::MulticastOrBroadcast
    );
}

#[test]
fn test_adversarial_ansi_log_poisoning_in_topology_tree() {
    let poisoned_hostname = "evil-iot\x1b[31m\x1b[2J\x1b]0;PWNED_TERMINAL\x07-node\r\n";
    let poisoned_vendor = "Vendor\x1b[1;33mSpoof\x00\x08";

    let clean_host = sanitize_terminal_text(poisoned_hostname);
    assert_eq!(clean_host, "evil-iot-node");
    assert!(!clean_host.contains('\x1b'));

    let clean_vendor = sanitize_terminal_text(poisoned_vendor);
    assert_eq!(clean_vendor, "VendorSpoof");

    let gw = build_host(
        "192.168.1.1",
        Some("74:83:c2:00:00:01"),
        Some("Ubiquiti Networks"),
        Some("edge-gateway"),
        vec![53, 443],
        HostStatus::Trusted,
    );
    let rogue = build_host(
        "192.168.1.99",
        Some("24:a1:60:aa:bb:cc"),
        Some(poisoned_vendor),
        Some(poisoned_hostname),
        vec![22, 80],
        HostStatus::Rogue,
    );

    assert_eq!(
        classify_host_role(&gw),
        TopologyRole::GatewayOrInfrastructure
    );
    assert_eq!(
        classify_host_role(&rogue),
        TopologyRole::RogueOrUntrustedAnomaly
    );

    let tree = SubnetTopologyGraph::render_ascii_tree(
        "192.168.1.0/24",
        "citadel-commander\x1b[31m",
        &[gw, rogue],
    );

    assert!(
        !tree.contains('\x1b'),
        "Topology output must never contain raw ANSI escapes"
    );
    assert!(tree.contains("GATEWAY & INFRASTRUCTURE"));
    assert!(tree.contains("ROGUE / UNTRUSTED ANOMALIES"));
    assert!(tree.contains("53/DNS"));
    assert!(tree.contains("evil-iot-node"));
}

#[test]
fn test_presence_timeline_join_leave_and_flapping_beacon_detection() {
    let t0 = Utc::now() - Duration::minutes(30);
    let t1 = Utc::now() - Duration::minutes(20);
    let t2 = Utc::now() - Duration::minutes(10);
    let t3 = Utc::now();

    let core_host = build_host(
        "192.168.1.10",
        Some("b8:27:eb:00:11:22"),
        Some("Raspberry Pi Foundation"),
        Some("aegis-dns"),
        vec![22, 53],
        HostStatus::Trusted,
    );
    let beacon_host = build_host(
        "192.168.1.200",
        Some("24:a1:60:dead:beef"),
        Some("Espressif Systems"),
        Some("ephemeral-c2-beacon"),
        vec![8080],
        HostStatus::Rogue,
    );

    // Snapshot 0: core + beacon both present
    let mut s0 = SubnetAuditSnapshot::new(
        "192.168.1.0/24",
        254,
        vec![core_host.clone(), beacon_host.clone()],
        "sec",
    );
    s0.timestamp = t0;

    // Snapshot 1: beacon leaves
    let mut s1 = SubnetAuditSnapshot::new("192.168.1.0/24", 254, vec![core_host.clone()], "sec");
    s1.timestamp = t1;

    // Snapshot 2: beacon re-joins + core opens port 443
    let mut core_with_tls = core_host.clone();
    core_with_tls.open_ports = vec![22, 53, 443];
    let mut s2 = SubnetAuditSnapshot::new(
        "192.168.1.0/24",
        254,
        vec![core_with_tls.clone(), beacon_host.clone()],
        "sec",
    );
    s2.timestamp = t2;

    // Snapshot 3: beacon leaves again
    let mut s3 = SubnetAuditSnapshot::new("192.168.1.0/24", 254, vec![core_with_tls], "sec");
    s3.timestamp = t3;

    // Pass out-of-order slice to verify chronological sorting
    let timeline = SnapshotDiffEngine::build_presence_timeline(&[s2, s0, s3, s1]);

    // Verify beacon_host (192.168.1.200) joined 2x, left 2x, and is flagged as flapping
    let beacon_stat = timeline
        .host_stats
        .iter()
        .find(|st| st.ip.to_string() == "192.168.1.200")
        .expect("Beacon stat must exist");

    assert_eq!(beacon_stat.join_count, 2);
    assert_eq!(beacon_stat.leave_count, 2);
    assert!(beacon_stat.is_flapping);

    // Verify core_host (192.168.1.10) joined 1x, left 0x, and is NOT flapping
    let core_stat = timeline
        .host_stats
        .iter()
        .find(|st| st.ip.to_string() == "192.168.1.10")
        .expect("Core stat must exist");
    assert_eq!(core_stat.join_count, 1);
    assert_eq!(core_stat.leave_count, 0);
    assert!(!core_stat.is_flapping);

    // Verify PortOpened event was recorded for 192.168.1.10 port 443
    assert!(timeline.events.iter().any(|e| {
        e.ip.to_string() == "192.168.1.10"
            && e.kind == PresenceEventKind::PortOpened
            && e.detail.contains("443")
    }));
}
