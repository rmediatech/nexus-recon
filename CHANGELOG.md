# 🏛️ NEXUS-RECON — ENGINEER-TO-ENGINEER CHANGELOG (`SOVEREIGN-CHANGELOG-E2E-01`)

All notable architectural, cryptographic, and protocol changes to `nexus-recon` are documented in this file from engineers to engineers.

---

## [0.2.0] — 2026-11-07

### 1. `[Hardware/Kernel]` Live Kernel ARP Neighbor Harvester & Expanded IEEE OUI Intelligence
- **Root Cause Dissection**: In `v0.1.0`, `SubnetSweeper::execute_sweep` relied solely on TCP connect responses (`PortScanner::scan_ports`) and left `mac` and `vendor` fields as `None` unless populated via synthetic simulation. Silent firewalled hosts that answered ARP Layer-2 queries on the local broadcast domain were invisible if all probed TCP ports were filtered.
- **Architectural & Mathematical Resolution**:
  - Engineered `OuiDatabase::parse_proc_net_arp` and `read_system_arp_cache` in `crates/nexus-core/src/oui.rs` to harvest the kernel neighbor cache (`/proc/net/arp`) immediately following active TCP socket connect bursts, filtering out incomplete (`Flags == 0x0`), zeroed (`00:00:00:00:00:00`), and broadcast (`ff:ff:ff:ff:ff:ff`) records.
  - Added IEEE 802.3 first-octet bit-flag classification (`MacClassification::GlobalUnicast`, `LocallyAdministeredUnicast` where `(octet[0] & 0x02) != 0`, and `MulticastOrBroadcast` where `(octet[0] & 0x01) != 0`), enabling automatic detection of iOS/Android randomized privacy MACs.
  - Expanded the zero-cloud offline OUI database to 70+ prefixes covering Proxmox, QEMU/KVM, VMware, Docker, Ubiquiti, MikroTik, Cisco, Buffalo LinkStation NAS, Synology, Espressif, Blink/Amazon, Raspberry Pi, and Supermicro.
  - Added a hard CIDR boundary ceiling (`MAX_SWEEP_HOSTS = 4096`, rejecting prefixes broader than `/20` IPv4 or `/116` IPv6) in `SubnetSweeper::execute_sweep` to neutralize memory/socket exhaustion bombs.
- **Empirical Verification**: Verified in `crates/nexus-core/tests/adversarial_topology_and_presence_tdd.rs` (`test_adversarial_proc_net_arp_poisoning_and_classification`) and `crates/nexus-scanner/tests/scanner_tcp_and_sweep_tdd.rs` (`test_attack_oversized_cidr_allocation_bomb_rejected`).

### 2. `[State/SST]` Chronological Join/Leave Presence Timeline & Flapping Beacon Detection
- **Root Cause Dissection**: Pairwise snapshot diffing (`SnapshotDiffEngine::compute_diff`) only compared two adjacent points in time ($t_{n-1}$ vs $t_n$), allowing intermittent C2 beacons or unstable IoT devices that cycle online and offline across multiple sweeps to blend into single-step diffs.
- **Architectural & Mathematical Resolution**:
  - Engineered `SnapshotDiffEngine::build_presence_timeline` in `crates/nexus-core/src/diff.rs` to sort arbitrary slices of `SubnetAuditSnapshot` chronologically and reconstruct the complete sequence of `PresenceEventKind::{Joined, Left, PortOpened, PortClosed, StatusTransition}` events.
  - Computed per-IP `HostPresenceStat` counters (`join_count`, `leave_count`) and deterministic flapping anomaly detection (`is_flapping = (join_count >= 2 && leave_count >= 1) || leave_count >= 2`).
  - Exposed via the `nexus-recon timeline` CLI subcommand.
- **Empirical Verification**: Verified in `crates/nexus-core/tests/adversarial_topology_and_presence_tdd.rs` (`test_presence_timeline_join_leave_and_flapping_beacon_detection`).

### 3. `[Protocol]` Hierarchical ASCII/Unicode & Zero-CDN Radial SVG Network Topology Engine
- **Root Cause Dissection**: Operators needed immediate visual situational awareness of subnet hierarchy (Gateway/DNS vs. Trusted Core vs. Active Workstations vs. Rogue Anomalies) both in headless SSH terminals and air-gapped HTML5 compliance dossiers without external JavaScript charting libraries.
- **Architectural & Mathematical Resolution**:
  - Created `crates/nexus-core/src/topology.rs` implementing `classify_host_role` and `SubnetTopologyGraph::render_ascii_tree` with service port fingerprinting (`ServiceFingerprintMatcher::lookup_by_port`).
  - Engineered `sanitize_terminal_text` to strip raw ANSI CSI (`\x1b[...`) and OSC (`\x1b]...`) escape sequences and control characters from untrusted hostnames and vendor banners before rendering to terminal or Markdown outputs.
  - Engineered `render_topology_radial_svg` in `crates/nexus-reports/src/svg.rs` using pure polar-to-Cartesian trigonometry ($x = c_x + r \cos\theta$, $y = c_y + r \sin\theta$) to embed a self-contained radial SVG map directly into the HTML5 Dossier and Dashboard while maintaining strict `Content-Security-Policy: default-src 'none'` compliance and zero inline HTML body styles.
- **Empirical Verification**: Verified in `crates/nexus-core/tests/adversarial_topology_and_presence_tdd.rs` (`test_adversarial_ansi_log_poisoning_in_topology_tree`) and `crates/nexus-reports/tests/report_attack_security_tdd.rs`.
