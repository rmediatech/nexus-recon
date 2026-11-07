use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

/// Classification of the MAC address type according to IEEE 802.3 bit flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacClassification {
    /// Globally unique IEEE OUI (U/L bit = 0, I/G bit = 0).
    GlobalUnicast,
    /// Locally administered unicast (U/L bit = 1, I/G bit = 0) — e.g. iOS/Android randomized privacy MAC or VM bridge.
    LocallyAdministeredUnicast,
    /// Multicast/Broadcast address (I/G bit = 1).
    MulticastOrBroadcast,
    /// Malformed or incomplete MAC string.
    Malformed,
}

pub struct OuiDatabase {
    prefixes: HashMap<String, &'static str>,
}

impl OuiDatabase {
    pub fn new() -> Self {
        let mut prefixes = HashMap::with_capacity(96);

        // Raspberry Pi & SBCs
        prefixes.insert("b827eb".to_string(), "Raspberry Pi Foundation");
        prefixes.insert("dca632".to_string(), "Raspberry Pi Trading Ltd");
        prefixes.insert("e45f01".to_string(), "Raspberry Pi Ltd");
        prefixes.insert("28cdc1".to_string(), "Raspberry Pi Trading Ltd");
        prefixes.insert("d83add".to_string(), "Raspberry Pi Trading Ltd");
        prefixes.insert("2ccf67".to_string(), "Raspberry Pi Ltd");

        // Google / Nest / Chromecast / Pixel
        prefixes.insert("001a11".to_string(), "Google LLC");
        prefixes.insert("f4f5d8".to_string(), "Google LLC");
        prefixes.insert("3c5ab4".to_string(), "Google LLC");
        prefixes.insert("546009".to_string(), "Google LLC");
        prefixes.insert("d8eb46".to_string(), "Google LLC");
        prefixes.insert("e4f042".to_string(), "Google LLC");

        // Apple Inc.
        prefixes.insert("acde48".to_string(), "Apple, Inc.");
        prefixes.insert("3c22fb".to_string(), "Apple, Inc.");
        prefixes.insert("001cb3".to_string(), "Apple, Inc.");
        prefixes.insert("f01898".to_string(), "Apple, Inc.");
        prefixes.insert("bc9fef".to_string(), "Apple, Inc.");
        prefixes.insert("a8667f".to_string(), "Apple, Inc.");
        prefixes.insert("d0817a".to_string(), "Apple, Inc.");

        // Hypervisors & Containers (QEMU, VMware, Proxmox, Docker, Hyper-V, VirtualBox, Xen)
        prefixes.insert("00155d".to_string(), "Microsoft Corporation");
        prefixes.insert("005056".to_string(), "VMware, Inc.");
        prefixes.insert("000c29".to_string(), "VMware, Inc.");
        prefixes.insert("000569".to_string(), "VMware, Inc.");
        prefixes.insert("525400".to_string(), "QEMU / KVM Virtual NIC");
        prefixes.insert("080027".to_string(), "Oracle VirtualBox");
        prefixes.insert("00163e".to_string(), "Xen / Xensource Virtual NIC");
        prefixes.insert("bc2411".to_string(), "Proxmox Server Solutions GmbH");
        prefixes.insert("0242ac".to_string(), "Docker Container Bridge");

        // IoT, Smart Home, Cameras & Embedded (Espressif, Blink/Amazon, Sonos, Roku, Samsung, LG)
        prefixes.insert("24a160".to_string(), "Espressif Systems");
        prefixes.insert("30aea4".to_string(), "Espressif Systems");
        prefixes.insert("246f28".to_string(), "Espressif Systems");
        prefixes.insert("84cca8".to_string(), "Espressif Systems");
        prefixes.insert("a4cf12".to_string(), "Espressif Systems");
        prefixes.insert("fc65de".to_string(), "Amazon Technologies Inc.");
        prefixes.insert("44650d".to_string(), "Amazon Technologies Inc.");
        prefixes.insert("6837e9".to_string(), "Amazon / Blink Smart Security");
        prefixes.insert("74c246".to_string(), "Amazon Technologies Inc.");
        prefixes.insert("b8e937".to_string(), "Sonos, Inc.");
        prefixes.insert("5caaef".to_string(), "Sonos, Inc.");
        prefixes.insert("d83134".to_string(), "Roku, Inc.");
        prefixes.insert("b0a737".to_string(), "Roku, Inc.");
        prefixes.insert("cc6da0".to_string(), "Roku, Inc.");
        prefixes.insert("8c79f5".to_string(), "Samsung Electronics Co., Ltd");
        prefixes.insert("bc1485".to_string(), "Samsung Electronics Co., Ltd");
        prefixes.insert("00e091".to_string(), "LG Electronics");

        // Enterprise & Prosumer Networking (Ubiquiti, Cisco, Mikrotik, Netgear, TP-Link, Buffalo, Synology)
        prefixes.insert("7483c2".to_string(), "Ubiquiti Networks");
        prefixes.insert("f09fc2".to_string(), "Ubiquiti Networks");
        prefixes.insert("245a4c".to_string(), "Ubiquiti Networks");
        prefixes.insert("802aa8".to_string(), "Ubiquiti Networks");
        prefixes.insert("00000c".to_string(), "Cisco Systems, Inc");
        prefixes.insert("001b54".to_string(), "Cisco Systems, Inc");
        prefixes.insert("4c5e0c".to_string(), "MikroTikls SIA");
        prefixes.insert("dc2c6e".to_string(), "MikroTikls SIA");
        prefixes.insert("b869f4".to_string(), "MikroTikls SIA");
        prefixes.insert("10da43".to_string(), "NETGEAR");
        prefixes.insert("9c3dcf".to_string(), "NETGEAR");
        prefixes.insert("50c7bf".to_string(), "TP-Link Technologies Co., Ltd.");
        prefixes.insert("14cc20".to_string(), "TP-Link Technologies Co., Ltd.");
        prefixes.insert("001601".to_string(), "Buffalo Inc. (LinkStation NAS)");
        prefixes.insert("106f3f".to_string(), "Buffalo Inc. (LinkStation NAS)");
        prefixes.insert("dcfa00".to_string(), "Buffalo Inc. (LinkStation NAS)");
        prefixes.insert("001132".to_string(), "Synology Incorporated");

        // Server & Workstation NICs (Intel, ASUSTek, Realtek, Supermicro, Dell, HP)
        prefixes.insert("001b21".to_string(), "Intel Corporation");
        prefixes.insert("a0369f".to_string(), "Intel Corporation");
        prefixes.insert("8c8caa".to_string(), "Intel Corporation");
        prefixes.insert("7085c2".to_string(), "ASUSTek Computer");
        prefixes.insert("04d4c4".to_string(), "ASUSTek Computer");
        prefixes.insert("00e04c".to_string(), "Realtek Semiconductor Corp.");
        prefixes.insert("5404a6".to_string(), "ASUSTek Computer");
        prefixes.insert("0cc47a".to_string(), "Super Micro Computer, Inc.");
        prefixes.insert("ac1f6b".to_string(), "Super Micro Computer, Inc.");
        prefixes.insert("141877".to_string(), "Dell Inc.");
        prefixes.insert("f8b156".to_string(), "Dell Inc.");
        prefixes.insert("3c5282".to_string(), "Hewlett Packard Enterprise");

        Self { prefixes }
    }

    /// Classifies a MAC address by inspecting the first octet's I/G and U/L bits.
    pub fn classify_mac(mac: &str) -> MacClassification {
        let clean_mac: String = mac
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_lowercase();

        if clean_mac.len() != 12 {
            return MacClassification::Malformed;
        }

        if clean_mac == "ffffffffffff" || clean_mac == "000000000000" {
            return MacClassification::MulticastOrBroadcast;
        }

        if let Ok(first_octet) = u8::from_str_radix(&clean_mac[0..2], 16) {
            if (first_octet & 0x01) != 0 {
                return MacClassification::MulticastOrBroadcast;
            }
            if (first_octet & 0x02) != 0 {
                return MacClassification::LocallyAdministeredUnicast;
            }
            MacClassification::GlobalUnicast
        } else {
            MacClassification::Malformed
        }
    }

    /// Normalizes a raw MAC address string into canonical `aa:bb:cc:dd:ee:ff` lowercase format.
    pub fn normalize_mac(mac: &str) -> Option<String> {
        let clean: Vec<char> = mac
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_lowercase())
            .collect();

        if clean.len() != 12 {
            return None;
        }

        let formatted = format!(
            "{}{}:{}{}:{}{}:{}{}:{}{}:{}{}",
            clean[0],
            clean[1],
            clean[2],
            clean[3],
            clean[4],
            clean[5],
            clean[6],
            clean[7],
            clean[8],
            clean[9],
            clean[10],
            clean[11]
        );

        if formatted == "00:00:00:00:00:00" || formatted == "ff:ff:ff:ff:ff:ff" {
            return None;
        }

        Some(formatted)
    }

    pub fn lookup(&self, mac: &str) -> String {
        let clean_mac: String = mac
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_lowercase();

        if clean_mac.len() >= 6 {
            let prefix = &clean_mac[..6];
            if let Some(&vendor) = self.prefixes.get(prefix) {
                return vendor.to_string();
            }

            if clean_mac.len() == 12 && clean_mac != "ffffffffffff" && clean_mac != "000000000000" {
                if let Ok(first_octet) = u8::from_str_radix(&clean_mac[0..2], 16) {
                    if (first_octet & 0x02) != 0 && (first_octet & 0x01) == 0 {
                        return "Randomized / Locally Administered MAC".to_string();
                    }
                }
            }
        }

        "Unknown Vendor / Generic NIC".to_string()
    }

    /// Parses Linux `/proc/net/arp` text content into a map of `IpAddr -> normalized MAC`.
    /// Strictly filters out incomplete (`0x0`) entries, `00:00:00:00:00:00`, broadcast, and malformed lines.
    pub fn parse_proc_net_arp(content: &str) -> HashMap<IpAddr, String> {
        let mut map = HashMap::new();
        for (idx, line) in content.lines().enumerate() {
            if idx == 0 && line.trim_start().starts_with("IP address") {
                continue;
            }
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let ip_str = cols[0];
            let flags_str = cols[2];
            let mac_str = cols[3];

            // Flag 0x0 means incomplete ARP entry
            if flags_str == "0x0" {
                continue;
            }

            if let Ok(ip) = IpAddr::from_str(ip_str) {
                if let Some(norm_mac) = Self::normalize_mac(mac_str) {
                    map.insert(ip, norm_mac);
                }
            }
        }
        map
    }

    /// Reads the live system `/proc/net/arp` table if available on Linux.
    pub fn read_system_arp_cache() -> HashMap<IpAddr, String> {
        if let Ok(content) = std::fs::read_to_string("/proc/net/arp") {
            Self::parse_proc_net_arp(&content)
        } else {
            HashMap::new()
        }
    }
}

impl Default for OuiDatabase {
    fn default() -> Self {
        Self::new()
    }
}
