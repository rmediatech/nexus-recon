use crate::error::ScannerError;
use crate::tcp::{PortScanner, ScanTarget};
use chrono::Utc;
use ipnet::IpNet;
use nexus_core::models::{HostRecord, HostStatus};
use nexus_core::oui::OuiDatabase;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Maximum hosts permitted in a single subnet sweep to prevent memory/socket exhaustion bombs (e.g. /8 or /0).
pub const MAX_SWEEP_HOSTS: usize = 4096;

#[derive(Debug, Clone)]
pub struct SweepConfig {
    pub cidr: String,
    pub ports: Vec<u16>,
    pub concurrency: usize,
    pub timeout_ms: u64,
}

impl Default for SweepConfig {
    fn default() -> Self {
        Self {
            cidr: "192.168.1.0/24".to_string(),
            ports: vec![22, 80, 443, 554, 7880, 8080, 11434],
            concurrency: 50,
            timeout_ms: 250,
        }
    }
}

pub struct SubnetSweeper {
    config: SweepConfig,
    oui: OuiDatabase,
}

impl SubnetSweeper {
    pub fn new(config: SweepConfig) -> Self {
        Self {
            config,
            oui: OuiDatabase::new(),
        }
    }

    pub async fn execute_sweep(&self) -> Result<Vec<HostRecord>, ScannerError> {
        let net: IpNet = self
            .config
            .cidr
            .parse()
            .map_err(|e| ScannerError::InvalidCidr(format!("{:?}", e)))?;

        // Guard against allocation / resource exhaustion bombs (e.g. 10.0.0.0/8 = 16.7M hosts)
        let prefix_len = net.prefix_len();
        let max_prefix_ok = match net {
            IpNet::V4(_) => prefix_len >= 20, // /20 = 4094 hosts max
            IpNet::V6(_) => prefix_len >= 116,
        };
        if !max_prefix_ok {
            return Err(ScannerError::InvalidCidr(format!(
                "Subnet prefix /{} exceeds sovereign resource ceiling (max {} hosts per sweep)",
                prefix_len, MAX_SWEEP_HOSTS
            )));
        }

        let hosts_iter: Vec<IpAddr> = net.hosts().take(MAX_SWEEP_HOSTS).collect();

        let semaphore = Arc::new(Semaphore::new(self.config.concurrency.clamp(1, 512)));
        let mut tasks = Vec::with_capacity(hosts_iter.len());

        for ip in hosts_iter {
            let sem = Arc::clone(&semaphore);
            let ports = self.config.ports.clone();
            let timeout_ms = self.config.timeout_ms;

            tasks.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                let target = ScanTarget {
                    ip,
                    ports,
                    timeout_ms,
                };
                let port_results = PortScanner::scan_ports(&target, 10).await;
                (ip, port_results)
            }));
        }

        // Read live kernel ARP neighbor table once after active TCP probing has populated L2 neighbors
        let arp_cache = OuiDatabase::read_system_arp_cache();
        let mut discovered_hosts = Vec::new();

        for task in tasks {
            if let Ok((ip, port_results)) = task.await {
                let open_ports: Vec<u16> = port_results
                    .iter()
                    .filter(|r| r.open)
                    .map(|r| r.port)
                    .collect();

                let arp_mac = arp_cache.get(&ip).cloned();

                // Record host if any TCP port is open OR if the host responded at L2 in the kernel ARP cache
                if !open_ports.is_empty() || arp_mac.is_some() {
                    let avg_latency = if !open_ports.is_empty() {
                        port_results
                            .iter()
                            .filter(|r| r.open)
                            .map(|r| r.latency_ms)
                            .sum::<f64>()
                            / open_ports.len().max(1) as f64
                    } else {
                        0.50
                    };

                    let vendor = arp_mac.as_deref().map(|m| self.oui.lookup(m));

                    discovered_hosts.push(HostRecord {
                        ip,
                        mac: arp_mac,
                        vendor,
                        hostname: None,
                        open_ports,
                        first_seen: Utc::now(),
                        last_seen: Utc::now(),
                        status: HostStatus::Active,
                        latency_ms: avg_latency,
                    });
                }
            }
        }

        discovered_hosts.sort_by_key(|h| h.ip);
        Ok(discovered_hosts)
    }
}
