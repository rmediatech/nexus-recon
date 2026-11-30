use crate::cli::{Cli, Commands};
use colored::Colorize;
use nexus_core::diff::{PresenceEventKind, SnapshotDiffEngine};
use nexus_core::models::{HostStatus, SubnetAuditSnapshot};
use nexus_core::topology::{sanitize_terminal_text, SubnetTopologyGraph};
use nexus_core::NexusConfig;
use nexus_ledger::NexusLedger;
use nexus_reports::document::NexusReportDocument;
use nexus_reports::formatters::{
    AsciiFormatter, CsvFormatter, HtmlFormatter, JsonFormatter, JsonlFormatter, MarkdownFormatter,
};
use nexus_reports::svg::render_topology_radial_svg;
use nexus_reports::{export_air_gapped_json, generate_html_dossier, import_air_gapped_json};
use nexus_scanner::sweep::{SubnetSweeper, SweepConfig};
use nexus_telemetry::chain::HashChain;
use nexus_telemetry::provenance::{IncidentMinutiae, IncidentProvenance};
use nexus_telemetry::timer::HighPrecisionTimer;
use std::fs;
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;

pub async fn run_cli(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    assert!(
        nexus_core::provenance::verify_sovereign_watermark(),
        "Sovereign Cryptographic Provenance Tamper Detected!"
    );

    if cli.generate_config {
        println!("{}", NexusConfig::generate_default_template());
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let (config, config_source) = NexusConfig::discover_or_default(cli.config.as_deref())?;
    let ledger = NexusLedger::open(Path::new(&config.db_path))?;

    println!(
        "{}",
        "====================================================================".bright_blue()
    );
    println!(
        "{}",
        "📡 NEXUS-RECON : AIR-GAPPED SUBNET INCIDENT COMMANDER (v0.2.0)"
            .bright_cyan()
            .bold()
    );
    println!(
        "   Node: {} | Config: {}",
        config.node_label.bright_yellow(),
        config_source.display().to_string().bright_green()
    );
    println!(
        "{}",
        "====================================================================".bright_blue()
    );

    match cli.command {
        Some(Commands::Sweep {
            cidr,
            ports,
            concurrency,
            timeout,
        }) => {
            let scan_ports = ports.unwrap_or(config.scan_ports.clone());
            println!(
                "🔍 Executing High-Concurrency Async Sweep: {} (Ports: {:?})",
                cidr.bright_cyan().bold(),
                scan_ports
            );

            let timer = HighPrecisionTimer::start();
            let sweeper = SubnetSweeper::new(SweepConfig {
                cidr: cidr.clone(),
                ports: scan_ports.clone(),
                concurrency,
                timeout_ms: timeout,
            });
            let hosts = sweeper.execute_sweep().await?;
            let duration_ps = timer.elapsed_picoseconds();

            for h in &hosts {
                ledger.record_host(h)?;
            }

            let snapshot = SubnetAuditSnapshot::new(&cidr, 254, hosts.clone(), &config.secret_key);
            ledger.record_snapshot(&snapshot)?;

            let latest_block = ledger.get_latest_telemetry_block()?;
            let mut chain = match latest_block {
                Some((idx, hash)) => HashChain::with_head(&config.secret_key, idx + 1, Some(hash)),
                None => HashChain::new(&config.secret_key),
            };
            let minutiae = IncidentMinutiae {
                duration_ps,
                hosts_discovered: hosts.len(),
                open_ports_found: hosts.iter().map(|h| h.open_ports.len()).sum(),
                safety_tier: "Tier2".to_string(),
                status_code: 200,
                ..Default::default()
            };
            let entry = IncidentProvenance::new(
                &config.node_label,
                "127.0.0.1",
                &cidr,
                "SubnetSweep",
                "TCP-ASYNC+ARP",
                minutiae,
            );
            let block = chain.append(entry);
            ledger.record_telemetry_block(&block)?;

            println!(
                "\n{:<16} {:<18} {:<26} {:<14} STATUS",
                "IP ADDRESS", "MAC ADDRESS", "VENDOR / HOSTNAME", "PORTS"
            );
            println!("{}", "------------------------------------------------------------------------------------".bright_black());
            for h in &hosts {
                let status_colored = match h.status {
                    HostStatus::Trusted => "TRUSTED".bright_green(),
                    HostStatus::Active => "ACTIVE".bright_blue(),
                    HostStatus::Rogue => "ROGUE ⚠️".bright_red().bold(),
                    HostStatus::Stale => "STALE".bright_black(),
                };
                let ports_str = h
                    .open_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                let label = h
                    .vendor
                    .as_deref()
                    .or(h.hostname.as_deref())
                    .unwrap_or("N/A");
                println!(
                    "{:<16} {:<18} {:<26} {:<14} {}",
                    h.ip.to_string().bright_cyan(),
                    sanitize_terminal_text(h.mac.as_deref().unwrap_or("N/A")),
                    sanitize_terminal_text(label).bright_white(),
                    ports_str,
                    status_colored
                );
            }
            println!(
                "\n✅ Sweep Complete: {} active assets discovered in {:.2}ms.",
                hosts.len(),
                timer.elapsed_millis()
            );
        }

        Some(Commands::Scan {
            cidr,
            ports,
            export_html,
            export_json,
        }) => {
            let scan_ports = ports.unwrap_or(config.scan_ports.clone());
            println!(
                "🔍 Scanning CIDR {} for ports {:?}",
                cidr.bright_cyan().bold(),
                scan_ports
            );

            let sweeper = SubnetSweeper::new(SweepConfig {
                cidr: cidr.clone(),
                ports: scan_ports,
                concurrency: 20,
                timeout_ms: 200,
            });
            let hosts = sweeper.execute_sweep().await.unwrap_or_default();

            for h in &hosts {
                ledger.record_host(h)?;
            }

            let snapshot = SubnetAuditSnapshot::new(&cidr, 254, hosts.clone(), &config.secret_key);
            ledger.record_snapshot(&snapshot)?;

            if let Some(html_path) = export_html {
                let html = generate_html_dossier(&snapshot, &config.node_label);
                fs::write(&html_path, html)?;
                println!(
                    "\n📑 Exported standalone Zero-CDN HTML dossier: {}",
                    html_path.display().to_string().bright_green()
                );
            }

            if let Some(json_path) = export_json {
                let json_data = export_air_gapped_json(&snapshot);
                fs::write(&json_path, json_data)?;
                println!(
                    "📦 Exported signed air-gapped forensic JSON: {}",
                    json_path.display().to_string().bright_yellow()
                );
            }
        }

        Some(Commands::Hosts { limit, db }) => {
            let db_path = db.unwrap_or_else(|| PathBuf::from(&config.db_path));
            let target_ledger = NexusLedger::open(&db_path)?;
            let hosts = target_ledger.list_hosts(limit)?;
            println!(
                "📋 Known Hosts in SQLite WAL Ledger ({} total):",
                hosts.len()
            );
            println!(
                "\n{:<16} {:<18} {:<26} {:<10}",
                "IP ADDRESS", "MAC ADDRESS", "VENDOR / HOSTNAME", "STATUS"
            );
            println!(
                "{}",
                "-------------------------------------------------------------------"
                    .bright_black()
            );
            for h in hosts {
                let label = h
                    .vendor
                    .as_deref()
                    .or(h.hostname.as_deref())
                    .unwrap_or("N/A");
                println!(
                    "{:<16} {:<18} {:<26} {:?}",
                    h.ip.to_string().bright_cyan(),
                    sanitize_terminal_text(h.mac.as_deref().unwrap_or("N/A")),
                    sanitize_terminal_text(label),
                    h.status
                );
            }
        }

        Some(Commands::Diff { db }) => {
            let db_path = db.unwrap_or_else(|| PathBuf::from(&config.db_path));
            let target_ledger = NexusLedger::open(&db_path)?;
            let snapshots = target_ledger.list_snapshots(2)?;
            if snapshots.len() < 2 {
                println!(
                    "⚠️ Need at least 2 recorded subnet snapshots to compute differential changes."
                );
                return Ok(());
            }

            let diff = SnapshotDiffEngine::compute_diff(&snapshots[1], &snapshots[0]);
            println!("🌪️  DIFFERENTIAL SNAPSHOT ANALYSIS:");
            println!(
                "  • New Rogue / Active Hosts (Joined): {}",
                diff.new_hosts.len()
            );
            for h in &diff.new_hosts {
                println!(
                    "    + [{:?}] {} (Ports: {:?})",
                    h.status, h.ip, h.open_ports
                );
            }
            println!(
                "  • Missing / Offline Hosts (Left): {}",
                diff.missing_hosts.len()
            );
            for h in &diff.missing_hosts {
                println!("    - {}", h.ip);
            }
            println!("  • Newly Opened Ports: {}", diff.opened_ports.len());
            for p in &diff.opened_ports {
                println!("    * Host {}: Port {} opened", p.ip, p.port);
            }
        }

        Some(Commands::Topology { format, output, db }) => {
            let db_path = db.unwrap_or_else(|| PathBuf::from(&config.db_path));
            let target_ledger = NexusLedger::open(&db_path)?;
            let hosts = target_ledger.list_hosts(256)?;

            let rendered = match format.to_lowercase().as_str() {
                "svg" => render_topology_radial_svg(&config.subnet_cidr, &hosts),
                _ => SubnetTopologyGraph::render_ascii_tree(
                    &config.subnet_cidr,
                    &config.node_label,
                    &hosts,
                ),
            };

            if let Some(out_path) = output {
                fs::write(&out_path, &rendered)?;
                println!(
                    "✅ Exported {} topology map to: {}",
                    format.to_uppercase(),
                    out_path.display().to_string().bright_green()
                );
            } else {
                println!("{}", rendered);
            }
        }

        Some(Commands::Timeline { limit, db }) => {
            let db_path = db.unwrap_or_else(|| PathBuf::from(&config.db_path));
            let target_ledger = NexusLedger::open(&db_path)?;
            let snapshots = target_ledger.list_snapshots(limit)?;
            let timeline = SnapshotDiffEngine::build_presence_timeline(&snapshots);

            println!(
                "⏱️  SUBNET JOIN / LEAVE PRESENCE TIMELINE ({} snapshots analyzed):",
                snapshots.len()
            );
            for ev in &timeline.events {
                let badge = match ev.kind {
                    PresenceEventKind::Joined => "[+ JOINED]".bright_green().bold(),
                    PresenceEventKind::Left => "[- LEFT  ]".bright_red().bold(),
                    PresenceEventKind::PortOpened => "[* PORT+ ]".bright_yellow(),
                    PresenceEventKind::PortClosed => "[* PORT- ]".bright_black(),
                    PresenceEventKind::StatusTransition => "[! STATE ]".bright_magenta(),
                };
                println!(
                    "  {} {} | {:<15} | {}",
                    ev.timestamp_rfc3339.bright_black(),
                    badge,
                    ev.ip.to_string().bright_cyan(),
                    sanitize_terminal_text(&ev.detail)
                );
            }

            let flapping: Vec<_> = timeline
                .host_stats
                .iter()
                .filter(|s| s.is_flapping)
                .collect();
            if !flapping.is_empty() {
                println!(
                    "\n⚠️  FLAPPING / INTERMITTENT BEACON HOSTS DETECTED ({}):",
                    flapping.len()
                );
                for f in flapping {
                    println!(
                        "  • {} (Joined: {}x, Left: {}x)",
                        f.ip.to_string().bright_red().bold(),
                        f.join_count,
                        f.leave_count
                    );
                }
            }
        }

        Some(Commands::Report { format, output, db }) => {
            let db_path = db.unwrap_or_else(|| PathBuf::from(&config.db_path));
            let target_ledger = NexusLedger::open(&db_path)?;
            let hosts = target_ledger.list_hosts(250)?;
            let mut doc = NexusReportDocument::new(&config.node_label, &config.subnet_cidr);
            for h in hosts {
                doc.add_host(h);
            }

            let rendered = match format.to_lowercase().as_str() {
                "ascii" => AsciiFormatter::render(&doc),
                "markdown" | "md" => MarkdownFormatter::render(&doc),
                "csv" => CsvFormatter::render(&doc),
                "json" => JsonFormatter::render(&doc),
                "jsonl" => JsonlFormatter::render(&doc),
                _ => HtmlFormatter::render(&doc),
            };

            if let Some(out_path) = output {
                fs::write(&out_path, &rendered)?;
                println!(
                    "✅ Generated {} report at: {}",
                    format.to_uppercase(),
                    out_path.display().to_string().bright_green()
                );
            } else {
                println!("{}", rendered);
            }
        }

        Some(Commands::Audit { db }) => {
            let db_path = db.unwrap_or_else(|| PathBuf::from(&config.db_path));
            println!(
                "🔍 Auditing cryptographic SHA-256 blockchain ledger at: {}",
                db_path.display()
            );
            let target_ledger = NexusLedger::open(&db_path)?;
            match target_ledger.verify_stored_chain_integrity(&config.secret_key) {
                Ok(blocks) => println!("✅ Blockchain Integrity 100% VERIFIED across {} blocks (Zero Tampering Detected)", blocks),
                Err(e) => {
                    eprintln!("❌ BLOCKCHAIN AUDIT FAILURE: {}", e);
                    std::process::exit(1);
                }
            }
        }

        Some(Commands::Monitor { db }) => {
            let db_path = db.unwrap_or_else(|| PathBuf::from(&config.db_path));
            let target_ledger = NexusLedger::open(&db_path)?;
            println!("📡 Launching Live Nexus Incident Monitor HUD...");
            println!(
                "Subnet: {} | Mode: Passive + Active Sweep | Status: ARMED",
                config.subnet_cidr
            );
            let stats = target_ledger.get_summary_stats()?;
            println!(
                "Active Devices: {} | Rogue Alerts: {} | Total Snapshots: {}",
                stats.active_hosts, stats.rogue_hosts, stats.total_snapshots
            );
        }

        Some(Commands::Ingest { file }) => {
            let json_str = fs::read_to_string(&file)?;
            let snapshot = import_air_gapped_json(&json_str, &config.secret_key)?;
            ledger.record_snapshot(&snapshot)?;
            println!(
                "📥 Ingested forensic snapshot '{}' ({} hosts, signature verified ✅)",
                snapshot.id.bright_cyan(),
                snapshot.hosts.len()
            );
        }

        None => println!("Use 'nexus-recon --help' to view available commands."),
    }

    Ok(())
}
