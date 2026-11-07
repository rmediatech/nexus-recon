pub mod config;
pub mod diff;
pub mod error;
pub mod fingerprint;
pub mod models;
pub mod oui;
pub mod provenance;
pub mod safety;
pub mod scanner;
pub mod topology;
pub mod trie;

pub use config::NexusConfig;
pub use diff::{
    HostPresenceStat, NetworkDiff, PresenceEvent, PresenceEventKind, PresenceTimeline,
    SnapshotDiffEngine,
};
pub use error::{NexusError, Result};
pub use fingerprint::ServiceFingerprintMatcher;
pub use models::{HostRecord, HostStatus, PortScanResult, SubnetAuditSnapshot};
pub use oui::{MacClassification, OuiDatabase};
pub use provenance::{verify_sovereign_watermark, SOVEREIGN_KEY_ID};
pub use safety::{NexusAction, NexusSafetyMatrix, SafetyTier};
pub use scanner::SubnetScanner;
pub use topology::{classify_host_role, sanitize_terminal_text, SubnetTopologyGraph, TopologyRole};
pub use trie::SubnetRadixTrie;
