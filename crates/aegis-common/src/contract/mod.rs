//! Point d'entrée du crate partagé `aegis-common`.
//!
//! À copier vers `crates/aegis-common/src/lib.rs` par l'agent `devops`.
//! CONTRAT FIGÉ pour les agents 01 à 05.

pub mod common_types;
pub mod network;
pub mod realtime;
pub mod scan_engine;
pub mod ui_bridge;

pub use common_types::*;
pub use network::{
    BeaconDetector, ConnectionSource, DnsFilter, IocMatcher, NetworkConfig, NetworkGuard,
    NetworkRule, RuleEffect,
};
pub use realtime::{RansomwareGuard, RealtimeConfig, RealtimeDecision, RealtimeMonitor};
pub use scan_engine::{
    DecisionPolicy, ProgressSink, QuarantineStore, ScanEngine, SignatureUpdater, VerdictCache,
};
pub use ui_bridge::{EventStream, ServiceApi, UiContractDoc};

/// Version du contrat. Toute modification par l'intégrateur doit
/// incrémenter ce nombre et ajouter une entrée dans `DECISIONS.md`.
pub const CONTRACT_VERSION: &str = "0.1.0";
