//! Types partagés par tous les modules Aegis.

use std::collections::HashMap;
use std::path::PathBuf;

/// Contrats asynchrones figés entre les crates Aegis (vague 2).
pub mod contract;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Erreur canonique, sérialisable pour l'IPC et l'API HTTP locale.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AegisError {
    #[error("entrée/sortie : {message}")]
    Io { message: String },
    #[error("configuration : {message}")]
    Config { message: String },
    #[error("introuvable : {path}")]
    NotFound { path: String },
    #[error("analyse annulée")]
    Cancelled,
    #[error("signature invalide : {message}")]
    InvalidSignature { message: String },
    #[error("cryptographie : {message}")]
    Crypto { message: String },
    #[error("réseau : {message}")]
    Network { message: String },
    #[error("non pris en charge : {message}")]
    Unsupported { message: String },
    #[error("limite dépassée : {message}")]
    LimitExceeded { message: String },
    #[error("interne : {message}")]
    Internal { message: String },
}

impl AegisError {
    pub fn io(error: std::io::Error) -> Self {
        Self::Io {
            message: error.to_string(),
        }
    }
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config {
            message: message.into(),
        }
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Unknown,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl ThreatSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "inconnu",
            Self::Info => "info",
            Self::Low => "faible",
            Self::Medium => "moyen",
            Self::High => "élevé",
            Self::Critical => "critique",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatCategory {
    Virus,
    Trojan,
    Ransomware,
    Spyware,
    Packed,
    SuspiciousBehavior,
    Test,
    Other(String),
}

/// Verdict brut du moteur. La politique décide séparément de l'action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Skipped { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAction {
    Allow,
    Warn,
    Block,
    Quarantine,
    Observe,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Threat {
    pub id: String,
    pub name: String,
    pub category: ThreatCategory,
    pub severity: ThreatSeverity,
    pub rule_id: String,
    pub confidence: f32,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub id: String,
    pub path: PathBuf,
    pub verdict: Verdict,
    pub threats: Vec<Threat>,
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub scanned_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub engine_version: String,
}

impl Detection {
    pub fn max_severity(&self) -> ThreatSeverity {
        self.threats
            .iter()
            .map(|t| t.severity)
            .max()
            .unwrap_or(ThreatSeverity::Unknown)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    pub recursive: bool,
    pub max_depth: usize,
    pub max_file_size_bytes: u64,
    pub enable_signatures: bool,
    pub enable_heuristics: bool,
    pub exclusions: Vec<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            max_depth: 24,
            max_file_size_bytes: 256 * 1024 * 1024,
            enable_signatures: true,
            enable_heuristics: true,
            exclusions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scan_id: String,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub current_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub target: PathBuf,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub threats_found: u64,
    pub detections: Vec<Detection>,
    pub errors: Vec<String>,
    pub skipped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileEventKind {
    Created,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvent {
    pub id: String,
    pub kind: FileEventKind,
    pub path: PathBuf,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub id: String,
    pub domain: String,
    pub direction: Direction,
    pub action: PolicyAction,
    pub reason: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationMode {
    Observe,
    Protect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub mode: OperationMode,
    pub realtime_enabled: bool,
    pub network_enabled: bool,
    pub auto_quarantine: bool,
    pub telemetry_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: OperationMode::Protect,
            realtime_enabled: true,
            network_enabled: true,
            auto_quarantine: true,
            telemetry_enabled: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionState {
    pub engine: bool,
    pub realtime: bool,
    pub network: bool,
    pub mode: OperationMode,
    pub signature_count: usize,
    pub signature_version: String,
    pub last_scan_at: Option<DateTime<Utc>>,
    pub scans_total: u64,
    pub threats_blocked: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub stored_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantined_at: DateTime<Utc>,
    pub threat_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub target: String,
    pub action: PolicyAction,
    pub reason: String,
    pub metadata: HashMap<String, String>,
}

/// Événement poussé vers l'interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AppEvent {
    Detection(Detection),
    FileEvent(FileEvent),
    NetworkEvent(NetworkEvent),
    Log { level: String, message: String },
}
