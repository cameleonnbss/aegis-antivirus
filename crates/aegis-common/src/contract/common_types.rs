//! Types communs à tous les crates Aegis.
//!
//! CONTRAT FIGÉ : ne modifier que par l'agent intégrateur, avec une entrée
//! correspondante dans `../DECISIONS.md`.

use std::collections::HashMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Erreur canonique de tous les modules Aegis.
///
/// Les variantes sont sérialisables pour traverser la frontière IPC.
/// Aucun variant ne doit contenir d'objet OS brut ou de `std::io::Error` direct.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AegisError {
    #[error("erreur d'entrée/sortie : {message}")]
    Io { message: String },

    #[error("configuration invalide : {message}")]
    Config { message: String },

    #[error("chemin introuvable : {path}")]
    NotFound { path: String },

    #[error("accès refusé : {path}")]
    PermissionDenied { path: String },

    #[error("analyse annulée")]
    Cancelled,

    #[error("signature ou base de données invalide : {message}")]
    InvalidSignature { message: String },

    #[error("échec cryptographique : {message}")]
    Crypto { message: String },

    #[error("protocole / réseau : {message}")]
    Network { message: String },

    #[error("non pris en charge sur cette plateforme : {message}")]
    Unsupported { message: String },

    #[error("limite dépassée : {message}")]
    LimitExceeded { message: String },

    #[error("erreur interne : {message}")]
    Internal { message: String },
}

impl AegisError {
    pub fn io(error: &std::io::Error) -> Self {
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

/// Gravité d'une menace. L'ordre des variantes est significatif.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Unknown,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Famille d'une menace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatCategory {
    Virus,
    Worm,
    Trojan,
    Ransomware,
    Spyware,
    Adware,
    Rootkit,
    Backdoor,
    Phishing,
    CoinMiner,
    Macros,
    Packed,
    SuspiciousBehavior,
    NetworkIndicator,
    Other(String),
}

/// Résultat brut du moteur pour un objet analysé.
///
/// `Verdict` est volontairement distinct de `PolicyAction` : le moteur
/// constate, la politique décide. Cela permet le mode observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    /// Fichier exclu ou non analysable (trop gros, chiffré, etc.).
    Skipped {
        reason: String,
    },
}

/// Action décidée par la politique applicative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAction {
    Allow,
    Warn,
    Block,
    Quarantine,
    /// Mode observation : journaliser sans agir.
    Observe,
}

/// Une menace identifiée sur un objet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Threat {
    pub id: String,
    pub name: String,
    pub category: ThreatCategory,
    pub severity: ThreatSeverity,
    /// Identifiant de la règle YARA / IOC / heuristique à l'origine du signal.
    pub rule_id: String,
    /// Confiance entre 0.0 et 1.0.
    pub confidence: f32,
    pub description: String,
}

/// Détail d'un objet analysé.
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
    /// Gravité maximale portée par la détection.
    pub fn max_severity(&self) -> ThreatSeverity {
        self.threats
            .iter()
            .map(|threat| threat.severity)
            .max()
            .unwrap_or(ThreatSeverity::Unknown)
    }
}

/// Options d'une analyse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    pub recursive: bool,
    pub max_depth: u32,
    pub max_file_size_bytes: u64,
    pub follow_symlinks: bool,
    pub enable_signatures: bool,
    pub enable_heuristics: bool,
    pub skip_archives: bool,
    pub exclusions: Vec<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            max_depth: 16,
            max_file_size_bytes: 512 * 1024 * 1024,
            follow_symlinks: false,
            enable_signatures: true,
            enable_heuristics: true,
            skip_archives: false,
            exclusions: Vec::new(),
        }
    }
}

/// Cible d'une analyse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanTarget {
    Path(PathBuf),
    Memory { name: String, size_bytes: u64 },
}

/// Progression d'une analyse, poussée vers l'interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scan_id: String,
    pub files_scanned: u64,
    pub total_hint: Option<u64>,
    pub current_path: Option<PathBuf>,
    pub threats_found: u64,
    pub percent: Option<u8>,
}

/// Rapport d'une analyse complète.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub target: ScanTarget,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub detections: Vec<Detection>,
    pub errors: Vec<String>,
    pub skipped: u64,
}

/// Type d'événement filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileEventKind {
    Created,
    Modified,
    Deleted,
    Renamed,
    AttributesChanged,
}

/// Événement filesystem observé par la protection temps réel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvent {
    pub id: String,
    pub kind: FileEventKind,
    pub path: PathBuf,
    pub old_path: Option<PathBuf>,
    pub process: Option<String>,
    pub timestamp: DateTime<Utc>,
}

/// Type d'événement réseau.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkEventKind {
    DnsQuery,
    DnsResponse,
    ConnectionOpened,
    ConnectionClosed,
    TlsHandshake,
    HttpRequest,
}

/// Direction d'une connexion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Événement réseau observé par la protection réseau.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub id: String,
    pub kind: NetworkEventKind,
    pub direction: Direction,
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub domain: Option<String>,
    pub process: Option<String>,
    pub verdict: Verdict,
    pub action: PolicyAction,
    pub timestamp: DateTime<Utc>,
}

/// État de la protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtectionStatus {
    Active,
    Paused { until: DateTime<Utc> },
    Degraded { reason: String },
    Disabled,
}

/// État complet exposé à l'interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtectionState {
    pub engine: ProtectionStatus,
    pub realtime: ProtectionStatus,
    pub network: ProtectionStatus,
    pub signature_version: String,
    pub signature_updated_at: Option<DateTime<Utc>>,
    pub last_scan_at: Option<DateTime<Utc>>,
}

/// Événement envoyé au frontend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AppEvent {
    ScanProgress(ScanProgress),
    ScanCompleted(ScanReport),
    Detection(Detection),
    FileEvent(FileEvent),
    NetworkEvent(NetworkEvent),
    ProtectionChanged(ProtectionState),
    Log {
        level: String,
        target: String,
        message: String,
    },
    UpdateAvailable {
        version: String,
    },
}

/// Mode global de l'application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationMode {
    /// Journaliser sans bloquer.
    Observe,
    /// Appliquer la politique : bloquer et mettre en quarantaine.
    Protect,
}

/// Réglages utilisateur, sérialisés dans le fichier de configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub mode: OperationMode,
    pub realtime_enabled: bool,
    pub network_enabled: bool,
    pub dns_filter_enabled: bool,
    pub heuristics_enabled: bool,
    pub auto_quarantine: bool,
    pub notifications_enabled: bool,
    pub exclusions: Vec<PathBuf>,
    pub update_url: String,
    /// Toujours faux ; conservé pour rendre l'absence de télémétrie explicite.
    pub telemetry_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: OperationMode::Protect,
            realtime_enabled: true,
            network_enabled: true,
            dns_filter_enabled: true,
            heuristics_enabled: true,
            auto_quarantine: true,
            notifications_enabled: true,
            exclusions: Vec::new(),
            update_url: String::new(),
            telemetry_enabled: false,
        }
    }
}

/// Entrée de quarantaine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub stored_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantined_at: DateTime<Utc>,
    pub threat_name: String,
    pub severity: ThreatSeverity,
}

/// Métadonnées d'une base de signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub version: String,
    pub built_at: DateTime<Utc>,
    pub rule_count: u32,
    pub sha256: String,
}

/// Journal d'une décision de politique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub target: String,
    pub verdict: Verdict,
    pub action: PolicyAction,
    pub reason: String,
    pub metadata: HashMap<String, String>,
}

/// Identifiant d'une analyse, utilisé pour le suivi et l'annulation.
pub type ScanId = String;

/// Identifiant d'une entrée de quarantaine.
pub type QuarantineId = String;
