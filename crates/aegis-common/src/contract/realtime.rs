//! Contrat de la protection temps réel — agent `realtime`.
//!
//! CONTRAT FIGÉ : ne modifier que par l'intégrateur, avec une entrée
//! correspondante dans `../DECISIONS.md`.
//!
//! Limite assumée en v0.1 : surveillance user-mode (`notify`, ETW, eBPF).
//! Aucun driver minifilter signé dans cette version.

use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::contract::common_types::{AegisError, FileEvent, ProtectionStatus};

/// Configuration de la surveillance temps réel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealtimeConfig {
    /// Répertoires surveillés. Vide = points de surveillance par défaut.
    pub watch_paths: Vec<PathBuf>,
    /// Délai de regroupement des événements dupliqués, en millisecondes.
    pub debounce_ms: u64,
    /// Taille maximale de la file d'événements.
    pub queue_capacity: usize,
    /// Fichiers-appâts utilisés pour détecter les ransomwares.
    pub canary_paths: Vec<PathBuf>,
    /// Analyser les fichiers à la création/modification.
    pub scan_on_write: bool,
    /// Mettre automatiquement en quarantaine (selon le mode global aussi).
    pub auto_quarantine: bool,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            watch_paths: Vec::new(),
            debounce_ms: 250,
            queue_capacity: 4096,
            canary_paths: Vec::new(),
            scan_on_write: true,
            auto_quarantine: true,
        }
    }
}

/// Surveillant du système de fichiers.
#[async_trait]
pub trait RealtimeMonitor: Send + Sync + 'static {
    /// Démarre la surveillance avec la configuration donnée.
    async fn start(&self, config: RealtimeConfig) -> Result<(), AegisError>;

    /// Arrête proprement la surveillance et vide les files.
    async fn stop(&self) -> Result<(), AegisError>;

    /// Abonnement aux événements bruts détectés.
    fn subscribe(&self) -> Result<broadcast::Receiver<FileEvent>, AegisError>;

    /// État courant de la protection.
    fn status(&self) -> ProtectionStatus;

    /// Suspend la surveillance pour une durée donnée, en secondes.
    async fn pause(&self, seconds: u64) -> Result<(), AegisError>;

    /// Ajoute une exclusion de chemin à chaud.
    async fn add_exclusion(&self, path: PathBuf) -> Result<(), AegisError>;

    /// Retire une exclusion de chemin à chaud.
    async fn remove_exclusion(&self, path: PathBuf) -> Result<(), AegisError>;
}

/// Détection de comportement de type ransomware.
#[async_trait]
pub trait RansomwareGuard: Send + Sync + 'static {
    /// Démarre la garde avec les fichiers-appâts configurés.
    async fn start(&self, config: RealtimeConfig) -> Result<(), AegisError>;

    /// Arrête la garde.
    async fn stop(&self) -> Result<(), AegisError>;

    /// Enregistre un fichier-appât supplémentaire.
    async fn register_canary(&self, path: PathBuf) -> Result<(), AegisError>;

    /// Vérifie immédiatement l'intégrité des appâts.
    async fn check_canaries(&self) -> Result<Vec<FileEvent>, AegisError>;

    /// Signale une suspicion : vrai si le comportement est jugé ransomware.
    async fn is_ransomware_behavior(&self, events: &[FileEvent]) -> Result<bool, AegisError>;
}

/// Décision prise pour un événement temps réel, exposée aux journaux et à l'UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealtimeDecision {
    Ignored { reason: String },
    Scanned { clean: bool },
    Blocked { reason: String },
    Quarantined { id: String },
    Failed { reason: String },
}
