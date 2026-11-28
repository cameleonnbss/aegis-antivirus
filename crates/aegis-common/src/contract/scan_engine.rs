//! Contrat du moteur d'analyse — agent `core-engine`.
//!
//! CONTRAT FIGÉ : ne modifier que par l'intégrateur, avec une entrée
//! correspondante dans `../DECISIONS.md`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;

use crate::contract::common_types::{
    AegisError, Detection, PolicyAction, QuarantineEntry, QuarantineId, ScanId, ScanOptions,
    ScanProgress, ScanReport, SignatureInfo,
};

/// Récepteur de progression, fourni par l'appelant (service IPC).
pub trait ProgressSink: Send + Sync + 'static {
    fn on_progress(&self, progress: ScanProgress);
}

/// Moteur d'analyse principal.
///
/// Le moteur produit des `Verdict`. Il n'applique jamais directement la
/// politique : c'est le pipeline de décision du service qui choisit
/// `PolicyAction` en fonction des réglages et du mode.
#[async_trait]
pub trait ScanEngine: Send + Sync + 'static {
    /// Analyse un fichier ou un objet unique.
    async fn scan_path(&self, path: &Path, options: &ScanOptions) -> Result<Detection, AegisError>;

    /// Analyse un buffer en mémoire (utilisé par le temps réel et le réseau).
    async fn scan_bytes(
        &self,
        name: &str,
        bytes: &[u8],
        options: &ScanOptions,
    ) -> Result<Detection, AegisError>;

    /// Analyse récursive, avec progression et annulation.
    async fn scan_directory(
        &self,
        root: &Path,
        options: &ScanOptions,
        sink: Option<Arc<dyn ProgressSink>>,
    ) -> Result<ScanReport, AegisError>;

    /// Annule une analyse en cours. Sans effet si l'identifiant est inconnu.
    fn cancel(&self, scan_id: &ScanId) -> Result<(), AegisError>;

    /// Identifiant de version du moteur et de ses règles.
    fn engine_version(&self) -> &str;
}

/// Stockage de quarantaine chiffré.
#[async_trait]
pub trait QuarantineStore: Send + Sync + 'static {
    /// Déplace une copie chiffrée du fichier dans la quarantaine.
    async fn quarantine(
        &self,
        detection: &Detection,
        original: &Path,
    ) -> Result<QuarantineId, AegisError>;

    /// Restaure un fichier vers `destination`, après vérification d'intégrité.
    async fn restore(&self, id: &QuarantineId, destination: &Path) -> Result<PathBuf, AegisError>;

    /// Supprime définitivement une entrée.
    async fn delete(&self, id: &QuarantineId) -> Result<(), AegisError>;

    /// Liste les entrées, la plus récente en premier.
    async fn list(&self) -> Result<Vec<QuarantineEntry>, AegisError>;

    /// Récupère une entrée précise.
    async fn get(&self, id: &QuarantineId) -> Result<Option<QuarantineEntry>, AegisError>;
}

/// Mise à jour des signatures, avec vérification Ed25519 et rollback.
#[async_trait]
pub trait SignatureUpdater: Send + Sync + 'static {
    /// Version actuellement chargée.
    fn current(&self) -> Result<Option<SignatureInfo>, AegisError>;

    /// Vérifie si une version plus récente existe sans rien appliquer.
    async fn check(&self) -> Result<Option<SignatureInfo>, AegisError>;

    /// Télécharge, vérifie, applique atomiquement. Renvoie la nouvelle version.
    async fn update(&self) -> Result<SignatureInfo, AegisError>;

    /// Revient à la version précédente si une mise à jour a échoué.
    async fn rollback(&self) -> Result<SignatureInfo, AegisError>;
}

/// Pipeline de décision : convertit un verdict en action selon le mode.
pub trait DecisionPolicy: Send + Sync + 'static {
    fn decide(&self, detection: &Detection) -> Result<PolicyAction, AegisError>;
}

/// Cache local des verdicts, clé par hash SHA-256.
#[async_trait]
pub trait VerdictCache: Send + Sync + 'static {
    async fn get(&self, sha256: &str) -> Result<Option<Detection>, AegisError>;
    async fn put(&self, detection: &Detection) -> Result<(), AegisError>;
    async fn invalidate(&self, sha256: &str) -> Result<(), AegisError>;
}
