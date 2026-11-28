//! Contrat du pont service ↔ interface — agent `gui`.
//!
//! CONTRAT FIGÉ : ne modifier que par l'intégrateur, avec une entrée
//! correspondante dans `../DECISIONS.md`.

use std::path::PathBuf;

use async_trait::async_trait;

use crate::contract::common_types::{
    AegisError, AppEvent, DecisionRecord, NetworkEvent, OperationMode, ProtectionState,
    QuarantineEntry, QuarantineId, ScanId, ScanOptions, ScanReport, Settings,
};

/// API exposée par le service local à l'interface Tauri.
///
/// Toutes les méthodes sont sérialisables et ne doivent jamais exposer
/// de pointeurs, de handles OS ou de secrets.
#[async_trait]
pub trait ServiceApi: Send + Sync + 'static {
    /// État courant de la protection.
    async fn status(&self) -> Result<ProtectionState, AegisError>;

    /// Réglages courants.
    async fn settings(&self) -> Result<Settings, AegisError>;

    /// Applique de nouveaux réglages de façon atomique.
    async fn update_settings(&self, settings: Settings) -> Result<Settings, AegisError>;

    /// Change le mode global (observation / protection).
    async fn set_mode(&self, mode: OperationMode) -> Result<(), AegisError>;

    /// Lance une analyse. Renvoie un identifiant de suivi.
    async fn start_scan(&self, target: PathBuf, options: ScanOptions)
        -> Result<ScanId, AegisError>;

    /// Annule une analyse.
    async fn cancel_scan(&self, id: &ScanId) -> Result<(), AegisError>;

    /// Liste les rapports d'analyse récents.
    async fn scan_reports(&self) -> Result<Vec<ScanReport>, AegisError>;

    /// Liste les entrées de quarantaine.
    async fn quarantine(&self) -> Result<Vec<QuarantineEntry>, AegisError>;

    /// Restaure une entrée de quarantaine.
    async fn restore(&self, id: &QuarantineId, destination: PathBuf)
        -> Result<PathBuf, AegisError>;

    /// Supprime définitivement une entrée de quarantaine.
    async fn delete_quarantined(&self, id: &QuarantineId) -> Result<(), AegisError>;

    /// Événements réseau récents.
    async fn network_events(&self) -> Result<Vec<NetworkEvent>, AegisError>;

    /// Journal des décisions de politique.
    async fn decisions(&self) -> Result<Vec<DecisionRecord>, AegisError>;

    /// Déclenche la vérification et l'installation des mises à jour.
    async fn check_updates(&self) -> Result<String, AegisError>;

    /// Met la protection en pause pour une durée en secondes.
    async fn pause_protection(&self, seconds: u64) -> Result<(), AegisError>;

    /// Reprend la protection après une pause.
    async fn resume_protection(&self) -> Result<(), AegisError>;
}

/// Flux d'événements poussés vers l'interface (WebSocket ou canal Tauri).
#[async_trait]
pub trait EventStream: Send + Sync + 'static {
    /// Abonne un client et renvoie un identifiant d'abonnement.
    async fn subscribe(&self) -> Result<String, AegisError>;

    /// Récupère les événements en attente pour un abonnement.
    async fn drain(&self, subscription_id: &str) -> Result<Vec<AppEvent>, AegisError>;

    /// Se désabonne.
    async fn unsubscribe(&self, subscription_id: &str) -> Result<(), AegisError>;
}

/// Contrat que le frontend doit respecter : aucune logique métier dans l'UI.
///
/// Ce trait est documentaire ; il garantit que chaque écran ne consomme
/// que des données sérialisées et n'appelle jamais directement un moteur.
pub trait UiContractDoc {
    /// L'interface ne fait jamais de scan elle-même.
    /// Elle affiche `ScanProgress`, `ScanReport` et `Detection` tels quels.
    ///
    /// Les couleurs et libellés sont dérivés de `ThreatSeverity` et `Verdict`,
    /// jamais calculés côté frontend.
    fn ui_is_read_only() -> bool {
        true
    }
}
