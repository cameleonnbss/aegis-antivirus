//! Contrat de la protection réseau — agent `network`.
//!
//! CONTRAT FIGÉ : ne modifier que par l'intégrateur, avec une entrée
//! correspondante dans `../DECISIONS.md`.
//!
//! Limite assumée : pas de MITM TLS par défaut. L'analyse porte sur DNS,
//! SNI, certificats et métadonnées de connexion.

use std::net::IpAddr;
use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::contract::common_types::{
    AegisError, NetworkEvent, PolicyAction, ProtectionStatus, Verdict,
};

/// Règle de filtrage applicatif.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleEffect {
    Allow,
    Block,
    Journal,
}

/// Règle associée à un processus, un domaine ou une adresse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRule {
    pub id: String,
    pub effect: RuleEffect,
    pub process: Option<PathBuf>,
    pub domain_suffix: Option<String>,
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub note: String,
}

/// Configuration de la protection réseau.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    pub proxy_enabled: bool,
    pub proxy_bind: String,
    pub dns_filter_enabled: bool,
    pub ioc_files: Vec<PathBuf>,
    pub rules: Vec<NetworkRule>,
    pub beacon_threshold_per_minute: u32,
    pub queue_capacity: usize,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            proxy_enabled: true,
            proxy_bind: "127.0.0.1:0".to_string(),
            dns_filter_enabled: true,
            ioc_files: Vec::new(),
            rules: Vec::new(),
            beacon_threshold_per_minute: 20,
            queue_capacity: 4096,
        }
    }
}

/// Garde réseau principale.
#[async_trait]
pub trait NetworkGuard: Send + Sync + 'static {
    /// Démarre proxy, filtre DNS et collecte d'événements.
    async fn start(&self, config: NetworkConfig) -> Result<(), AegisError>;

    /// Arrête proprement tous les composants.
    async fn stop(&self) -> Result<(), AegisError>;

    /// Abonnement aux événements réseau.
    fn subscribe(&self) -> Result<broadcast::Receiver<NetworkEvent>, AegisError>;

    /// Adresse réellement utilisée par le proxy (utile quand le port est 0).
    fn proxy_address(&self) -> Result<String, AegisError>;

    /// Évalue une connexion et renvoie le verdict et l'action.
    async fn evaluate(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        process: Option<&PathBuf>,
    ) -> Result<(Verdict, PolicyAction), AegisError>;

    /// Bloque une connexion en cours identifiée par son id.
    async fn block(&self, event_id: &str) -> Result<(), AegisError>;

    /// État courant de la protection.
    fn status(&self) -> ProtectionStatus;
}

/// Filtre DNS par liste de domaines.
#[async_trait]
pub trait DnsFilter: Send + Sync + 'static {
    /// Charge une liste de domaines, un par ligne, avec support des sous-domaines.
    async fn load(&self, paths: &[PathBuf]) -> Result<usize, AegisError>;

    /// Vrai si le domaine doit être bloqué.
    fn is_blocked(&self, domain: &str) -> bool;

    /// Nombre de domaines chargés.
    fn len(&self) -> usize;

    /// Vrai si aucune entrée n'est chargée.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Moteur d'indicateurs de compromission.
#[async_trait]
pub trait IocMatcher: Send + Sync + 'static {
    /// Charge des IOC depuis des fichiers texte (format documenté dans le README).
    async fn load(&self, paths: &[PathBuf]) -> Result<usize, AegisError>;

    /// Cherche une correspondance et renvoie l'identifiant de l'IOC.
    fn matches(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        sha256: Option<&str>,
    ) -> Option<String>;
}

/// Détecteur de beaconing / C2.
#[async_trait]
pub trait BeaconDetector: Send + Sync + 'static {
    /// Enregistre une connexion sortante et renvoie vrai si le pattern est suspect.
    fn observe(&self, domain: &str, process: &str) -> Result<bool, AegisError>;

    /// Réinitialise la fenêtre d'observation.
    fn reset(&self) -> Result<(), AegisError>;
}

/// Source d'événements réseau bas niveau, abstrayant ETW / eBPF / user-mode.
#[async_trait]
pub trait ConnectionSource: Send + Sync + 'static {
    /// Ouvre la source et commence à pousser dans le canal.
    async fn start(&self, sink: broadcast::Sender<NetworkEvent>) -> Result<(), AegisError>;

    /// Ferme la source.
    async fn stop(&self) -> Result<(), AegisError>;

    /// Plateforme et mécanisme utilisés, pour le journal et le README.
    fn backend_name(&self) -> &str;
}
