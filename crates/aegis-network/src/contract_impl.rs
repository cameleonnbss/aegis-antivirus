//! Implémentation des traits figés du contrat réseau
//! ([`aegis_common::contract::network`]) sur les types existants du crate.
//!
//! Choix d'intégration : les structures intrinsèques (`DnsFilter`,
//! `IocMatcher`, `NetworkGuard`) gardent leur API sync v0.1 — le proxy les
//! utilise en threads OS — et le module ajoute la façade async :
//! - listes dynamiques en mutabilité intérieure (`Arc<Mutex<Vec<_>>>`),
//! - bus [`tokio::sync::broadcast`] d'événements au format contrat,
//! - détection de beaconing sur fenêtre glissante de 60 secondes.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::{watch, Mutex as AsyncMutex};

use aegis_common::contract::common_types::{
    AegisError as ContractError, NetworkEvent as ContractNetworkEvent, PolicyAction,
    ProtectionStatus, Verdict,
};
use aegis_common::contract::network::{
    BeaconDetector, ConnectionSource, DnsFilter as DnsFilterTrait, IocMatcher as IocMatcherTrait,
    NetworkConfig, NetworkGuard as NetworkGuardTrait, RuleEffect,
};

use crate::{matches_domain_entry, DnsFilter, IocMatcher, NetworkGuard};

/// Fenêtre d'observation du beaconing, en secondes.
const BEACON_WINDOW_SECS: u64 = 60;

// ---------------------------------------------------------------------------
// DnsFilter (contrat)
// ---------------------------------------------------------------------------

#[async_trait]
impl DnsFilterTrait for DnsFilter {
    /// Charge des listes additionnelles (format hosts ou un nom par ligne),
    /// sans écraser la liste statique déjà en mémoire.
    async fn load(&self, paths: &[PathBuf]) -> Result<usize, ContractError> {
        let mut added = 0usize;
        for path in paths {
            // I/O court : lecture bloquante assumée (feature tokio "fs" hors contrat).
            let content = std::fs::read_to_string(path).map_err(|error| ContractError::Io {
                message: format!("{} : {}", path.display(), error),
            })?;
            let mut dynamic = self
                .dynamic
                .lock()
                .map_err(|_| ContractError::internal("verrou liste dynamique"))?;
            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let domain = if line.starts_with("0.0.0.0") || line.starts_with("127.0.0.1") {
                    line.split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .to_ascii_lowercase()
                } else {
                    line.to_ascii_lowercase()
                };
                let domain = domain
                    .trim_start_matches("*.")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if domain.is_empty() {
                    continue;
                }
                if !dynamic.iter().any(|existing| existing == &domain) {
                    dynamic.push(domain);
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    /// Même sémantique que l'appel intrinsèque : statique + dynamique.
    fn is_blocked(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let dynamics = self
            .dynamic
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();
        self.domains
            .iter()
            .chain(dynamics.iter())
            .any(|blocked| matches_domain_entry(blocked, &domain))
    }

    fn len(&self) -> usize {
        self.domains.len() + self.dynamic.lock().map(|list| list.len()).unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// IocMatcher (contrat)
// ---------------------------------------------------------------------------

#[async_trait]
impl IocMatcherTrait for IocMatcher {
    /// Charge des IOC additionnels (`domain:`, `ip:`, `hash:`) sans vider
    /// la base statique.
    async fn load(&self, paths: &[PathBuf]) -> Result<usize, ContractError> {
        let mut added = 0usize;
        for path in paths {
            // I/O court : lecture bloquante assumée (feature tokio "fs" hors contrat).
            let content = std::fs::read_to_string(path).map_err(|error| ContractError::Io {
                message: format!("{} : {}", path.display(), error),
            })?;
            let mut domains = self
                .extra_domains
                .lock()
                .map_err(|_| ContractError::internal("verrou IOC domaines"))?;
            let mut ips = self
                .extra_ips
                .lock()
                .map_err(|_| ContractError::internal("verrou IOC ips"))?;
            let mut hashes = self
                .extra_hashes
                .lock()
                .map_err(|_| ContractError::internal("verrou IOC hashes"))?;
            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(value) = line.strip_prefix("domain:") {
                    domains.push(value.trim().trim_end_matches('.').to_ascii_lowercase());
                    added += 1;
                } else if let Some(value) = line.strip_prefix("ip:") {
                    ips.push(value.trim().to_string());
                    added += 1;
                } else if let Some(value) = line.strip_prefix("hash:") {
                    hashes.push(value.trim().to_ascii_lowercase());
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    /// Cherche une correspondance sur les trois axes ; renvoie l'identifiant.
    fn matches(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        sha256: Option<&str>,
    ) -> Option<String> {
        if let Some(domain) = domain {
            if let Some(found) = self.matches_domain(domain) {
                return Some(found);
            }
        }
        if let Some(ip) = ip {
            if let Some(found) = self.matches_ip(&ip.to_string()) {
                return Some(found);
            }
        }
        if let Some(hash) = sha256 {
            if let Some(found) = self.matches_hash(hash) {
                return Some(found);
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// NetworkGuard (contrat) + BeaconDetector + source d'événements
// ---------------------------------------------------------------------------

#[async_trait]
impl NetworkGuardTrait for NetworkGuard {
    /// Démarre le proxy v0.1 et branche le bus contrat ; applique les
    /// fichiers IOC et les règles de la configuration.
    async fn start(&self, config: NetworkConfig) -> Result<(), ContractError> {
        if self.is_running() {
            return Ok(());
        }
        *self
            .beacon_threshold
            .lock()
            .map_err(|_| ContractError::internal("verrou seuil beaconing"))? =
            config.beacon_threshold_per_minute;

        if config.dns_filter_enabled {
            // Appel entièrement qualifié : la méthode intrinsèque `load` a
            // une autre signature (un seul chemin).
            IocMatcherTrait::load(&*self.ioc, &config.ioc_files).await?;
        }

        // Règles applicatives : Block → liste dynamique, peu importe le processus.
        {
            let mut blocks = self
                .dynamic_blocks
                .lock()
                .map_err(|_| ContractError::internal("verrou blocages"))?;
            for rule in &config.rules {
                if rule.effect != RuleEffect::Block {
                    continue;
                }
                if let Some(suffix) = &rule.domain_suffix {
                    blocks.insert(suffix.trim_end_matches('.').to_ascii_lowercase());
                }
                if let Some(ip) = &rule.ip {
                    blocks.insert(ip.to_string());
                }
            }
        }

        // Le proxy sync pousse déjà les événements contrat dans `bus` ; le
        // canal legacy est simplement drainé pour la façade contrat.
        let (sender, receiver) = std::sync::mpsc::channel();
        self.start(&config.proxy_bind, sender)
            .map_err(|error| ContractError::Network {
                message: error.to_string(),
            })?;
        std::thread::spawn(move || while receiver.recv().is_ok() {});
        Ok(())
    }

    /// Arrête le proxy (le drain legacy se termine avec le dernier sender).
    async fn stop(&self) -> Result<(), ContractError> {
        self.stop().map_err(|error| ContractError::Network {
            message: error.to_string(),
        })
    }

    /// Abonnement aux événements du proxy, au format contrat.
    fn subscribe(
        &self,
    ) -> Result<tokio::sync::broadcast::Receiver<ContractNetworkEvent>, ContractError> {
        Ok(self.bus.subscribe())
    }

    fn proxy_address(&self) -> Result<String, ContractError> {
        Ok(self.proxy_address())
    }

    /// Évalue domaine et/ou IP ; mappe la décision v0.1 vers le contrat.
    async fn evaluate(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        _process: Option<&PathBuf>,
    ) -> Result<(Verdict, PolicyAction), ContractError> {
        let target = match (domain, ip) {
            (Some(domain), _) => domain.to_string(),
            (None, Some(ip)) => ip.to_string(),
            (None, None) => {
                return Err(ContractError::config("ni domaine ni adresse IP à évaluer"))
            }
        };
        let decision = self.evaluate(&target);
        Ok(match decision.action {
            aegis_common::PolicyAction::Block => (Verdict::Malicious, PolicyAction::Block),
            aegis_common::PolicyAction::Observe => (Verdict::Suspicious, PolicyAction::Observe),
            aegis_common::PolicyAction::Warn => (Verdict::Suspicious, PolicyAction::Warn),
            aegis_common::PolicyAction::Quarantine => {
                (Verdict::Malicious, PolicyAction::Quarantine)
            }
            aegis_common::PolicyAction::Allow => (Verdict::Clean, PolicyAction::Allow),
        })
    }

    /// Bloque à chaud la cible de l'événement `event_id` (fenêtre des 256
    /// derniers événements proxy) ; les prochaines connexions prendront 403.
    async fn block(&self, event_id: &str) -> Result<(), ContractError> {
        let target = {
            let recent = self
                .recent_events
                .lock()
                .map_err(|_| ContractError::internal("verrou journal événements"))?;
            recent
                .iter()
                .find(|(id, _)| id == event_id)
                .map(|(_, target)| target.clone())
        };
        let target = target.ok_or_else(|| ContractError::NotFound {
            path: format!("événement réseau {}", event_id),
        })?;
        self.dynamic_blocks
            .lock()
            .map_err(|_| ContractError::internal("verrou blocages"))?
            .insert(target);
        Ok(())
    }

    fn status(&self) -> ProtectionStatus {
        if self.is_running() {
            ProtectionStatus::Active
        } else {
            ProtectionStatus::Disabled
        }
    }
}

#[async_trait]
impl BeaconDetector for NetworkGuard {
    /// Enregistre une connexion sortante ; vrai si le débit sur 60 s atteint
    /// le seuil configuré (`beacon_threshold_per_minute`).
    fn observe(&self, domain: &str, process: &str) -> Result<bool, ContractError> {
        let key = format!("{}|{}", domain.to_ascii_lowercase(), process);
        let now = Instant::now();
        let threshold = *self
            .beacon_threshold
            .lock()
            .map_err(|_| ContractError::internal("verrou seuil beaconing"))?;
        let mut beacons = self
            .beacons
            .lock()
            .map_err(|_| ContractError::internal("verrou beaconing"))?;
        let window = beacons.entry(key).or_default();
        window.push_back(now);
        while let Some(front) = window.front() {
            if now.duration_since(*front) > Duration::from_secs(BEACON_WINDOW_SECS) {
                window.pop_front();
            } else {
                break;
            }
        }
        Ok(window.len() as u32 >= threshold.max(1))
    }

    /// Réinitialise toutes les fenêtres d'observation.
    fn reset(&self) -> Result<(), ContractError> {
        self.beacons
            .lock()
            .map_err(|_| ContractError::internal("verrou beaconing"))?
            .clear();
        Ok(())
    }
}

/// Source d'événements réseau : pont entre le bus interne du proxy et le
/// canal fourni par l'appelant (abstraction user-mode, pas d'ETW v0.2).
pub struct ProxyConnectionSource {
    guard: NetworkGuard,
    shutdown: AsyncMutex<Option<watch::Sender<bool>>>,
    task: AsyncMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ProxyConnectionSource {
    pub fn new(guard: NetworkGuard) -> Self {
        Self {
            guard,
            shutdown: AsyncMutex::new(None),
            task: AsyncMutex::new(None),
        }
    }
}

#[async_trait]
impl ConnectionSource for ProxyConnectionSource {
    /// Transfère les événements du bus proxy vers le canal `sink`.
    async fn start(
        &self,
        sink: tokio::sync::broadcast::Sender<ContractNetworkEvent>,
    ) -> Result<(), ContractError> {
        self.stop().await?;
        let (tx, mut rx) = watch::channel(false);
        let mut bus_rx = self.guard.bus.subscribe();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow_and_update() {
                            break;
                        }
                    }
                    received = bus_rx.recv() => match received {
                        Ok(event) => {
                            let _ = sink.send(event);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        });
        *self.shutdown.lock().await = Some(tx);
        *self.task.lock().await = Some(task);
        Ok(())
    }

    async fn stop(&self) -> Result<(), ContractError> {
        if let Some(sender) = self.shutdown.lock().await.take() {
            let _ = sender.send(true);
        }
        if let Some(task) = self.task.lock().await.take() {
            if tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .is_err()
            {
                eprintln!("[network] pont d'événements trop lent à se fermer");
            }
        }
        Ok(())
    }

    fn backend_name(&self) -> &str {
        "proxy user-mode 127.0.0.1 (pas d'ETW)"
    }
}

/// Ensemble de blocage courant, exposé en lecture pour le diagnostic.
impl NetworkGuard {
    pub fn blocked_targets(&self) -> HashSet<String> {
        self.dynamic_blocks
            .lock()
            .map(|set| set.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn contract_dns_load_bloque_a_chaud() {
        let directory = tempfile::tempdir().expect("test : tempdir");
        let list = directory.path().join("block.txt");
        std::fs::write(&list, b"0.0.0.0 dyn.example\n# commentaire\n").expect("test : écriture");
        let filter = DnsFilter::default();
        let count = DnsFilterTrait::load(&filter, &[list])
            .await
            .expect("test : chargement contrat");
        assert_eq!(count, 1);
        assert!(filter.is_blocked("sub.dyn.example"));
        assert_eq!(DnsFilterTrait::len(&filter), 1);
        assert_eq!(DnsFilterTrait::len(&DnsFilter::default()), 0);
    }

    #[tokio::test]
    async fn contrat_ioc_trouve_domaine_ip_hash() {
        let directory = tempfile::tempdir().expect("test : tempdir");
        let file = directory.path().join("ioc.txt");
        std::fs::write(
            &file,
            b"domain:c2.example\nip:192.0.2.7\nhash:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
        )
        .expect("test : écriture");
        let matcher = IocMatcher::default();
        let count = IocMatcherTrait::load(&matcher, &[file])
            .await
            .expect("test : chargement IOC");
        assert_eq!(count, 3);
        assert!(matcher
            .matches(Some("sub.c2.example"), None, None)
            .is_some());
        assert!(IocMatcherTrait::matches(
            &matcher,
            None,
            Some("192.0.2.7".parse().expect("ip")),
            None
        )
        .is_some());
        assert!(IocMatcherTrait::matches(&matcher, None, None, Some(&"b".repeat(64))).is_some());
        assert!(matcher.matches(Some("safe.example"), None, None).is_none());
    }

    #[test]
    fn beacon_detector_seuil_et_reset() {
        let guard = NetworkGuard::new(DnsFilter::default(), IocMatcher::default(), false);
        *guard.beacon_threshold.lock().expect("test : verrou") = 3;
        assert!(!guard
            .observe("c2.example", "upd.exe")
            .expect("test : observe"));
        assert!(!guard
            .observe("c2.example", "upd.exe")
            .expect("test : observe"));
        assert!(guard
            .observe("c2.example", "upd.exe")
            .expect("test : observe"));
        // Autre couple domaine|processus : fenêtre indépendante.
        assert!(!guard
            .observe("autre.example", "svc.exe")
            .expect("test : observe"));
        BeaconDetector::reset(&guard).expect("test : reset");
        assert!(!guard
            .observe("c2.example", "upd.exe")
            .expect("test : observe"));
    }

    #[tokio::test]
    async fn blocage_a_chaud_apres_identifiant_evenement() {
        let guard = NetworkGuard::new(DnsFilter::default(), IocMatcher::default(), false);
        guard
            .recent_events
            .lock()
            .expect("test : verrou")
            .push_back(("evt-1".to_string(), "dropzone.example".to_string()));
        NetworkGuardTrait::block(&guard, "evt-1")
            .await
            .expect("test : blocage");
        let (verdict, action) =
            NetworkGuardTrait::evaluate(&guard, Some("dropzone.example"), None, None)
                .await
                .expect("test : évaluation");
        assert_eq!(verdict, Verdict::Malicious);
        assert_eq!(action, PolicyAction::Block);
        assert!(NetworkGuardTrait::block(&guard, "inconnu").await.is_err());
        assert!(guard.blocked_targets().contains("dropzone.example"));
    }

    #[tokio::test]
    async fn statut_reflete_le_proxy() {
        let guard = NetworkGuard::new(DnsFilter::default(), IocMatcher::default(), false);
        assert_eq!(
            NetworkGuardTrait::status(&guard),
            ProtectionStatus::Disabled
        );
        assert_eq!(
            NetworkGuardTrait::proxy_address(&guard).expect("test : adresse"),
            String::new()
        );
    }
}
