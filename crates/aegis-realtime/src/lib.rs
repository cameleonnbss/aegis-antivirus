//! Protection temps réel user-mode : surveillance du système de fichiers
//! via `notify`, déduplication des événements et fichiers-appâts anti-ransomware.
//!
//! Limite assumée : pas de driver noyau. Un attaquant avec les droits
//! administrateur peut contourner cette couche ; c'est documenté.
//!
//! Deux façades cohabitent, autour d'un même état interne [`State`] et d'un
//! watcher `notify` unique :
//! - l'API intrinsèque (sync, `std::sync::mpsc`, types legacy
//!   `aegis_common::FileEvent`) historique, consommée par `aegis-service` ;
//! - les traits figés du contrat [`aegis_common::contract`]
//!   ([`RealtimeMonitorTrait`] et [`RansomwareGuard`]), diffusés au format
//!   contrat via un canal [`tokio::sync::broadcast`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use uuid::Uuid;

use async_trait::async_trait;

// Types « legacy » (racine aegis-common) — conservés pour l'API intrinsèque.
use aegis_common::{
    AegisError, FileEvent as LegacyFileEvent, FileEventKind as LegacyKind,
    ThreatSeverity as Severity,
};

// Types du contrat figé — façonne les événements diffusés en façade async.
use aegis_common::contract::common_types::{
    AegisError as ContractError, FileEvent as ContractFileEvent, FileEventKind as ContractKind,
    ProtectionStatus,
};
use aegis_common::contract::realtime::{
    RansomwareGuard, RealtimeConfig, RealtimeDecision, RealtimeMonitor as RealtimeMonitorTrait,
};

/// Nom de fichier des appâts placés sous chaque racine surveillée.
pub const CANARY_FILENAME: &str = ".aegis_canary.dat";

/// Seuil de rafale : nombre de modifications dans la fenêtre glissante.
pub const BURST_THRESHOLD: usize = 15;

/// Seuil de tempête de renommages dans la fenêtre glissante.
pub const RENAME_STORM_THRESHOLD: usize = 8;

/// Fenêtre glissante des compteurs comportementaux.
pub const BEHAVIOR_WINDOW: Duration = Duration::from_secs(10);

/// Durée de rétention d'un événement `From` en attente de son `To`.
const RENAME_PAIR_WINDOW: Duration = Duration::from_secs(2);

/// Extensions considérées comme typiques des rançongiciels.
const SUSPECT_EXTENSIONS: &[&str] = &[
    "crypt",
    "locked",
    "encrypted",
    "wcry",
    "zzuf",
    "pay",
    "bitcoin",
    "mychemical",
    "ecc",
    "kryptik",
    "sfile",
    "bloc",
    "enc",
    "pylock",
    "ratline",
    "veyrat",
    "teslacrypt",
];

/// Déréférence un mutex sans paniquer s'il est empoisonné : la protection
/// temps réel doit survivre à une frayeur de verrou.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Retire le préfixe verbatim `\\?\` que `fs::canonicalize` ajoute sous
/// Windows, pour comparer des chemins canoniques entre eux.
fn strip_verbatim(path: &Path) -> PathBuf {
    let raw = path.as_os_str().to_string_lossy().into_owned();
    match raw.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path.to_path_buf(),
    }
}

/// Chemin canonique « best effort » : canonise la partie existante du
/// chemin (en remontant aux ancêtres) puis rattache la queue inexistante
/// de façon purement lexicale (résolution des `..`).
fn canonical(path: &Path) -> PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(real) = fs::canonicalize(cursor) {
            let mut out = strip_verbatim(&real);
            for part in tail.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (cursor.parent(), cursor.file_name()) {
            (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
                tail.push(name.to_os_string());
                cursor = parent;
            }
            _ => break,
        }
    }
    // Dernier recours : normalisation lexicale seule.
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Extrait l'extension normalisée (minuscules) d'un chemin.
fn extension_of(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
}

/// Vrai si l'extension cible est typique d'un chiffrement ransomware,
/// comparée à l'extension d'origine si connue.
fn is_suspect_extension(event: &ContractFileEvent) -> bool {
    if event.kind != ContractKind::Renamed {
        return false;
    }
    let before = event.old_path.as_deref().and_then(extension_of);
    let after = extension_of(&event.path);
    match (before, after) {
        (Some(before), Some(after)) => {
            before != after && SUSPECT_EXTENSIONS.iter().any(|ext| *ext == after)
        }
        (None, Some(after)) => SUSPECT_EXTENSIONS.iter().any(|ext| *ext == after),
        _ => false,
    }
}

/// Représente une décision de garde, avec sa gravité.
///
/// Friction du contrat : [`RealtimeDecision`] ne porte pas de champ de
/// gravité ; cette structure l'associe à un [`Severity`] et à l'événement
/// déclencheur, pour les journaux et l'UI.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardAlert {
    /// Décision du contrat (Bloqué, Mis en quarantaine, …).
    pub decision: RealtimeDecision,
    /// Gravité attachée à la suspicion (High pour un appât touché).
    pub severity: Severity,
    /// Événement au format contrat ayant déclenché la décision.
    pub event: ContractFileEvent,
}

/// État interne partagé entre le watcher `notify`, les traits async et
/// l'API intrinsèque : une seule machine à états (running, paused,
/// exclusions, appâts, compteurs de rafales).
struct State {
    running: Mutex<bool>,
    /// Fin de suspension, si `pause` est actif.
    paused_until: Mutex<Option<DateTime<Utc>>>,
    /// Exclusions : préfixe de chemin → motif.
    exclusions: Mutex<HashMap<PathBuf, String>>,
    /// Appâts : chemin → empreinte SHA-256 de référence.
    canaries: Mutex<HashMap<PathBuf, String>>,
    /// Racines effectivement surveillées.
    watched: Mutex<Vec<PathBuf>>,
    /// File d'événements au format contrat (façade async).
    events: Mutex<broadcast::Sender<ContractFileEvent>>,
    /// File des décisions de garde.
    decisions: Mutex<broadcast::Sender<GuardAlert>>,
    /// Historique circulaire des dernières décisions.
    decision_log: Mutex<VecDeque<GuardAlert>>,
    /// Fenêtre glissante des modifications (rafale).
    mod_times: Mutex<VecDeque<Instant>>,
    /// Fenêtre glissante des renommages (tempête).
    rename_times: Mutex<VecDeque<Instant>>,
    /// Renommageurs `From` en attente de leur `To`.
    pending_renames: Mutex<Vec<(PathBuf, Instant)>>,
    /// Déduplication : clé événement+chemin → dernier horodatage.
    seen: Mutex<HashMap<String, Instant>>,
    /// Appâts déjà signalés (chemin,kind) : préserve la sémantique
    /// « une alerte par altération » de l'API intrinsèque v0.1.
    alerted: Mutex<HashSet<(PathBuf, String)>>,
    /// Délai de regroupement, en millisecondes.
    debounce_ms: AtomicU64,
    /// Capacité courante du canal `broadcast` (zéro reconstruction inutile).
    channel_capacity: AtomicU64,
    /// Canal mpsc de l'API intrinsèque, si démarrée en mode legacy.
    legacy: Mutex<Option<Sender<LegacyFileEvent>>>,
}

impl State {
    /// Construit un état neuf avec des canaux de capacité donnée.
    fn new(capacity: usize) -> Self {
        let capacity = if capacity == 0 { 4096 } else { capacity };
        let (event_tx, _) = broadcast::channel(capacity);
        let (decision_tx, _) = broadcast::channel(capacity);
        Self {
            running: Mutex::new(false),
            paused_until: Mutex::new(None),
            exclusions: Mutex::new(HashMap::new()),
            canaries: Mutex::new(HashMap::new()),
            watched: Mutex::new(Vec::new()),
            events: Mutex::new(event_tx),
            decisions: Mutex::new(decision_tx),
            decision_log: Mutex::new(VecDeque::new()),
            mod_times: Mutex::new(VecDeque::new()),
            rename_times: Mutex::new(VecDeque::new()),
            pending_renames: Mutex::new(Vec::new()),
            seen: Mutex::new(HashMap::new()),
            alerted: Mutex::new(HashSet::new()),
            debounce_ms: AtomicU64::new(250),
            channel_capacity: AtomicU64::new(capacity as u64),
            legacy: Mutex::new(None),
        }
    }

    /// Vrai si la surveillance est suspendue pour l'instant.
    fn is_paused(&self) -> bool {
        match *lock(&self.paused_until) {
            Some(until) => Utc::now() < until,
            None => false,
        }
    }

    /// Vrai si le chemin est couvert par une exclusion (préfixe canonique).
    fn is_excluded(&self, path: &Path) -> bool {
        let target = canonical(path);
        lock(&self.exclusions)
            .keys()
            .any(|prefix| target.starts_with(canonical(prefix)))
    }

    /// Enregistre une décision de garde dans l'historique et la diffuse.
    fn record_decision(&self, alert: GuardAlert) {
        {
            let mut log = lock(&self.decision_log);
            if log.len() >= 200 {
                log.pop_front();
            }
            log.push_back(alert.clone());
        }
        let _ = lock(&self.decisions).send(alert);
    }

    /// Comptabilise une modification ; renvoie vrai si la rafale dépasse le seuil.
    fn note_modification(&self, at: Instant) -> bool {
        self.window_crossing(&self.mod_times, at, BURST_THRESHOLD)
    }

    /// Comptabilise un renommage ; renvoie vrai si la tempête dépasse le seuil.
    fn note_rename(&self, at: Instant) -> bool {
        self.window_crossing(&self.rename_times, at, RENAME_STORM_THRESHOLD)
    }

    /// Glisse la fenêtre [at - BEHAVIOR_WINDOW, at] et teste le seuil.
    fn window_crossing(
        &self,
        times: &Mutex<VecDeque<Instant>>,
        at: Instant,
        threshold: usize,
    ) -> bool {
        let mut times = lock(times);
        times.push_back(at);
        while let Some(front) = times.front() {
            if at.duration_since(*front) > BEHAVIOR_WINDOW {
                times.pop_front();
            } else {
                break;
            }
        }
        times.len() >= threshold
    }

    /// Enregistre un appât (fichier créé avec un contenu aléatoire balisé,
    /// sans aucune signature connue) avec son empreinte de référence.
    fn register_canary(&self, path: &Path) -> Result<(), ContractError> {
        if !path.exists() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|error| ContractError::Io {
                    message: format!("{} : {}", parent.display(), error),
                })?;
            }
            let marker = format!("[AEGIS CANARY] {}", Uuid::new_v4());
            fs::write(path, marker.as_bytes()).map_err(|error| ContractError::Io {
                message: format!("{} : {}", path.display(), error),
            })?;
        }
        self.bless_canary(path)
    }

    /// Recalcule et mémorise l'empreinte de référence d'un appât existant.
    fn bless_canary(&self, path: &Path) -> Result<(), ContractError> {
        let bytes = fs::read(path).map_err(|error| ContractError::Io {
            message: format!("{} : {}", path.display(), error),
        })?;
        let hash = hex::encode(Sha256::digest(&bytes));
        lock(&self.canaries).insert(path.to_path_buf(), hash);
        // Un appât (re)béni peut alerter de nouveau : on purge ses entrées.
        lock(&self.alerted).retain(|(canary, _)| canary != path);
        Ok(())
    }

    /// Place un appât sous CHAQUE racine surveillée (correction : l'ancien
    /// code ne couvrait que `watch_paths[0]`).
    fn ensure_canaries_for_roots(&self, roots: &[PathBuf]) {
        for root in roots {
            let canary = root.join(CANARY_FILENAME);
            let known = {
                let canaries = lock(&self.canaries);
                let target = canonical(&canary);
                canaries.keys().any(|path| canonical(path) == target)
            };
            if !known {
                let _ = self.register_canary(&canary);
            }
        }
    }

    /// Vérifie l'intégrité des appâts, au format contrat : un événement
    /// `Modified` (altéré) ou `Deleted` (supprimé) par appât touché.
    fn check_canaries(&self) -> Vec<ContractFileEvent> {
        let mut events = Vec::new();
        let canaries = lock(&self.canaries).clone();
        for (path, expected) in canaries {
            let current = match fs::read(&path) {
                Ok(bytes) => hex::encode(Sha256::digest(&bytes)),
                Err(_) => {
                    events.push(ContractFileEvent {
                        id: Uuid::new_v4().to_string(),
                        kind: ContractKind::Deleted,
                        path,
                        old_path: None,
                        process: None,
                        timestamp: Utc::now(),
                    });
                    continue;
                }
            };
            if current != expected {
                events.push(ContractFileEvent {
                    id: Uuid::new_v4().to_string(),
                    kind: ContractKind::Modified,
                    path,
                    old_path: None,
                    process: None,
                    timestamp: Utc::now(),
                });
            }
        }
        events
    }

    /// Vrai si le comportement rapporté dans `events` évoque un ransomware :
    /// appât touché, rafale de modifications, tempête de renommages ou
    /// renommages vers des extensions suspectes.
    fn behavior_is_ransomware(&self, events: &[ContractFileEvent]) -> bool {
        let canaries = lock(&self.canaries).clone();
        if events.iter().any(|event| {
            canaries
                .keys()
                .any(|path| canonical(path) == canonical(&event.path))
        }) {
            return true;
        }
        if self.behavior_flags(events).0 {
            return true;
        }
        let renames: Vec<&ContractFileEvent> = events
            .iter()
            .filter(|event| event.kind == ContractKind::Renamed)
            .collect();
        if renames.len() >= RENAME_STORM_THRESHOLD {
            return true;
        }
        let suspect = renames
            .iter()
            .filter(|event| is_suspect_extension(event))
            .count();
        suspect >= 3 || (suspect >= 1 && renames.len() >= 5)
    }

    /// Teste une liste d'événements contre les seuils de rafale (sans les
    /// compteur d'état) : renvoie (rafale de modifications, rafale de
    /// renommages).
    fn behavior_flags(&self, events: &[ContractFileEvent]) -> (bool, bool) {
        let touching = events
            .iter()
            .filter(|event| matches!(event.kind, ContractKind::Modified | ContractKind::Created))
            .count();
        let renames = events
            .iter()
            .filter(|event| event.kind == ContractKind::Renamed)
            .count();
        (
            touching >= BURST_THRESHOLD,
            renames >= RENAME_STORM_THRESHOLD,
        )
    }

    /// Vrai si le chemin pointe vers un appât enregistré.
    fn is_canary_path(&self, path: &Path) -> bool {
        let target = canonical(path);
        lock(&self.canaries)
            .keys()
            .any(|canary| canonical(canary) == target)
    }

    /// Point d'entrée unique de diffusion d'un événement : exclusions
    /// honorées AVANT émission, garde anti-ransomware sur les appâts,
    /// compteurs de rafale, déduplication, puis diffusion `broadcast`
    /// (contrat) et `mpsc` (legacy).
    fn emit(&self, path: PathBuf, kind: ContractKind, old_path: Option<PathBuf>) {
        // 1. Les exclusions sont honorées avant toute émission.
        if self.is_excluded(&path) {
            return;
        }

        let now_instant = Instant::now();

        // 2. Garde : tout événement sur un appât déclenche une décision de
        //    gravité haute (révérification de l'empreinte de référence),
        //    y compris pendant une pause — la pause ne doit pas aveugler
        //    les appâts.
        let baseline = {
            let canaries = lock(&self.canaries);
            let target = canonical(&path);
            canaries
                .iter()
                .find(|(canary, _)| canonical(canary) == target)
                .map(|(_, hash)| hash.clone())
        };
        if let Some(expected) = baseline {
            let current = match fs::read(&path) {
                Ok(bytes) => Some(hex::encode(Sha256::digest(&bytes))),
                Err(_) => None,
            };
            let tampered = match current {
                Some(hash) => hash != expected,
                None => kind == ContractKind::Deleted || kind == ContractKind::Renamed,
            };
            if tampered {
                let alert_kind = if kind == ContractKind::Deleted {
                    ContractKind::Deleted
                } else {
                    ContractKind::Modified
                };
                let alert_event = ContractFileEvent {
                    id: Uuid::new_v4().to_string(),
                    kind: alert_kind,
                    path,
                    old_path: None,
                    process: None,
                    timestamp: Utc::now(),
                };
                self.record_decision(GuardAlert {
                    decision: RealtimeDecision::Blocked {
                        reason: "fichier-appât altéré — comportement de rançongiciel présumé"
                            .to_string(),
                    },
                    severity: Severity::High,
                    event: alert_event.clone(),
                });
                let _ = lock(&self.events).send(alert_event);
                return;
            }
            // Appât intact (réécriture à l'identique) : événement muet.
            return;
        }

        // 3. En pause ou à l'arrêt : silence sur le flux d'événements.
        if self.is_paused() || !*lock(&self.running) {
            return;
        }

        // 4. Compteurs comportementaux (fenêtre glissante) et décisions.
        let storm = match kind {
            ContractKind::Modified | ContractKind::Created | ContractKind::AttributesChanged => {
                self.note_modification(now_instant)
            }
            ContractKind::Renamed => self.note_rename(now_instant),
            ContractKind::Deleted => false,
        };
        if storm {
            let reason = if kind == ContractKind::Renamed {
                "tempête de renommages — comportement de rançongiciel présumé"
            } else {
                "rafale de modifications — comportement de rançongiciel présumé"
            };
            let alert_event = ContractFileEvent {
                id: Uuid::new_v4().to_string(),
                kind,
                path: path.clone(),
                old_path: old_path.clone(),
                process: None,
                timestamp: Utc::now(),
            };
            self.record_decision(GuardAlert {
                decision: RealtimeDecision::Blocked {
                    reason: reason.to_string(),
                },
                severity: Severity::High,
                event: alert_event,
            });
        }

        // 5. Déduplication dans la fenêtre de regroupement.
        let key = format!("{:?}:{}", kind, path.display());
        let debounce = Duration::from_millis(self.debounce_ms.load(Ordering::Relaxed));
        {
            let mut seen = lock(&self.seen);
            seen.retain(|_, stamp| now_instant.duration_since(*stamp) < Duration::from_secs(2));
            if let Some(stamp) = seen.get(&key) {
                if now_instant.duration_since(*stamp) < debounce {
                    return;
                }
            }
            seen.insert(key, now_instant);
        }

        // 6. Diffusion contrat.
        let event = ContractFileEvent {
            id: Uuid::new_v4().to_string(),
            kind,
            path,
            old_path,
            // Le watcher user-mode `notify` ne fournit pas le processus
            // émetteur : `process` reste `None` (limite documentée v0.1).
            process: None,
            timestamp: Utc::now(),
        };
        let _ = lock(&self.events).send(event.clone());

        // 7. Diffusion legacy (API intrinsèque), si un consommateur écoute.
        let legacy_kind = match event.kind {
            ContractKind::Created => LegacyKind::Created,
            ContractKind::Modified | ContractKind::Renamed | ContractKind::AttributesChanged => {
                LegacyKind::Modified
            }
            ContractKind::Deleted => LegacyKind::Deleted,
        };
        let legacy_event = LegacyFileEvent {
            id: event.id.clone(),
            kind: legacy_kind,
            path: event.path.clone(),
            timestamp: event.timestamp,
        };
        let mut legacy_slot = lock(&self.legacy);
        if let Some(sender) = legacy_slot.as_ref() {
            if sender.send(legacy_event).is_err() {
                *legacy_slot = None;
            }
        }
    }
}

/// Surveillance temps réel d'une liste de répertoires.
///
/// Implémente le trait figé [`RealtimeMonitorTrait`] (façade async, canaux
/// `broadcast`) tout en conservant l'API intrinsèque sync utilisée par
/// `aegis-service`.
pub struct RealtimeMonitor {
    watcher: Mutex<Option<RecommendedWatcher>>,
    state: Arc<State>,
}

impl Default for RealtimeMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl RealtimeMonitor {
    /// Crée un moniteur au repos, canaux pré-alloués.
    pub fn new() -> Self {
        Self {
            watcher: Mutex::new(None),
            state: Arc::new(State::new(4096)),
        }
    }

    /// Vrai si la surveillance est active (pas seulement suspendue).
    pub fn is_running(&self) -> bool {
        *lock(&self.state.running)
    }

    /// Racines effectivement surveillées.
    pub fn watched_paths(&self) -> Vec<PathBuf> {
        lock(&self.state.watched).clone()
    }

    /// Nombre d'appâts enregistrés.
    pub fn canary_count(&self) -> usize {
        lock(&self.state.canaries).len()
    }

    /// Vrai si le chemin est couvert par une exclusion active.
    pub fn is_excluded(&self, path: &Path) -> bool {
        self.state.is_excluded(path)
    }

    /// Abonnement aux événements diffusés au format contrat.
    pub fn subscribe(&self) -> broadcast::Receiver<ContractFileEvent> {
        lock(&self.state.events).subscribe()
    }

    /// Abonnement aux décisions de la garde anti-ransomware.
    pub fn subscribe_decisions(&self) -> broadcast::Receiver<GuardAlert> {
        lock(&self.state.decisions).subscribe()
    }

    /// Dernières décisions enregistrées, les plus récentes en dernier.
    pub fn decisions(&self) -> Vec<GuardAlert> {
        lock(&self.state.decision_log).iter().cloned().collect()
    }

    /// Démarre la surveillance (API intrinsèque). Les événements sont
    /// poussés dans `sender` AU FORMAT LEGACY, et dupliqués en parallèle
    /// sur le canal `broadcast` de la façade async.
    pub fn start(
        &self,
        paths: &[PathBuf],
        sender: Sender<LegacyFileEvent>,
    ) -> Result<(), AegisError> {
        // Sémantique v0.1 conservée : au moins un chemin existant est requis.
        if !paths.iter().any(|path| path.exists()) {
            return Err(AegisError::config("aucun chemin de surveillance valide"));
        }
        self.start_inner(paths, 250)
            .map_err(|error| AegisError::Io {
                message: error.to_string(),
            })?;
        *lock(&self.state.legacy) = Some(sender);
        Ok(())
    }

    /// Arrête proprement la surveillance et vide les files.
    pub fn stop(&self) -> Result<(), AegisError> {
        self.stop_inner().map_err(|error| AegisError::Io {
            message: error.to_string(),
        })
    }

    /// Enregistre un fichier-appât : toute modification sera signalée comme suspecte.
    pub fn add_canary(&self, path: &Path) -> Result<(), AegisError> {
        self.state
            .register_canary(path)
            .map_err(|error| AegisError::Io {
                message: error.to_string(),
            })
    }

    /// Ajoute une exclusion de chemin avec un motif lisible (la variante du
    /// contrat [`RealtimeMonitorTrait::add_exclusion`] n'a pas de paramètre
    /// `reason` ; celui-ci est complémentaires).
    pub fn add_exclusion_with_reason(&self, path_prefix: PathBuf, reason: impl Into<String>) {
        lock(&self.state.exclusions).insert(canonical(&path_prefix), reason.into());
    }

    /// Retire une exclusion de chemin (API intrinsèque, sync).
    pub fn remove_exclusion(&self, path_prefix: &Path) -> bool {
        let target = canonical(path_prefix);
        let mut exclusions = lock(&self.state.exclusions);
        let key = exclusions
            .keys()
            .find(|prefix| canonical(prefix) == target)
            .cloned();
        match key {
            Some(key) => exclusions.remove(&key).is_some(),
            None => false,
        }
    }

    /// Lève immédiatement une suspension (le contrat n'impose qu'une pause
    /// à durée ; la reprise anticipée est un complément de l'API intrinsèque).
    pub fn resume(&self) {
        *lock(&self.state.paused_until) = None;
    }

    /// Comptabilise une modification ; renvoie vrai si la rafale dépasse le seuil.
    pub fn note_modification(&self, at: Instant) -> bool {
        self.state.note_modification(at)
    }

    /// Comptabilise un renommage ; renvoie vrai si la tempête dépasse le seuil.
    pub fn note_rename(&self, at: Instant) -> bool {
        self.state.note_rename(at)
    }

    /// Vrai si le renommage rapporté migre vers une extension suspecte.
    pub fn is_suspect_rename(&self, event: &ContractFileEvent) -> bool {
        is_suspect_extension(event)
    }

    /// Vérifie l'intégrité des appâts et renvoie un événement par altération
    /// (format legacy, compatible `aegis-service`). Une même altération
    /// n'alerte qu'une fois, jusqu'à ré-bénédiction de l'appât.
    pub fn check_canaries(&self) -> Vec<LegacyFileEvent> {
        let mut alerted = lock(&self.state.alerted);
        self.state
            .check_canaries()
            .into_iter()
            .filter(|event| {
                let key = (event.path.clone(), format!("{:?}", event.kind));
                alerted.insert(key)
            })
            .map(|event| LegacyFileEvent {
                id: event.id,
                kind: match event.kind {
                    ContractKind::Created => LegacyKind::Created,
                    ContractKind::Modified
                    | ContractKind::Renamed
                    | ContractKind::AttributesChanged => LegacyKind::Modified,
                    ContractKind::Deleted => LegacyKind::Deleted,
                },
                path: event.path,
                timestamp: event.timestamp,
            })
            .collect()
    }

    /// Déduplique une liste d'événements legacy par chemin et type.
    pub fn deduplicate(events: &[LegacyFileEvent]) -> Vec<LegacyFileEvent> {
        let mut seen = HashSet::new();
        let mut output = Vec::new();
        for event in events {
            let key = format!("{:?}:{}", event.kind, event.path.display());
            if seen.insert(key) {
                output.push(event.clone());
            }
        }
        output
    }

    /// Racines par défaut si la configuration n'en donne aucune :
    /// sous-dossiers sensibles du profil utilisateur, s'ils existent.
    fn default_watch_paths() -> Vec<PathBuf> {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .map(|home| {
                ["Documents", "Desktop", "Downloads"]
                    .iter()
                    .map(|name| home.join(name))
                    .filter(|path| path.is_dir())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Installe le watcher `notify` sur `roots` et bascule l'état « running ».
    fn start_inner(&self, roots: &[PathBuf], debounce_ms: u64) -> Result<(), ContractError> {
        // Machine à états unique : on repart de zéro si l'autre façade a démarré.
        self.stop_inner()?;

        self.state.debounce_ms.store(debounce_ms, Ordering::Relaxed);

        let state = Arc::clone(&self.state);
        let mut watcher = RecommendedWatcher::new(
            move |result| handle_notify(result, &state),
            Config::default().with_poll_interval(Duration::from_millis(500)),
        )
        .map_err(|error| ContractError::Io {
            message: error.to_string(),
        })?;

        let mut watched = Vec::new();
        for path in roots {
            if !path.exists() {
                continue;
            }
            watcher
                .watch(path, RecursiveMode::Recursive)
                .map_err(|error| ContractError::Io {
                    message: error.to_string(),
                })?;
            watched.push(path.clone());
        }

        *lock(&self.state.watched) = watched;
        *lock(&self.watcher) = Some(watcher);
        *lock(&self.state.running) = true;
        Ok(())
    }

    /// Démonte le watcher et vide les files de déduplication.
    fn stop_inner(&self) -> Result<(), ContractError> {
        *lock(&self.watcher) = None;
        *lock(&self.state.running) = false;
        *lock(&self.state.legacy) = None;
        lock(&self.state.seen).clear();
        lock(&self.state.pending_renames).clear();
        Ok(())
    }
}

/// Traduit un événement `notify` en appels d'émission, au format contrat,
/// en appariant les renommages From/To quand le backend ne fournit pas les
/// deux chemins dans le même événement.
fn handle_notify(result: notify::Result<Event>, state: &Arc<State>) {
    let event = match result {
        Ok(event) => event,
        Err(error) => {
            eprintln!("[realtime] erreur notify : {}", error);
            return;
        }
    };

    match event.kind {
        EventKind::Create(_) => {
            for path in event.paths {
                if path.is_file() || looks_like_file(&path) {
                    state.emit(path, ContractKind::Created, None);
                }
            }
        }
        EventKind::Remove(_) => {
            for path in event.paths {
                // Un dossier supprimé recursivement génère son propre
                // événement ; on ne garde que les fichiers plausibles.
                if looks_like_file(&path) || state.is_canary_path(&path) {
                    state.emit(path, ContractKind::Deleted, None);
                }
            }
        }
        EventKind::Modify(notify::event::ModifyKind::Metadata(_)) => {
            for path in event.paths {
                if path.is_file() || state.is_canary_path(&path) {
                    state.emit(path, ContractKind::AttributesChanged, None);
                }
            }
        }
        EventKind::Modify(notify::event::ModifyKind::Name(mode)) => match mode {
            notify::event::RenameMode::Both => {
                if event.paths.len() >= 2 {
                    state.emit(
                        event.paths[1].clone(),
                        ContractKind::Renamed,
                        Some(event.paths[0].clone()),
                    );
                } else if let Some(path) = event.paths.first() {
                    state.emit(path.clone(), ContractKind::Renamed, None);
                }
            }
            notify::event::RenameMode::From => {
                // Mise en attente : l'événement `To` jumeau arrive juste après.
                if let Some(path) = event.paths.first() {
                    let mut pending = lock(&state.pending_renames);
                    pending.retain(|(_, stamp)| stamp.elapsed() < RENAME_PAIR_WINDOW);
                    pending.push((path.clone(), Instant::now()));
                }
            }
            notify::event::RenameMode::To => {
                if let Some(path) = event.paths.first() {
                    let old = {
                        let mut pending = lock(&state.pending_renames);
                        pending
                            .iter()
                            .position(|(_, stamp)| stamp.elapsed() < RENAME_PAIR_WINDOW)
                            .map(|index| pending.remove(index).0)
                    };
                    state.emit(path.clone(), ContractKind::Renamed, old);
                }
            }
            _ => {
                for path in event.paths {
                    state.emit(path, ContractKind::Renamed, None);
                }
            }
        },
        EventKind::Modify(_) => {
            for path in event.paths {
                if path.is_file() || state.is_canary_path(&path) {
                    state.emit(path, ContractKind::Modified, None);
                }
            }
        }
        _ => {}
    }
}

/// Un chemin avec extension est présumé fichier (le fichier a pu disparaître
/// avant la lecture du statut).
fn looks_like_file(path: &Path) -> bool {
    path.extension().is_some()
}

// ---------------------------------------------------------------------------
// Implémentation des traits figés du contrat
// ---------------------------------------------------------------------------

#[async_trait]
impl RealtimeMonitorTrait for RealtimeMonitor {
    /// Démarre la surveillance au format contrat : watcher `notify`,
    /// emplacement des appâts sous CHAQUE racine, file `broadcast` dimensionnée.
    async fn start(&self, config: RealtimeConfig) -> Result<(), ContractError> {
        if config.queue_capacity > 0 {
            // Reconstruction du canal uniquement si la capacité change.
            let current_capacity = self.state.channel_capacity.load(Ordering::Relaxed);
            if current_capacity != config.queue_capacity as u64 {
                let (tx, _) = broadcast::channel(config.queue_capacity);
                *lock(&self.state.events) = tx;
                self.state
                    .channel_capacity
                    .store(config.queue_capacity as u64, Ordering::Relaxed);
            }
            self.state.debounce_ms.store(
                if config.debounce_ms == 0 {
                    250
                } else {
                    config.debounce_ms
                },
                Ordering::Relaxed,
            );
        }

        let mut roots: Vec<PathBuf> = if config.watch_paths.is_empty() {
            Self::default_watch_paths()
        } else {
            config.watch_paths.clone()
        };
        // Les racines hébergeant un appât explicite sont surveillées aussi.
        for canary in &config.canary_paths {
            if let Some(parent) = canary.parent() {
                if !parent.as_os_str().is_empty()
                    && !roots
                        .iter()
                        .any(|root| canonical(root) == canonical(parent))
                {
                    roots.push(parent.to_path_buf());
                }
            }
        }

        // Appâts : configuration + un fichier sous chaque racine.
        for canary in &config.canary_paths {
            self.state.register_canary(canary)?;
        }
        self.state.ensure_canaries_for_roots(&roots);
        self.start_inner(
            &roots,
            if config.debounce_ms == 0 {
                250
            } else {
                config.debounce_ms
            },
        )
    }

    /// Arrête la surveillance et vide les files internes.
    async fn stop(&self) -> Result<(), ContractError> {
        self.stop_inner()
    }

    /// Abonnement aux événements bruts détectés, au format contrat.
    fn subscribe(&self) -> Result<broadcast::Receiver<ContractFileEvent>, ContractError> {
        Ok(lock(&self.state.events).subscribe())
    }

    /// État courant de la protection.
    fn status(&self) -> ProtectionStatus {
        if !self.is_running() {
            return ProtectionStatus::Disabled;
        }
        let paused = lock(&self.state.paused_until);
        match *paused {
            Some(until) if Utc::now() < until => ProtectionStatus::Paused { until },
            _ => ProtectionStatus::Active,
        }
    }

    /// Suspend la surveillance pour une durée donnée, en secondes.
    ///
    /// Les appâts continuent d'être vérifiés : seule la diffusion des
    /// événements ordinaires est silencieuse.
    async fn pause(&self, seconds: u64) -> Result<(), ContractError> {
        let until = Utc::now() + chrono::Duration::seconds(seconds.min(i64::MAX as u64) as i64);
        *lock(&self.state.paused_until) = Some(until);
        Ok(())
    }

    /// Ajoute une exclusion de chemin à chaud (motif par défaut).
    async fn add_exclusion(&self, path: PathBuf) -> Result<(), ContractError> {
        self.add_exclusion_inner(path, "manuelle");
        Ok(())
    }

    /// Retire une exclusion de chemin à chaud.
    async fn remove_exclusion(&self, path: PathBuf) -> Result<(), ContractError> {
        if !self.remove_exclusion(path.as_path()) {
            return Err(ContractError::NotFound {
                path: path.display().to_string(),
            });
        }
        Ok(())
    }
}

impl RealtimeMonitor {
    /// Insertion interne d'une exclusion (partagée trait + API intrinsèque).
    fn add_exclusion_inner(&self, path: PathBuf, reason: &str) {
        lock(&self.state.exclusions).insert(canonical(&path), reason.to_string());
    }
}

#[async_trait]
impl RansomwareGuard for RealtimeMonitor {
    /// Démarre la garde : appâts sous chaque racine (configuration ou points
    /// par défaut) puis surveillance partagée avec la façade monitor.
    async fn start(&self, config: RealtimeConfig) -> Result<(), ContractError> {
        let roots: Vec<PathBuf> = if config.watch_paths.is_empty() {
            Self::default_watch_paths()
        } else {
            config.watch_paths.clone()
        };
        for canary in &config.canary_paths {
            self.state.register_canary(canary)?;
        }
        self.state.ensure_canaries_for_roots(&roots);
        if !self.is_running() {
            // La garde s'appuie sur le même watcher : démarrage partagé.
            RealtimeMonitorTrait::start(self, config).await?;
        }
        Ok(())
    }

    /// Arrête la garde : stoppe la machine à états commune.
    async fn stop(&self) -> Result<(), ContractError> {
        self.stop_inner()
    }

    /// Enregistre un fichier-appât supplémentaire.
    async fn register_canary(&self, path: PathBuf) -> Result<(), ContractError> {
        self.state.register_canary(&path)
    }

    /// Vérifie immédiatement l'intégrité des appâts : un [`ContractFileEvent`]
    /// par altération ou suppression.
    async fn check_canaries(&self) -> Result<Vec<ContractFileEvent>, ContractError> {
        Ok(self.state.check_canaries())
    }

    /// Signale une suspicion : vrai si le lot d'événements est jugé ransomware.
    async fn is_ransomware_behavior(
        &self,
        events: &[ContractFileEvent],
    ) -> Result<bool, ContractError> {
        Ok(self.state.behavior_is_ransomware(events))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Répertoire temporaire unique sous `target/tmp`, créé à la volée.
    /// Les tests sont les seuls endroits autorisés à paniquer.
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp")
            .join(format!("{}-{}", tag, Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("test : création du répertoire temporaire");
        dir
    }

    /// Attend un événement sur le canal broadcast, sans dépasser `timeout`.
    async fn wait_for_event(
        rx: &mut broadcast::Receiver<ContractFileEvent>,
        timeout: Duration,
    ) -> Option<ContractFileEvent> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining.min(Duration::from_millis(200)), rx.recv()).await {
                Ok(Ok(event)) => return Some(event),
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) => return None,
                Err(_) => continue,
            }
        }
        None
    }

    /// Jamais d'événement pendant `quiet`.
    async fn assert_quiet(rx: &mut broadcast::Receiver<ContractFileEvent>, quiet: Duration) {
        if let Some(event) = wait_for_event(rx, quiet).await {
            panic!(
                "test : événement inattendu {:?} sur {}",
                event.kind,
                event.path.display()
            );
        }
    }

    fn config_for(root: &Path) -> RealtimeConfig {
        RealtimeConfig {
            watch_paths: vec![root.to_path_buf()],
            ..RealtimeConfig::default()
        }
    }

    // 1. Détection d'altération d'appât, par vérification directe.
    #[test]
    fn canary_tamper_detected() {
        let root = temp_dir("canary-direct");
        let monitor = RealtimeMonitor::new();
        let canary = root.join(CANARY_FILENAME);
        monitor
            .add_canary(&canary)
            .expect("test : enregistrement appât");
        assert_eq!(monitor.canary_count(), 1);

        fs::write(&canary, "chiffre par un faux ransomware").expect("test : écriture appât");
        let events = monitor.check_canaries();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].path, canary);

        // Suppression de l'appât : également signalée.
        fs::remove_file(&canary).expect("test : suppression appât");
        let events = monitor.check_canaries();
        assert_eq!(events.len(), 1);

        fs::remove_dir_all(&root).ok();
    }

    // 2. Altération d'appât détectée in vivo par le watcher → décision haute.
    #[tokio::test]
    async fn canary_tamper_triggers_decision() {
        let root = temp_dir("canary-watcher");
        let monitor = RealtimeMonitor::new();
        RealtimeMonitorTrait::start(&monitor, config_for(&root))
            .await
            .expect("test : démarrage moniteur");
        assert_eq!(monitor.canary_count(), 1, "un appât par racine");

        let canary = root.join(CANARY_FILENAME);
        // Les horodatages changent souvent en Windows : on réécrit vraiment.
        fs::write(&canary, "rançongiciel de test").expect("test : altération appât");

        let mut rx = monitor.subscribe_decisions();
        let deadline = Instant::now() + Duration::from_secs(3);
        let alert = loop {
            match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
                Ok(Ok(alert)) => break alert,
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) => {
                    panic!("test : canal de décisions fermé")
                }
                Err(_) => {
                    assert!(Instant::now() < deadline, "test : aucune décision reçue");
                }
            }
        };
        assert_eq!(alert.severity, Severity::High);
        assert!(matches!(alert.decision, RealtimeDecision::Blocked { .. }));

        RealtimeMonitorTrait::stop(&monitor).await.ok();
        fs::remove_dir_all(&root).ok();
    }

    // 3. Filtrage des exclusions, honoré avant émission.
    #[test]
    fn exclusions_filter_paths() {
        let root = temp_dir("exclusions");
        let skipped = root.join("build");
        fs::create_dir_all(&skipped).expect("test : création sous-dossier");
        let inside = skipped.join("artifact.bin");
        let outside = root.join("notepad.exe");

        let monitor = RealtimeMonitor::new();
        monitor.add_exclusion_with_reason(skipped.clone(), "dossier de build");
        assert!(monitor.is_excluded(&inside));
        assert!(!monitor.is_excluded(&outside));

        assert!(monitor.remove_exclusion(&skipped));
        assert!(!monitor.is_excluded(&inside));

        fs::remove_dir_all(&root).ok();
    }

    // 4. Le canal broadcast reçoit un vrai événement de création (latence notify).
    #[tokio::test]
    async fn broadcast_receives_real_create_event() {
        let root = temp_dir("broadcast");
        let monitor = RealtimeMonitor::new();
        RealtimeMonitorTrait::start(&monitor, config_for(&root))
            .await
            .expect("test : démarrage moniteur");
        let mut rx = RealtimeMonitorTrait::subscribe(&monitor).expect("test : abonnement");

        let created = root.join("nouveau.txt");
        fs::write(&created, "contenu anodin").expect("test : création fichier");

        let event = wait_for_event(&mut rx, Duration::from_secs(2))
            .await
            .expect("test : aucun événement reçu");
        assert_eq!(event.kind, ContractKind::Created);
        assert_eq!(canonical(&event.path), canonical(&created));

        RealtimeMonitorTrait::stop(&monitor).await.ok();
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn legacy_receives_real_create_event() {
        use std::sync::mpsc;

        let root = temp_dir("legacy");
        let monitor = RealtimeMonitor::new();
        let (sender, receiver) = mpsc::channel();
        monitor
            .start(std::slice::from_ref(&root), sender)
            .expect("test : démarrage moniteur legacy");

        let created = root.join("nouveau.txt");
        fs::write(&created, "contenu anodin").expect("test : création fichier");
        let event = receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("test : aucun événement legacy reçu");
        assert!(matches!(
            event.kind,
            LegacyKind::Created | LegacyKind::Modified
        ));
        assert_eq!(canonical(&event.path), canonical(&created));

        monitor.stop().ok();
        fs::remove_dir_all(&root).ok();
    }

    // 5. Pause : silence ; reprise : les événements reviennent.
    #[tokio::test]
    async fn pause_silences_then_resume_emits() {
        let root = temp_dir("pause");
        let monitor = RealtimeMonitor::new();
        RealtimeMonitorTrait::start(&monitor, config_for(&root))
            .await
            .expect("test : démarrage moniteur");
        let mut rx = monitor.subscribe();

        RealtimeMonitorTrait::pause(&monitor, 60)
            .await
            .expect("test : pause");
        assert!(matches!(monitor.status(), ProtectionStatus::Paused { .. }));

        fs::write(root.join("pendant-pause.txt"), "x").expect("test : écriture");
        assert_quiet(&mut rx, Duration::from_millis(700)).await;

        monitor.resume();
        assert_eq!(monitor.status(), ProtectionStatus::Active);

        let visible = root.join("apres-reprise.txt");
        fs::write(&visible, "y").expect("test : écriture");
        let event = wait_for_event(&mut rx, Duration::from_secs(2))
            .await
            .expect("test : aucun événement après reprise");
        assert_eq!(canonical(&event.path), canonical(&visible));

        RealtimeMonitorTrait::stop(&monitor).await.ok();
        fs::remove_dir_all(&root).ok();
    }

    // 6. Heuristique de tempête de renommages : compteurs internes, fenêtres glissantes.
    #[test]
    fn rename_storm_and_burst_counters() {
        let monitor = RealtimeMonitor::new();
        let now = Instant::now();
        for i in 0..RENAME_STORM_THRESHOLD - 1 {
            assert!(
                !monitor.note_rename(now),
                "test : seuil atteint trop tôt ({})",
                i
            );
        }
        assert!(monitor.note_rename(now), "test : tempête non détectée");

        let monitor = RealtimeMonitor::new();
        for _ in 0..BURST_THRESHOLD - 1 {
            assert!(!monitor.note_modification(now));
        }
        assert!(monitor.note_modification(now));

        // Fenêtre glissante : des marqueurs trop anciens expirent.
        let old = now
            .checked_sub(Duration::from_secs(30))
            .expect("test : horloge");
        let monitor = RealtimeMonitor::new();
        for _ in 0..RENAME_STORM_THRESHOLD {
            monitor.note_rename(old);
        }
        assert!(
            !monitor.note_rename(now),
            "test : la fenêtre glissante n'a pas expiré"
        );
    }

    // 7. is_ransomware_behavior : lot d'événements suspect vs lot anodin.
    #[tokio::test]
    async fn behavior_classification_on_slices() {
        let root = temp_dir("behavior");
        let monitor = RealtimeMonitor::new();
        let canary = root.join(CANARY_FILENAME);
        monitor
            .add_canary(&canary)
            .expect("test : enregistrement appât");

        // Un événement sur un appât suffit.
        let touches_canary = vec![ContractFileEvent {
            id: Uuid::new_v4().to_string(),
            kind: ContractKind::Modified,
            path: canary.clone(),
            old_path: None,
            process: None,
            timestamp: Utc::now(),
        }];
        assert!(
            RansomwareGuard::is_ransomware_behavior(&monitor, &touches_canary)
                .await
                .unwrap()
        );

        // Tempête de renommages vers une extension suspecte.
        let storm: Vec<ContractFileEvent> = (0..RENAME_STORM_THRESHOLD)
            .map(|i| ContractFileEvent {
                id: Uuid::new_v4().to_string(),
                kind: ContractKind::Renamed,
                path: root.join(format!("doc{}.locked", i)),
                old_path: Some(root.join(format!("doc{}.txt", i))),
                process: None,
                timestamp: Utc::now(),
            })
            .collect();
        assert!(RansomwareGuard::is_ransomware_behavior(&monitor, &storm)
            .await
            .unwrap());

        // Lot anodin : deux créations sans rapport.
        let benign = vec![
            ContractFileEvent {
                id: Uuid::new_v4().to_string(),
                kind: ContractKind::Created,
                path: root.join("a.txt"),
                old_path: None,
                process: None,
                timestamp: Utc::now(),
            },
            ContractFileEvent {
                id: Uuid::new_v4().to_string(),
                kind: ContractKind::Created,
                path: root.join("b.txt"),
                old_path: None,
                process: None,
                timestamp: Utc::now(),
            },
        ];
        assert!(!RansomwareGuard::is_ransomware_behavior(&monitor, &benign)
            .await
            .unwrap());

        fs::remove_dir_all(&root).ok();
    }

    // 8. Un appât sous CHAQUE racine (correction watch_paths[0]).
    #[tokio::test]
    async fn canary_installed_under_every_root() {
        let root = temp_dir("multiroot");
        let first = root.join("one");
        let second = root.join("two");
        fs::create_dir_all(&first).expect("test : racine 1");
        fs::create_dir_all(&second).expect("test : racine 2");

        let monitor = RealtimeMonitor::new();
        let config = RealtimeConfig {
            watch_paths: vec![first.clone(), second.clone()],
            ..RealtimeConfig::default()
        };
        RealtimeMonitorTrait::start(&monitor, config)
            .await
            .expect("test : démarrage");
        assert_eq!(monitor.canary_count(), 2);
        assert!(first.join(CANARY_FILENAME).exists());
        assert!(second.join(CANARY_FILENAME).exists());

        RealtimeMonitorTrait::stop(&monitor).await.ok();
        fs::remove_dir_all(&root).ok();
    }

    // --- Tests hérités de la v0.1 (API intrinsèque), conservés tels quels ---

    #[test]
    fn start_requires_a_valid_path() {
        let monitor = RealtimeMonitor::new();
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("missing");
        let (_sender, _receiver) = std::sync::mpsc::channel();
        assert!(monitor.start(&[missing], _sender).is_err());
        assert!(!monitor.is_running());
    }

    #[test]
    fn modified_canary_alerts_once() {
        let monitor = RealtimeMonitor::new();
        let directory = tempfile::tempdir().expect("tempdir");
        let canary = directory.path().join("canary.txt");
        monitor.add_canary(&canary).expect("canary");
        assert!(monitor.check_canaries().is_empty());

        fs::write(&canary, b"changed").expect("write");
        let first = monitor.check_canaries();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, LegacyKind::Modified);
        assert!(monitor.check_canaries().is_empty());
    }

    #[test]
    fn deleted_canary_alerts_once() {
        let monitor = RealtimeMonitor::new();
        let directory = tempfile::tempdir().expect("tempdir");
        let canary = directory.path().join("canary.txt");
        monitor.add_canary(&canary).expect("canary");
        fs::remove_file(&canary).expect("remove");

        let first = monitor.check_canaries();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, LegacyKind::Deleted);
        assert!(monitor.check_canaries().is_empty());
    }
}
