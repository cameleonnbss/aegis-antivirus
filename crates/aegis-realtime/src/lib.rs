//! Protection temps réel user-mode : surveillance du système de fichiers
//! via `notify`, déduplication des événements et fichiers-appâts anti-ransomware.
//!
//! Limite assumée : pas de driver noyau. Un attaquant avec les droits
//! administrateur peut contourner cette couche ; c'est documenté.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use aegis_common::{AegisError, FileEvent, FileEventKind};

/// Surveillance temps réel d'une liste de répertoires.
pub struct RealtimeMonitor {
    watcher: Mutex<Option<RecommendedWatcher>>,
    running: Arc<Mutex<bool>>,
    canaries: Arc<Mutex<HashMap<PathBuf, String>>>,
    alerted: Arc<Mutex<HashSet<PathBuf>>>,
    watched: Arc<Mutex<Vec<PathBuf>>>,
}

impl Default for RealtimeMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl RealtimeMonitor {
    pub fn new() -> Self {
        Self {
            watcher: Mutex::new(None),
            running: Arc::new(Mutex::new(false)),
            canaries: Arc::new(Mutex::new(HashMap::new())),
            alerted: Arc::new(Mutex::new(HashSet::new())),
            watched: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.lock().map(|value| *value).unwrap_or(false)
    }

    pub fn watched_paths(&self) -> Vec<PathBuf> {
        self.watched
            .lock()
            .map(|paths| paths.clone())
            .unwrap_or_default()
    }

    /// Démarre la surveillance. Les événements sont poussés dans `sender`.
    pub fn start(&self, paths: &[PathBuf], sender: Sender<FileEvent>) -> Result<(), AegisError> {
        if self.is_running() {
            return Ok(());
        }

        let valid_paths: Vec<PathBuf> =
            paths.iter().filter(|path| path.exists()).cloned().collect();
        if valid_paths.is_empty() {
            return Err(AegisError::config("aucun chemin de surveillance valide"));
        }

        let seen: Arc<Mutex<HashMap<String, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
        let running = Arc::clone(&self.running);

        let mut watcher = RecommendedWatcher::new(
            move |result: notify::Result<Event>| {
                let event = match result {
                    Ok(event) => event,
                    Err(error) => {
                        eprintln!("[realtime] erreur notify : {}", error);
                        return;
                    }
                };
                let kind = match event.kind {
                    EventKind::Create(_) => FileEventKind::Created,
                    EventKind::Modify(_) => FileEventKind::Modified,
                    EventKind::Remove(_) => FileEventKind::Deleted,
                    _ => return,
                };
                for path in event.paths {
                    if !path.is_file() && kind != FileEventKind::Deleted {
                        continue;
                    }
                    let key = format!("{:?}:{}", kind, path.display());
                    let now = Instant::now();
                    if let Ok(mut map) = seen.lock() {
                        map.retain(|_, timestamp| {
                            now.duration_since(*timestamp) < Duration::from_secs(2)
                        });
                        if let Some(timestamp) = map.get(&key) {
                            if now.duration_since(*timestamp) < Duration::from_millis(250) {
                                continue;
                            }
                        }
                        map.insert(key, now);
                    }
                    let file_event = FileEvent {
                        id: Uuid::new_v4().to_string(),
                        kind: kind.clone(),
                        path: path.clone(),
                        timestamp: Utc::now(),
                    };
                    if sender.send(file_event).is_err() {
                        if let Ok(mut flag) = running.lock() {
                            *flag = false;
                        }
                        return;
                    }
                }
            },
            Config::default().with_poll_interval(Duration::from_millis(500)),
        )
        .map_err(|error| AegisError::Io {
            message: error.to_string(),
        })?;

        for path in &valid_paths {
            watcher
                .watch(path, RecursiveMode::Recursive)
                .map_err(|error| AegisError::Io {
                    message: error.to_string(),
                })?;
        }

        *self
            .watched
            .lock()
            .map_err(|_| AegisError::internal("verrou watched"))? = valid_paths;
        *self
            .watcher
            .lock()
            .map_err(|_| AegisError::internal("verrou watcher"))? = Some(watcher);
        *self
            .running
            .lock()
            .map_err(|_| AegisError::internal("verrou running"))? = true;
        Ok(())
    }

    pub fn stop(&self) -> Result<(), AegisError> {
        let mut guard = self
            .watcher
            .lock()
            .map_err(|_| AegisError::internal("verrou watcher"))?;
        *guard = None;
        *self
            .running
            .lock()
            .map_err(|_| AegisError::internal("verrou running"))? = false;
        self.watched
            .lock()
            .map_err(|_| AegisError::internal("verrou watched"))?
            .clear();
        Ok(())
    }

    /// Enregistre un fichier-appât : toute modification sera signalée comme suspecte.
    pub fn add_canary(&self, path: &Path) -> Result<(), AegisError> {
        if !path.exists() {
            fs::write(
                path,
                "[AEGIS CANARY] Ne pas modifier. Fichier de détection ransomware.",
            )
            .map_err(AegisError::io)?;
        }
        let bytes = fs::read(path).map_err(AegisError::io)?;
        let hash = hex::encode(Sha256::digest(&bytes));
        self.canaries
            .lock()
            .map_err(|_| AegisError::internal("verrou canaries"))?
            .insert(path.to_path_buf(), hash);
        self.alerted
            .lock()
            .map_err(|_| AegisError::internal("verrou alerted"))?
            .remove(path);
        Ok(())
    }

    pub fn canary_count(&self) -> usize {
        self.canaries.lock().map(|map| map.len()).unwrap_or(0)
    }

    /// Vérifie l'intégrité des appâts et renvoie un événement par altération.
    pub fn check_canaries(&self) -> Vec<FileEvent> {
        let mut events = Vec::new();
        let canaries = match self.canaries.lock() {
            Ok(map) => map.clone(),
            Err(_) => return events,
        };
        let mut alerted = match self.alerted.lock() {
            Ok(set) => set,
            Err(_) => return events,
        };
        for (path, expected) in canaries {
            let kind = match fs::read(&path) {
                Ok(bytes) if hex::encode(Sha256::digest(&bytes)) == expected => continue,
                Ok(_) => FileEventKind::Modified,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    FileEventKind::Deleted
                }
                Err(_) => continue,
            };
            if !alerted.insert(path.clone()) {
                continue;
            }
            events.push(FileEvent {
                id: Uuid::new_v4().to_string(),
                kind,
                path,
                timestamp: Utc::now(),
            });
        }
        events
    }

    /// Déduplique une liste d'événements par chemin et type.
    pub fn deduplicate(events: &[FileEvent]) -> Vec<FileEvent> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(first[0].kind, FileEventKind::Modified);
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
        assert_eq!(first[0].kind, FileEventKind::Deleted);
        assert!(monitor.check_canaries().is_empty());
    }
}
