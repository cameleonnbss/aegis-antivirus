//! Fil d'arrière-plan : le réseau ne bloque jamais le rendu.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use chrono::{DateTime, Local};
use serde_json::{json, Value};

use crate::api::Client;

/// Commande envoyée par l'interface au fil de travail.
#[derive(Debug, Clone)]
pub enum Request {
    /// Recharge toutes les vues.
    Refresh,
    /// Analyse un chemin.
    Scan(String),
    /// Lance l'autotest EICAR en mémoire.
    Selftest,
    /// Restaure une entrée de quarantaine vers un répertoire.
    Restore { id: String, destination: String },
    /// Supprime définitivement une entrée de quarantaine.
    Delete(String),
    /// Recharge la base de signatures depuis le disque.
    ReloadSignatures,
    /// Vérifie puis applique le flux de signatures signé.
    CheckUpdate,
    /// Revient à la version de signatures précédente.
    Rollback,
}

/// Dernière image connue du service.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// `/api/status`.
    pub status: Value,
    /// `/api/settings`.
    pub settings: Value,
    /// `/api/events`.
    pub events: Value,
    /// `/api/quarantine`.
    pub quarantine: Value,
    /// `/api/network`.
    pub network: Value,
    /// `/api/reports`.
    pub reports: Value,
    /// `/api/processes`.
    pub processes: Value,
    /// `/api/rules`.
    pub rules: Value,
    /// `/api/update`.
    pub update: Value,
    /// Date de la dernière récupération réussie.
    pub fetched_at: Option<DateTime<Local>>,
}

/// Résultat d'une commande.
#[derive(Debug, Clone)]
pub struct Job {
    /// Nouvelle image du service.
    pub snapshot: Snapshot,
    /// Message de succès à afficher.
    pub message: Option<String>,
    /// Message d'erreur à afficher.
    pub error: Option<String>,
}

/// Poignée de communication avec le fil de travail.
pub struct Backend {
    requests: Sender<Request>,
    jobs: Receiver<Job>,
}

impl Backend {
    /// Démarre le fil de travail visant le service local.
    pub fn spawn(port: u16) -> Self {
        let (requests, request_rx) = mpsc::channel::<Request>();
        let (job_tx, jobs) = mpsc::channel::<Job>();
        thread::spawn(move || {
            let client = Client::new(port);
            while let Ok(request) = request_rx.recv() {
                let job = execute(&client, request);
                if job_tx.send(job).is_err() {
                    break;
                }
            }
        });
        Self { requests, jobs }
    }

    /// Envoie une commande. Silencieux si le fil est arrêté.
    pub fn send(&self, request: Request) {
        let _ = self.requests.send(request);
    }

    /// Récupère un résultat terminé, sans bloquer.
    pub fn poll(&self) -> Option<Job> {
        self.jobs.try_recv().ok()
    }
}

fn execute(client: &Client, request: Request) -> Job {
    let mut message = None;
    let mut error = None;
    match request {
        Request::Refresh => {}
        Request::Scan(path) => match client.post("/api/scan", &json!({ "path": path })) {
            Ok(value) => message = Some(summarize_scan(&value)),
            Err(failure) => error = Some(failure),
        },
        Request::Selftest => match client.post("/api/selftest", &json!({})) {
            Ok(value) => message = Some(summarize_scan(&value)),
            Err(failure) => error = Some(failure),
        },
        Request::Restore { id, destination } => match client.post(
            "/api/quarantine/restore",
            &json!({ "id": id, "destination": destination }),
        ) {
            Ok(value) => message = Some(format!("Restauré : {}", field(&value, "restored"))),
            Err(failure) => error = Some(failure),
        },
        Request::Delete(id) => match client.post("/api/quarantine/delete", &json!({ "id": id })) {
            Ok(value) => message = Some(format!("Supprimé : {}", field(&value, "deleted"))),
            Err(failure) => error = Some(failure),
        },
        Request::ReloadSignatures => match client.post("/api/signatures/reload", &json!({})) {
            Ok(value) => {
                message = Some(format!(
                    "{} signatures chargées",
                    field(&value, "signatures")
                ))
            }
            Err(failure) => error = Some(failure),
        },
        Request::CheckUpdate => match client.post("/api/update/check", &json!({})) {
            Ok(value) => message = Some(summarize_update(&value)),
            Err(failure) => error = Some(failure),
        },
        Request::Rollback => match client.post("/api/update/rollback", &json!({})) {
            Ok(value) => message = Some(format!("Retour à {}", field(&value, "version"))),
            Err(failure) => error = Some(failure),
        },
    }
    Job {
        snapshot: load(client, error.is_none()),
        message,
        error,
    }
}

fn load(client: &Client, force: bool) -> Snapshot {
    let mut snapshot = Snapshot::default();
    let status = match client.get("/api/status") {
        Ok(value) => value,
        Err(failure) => {
            snapshot.status = json!({ "error": failure });
            return snapshot;
        }
    };
    snapshot.status = status;
    if !force && snapshot.status.get("error").is_some() {
        return snapshot;
    }
    snapshot.settings = tolerant(client, "/api/settings");
    snapshot.events = tolerant(client, "/api/events");
    snapshot.quarantine = tolerant(client, "/api/quarantine");
    snapshot.network = tolerant(client, "/api/network");
    snapshot.reports = tolerant(client, "/api/reports");
    snapshot.processes = tolerant(client, "/api/processes");
    snapshot.rules = tolerant(client, "/api/rules");
    snapshot.update = tolerant(client, "/api/update");
    snapshot.fetched_at = Some(Local::now());
    snapshot
}

fn tolerant(client: &Client, path: &str) -> Value {
    match client.get(path) {
        Ok(value) => value,
        Err(failure) => json!({ "error": failure }),
    }
}

fn summarize_scan(value: &Value) -> String {
    let threats = value
        .get("threats")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| {
            value
                .get("threats")
                .and_then(Value::as_array)
                .map(|items| items.len() as u64)
                .unwrap_or(0)
        });
    let files = field(value, "files_scanned");
    format!("Analyse terminée : {threats} menace(s), {files} fichier(s)")
}

fn summarize_update(value: &Value) -> String {
    let available = value
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if available {
        format!(
            "Mise à jour appliquée : version {}",
            field(value, "version")
        )
    } else {
        "Déjà à jour".to_string()
    }
}

fn field(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => "—".to_string(),
    }
}
