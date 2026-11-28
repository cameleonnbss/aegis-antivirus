//! Aegis — service local, CLI et interface web embarquée.
//!
//! Usage :
//!   aegis-service scan <chemin>
//!   aegis-service daemon [--port 8787] [--data ./data] [--watch <chemin>]
//!   aegis-service status [--data ./data]
//!   aegis-service selftest [--data ./data]
//!   aegis-service quarantine <list|restore|delete> ...

use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use serde_json::{json, Value};
use tempfile::NamedTempFile;
use uuid::Uuid;

use aegis_common::{
    AegisError, AppEvent, DecisionRecord, FileEvent, FileEventKind, NetworkEvent, OperationMode,
    PolicyAction, ProtectionState, ScanOptions, ScanReport, Settings,
};
use aegis_engine::{Engine, EICAR_TEST_STRING};

const INDEX_HTML: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/index.html"));
const APP_JS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/app.js"));
const STYLE_CSS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/style.css"));
const ICON_SVG: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/icon.svg"));

const CLIENT_HEADER: &str = "x-aegis-client";
const CLIENT_TOKEN: &str = "aegis-ui";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_HTTP_CONNECTIONS: usize = 64;
const MAX_REALTIME_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// État partagé du service.
struct AppState {
    engine: Mutex<Engine>,
    realtime: aegis_realtime::RealtimeMonitor,
    guard: aegis_network::NetworkGuard,
    settings: Mutex<Settings>,
    settings_update: Mutex<()>,
    file_tx: Mutex<Sender<FileEvent>>,
    network_tx: Mutex<Sender<NetworkEvent>>,
    watch_paths: Vec<PathBuf>,
    proxy_bind: String,
    api_port: u16,
    events: Mutex<VecDeque<AppEvent>>,
    reports: Mutex<VecDeque<ScanReport>>,
    network_events: Mutex<VecDeque<NetworkEvent>>,
    decisions: Mutex<VecDeque<DecisionRecord>>,
    /// Règles comportementales au format Sigma-like.
    rules: aegis_rules::RuleSet,
    /// Inventaire local des processus.
    process_monitor: Mutex<aegis_edr::ProcessMonitor>,
    threats_blocked: Mutex<u64>,
    scans_total: AtomicU64,
    last_scan_at: Mutex<Option<chrono::DateTime<Utc>>>,
    /// Flux de signatures signé (absent tant qu'aucune clé de confiance n'est installée).
    updater: Option<aegis_update::FeedUpdater>,
    data_dir: PathBuf,
}

impl AppState {
    fn new(
        data_dir: PathBuf,
        watch_paths: Vec<PathBuf>,
        proxy_bind: String,
        api_port: u16,
    ) -> Result<(Self, Receiver<FileEvent>, Receiver<NetworkEvent>), AegisError> {
        let engine = Engine::new(&data_dir)?;
        let rules = aegis_rules::RuleSet::load_dir(&data_dir.join("rules/behavior"))?;
        let process_monitor = aegis_edr::ProcessMonitor::new();
        let dns = aegis_network::DnsFilter::load(&data_dir.join("blocklist.txt"))?;
        let ioc = aegis_network::IocMatcher::load(&data_dir.join("ioc.txt"))?;
        let settings = load_settings(&data_dir)?;
        let updater = load_updater(&data_dir);
        let guard =
            aegis_network::NetworkGuard::new(dns, ioc, settings.mode == OperationMode::Observe);
        let (file_tx, file_rx) = mpsc::channel();
        let (network_tx, network_rx) = mpsc::channel();
        let state = Self {
            engine: Mutex::new(engine),
            realtime: aegis_realtime::RealtimeMonitor::new(),
            guard,
            settings: Mutex::new(settings),
            settings_update: Mutex::new(()),
            file_tx: Mutex::new(file_tx),
            network_tx: Mutex::new(network_tx),
            watch_paths,
            proxy_bind,
            api_port,
            events: Mutex::new(VecDeque::with_capacity(200)),
            reports: Mutex::new(VecDeque::with_capacity(20)),
            network_events: Mutex::new(VecDeque::with_capacity(200)),
            decisions: Mutex::new(VecDeque::with_capacity(200)),
            rules,
            process_monitor: Mutex::new(process_monitor),
            threats_blocked: Mutex::new(0),
            scans_total: AtomicU64::new(0),
            last_scan_at: Mutex::new(None),
            updater,
            data_dir,
        };
        Ok((state, file_rx, network_rx))
    }

    fn apply_update(&self) -> Result<Value, AegisError> {
        let updater = self.updater.as_ref().ok_or_else(|| {
            AegisError::config(
                "flux non configuré : déposez une clé publique hexadécimale dans data/update/trusted.pub",
            )
        })?;
        let candidate = match updater.check_available()? {
            Some(candidate) => candidate,
            None => {
                return Ok(json!({
                    "available": false,
                    "version": updater
                        .applied()?
                        .map(|applied| applied.version)
                        .unwrap_or_else(|| "aucune".to_string()),
                }))
            }
        };
        let applied = updater.apply_latest()?;
        let signatures = self
            .engine
            .lock()
            .map_err(|_| AegisError::internal("verrou moteur"))?
            .reload_signatures(&self.data_dir)?;
        Ok(json!({
            "available": true,
            "version": applied.version,
            "rule_count": applied.rule_count,
            "signatures": signatures,
            "published_at": candidate.built_at,
        }))
    }

    fn rollback_update(&self) -> Result<Value, AegisError> {
        let updater = self.updater.as_ref().ok_or_else(|| {
            AegisError::config("flux non configuré : aucune clé de confiance installée")
        })?;
        let restored = updater.rollback_last()?;
        let signatures = self
            .engine
            .lock()
            .map_err(|_| AegisError::internal("verrou moteur"))?
            .reload_signatures(&self.data_dir)?;
        Ok(json!({
            "version": restored.version,
            "rule_count": restored.rule_count,
            "signatures": signatures,
        }))
    }

    fn current_settings(&self) -> Result<Settings, AegisError> {
        self.settings
            .lock()
            .map(|settings| settings.clone())
            .map_err(|_| AegisError::internal("verrou paramètres"))
    }

    fn sync_protection(&self, settings: &Settings) -> Result<(), AegisError> {
        self.guard
            .set_observe_only(settings.mode == OperationMode::Observe)?;
        if settings.network_enabled {
            let sender = self
                .network_tx
                .lock()
                .map_err(|_| AegisError::internal("verrou émetteur réseau"))?
                .clone();
            self.guard.start(&self.proxy_bind, sender)?;
        } else {
            self.guard.stop()?;
        }

        if settings.realtime_enabled {
            if !self.realtime.is_running() {
                if self.watch_paths.is_empty() {
                    return Err(AegisError::config("aucun chemin de surveillance configuré"));
                }
                let sender = self
                    .file_tx
                    .lock()
                    .map_err(|_| AegisError::internal("verrou émetteur temps réel"))?
                    .clone();
                self.realtime.start(&self.watch_paths, sender)?;
                if self.realtime.canary_count() == 0 {
                    for path in self.watch_paths.iter().filter(|path| path.is_dir()) {
                        if let Err(error) = self.realtime.add_canary(&path.join(".aegis-canary")) {
                            self.push_event(AppEvent::Log {
                                level: "warning".to_string(),
                                message: format!("fichier-appât non créé : {}", error),
                            });
                        }
                    }
                }
            }
        } else {
            self.realtime.stop()?;
        }
        Ok(())
    }

    fn update_settings(&self, desired: Settings) -> Result<Settings, AegisError> {
        let _update = self
            .settings_update
            .lock()
            .map_err(|_| AegisError::internal("verrou de mise à jour"))?;
        let previous = self.current_settings()?;
        let result = self
            .sync_protection(&desired)
            .and_then(|_| persist_settings(&self.data_dir, &desired));
        if let Err(error) = result {
            let _ = self.sync_protection(&previous);
            return Err(error);
        }
        *self
            .settings
            .lock()
            .map_err(|_| AegisError::internal("verrou paramètres"))? = desired.clone();
        Ok(desired)
    }

    fn push_event(&self, event: AppEvent) {
        if let Ok(mut events) = self.events.lock() {
            if events.len() >= 200 {
                events.pop_front();
            }
            events.push_back(event);
        }
    }

    fn status(&self) -> ProtectionState {
        let engine = self.engine.lock();
        let settings = self.settings.lock();
        let blocked = self.threats_blocked.lock();
        let last_scan_at = self.last_scan_at.lock();
        ProtectionState {
            engine: engine.is_ok(),
            realtime: self.realtime.is_running(),
            network: self.guard.is_running(),
            mode: settings
                .as_ref()
                .map(|s| s.mode)
                .unwrap_or(OperationMode::Protect),
            signature_count: engine.as_ref().map(|e| e.signature_count()).unwrap_or(0),
            signature_version: engine
                .as_ref()
                .map(|e| e.signature_version().to_string())
                .unwrap_or_else(|_| "indisponible".to_string()),
            last_scan_at: last_scan_at.as_ref().ok().and_then(|value| **value),
            scans_total: self.scans_total.load(Ordering::Relaxed),
            threats_blocked: blocked.as_ref().map(|value| **value).unwrap_or(0),
        }
    }

    fn record_decision(&self, target: &str, action: PolicyAction, reason: &str) {
        let record = DecisionRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            target: target.to_string(),
            action,
            reason: reason.to_string(),
            metadata: std::collections::HashMap::new(),
        };
        if let Ok(mut decisions) = self.decisions.lock() {
            if decisions.len() >= 200 {
                decisions.pop_front();
            }
            decisions.push_back(record);
        }
    }

    fn record_rule_decision(&self, target: &str, rule: &aegis_rules::BehaviorRule) {
        let mode = self
            .settings
            .lock()
            .map(|settings| settings.mode)
            .unwrap_or(OperationMode::Protect);
        let action = action_for_mode(mode, rule.action.clone());
        let reason = if mode == OperationMode::Observe {
            format!(
                "mode observation : règle {} : {}, aucune action appliquée",
                rule.id, rule.title
            )
        } else {
            format!("règle {} : {}", rule.id, rule.title)
        };
        self.record_decision(target, action, &reason);
    }

    fn apply_policy(&self, detection: &aegis_common::Detection) -> PolicyAction {
        let mode = self
            .settings
            .lock()
            .map(|settings| settings.mode)
            .unwrap_or(OperationMode::Protect);
        if mode == OperationMode::Observe {
            let action = PolicyAction::Observe;
            self.record_decision(
                &detection.path.display().to_string(),
                action.clone(),
                "mode observation : aucune action appliquée",
            );
            return action;
        }

        let auto_quarantine = self
            .settings
            .lock()
            .map(|settings| settings.auto_quarantine)
            .unwrap_or(true);
        let action = if detection.verdict == aegis_common::Verdict::Malicious {
            PolicyAction::Block
        } else {
            PolicyAction::Warn
        };

        if auto_quarantine && detection.verdict == aegis_common::Verdict::Malicious {
            if let Ok(engine) = self.engine.lock() {
                if let Ok(entry) = engine.quarantine(detection) {
                    if let Ok(mut blocked) = self.threats_blocked.lock() {
                        *blocked += 1;
                    }
                    self.record_decision(
                        &detection.path.display().to_string(),
                        PolicyAction::Quarantine,
                        &format!("{:?} → quarantaine {}", detection.verdict, entry.id),
                    );
                    return PolicyAction::Quarantine;
                }
            }
        }
        if action == PolicyAction::Block {
            if let Ok(mut blocked) = self.threats_blocked.lock() {
                *blocked += 1;
            }
        }
        self.record_decision(
            &detection.path.display().to_string(),
            action.clone(),
            &format!("verdict {:?}", detection.verdict),
        );
        action
    }

    fn run_scan(&self, target: PathBuf, options: ScanOptions) -> Result<ScanReport, AegisError> {
        let report = {
            let engine = self
                .engine
                .lock()
                .map_err(|_| AegisError::internal("verrou moteur"))?;
            engine.scan_path(&target, &options)?
        };
        // La politique est appliquée hors du verrou du moteur.
        for detection in &report.detections {
            self.apply_policy(detection);
            self.push_event(AppEvent::Detection(detection.clone()));
        }
        if let Ok(mut reports) = self.reports.lock() {
            if reports.len() >= 20 {
                reports.pop_front();
            }
            reports.push_front(report.clone());
        }
        if let Ok(mut last) = self.last_scan_at.lock() {
            *last = Some(report.finished_at);
        }
        self.scans_total.fetch_add(1, Ordering::Relaxed);
        Ok(report)
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return;
    }
    let data_dir = data_dir_from(&args);
    let command = args[0].as_str();

    let result = match command {
        "scan" => cmd_scan(&args, &data_dir),
        "status" => cmd_status(&data_dir),
        "selftest" => cmd_selftest(&data_dir),
        "quarantine" => cmd_quarantine(&args, &data_dir),
        "signatures" => cmd_signatures(&args, &data_dir),
        "daemon" => cmd_daemon(&args, &data_dir),
        "update" => cmd_update(&args, &data_dir),
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(AegisError::Config {
            message: format!("commande inconnue : {}", other),
        }),
    };

    if let Err(error) = result {
        eprintln!("erreur : {}", error);
        std::process::exit(1);
    }
}

fn print_usage() {
    println!("Aegis 0.1.0 — antivirus local (défensif)");
    println!();
    println!("Commandes :");
    println!(
        "  scan <chemin>                         Analyse un fichier ou un dossier (sans action)"
    );
    println!("  status                                État de la protection");
    println!("  selftest                              Test EICAR de bout en bout");
    println!("  quarantine list                       Liste la quarantaine");
    println!("  quarantine restore <id> <dest>        Restaure une entrée");
    println!("  quarantine delete <id>                Supprime une entrée");
    println!("  signatures reload                     Recharge les signatures locales");
    println!("  update <status|apply|rollback>        Flux de signatures signé Ed25519");
    println!("  daemon [--port N] [--watch <chemin>]  Lance le service et l'interface web");
}

fn data_dir_from(args: &[String]) -> PathBuf {
    if let Some(position) = args.iter().position(|arg| arg == "--data") {
        if let Some(value) = args.get(position + 1) {
            return PathBuf::from(value);
        }
    }
    env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("data")
}

fn value_after(args: &[String], flag: &str, default: &str) -> String {
    args.iter()
        .position(|arg| arg == flag)
        .and_then(|position| args.get(position + 1))
        .cloned()
        .unwrap_or_else(|| default.to_string())
}

fn load_settings(data_dir: &Path) -> Result<Settings, AegisError> {
    let path = data_dir.join("settings.json");
    let content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Settings::default())
        }
        Err(error) => return Err(AegisError::io(error)),
    };
    serde_json::from_str(&content).map_err(|error| {
        AegisError::internal(format!("paramètres persistés invalides : {}", error))
    })
}

fn persist_settings(data_dir: &Path, settings: &Settings) -> Result<(), AegisError> {
    let path = data_dir.join("settings.json");
    let mut temporary = NamedTempFile::new_in(data_dir).map_err(AegisError::io)?;
    serde_json::to_writer_pretty(&mut temporary, settings)
        .map_err(|error| AegisError::internal(error.to_string()))?;
    temporary.flush().map_err(AegisError::io)?;
    temporary.as_file().sync_all().map_err(AegisError::io)?;
    temporary
        .persist(&path)
        .map_err(|error| AegisError::io(error.error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(AegisError::io)?;
    }
    Ok(())
}

fn settings_from_payload(current: &Settings, payload: &Value) -> Result<Settings, AegisError> {
    let object = payload
        .as_object()
        .ok_or_else(|| AegisError::config("les paramètres doivent être un objet JSON"))?;
    let mut settings = current.clone();
    if let Some(mode) = object.get("mode").and_then(Value::as_str) {
        settings.mode = match mode {
            "observe" => OperationMode::Observe,
            "protect" => OperationMode::Protect,
            _ => return Err(AegisError::config("mode inconnu")),
        };
    }
    if let Some(value) = object.get("auto_quarantine").and_then(Value::as_bool) {
        settings.auto_quarantine = value;
    }
    if let Some(value) = object.get("network_enabled").and_then(Value::as_bool) {
        settings.network_enabled = value;
    }
    if let Some(value) = object.get("realtime_enabled").and_then(Value::as_bool) {
        settings.realtime_enabled = value;
    }
    if object.get("telemetry_enabled").and_then(Value::as_bool) == Some(true) {
        return Err(AegisError::config(
            "la télémétrie n'est pas prise en charge",
        ));
    }
    settings.telemetry_enabled = false;
    Ok(settings)
}

fn parse_json_object(body: &str) -> Result<Value, AegisError> {
    let value: Value = serde_json::from_str(body)
        .map_err(|error| AegisError::config(format!("JSON invalide : {}", error)))?;
    if !value.is_object() {
        return Err(AegisError::config("un objet JSON est attendu"));
    }
    Ok(value)
}

fn cmd_scan(args: &[String], data_dir: &Path) -> Result<(), AegisError> {
    let target = args
        .get(1)
        .ok_or_else(|| AegisError::config("chemin manquant"))?;
    let target = PathBuf::from(target);
    if !target.exists() {
        return Err(AegisError::NotFound {
            path: target.display().to_string(),
        });
    }
    let engine = Engine::new(data_dir)?;
    let report = engine.scan_path(&target, &ScanOptions::default())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    if report.threats_found > 0 {
        println!(
            "\n⚠ {} signalement(s) — utilisez 'quarantine list' puis restore/delete.",
            report.threats_found
        );
    }
    Ok(())
}

fn cmd_status(data_dir: &Path) -> Result<(), AegisError> {
    let (state, _, _) = AppState::new(
        data_dir.to_path_buf(),
        Vec::new(),
        "127.0.0.1:8788".to_string(),
        8787,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&state.status()).unwrap_or_default()
    );
    Ok(())
}

fn run_selftest(engine: &Engine) -> Result<(bool, bool), AegisError> {
    // Le test EICAR reste strictement en mémoire : les antivirus résidents
    // (dont Microsoft Defender) suppriment tout fichier EICAR écrit sur disque,
    // ce qui rendait le selftest non reproductible (os error 225).
    let detection = engine.scan_bytes(
        Path::new("eicar-test.txt"),
        EICAR_TEST_STRING,
        &ScanOptions::default(),
    )?;
    let clean = engine.scan_bytes(
        Path::new("clean.txt"),
        b"Un texte parfaitement anodin.",
        &ScanOptions::default(),
    )?;
    Ok((
        detection.verdict == aegis_common::Verdict::Malicious,
        clean.verdict == aegis_common::Verdict::Clean,
    ))
}

fn cmd_selftest(data_dir: &Path) -> Result<(), AegisError> {
    let engine = Engine::new(data_dir)?;
    let (detected, clean_ok) = run_selftest(&engine)?;
    println!("EICAR détecté : {}", if detected { "OUI" } else { "NON" });
    println!(
        "Fichier sain non signalé : {}",
        if clean_ok { "OUI" } else { "NON" }
    );
    if detected && clean_ok {
        Ok(())
    } else {
        Err(AegisError::Internal {
            message: "auto-test échoué".to_string(),
        })
    }
}

fn cmd_quarantine(args: &[String], data_dir: &Path) -> Result<(), AegisError> {
    let engine = Engine::new(data_dir)?;
    match args.get(1).map(|value| value.as_str()) {
        Some("list") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&engine.quarantine_list()).unwrap_or_default()
            );
            Ok(())
        }
        Some("restore") => {
            let id = args
                .get(2)
                .ok_or_else(|| AegisError::config("id manquant"))?;
            let destination = PathBuf::from(
                args.get(3)
                    .ok_or_else(|| AegisError::config("destination manquante"))?,
            );
            let path = engine.restore(id, &destination)?;
            println!("restauré : {}", path.display());
            Ok(())
        }
        Some("delete") => {
            let id = args
                .get(2)
                .ok_or_else(|| AegisError::config("id manquant"))?;
            engine.quarantine_delete(id)?;
            println!("supprimé : {}", id);
            Ok(())
        }
        _ => Err(AegisError::config(
            "usage : quarantine <list|restore|delete> ...",
        )),
    }
}

fn cmd_signatures(args: &[String], data_dir: &Path) -> Result<(), AegisError> {
    match args.get(1).map(|value| value.as_str()) {
        Some("reload") => {
            let mut engine = Engine::new(data_dir)?;
            let count = engine.reload_signatures(data_dir)?;
            println!("signatures chargées : {}", count);
            Ok(())
        }
        _ => Err(AegisError::config("usage : signatures reload")),
    }
}

fn load_updater(data_dir: &Path) -> Option<aegis_update::FeedUpdater> {
    let key = fs::read_to_string(data_dir.join("update").join("trusted.pub"))
        .ok()
        .or_else(|| env::var("AEGIS_UPDATE_PUBKEY").ok())?;
    let key = key.trim().to_string();
    if key.is_empty() {
        return None;
    }
    let channel =
        aegis_update::UpdateChannel::local(data_dir.join("update").join("feed"), key).ok()?;
    aegis_update::FeedUpdater::new(data_dir.to_path_buf(), channel).ok()
}

fn cmd_update(args: &[String], data_dir: &Path) -> Result<(), AegisError> {
    let updater = load_updater(data_dir).ok_or_else(|| {
        AegisError::config(
            "flux non configuré : clé publique attendue dans data/update/trusted.pub ou AEGIS_UPDATE_PUBKEY",
        )
    })?;
    match args.get(1).map(|value| value.as_str()) {
        Some("status") | None => {
            let current = updater.applied()?;
            let candidate = updater.check_available()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "channel": updater.channel().key_id(),
                    "current": current,
                    "candidate": candidate,
                }))
                .unwrap_or_default()
            );
            Ok(())
        }
        Some("apply") => {
            let applied = updater.apply_latest()?;
            println!(
                "flux appliqué : {} ({} règle(s))",
                applied.version, applied.rule_count
            );
            Ok(())
        }
        Some("rollback") => {
            let restored = updater.rollback_last()?;
            println!(
                "retour arrière : {} ({} règle(s))",
                restored.version, restored.rule_count
            );
            Ok(())
        }
        Some(other) => Err(AegisError::config(format!(
            "commande de mise à jour inconnue : {other}"
        ))),
    }
}

fn cmd_daemon(args: &[String], data_dir: &Path) -> Result<(), AegisError> {
    fs::create_dir_all(data_dir).map_err(AegisError::io)?;
    let port: u16 = value_after(args, "--port", "8787")
        .parse()
        .map_err(|_| AegisError::config("port invalide"))?;
    if port == 0 {
        return Err(AegisError::config(
            "le port doit être compris entre 1 et 65534",
        ));
    }
    let proxy_port = port.checked_add(1).ok_or_else(|| {
        AegisError::config("le port API ne laisse pas de port disponible pour le proxy")
    })?;
    let proxy_bind = format!("127.0.0.1:{}", proxy_port);

    let watch_paths: Vec<PathBuf> =
        if let Some(position) = args.iter().position(|arg| arg == "--watch") {
            args.get(position + 1)
                .map(|value| vec![PathBuf::from(value)])
                .unwrap_or_default()
        } else {
            Vec::new()
        };

    // Sans chemin surveillé, la protection temps réel n'est pas disponible.
    // Le réglage persisté reflète cet état plutôt que d'afficher une promesse inactive.
    let mut initial_settings = load_settings(data_dir)?;
    if watch_paths.is_empty() && initial_settings.realtime_enabled {
        initial_settings.realtime_enabled = false;
        persist_settings(data_dir, &initial_settings)?;
    }

    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(AegisError::io)?;
    let (state, file_rx, network_rx) =
        AppState::new(data_dir.to_path_buf(), watch_paths, proxy_bind, port)?;
    let state = Arc::new(state);

    let file_state = Arc::clone(&state);
    thread::spawn(move || file_loop(file_state, file_rx));
    let network_state = Arc::clone(&state);
    thread::spawn(move || network_loop(network_state, network_rx));

    let settings = state.current_settings()?;
    state.sync_protection(&settings)?;
    if state.realtime.is_running() {
        println!(
            "surveillance temps réel : {}",
            state
                .realtime
                .watched_paths()
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if state.guard.is_running() {
        println!("proxy local : http://{}", state.guard.proxy_address());
    }

    println!();
    println!("✓ Aegis prêt — interface : http://127.0.0.1:{}/", port);
    println!("  Appuyez sur Ctrl+C pour quitter.");
    let connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if connections.fetch_add(1, Ordering::AcqRel) >= MAX_HTTP_CONNECTIONS {
                    connections.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let state = Arc::clone(&state);
                let connections = Arc::clone(&connections);
                thread::spawn(move || {
                    handle_http(stream, state);
                    connections.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(error) => eprintln!("[http] {}", error),
        }
    }
    Ok(())
}

fn action_for_mode(mode: OperationMode, action: PolicyAction) -> PolicyAction {
    if mode == OperationMode::Observe {
        PolicyAction::Observe
    } else {
        action
    }
}

fn canary_decision(mode: OperationMode) -> (PolicyAction, &'static str) {
    match mode {
        OperationMode::Observe => (
            PolicyAction::Observe,
            "mode observation : fichier-appât modifié, aucune action appliquée",
        ),
        OperationMode::Protect => (
            PolicyAction::Block,
            "fichier-appât modifié : comportement ransomware probable",
        ),
    }
}

fn file_loop(state: Arc<AppState>, receiver: Receiver<FileEvent>) {
    let mut last_canary_check = std::time::Instant::now();
    loop {
        while let Ok(event) = receiver.try_recv() {
            if !state.realtime.is_running() {
                continue;
            }
            if event.kind != FileEventKind::Deleted {
                if let Some(bytes) = read_stable_file(&event.path) {
                    if !state.realtime.is_running() {
                        continue;
                    }
                    let detection = {
                        let engine = match state.engine.lock() {
                            Ok(engine) => engine,
                            Err(_) => continue,
                        };
                        match engine.scan_bytes(&event.path, &bytes, &ScanOptions::default()) {
                            Ok(detection) => detection,
                            Err(_) => continue,
                        }
                    };
                    if detection.verdict != aegis_common::Verdict::Clean {
                        state.apply_policy(&detection);
                        state.push_event(AppEvent::Detection(detection));
                    }
                }
            }
            for rule in state.rules.evaluate_file(&event, false) {
                state.record_rule_decision(&event.path.display().to_string(), rule);
            }
            state.push_event(AppEvent::FileEvent(event));
        }
        if state.realtime.is_running() && last_canary_check.elapsed() > Duration::from_secs(10) {
            last_canary_check = std::time::Instant::now();
            for event in state.realtime.check_canaries() {
                let mode = state
                    .current_settings()
                    .map(|settings| settings.mode)
                    .unwrap_or(OperationMode::Protect);
                for rule in state.rules.evaluate_file(&event, true) {
                    state.record_rule_decision(&event.path.display().to_string(), rule);
                }
                let (action, reason) = canary_decision(mode);
                state.record_decision(&event.path.display().to_string(), action.clone(), reason);
                if action == PolicyAction::Block {
                    if let Ok(mut blocked) = state.threats_blocked.lock() {
                        *blocked += 1;
                    }
                }
                state.push_event(AppEvent::FileEvent(event));
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn read_stable_file(path: &Path) -> Option<Vec<u8>> {
    let mut previous = None;
    for _ in 0..6 {
        let metadata = fs::metadata(path).ok()?;
        if !metadata.is_file() || metadata.len() > MAX_REALTIME_FILE_BYTES {
            return None;
        }
        let modified = metadata.modified().ok()?;
        let stamp = (metadata.len(), modified);
        if previous == Some(stamp) {
            let file = File::open(path).ok()?;
            let mut bytes = Vec::new();
            file.take(MAX_REALTIME_FILE_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > MAX_REALTIME_FILE_BYTES {
                return None;
            }
            let after = fs::metadata(path).ok()?;
            if after.len() == metadata.len() && after.modified().ok() == Some(modified) {
                return Some(bytes);
            }
            return None;
        }
        previous = Some(stamp);
        thread::sleep(Duration::from_millis(150));
    }
    None
}

fn network_loop(state: Arc<AppState>, receiver: Receiver<NetworkEvent>) {
    while let Ok(event) = receiver.recv() {
        for rule in state.rules.evaluate_network(&event) {
            state.record_rule_decision(&event.domain, rule);
        }
        state.record_decision(&event.domain, event.action.clone(), &event.reason);
        if event.action == PolicyAction::Block {
            state.push_event(AppEvent::NetworkEvent(event.clone()));
            if let Ok(mut blocked) = state.threats_blocked.lock() {
                *blocked += 1;
            }
        }
        if let Ok(mut events) = state.network_events.lock() {
            if events.len() >= 200 {
                events.pop_front();
            }
            events.push_back(event);
        }
    }
}

/// Serveur HTTP minimal : sans dépendance, écoute uniquement sur 127.0.0.1.
struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpError {
    status: &'static str,
    message: String,
}

impl HttpError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: "400 Bad Request",
            message: message.into(),
        }
    }
}

fn handle_http(mut stream: TcpStream, state: Arc<AppState>) {
    let request = match read_http_request(&mut stream) {
        Ok(request) => request,
        Err(error) => {
            let body = json!({"error": error.message}).to_string();
            let _ = write_response(&mut stream, error.status, "application/json", &body);
            return;
        }
    };

    let path = request.target.split('?').next().unwrap_or(&request.target);
    if !valid_host(
        request.headers.get("host").map(String::as_str),
        state.api_port,
    ) {
        let body = json!({"error": "hôte non autorisé"}).to_string();
        let _ = write_response(&mut stream, "403 Forbidden", "application/json", &body);
        return;
    }
    if let Some(origin) = request.headers.get("origin") {
        if !valid_origin(origin, state.api_port) {
            let body = json!({"error": "origine non autorisée"}).to_string();
            let _ = write_response(&mut stream, "403 Forbidden", "application/json", &body);
            return;
        }
    }
    if path.starts_with("/api/")
        && request.headers.get(CLIENT_HEADER).map(String::as_str) != Some(CLIENT_TOKEN)
    {
        let body = json!({"error": "client API non autorisé"}).to_string();
        let _ = write_response(&mut stream, "403 Forbidden", "application/json", &body);
        return;
    }

    let body = String::from_utf8(request.body).unwrap_or_default();
    let (status, content_type, response) = route(&request.method, path, &body, &state);
    let _ = write_response(&mut stream, status, content_type, &response);
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpError> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| HttpError::bad_request(error.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| HttpError::bad_request(error.to_string()))?;

    let mut buffer = Vec::with_capacity(8192);
    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
        if buffer.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpError {
                status: "431 Request Header Fields Too Large",
                message: "en-tête HTTP trop volumineux".to_string(),
            });
        }
        let mut chunk = [0u8; 4096];
        let count = stream
            .read(&mut chunk)
            .map_err(|error| HttpError::bad_request(error.to_string()))?;
        if count == 0 {
            return Err(HttpError::bad_request("requête HTTP incomplète"));
        }
        buffer.extend_from_slice(&chunk[..count]);
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err(HttpError {
            status: "431 Request Header Fields Too Large",
            message: "en-tête HTTP trop volumineux".to_string(),
        });
    }

    let header_text = String::from_utf8_lossy(&buffer[..header_end]);
    let mut lines = header_text.lines();
    let request_line = lines
        .next()
        .ok_or_else(|| HttpError::bad_request("ligne de requête absente"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpError::bad_request("méthode absente"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| HttpError::bad_request("cible absente"))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| HttpError::bad_request("version HTTP absente"))?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(HttpError::bad_request("ligne de requête invalide"));
    }
    if !target.starts_with('/') || target.starts_with("//") {
        return Err(HttpError::bad_request("cible HTTP invalide"));
    }

    let mut headers = HashMap::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| HttpError::bad_request("en-tête HTTP invalide"))?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err(HttpError::bad_request("nom d'en-tête invalide"));
        }
        if headers
            .insert(name.clone(), value.trim().to_string())
            .is_some()
        {
            return Err(HttpError::bad_request(format!(
                "en-tête dupliqué : {}",
                name
            )));
        }
    }
    if headers.contains_key("transfer-encoding") {
        return Err(HttpError::bad_request(
            "transfer-encoding n'est pas pris en charge",
        ));
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| HttpError::bad_request("content-length invalide"))?,
        None => 0,
    };
    if content_length > MAX_HTTP_BODY_BYTES {
        return Err(HttpError {
            status: "413 Payload Too Large",
            message: "corps de requête trop volumineux".to_string(),
        });
    }

    let body_start = header_end + 4;
    let mut body = buffer[body_start..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    } else if body.len() < content_length {
        body.resize(content_length, 0);
        stream
            .read_exact(&mut body[buffer.len().saturating_sub(body_start)..])
            .map_err(|error| HttpError::bad_request(error.to_string()))?;
    }
    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn valid_host(host: Option<&str>, port: u16) -> bool {
    let Some(host) = host else { return false };
    let host = host.trim();
    if host.starts_with('[') || host.contains('/') {
        return false;
    }
    let (name, supplied_port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if !matches!(name, "127.0.0.1" | "localhost") {
        return false;
    }
    match supplied_port {
        Some(value) => value.parse::<u16>().ok() == Some(port),
        None => true,
    }
}

fn valid_origin(origin: &str, port: u16) -> bool {
    origin
        .strip_prefix("http://")
        .is_some_and(|authority| !authority.contains('/') && valid_host(Some(authority), port))
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn route(
    method: &str,
    path: &str,
    body: &str,
    state: &Arc<AppState>,
) -> (&'static str, &'static str, String) {
    match (method, path) {
        ("GET", "/") => ("200 OK", "text/html", INDEX_HTML.to_string()),
        ("GET", "/app.js") => ("200 OK", "text/javascript", APP_JS.to_string()),
        ("GET", "/style.css") => ("200 OK", "text/css", STYLE_CSS.to_string()),
        ("GET", "/icon.svg") => ("200 OK", "image/svg+xml", ICON_SVG.to_string()),
        ("GET", "/api/status") => json_response(&json!(state.status())),
        ("GET", "/api/settings") => match state.current_settings() {
            Ok(settings) => json_response(&json!(settings)),
            Err(error) => error_response("500 Internal Server Error", &error.to_string()),
        },
        ("GET", "/api/events") => json_response(&json!({
            "events": state.events.lock().map(|e| e.clone()).unwrap_or_default(),
            "decisions": state.decisions.lock().map(|d| d.clone()).unwrap_or_default(),
        })),
        ("GET", "/api/quarantine") => json_response(&json!({
            "entries": state.engine.lock().map(|e| e.quarantine_list()).unwrap_or_default(),
        })),
        ("GET", "/api/network") => {
            let events = state
                .network_events
                .lock()
                .map(|events| events.clone())
                .unwrap_or_default();
            let blocked = events
                .iter()
                .filter(|event| event.action == PolicyAction::Block)
                .count();
            json_response(&json!({
                "events": events,
                "blocked": blocked,
                "proxy": state.guard.proxy_address(),
            }))
        }
        ("GET", "/api/reports") => json_response(&json!({
            "reports": state.reports.lock().map(|r| r.clone()).unwrap_or_default(),
            "scans_total": state.scans_total.load(Ordering::Relaxed),
        })),
        ("GET", "/api/processes") => {
            let processes = state
                .process_monitor
                .lock()
                .map(|mut monitor| monitor.snapshot())
                .unwrap_or_default();
            json_response(&json!({
                "processes": processes,
                "suspicious": processes.iter().filter(|process| process.suspicious).count(),
            }))
        }
        ("GET", "/api/rules") => json_response(&json!({
            "rules": state.rules.all(),
            "count": state.rules.len(),
            "yara_files": state.engine.lock().map(|engine| engine.yara_rule_files()).unwrap_or(0),
        })),
        ("POST", "/api/scan") => {
            let payload = match parse_json_object(body) {
                Ok(payload) => payload,
                Err(error) => return error_response("400 Bad Request", &error.to_string()),
            };
            let target = payload.get("path").and_then(Value::as_str).unwrap_or("");
            if target.is_empty() {
                return error_response("400 Bad Request", "chemin manquant");
            }
            match state.run_scan(PathBuf::from(target), ScanOptions::default()) {
                Ok(report) => json_response(&json!({
                    "id": report.id,
                    "started_at": report.started_at,
                    "finished_at": report.finished_at,
                    "target": report.target,
                    "files_scanned": report.files_scanned,
                    "bytes_scanned": report.bytes_scanned,
                    "threats_found": report.threats_found,
                    "skipped": report.skipped,
                    "detections": report.detections,
                    "errors": report.errors,
                })),
                Err(error) => error_response("400 Bad Request", &error.to_string()),
            }
        }
        ("POST", "/api/selftest") => {
            let result = state
                .engine
                .lock()
                .map_err(|_| AegisError::internal("verrou moteur"))
                .and_then(|engine| run_selftest(&engine));
            match result {
                Ok((detected, clean)) if detected && clean => json_response(&json!({
                    "passed": true, "eicar_detected": detected, "clean_accepted": clean,
                })),
                Ok((detected, clean)) => error_response(
                    "500 Internal Server Error",
                    &format!("auto-test échoué : EICAR={} sain={}", detected, clean),
                ),
                Err(error) => error_response("500 Internal Server Error", &error.to_string()),
            }
        }
        ("POST", "/api/settings") => {
            let payload = match parse_json_object(body) {
                Ok(payload) => payload,
                Err(error) => return error_response("400 Bad Request", &error.to_string()),
            };
            let current = match state.current_settings() {
                Ok(settings) => settings,
                Err(error) => {
                    return error_response("500 Internal Server Error", &error.to_string())
                }
            };
            let desired = match settings_from_payload(&current, &payload) {
                Ok(settings) => settings,
                Err(error) => return error_response("400 Bad Request", &error.to_string()),
            };
            match state.update_settings(desired) {
                Ok(settings) => json_response(&json!(settings)),
                Err(error) => error_response("400 Bad Request", &error.to_string()),
            }
        }
        ("POST", "/api/quarantine/restore") => {
            let payload = match parse_json_object(body) {
                Ok(payload) => payload,
                Err(error) => return error_response("400 Bad Request", &error.to_string()),
            };
            let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
            let destination = payload
                .get("destination")
                .and_then(Value::as_str)
                .unwrap_or("");
            if id.is_empty() || destination.trim().is_empty() {
                return error_response("400 Bad Request", "id ou destination manquant");
            }
            let result = state
                .engine
                .lock()
                .map_err(|_| AegisError::internal("verrou"))
                .and_then(|engine| engine.restore(id, Path::new(destination)));
            match result {
                Ok(path) => json_response(&json!({"restored": path})),
                Err(error) => error_response("400 Bad Request", &error.to_string()),
            }
        }
        ("POST", "/api/quarantine/delete") => {
            let payload = match parse_json_object(body) {
                Ok(payload) => payload,
                Err(error) => return error_response("400 Bad Request", &error.to_string()),
            };
            let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
            if id.is_empty() {
                return error_response("400 Bad Request", "id manquant");
            }
            let result = state
                .engine
                .lock()
                .map_err(|_| AegisError::internal("verrou"))
                .and_then(|engine| engine.quarantine_delete(id));
            match result {
                Ok(()) => json_response(&json!({"deleted": id})),
                Err(error) => error_response("400 Bad Request", &error.to_string()),
            }
        }
        ("POST", "/api/signatures/reload") => match state
            .engine
            .lock()
            .map_err(|_| AegisError::internal("verrou moteur"))
            .and_then(|mut engine| engine.reload_signatures(&state.data_dir))
        {
            Ok(count) => json_response(&json!({"signatures": count})),
            Err(error) => error_response("400 Bad Request", &error.to_string()),
        },
        ("GET", "/api/update") => {
            let updater = state.updater.as_ref();
            let current = updater.and_then(|updater| updater.applied().ok().flatten());
            let candidate = updater.and_then(|updater| updater.check_available().ok().flatten());
            json_response(&json!({
                "enabled": updater.is_some(),
                "channel": updater.map(|updater| updater.channel().key_id().to_string()),
                "current": current,
                "candidate": candidate,
                "feed_dir": state.data_dir.join("update").join("feed").display().to_string(),
            }))
        }
        ("POST", "/api/update/check") => match state.apply_update() {
            Ok(value) => json_response(&value),
            Err(error) => error_response("400 Bad Request", &error.to_string()),
        },
        ("POST", "/api/update/rollback") => match state.rollback_update() {
            Ok(value) => json_response(&value),
            Err(error) => error_response("400 Bad Request", &error.to_string()),
        },
        _ => error_response("404 Not Found", "route introuvable"),
    }
}

fn json_response(value: &Value) -> (&'static str, &'static str, String) {
    (
        "200 OK",
        "application/json",
        serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string()),
    )
}

fn error_response(status: &'static str, message: &str) -> (&'static str, &'static str, String) {
    (
        status,
        "application/json",
        json!({"error": message}).to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_payload_updates_only_supported_values() {
        let current = Settings::default();
        let payload = json!({"mode": "observe", "auto_quarantine": false});
        let settings = settings_from_payload(&current, &payload).expect("settings");
        assert_eq!(settings.mode, OperationMode::Observe);
        assert!(!settings.auto_quarantine);
        assert!(settings.network_enabled);
        assert!(!settings.telemetry_enabled);
        assert!(settings_from_payload(&current, &json!({"mode": "invalid"})).is_err());
        assert!(settings_from_payload(&current, &json!({"telemetry_enabled": true})).is_err());
    }

    #[test]
    fn behavior_actions_respect_observation_mode() {
        assert_eq!(
            action_for_mode(OperationMode::Observe, PolicyAction::Block),
            PolicyAction::Observe
        );
        assert_eq!(
            action_for_mode(OperationMode::Protect, PolicyAction::Block),
            PolicyAction::Block
        );
    }

    #[test]
    fn canary_policy_respects_observation_mode() {
        let (action, reason) = canary_decision(OperationMode::Observe);
        assert_eq!(action, PolicyAction::Observe);
        assert!(reason.contains("aucune action"));

        let (action, _) = canary_decision(OperationMode::Protect);
        assert_eq!(action, PolicyAction::Block);
    }

    #[test]
    fn settings_persistence_round_trip() {
        let directory = tempfile::tempdir().expect("tempdir");
        let settings = Settings {
            auto_quarantine: false,
            network_enabled: false,
            ..Settings::default()
        };
        persist_settings(directory.path(), &settings).expect("persist");
        assert_eq!(load_settings(directory.path()).expect("load"), settings);
    }

    #[test]
    fn loopback_host_and_origin_are_validated() {
        assert!(valid_host(Some("127.0.0.1:8787"), 8787));
        assert!(valid_host(Some("localhost"), 8787));
        assert!(!valid_host(Some("example.com:8787"), 8787));
        assert!(!valid_host(Some("127.0.0.1:8788"), 8787));
        assert!(valid_origin("http://127.0.0.1:8787", 8787));
        assert!(!valid_origin("http://example.com", 8787));
    }

    #[test]
    fn http_reader_handles_fragmented_headers_and_body() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let writer = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connect");
            stream
                .write_all(
                    b"POST /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\n\r\n",
                )
                .expect("write");
            thread::sleep(Duration::from_millis(20));
            stream.write_all(b"{\"a\":1}").expect("write");
        });
        let (mut stream, _) = listener.accept().expect("accept");
        let request = read_http_request(&mut stream).expect("request");
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/api/settings");
        assert_eq!(request.body, b"{\"a\":1}");
        writer.join().expect("writer");
    }

    #[test]
    fn invalid_json_is_not_silently_ignored() {
        assert!(parse_json_object("{}").is_ok());
        assert!(parse_json_object("not-json").is_err());
        assert!(parse_json_object("[]").is_err());
    }
}
