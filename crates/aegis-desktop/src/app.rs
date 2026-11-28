//! Fenêtre principale : rendu, navigation et envoi des commandes.

use std::time::Duration;

use eframe::egui::{self, Color32, RichText};
use serde_json::Value;

use crate::backend::{Backend, Request, Snapshot};

const ACCENT: Color32 = Color32::from_rgb(232, 160, 74);
const ACCENT_DIM: Color32 = Color32::from_rgb(111, 77, 36);
const TEXT: Color32 = Color32::from_rgb(230, 232, 235);
const MUTED: Color32 = Color32::from_rgb(139, 146, 156);
const SUCCESS: Color32 = Color32::from_rgb(74, 222, 128);
const DANGER: Color32 = Color32::from_rgb(239, 68, 68);
const WARN: Color32 = Color32::from_rgb(251, 191, 36);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Dashboard,
    Scan,
    Quarantine,
    Processes,
    Rules,
    Network,
    Events,
    Updates,
    Settings,
}

impl Section {
    const ALL: [Section; 9] = [
        Section::Dashboard,
        Section::Scan,
        Section::Quarantine,
        Section::Processes,
        Section::Rules,
        Section::Network,
        Section::Events,
        Section::Updates,
        Section::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Section::Dashboard => "Vue d'ensemble",
            Section::Scan => "Analyse",
            Section::Quarantine => "Quarantaine",
            Section::Processes => "Processus",
            Section::Rules => "Règles",
            Section::Network => "Réseau",
            Section::Events => "Journaux",
            Section::Updates => "Mises à jour",
            Section::Settings => "Paramètres",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Section::Dashboard => "État des couches de protection installées sur ce poste.",
            Section::Scan => {
                "Analyse locale : signatures SHA-256, heuristique statique et règles YARA."
            }
            Section::Quarantine => "Fichiers neutralisés, chiffrés en AES-256-GCM sur ce poste.",
            Section::Processes => "Inventaire local des processus et de leurs indicateurs.",
            Section::Rules => "Règles comportementales chargées et fichiers YARA compilés.",
            Section::Network => {
                "Filtrage DNS, IOC et proxy local : aucune donnée ne sort du poste."
            }
            Section::Events => "Journal des événements et des décisions de politique.",
            Section::Updates => "Flux de signatures signé Ed25519, appliqué atomiquement.",
            Section::Settings => "Configuration effective du service local.",
        }
    }
}

/// Application de bureau.
pub struct AegisApp {
    backend: Backend,
    snapshot: Snapshot,
    section: Section,
    scan_path: String,
    restore_destination: String,
    message: Option<String>,
    error: Option<String>,
    busy: bool,
    port: u16,
}

impl AegisApp {
    /// Construit l'application et lance la première synchronisation.
    pub fn new(cc: &eframe::CreationContext<'_>, port: u16) -> Self {
        configure_style(&cc.egui_ctx);
        let app = Self {
            backend: Backend::spawn(port),
            snapshot: Snapshot::default(),
            section: Section::Dashboard,
            scan_path: String::new(),
            restore_destination: String::new(),
            message: None,
            error: None,
            busy: true,
            port,
        };
        app.backend.send(Request::Refresh);
        app
    }

    fn dispatch(&mut self, request: Request) {
        self.busy = true;
        self.message = None;
        self.error = None;
        self.backend.send(request);
    }

    fn connected(&self) -> bool {
        self.snapshot.status.get("error").is_none() && !self.snapshot.status.is_null()
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) -> Option<Request> {
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("◈").size(22.0).color(ACCENT));
            ui.vertical(|ui| {
                ui.label(RichText::new("Aegis").size(17.0).strong().color(TEXT));
                ui.label(RichText::new("Protection locale").size(11.0).color(MUTED));
            });
        });
        ui.add_space(18.0);

        let mut pending = None;
        for section in Section::ALL {
            let selected = self.section == section;
            let label = RichText::new(section.title())
                .size(13.0)
                .color(if selected { ACCENT } else { TEXT });
            if ui.selectable_label(selected, label).clicked() {
                self.section = section;
            }
        }

        ui.add_space(10.0);
        ui.separator();
        if ui.button(RichText::new("Actualiser").size(12.0)).clicked() {
            pending = Some(Request::Refresh);
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("service : 127.0.0.1:{}", self.port))
                    .size(10.0)
                    .color(MUTED),
            );
            ui.label(
                RichText::new("Aucune télémétrie")
                    .size(10.0)
                    .color(Color32::from_rgb(111, 139, 115)),
            );
            ui.label(
                RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .size(10.0)
                    .color(MUTED),
            );
        });
        pending
    }

    fn topbar(&mut self, ui: &mut egui::Ui) -> Option<Request> {
        let mut pending = None;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Aegis").size(12.0).color(MUTED));
            ui.label(
                RichText::new("/")
                    .size(12.0)
                    .color(Color32::from_rgb(64, 69, 76)),
            );
            ui.label(RichText::new(self.section.title()).size(12.0).color(TEXT));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.busy {
                    ui.spinner();
                }
                let (dot, label) = if self.connected() {
                    (SUCCESS, "service connecté")
                } else {
                    (DANGER, "service injoignable")
                };
                ui.label(RichText::new(format!("● {label}")).size(11.0).color(dot));
                if ui.button(RichText::new("Actualiser").size(11.0)).clicked() {
                    pending = Some(Request::Refresh);
                }
                if let Some(at) = self.snapshot.fetched_at {
                    ui.label(
                        RichText::new(format!("maj {}", at.format("%H:%M:%S")))
                            .size(10.0)
                            .color(MUTED),
                    );
                }
            });
        });
        ui.add_space(6.0);
        pending
    }

    fn content(&mut self, ui: &mut egui::Ui) -> Option<Request> {
        ui.add_space(8.0);
        ui.label(
            RichText::new(self.section.title())
                .size(22.0)
                .strong()
                .color(TEXT),
        );
        ui.label(
            RichText::new(self.section.subtitle())
                .size(12.0)
                .color(MUTED),
        );
        ui.add_space(12.0);

        if let Some(message) = &self.message {
            banner(ui, message, SUCCESS);
        }
        if let Some(error) = &self.error {
            banner(ui, error, DANGER);
        }

        if !self.connected() {
            ui.add_space(10.0);
            ui.label(
                RichText::new("Le service Aegis ne répond pas sur la boucle locale.")
                    .size(13.0)
                    .color(DANGER),
            );
            ui.label(
                RichText::new("Démarrez-le avec : aegis-service daemon --port 8787 --data ./data")
                    .monospace()
                    .size(11.0)
                    .color(MUTED),
            );
            ui.add_space(8.0);
            if ui.button("Réessayer").clicked() {
                return Some(Request::Refresh);
            }
            return None;
        }

        match self.section {
            Section::Dashboard => self.dashboard(ui),
            Section::Scan => self.scan(ui),
            Section::Quarantine => self.quarantine(ui),
            Section::Processes => {
                let items = rows(&self.snapshot.processes, "processes");
                ui.label(
                    RichText::new(format!("{} processus", items.len()))
                        .size(12.0)
                        .color(MUTED),
                );
                ui.add_space(6.0);
                auto_table(ui, "processes", &items, 7);
                None
            }
            Section::Rules => {
                let items = rows(&self.snapshot.rules, "rules");
                ui.label(
                    RichText::new(format!(
                        "{} règle(s) comportementale(s) · {} fichier(s) YARA",
                        items.len(),
                        field(&self.snapshot.rules, "yara_files")
                    ))
                    .size(12.0)
                    .color(MUTED),
                );
                ui.add_space(6.0);
                auto_table(ui, "rules", &items, 6);
                None
            }
            Section::Network => {
                let items = rows(&self.snapshot.network, "events");
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "proxy : {}",
                            field(&self.snapshot.network, "proxy")
                        ))
                        .monospace()
                        .size(11.0)
                        .color(MUTED),
                    );
                    ui.label(
                        RichText::new(format!(
                            "bloqués : {}",
                            field(&self.snapshot.network, "blocked")
                        ))
                        .size(11.0)
                        .color(WARN),
                    );
                });
                ui.add_space(6.0);
                auto_table(ui, "network", &items, 6);
                None
            }
            Section::Events => {
                let items = rows(&self.snapshot.events, "events");
                let decisions = rows(&self.snapshot.events, "decisions");
                ui.label(
                    RichText::new(format!(
                        "{} événement(s) · {} décision(s)",
                        items.len(),
                        decisions.len()
                    ))
                    .size(12.0)
                    .color(MUTED),
                );
                ui.add_space(6.0);
                auto_table(ui, "events", &items, 6);
                ui.add_space(12.0);
                ui.label(
                    RichText::new("Décisions de politique")
                        .size(12.0)
                        .strong()
                        .color(TEXT),
                );
                auto_table(ui, "decisions", &decisions, 6);
                None
            }
            Section::Updates => self.updates(ui),
            Section::Settings => {
                ui.group(|ui| {
                    key_values(ui, &self.snapshot.settings);
                });
                None
            }
        }
    }

    fn dashboard(&mut self, ui: &mut egui::Ui) -> Option<Request> {
        let mut pending = None;
        ui.horizontal(|ui| {
            if ui
                .add(egui::Button::new(
                    RichText::new("Analyser maintenant").strong().color(ACCENT),
                ))
                .clicked()
            {
                // Analyse immédiate du profil utilisateur : c'est là que vivent les
                // téléchargements et les fichiers bureautiques, donc l'essentiel du risque.
                let target = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_string());
                pending = Some(Request::Scan(target));
            }
            if ui.button("Vérifier les mises à jour").clicked() {
                pending = Some(Request::CheckUpdate);
            }
            if ui.button("Test de détection").clicked() {
                pending = Some(Request::Selftest);
            }
            if ui.button("Recharger la base").clicked() {
                pending = Some(Request::ReloadSignatures);
            }
        });
        ui.add_space(10.0);
        let status = &self.snapshot.status;
        let cards = [
            (
                "Moteur d'analyse",
                if flag(status, "engine") {
                    "actif"
                } else {
                    "inactif"
                },
                format!(
                    "{} signatures · {}",
                    field(status, "signature_count"),
                    field(status, "signature_version")
                ),
                flag(status, "engine"),
            ),
            (
                "Protection temps réel",
                if flag(status, "realtime") {
                    "active"
                } else {
                    "inactive"
                },
                "surveillance du système de fichiers".to_string(),
                flag(status, "realtime"),
            ),
            (
                "Protection réseau",
                if flag(status, "network") {
                    "active"
                } else {
                    "inactive"
                },
                "filtrage DNS et proxy local".to_string(),
                flag(status, "network"),
            ),
            (
                "Menaces bloquées",
                &field(status, "threats_blocked"),
                format!(
                    "{} analyse(s) · mode {}",
                    field(status, "scans_total"),
                    field(status, "mode")
                ),
                false,
            ),
        ];

        ui.horizontal_wrapped(|ui| {
            for (label, value, foot, ok) in cards {
                ui.group(|ui| {
                    ui.set_min_width(210.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(label.to_uppercase()).size(10.0).color(MUTED));
                        ui.label(RichText::new(value).size(19.0).strong().color(if ok {
                            SUCCESS
                        } else {
                            TEXT
                        }));
                        ui.label(RichText::new(foot).size(10.0).monospace().color(MUTED));
                    });
                });
            }
        });

        ui.add_space(14.0);
        ui.label(
            RichText::new("Activité récente")
                .size(13.0)
                .strong()
                .color(TEXT),
        );
        let events = rows(&self.snapshot.events, "events");
        auto_table(ui, "dash-events", &events, 6);

        ui.add_space(14.0);
        ui.label(
            RichText::new("Dernières analyses")
                .size(13.0)
                .strong()
                .color(TEXT),
        );
        let reports = rows(&self.snapshot.reports, "reports");
        auto_table(ui, "dash-reports", &reports, 6);

        ui.add_space(14.0);
        ui.label(
            RichText::new(
                "Aegis ne remplace pas le bon sens : une alerte se vérifie avant d'être suivie d'un nettoyage.",
            )
            .size(10.0)
            .italics()
            .color(MUTED),
        );
        pending
    }

    fn scan(&mut self, ui: &mut egui::Ui) -> Option<Request> {
        let mut pending = None;
        ui.group(|ui| {
            ui.label(RichText::new("Chemin à analyser").size(11.0).color(MUTED));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.scan_path)
                        .desired_width(560.0)
                        .hint_text("C:\\Users\\…\\dossier ou fichier"),
                );
                if ui.button(RichText::new("Analyser").strong()).clicked()
                    && !self.scan_path.trim().is_empty()
                {
                    pending = Some(Request::Scan(self.scan_path.trim().to_string()));
                }
                if ui.button("Autotest EICAR").clicked() {
                    pending = Some(Request::Selftest);
                }
            });
        });

        ui.add_space(12.0);
        let reports = rows(&self.snapshot.reports, "reports");
        ui.label(
            RichText::new(format!("{} analyse(s) enregistrée(s)", reports.len()))
                .size(12.0)
                .color(MUTED),
        );
        auto_table(ui, "scan-reports", &reports, 6);
        pending
    }

    fn quarantine(&mut self, ui: &mut egui::Ui) -> Option<Request> {
        let mut pending = None;
        let entries = rows(&self.snapshot.quarantine, "entries");
        if entries.is_empty() {
            ui.label(
                RichText::new("Aucun fichier en quarantaine.")
                    .size(12.0)
                    .color(MUTED),
            );
            return None;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Répertoire de restauration")
                    .size(11.0)
                    .color(MUTED),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.restore_destination)
                    .desired_width(360.0)
                    .hint_text("C:\\Users\\…\\restored"),
            );
        });
        ui.add_space(8.0);

        for entry in &entries {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(field(entry, "threat_name"))
                                .size(12.0)
                                .strong()
                                .color(DANGER),
                        );
                        ui.label(
                            RichText::new(truncate(&field(entry, "original_path"), 96))
                                .monospace()
                                .size(10.5)
                                .color(MUTED),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Supprimer").clicked() {
                            pending = Some(Request::Delete(field(entry, "id")));
                        }
                        if ui.button("Restaurer").clicked() {
                            let destination = self.restore_destination.trim().to_string();
                            if destination.is_empty() {
                                self.error =
                                    Some("Choisissez un répertoire de restauration.".to_string());
                            } else {
                                pending = Some(Request::Restore {
                                    id: field(entry, "id"),
                                    destination,
                                });
                            }
                        }
                    });
                });
            });
        }
        pending
    }

    fn updates(&mut self, ui: &mut egui::Ui) -> Option<Request> {
        let mut pending = None;
        let update = &self.snapshot.update;
        if update.get("error").is_some() {
            ui.label(
                RichText::new(format!(
                    "API de mise à jour indisponible : {}",
                    field(update, "error")
                ))
                .size(12.0)
                .color(WARN),
            );
        }
        ui.group(|ui| {
            key_values(ui, update);
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui
                .button(RichText::new("Vérifier et appliquer").strong())
                .clicked()
            {
                pending = Some(Request::CheckUpdate);
            }
            if ui.button("Revenir à la version précédente").clicked() {
                pending = Some(Request::Rollback);
            }
            if ui.button("Recharger les signatures").clicked() {
                pending = Some(Request::ReloadSignatures);
            }
        });
        pending
    }
}

impl eframe::App for AegisApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(job) = self.backend.poll() {
            self.snapshot = job.snapshot;
            self.busy = false;
            if let Some(error) = job.error {
                self.error = Some(error);
                self.message = None;
            } else if let Some(message) = job.message {
                self.message = Some(message);
                self.error = None;
            }
        }
        if self.busy {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        let mut pending = None;
        egui::SidePanel::left("navigation")
            .exact_width(232.0)
            .resizable(false)
            .show(ctx, |ui| {
                if let Some(request) = self.sidebar(ui) {
                    pending = Some(request);
                }
            });
        egui::TopBottomPanel::top("entete").show(ctx, |ui| {
            if let Some(request) = self.topbar(ui) {
                pending = Some(request);
            }
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if let Some(request) = self.content(ui) {
                        pending = Some(request);
                    }
                });
        });

        if let Some(request) = pending {
            self.dispatch(request);
        }
    }
}

fn configure_style(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(10, 11, 13);
    visuals.window_fill = Color32::from_rgb(20, 22, 24);
    visuals.extreme_bg_color = Color32::from_rgb(14, 16, 18);
    visuals.faint_bg_color = Color32::from_rgb(20, 22, 24);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT_DIM;
    visuals.widgets.noninteractive.fg_stroke.color = TEXT;
    ctx.set_visuals(visuals);
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 7.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    ctx.set_style(style);
}

fn banner(ui: &mut egui::Ui, text: &str, color: Color32) {
    ui.group(|ui| {
        ui.label(RichText::new(truncate(text, 260)).size(12.0).color(color));
    });
    ui.add_space(8.0);
}

fn flag(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn field(value: &Value, key: &str) -> String {
    as_text(value.get(key).unwrap_or(&Value::Null))
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(true) => "oui".to_string(),
        Value::Bool(false) => "non".to_string(),
        Value::Null => "—".to_string(),
        Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

fn rows(value: &Value, key: &str) -> Vec<Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.to_string()
    } else {
        let head: String = text.chars().take(limit.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

fn key_values(ui: &mut egui::Ui, value: &Value) {
    match value.as_object() {
        Some(object) if !object.is_empty() => {
            egui::Grid::new(format!("kv-{}", object.len()))
                .num_columns(2)
                .striped(true)
                .spacing([18.0, 5.0])
                .show(ui, |ui| {
                    for (key, item) in object {
                        ui.label(RichText::new(key).size(11.0).color(MUTED));
                        ui.label(
                            RichText::new(truncate(&as_text(item), 110))
                                .monospace()
                                .size(11.0),
                        );
                        ui.end_row();
                    }
                });
        }
        _ => {
            ui.label(RichText::new("Aucune donnée.").size(11.0).color(MUTED));
        }
    }
}

fn auto_table(ui: &mut egui::Ui, id: &str, items: &[Value], max_columns: usize) {
    if items.is_empty() {
        ui.label(RichText::new("Aucune donnée.").size(11.0).color(MUTED));
        return;
    }
    let mut columns: Vec<String> = Vec::new();
    for item in items.iter().take(6) {
        if let Some(object) = item.as_object() {
            for key in object.keys() {
                if columns.len() < max_columns && !columns.iter().any(|known| known == key) {
                    columns.push(key.clone());
                }
            }
        }
    }
    if columns.is_empty() {
        for (index, item) in items.iter().take(60).enumerate() {
            ui.label(
                RichText::new(format!("{index} · {}", truncate(&item.to_string(), 150)))
                    .monospace()
                    .size(10.5)
                    .color(TEXT),
            );
        }
        return;
    }
    egui::Grid::new(id)
        .num_columns(columns.len())
        .striped(true)
        .spacing([16.0, 5.0])
        .show(ui, |ui| {
            for column in &columns {
                ui.label(RichText::new(column.to_uppercase()).size(9.5).color(MUTED));
            }
            ui.end_row();
            for item in items.iter().take(200) {
                for column in &columns {
                    let value = item
                        .get(column)
                        .map(as_text)
                        .unwrap_or_else(|| "—".to_string());
                    ui.label(RichText::new(truncate(&value, 64)).monospace().size(10.5));
                }
                ui.end_row();
            }
        });
}
