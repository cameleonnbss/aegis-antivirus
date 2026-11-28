//! Le même garde-fou que pour YARA, côté règles comportementales.
//!
//! `RuleSet::load_dir` lit `data/rules/behavior/*.json` au démarrage du service et
//! propage l'erreur : une `severity` écrite `"critical"` au lieu de `"Critical"`
//! (le `ThreatSeverity` de `aegis-common` n'a pas de `#[serde(rename_all)]`) faisait
//! échouer `State::new` et empêchait `aegis-service` de démarrer. Trouvé le 2026-11-28,
//! contrôlé par `tools/lint_rules.py`, verrouillé ici.

use std::path::{Path, PathBuf};

use aegis_common::{FileEvent, FileEventKind, NetworkEvent, PolicyAction, ThreatSeverity};
use aegis_rules::{RuleSet, Trigger};
use chrono::Utc;

fn behavior_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/rules/behavior")
}

#[test]
fn shipped_behavior_rules_load_without_error() {
    let dir = behavior_dir();
    assert!(dir.is_dir(), "répertoire absent : {}", dir.display());
    let rules = RuleSet::load_dir(&dir).unwrap_or_else(|error| {
        panic!("data/rules/behavior refuse de charger ({error}) : aegis-service ne démarrerait pas")
    });
    assert!(
        rules.len() >= 8,
        "seulement {} règle(s) comportementale(s) chargée(s)",
        rules.len()
    );
    assert!(!rules.is_empty());
}

#[test]
fn rule_ids_and_severities_are_coherent() {
    let rules = RuleSet::load_dir(&behavior_dir()).expect("chargement");
    let mut ids: Vec<&str> = rules.all().iter().map(|rule| rule.id.as_str()).collect();
    let count = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(
        ids.len(),
        count,
        "identifiants de règles dupliqués : {ids:?}"
    );

    for rule in rules.all() {
        // Une règle « Block » sur une sévérité basse est une faute de revue : le blocage
        // automatique doit rester réservé au critique/élevé (politique du projet).
        if rule.action == PolicyAction::Block {
            assert!(
                rule.severity >= ThreatSeverity::High,
                "règle {} : action Block avec severity {:?}",
                rule.id,
                rule.severity
            );
        }
        match &rule.trigger {
            Trigger::FilePathContains { value }
            | Trigger::BlockedDomainContains { value }
            | Trigger::ProcessNameContains { value } => {
                assert!(
                    value.chars().count() >= 4,
                    "règle {} : motif {value:?} trop court, faux positifs attendus",
                    rule.id
                );
            }
            Trigger::CanaryModified => {}
        }
    }
}

#[test]
fn startup_folder_persistence_rule_fires() {
    // Règle importée de SigmaHQ (DRL-1.1) : l'écriture dans le dossier Démarrage.
    let rules = RuleSet::load_dir(&behavior_dir()).expect("chargement");
    let event = FileEvent {
        id: "test-1".to_string(),
        kind: FileEventKind::Created,
        path: Path::new(
            r"C:\Users\x\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\updater.exe",
        )
        .to_path_buf(),
        timestamp: Utc::now(),
    };
    let hits = rules.evaluate_file(&event, false);
    assert!(
        hits.iter().any(|rule| rule.id.contains("startup")),
        "persistance par dossier Démarrage non détectée : {:?}",
        hits.iter().map(|rule| rule.id.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn canary_rule_only_fires_on_canary() {
    let rules = RuleSet::load_dir(&behavior_dir()).expect("chargement");
    let event = FileEvent {
        id: "test-2".to_string(),
        kind: FileEventKind::Modified,
        path: Path::new("C:\\Users\\x\\Documents\\note.txt").to_path_buf(),
        timestamp: Utc::now(),
    };
    assert!(
        rules
            .evaluate_file(&event, true)
            .iter()
            .any(|rule| matches!(rule.trigger, Trigger::CanaryModified)),
        "l'appât modifié doit déclencher la règle critique"
    );
    assert!(
        rules
            .evaluate_file(&event, false)
            .iter()
            .all(|rule| !matches!(rule.trigger, Trigger::CanaryModified)),
        "la règle d'appât ne doit pas s'appliquer à un fichier ordinaire"
    );
}

#[test]
fn network_rule_requires_block_action() {
    let rules = RuleSet::load_dir(&behavior_dir()).expect("chargement");
    let blocked = NetworkEvent {
        id: "net-1".to_string(),
        domain: "c2.beacon.example".to_string(),
        direction: aegis_common::Direction::Outbound,
        action: PolicyAction::Block,
        reason: "test".to_string(),
        timestamp: Utc::now(),
    };
    let hits = rules.evaluate_network(&blocked);
    assert!(
        hits.iter().any(|rule| rule.id.contains("c2")),
        "domaine C2 non corrélé : {:?}",
        hits.len()
    );
}
