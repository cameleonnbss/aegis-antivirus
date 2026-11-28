//! Moteur de règles comportementales inspiré de Sigma.
//!
//! Les règles sont des fichiers JSON locaux, auditables, sans dépendance
//! à un serveur ni à un format propriétaire.

use std::fs;
use std::path::Path;

use aegis_common::{AegisError, FileEvent, NetworkEvent, PolicyAction, ThreatSeverity};
use serde::{Deserialize, Serialize};

/// Condition déclenchant une règle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Trigger {
    /// Un chemin de fichier contient la sous-chaîne donnée.
    FilePathContains { value: String },
    /// Un domaine bloqué contient la sous-chaîne donnée.
    BlockedDomainContains { value: String },
    /// Un fichier-appât a été modifié.
    CanaryModified,
    /// Processus dont le nom contient la sous-chaîne.
    ProcessNameContains { value: String },
}

/// Règle comportementale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorRule {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: ThreatSeverity,
    pub trigger: Trigger,
    pub action: PolicyAction,
}

/// Jeu de règles chargé depuis un répertoire.
#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    rules: Vec<BehaviorRule>,
}

impl RuleSet {
    /// Charge tous les fichiers `.json` du répertoire.
    pub fn load_dir(path: &Path) -> Result<Self, AegisError> {
        let mut rules = Vec::new();
        if !path.exists() {
            return Ok(Self::default());
        }
        let mut files: Vec<_> = fs::read_dir(path)
            .map_err(AegisError::io)?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|value| value.to_str())
                    .map(|value| value.eq_ignore_ascii_case("json"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();

        for file in files {
            let content = fs::read_to_string(&file).map_err(AegisError::io)?;
            let loaded: Vec<BehaviorRule> =
                serde_json::from_str(&content).map_err(|error| AegisError::Config {
                    message: format!("{} : {}", file.display(), error),
                })?;
            rules.extend(loaded);
        }
        Ok(Self { rules })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn all(&self) -> &[BehaviorRule] {
        &self.rules
    }

    /// Évalue un événement fichier. `canary` indique qu'il s'agit d'un appât.
    pub fn evaluate_file(&self, event: &FileEvent, canary: bool) -> Vec<&BehaviorRule> {
        self.rules
            .iter()
            .filter(|rule| match &rule.trigger {
                Trigger::FilePathContains { value } => event
                    .path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(&value.to_ascii_lowercase()),
                Trigger::CanaryModified => canary,
                _ => false,
            })
            .collect()
    }

    /// Évalue un événement réseau bloqué.
    pub fn evaluate_network(&self, event: &NetworkEvent) -> Vec<&BehaviorRule> {
        self.rules
            .iter()
            .filter(|rule| match &rule.trigger {
                Trigger::BlockedDomainContains { value } => {
                    event.action == PolicyAction::Block
                        && event
                            .domain
                            .to_ascii_lowercase()
                            .contains(&value.to_ascii_lowercase())
                }
                _ => false,
            })
            .collect()
    }

    /// Évalue un nom de processus.
    pub fn evaluate_process(&self, name: &str) -> Vec<&BehaviorRule> {
        let name = name.to_ascii_lowercase();
        self.rules
            .iter()
            .filter(|rule| match &rule.trigger {
                Trigger::ProcessNameContains { value } => {
                    name.contains(&value.to_ascii_lowercase())
                }
                _ => false,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn ruleset() -> RuleSet {
        RuleSet {
            rules: vec![BehaviorRule {
                id: "test.canary".to_string(),
                title: "Appât modifié".to_string(),
                description: "test".to_string(),
                severity: ThreatSeverity::Critical,
                trigger: Trigger::CanaryModified,
                action: PolicyAction::Block,
            }],
        }
    }

    #[test]
    fn evaluates_canary_rule() {
        let events = [FileEvent {
            id: "1".to_string(),
            kind: aegis_common::FileEventKind::Modified,
            path: Path::new("canary.txt").to_path_buf(),
            timestamp: Utc::now(),
        }];
        assert_eq!(ruleset().evaluate_file(&events[0], true).len(), 1);
        assert_eq!(ruleset().evaluate_file(&events[0], false).len(), 0);
    }
}
