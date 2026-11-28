//! Moteur de règles de type YARA, implémenté en Rust sans dépendance externe.
//!
//! Il accepte un sous-ensemble lisible et auditable de la syntaxe YARA :
//! `rule NAME { strings: $a = "texte" nocase condition: any/all/N of them }`.
//! Ce choix garde le binaire léger et le build rapide. Les modules YARA avancés
//! ne sont pas pris en charge ; c'est documenté dans `docs/OPEN-SOURCE.md`.

use std::fs;
use std::path::Path;

use aegis_common::AegisError;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Condition {
    Any,
    All,
    Count(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MiniRule {
    identifier: String,
    strings: Vec<(String, bool)>,
    condition: Condition,
}

impl MiniRule {
    fn matches(&self, bytes: &[u8]) -> bool {
        let haystack = String::from_utf8_lossy(bytes);
        let compared = if self.strings.iter().any(|(_, nocase)| *nocase) {
            haystack.to_ascii_lowercase()
        } else {
            haystack.to_string()
        };
        let found = self
            .strings
            .iter()
            .filter(|(needle, nocase)| {
                if *nocase {
                    compared.contains(&needle.to_ascii_lowercase())
                } else {
                    compared.contains(needle.as_str())
                }
            })
            .count();
        match self.condition {
            Condition::Any => found > 0,
            Condition::All => found == self.strings.len() && !self.strings.is_empty(),
            Condition::Count(required) => found >= required,
        }
    }
}

/// Moteur de règles chargées depuis des fichiers `.yar`.
#[derive(Debug, Clone, Default)]
pub struct YaraEngine {
    rules: Vec<MiniRule>,
    rule_files: usize,
}

impl YaraEngine {
    /// Charge et analyse toutes les règles d'un répertoire.
    pub fn load_dir(path: &Path) -> Result<Self, AegisError> {
        let mut rules = Vec::new();
        let mut rule_files = 0usize;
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
                    .map(|value| value.eq_ignore_ascii_case("yar"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();

        for file in files {
            let content = fs::read_to_string(&file).map_err(AegisError::io)?;
            rules.extend(parse_rules(&content).map_err(|message| AegisError::Config {
                message: format!("{} : {}", file.display(), message),
            })?);
            rule_files += 1;
        }
        Ok(Self { rules, rule_files })
    }

    pub fn rule_files(&self) -> usize {
        self.rule_files
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Renvoie les identifiants des règles correspondant au buffer.
    pub fn scan(&self, bytes: &[u8]) -> Result<Vec<String>, AegisError> {
        Ok(self
            .rules
            .iter()
            .filter(|rule| rule.matches(bytes))
            .map(|rule| rule.identifier.clone())
            .collect())
    }
}

fn parse_rules(source: &str) -> Result<Vec<MiniRule>, String> {
    let mut rules = Vec::new();
    let mut current: Option<MiniRule> = None;
    let mut section = "";

    for raw_line in source.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line.starts_with("rule ") {
            if let Some(rule) = current.take() {
                rules.push(rule);
            }
            let identifier = line
                .trim_start_matches("rule ")
                .split(|c: char| c.is_whitespace() || c == '{')
                .next()
                .unwrap_or("")
                .to_string();
            if identifier.is_empty() {
                return Err("identifiant de règle manquant".to_string());
            }
            current = Some(MiniRule {
                identifier,
                strings: Vec::new(),
                condition: Condition::Any,
            });
            section = "";
            continue;
        }
        if line.starts_with("strings:") {
            section = "strings";
            continue;
        }
        if line.starts_with("condition:") {
            section = "condition";
            let condition = line.trim_start_matches("condition:").trim();
            if condition.is_empty() {
                continue;
            }
            let rule = current
                .as_mut()
                .ok_or_else(|| "condition hors règle".to_string())?;
            rule.condition = parse_condition(condition)?;
            section = "";
            continue;
        }
        if line == "}" {
            if let Some(rule) = current.take() {
                rules.push(rule);
            }
            section = "";
            continue;
        }
        if section == "condition" {
            let rule = current
                .as_mut()
                .ok_or_else(|| "condition hors règle".to_string())?;
            rule.condition = parse_condition(line)?;
            section = "";
            continue;
        }
        if section == "strings" && line.starts_with('$') {
            let rule = current
                .as_mut()
                .ok_or_else(|| "chaîne hors règle".to_string())?;
            let (_, right) = line
                .split_once('=')
                .ok_or_else(|| "chaîne invalide".to_string())?;
            let nocase = right.contains("nocase");
            let value = right.trim().trim_end_matches("nocase").trim();
            let value = value
                .trim_start_matches('"')
                .trim_end_matches('"')
                .replace("\\\"", "\"");
            rule.strings.push((value, nocase));
        }
    }
    if let Some(rule) = current {
        rules.push(rule);
    }
    Ok(rules)
}

fn parse_condition(value: &str) -> Result<Condition, String> {
    let value = value.trim().to_ascii_lowercase();
    match value.as_str() {
        "any of them" => Ok(Condition::Any),
        "all of them" => Ok(Condition::All),
        _ => {
            let first = value.split_whitespace().next().unwrap_or("");
            first
                .parse::<usize>()
                .map(Condition::Count)
                .map_err(|_| format!("condition non prise en charge : {}", value))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_rules() {
        let source = r#"
            rule marker_one {
              strings:
                $a = "AEGIS-TEST-MARKER" nocase
              condition:
                any of them
            }
            rule marker_two {
              strings:
                $a = "alpha"
                $b = "beta"
              condition:
                all of them
            }
        "#;
        let rules = parse_rules(source).expect("parse");
        assert_eq!(rules.len(), 2);
        let engine = YaraEngine {
            rules,
            rule_files: 1,
        };
        let matches = engine
            .scan(b"prefix aegis-test-marker suffix")
            .expect("scan");
        assert_eq!(matches, vec!["marker_one".to_string()]);
        let matches = engine.scan(b"alpha and beta").expect("scan");
        assert_eq!(matches, vec!["marker_two".to_string()]);
    }
}
