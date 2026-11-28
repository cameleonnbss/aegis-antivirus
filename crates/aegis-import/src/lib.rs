//! `aegis-import` — conversion de bases de signatures ClamAV vers le format Aegis.
//!
//! ClamAV publie des bases de hachages de fichiers au format ligne
//! `empreinte:taille_octets:nom_de_menace` (extensions `.hdb` pour MD5,
//! `.hsb` pour SHA-1/SHA-256, `.hfb` pour les empreintes de fichiers). Ce
//! crate lit ces bases telles quelles (aucun fichier `.cvd` à décompresser)
//! et produit un flux au format du moteur Aegis :
//!
//! ```text
//! sha256|nom|gravite|categorie
//! ```
//!
//! Seules les entrées SHA-256 peuvent être converties : MD5 et SHA-1 sont
//! comptées dans le rapport mais ignorées, car le moteur n'indexe que du
//! SHA-256. La gravité et la catégorie sont déduites des mots-clés du nom de
//! menace (`ransom`, `trojan`, `worm`, `pua`, ...) avec des valeurs prudentes
//! par défaut. Les lignes ambigües sont signalées, jamais devinées.
//!
//! Sortie déterministe : entrées triées et dédupliquées, donc deux imports du
//! même fichier produisent un flux identique (diff propre, intégration simple
//! dans la chaîne de mise à jour signée de `aegis-update`).

#![forbid(unsafe_code)]

use std::fmt;
use std::io::Write;

use aegis_common::AegisError;

/// Taille maximale acceptée pour une base importée, en octets.
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;
/// Taille maximale du flux produit, alignée sur `aegis-update`.
pub const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;

/// Gravité et catégorie par défaut d'une menace sans mot-clé reconnu.
pub const DEFAULT_SEVERITY: &str = "medium";
pub const DEFAULT_CATEGORY: &str = "other";

/// Longueurs d'empreintes reconnues dans les bases de hachages ClamAV.
const HASH_MD5: usize = 32;
const HASH_SHA1: usize = 40;
const HASH_SHA256: usize = 64;

/// Une entrée retenue pour conversion.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportedEntry {
    /// Empreinte SHA-256, en hexadécimal minuscule.
    pub sha256: String,
    /// Nom de menace, tel que publié par ClamAV.
    pub name: String,
    /// Gravité Aegis déduite du nom.
    pub severity: String,
    /// Catégorie Aegis déduite du nom.
    pub category: String,
}

/// Bilan d'une conversion, prêt pour l'affichage et les tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Lignes non vides et non commentaire rencontrées.
    pub total_lines: u32,
    /// Entrées SHA-256 converties.
    pub imported: u32,
    /// Entrées MD5 ignorées (format non convertible par le moteur).
    pub skipped_md5: u32,
    /// Entrées SHA-1 ignorées (format non convertible par le moteur).
    pub skipped_sha1: u32,
    /// Entrées d'empreinte inconnue ou lignes mal formées.
    pub malformed: u32,
    /// Entrées doublons éliminées.
    pub duplicates: u32,
}

impl fmt::Display for ImportReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ligne(s) : {} converties, {} md5, {} sha1, {} mal formées, {} doublons",
            self.total_lines, self.imported, self.skipped_md5, self.skipped_sha1, self.malformed,
            self.duplicates
        )
    }
}

/// Résultat d'une conversion de base ClamAV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversion {
    /// Flux prêt pour le moteur, au format `sha256|nom|gravite|categorie`.
    pub feed: Vec<u8>,
    /// Bilan détaillé de la conversion.
    pub report: ImportReport,
}

/// Convertit une base de hachages ClamAV (`\n` ou `\r\n`, UTF-8) en flux Aegis.
///
/// Force l'option `force_severity`/`force_category` (chaînes validées par le
/// moteur) pour ignorer la déduction par mots-clés ; `None` pour l'auto.
pub fn convert_hash_db(
    bytes: &[u8],
    force_severity: Option<&str>,
    force_category: Option<&str>,
) -> Result<Conversion, AegisError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("base de {} octets, maximum {MAX_IMPORT_BYTES}", bytes.len()),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| AegisError::InvalidSignature {
        message: "base ClamAV non UTF-8".to_string(),
    })?;

    let mut report = ImportReport::default();
    let mut entries: Vec<ImportedEntry> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        report.total_lines += 1;
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() != 3 {
            report.malformed += 1;
            continue;
        }
        let hash = parts[0].trim().to_ascii_lowercase();
        let size = parts[1].trim();
        let name = parts[2].trim();
        match hash.len() {
            HASH_MD5 => {
                report.skipped_md5 += 1;
                continue;
            }
            HASH_SHA1 => {
                report.skipped_sha1 += 1;
                continue;
            }
            HASH_SHA256 => {}
            _ => {
                report.malformed += 1;
                continue;
            }
        }
        if !is_hex(&hash) || size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_digit())
            || name.is_empty()
        {
            report.malformed += 1;
            continue;
        }
        let (severity, category) = classify(name, force_severity, force_category);
        entries.push(ImportedEntry {
            sha256: hash,
            name: name.to_string(),
            severity,
            category,
        });
    }

    // entrées SHA-256 valides produites avant dédoublonnage
    let produced = report
        .total_lines
        .saturating_sub(report.skipped_md5)
        .saturating_sub(report.skipped_sha1)
        .saturating_sub(report.malformed);
    entries.sort();
    entries.dedup();
    report.imported = entries.len() as u32;
    report.duplicates = produced.saturating_sub(report.imported);

    let mut feed = Vec::with_capacity(entries.len() * 96 + 32);
    writeln!(feed, "# Import ClamAV — {} entrée(s) SHA-256", entries.len())
        .map_err(AegisError::io)?;
    for entry in &entries {
        if feed.len() > MAX_FEED_BYTES {
            return Err(AegisError::LimitExceeded {
                message: format!("flux produit au-delà de {MAX_FEED_BYTES} octets"),
            });
        }
        writeln!(
            feed,
            "{}|{}|{}|{}",
            entry.sha256, entry.name, entry.severity, entry.category
        )
        .map_err(AegisError::io)?;
    }
    Ok(Conversion { feed, report })
}

/// Fusionne un flux Aegis existant avec une conversion ClamAV.
///
/// Le résultat est trié et dédupliqué par empreinte : une SHA-256 déjà
/// présente dans `base` est conservée telle quelle, la variante importée est
/// ignorée ; les nouvelles empreintes sont ajoutées.
pub fn merge_feeds(base: &[u8], conversion: &Conversion) -> Result<Vec<u8>, AegisError> {
    let mut lines: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let mut push_line = |line: &str, seen: &mut std::collections::HashSet<String>| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains('|') {
            return Ok(());
        }
        // clé de dédoublonnage = empreinte (premier champ) : la première
        // occurrence gagne, donc la base existante prime sur l'import ClamAV
        let key = line.split('|').next().unwrap_or_default().to_ascii_lowercase();
        if seen.insert(key) {
            lines.push(line.to_string());
        }
        Ok(())
    };

    std::str::from_utf8(base)
        .map_err(|_| AegisError::InvalidSignature {
            message: "base Aegis non UTF-8".to_string(),
        })?
        .lines()
        .try_for_each(|line| push_line(line, &mut seen))?;
    std::str::from_utf8(&conversion.feed)
        .map_err(|_| AegisError::InvalidSignature {
            message: "conversion ClamAV non UTF-8".to_string(),
        })?
        .lines()
        .try_for_each(|line| push_line(line, &mut seen))?;

    lines.sort();
    let mut feed = Vec::with_capacity(lines.iter().map(|line| line.len() + 1).sum::<usize>() + 64);
    writeln!(feed, "# Aegis — flux fusionné, {} entrée(s)", lines.len())
        .map_err(AegisError::io)?;
    for line in &lines {
        writeln!(feed, "{line}").map_err(AegisError::io)?;
    }
    if feed.len() > MAX_FEED_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("flux fusionné au-delà de {MAX_FEED_BYTES} octets"),
        });
    }
    Ok(feed)
}

/// Lit une base ClamAV depuis le disque puis la convertit.
pub fn convert_file(
    path: impl AsRef<std::path::Path>,
    force_severity: Option<&str>,
    force_category: Option<&str>,
) -> Result<Conversion, AegisError> {
    let path = path.as_ref();
    let bytes = std::fs::read(path).map_err(AegisError::io)?;
    convert_hash_db(&bytes, force_severity, force_category)
}

/// Déduit la gravité et la catégorie d'un nom de menace ClamAV.
///
/// Les familles dominantes (ransomware, trojan, ver, spyware, PUA) sont
/// reconnues par mots-clés, indépendamment du style de nommage (Win32,
/// `Win.Trojan.Agent-123`, `PUA.Win.Packed.Upack`, ...).
pub fn classify(
    name: &str,
    force_severity: Option<&str>,
    force_category: Option<&str>,
) -> (String, String) {
    let lowered = name.to_ascii_lowercase();
    let category = force_category.map(str::to_string).unwrap_or_else(|| {
        if contains_any(&lowered, &["ransom", "cryp", "wlock", "crypto_lock"]) {
            "ransomware".to_string()
        } else if contains_any(&lowered, &["trojan", "backdoor", "bdoor", "rat."]) {
            "trojan".to_string()
        } else if contains_any(&lowered, &["spyware", "keylog", "stealer", "infosteal", "spy."]) {
            "spyware".to_string()
        } else if contains_any(&lowered, &["worm", "virus", "vir."]) {
            "virus".to_string()
        } else if contains_any(&lowered, &["adware", "pua", "pup", "toolbar", "packed"]) {
            "other".to_string()
        } else {
            DEFAULT_CATEGORY.to_string()
        }
    });
    let severity = force_severity.map(str::to_string).unwrap_or_else(|| {
        if contains_any(&lowered, &["ransom", "crypto_lock", "wlock"]) {
            "critical".to_string()
        } else if contains_any(&lowered, &["trojan", "backdoor", "bdoor", "worm", "spyware", "keylog", "stealer"]) {
            "high".to_string()
        } else {
            DEFAULT_SEVERITY.to_string()
        }
    });
    (severity, category)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn is_hex(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const MD5_A: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn converts_sha256_and_skips_md5() {
        let source = format!(
            "# daily.hdb\n{MD5_A}:1234:Win.Trojan.Agent-123\n{SHA_A}:4096:Ransom.Locky\n"
        );
        let conversion = convert_hash_db(source.as_bytes(), None, None).unwrap();
        assert_eq!(conversion.report.imported, 1);
        assert_eq!(conversion.report.skipped_md5, 1);
        let text = String::from_utf8(conversion.feed).unwrap();
        assert!(text.contains(&format!("{SHA_A}|Ransom.Locky|critical|ransomware")));
        assert!(!text.contains("Win.Trojan.Agent-123"));
    }

    #[test]
    fn skips_sha1_entries() {
        let source = format!("cccccccccccccccccccccccccccccccccccccccc:10:X\n{SHA_A}:10:Y\n");
        let conversion = convert_hash_db(source.as_bytes(), None, None).unwrap();
        assert_eq!(conversion.report.skipped_sha1, 1);
        assert_eq!(conversion.report.imported, 1);
    }

    #[test]
    fn counts_malformed_lines() {
        let source = format!(
            "{SHA_A}:4096:Valide\npas:deux\n{SHA_A}:4096:\nzz{SHA_A}:4096:HashCourt\n"
        );
        let conversion = convert_hash_db(source.as_bytes(), None, None).unwrap();
        assert_eq!(conversion.report.imported, 1);
        assert_eq!(conversion.report.malformed, 3);
    }

    #[test]
    fn dedupes_identical_entries() {
        let source = format!("{SHA_A}:1:Dup\n{SHA_A}:1:Dup\n{SHA_B}:2:Autre\n");
        let conversion = convert_hash_db(source.as_bytes(), None, None).unwrap();
        assert_eq!(conversion.report.imported, 2);
        assert_eq!(conversion.report.duplicates, 1);
    }

    #[test]
    fn output_is_sorted_and_stable() {
        let source = format!("{SHA_B}:1:B\n{SHA_A}:1:A\n{SHA_B}:1:B\n");
        let first = convert_hash_db(source.as_bytes(), None, None).unwrap();
        let second = convert_hash_db(source.as_bytes(), None, None).unwrap();
        assert_eq!(first.feed, second.feed);
        let text = String::from_utf8(first.feed).unwrap();
        assert!(text.find(&format!("{SHA_A}|")).unwrap() < text.find(&format!("{SHA_B}|")).unwrap());
    }

    #[test]
    fn classification_covers_main_families() {
        assert_eq!(classify("PUA.Win.Adware.X", None, None), ("medium".to_string(), "other".to_string()));
        assert_eq!(classify("Win.Worm.Netsky", None, None), ("high".to_string(), "virus".to_string()));
        assert_eq!(classify("Trojan.Stealer.Key", None, None), ("high".to_string(), "trojan".to_string()));
    }

    #[test]
    fn forced_severity_and_category_win() {
        let conversion =
            convert_hash_db(format!("{SHA_A}:1:N'importe Quoi\n").as_bytes(), Some("low"), Some("test"))
                .unwrap();
        let text = String::from_utf8(conversion.feed).unwrap();
        assert!(text.contains("|low|test"));
    }

    #[test]
    fn merge_dedupes_and_sorts() {
        let base = format!("# Aegis\n{SHA_A}|Existant|high|virus\n");
        let extra_source = format!("{SHA_A}:1:Duplique\n{SHA_B}:2:Nouveau\n");
        let conversion = convert_hash_db(extra_source.as_bytes(), None, None).unwrap();
        let merged = merge_feeds(base.as_bytes(), &conversion).unwrap();
        let text = String::from_utf8(merged).unwrap();
        assert!(text.contains(&format!("{SHA_A}|Existant|high|virus")));
        assert!(text.contains(SHA_B));
        assert!(!text.contains("Duplique"));
    }

    #[test]
    fn oversize_input_is_refused() {
        let big = vec![b'a'; MAX_IMPORT_BYTES + 1];
        assert!(convert_hash_db(&big, None, None).is_err());
    }
}
