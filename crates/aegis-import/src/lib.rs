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
use std::net::IpAddr;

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
            self.total_lines,
            self.imported,
            self.skipped_md5,
            self.skipped_sha1,
            self.malformed,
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
        if !is_hex(&hash)
            || size.is_empty()
            || !size.bytes().all(|byte| byte.is_ascii_digit())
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
    writeln!(
        feed,
        "# Import ClamAV — {} entrée(s) SHA-256",
        entries.len()
    )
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
        let key = line
            .split('|')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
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
    writeln!(feed, "# Aegis — flux fusionné, {} entrée(s)", lines.len()).map_err(AegisError::io)?;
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
        } else if contains_any(
            &lowered,
            &["spyware", "keylog", "stealer", "infosteal", "spy."],
        ) {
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
        } else if contains_any(
            &lowered,
            &[
                "trojan", "backdoor", "bdoor", "worm", "spyware", "keylog", "stealer",
            ],
        ) {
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

/// Bilan d'une conversion de liste d'IOC ou de blocklist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListReport {
    /// Lignes non vides et non commentaire rencontrées.
    pub total_lines: u32,
    /// Entrées retenues (domaines, IP ou empreintes SHA-256).
    pub imported: u32,
    /// Empreintes MD5/SHA-1 ignorées (le moteur n'indexe que du SHA-256).
    pub skipped_other_hash: u32,
    /// Lignes mal formées ou valeurs invalides.
    pub malformed: u32,
    /// Entrées doublons éliminées.
    pub duplicates: u32,
}

impl fmt::Display for ListReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ligne(s) : {} retenues, {} md5/sha1, {} mal formées, {} doublons",
            self.total_lines,
            self.imported,
            self.skipped_other_hash,
            self.malformed,
            self.duplicates
        )
    }
}

/// Résultat d'une conversion de flux de menaces vers `ioc.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocConversion {
    /// Lignes `domain:...` / `ip:...` / `hash:...` prêtes pour `IocMatcher`.
    pub ioc: Vec<u8>,
    /// Bilan détaillé.
    pub report: ListReport,
}

/// Convertit un flux de menaces open source vers le format IOC d'Aegis.
///
/// Deux formats d'entrée sont reconnus automatiquement :
///
/// - CSV « MalwareBazaar » (en-tête contenant `sha256_hash`, `signature`, ...) :
///   chaque ligne devient `hash:<sha256>` ;
/// - liste simple, une valeur par ligne : préfixes `domain:`/`ip:`/`hash:` déjà
///   au bon format, URL (le domaine est extrait), IP nue, domaine nu,
///   empreinte nue (SHA-256 retenu, MD5/SHA-1 comptés puis ignorés).
///
/// Toute valeur invalide est comptée `malformed` et ignorée : le flux produit
/// est toujours accepté tel quel par `IocMatcher::load` (les domaines sont
/// normalisés en minuscules, le point final tronqué, les empreintes en
/// minuscules hexadécimales).
pub fn convert_threat_feed(bytes: &[u8]) -> Result<IocConversion, AegisError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("flux de {} octets, maximum {MAX_IMPORT_BYTES}", bytes.len()),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| AegisError::InvalidSignature {
        message: "flux de menaces non UTF-8".to_string(),
    })?;

    let mut report = ListReport::default();
    let mut entries: Vec<String> = Vec::new();
    // Nombre d'entrées valides soumises, doublons inclus.
    let mut submitted = 0u32;

    if is_malwarebazaar_csv(text) {
        let column =
            csv_header_column(text, "sha256_hash").ok_or_else(|| AegisError::InvalidSignature {
                message: "CSV sans colonne sha256_hash".to_string(),
            })?;
        let mut csv = CsvSplitter::new();
        for (index, raw) in text.lines().enumerate() {
            if index == 0 {
                continue; // en-tête
            }
            let line = raw.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            report.total_lines += 1;
            let fields = csv.split(line);
            match fields.get(column).map(|value| {
                // Certains flux utilisent une tabulation après le hash.
                value
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            }) {
                Some(value) => {
                    if value.len() == HASH_SHA256 && is_hex(&value) {
                        submitted += 1;
                        if push_ioc(&mut entries, format!("hash:{value}")) {
                            report.imported += 1;
                        }
                    } else if (value.len() == HASH_MD5 || value.len() == HASH_SHA1)
                        && is_hex(&value)
                    {
                        report.skipped_other_hash += 1;
                    } else {
                        report.malformed += 1;
                    }
                }
                None => report.malformed += 1,
            }
        }
    } else {
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            report.total_lines += 1;
            match classify_ioc_line(line) {
                Ok(Some(entry)) => {
                    submitted += 1;
                    if push_ioc(&mut entries, entry) {
                        report.imported += 1;
                    }
                }
                Ok(None) => report.skipped_other_hash += 1,
                Err(_) => report.malformed += 1,
            }
        }
    }

    entries.sort();
    entries.dedup();
    report.imported = entries.len() as u32;
    report.duplicates = submitted.saturating_sub(report.imported);

    let mut ioc = Vec::with_capacity(entries.len() * 48 + 32);
    writeln!(ioc, "# IOC importés — {} entrée(s)", entries.len()).map_err(AegisError::io)?;
    for entry in &entries {
        writeln!(ioc, "{entry}").map_err(AegisError::io)?;
    }
    if ioc.len() > MAX_FEED_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("flux IOC au-delà de {MAX_FEED_BYTES} octets"),
        });
    }
    Ok(IocConversion { ioc, report })
}

/// Reconnaît un CSV MalwareBazaar : première ligne = en-tête contenant
/// `sha256_hash` et au moins une autre colonne attendue.
fn is_malwarebazaar_csv(text: &str) -> bool {
    let header = text.lines().next().unwrap_or_default().to_ascii_lowercase();
    header.contains("sha256_hash")
        && (header.contains("signature") || header.contains("file_type") || header.contains("tag"))
}

/// Index (0-based) de la colonne `name` dans un en-tête CSV.
fn csv_header_column(text: &str, name: &str) -> Option<usize> {
    let header = text.lines().next().unwrap_or_default();
    let mut csv = CsvSplitter::new();
    csv.split(header)
        .iter()
        .position(|column| column.trim().eq_ignore_ascii_case(name))
}

/// Classifie une ligne de liste simple en entrée IOC prête pour le moteur.
///
/// `Ok(None)` : empreinte MD5/SHA-1 (ignorée, non convertissable).
/// `Err(())` : ligne mal formée ou valeur hors format.
fn classify_ioc_line(line: &str) -> Result<Option<String>, ()> {
    if let Some(value) = line.strip_prefix("domain:") {
        return match normalize_domain(value) {
            Some(domain) => Ok(Some(format!("domain:{domain}"))),
            None => Err(()),
        };
    }
    if let Some(value) = line.strip_prefix("ip:") {
        return match value.trim().parse::<IpAddr>() {
            Ok(ip) => Ok(Some(format!("ip:{ip}"))),
            Err(_) => Err(()),
        };
    }
    if let Some(value) = line.strip_prefix("hash:") {
        let hash = value.trim().to_ascii_lowercase();
        if hash.len() == HASH_SHA256 && is_hex(&hash) {
            return Ok(Some(format!("hash:{hash}")));
        }
        return Err(());
    }
    let bare = strip_url_scheme(line);
    let bare = bare
        .split(['/', ':', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(Some(format!(
            "ip:{}",
            bare.parse::<IpAddr>().map_err(|_| ())?
        )));
    }
    if bare.len() == HASH_SHA256 && is_hex(&bare) {
        return Ok(Some(format!("hash:{bare}")));
    }
    if (bare.len() == HASH_MD5 || bare.len() == HASH_SHA1) && is_hex(&bare) {
        return Ok(None);
    }
    match normalize_domain(&bare) {
        Some(domain) => Ok(Some(format!("domain:{domain}"))),
        None => Err(()),
    }
}

/// Retire le schéma et les identifiants d'une URL pour garder l'hôte.
fn strip_url_scheme(line: &str) -> &str {
    if let Some((_, rest)) = line.split_once("://") {
        // ignore user:password@
        let host_start = rest.split_once('@').map(|(_, after)| after).unwrap_or(rest);
        return host_start;
    }
    line
}

/// Normalise un domaine exactement comme `IocMatcher` : minuscules, point final
/// tronqué, étiquettes alphanumériques de 1 à 63 caractères, 253 au total.
fn normalize_domain(value: &str) -> Option<String> {
    let domain = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        Some(domain)
    } else {
        None
    }
}

/// Insère une entrée si absente ; renvoie `true` quand l'entrée est nouvelle.
fn push_ioc(entries: &mut Vec<String>, entry: String) -> bool {
    if entries.contains(&entry) {
        false
    } else {
        entries.push(entry);
        true
    }
}

/// Fusionne un fichier `ioc.txt` existant avec une conversion de flux.
///
/// Dédupliqué par `genre:valeur` normalisé ; la base locale prime.
pub fn merge_ioc(base: &[u8], conversion: &IocConversion) -> Result<Vec<u8>, AegisError> {
    let mut entries: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |line: &str| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return;
        }
        let normalized = match classify_ioc_line(line) {
            Ok(Some(entry)) => entry,
            _ => return, // la base locale est déjà validée par IocMatcher
        };
        if seen.insert(normalized) {
            entries.push(line.to_string());
        }
    };
    std::str::from_utf8(base)
        .map_err(|_| AegisError::InvalidSignature {
            message: "base IOC non UTF-8".to_string(),
        })?
        .lines()
        .for_each(&mut push);
    std::str::from_utf8(&conversion.ioc)
        .map_err(|_| AegisError::InvalidSignature {
            message: "conversion IOC non UTF-8".to_string(),
        })?
        .lines()
        .for_each(&mut push);
    entries.sort();
    let mut ioc =
        Vec::with_capacity(entries.iter().map(|entry| entry.len() + 1).sum::<usize>() + 64);
    writeln!(ioc, "# IOC fusionnés — {} entrée(s)", entries.len()).map_err(AegisError::io)?;
    for entry in &entries {
        writeln!(ioc, "{entry}").map_err(AegisError::io)?;
    }
    if ioc.len() > MAX_FEED_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("flux IOC fusionné au-delà de {MAX_FEED_BYTES} octets"),
        });
    }
    Ok(ioc)
}

/// Résultat d'une conversion de blocklist (fichier hosts ou domaines nus).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocklistConversion {
    /// Lignes de domaines prêtes pour la blocklist du proxy DNS.
    pub blocklist: Vec<u8>,
    /// Bilan détaillé.
    pub report: ListReport,
}

/// Convertit une blocklist open source (format hosts, listes de domaines nus,
/// URL) vers la blocklist d'Aegis (un domaine par ligne).
///
/// Les lignes `0.0.0.0 domaine` / `127.0.0.1 domaine` classiques des listes
/// type StevenBlack sont reconnues ; plusieurs domaines par ligne hosts sont
/// acceptés. Tout ce qui n'est pas un domaine valide est compté et ignoré.
pub fn convert_hosts_blocklist(bytes: &[u8]) -> Result<BlocklistConversion, AegisError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!(
                "blocklist de {} octets, maximum {MAX_IMPORT_BYTES}",
                bytes.len()
            ),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| AegisError::InvalidSignature {
        message: "blocklist non UTF-8".to_string(),
    })?;
    let mut report = ListReport::default();
    let mut domains: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        report.total_lines += 1;
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let hosts: &[&str] = if tokens
            .first()
            .map(|token| token.parse::<IpAddr>().is_ok())
            .unwrap_or(false)
        {
            &tokens[1..]
        } else {
            &tokens
        };
        if hosts.is_empty() {
            report.malformed += 1;
            continue;
        }
        let mut valid_hosts = 0u32;
        let mut new_hosts = 0u32;
        for host in hosts {
            match normalize_domain(host) {
                Some(domain) => {
                    valid_hosts += 1;
                    if !domains.contains(&domain) {
                        domains.push(domain);
                        report.imported += 1;
                        new_hosts += 1;
                    }
                }
                None => report.malformed += 1,
            }
        }
        // Une ligne ne compte comme doublon que si tous ses domaines étaient
        // déjà connus. Une ligne invalide est déjà comptée comme malformée.
        if valid_hosts > 0 && new_hosts == 0 {
            report.duplicates += 1;
        }
    }
    domains.sort();
    let mut blocklist =
        Vec::with_capacity(domains.iter().map(|domain| domain.len() + 1).sum::<usize>() + 64);
    writeln!(
        blocklist,
        "# Blocklist importée — {} domaine(s)",
        domains.len()
    )
    .map_err(AegisError::io)?;
    for domain in &domains {
        writeln!(blocklist, "{domain}").map_err(AegisError::io)?;
    }
    if blocklist.len() > MAX_FEED_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("blocklist au-delà de {MAX_FEED_BYTES} octets"),
        });
    }
    Ok(BlocklistConversion { blocklist, report })
}

/// Fusionne une blocklist existante avec une conversion de blocklist.
pub fn merge_blocklist(
    base: &[u8],
    conversion: &BlocklistConversion,
) -> Result<Vec<u8>, AegisError> {
    let mut domains: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |line: &str| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return;
        }
        if let Some(domain) = normalize_domain(line) {
            if seen.insert(domain) {
                domains.push(line.to_string());
            }
        }
    };
    std::str::from_utf8(base)
        .map_err(|_| AegisError::InvalidSignature {
            message: "blocklist de base non UTF-8".to_string(),
        })?
        .lines()
        .for_each(&mut push);
    std::str::from_utf8(&conversion.blocklist)
        .map_err(|_| AegisError::InvalidSignature {
            message: "conversion de blocklist non UTF-8".to_string(),
        })?
        .lines()
        .for_each(&mut push);
    domains.sort();
    let mut blocklist =
        Vec::with_capacity(domains.iter().map(|domain| domain.len() + 1).sum::<usize>() + 64);
    writeln!(
        blocklist,
        "# Blocklist fusionnée — {} domaine(s)",
        domains.len()
    )
    .map_err(AegisError::io)?;
    for domain in &domains {
        writeln!(blocklist, "{domain}").map_err(AegisError::io)?;
    }
    if blocklist.len() > MAX_FEED_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("blocklist fusionnée au-delà de {MAX_FEED_BYTES} octets"),
        });
    }
    Ok(blocklist)
}

/// Découpage CSV minimal : séparateur virgule, champs entre guillemets
/// doubles échappés par doublage (`""`), comme dans les exports MalwareBazaar.
#[derive(Debug, Default)]
struct CsvSplitter {
    /// Champ courant en cours d'accumulation.
    field: String,
}

impl CsvSplitter {
    fn new() -> Self {
        Self::default()
    }

    fn split(&mut self, line: &str) -> Vec<String> {
        self.field.clear();
        let mut fields = Vec::new();
        let mut in_quotes = false;
        let mut characters = line.chars().peekable();
        while let Some(character) = characters.next() {
            if in_quotes {
                if character == '"' {
                    if characters.peek() == Some(&'"') {
                        characters.next();
                        self.field.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    self.field.push(character);
                }
            } else if character == '"' && self.field.is_empty() {
                in_quotes = true;
            } else if character == ',' {
                fields.push(std::mem::take(&mut self.field));
            } else {
                self.field.push(character);
            }
        }
        fields.push(std::mem::take(&mut self.field));
        fields
    }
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
        let source =
            format!("# daily.hdb\n{MD5_A}:1234:Win.Trojan.Agent-123\n{SHA_A}:4096:Ransom.Locky\n");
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
        let source =
            format!("{SHA_A}:4096:Valide\npas:deux\n{SHA_A}:4096:\nzz{SHA_A}:4096:HashCourt\n");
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
        assert!(
            text.find(&format!("{SHA_A}|")).unwrap() < text.find(&format!("{SHA_B}|")).unwrap()
        );
    }

    #[test]
    fn classification_covers_main_families() {
        assert_eq!(
            classify("PUA.Win.Adware.X", None, None),
            ("medium".to_string(), "other".to_string())
        );
        assert_eq!(
            classify("Win.Worm.Netsky", None, None),
            ("high".to_string(), "virus".to_string())
        );
        assert_eq!(
            classify("Trojan.Stealer.Key", None, None),
            ("high".to_string(), "trojan".to_string())
        );
    }

    #[test]
    fn forced_severity_and_category_win() {
        let conversion = convert_hash_db(
            format!("{SHA_A}:1:N'importe Quoi\n").as_bytes(),
            Some("low"),
            Some("test"),
        )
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

    const IOC_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const IOC_MD5: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn converts_malwarebazaar_csv() {
        let csv = format!(
            "sha256_hash,signature,file_type,tag_text1\n\
             {IOC_SHA},Locky,exe,ransomware\n\
             {IOC_MD5},Ancien,exe,md5\n\
             court,Invalide,exe,\n"
        );
        let conversion = convert_threat_feed(csv.as_bytes()).unwrap();
        assert_eq!(conversion.report.imported, 1);
        assert_eq!(conversion.report.skipped_other_hash, 1);
        assert_eq!(conversion.report.malformed, 1);
        let text = String::from_utf8(conversion.ioc).unwrap();
        assert!(text.contains(&format!("hash:{IOC_SHA}")));
    }

    #[test]
    fn converts_plain_ioc_lists() {
        let source = format!(
            "domain:Beacon.Example.\n\
             ip:192.0.2.10\n\
             hash:{IOC_SHA}\n\
             {IOC_MD5}\n\
             http://evil.example.com/path?x=1\n\
             https://user:pass@c2.example.net:8443\n\
             pas un domaine du tout!\n"
        );
        let conversion = convert_threat_feed(source.as_bytes()).unwrap();
        assert_eq!(conversion.report.imported, 5);
        assert_eq!(conversion.report.skipped_other_hash, 1);
        assert_eq!(conversion.report.malformed, 1);
        let text = String::from_utf8(conversion.ioc).unwrap();
        assert!(text.contains("domain:beacon.example"));
        assert!(text.contains("ip:192.0.2.10"));
        assert!(text.contains("domain:evil.example.com"));
        assert!(text.contains("domain:c2.example.net"));
    }

    #[test]
    fn ioc_output_is_deterministic_and_deduped() {
        let source = "domain:alpha.example\nip:192.0.2.5\ndomain:alpha.example\n".to_string();
        let first = convert_threat_feed(source.as_bytes()).unwrap();
        let second = convert_threat_feed(source.as_bytes()).unwrap();
        assert_eq!(first.ioc, second.ioc);
        assert_eq!(first.report.imported, 2);
        assert_eq!(first.report.duplicates, 1);
    }

    #[test]
    fn merge_ioc_prefers_local_base() {
        let base = b"# IOC\ndomain:deja-la.example\n";
        let source = "domain:deja-la.example\nip:192.0.2.9\n".to_string();
        let conversion = convert_threat_feed(source.as_bytes()).unwrap();
        let merged = merge_ioc(base, &conversion).unwrap();
        let text = String::from_utf8(merged).unwrap();
        assert!(text.contains("domain:deja-la.example"));
        assert!(text.contains("ip:192.0.2.9"));
        let domain_lines = text.lines().filter(|l| l.starts_with("domain:")).count();
        assert_eq!(domain_lines, 1);
    }

    #[test]
    fn converts_hosts_blocklist() {
        let source = b"# StevenBlack-like\n\
            0.0.0.0 ads.tracker.test\n\
            127.0.0.1 malware.test evil.test\n\
            plain-domain.test\n\
            0.0.0.0 ads.tracker.test\n\
            invalide!!\n\
            0.0.0.0\n";
        let conversion = convert_hosts_blocklist(source).unwrap();
        assert_eq!(conversion.report.imported, 4);
        assert_eq!(conversion.report.duplicates, 1);
        assert_eq!(conversion.report.malformed, 2);
        let text = String::from_utf8(conversion.blocklist).unwrap();
        for domain in [
            "ads.tracker.test",
            "malware.test",
            "evil.test",
            "plain-domain.test",
        ] {
            assert!(text.contains(domain));
        }
    }

    #[test]
    fn merge_blocklist_dedupes() {
        let base = b"# Blocklist\nexistante.test\n";
        let source = b"0.0.0.0 existante.test\n0.0.0.0 nouvelle.test\n";
        let conversion = convert_hosts_blocklist(source).unwrap();
        let merged = merge_blocklist(base, &conversion).unwrap();
        let text = String::from_utf8(merged).unwrap();
        assert!(text.contains("existante.test"));
        assert!(text.contains("nouvelle.test"));
        let count = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .count();
        assert_eq!(count, 2);
    }

    #[test]
    fn csv_quoted_fields_with_commas_are_handled() {
        let csv = format!("sha256_hash,tag_text1\n{IOC_SHA},\"un, deux\"\n");
        let conversion = convert_threat_feed(csv.as_bytes()).unwrap();
        assert_eq!(conversion.report.imported, 1);
    }

    #[test]
    fn oversize_threat_feed_is_refused() {
        let big = vec![b'a'; MAX_IMPORT_BYTES + 1];
        assert!(convert_threat_feed(&big).is_err());
    }
}
