//! Moteur d'analyse Aegis : signatures SHA-256, heuristique statique,
//! analyse récursive parallèle et quarantaine chiffrée AES-256-GCM.
//!
//! Défensif uniquement. Aucun appel réseau, aucun télémétrie.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use chrono::Utc;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use uuid::Uuid;
use walkdir::WalkDir;

use aegis_common::{
    AegisError, Detection, QuarantineEntry, ScanOptions, ScanReport, Threat, ThreatCategory,
    ThreatSeverity, Verdict,
};

pub const ENGINE_VERSION: &str = "0.1.0";

/// La chaîne EICAR est un fichier de test inoffensif reconnu par tous les antivirus.
/// Elle est détectée par hash et par correspondance de contenu.
pub const EICAR_TEST_STRING: &[u8] =
    br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Une signature : hash SHA-256, nom, gravité, catégorie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub sha256: String,
    pub name: String,
    pub severity: ThreatSeverity,
    pub category: ThreatCategory,
}

/// Base de signatures chargée depuis un fichier texte.
///
/// Format : `sha256|nom|gravite|categorie` — une entrée par ligne.
/// Les lignes vides et celles commençant par `#` sont ignorées.
#[derive(Debug, Clone)]
pub struct SignatureDb {
    signatures: HashMap<String, Signature>,
    version: String,
}

impl SignatureDb {
    /// Charge la base. Un fichier absent donne une base vide (mode dégradé assumé).
    pub fn load(path: &Path) -> Result<Self, AegisError> {
        let mut signatures = HashMap::new();
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(AegisError::io(error)),
        };

        for (index, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() != 4 {
                return Err(AegisError::InvalidSignature {
                    message: format!("ligne {} : attendu 4 champs séparés par |", index + 1),
                });
            }
            let sha256 = parts[0].trim().to_ascii_lowercase();
            if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AegisError::InvalidSignature {
                    message: format!("ligne {} : hash SHA-256 invalide", index + 1),
                });
            }
            let severity =
                parse_severity(parts[2].trim()).ok_or_else(|| AegisError::InvalidSignature {
                    message: format!("ligne {} : gravité inconnue '{}'", index + 1, parts[2]),
                })?;
            let category = parse_category(parts[3].trim());
            signatures.insert(
                sha256.clone(),
                Signature {
                    sha256,
                    name: parts[1].trim().to_string(),
                    severity,
                    category,
                },
            );
        }

        let version = format!("local-{}", signatures.len());
        Ok(Self {
            signatures,
            version,
        })
    }

    pub fn get(&self, sha256: &str) -> Option<&Signature> {
        self.signatures.get(&sha256.to_ascii_lowercase())
    }

    pub fn len(&self) -> usize {
        self.signatures.len()
    }

    pub fn is_empty(&self) -> bool {
        self.signatures.is_empty()
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn all(&self) -> impl Iterator<Item = &Signature> {
        self.signatures.values()
    }
}

fn parse_severity(value: &str) -> Option<ThreatSeverity> {
    match value.to_ascii_lowercase().as_str() {
        "unknown" => Some(ThreatSeverity::Unknown),
        "info" => Some(ThreatSeverity::Info),
        "low" | "faible" => Some(ThreatSeverity::Low),
        "medium" | "moyen" => Some(ThreatSeverity::Medium),
        "high" | "eleve" | "élevé" => Some(ThreatSeverity::High),
        "critical" | "critique" => Some(ThreatSeverity::Critical),
        _ => None,
    }
}

fn parse_category(value: &str) -> ThreatCategory {
    match value.to_ascii_lowercase().as_str() {
        "virus" => ThreatCategory::Virus,
        "trojan" => ThreatCategory::Trojan,
        "ransomware" => ThreatCategory::Ransomware,
        "spyware" => ThreatCategory::Spyware,
        "packed" => ThreatCategory::Packed,
        "test" => ThreatCategory::Test,
        other => ThreatCategory::Other(other.to_string()),
    }
}

fn ensure_quarantine_key(path: &Path) -> Result<(), AegisError> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(AegisError::io)?;
        }
        return Ok(());
    }

    let key: [u8; 32] = rand::random();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(&key).map_err(AegisError::io)?;
            file.sync_all().map_err(AegisError::io)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(AegisError::io(error)),
    }
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Entropie de Shannon, entre 0 et 8. Utilisée pour repérer les binaires packés.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for byte in bytes {
        counts[*byte as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Résultat d'une évaluation heuristique.
#[derive(Debug, Clone, PartialEq)]
struct HeuristicHit {
    name: &'static str,
    rule_id: &'static str,
    severity: ThreatSeverity,
    category: ThreatCategory,
    confidence: f32,
    description: String,
}

fn heuristic_scan(bytes: &[u8]) -> Vec<HeuristicHit> {
    let mut hits = Vec::new();

    if bytes
        .windows(EICAR_TEST_STRING.len())
        .any(|w| w == EICAR_TEST_STRING)
    {
        hits.push(HeuristicHit {
            name: "EICAR-Test-File",
            rule_id: "EICAR.STANDARD",
            severity: ThreatSeverity::Medium,
            category: ThreatCategory::Test,
            confidence: 1.0,
            description: "Fichier de test antivirus standard (inoffensif)".to_string(),
        });
    }

    let is_pe = bytes.starts_with(b"MZ")
        && bytes.get(0x3c).and_then(|offset| {
            let pe = *offset as usize;
            bytes.get(pe..pe + 4)
        }) == Some(b"PE\0\0");

    if is_pe {
        let sample = if bytes.len() > 64 * 1024 {
            &bytes[..64 * 1024]
        } else {
            bytes
        };
        let value = entropy(sample);
        if value > 7.55 {
            hits.push(HeuristicHit {
                name: "Packed-PE-High-Entropy",
                rule_id: "HEUR.PE.ENTROPY",
                severity: ThreatSeverity::Low,
                category: ThreatCategory::Packed,
                confidence: 0.75,
                description: format!(
                    "Section PE à entropie élevée ({:.2}/8), packing probable",
                    value
                ),
            });
        }
        for marker in [
            b"IsDebuggerPresent".as_slice(),
            b"WriteProcessMemory".as_slice(),
            b"VirtualAllocEx".as_slice(),
        ] {
            if bytes.windows(marker.len()).any(|w| w == marker) {
                hits.push(HeuristicHit {
                    name: "PE-Inject-API",
                    rule_id: "HEUR.PE.INJECT",
                    severity: ThreatSeverity::Medium,
                    category: ThreatCategory::SuspiciousBehavior,
                    confidence: 0.8,
                    description: format!(
                        "Import/chaîne d'API d'injection : {}",
                        String::from_utf8_lossy(marker)
                    ),
                });
                break;
            }
        }
    }

    let lower: Vec<u8> = bytes
        .iter()
        .take(1 << 20)
        .map(|b| b.to_ascii_lowercase())
        .collect();
    for pattern in [
        b"powershell -enc".as_slice(),
        b"frombase64string".as_slice(),
        b"vssadmin delete shadows".as_slice(),
    ] {
        if lower.windows(pattern.len()).any(|w| w == pattern) {
            hits.push(HeuristicHit {
                name: "Suspicious-Command",
                rule_id: "HEUR.CMD.OBFUSC",
                severity: ThreatSeverity::High,
                category: ThreatCategory::SuspiciousBehavior,
                confidence: 0.85,
                description: format!(
                    "Commande suspecte détectée : {}",
                    String::from_utf8_lossy(pattern)
                ),
            });
            break;
        }
    }

    hits
}

/// Moteur principal. `Send + Sync` : utilisable depuis several threads.
pub struct Engine {
    signatures: SignatureDb,
    quarantine_dir: PathBuf,
    key_path: PathBuf,
    index_path: PathBuf,
    index: Mutex<Vec<QuarantineEntry>>,
    files_scanned: AtomicU64,
    /// Moteur YARA local, verrouillé car un Scanner ne peut analyser qu'un buffer à la fois.
    yara: Mutex<aegis_yara::YaraEngine>,
}

impl Engine {
    /// Initialise le moteur et crée les répertoires nécessaires.
    pub fn new(data_dir: &Path) -> Result<Self, AegisError> {
        fs::create_dir_all(data_dir).map_err(AegisError::io)?;
        let quarantine_dir = data_dir.join("quarantine");
        fs::create_dir_all(&quarantine_dir).map_err(AegisError::io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&quarantine_dir, fs::Permissions::from_mode(0o700))
                .map_err(AegisError::io)?;
        }

        let key_path = data_dir.join("quarantine.key");
        ensure_quarantine_key(&key_path)?;
        let index_path = data_dir.join("quarantine.json");
        let index = if index_path.exists() {
            let content = fs::read_to_string(&index_path).map_err(AegisError::io)?;
            serde_json::from_str(&content).map_err(|error| {
                AegisError::internal(format!("index de quarantaine invalide : {}", error))
            })?
        } else {
            Vec::new()
        };

        let signatures = SignatureDb::load(&data_dir.join("signatures.txt"))?;
        let yara = aegis_yara::YaraEngine::load_dir(&data_dir.join("rules"))?;
        Ok(Self {
            signatures,
            quarantine_dir,
            key_path,
            index_path,
            index: Mutex::new(index),
            files_scanned: AtomicU64::new(0),
            yara: Mutex::new(yara),
        })
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Nombre de fichiers de règles YARA chargés.
    pub fn yara_rule_files(&self) -> usize {
        self.yara
            .lock()
            .map(|engine| engine.rule_files())
            .unwrap_or(0)
    }

    pub fn signature_version(&self) -> &str {
        self.signatures.version()
    }

    pub fn files_scanned(&self) -> u64 {
        self.files_scanned.load(Ordering::Relaxed)
    }

    pub fn reload_signatures(&mut self, data_dir: &Path) -> Result<usize, AegisError> {
        self.signatures = SignatureDb::load(&data_dir.join("signatures.txt"))?;
        Ok(self.signatures.len())
    }

    /// Analyse un buffer en mémoire.
    pub fn scan_bytes(
        &self,
        name: &Path,
        bytes: &[u8],
        options: &ScanOptions,
    ) -> Result<Detection, AegisError> {
        let started = Instant::now();
        let hash = sha256_bytes(bytes);
        let mut threats = Vec::new();

        if options.enable_signatures {
            if let Some(signature) = self.signatures.get(&hash) {
                threats.push(Threat {
                    id: Uuid::new_v4().to_string(),
                    name: signature.name.clone(),
                    category: signature.category.clone(),
                    severity: signature.severity,
                    rule_id: format!("SIG.{}", &signature.sha256[..8]),
                    confidence: 1.0,
                    description: "Correspondance exacte avec une signature connue".to_string(),
                });
            }
        }

        if options.enable_heuristics {
            for hit in heuristic_scan(bytes) {
                threats.push(Threat {
                    id: Uuid::new_v4().to_string(),
                    name: hit.name.to_string(),
                    category: hit.category,
                    severity: hit.severity,
                    rule_id: hit.rule_id.to_string(),
                    confidence: hit.confidence,
                    description: hit.description,
                });
            }
        }

        // Règles YARA locales : complètent les signatures par hash et l'heuristique.
        if options.enable_signatures {
            if let Ok(yara) = self.yara.lock() {
                if let Ok(matches) = yara.scan(bytes) {
                    for identifier in matches {
                        threats.push(Threat {
                            id: Uuid::new_v4().to_string(),
                            name: identifier.clone(),
                            category: ThreatCategory::SuspiciousBehavior,
                            severity: ThreatSeverity::High,
                            rule_id: format!("YARA.{}", identifier),
                            confidence: 0.9,
                            description: format!("Règle YARA locale : {}", identifier),
                        });
                    }
                }
            }
        }

        threats.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
        threats.dedup_by(|left, right| left.rule_id == right.rule_id);
        let verdict = if threats.is_empty() {
            Verdict::Clean
        } else if threats.iter().any(|t| t.severity >= ThreatSeverity::High)
            || threats.iter().any(|t| t.confidence >= 0.99)
        {
            Verdict::Malicious
        } else {
            Verdict::Suspicious
        };

        self.files_scanned.fetch_add(1, Ordering::Relaxed);
        Ok(Detection {
            id: Uuid::new_v4().to_string(),
            path: name.to_path_buf(),
            verdict,
            threats,
            sha256: Some(hash),
            size_bytes: bytes.len() as u64,
            scanned_at: Utc::now(),
            duration_ms: started.elapsed().as_millis() as u64,
            engine_version: ENGINE_VERSION.to_string(),
        })
    }

    /// Analyse un fichier, avec limite de taille.
    pub fn scan_file(&self, path: &Path, options: &ScanOptions) -> Result<Detection, AegisError> {
        let metadata = fs::metadata(path).map_err(AegisError::io)?;
        if !metadata.is_file() {
            return Err(AegisError::Config {
                message: "la cible n'est pas un fichier".to_string(),
            });
        }
        if metadata.len() > options.max_file_size_bytes {
            return Ok(Detection {
                id: Uuid::new_v4().to_string(),
                path: path.to_path_buf(),
                verdict: Verdict::Skipped {
                    reason: format!("fichier trop volumineux ({} octets)", metadata.len()),
                },
                threats: Vec::new(),
                sha256: None,
                size_bytes: metadata.len(),
                scanned_at: Utc::now(),
                duration_ms: 0,
                engine_version: ENGINE_VERSION.to_string(),
            });
        }
        let file = fs::File::open(path).map_err(AegisError::io)?;
        let mut bytes = Vec::new();
        file.take(options.max_file_size_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(AegisError::io)?;
        if bytes.len() as u64 > options.max_file_size_bytes {
            return Ok(Detection {
                id: Uuid::new_v4().to_string(),
                path: path.to_path_buf(),
                verdict: Verdict::Skipped {
                    reason: format!("fichier trop volumineux ({} octets)", metadata.len()),
                },
                threats: Vec::new(),
                sha256: None,
                size_bytes: metadata.len(),
                scanned_at: Utc::now(),
                duration_ms: 0,
                engine_version: ENGINE_VERSION.to_string(),
            });
        }
        self.scan_bytes(path, &bytes, options)
    }

    fn is_excluded(&self, path: &Path, options: &ScanOptions) -> bool {
        options
            .exclusions
            .iter()
            .any(|excluded| path.starts_with(excluded))
    }

    /// Analyse récursive d'un chemin (fichier ou dossier), en parallèle avec Rayon.
    pub fn scan_path(
        &self,
        target: &Path,
        options: &ScanOptions,
    ) -> Result<ScanReport, AegisError> {
        let started_at = Utc::now();
        let metadata = fs::metadata(target).map_err(AegisError::io)?;

        let mut files = Vec::new();
        let mut traversal_errors = Vec::new();
        if metadata.is_file() {
            if !self.is_excluded(target, options) {
                files.push(target.to_path_buf());
            }
        } else {
            let depth = if options.recursive {
                options.max_depth
            } else {
                1
            };
            for entry in WalkDir::new(target).follow_links(false).max_depth(depth) {
                match entry {
                    Ok(entry) if entry.file_type().is_file() => {
                        let path = entry.into_path();
                        if !self.is_excluded(&path, options) {
                            files.push(path);
                        }
                    }
                    Ok(_) => {}
                    Err(error) => traversal_errors.push(error.to_string()),
                }
            }
        }
        files.sort();

        let errors: Mutex<Vec<String>> = Mutex::new(traversal_errors);
        let bytes_total = AtomicU64::new(0);
        let scanned = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);

        let detections: Vec<Detection> = files
            .par_iter()
            .filter_map(|path| match self.scan_file(path, options) {
                Ok(detection) => {
                    if matches!(detection.verdict, Verdict::Skipped { .. }) {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        None
                    } else {
                        scanned.fetch_add(1, Ordering::Relaxed);
                        bytes_total.fetch_add(detection.size_bytes, Ordering::Relaxed);
                        if detection.verdict == Verdict::Clean {
                            None
                        } else {
                            Some(detection)
                        }
                    }
                }
                Err(error) => {
                    if let Ok(mut list) = errors.lock() {
                        list.push(format!("{} : {}", path.display(), error));
                    }
                    None
                }
            })
            .collect();

        let threats_found = detections
            .iter()
            .map(|detection| detection.threats.len() as u64)
            .sum();

        Ok(ScanReport {
            id: Uuid::new_v4().to_string(),
            started_at,
            finished_at: Utc::now(),
            target: target.to_path_buf(),
            files_scanned: scanned.load(Ordering::Relaxed),
            bytes_scanned: bytes_total.load(Ordering::Relaxed),
            threats_found,
            detections,
            errors: errors
                .into_inner()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            skipped: skipped.load(Ordering::Relaxed),
        })
    }

    fn key(&self) -> Result<Key<Aes256Gcm>, AegisError> {
        let bytes = fs::read(&self.key_path).map_err(AegisError::io)?;
        if bytes.len() != 32 {
            return Err(AegisError::Crypto {
                message: "clé de quarantaine corrompue".to_string(),
            });
        }
        let mut key = Key::<Aes256Gcm>::default();
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    /// Chiffre et déplace un fichier en quarantaine. Le fichier d'origine est supprimé.
    pub fn quarantine(&self, detection: &Detection) -> Result<QuarantineEntry, AegisError> {
        let bytes = fs::read(&detection.path).map_err(AegisError::io)?;
        let hash = sha256_bytes(&bytes);
        // Le fichier peut avoir changé entre l'analyse et la mise en quarantaine.
        // Ne jamais supprimer un fichier dont le contenu n'est plus celui qui a
        // déclenché le verdict.
        let expected = detection
            .sha256
            .as_deref()
            .ok_or_else(|| AegisError::config("empreinte du fichier manquante"))?;
        if !expected.eq_ignore_ascii_case(&hash) {
            return Err(AegisError::config(
                "le fichier a changé depuis l'analyse ; quarantaine annulée",
            ));
        }
        let cipher = Aes256Gcm::new(&self.key()?);
        let nonce_bytes: [u8; 12] = rand::random();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext =
            cipher
                .encrypt(nonce, bytes.as_slice())
                .map_err(|_| AegisError::Crypto {
                    message: "chiffrement impossible".to_string(),
                })?;

        let id = Uuid::new_v4().to_string();
        let stored_name = format!("{}.enc", id);
        let mut payload = Vec::with_capacity(12 + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        fs::write(self.quarantine_dir.join(&stored_name), payload).map_err(AegisError::io)?;

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: detection.path.clone(),
            stored_name: stored_name.clone(),
            sha256: hash,
            size_bytes: bytes.len() as u64,
            quarantined_at: Utc::now(),
            threat_name: detection
                .threats
                .first()
                .map(|threat| threat.name.clone())
                .unwrap_or_else(|| "détection".to_string()),
        };
        if let Err(error) = self.save_index(&entry) {
            let _ = fs::remove_file(self.quarantine_dir.join(&stored_name));
            return Err(error);
        }
        fs::remove_file(&detection.path).map_err(|error| AegisError::Io {
            message: format!(
                "copie chiffrée créée mais suppression de l'original impossible : {}",
                error
            ),
        })?;
        Ok(entry)
    }

    fn save_index(&self, entry: &QuarantineEntry) -> Result<(), AegisError> {
        let mut index = self
            .index
            .lock()
            .map_err(|_| AegisError::internal("verrou index"))?;
        let mut next = index.clone();
        next.push(entry.clone());
        self.write_index(&next)?;
        *index = next;
        Ok(())
    }

    fn write_index(&self, entries: &[QuarantineEntry]) -> Result<(), AegisError> {
        let parent = self.index_path.parent().unwrap_or_else(|| Path::new("."));
        let mut temporary = NamedTempFile::new_in(parent).map_err(AegisError::io)?;
        serde_json::to_writer_pretty(&mut temporary, entries)
            .map_err(|error| AegisError::internal(error.to_string()))?;
        temporary.flush().map_err(AegisError::io)?;
        temporary.as_file().sync_all().map_err(AegisError::io)?;
        temporary
            .persist(&self.index_path)
            .map_err(|error| AegisError::io(error.error))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.index_path, fs::Permissions::from_mode(0o600))
                .map_err(AegisError::io)?;
        }
        Ok(())
    }

    fn stored_path(&self, entry: &QuarantineEntry) -> Result<PathBuf, AegisError> {
        let name = Path::new(&entry.stored_name);
        if name.file_name() != Some(name.as_os_str()) {
            return Err(AegisError::config(
                "nom de stockage de quarantaine invalide",
            ));
        }
        Ok(self.quarantine_dir.join(name))
    }

    pub fn quarantine_list(&self) -> Vec<QuarantineEntry> {
        self.index
            .lock()
            .map(|index| index.clone())
            .unwrap_or_default()
    }

    /// Déchiffre et restaure une entrée. Vérifie l'intégrité SHA-256.
    pub fn restore(&self, id: &str, destination: &Path) -> Result<PathBuf, AegisError> {
        if destination.as_os_str().is_empty() {
            return Err(AegisError::config("destination de restauration manquante"));
        }
        let index = self
            .index
            .lock()
            .map_err(|_| AegisError::internal("verrou index"))?;
        let entry = index
            .iter()
            .find(|entry| entry.id == id)
            .cloned()
            .ok_or_else(|| AegisError::NotFound {
                path: id.to_string(),
            })?;
        drop(index);

        let payload = fs::read(self.stored_path(&entry)?).map_err(AegisError::io)?;
        if payload.len() < 12 {
            return Err(AegisError::Crypto {
                message: "données de quarantaine tronquées".to_string(),
            });
        }
        let (nonce_bytes, ciphertext) = payload.split_at(12);
        let cipher = Aes256Gcm::new(&self.key()?);
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| AegisError::Crypto {
                message: "déchiffrement impossible".to_string(),
            })?;
        if sha256_bytes(&plaintext) != entry.sha256 {
            return Err(AegisError::Crypto {
                message: "intégrité SHA-256 invalide".to_string(),
            });
        }

        let target = if destination.is_dir() {
            destination.join(entry.original_path.file_name().unwrap_or_default())
        } else {
            destination.to_path_buf()
        };
        if target.exists() {
            return Err(AegisError::config(format!(
                "la destination existe déjà : {}",
                target.display()
            )));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(AegisError::io)?;
        }
        let mut restored = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(AegisError::io)?;
        if let Err(error) = restored
            .write_all(&plaintext)
            .and_then(|_| restored.sync_all())
        {
            drop(restored);
            let _ = fs::remove_file(&target);
            return Err(AegisError::io(error));
        }
        drop(restored);

        let mut index = self
            .index
            .lock()
            .map_err(|_| AegisError::internal("verrou index"))?;
        let mut next = index.clone();
        next.retain(|item| item.id != id);
        if let Err(error) = self.write_index(&next) {
            drop(index);
            let _ = fs::remove_file(&target);
            return Err(error);
        }
        *index = next;
        drop(index);
        fs::remove_file(self.stored_path(&entry)?).map_err(AegisError::io)?;
        Ok(target)
    }

    pub fn quarantine_delete(&self, id: &str) -> Result<(), AegisError> {
        let mut index = self
            .index
            .lock()
            .map_err(|_| AegisError::internal("verrou index"))?;
        let entry = index
            .iter()
            .find(|entry| entry.id == id)
            .cloned()
            .ok_or_else(|| AegisError::NotFound {
                path: id.to_string(),
            })?;
        let mut next = index.clone();
        next.retain(|item| item.id != id);
        self.write_index(&next)?;
        *index = next;
        drop(index);
        fs::remove_file(self.stored_path(&entry)?).map_err(AegisError::io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> ScanOptions {
        ScanOptions {
            recursive: false,
            ..ScanOptions::default()
        }
    }

    fn test_engine() -> (Engine, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("tempdir");
        let engine = Engine::new(directory.path()).expect("engine");
        (engine, directory)
    }

    #[test]
    fn detects_eicar_by_content() {
        let (engine, _directory) = test_engine();
        let detection = engine
            .scan_bytes(Path::new("eicar.txt"), EICAR_TEST_STRING, &options())
            .expect("scan");
        assert_eq!(detection.verdict, Verdict::Malicious);
        assert!(detection
            .threats
            .iter()
            .any(|threat| threat.rule_id == "EICAR.STANDARD"));
    }

    #[test]
    fn clean_text_is_clean() {
        let (engine, _directory) = test_engine();
        let detection = engine
            .scan_bytes(
                Path::new("clean.txt"),
                b"Bonjour, ceci est un texte anodin.",
                &options(),
            )
            .expect("scan");
        assert_eq!(detection.verdict, Verdict::Clean);
    }

    #[test]
    fn entropy_extremes() {
        assert_eq!(entropy(b""), 0.0);
        assert_eq!(entropy(&vec![0u8; 256]), 0.0);
        assert!(entropy(&(0..=255u8).collect::<Vec<_>>()) > 7.9);
    }

    #[test]
    fn nonrecursive_scan_only_reads_direct_files() {
        let (engine, directory) = test_engine();
        let scan_dir = directory.path().join("scan");
        fs::create_dir(&scan_dir).expect("mkdir");
        fs::write(scan_dir.join("clean.txt"), b"clean").expect("write");
        fs::create_dir(scan_dir.join("nested")).expect("mkdir");
        fs::write(
            scan_dir.join("nested/suspect.txt"),
            b"vssadmin delete shadows",
        )
        .expect("write");

        let report = engine
            .scan_path(
                &scan_dir,
                &ScanOptions {
                    recursive: false,
                    ..ScanOptions::default()
                },
            )
            .expect("scan");
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.threats_found, 0);
        assert!(report.errors.is_empty());
    }

    #[test]
    fn scan_counters_exclude_skipped_files() {
        let (engine, directory) = test_engine();
        let scan_dir = directory.path().join("scan");
        fs::create_dir(&scan_dir).expect("mkdir");
        fs::write(scan_dir.join("small.txt"), b"abc").expect("write");
        fs::write(scan_dir.join("large.txt"), b"abcde").expect("write");
        let options = ScanOptions {
            max_file_size_bytes: 4,
            ..ScanOptions::default()
        };

        let report = engine.scan_path(&scan_dir, &options).expect("scan");
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.bytes_scanned, 3);
        assert_eq!(report.skipped, 1);
    }

    #[test]
    fn quarantine_round_trip() {
        let (engine, directory) = test_engine();
        let path = directory.path().join("sample.txt");
        fs::write(&path, "contenu de test").expect("write");
        let detection = engine.scan_file(&path, &options()).expect("scan");
        let entry = engine.quarantine(&detection).expect("quarantine");
        assert!(!path.exists());

        let restored_dir = directory.path().join("restored");
        fs::create_dir(&restored_dir).expect("mkdir");
        let restored = engine.restore(&entry.id, &restored_dir).expect("restore");
        assert_eq!(
            fs::read_to_string(restored).expect("read"),
            "contenu de test"
        );
        assert!(engine.quarantine_list().is_empty());
    }

    #[test]
    fn restore_refuses_to_overwrite() {
        let (engine, directory) = test_engine();
        let path = directory.path().join("sample.txt");
        fs::write(&path, b"quarantined").expect("write");
        let detection = engine.scan_file(&path, &options()).expect("scan");
        let entry = engine.quarantine(&detection).expect("quarantine");
        let destination = directory.path().join("existing.txt");
        fs::write(&destination, b"keep").expect("write");

        assert!(engine.restore(&entry.id, &destination).is_err());
        assert_eq!(fs::read(destination).expect("read"), b"keep");
        assert_eq!(engine.quarantine_list().len(), 1);
    }

    #[test]
    fn changed_file_is_not_quarantined() {
        let (engine, directory) = test_engine();
        let path = directory.path().join("sample.txt");
        fs::write(&path, b"original").expect("write");
        let detection = engine.scan_file(&path, &options()).expect("scan");
        fs::write(&path, b"changed").expect("write");

        assert!(engine.quarantine(&detection).is_err());
        assert_eq!(fs::read(path).expect("read"), b"changed");
        assert!(engine.quarantine_list().is_empty());
    }

    #[test]
    fn corrupt_quarantine_index_is_rejected() {
        let directory = tempfile::tempdir().expect("tempdir");
        fs::write(directory.path().join("quarantine.json"), b"not json").expect("write");
        assert!(Engine::new(directory.path()).is_err());
    }

    #[test]
    fn quarantine_delete_updates_index() {
        let (engine, directory) = test_engine();
        let path = directory.path().join("sample.txt");
        fs::write(&path, b"sample").expect("write");
        let detection = engine.scan_file(&path, &options()).expect("scan");
        let entry = engine.quarantine(&detection).expect("quarantine");
        engine.quarantine_delete(&entry.id).expect("delete");
        assert!(engine.quarantine_list().is_empty());
    }
}
