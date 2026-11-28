//! Application atomique d'un flux signé, avec retour arrière.

use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use aegis_common::contract::AegisError as ContractError;
use aegis_common::contract::{SignatureInfo, SignatureUpdater};
use aegis_common::AegisError;

use crate::manifest::{
    validate_feed, verify_manifest, Manifest, Version, FEED_FILE, MANIFEST_FILE, MANIFEST_SIG_FILE,
    MAX_FEED_BYTES, MAX_MANIFEST_BYTES,
};

/// Source de fichiers d'un flux : répertoire local aujourd'hui, HTTP demain.
pub trait FeedSource: Send + Sync {
    /// Lit un fichier du flux en refusant tout dépassement de `max_bytes`.
    fn read(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, AegisError>;
}

/// Source adossée à un répertoire local (flux monté ou cache de téléchargement).
#[derive(Debug, Clone)]
pub struct DirSource {
    root: PathBuf,
}

impl DirSource {
    /// Crée une source sur `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Répertoire lu par la source.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl FeedSource for DirSource {
    fn read(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, AegisError> {
        let relative = Path::new(name);
        let safe = !relative.is_absolute()
            && relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)));
        if !safe {
            return Err(AegisError::config(format!(
                "nom de fichier de flux invalide : {name}"
            )));
        }
        let path = self.root.join(relative);
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(AegisError::NotFound {
                    path: path.display().to_string(),
                })
            }
            Err(error) => return Err(AegisError::io(error)),
        };
        if metadata.len() > max_bytes as u64 {
            return Err(AegisError::LimitExceeded {
                message: format!("{name} : {} octets, maximum {max_bytes}", metadata.len()),
            });
        }
        fs::read(&path).map_err(AegisError::io)
    }
}

/// Point d'entrée signé d'un flux de signatures.
#[derive(Clone)]
pub struct UpdateChannel {
    source: Arc<dyn FeedSource>,
    public_key_hex: String,
    key_id: String,
}

impl fmt::Debug for UpdateChannel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpdateChannel")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl UpdateChannel {
    /// Canal adossé à un répertoire local.
    pub fn local(
        root: impl Into<PathBuf>,
        public_key_hex: impl Into<String>,
    ) -> Result<Self, AegisError> {
        Self::from_source(Arc::new(DirSource::new(root)), public_key_hex, "local")
    }

    /// Canal générique, pour brancher une autre source (HTTP, miroir d'entreprise).
    pub fn from_source(
        source: Arc<dyn FeedSource>,
        public_key_hex: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Result<Self, AegisError> {
        let key = public_key_hex.into();
        let decoded = hex::decode(key.trim())
            .map_err(|_| AegisError::config("clé publique Ed25519 en hexadécimal attendue"))?;
        if decoded.len() != 32 {
            return Err(AegisError::config(format!(
                "clé publique de {} octets, 32 attendus",
                decoded.len()
            )));
        }
        Ok(Self {
            source,
            public_key_hex: key,
            key_id: key_id.into(),
        })
    }

    /// Identifiant lisible de la clé de confiance.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Lit et vérifie le manifeste courant.
    pub fn manifest(&self) -> Result<Manifest, AegisError> {
        let bytes = self.source.read(MANIFEST_FILE, MAX_MANIFEST_BYTES)?;
        let signature =
            String::from_utf8(self.source.read(MANIFEST_SIG_FILE, 4 * 1024)?).map_err(|_| {
                AegisError::InvalidSignature {
                    message: "signature de manifeste non UTF-8".to_string(),
                }
            })?;
        verify_manifest(&bytes, signature.trim(), &self.public_key_hex)
    }

    /// Lit la base de signatures du flux.
    pub fn feed(&self, manifest: &Manifest) -> Result<Vec<u8>, AegisError> {
        let bytes = self.source.read(FEED_FILE, MAX_FEED_BYTES)?;
        if bytes.len() as u64 != manifest.feed_bytes {
            return Err(AegisError::InvalidSignature {
                message: format!(
                    "flux de {} octets, {} annoncés par le manifeste",
                    bytes.len(),
                    manifest.feed_bytes
                ),
            });
        }
        Ok(bytes)
    }
}

/// Version appliquée sur le poste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedFeed {
    /// Version installée.
    pub version: String,
    /// Empreinte du fichier installé.
    pub sha256: String,
    /// Nombre de règles de cette version.
    pub rule_count: u32,
    /// Date d'installation.
    pub applied_at: DateTime<Utc>,
}

impl AppliedFeed {
    /// Métadonnées prêtes pour l'interface.
    pub fn info(&self) -> SignatureInfo {
        SignatureInfo {
            version: self.version.clone(),
            built_at: self.applied_at,
            rule_count: self.rule_count,
            sha256: self.sha256.clone(),
        }
    }
}

/// État persisté entre deux exécutions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateState {
    /// Version actuellement installée.
    #[serde(default)]
    pub current: Option<AppliedFeed>,
    /// Version précédente, disponible pour un retour arrière.
    #[serde(default)]
    pub previous: Option<AppliedFeed>,
}

/// Applique un flux signé à un répertoire de données Aegis.
pub struct FeedUpdater {
    data_dir: PathBuf,
    channel: UpdateChannel,
}

impl FeedUpdater {
    /// Prépare l'applicateur. Les répertoires de travail sont créés au besoin.
    pub fn new(data_dir: impl Into<PathBuf>, channel: UpdateChannel) -> Result<Self, AegisError> {
        let data_dir = data_dir.into();
        fs::create_dir_all(&data_dir).map_err(AegisError::io)?;
        let updater = Self { data_dir, channel };
        fs::create_dir_all(updater.backup_dir()).map_err(AegisError::io)?;
        fs::create_dir_all(updater.staging_dir()).map_err(AegisError::io)?;
        Ok(updater)
    }

    /// Canal de mise à jour utilisé.
    pub fn channel(&self) -> &UpdateChannel {
        &self.channel
    }

    /// Répertoire de données surveillé.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Version installée, lue depuis l'état persisté.
    pub fn applied(&self) -> Result<Option<AppliedFeed>, AegisError> {
        Ok(self.load_state()?.current)
    }

    /// Vérifie si le flux publié est plus récent que la version installée.
    pub fn check_available(&self) -> Result<Option<SignatureInfo>, AegisError> {
        let manifest = self.channel.manifest()?;
        let state = self.load_state()?;
        let installed = installed_version(&state);
        let candidate = Version::parse(&manifest.version)?;
        if candidate > installed {
            Ok(Some(manifest.signature_info()))
        } else {
            Ok(None)
        }
    }

    /// Applique la version publiée si elle est plus récente.
    pub fn apply_latest(&self) -> Result<SignatureInfo, AegisError> {
        let manifest = self.channel.manifest()?;
        let state = self.load_state()?;
        if Version::parse(&manifest.version)? <= installed_version(&state) {
            return Err(AegisError::config(format!(
                "aucune mise à jour disponible : version installée {}",
                state
                    .current
                    .as_ref()
                    .map(|applied| applied.version.as_str())
                    .unwrap_or("aucune")
            )));
        }
        let feed = self.channel.feed(&manifest)?;
        let applied = self.install(&manifest, &feed)?;
        Ok(applied.info())
    }

    /// Restaure la version précédente.
    pub fn rollback_last(&self) -> Result<SignatureInfo, AegisError> {
        let mut state = self.load_state()?;
        let previous = state.previous.clone().ok_or_else(|| {
            AegisError::config("aucune version précédente enregistrée : retour arrière impossible")
        })?;
        self.restore(&previous)?;
        state.current = Some(previous.clone());
        state.previous = None;
        self.save_state(&state)?;
        Ok(previous.info())
    }

    fn install(&self, manifest: &Manifest, feed: &[u8]) -> Result<AppliedFeed, AegisError> {
        let expected = manifest.feed_sha256.to_ascii_lowercase();
        let digest = hex::encode(Sha256::digest(feed));
        if digest != expected {
            return Err(AegisError::InvalidSignature {
                message: format!(
                    "empreinte du flux {digest} différente de celle du manifeste {expected}"
                ),
            });
        }
        if feed.len() as u64 != manifest.feed_bytes {
            return Err(AegisError::InvalidSignature {
                message: format!(
                    "flux de {} octets, {} annoncés",
                    feed.len(),
                    manifest.feed_bytes
                ),
            });
        }
        let rule_count = validate_feed(feed)?;
        if rule_count != manifest.rule_count {
            return Err(AegisError::InvalidSignature {
                message: format!(
                    "{rule_count} règles dans le flux, {} annoncées",
                    manifest.rule_count
                ),
            });
        }

        let mut state = self.load_state()?;
        let had_feed = self.feed_path().exists();
        if had_feed {
            let label = state
                .current
                .as_ref()
                .map(|applied| applied.version.clone())
                .unwrap_or_else(|| "legacy".to_string());
            let backup = self.backup_path(&label);
            if let Some(parent) = backup.parent() {
                fs::create_dir_all(parent).map_err(AegisError::io)?;
            }
            fs::copy(self.feed_path(), &backup).map_err(AegisError::io)?;
        }
        write_atomic(&self.feed_path(), feed)?;

        let applied = AppliedFeed {
            version: manifest.version.clone(),
            sha256: expected,
            rule_count,
            applied_at: Utc::now(),
        };
        state.previous = match state.current.take() {
            Some(previous) => Some(previous),
            None if had_feed => Some(AppliedFeed {
                version: "legacy".to_string(),
                sha256: String::new(),
                rule_count: 0,
                applied_at: Utc::now(),
            }),
            None => None,
        };
        state.current = Some(applied.clone());
        self.save_state(&state)?;
        Ok(applied)
    }

    fn restore(&self, applied: &AppliedFeed) -> Result<(), AegisError> {
        let backup = self.backup_path(&applied.version);
        if !backup.exists() {
            return Err(AegisError::NotFound {
                path: backup.display().to_string(),
            });
        }
        let bytes = fs::read(&backup).map_err(AegisError::io)?;
        write_atomic(&self.feed_path(), &bytes)
    }

    fn load_state(&self) -> Result<UpdateState, AegisError> {
        match fs::read(self.state_path()) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
                AegisError::internal(format!("état de mise à jour illisible : {error}"))
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(UpdateState::default())
            }
            Err(error) => Err(AegisError::io(error)),
        }
    }

    fn save_state(&self, state: &UpdateState) -> Result<(), AegisError> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|error| AegisError::internal(format!("état non sérialisable : {error}")))?;
        write_atomic(&self.state_path(), &bytes)
    }

    fn feed_path(&self) -> PathBuf {
        self.data_dir.join(FEED_FILE)
    }

    fn state_path(&self) -> PathBuf {
        self.data_dir.join("updates").join("state.json")
    }

    fn backup_dir(&self) -> PathBuf {
        self.data_dir.join("updates").join("backup")
    }

    fn staging_dir(&self) -> PathBuf {
        self.data_dir.join("updates").join("staging")
    }

    fn backup_path(&self, version: &str) -> PathBuf {
        self.backup_dir()
            .join(format!("signatures-{}.txt", safe_component(version)))
    }
}

/// Le contrat figé (`aegis_common::contract`) déclare sa propre `AegisError`,
/// distincte de l'erreur vive : la conversion est explicite et totale.
fn to_contract(error: AegisError) -> ContractError {
    match error {
        AegisError::Io { message } => ContractError::Io { message },
        AegisError::Config { message } => ContractError::Config { message },
        AegisError::NotFound { path } => ContractError::NotFound { path },
        AegisError::Cancelled => ContractError::Cancelled,
        AegisError::InvalidSignature { message } => ContractError::InvalidSignature { message },
        AegisError::Crypto { message } => ContractError::Crypto { message },
        AegisError::Network { message } => ContractError::Network { message },
        AegisError::Unsupported { message } => ContractError::Unsupported { message },
        AegisError::LimitExceeded { message } => ContractError::LimitExceeded { message },
        AegisError::Internal { message } => ContractError::Internal { message },
    }
}

#[async_trait]
impl SignatureUpdater for FeedUpdater {
    fn current(&self) -> Result<Option<SignatureInfo>, ContractError> {
        self.applied()
            .map(|applied| applied.map(|applied| applied.info()))
            .map_err(to_contract)
    }

    async fn check(&self) -> Result<Option<SignatureInfo>, ContractError> {
        self.check_available().map_err(to_contract)
    }

    async fn update(&self) -> Result<SignatureInfo, ContractError> {
        self.apply_latest().map_err(to_contract)
    }

    async fn rollback(&self) -> Result<SignatureInfo, ContractError> {
        self.rollback_last().map_err(to_contract)
    }
}

fn installed_version(state: &UpdateState) -> Version {
    state
        .current
        .as_ref()
        .and_then(|applied| Version::parse(&applied.version).ok())
        .unwrap_or_default()
}

fn safe_component(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric()
                || character == '.'
                || character == '-'
                || character == '_'
            {
                character
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "inconnue".to_string()
    } else {
        cleaned
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AegisError> {
    let parent = path
        .parent()
        .ok_or_else(|| AegisError::internal("chemin sans répertoire parent"))?;
    fs::create_dir_all(parent).map_err(AegisError::io)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("fichier")
        .to_string();
    let temporary = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut file = File::create(&temporary).map_err(AegisError::io)?;
        file.write_all(bytes).map_err(AegisError::io)?;
        file.sync_all().map_err(AegisError::io)?;
    }
    fs::rename(&temporary, path).map_err(AegisError::io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use tempfile::tempdir;

    const FEED_V1: &str = "# base\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|Test-Un|medium|test\n";
    const FEED_V2: &str = "# base\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|Test-Un|medium|test\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|Test-Deux|high|trojan\n";

    fn publish(root: &Path, key: &SigningKey, version: &str, feed: &str) -> Manifest {
        let manifest = Manifest {
            schema: crate::manifest::MANIFEST_SCHEMA,
            version: version.to_string(),
            published_at: Utc::now(),
            feed_sha256: crate::manifest::feed_sha256(feed.as_bytes()),
            feed_bytes: feed.len() as u64,
            rule_count: validate_feed(feed.as_bytes()).unwrap(),
            notes: None,
        };
        let json = serde_json::to_vec_pretty(&manifest).unwrap();
        std::fs::write(root.join(MANIFEST_FILE), &json).unwrap();
        std::fs::write(
            root.join(MANIFEST_SIG_FILE),
            hex::encode(key.sign(&json).to_bytes()),
        )
        .unwrap();
        std::fs::write(root.join(FEED_FILE), feed.as_bytes()).unwrap();
        manifest
    }

    #[test]
    fn update_then_rollback_restores_previous_feed() {
        let feed_dir = tempdir().unwrap();
        let data_dir = tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let public = hex::encode(key.verifying_key().to_bytes());

        publish(feed_dir.path(), &key, "0.2.0", FEED_V1);
        let channel = UpdateChannel::local(feed_dir.path(), public.clone()).unwrap();
        let updater = FeedUpdater::new(data_dir.path(), channel).unwrap();

        assert!(updater.check_available().unwrap().is_some());
        let first = updater.apply_latest().unwrap();
        assert_eq!(first.version, "0.2.0");
        assert_eq!(first.rule_count, 1);
        let installed = std::fs::read_to_string(data_dir.path().join(FEED_FILE)).unwrap();
        assert!(installed.contains("Test-Un"));
        assert!(updater.check_available().unwrap().is_none());

        publish(feed_dir.path(), &key, "0.2.1", FEED_V2);
        let channel = UpdateChannel::local(feed_dir.path(), public).unwrap();
        let updater = FeedUpdater::new(data_dir.path(), channel).unwrap();
        let second = updater.apply_latest().unwrap();
        assert_eq!(second.version, "0.2.1");
        assert_eq!(second.rule_count, 2);
        assert!(std::fs::read_to_string(data_dir.path().join(FEED_FILE))
            .unwrap()
            .contains("Test-Deux"));

        let back = updater.rollback_last().unwrap();
        assert_eq!(back.version, "0.2.0");
        let restored = std::fs::read_to_string(data_dir.path().join(FEED_FILE)).unwrap();
        assert!(restored.contains("Test-Un"));
        assert!(!restored.contains("Test-Deux"));
    }

    #[test]
    fn tampered_manifest_is_rejected() {
        let feed_dir = tempdir().unwrap();
        let data_dir = tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let public = hex::encode(key.verifying_key().to_bytes());
        publish(feed_dir.path(), &key, "1.0.0", FEED_V1);

        let path = feed_dir.path().join(MANIFEST_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(b' ');
        std::fs::write(&path, bytes).unwrap();

        let channel = UpdateChannel::local(feed_dir.path(), public).unwrap();
        assert!(channel.manifest().is_err());
        let updater = FeedUpdater::new(data_dir.path(), channel).unwrap();
        assert!(updater.apply_latest().is_err());
    }

    #[test]
    fn feed_source_refuses_path_traversal() {
        let feed_dir = tempdir().unwrap();
        let source = DirSource::new(feed_dir.path());
        assert!(source.read("../secret.txt", 1024).is_err());
        assert!(source.read("absent.json", 1024).is_err());
    }

    #[test]
    fn unchanged_version_is_not_reapplied() {
        let feed_dir = tempdir().unwrap();
        let data_dir = tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let public = hex::encode(key.verifying_key().to_bytes());
        publish(feed_dir.path(), &key, "0.3.0", FEED_V1);
        let channel = UpdateChannel::local(feed_dir.path(), public.clone()).unwrap();
        let updater = FeedUpdater::new(data_dir.path(), channel).unwrap();
        updater.apply_latest().unwrap();

        let channel = UpdateChannel::local(feed_dir.path(), public).unwrap();
        let updater = FeedUpdater::new(data_dir.path(), channel).unwrap();
        assert!(updater.apply_latest().is_err());
        // Première installation : il n'existe aucun antécédent à restaurer.
        assert!(updater.rollback_last().is_err());
    }
}
