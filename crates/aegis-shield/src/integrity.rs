//! Manifeste d'intégrité des fichiers critiques.
//!
//! # Le problème
//!
//! La base de signatures et les règles de détection sont la racine de confiance
//! du moteur. Un attaquant qui écrit dans `data/` peut remplacer une règle
//! par une règle inoffensive, ou retirer une règle qui le vise. Le moteur
//! continuera de fonctionner, et de faire semblant de protéger l'utilisateur.
//!
//! Un manifeste d'empreintes détecte ce changement : au démarrage, chaque
//! fichier critique est hashingé et comparé à l'empreinte de référence.
//!
//! # Ce que le manifeste prouve, et ce qu'il ne prouve pas
//!
//! Un manifeste stocké **à côté** des fichiers qu'il protège ne prouve rien :
//! quiconque peut écrire dans `data/` réécrit aussi le manifeste. Le
//! manifeste doit donc être **signé** par une clé dont le secret ne vit pas
//! dans `data/` — la clé privée de la chaîne de signatures, held par
//! l'éditeur (voir `crates/aegis-update`).
//!
//! C'est pourquoi ce module sépare les deux concerns :
//!
//! - [`IntegrityManifest`] : le contenu, son empreinte, son arbre — calculés
//!   localement ;
//! - le trait [`ManifestSigner`] : la signature, fournie par la chaîne de
//!   confiance existante.
//!
//! Sans clé, le manifeste reste utile : il détecte les corruptions
//! accidentelles et les modifications non coordonnées. Avec une clé signée, il
//! détecte en plus l'attaque ciblée. La documentation doit toujours dire
//! lequel des deux cas s'applique.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::hmac::sha256;

/// Taille maximale d'un fichier que le manifeste accepte de hacher.
///
/// Un fichier de règles légitime dépasse rarement le mégabyte. Au-delà, on
/// refuse : hacher un fichier géant est un vecteur de consommation mémoire
/// et de temps.
pub const MAX_HASHABLE_BYTES: u64 = 64 * 1024 * 1024;

/// Version du format de manifeste.
pub const MANIFEST_VERSION: u32 = 1;

/// Erreurs du manifeste d'intégrité.
#[derive(Debug, thiserror::Error)]
pub enum IntegrityError {
    #[error("entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("manifeste illisible : {0}")]
    Parse(String),
    #[error("fichier trop volumineux pour être empreinté : {path} ({size} octets)")]
    TooLarge { path: String, size: u64 },
    #[error("chemin non relatif : {0}")]
    NotRelative(String),
    #[error("signature invalide : {0}")]
    Signature(String),
}

/// Empreinte d'un fichier surveillé.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDigest {
    /// Chemin du fichier, relatif à la racine surveillée, séparateurs `/`.
    pub path: String,
    /// Empreinte SHA-256, hexadécimale minuscule.
    pub sha256: String,
    /// Taille du fichier en octets.
    pub size: u64,
}

/// Manifeste d'intégrité : l'ensemble des empreintes de référence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrityManifest {
    /// Version du format.
    pub version: u32,
    /// Horodatage de génération.
    pub generated_at: String,
    /// Racine surveillée, décrite pour l'affichage.
    pub root: String,
    /// Empreintes, triées par chemin.
    pub files: Vec<FileDigest>,
    /// Signature détachée, hexadécimale, optionnelle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl IntegrityManifest {
    /// Empreinte racine de ce manifeste.
    ///
    /// C'est le SHA-256 de la concaténation triée des lignes
    /// `chemin\0sha256\0taille\n`. Deux manifests décrivant les mêmes fichiers
    /// dans des ordres différents ont donc la même empreinte racine.
    pub fn root_hash(&self) -> String {
        let mut canonical = String::new();
        for file in &self.files {
            canonical.push_str(&file.path);
            canonical.push('\0');
            canonical.push_str(&file.sha256);
            canonical.push('\0');
            canonical.push_str(&file.size.to_string());
            canonical.push('\n');
        }
        hex::encode(sha256(canonical.as_bytes()))
    }

    /// Retourne l'empreinte d'un chemin donné.
    pub fn digest_of(&self, relative: &str) -> Option<&FileDigest> {
        self.files.iter().find(|file| file.path == relative)
    }
}

/// Résultat d'une vérification d'intégrité.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    /// Vrai si aucun écart n'a été détecté.
    pub intact: bool,
    /// Fichiers dont l'empreinte diffère de la référence.
    pub modified: Vec<String>,
    /// Fichiers de référence absents du disque.
    pub missing: Vec<String>,
    /// Fichiers présents sur le disque mais absents du manifeste.
    pub unexpected: Vec<String>,
    /// Racine du manifeste vérifié.
    pub manifest_root: String,
    /// Racine recalculée depuis le disque.
    pub computed_root: String,
}

impl IntegrityReport {
    /// Liste tous les écarts, dans un format lisible par un humain.
    pub fn anomalies(&self) -> Vec<String> {
        let mut anomalies = Vec::new();
        for path in &self.modified {
            anomalies.push(format!("modifié : {path}"));
        }
        for path in &self.missing {
            anomalies.push(format!("manquant : {path}"));
        }
        for path in &self.unexpected {
            anomalies.push(format!("inattendu : {path}"));
        }
        anomalies
    }
}

/// Trait de signature d'un manifeste.
///
/// Implémenté par `aegis-update` côté chaîne de confiance : la clé privée
/// reste chez l'éditeur, le binaire de l'utilisateur ne connaît que la clé
/// publique.
pub trait ManifestSigner {
    /// Signe le contenu d'un manifeste et retourne la signature hexadécimale.
    fn sign_manifest(&self, manifest: &IntegrityManifest) -> Result<String, IntegrityError>;

    /// Vérifie la signature d'un manifeste.
    fn verify_manifest(
        &self,
        manifest: &IntegrityManifest,
        signature: &str,
    ) -> Result<(), IntegrityError>;
}

/// Constructeur de manifestes.
pub struct ManifestBuilder {
    root: PathBuf,
    files: BTreeMap<String, FileDigest>,
}

impl ManifestBuilder {
    /// Crée un constructeur pour une racine surveillée.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            files: BTreeMap::new(),
        }
    }

    /// Ajoute un fichier au manifeste.
    ///
    /// Le chemin est stocké relativo à la racine : un manifeste reste ainsi
    /// valable si l'application est installée ailleurs.
    pub fn with_file(mut self, path: &Path) -> Result<Self, IntegrityError> {
        let relative = relative_path(&self.root, path)?;
        let metadata = fs::metadata(path)?;
        if metadata.len() > MAX_HASHABLE_BYTES {
            return Err(IntegrityError::TooLarge {
                path: relative,
                size: metadata.len(),
            });
        }
        let content = fs::read(path)?;
        let digest = FileDigest {
            path: relative,
            sha256: hex::encode(sha256(&content)),
            size: metadata.len(),
        };
        self.files.insert(digest.path.clone(), digest);
        Ok(self)
    }

    /// Ajoute tous les fichiers d'un répertoire, récursivement.
    ///
    /// Seuls les fichiers ordinaires sont pris ; les liens symboliques et les
    /// répertoires sont ignorés. L'ordre est déterministe.
    pub fn with_directory(mut self, directory: &Path) -> Result<Self, IntegrityError> {
        let mut collected = Vec::new();
        collect_files(directory, &mut collected)?;
        collected.sort();
        for path in collected {
            self = self.with_file(&path)?;
        }
        Ok(self)
    }

    /// Produit le manifeste.
    pub fn build(self) -> IntegrityManifest {
        IntegrityManifest {
            version: MANIFEST_VERSION,
            generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            root: self.root.display().to_string(),
            files: self.files.into_values().collect(),
            signature: None,
        }
    }
}

/// Collecte les fichiers ordinaires d'un répertoire, récursivement.
fn collect_files(directory: &Path, output: &mut Vec<PathBuf>) -> Result<(), IntegrityError> {
    if !directory.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            collect_files(&path, output)?;
        } else if metadata.is_file() {
            output.push(path);
        }
    }
    Ok(())
}

/// Calcule le chemin relatif d'un fichier par rapport à une racine.
fn relative_path(root: &Path, path: &Path) -> Result<String, IntegrityError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| IntegrityError::NotRelative(path.display().to_string()))?;
    let mut parts = Vec::new();
    for component in relative.components() {
        let text = component.as_os_str().to_string_lossy().to_string();
        parts.push(text.replace('\\', "/"));
    }
    Ok(parts.join("/"))
}

/// Génère un manifeste pour une racine et un ensemble de fichiers critiques.
pub fn build_manifest(root: &Path, files: &[PathBuf]) -> Result<IntegrityManifest, IntegrityError> {
    let mut builder = ManifestBuilder::new(root);
    for file in files {
        builder = builder.with_file(file)?;
    }
    Ok(builder.build())
}

/// Vérifie un manifeste contre le contenu réel du disque.
///
/// `unexpected_files` permet de comparer le contenu d'un répertoire complet
/// avec la référence : un fichier ajouté (une règle plantée, un exécutable
/// déposé) est alors signalé.
pub fn verify_manifest(
    manifest: &IntegrityManifest,
    root: &Path,
    unexpected_files: &[PathBuf],
) -> Result<IntegrityReport, IntegrityError> {
    let mut modified = Vec::new();
    let mut missing = Vec::new();

    for reference in &manifest.files {
        let path = root.join(&reference.path);
        match fs::metadata(&path) {
            Ok(metadata) => {
                if metadata.len() != reference.size {
                    modified.push(reference.path.clone());
                    continue;
                }
                let content = fs::read(&path)?;
                let digest = hex::encode(sha256(&content));
                if digest != reference.sha256 {
                    modified.push(reference.path.clone());
                }
            }
            Err(_) => missing.push(reference.path.clone()),
        }
    }

    let mut unexpected = Vec::new();
    for path in unexpected_files {
        if let Ok(relative) = relative_path(root, path) {
            if manifest.digest_of(&relative).is_none() {
                unexpected.push(relative);
            }
        }
    }
    unexpected.sort();

    let computed = compute_root(root, &manifest.files)?;
    let intact = modified.is_empty()
        && missing.is_empty()
        && unexpected.is_empty()
        && computed == manifest.root_hash();

    Ok(IntegrityReport {
        intact,
        modified,
        missing,
        unexpected,
        manifest_root: manifest.root_hash(),
        computed_root: computed,
    })
}

/// Recalcule l'empreinte racine à partir du disque, pour les fichiers listés.
fn compute_root(root: &Path, files: &[FileDigest]) -> Result<String, IntegrityError> {
    let mut canonical = String::new();
    for reference in files {
        let path = root.join(&reference.path);
        let digest = if path.exists() {
            let content = fs::read(&path)?;
            hex::encode(sha256(&content))
        } else {
            String::new()
        };
        canonical.push_str(&reference.path);
        canonical.push('\0');
        canonical.push_str(&digest);
        canonical.push('\0');
        canonical.push_str(&reference.size.to_string());
        canonical.push('\n');
    }
    Ok(hex::encode(sha256(canonical.as_bytes())))
}

/// Écrit un manifeste sur disque, de façon atomique.
pub fn write_manifest(path: &Path, manifest: &IntegrityManifest) -> Result<(), IntegrityError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let serialized = serde_json::to_string_pretty(manifest)
        .map_err(|error| IntegrityError::Parse(error.to_string()))?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, serialized.as_bytes())?;
    fs::rename(&temporary, path)?;
    Ok(())
}

/// Lit un manifeste depuis le disque.
pub fn read_manifest(path: &Path) -> Result<IntegrityManifest, IntegrityError> {
    let content = fs::read_to_string(path)?;
    serde_json::from_str(&content).map_err(|error| IntegrityError::Parse(error.to_string()))
}

/// Vérifie la signature d'un manifeste via un signataire externe.
pub fn verify_signature(
    signer: &dyn ManifestSigner,
    manifest: &IntegrityManifest,
) -> Result<(), IntegrityError> {
    let signature = manifest
        .signature
        .as_deref()
        .ok_or_else(|| IntegrityError::Signature("manifeste non signé".into()))?;
    signer.verify_manifest(manifest, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[test]
    fn manifeste_vide_ou_intact() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("rules/aegis.yar"), "rule a { condition: true }");
        write(&root.join("signatures.txt"), "abc|malware|high|test");

        let manifest = build_manifest(
            &root,
            &[root.join("rules/aegis.yar"), root.join("signatures.txt")],
        )
        .unwrap();
        assert_eq!(manifest.files.len(), 2);

        let report = verify_manifest(&manifest, &root, &[]).unwrap();
        assert!(report.intact, "{:?}", report.anomalies());
        assert_eq!(report.manifest_root, report.computed_root);
    }

    #[test]
    fn fichier_modifie_est_signale() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("rules/aegis.yar"), "rule a { condition: true }");
        let manifest = build_manifest(&root, &[root.join("rules/aegis.yar")]).unwrap();

        write(&root.join("rules/aegis.yar"), "rule a { condition: false }");
        let report = verify_manifest(&manifest, &root, &[]).unwrap();
        assert!(!report.intact);
        assert_eq!(report.modified, vec!["rules/aegis.yar".to_string()]);
    }

    #[test]
    fn fichier_manquant_est_signale() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("rules/aegis.yar"), "rule a { condition: true }");
        let manifest = build_manifest(&root, &[root.join("rules/aegis.yar")]).unwrap();

        fs::remove_file(root.join("rules/aegis.yar")).unwrap();
        let report = verify_manifest(&manifest, &root, &[]).unwrap();
        assert!(!report.intact);
        assert_eq!(report.missing, vec!["rules/aegis.yar".to_string()]);
    }

    #[test]
    fn fichier_inattendu_est_signale() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("rules/aegis.yar"), "rule a { condition: true }");
        let manifest = build_manifest(&root, &[root.join("rules/aegis.yar")]).unwrap();

        write(
            &root.join("rules/plantee.yar"),
            "rule z { condition: true }",
        );
        let report = verify_manifest(&manifest, &root, &[root.join("rules/plantee.yar")]).unwrap();
        assert!(!report.intact);
        assert_eq!(report.unexpected, vec!["rules/plantee.yar".to_string()]);
    }

    #[test]
    fn un_repertoire_entier_est_empreintable() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("rules/a.yar"), "a");
        write(&root.join("rules/b.yar"), "b");
        write(&root.join("rules/sous/c.yar"), "c");

        let manifest = ManifestBuilder::new(&root)
            .with_directory(&root.join("rules"))
            .unwrap()
            .build();
        assert_eq!(manifest.files.len(), 3);

        let report = verify_manifest(&manifest, &root, &[]).unwrap();
        assert!(report.intact);
    }

    #[test]
    fn racine_hash_est_independante_de_lordre() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("a.txt"), "a");
        write(&root.join("b.txt"), "b");

        let first = build_manifest(&root, &[root.join("a.txt"), root.join("b.txt")]).unwrap();
        let second = build_manifest(&root, &[root.join("b.txt"), root.join("a.txt")]).unwrap();
        assert_eq!(first.root_hash(), second.root_hash());
    }

    #[test]
    fn le_manifeste_survit_a_un_aller_retour_json() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("a.txt"), "a");
        let manifest = build_manifest(&root, &[root.join("a.txt")]).unwrap();

        let path = dir.path().join("manifest.json");
        write_manifest(&path, &manifest).unwrap();
        let reloaded = read_manifest(&path).unwrap();
        assert_eq!(manifest, reloaded);
    }

    #[test]
    fn un_chemin_hors_racine_est_refuse() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "x").unwrap();
        let result = build_manifest(&root, &[outside]);
        assert!(matches!(result, Err(IntegrityError::NotRelative(_))));
    }

    #[test]
    fn un_signeur_externe_peut_signer_et_verifier() {
        struct FakeSigner;
        impl ManifestSigner for FakeSigner {
            fn sign_manifest(&self, _m: &IntegrityManifest) -> Result<String, IntegrityError> {
                Ok("deadbeef".into())
            }
            fn verify_manifest(
                &self,
                _m: &IntegrityManifest,
                s: &str,
            ) -> Result<(), IntegrityError> {
                if s == "deadbeef" {
                    Ok(())
                } else {
                    Err(IntegrityError::Signature("mauvaise signature".into()))
                }
            }
        }

        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        write(&root.join("a.txt"), "a");
        let mut manifest = build_manifest(&root, &[root.join("a.txt")]).unwrap();
        let signer = FakeSigner;

        assert!(verify_signature(&signer, &manifest).is_err());
        manifest.signature = Some(signer.sign_manifest(&manifest).unwrap());
        assert!(verify_signature(&signer, &manifest).is_ok());
    }

    #[test]
    fn horodatage_du_manifeste_est_valide() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let manifest = ManifestBuilder::new(&root).build();
        assert!(chrono::DateTime::parse_from_rfc3339(&manifest.generated_at).is_ok());
        let _: chrono::DateTime<Utc> = Utc::now();
    }
}
