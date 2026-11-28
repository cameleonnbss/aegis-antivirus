//! Contrôle d'intégrité du binaire en cours d'exécution.
//!
//! # Le scénario
//!
//! Un antivirus qui se protège lui-même est une cible : remplacer son
//! exécutable par une version qui ne bloque rien est plus simple que
//!Breaking le moteur à la compilation. Sur un poste administrateur, un
//! processus elevated peut écrire dans le répertoire d'installation ; sur un
//! poste standard, c'est plus difficile mais pas impossible pour un malware
//! qui a déjà obtenu l'élévation.
//!
//! Ce module calcule l'empreinte SHA-256 de l'exécutable en cours
//! d'exécution et la compare à une référence.
//!
//! # Ce que ça ne fait pas
//!
//! Ça ne prouve pas que le binaire est authentique : un attaquant qui
//! remplace le binaire remplace aussi la référence stockée à côté. La
//! référence doit venir d'un emplacement protégé — typiquement le manifest
//! signé par la chaîne de confiance (§ `aegis-update`), ou un fichier en
//! lecture seule pour un compte administrateur.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hmac::sha256;
use crate::integrity::{IntegrityError, MAX_HASHABLE_BYTES};

/// Référence d'intégrité d'un binaire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryFingerprint {
    /// Chemin du binaire de référence.
    pub path: String,
    /// Empreinte SHA-256 de ce binaire.
    pub sha256: String,
    /// Taille du binaire en octets.
    pub size: u64,
}

/// Résultat d'un contrôle d'intégrité du binaire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfCheck {
    /// Le binaire correspond à sa référence.
    Matches(BinaryFingerprint),
    /// Le binaire existe mais diffère de sa référence.
    Differs {
        /// Empreinte calculée.
        computed: String,
        /// Empreinte de référence.
        expected: String,
    },
    /// Le binaire de référence est absent : contrôle impossible.
    NoReference,
    /// Le binaire analysé est absent.
    MissingBinary(String),
    /// Le fichier lu dépasse la taille maximale acceptée.
    TooLarge(String),
}

impl SelfCheck {
    /// Vrai si aucun écart n'a été détecté.
    pub fn is_intact(&self) -> bool {
        matches!(self, SelfCheck::Matches(_))
    }

    /// Description lisible de l'état.
    pub fn describe(&self) -> String {
        match self {
            SelfCheck::Matches(fingerprint) => {
                format!("binaire conforme ({} octets)", fingerprint.size)
            }
            SelfCheck::Differs { .. } => {
                "le binaire a été modifié depuis sa référence".to_string()
            }
            SelfCheck::NoReference => {
                "aucune référence d'intégrité : contrôle impossible".to_string()
            }
            SelfCheck::MissingBinary(path) => format!("binaire introuvable : {path}"),
            SelfCheck::TooLarge(path) => format!("binaire trop volumineux : {path}"),
        }
    }
}

/// Calcule l'empreinte d'un binaire.
pub fn fingerprint(path: &Path) -> Result<BinaryFingerprint, IntegrityError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_HASHABLE_BYTES {
        return Err(IntegrityError::TooLarge {
            path: path.display().to_string(),
            size: metadata.len(),
        });
    }
    let content = fs::read(path)?;
    Ok(BinaryFingerprint {
        path: path.display().to_string(),
        sha256: hex::encode(sha256(&content)),
        size: metadata.len(),
    })
}

/// Chemin de l'exécutable en cours d'exécution.
pub fn current_exe() -> Result<PathBuf, IntegrityError> {
    std::env::current_exe().map_err(IntegrityError::Io)
}

/// Compare le binaire en cours d'exécution à une référence.
pub fn check_against(reference: &BinaryFingerprint) -> Result<SelfCheck, IntegrityError> {
    let executable = current_exe()?;
    if !executable.exists() {
        return Ok(SelfCheck::MissingBinary(
            executable.display().to_string(),
        ));
    }
    let computed = fingerprint(&executable)?;
    if computed.sha256 == reference.sha256 {
        Ok(SelfCheck::Matches(computed))
    } else {
        Ok(SelfCheck::Differs {
            computed: computed.sha256,
            expected: reference.sha256.clone(),
        })
    }
}

/// Vérifie qu'un binaire correspond à une empreinte attendue.
///
/// C'est la forme utilisée pour vérifier un binaire **tiers** : par exemple le
/// démon Aegis lancé par l'application de bureau, ou le moteur de règles mis à
/// jour par le canal signé.
pub fn verify_file(path: &Path, expected_sha256: &str) -> Result<bool, IntegrityError> {
    if !path.exists() {
        return Ok(false);
    }
    let computed = fingerprint(path)?;
    Ok(computed.sha256.eq_ignore_ascii_case(expected_sha256.trim()))
}

/// Écrit une référence d'intégrité sur disque.
pub fn write_fingerprint(
    path: &Path,
    fingerprint: &BinaryFingerprint,
) -> Result<(), IntegrityError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let serialized = serde_json::to_string_pretty(fingerprint)
        .map_err(|error| IntegrityError::Parse(error.to_string()))?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, serialized.as_bytes())?;
    fs::rename(&temporary, path)?;
    Ok(())
}

/// Lit une référence d'intégrité depuis le disque.
pub fn read_fingerprint(path: &Path) -> Result<BinaryFingerprint, IntegrityError> {
    let content = fs::read_to_string(path)?;
    serde_json::from_str(&content).map_err(|error| IntegrityError::Parse(error.to_string()))
}

/// Crée la référence d'intégrité de l'exécutable courant.
pub fn current_fingerprint() -> Result<BinaryFingerprint, IntegrityError> {
    let executable = current_exe()?;
    fingerprint(&executable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn fake_binary(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(content).unwrap();
        path
    }

    #[test]
    fn empreinte_stable() {
        let dir = tempdir().unwrap();
        let binary = fake_binary(dir.path(), "aegis.exe", b"contenu");
        let first = fingerprint(&binary).unwrap();
        let second = fingerprint(&binary).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.size, 8);
        assert_eq!(
            first.sha256,
            hex::encode(sha256(b"contenu"))
        );
    }

    #[test]
    fn binaire_modifie_ne_correspond_plus() {
        let dir = tempdir().unwrap();
        let binary = fake_binary(dir.path(), "aegis.exe", b"contenu");
        let reference = fingerprint(&binary).unwrap();

        fake_binary(dir.path(), "aegis.exe", b"contenu modifie");
        assert!(!verify_file(&binary, &reference.sha256).unwrap());
    }

    #[test]
    fn binaire_inexistant_est_refuse() {
        let dir = tempdir().unwrap();
        let absent = dir.path().join("absent.exe");
        assert!(!verify_file(&absent, &"00").unwrap());
    }

    #[test]
    fn reference_absente_est_remontee() {
        let dir = tempdir().unwrap();
        let binary = fake_binary(dir.path(), "aegis.exe", b"x");
        let reference = fingerprint(&binary).unwrap();
        let check = check_against(&reference).unwrap();
        assert!(!check.is_intact());
        assert!(matches!(check, SelfCheck::Differs { .. }));
    }

    #[test]
    fn etat_sans_reference_est_explicite() {
        assert!(!SelfCheck::NoReference.is_intact());
        assert!(SelfCheck::NoReference.describe().contains("contrôle impossible"));
    }

    #[test]
    fn reference_ecrite_et_relue() {
        let dir = tempdir().unwrap();
        let binary = fake_binary(dir.path(), "aegis.exe", b"x");
        let reference = fingerprint(&binary).unwrap();
        let path = dir.path().join("fingerprint.json");
        write_fingerprint(&path, &reference).unwrap();
        assert_eq!(read_fingerprint(&path).unwrap(), reference);
    }

    #[test]
    fn la_mention_est_lisible() {
        let dir = tempdir().unwrap();
        let binary = fake_binary(dir.path(), "aegis.exe", b"x");
        let reference = fingerprint(&binary).unwrap();
        let check = SelfCheck::Matches(reference);
        assert!(check.is_intact());
        assert!(check.describe().contains("conforme"));
    }
}
