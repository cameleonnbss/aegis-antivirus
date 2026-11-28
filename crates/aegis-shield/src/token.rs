//! Jeton d'API par exécution.
//!
//! # Pourquoi l'en-tête statique ne suffit pas
//!
//! Le service Aegis expose une API locale sur `127.0.0.1`, protégée par
//! l'en-tête `x-aegis-client: aegis-ui`. Cette valeur est **constante** :
//! quiconque peut l'écrire. Un autre processus du même utilisateur — un
//! navigateur, un script, un script malveillant déjà exécuté — peut donc
//! piloter l'antivirus : demander une analyse, lire les verdicts, restaurer
//! une quarantaine, modifier les réglages.
//!
//! # Ce que le jeton change
//!
//! L'en-tête statique protège contre les requêtes HTTP classiques : un
//! navigateur qui tente d'appeler l'API depuis une page web ne peut pas
//! envoyer un en-tête personnalisé, et une requête cross-site est
//! rejetée. Le jeton, lui, change la donne : il faut **lire le fichier** du
//! jeton pour construire une requête acceptée. Un navigateur ne peut pas
//! lire un fichier du disque de l'utilisateur.
//!
//! Sur le poste de l'utilisateur, un malware qui s'exécute déjà en tant que
//! l'utilisateur peut lire le fichier. Le jeton n'arrête donc pas ce cas : il
//! arrête ce qui est plus courant, c'est-à-dire un autre programme légitime
//! ou un script qui découvre l'API et s'y branche.
//!
//! # Frontière de confiance
//!
//! Le jeton protège contre les **autres processus du même compte**. Il ne
//! protège pas contre un attaquant qui a déjà les droits de l'utilisateur :
//! celui-ci peut lire le fichier du jeton. Sur Windows, la protection réelle
//! contre les autres comptes vient de l'ACL du fichier et, pour un vrai
//! confinement, d'un service sous un compte dédié — voir `docs/ROADMAP.md`
//! (lot W4). Ce module ne prétend pas davantage.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use rand::RngCore;
use subtle::ConstantTimeEq;

/// Taille du jeton, en octets (256 bits).
pub const TOKEN_BYTES: usize = 32;

/// Longueur attendue de la représentation hexadécimale.
pub const TOKEN_HEX_LEN: usize = TOKEN_BYTES * 2;

/// Nom du fichier de jeton dans le répertoire d'exécution.
pub const TOKEN_FILE_NAME: &str = "api-token";

/// Erreurs du jeton d'API.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("jeton mal formé : {0}")]
    Malformed(String),
    #[error("jeton absent : {0}")]
    Missing(String),
}

/// Jeton d'API d'une exécution.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiToken([u8; TOKEN_BYTES]);

impl std::fmt::Debug for ApiToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ApiToken([masqué])")
    }
}

impl ApiToken {
    /// Génère un jeton depuis l'entropy du système.
    pub fn generate() -> Self {
        let mut bytes = [0u8; TOKEN_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Reconstruit un jeton depuis des octets bruts.
    pub fn from_bytes(bytes: [u8; TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    /// Reconstruit un jeton depuis une chaîne hexadécimale.
    pub fn from_hex(text: &str) -> Result<Self, TokenError> {
        let trimmed = text.trim();
        if trimmed.len() != TOKEN_HEX_LEN {
            return Err(TokenError::Malformed(format!(
                "longueur {len} attendue, {TOKEN_HEX_LEN} requise",
                len = trimmed.len()
            )));
        }
        let bytes =
            hex::decode(trimmed).map_err(|error| TokenError::Malformed(error.to_string()))?;
        let mut array = [0u8; TOKEN_BYTES];
        array.copy_from_slice(&bytes);
        Ok(Self(array))
    }

    /// Retourne la représentation hexadécimale.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Vérifie qu'une chaîne présentation correspond au jeton.
    ///
    /// La comparaison est à temps constant : un attaquant ne peut pas
    /// découvrir le jeton octet par octet en mesurant le temps de réponse.
    pub fn verify(&self, presented: &str) -> bool {
        let Ok(candidate) = ApiToken::from_hex(presented) else {
            return false;
        };
        self.0.ct_eq(&candidate.0).into()
    }
}

/// Emplacement du jeton d'une exécution.
#[derive(Debug, Clone)]
pub struct TokenStore {
    path: PathBuf,
}

impl TokenStore {
    /// Crée un magasin de jetons pointant sur un fichier.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Emplacement par défaut : `runtime/api-token` sous le répertoire de
    /// données.
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self::at(data_dir.join("runtime").join(TOKEN_FILE_NAME))
    }

    /// Chemin du fichier de jeton.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Génère un jeton, l'écrit dans le fichier et le retourne.
    ///
    /// Sur les systèmes Unix, le fichier est créé en mode `0600` : seul le
    /// propriétaire peut le lire. Sur Windows, le mode POSIX n'existe pas ;
    /// le fichier hérite de l'ACL du répertoire, et c'est l'installeur qui
    /// doit restreindre ce répertoire au compte du service (lot W4).
    pub fn issue(&self) -> Result<ApiToken, TokenError> {
        let token = ApiToken::generate();
        self.store(&token)?;
        Ok(token)
    }

    /// Écrit un jeton dans le fichier.
    pub fn store(&self, token: &ApiToken) -> Result<(), TokenError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
            restrict_directory(parent)?;
        }
        write_private(&self.path, token.to_hex().as_bytes())?;
        Ok(())
    }

    /// Relit le jeton depuis le fichier.
    pub fn load(&self) -> Result<ApiToken, TokenError> {
        let content = fs::read_to_string(&self.path)?;
        ApiToken::from_hex(&content).map_err(|error| match error {
            TokenError::Malformed(message) => TokenError::Malformed(message),
            other => other,
        })
    }

    /// Supprime le fichier de jeton.
    ///
    /// Appelé à l'arrêt du service : un fichier résiduel serait réutilisable
    /// par un processus qui le lirait après l'arrêt.
    pub fn clear(&self) -> Result<(), TokenError> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Vérifie un jeton présenté, en le lisant depuis le fichier.
    pub fn verify(&self, presented: &str) -> Result<bool, TokenError> {
        let expected = self.load()?;
        Ok(expected.verify(presented))
    }
}

/// Écrit un fichier en mode privé quand la plateforme le permet.
fn write_private(path: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content)?;
        file.flush()?;
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::File::create(path)?;
        file.write_all(content)?;
        file.flush()?;
    }

    Ok(())
}

/// Restreint un répertoire au propriétaire quand la plateforme le permet.
fn restrict_directory(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn jeton_genere_a_bonne_taille() {
        let token = ApiToken::generate();
        assert_eq!(token.to_hex().len(), TOKEN_HEX_LEN);
    }

    #[test]
    fn deux_jetons_sont_differents() {
        assert_ne!(ApiToken::generate(), ApiToken::generate());
    }

    #[test]
    fn aller_retour_hex() {
        let token = ApiToken::generate();
        let parsed = ApiToken::from_hex(&token.to_hex()).unwrap();
        assert_eq!(token, parsed);
    }

    #[test]
    fn verification_accepte_le_bon_jeton_et_refuse_les_autres() {
        let token = ApiToken::generate();
        assert!(token.verify(&token.to_hex()));
        assert!(!token.verify(&ApiToken::generate().to_hex()));
        assert!(!token.verify(""));
        assert!(!token.verify("pas-un-hex"));
    }

    #[test]
    fn un_jeton_mal_formee_ne_leve_pas() {
        assert!(ApiToken::from_hex("abc").is_err());
        assert!(ApiToken::from_hex(&"z".repeat(64)).is_err());
    }

    #[test]
    fn le_jeton_ne_saffiche_pas_dans_le_debug() {
        let token = ApiToken::generate();
        let rendered = format!("{token:?}");
        assert!(rendered.contains("masqué"));
        assert!(!rendered.contains(&token.to_hex()));
    }

    #[test]
    fn emission_et_relecture_dans_un_repertoire() {
        let dir = tempdir().unwrap();
        let store = TokenStore::in_data_dir(dir.path());
        let issued = store.issue().unwrap();
        assert!(store.path().exists());

        let loaded = store.load().unwrap();
        assert_eq!(issued, loaded);
        assert!(store.verify(&issued.to_hex()).unwrap());
    }

    #[test]
    fn le_fichier_de_jeton_est_efface_a_l_arret() {
        let dir = tempdir().unwrap();
        let store = TokenStore::in_data_dir(dir.path());
        store.issue().unwrap();
        store.clear().unwrap();
        assert!(!store.path().exists());
        // Un second effacement ne doit pas échouer.
        store.clear().unwrap();
    }

    #[test]
    fn un_jeton_absent_renvoie_une_erreur_claire() {
        let dir = tempdir().unwrap();
        let store = TokenStore::in_data_dir(dir.path());
        assert!(store.load().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn sur_unix_le_fichier_est_lisible_par_le_proprietaire_seulement() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let store = TokenStore::in_data_dir(dir.path());
        store.issue().unwrap();
        let mode = fs::metadata(store.path()).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o077,
            0,
            "le fichier ne doit pas être lisible par le groupe"
        );
    }
}
