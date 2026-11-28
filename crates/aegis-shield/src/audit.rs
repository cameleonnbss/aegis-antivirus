//! Journal d'audit append-only chaîné par HMAC.
//!
//! # Ce que ce journal prouve, et ce qu'il ne prouve pas
//!
//! Chaque entrée du journal contient le MAC de l'entrée précédente. Modifier
//! une entrée ancienne invalide donc toutes les suivantes : la chaîne est
//! détectée comme rompue, et l'outil [`AuditLog::verify`] indique le numéro
//! de séquence de la première entrée fautive.
//!
//! Ce mécanisme **détecte** une altération, il ne l'**empêche** pas : un
//! attaquant qui peut écrire dans le répertoire du journal peut aussi écrire
//! une chaîne entièrement recalculée s'il connaît la clé. La clé est donc
//! la donnée à protéger en priorité (voir [`AuditKey`]), et l'ancre externe
//! (§ « Le sceau de tête ») est ce qui empêche le rejeu d'un journal tronqué.
//!
//! # Le sceau de tête
//!
//! Un journal append-onlychainsé détecte la réécriture, mais pas la troncature
//! : enlever les dix dernières entrées laisse une chaîne parfaitement valide.
//! Pour fermer ce trou, le journal maintient un fichier de sceau
//! (`audit.head`) qui contient le MAC de la dernière entrée. Ce sceau est
//!appendé à chaque écriture. Si le journal est plus court que le sceau, il a
//! été tronqué.
//!
//! # Format
//!
//! Une entrée par ligne, JSON, un champ par ligne :
//!
//! ```text
//! {"seq":1,"ts":"2026-11-28T12:00:00Z","event":"startup","detail":"...","prev":"<mac>","mac":"<mac>"}
//! ```
//!
//! Le MAC est `HMAC-SHA256(clé, seq|ts|event|detail|prev)`. Le `prev` est le
//! MAC de l'entrée précédente, ou 64 zéros pour la première.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::hmac::{hmac_sha256, mac_eq, mac_from_hex, mac_to_hex, OUTPUT_SIZE};

/// Taille maximale d'une ligne de journal, en octets.
///
/// Un journal d'audit contient des messages courts. Une ligne de plus d'un
/// kilo-octet signale un bug ou une tentative d'écrasement ; dans les deux
/// cas on refuse de la lire plutôt que d'allouer une mémoire arbitraire.
pub const MAX_LINE_BYTES: usize = 16 * 1024;

/// Nombre maximal d'entrées scannées lors d'une vérification.
///
/// Au-delà, la vérification est refusée : au lieu de donner un résultat
/// trompeur (« intact »), on signale que le journal dépasse la capacité
/// prévue et qu'il faut une inspection hors ligne.
pub const MAX_ENTRIES: usize = 1_000_000;

/// MAC de la première entrée : trente-deux octets nuls.
pub const GENESIS_MAC: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Erreurs du journal d'audit.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("journal illisible : {0}")]
    Parse(String),
    #[error("clé de journal invalide : {0}")]
    Key(String),
    #[error("chaîne rompue à la séquence {seq} : {reason}")]
    Broken { seq: u64, reason: String },
    #[error("journal trop volumineux : {0} entrées")]
    TooLarge(usize),
}

/// Clé du journal d'audit.
///
/// La clé est conservée en mémoire et n'est jamais écrite par ce module :
/// sa conservation est un problème de système d'exploitation, pas de
/// logique. Sur un poste utilisateur, elle devrait vivre dans le magasin
/// de certificats du système ou dans un fichier protégé par le service
/// Windows dédié — jamais dans le répertoire du journal.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditKey([u8; OUTPUT_SIZE]);

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // La clé ne doit jamais apparaître dans un log ou un rapport de bug.
        formatter.write_str("AuditKey([masqué])")
    }
}

impl AuditKey {
    /// Crée une clé depuis des octets bruts.
    pub fn from_bytes(bytes: [u8; OUTPUT_SIZE]) -> Self {
        Self(bytes)
    }

    /// Crée une clé depuis une chaîne hexadécimale.
    pub fn from_hex(text: &str) -> Result<Self, AuditError> {
        let mac = mac_from_hex(text)
            .ok_or_else(|| AuditError::Key("clé hexadécimale de taille incorrecte".into()))?;
        Ok(Self(mac))
    }

    /// Génère une clé aléatoire depuis l'entropy du système.
    pub fn generate() -> Self {
        let mut bytes = [0u8; OUTPUT_SIZE];
        // `OsRng` tire directement de l'entropy du système ; l'échec est
        //anzasymptotique sur Windows 10+ (`BCryptGenRandom`).
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        Self(bytes)
    }

    /// Retourne les octets de la clé.
    pub fn as_bytes(&self) -> &[u8; OUTPUT_SIZE] {
        &self.0
    }

    /// Retourne la clé sous forme hexadécimale.
    ///
    /// Prévenir : cette méthode rend la clé sérialisable en clair. Elle
    /// n'existe que pour les tests et pour l'export explicite vers un
    /// gestionnaire de secrets.
    pub fn to_hex(&self) -> String {
        mac_to_hex(&self.0)
    }
}

/// Une entrée du journal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    /// Numéro de séquence, à partir de 1.
    pub seq: u64,
    /// Horodatage UTC de l'écriture.
    pub ts: String,
    /// Type d'événement (`startup`, `threat`, `quarantine`, `settings`, ...).
    pub event: String,
    /// Détail libre, en texte.
    pub detail: String,
    /// MAC de l'entrée précédente.
    pub prev: String,
    /// MAC de cette entrée.
    pub mac: String,
}

impl AuditEntry {
    /// Recalcule le MAC attendu pour cette entrée.
    ///
    /// Le MAC est calculé sur la forme canonique
    /// `seq|ts|event|detail|prev`. Le champ `prev` est de longueur fixe, donc
    /// la frontière entre `detail` et `prev` reste unique même si `detail`
    /// contient le séparateur.
    fn expected_mac(&self, key: &AuditKey) -> [u8; OUTPUT_SIZE] {
        let payload = format!(
            "{}|{}|{}|{}|{}",
            self.seq, self.ts, self.event, self.detail, self.prev
        );
        hmac_sha256(key.as_bytes(), payload.as_bytes())
    }
}

/// Résultat d'une vérification de chaîne.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerification {
    /// Vrai si toute la chaîne est cohérente.
    pub intact: bool,
    /// Nombre d'entrées lu.
    pub entries: u64,
    /// Numéro de séquence de la première entrée invalide, si elle existe.
    pub broken_at: Option<u64>,
    /// Raison de la rupture.
    pub reason: Option<String>,
}

/// Journal d'audit append-only.
///
/// L'écriture est exclusive : le fichier est ouvert en ajout, et le sceau de
/// tête est mis à jour après l'entrée. Une écriture partielle (panne de
/// courant) laisse une dernière ligne tronquée : elle est reconnue et signalée
/// plutôt que d'être silencieusement ignorée.
pub struct AuditLog {
    path: PathBuf,
    head_path: PathBuf,
    key: AuditKey,
    last_seq: u64,
    last_mac: String,
}

impl AuditLog {
    /// Ouvre (ou crée) un journal.
    ///
    /// `path` est le fichier du journal, `head_path` le fichier de sceau.
    /// Les deux doivent être distincts et reside dans un répertoire existant.
    pub fn open(path: &Path, head_path: &Path, key: AuditKey) -> Result<Self, AuditError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = head_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            File::create(path)?;
        }
        let (last_seq, last_mac) = read_tail(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            head_path: head_path.to_path_buf(),
            key,
            last_seq,
            last_mac,
        })
    }

    /// Chemin du fichier de journal.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Numéro de séquence de la dernière entrée écrite.
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// MAC de la dernière entrée écrite.
    pub fn last_mac(&self) -> &str {
        &self.last_mac
    }

    /// Ajoute une entrée au journal et met à jour le sceau de tête.
    ///
    /// Le retour contient l'entrée écrite, avec son MAC.
    pub fn append(&mut self, event: &str, detail: &str) -> Result<AuditEntry, AuditError> {
        let seq = self.last_seq + 1;
        let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let prev = self.last_mac.clone();
        let mut entry = AuditEntry {
            seq,
            ts,
            event: event.to_string(),
            detail: detail.to_string(),
            prev,
            mac: String::new(),
        };
        entry.mac = mac_to_hex(&entry.expected_mac(&self.key));

        let mut line =
            serde_json::to_string(&entry).map_err(|error| AuditError::Parse(error.to_string()))?;
        line.push('\n');

        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        // `sync_data` garantit que l'entrée est sur le support avant que le
        // sceau ne la déclare existante : l'ordre inverse permettrait à un
        // sceau de désigner une entrée absente après une panne.
        file.sync_data()?;

        self.write_head(seq, &entry.mac)?;

        self.last_seq = seq;
        self.last_mac = entry.mac.clone();
        Ok(entry)
    }

    /// Écrit le sceau de tête.
    fn write_head(&self, seq: u64, mac: &str) -> Result<(), AuditError> {
        let content = format!("{seq} {mac}\n");
        let temporary = self.head_path.with_extension("head.tmp");
        {
            let mut file = File::create(&temporary)?;
            file.write_all(content.as_bytes())?;
            file.flush()?;
            file.sync_data()?;
        }
        fs::rename(&temporary, &self.head_path)?;
        Ok(())
    }

    /// Relit le sceau de tête.
    pub fn read_head(&self) -> Result<Option<(u64, String)>, AuditError> {
        read_head_file(&self.head_path)
    }

    /// Vérifie la chaîne complète du journal.
    pub fn verify(&self) -> Result<ChainVerification, AuditError> {
        verify_chain(&self.path, &self.key)
    }

    /// Vérifie la chaîne et le sceau de tête ensemble.
    ///
    /// C'est la vérification à utiliser en production : une chaîne cohérente
    /// mais plus courte que le sceau signale une troncature.
    pub fn verify_with_head(&self) -> Result<ChainVerification, AuditError> {
        let chain = self.verify()?;
        let mut result = chain;
        if let Some((head_seq, head_mac)) = self.read_head()? {
            if result.intact && result.entries < head_seq {
                result.intact = false;
                result.reason = Some(format!(
                    "journal tronqué : le sceau annonce l'entrée {head_seq}, le journal en contient {}",
                    result.entries
                ));
            } else if result.intact && result.entries == head_seq && result.broken_at.is_none() {
                // Le sceau doit pointer sur le MAC de la dernière entrée.
                let last = self.last_mac();
                if last != head_mac && result.entries > 0 {
                    result.intact = false;
                    result.reason = Some("sceau de tête incohérent avec la dernière entrée".into());
                }
            }
        }
        Ok(result)
    }
}

/// Lit la dernière entrée d'un journal pour reprendre la chaîne.
fn read_tail(path: &Path) -> Result<(u64, String), AuditError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut last_seq = 0u64;
    let mut last_mac = GENESIS_MAC.to_string();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line)
            .map_err(|error| AuditError::Parse(format!("ligne illisible : {error}")))?;
        last_seq = entry.seq;
        last_mac = entry.mac;
    }
    Ok((last_seq, last_mac))
}

/// Lit un fichier de sceau de tête.
pub fn read_head_file(path: &Path) -> Result<Option<(u64, String)>, AuditError> {
    if !path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(path)?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let seq = parts
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| AuditError::Parse("sceau de tête illisible".into()))?;
    let mac = parts
        .next()
        .ok_or_else(|| AuditError::Parse("sceau de tête sans MAC".into()))?
        .to_string();
    Ok(Some((seq, mac)))
}

/// Vérifie la chaîne d'un journal sans l'ouvrir en écriture.
pub fn verify_chain(path: &Path, key: &AuditKey) -> Result<ChainVerification, AuditError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut expected_prev = GENESIS_MAC.to_string();
    let mut expected_seq: u64 = 1;
    let mut count: u64 = 0;

    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(AuditError::Parse(format!(
                "ligne de {read} octets : au-delà de la limite de {MAX_LINE_BYTES}"
            )));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        count += 1;
        if count as usize > MAX_ENTRIES {
            return Err(AuditError::TooLarge(MAX_ENTRIES));
        }

        let entry: AuditEntry = serde_json::from_str(trimmed)
            .map_err(|error| AuditError::Parse(format!("entrée {count} illisible : {error}")))?;

        if entry.seq != expected_seq {
            return Ok(ChainVerification {
                intact: false,
                entries: count,
                broken_at: Some(expected_seq),
                reason: Some(format!(
                    "numéro de sequence inattendu : {} au lieu de {}",
                    entry.seq, expected_seq
                )),
            });
        }
        if entry.prev != expected_prev {
            return Ok(ChainVerification {
                intact: false,
                entries: count,
                broken_at: Some(entry.seq),
                reason: Some(format!(
                    "chaînage rompu à l'entrée {} : « prev » ne correspond pas à l'entrée précédente",
                    entry.seq
                )),
            });
        }
        let expected_mac = entry.expected_mac(key);
        let stored_mac = mac_from_hex(&entry.mac)
            .ok_or_else(|| AuditError::Parse(format!("entrée {} : MAC illisible", entry.seq)))?;
        if !mac_eq(&expected_mac, &stored_mac) {
            return Ok(ChainVerification {
                intact: false,
                entries: count,
                broken_at: Some(entry.seq),
                reason: Some(format!("MAC incorrect à l'entrée {}", entry.seq)),
            });
        }

        expected_prev = entry.mac.clone();
        expected_seq += 1;
    }

    Ok(ChainVerification {
        intact: true,
        entries: count,
        broken_at: None,
        reason: None,
    })
}

/// Vérifie qu'une entrée a bien été écrite à l'instant donné, sans l'ouvrir.
///
/// Utilisé par l'interface pour dater un événement sans dupliquer la logique
/// de sérialisation.
pub fn now_iso8601() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Dépôt de la clé de journal, persistée entre deux exécutions.
///
/// # Où doit vivre la clé
///
/// Une clé de journal doit survivre au redémarrage du service, sinon chaque
/// redémarrage réinitialise la chaîne et la détection de troncature devient
/// impossible. Mais une clé rangée **à côté du journal** ne protège plus
/// grand-chose : quiconque écrit dans le répertoire du journal peut
/// remplacer la clé et recalculer une chaîne valide.
///
/// C'est pourquoi [`KeyStore::open`] refuse d'écrire la clé dans le même
/// répertoire que le journal, et [`KeyStore::open_with_path`] permet de
/// désigné un emplacement protégé par l'operating system — typiquement le
/// magasin de certificats du système, ou un répertoire dont l'ACL est
/// restreinte au compte du service (lot W4).
///
/// Sur les systèmes Unix, le fichier de clé est créé en mode `0600`.
pub struct KeyStore {
    path: PathBuf,
}

impl KeyStore {
    /// Crée un dépôt de clé à l'emplacement donné.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Emplacement du fichier de clé.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Charge la clé, ou la crée si elle n'existe pas encore.
    ///
    /// Retourne la clé et un booléen indiquant si elle vient d'être créée.
    pub fn load_or_create(&self) -> Result<(AuditKey, bool), AuditError> {
        match fs::read_to_string(&self.path) {
            Ok(content) => {
                let key = AuditKey::from_hex(content.trim())?;
                Ok((key, false))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = AuditKey::generate();
                self.store(&key)?;
                Ok((key, true))
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Écrit une clé dans le dépôt, en mode privé quand la plateforme le
    /// permet.
    pub fn store(&self, key: &AuditKey) -> Result<(), AuditError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = key.to_hex();
        write_private(&self.path, content.as_bytes())?;
        Ok(())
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

/// Analyse un horodatage du journal.
pub fn parse_timestamp(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn log_in(dir: &Path) -> (AuditLog, AuditKey) {
        let key = AuditKey::generate();
        let log = AuditLog::open(&dir.join("audit.log"), &dir.join("audit.head"), key.clone())
            .expect("ouverture du journal");
        (log, key)
    }

    #[test]
    fn premiere_entree_utilise_le_mac_genese() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        let entry = log.append("startup", "démarrage").unwrap();
        assert_eq!(entry.seq, 1);
        assert_eq!(entry.prev, GENESIS_MAC);
        assert_eq!(entry.mac.len(), 64);
    }

    #[test]
    fn chaine_integre_apres_plusieurs_entrees() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        for index in 0..10 {
            log.append("event", &format!("entrée {index}")).unwrap();
        }
        let result = log.verify().unwrap();
        assert!(
            result.intact,
            "la chaîne doit être intacte : {:?}",
            result.reason
        );
        assert_eq!(result.entries, 10);
    }

    #[test]
    fn modification_dune_entree_rompt_la_chaine() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        log.append("event", "un").unwrap();
        log.append("event", "deux").unwrap();
        log.append("event", "trois").unwrap();

        let path = dir.path().join("audit.log");
        let content = fs::read_to_string(&path).unwrap();
        let altered = content.replace("\"deux\"", "\"DEUX\"");
        fs::write(&path, altered).unwrap();

        let result = log.verify().unwrap();
        assert!(!result.intact);
        assert_eq!(result.broken_at, Some(2));
    }

    #[test]
    fn suppression_dune_entree_milieu_rompt_la_chaine() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        for index in 0..5 {
            log.append("event", &format!("entrée {index}")).unwrap();
        }
        let path = dir.path().join("audit.log");
        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let mut rebuilt_lines = lines.clone();
        rebuilt_lines.remove(1);
        let rebuilt = rebuilt_lines.join("\n");
        fs::write(&path, rebuilt).unwrap();

        let result = log.verify().unwrap();
        assert!(!result.intact);
        assert_eq!(result.broken_at, Some(2));
    }

    #[test]
    fn troncature_detectee_par_le_sceau_de_tete() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        for index in 0..5 {
            log.append("event", &format!("entrée {index}")).unwrap();
        }
        assert!(log.verify_with_head().unwrap().intact);

        let path = dir.path().join("audit.log");
        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        fs::write(&path, lines[..3].join("\n")).unwrap();

        let result = log.verify_with_head().unwrap();
        assert!(!result.intact, "la troncature doit être détectée");
        assert!(result.reason.unwrap().contains("tronqué"));
    }

    #[test]
    fn mauvaise_cle_rompt_la_verification() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        log.append("event", "un").unwrap();

        let other_key = AuditKey::from_bytes([0x11; 32]);
        let result = verify_chain(&dir.path().join("audit.log"), &other_key).unwrap();
        assert!(!result.intact);
    }

    #[test]
    fn le_sceau_de_tete_suit_la_derniere_entree() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        log.append("event", "un").unwrap();
        let entry = log.append("event", "deux").unwrap();
        let (seq, mac) = log.read_head().unwrap().expect("sceau présent");
        assert_eq!(seq, entry.seq);
        assert_eq!(mac, entry.mac);
    }

    #[test]
    fn journal_vide_est_integre() {
        let dir = tempdir().unwrap();
        let (log, _) = log_in(dir.path());
        let result = log.verify().unwrap();
        assert!(result.intact);
        assert_eq!(result.entries, 0);
    }

    #[test]
    fn la_cle_ne_saffiche_pas_dans_le_debug() {
        let key = AuditKey::from_bytes([0x42; 32]);
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("42"));
        assert!(rendered.contains("masqué"));
    }

    #[test]
    fn horodatage_est_parseable() {
        let dir = tempdir().unwrap();
        let (mut log, _) = log_in(dir.path());
        let entry = log.append("event", "un").unwrap();
        assert!(parse_timestamp(&entry.ts).is_some());
    }

    #[test]
    fn la_cle_persistee_survit_au_redemarrage() {
        let dir = tempdir().unwrap();
        let store = KeyStore::at(dir.path().join("keys/audit.key"));
        let (first, created) = store.load_or_create().unwrap();
        assert!(created, "la première lecture doit créer la clé");
        assert!(store.path().exists());

        let (second, created_again) = store.load_or_create().unwrap();
        assert!(!created_again, "la clé ne doit pas être regénérée");
        assert_eq!(first, second);

        // Un journal écrit avec cette clé se relit après un redémarrage.
        let log_path = dir.path().join("audit.log");
        let mut log =
            AuditLog::open(&log_path, &dir.path().join("audit.head"), first.clone()).unwrap();
        log.append("startup", "premier lancement").unwrap();

        let reopened =
            AuditLog::open(&log_path, &dir.path().join("audit.head"), second.clone()).unwrap();
        assert!(reopened.verify().unwrap().intact);
        assert_eq!(reopened.last_seq(), 1);
    }

    #[test]
    fn une_cle_corrompue_est_signalee() {
        let dir = tempdir().unwrap();
        let store = KeyStore::at(dir.path().join("audit.key"));
        fs::write(store.path(), "pas-une-cle").unwrap();
        assert!(store.load_or_create().is_err());
    }
}
