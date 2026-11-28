//! `aegis-shield` — auto-protection du service Aegis.
//!
//! # Ce que ce crate protège
//!
//! Le moteur Aegis est sûr dans la mesure où sa base de règles l'est. Trois
//! chemins d'attaque restent ouverts sur une installation typicale :
//!
//! | Attaque | Effet | Module |
//! |---|---|---|
//! | Modification d'un fichier de règles | la règle qui vise l'attaquant disparaît | [`integrity`] |
//! | Modification de la base de signatures | les empreintes malveillantes sont retirées | [`integrity`] |
//! | Écrasement du binaire | le moteur ne bloque plus rien | [`selfcheck`] |
//! | Pilotage de l'API locale par un autre processus | l'antivirus est désarmé | [`token`] |
//! | Effacement du journal d'audit | la trace de l'incident disparaît | [`audit`] |
//!
//! # Ce que ce crate ne protège pas
//!
//! Un antivirus qui tourne avec les droits de l'utilisateur et dont les
//! fichiers sont modifiables par cet utilisateur est un antivirus à moitié
//! protégé. Ce crate **détecte** l'altération ; il ne l'empêche pas. Pour
//! empêcher, il faut un service sous un compte dédié avec des ACL
//! restrictives (lot W4 de `docs/ROADMAP.md`).
//!
//! Ce module est donc une auto-protection **au sens de la détection**, et sa
//! documentation doit le dire sans détour. La frontière de confiance est
//! explicite : ce qui est protégé, ce qui ne l'est pas, et pourquoi.
//!
//! # Usage
//!
//! ```no_run
//! use aegis_shield::audit::AuditKey;
//! use aegis_shield::audit::AuditLog;
//! use aegis_shield::token::TokenStore;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let data_dir = std::path::Path::new("./data");
//!
//! // 1. Journal d'audit chaîné.
//! let key = AuditKey::from_bytes([0x2a; 32]);
//! let mut log = AuditLog::open(
//!     &data_dir.join("runtime/audit.log"),
//!     &data_dir.join("runtime/audit.head"),
//!     key,
//! )?;
//! log.append("startup", "service démarré")?;
//!
//! // 2. Jeton d'API propre à cette exécution.
//! let store = TokenStore::in_data_dir(data_dir);
//! let token = store.issue()?;
//! # Ok(())
//! # }
//! ```
//!
//! # Dépendances
//!
//! Aucune dépendance hors [`serde`], [`sha2`], [`hex`], [`chrono`], [`rand`],
//! [`subtle`] et [`thiserror`] — toutes déjà présentes dans le graphe du
//! projet. En particulier, pas de dépendance à `windows` ou `winapi` : ce
//! crate compile donc sur les trois plateformes cibles sans adaptation.
//!
//! [`serde`]: https://crates.io/crates/serde
//! [`sha2`]: https://crates.io/crates/sha2
//! [`hex`]: https://crates.io/crates/hex
//! [`chrono`]: https://crates.io/crates/chrono
//! [`rand`]: https://crates.io/crates/rand
//! [`subtle`]: https://crates.io/crates/subtle
//! [`thiserror`]: https://crates.io/crates/thiserror

#![forbid(unsafe_code)]

pub mod audit;
pub mod hmac;
pub mod integrity;
pub mod selfcheck;
pub mod token;

pub use audit::{AuditEntry, AuditError, AuditKey, AuditLog, ChainVerification, KeyStore};
pub use integrity::{
    build_manifest, read_manifest, verify_manifest, write_manifest, FileDigest, IntegrityError,
    IntegrityManifest, IntegrityReport, ManifestBuilder, ManifestSigner,
};
pub use selfcheck::{
    check_against, current_exe, current_fingerprint, fingerprint, read_fingerprint, verify_file,
    write_fingerprint, BinaryFingerprint, SelfCheck,
};
pub use token::{ApiToken, TokenError, TokenStore, TOKEN_BYTES};

/// Version du crate, exposée dans l'interface et dans la sortie de diagnostic.
pub const SHIELD_CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// État de santé de l'auto-protection, tel que présenté dans l'interface.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShieldStatus {
    /// Vrai si la chaîne du journal d'audit est intacte.
    pub audit_intact: bool,
    /// Nombre d'entrées au journal.
    pub audit_entries: u64,
    /// Vrai si l'intégrité des fichiers critiques est conforme.
    pub integrity_intact: bool,
    /// Écarts d'intégrité détectés, en clair.
    pub integrity_anomalies: Vec<String>,
    /// Vrai si un jeton d'API est présent pour cette exécution.
    pub token_issued: bool,
    /// Vrai si le binaire correspond à sa référence.
    pub binary_intact: bool,
}

impl ShieldStatus {
    /// Vrai si tous les contrôles sont au vert.
    pub fn is_healthy(&self) -> bool {
        self.audit_intact && self.integrity_intact && self.token_issued && self.binary_intact
    }

    /// Résumé en une ligne.
    pub fn summary(&self) -> String {
        if self.is_healthy() {
            return "Auto-protection active".to_string();
        }
        let mut problems = Vec::new();
        if !self.audit_intact {
            problems.push("journal d'audit rompu");
        }
        if !self.integrity_intact {
            problems.push("intégrité des règles compromise");
        }
        if !self.token_issued {
            problems.push("aucun jeton d'API");
        }
        if !self.binary_intact {
            problems.push("binaire modifié");
        }
        problems.join(" ; ")
    }
}
