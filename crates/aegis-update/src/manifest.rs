//! Manifeste signé d'un flux de signatures.

use std::fmt;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use aegis_common::contract::SignatureInfo;
use aegis_common::AegisError;

/// Version de schéma acceptée pour un manifeste.
pub const MANIFEST_SCHEMA: u32 = 1;
/// Nom du manifeste publié dans un flux.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Nom de la signature détachée du manifeste (hexadécimal).
pub const MANIFEST_SIG_FILE: &str = "manifest.sig";
/// Nom de la base de signatures publiée dans un flux.
pub const FEED_FILE: &str = "signatures.txt";
/// Taille maximale d'un manifeste, en octets.
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Taille maximale d'une base de signatures, en octets.
pub const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;

const SEVERITIES: [&str; 6] = ["unknown", "info", "low", "medium", "high", "critical"];

/// Manifeste décrivant une version publiée de la base de signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Version de schéma ; doit valoir [`MANIFEST_SCHEMA`].
    pub schema: u32,
    /// Version publiée, au format `MAJEUR.MINEUR.CORRECTIF`.
    pub version: String,
    /// Date de publication.
    pub published_at: DateTime<Utc>,
    /// Empreinte SHA-256 de `signatures.txt`, en hexadécimal.
    pub feed_sha256: String,
    /// Taille exacte de `signatures.txt`, en octets.
    pub feed_bytes: u64,
    /// Nombre d'entrées contenues dans la base.
    pub rule_count: u32,
    /// Notes de version affichées dans l'interface.
    #[serde(default)]
    pub notes: Option<String>,
}

impl Manifest {
    /// Analyse et valide un manifeste, sans vérifier sa signature.
    pub fn parse(bytes: &[u8]) -> Result<Self, AegisError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(AegisError::LimitExceeded {
                message: format!(
                    "manifeste de {} octets, maximum {}",
                    bytes.len(),
                    MAX_MANIFEST_BYTES
                ),
            });
        }
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|error| AegisError::config(format!("manifeste illisible : {error}")))?;
        if manifest.schema != MANIFEST_SCHEMA {
            return Err(AegisError::config(format!(
                "schéma de manifeste {} non pris en charge, {} attendu",
                manifest.schema, MANIFEST_SCHEMA
            )));
        }
        Version::parse(&manifest.version)?;
        if !is_sha256_hex(&manifest.feed_sha256) {
            return Err(AegisError::InvalidSignature {
                message: "empreinte SHA-256 du flux absente ou invalide dans le manifeste"
                    .to_string(),
            });
        }
        if manifest.feed_bytes == 0 || manifest.feed_bytes > MAX_FEED_BYTES as u64 {
            return Err(AegisError::LimitExceeded {
                message: format!(
                    "taille de flux annoncée invalide : {} octets",
                    manifest.feed_bytes
                ),
            });
        }
        if manifest.rule_count == 0 {
            return Err(AegisError::InvalidSignature {
                message: "manifeste annonçant zéro règle : refusé".to_string(),
            });
        }
        Ok(manifest)
    }

    /// Métadonnées prêtes pour l'interface.
    pub fn signature_info(&self) -> SignatureInfo {
        SignatureInfo {
            version: self.version.clone(),
            built_at: self.published_at,
            rule_count: self.rule_count,
            sha256: self.feed_sha256.to_ascii_lowercase(),
        }
    }
}

/// Vérifie la signature Ed25519 détachée d'un manifeste, puis l'analyse.
///
/// Un flux dont la signature ne correspond pas à la clé de confiance ne produit
/// jamais de [`Manifest`] : aucune donnée non authentifiée n'atteint le moteur.
pub fn verify_manifest(
    bytes: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<Manifest, AegisError> {
    let key_bytes = decode_hex::<32>(public_key_hex, "clé publique")?;
    let signature_bytes = decode_hex::<64>(signature_hex, "signature")?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|error| AegisError::Crypto {
        message: format!("clé publique Ed25519 invalide : {error}"),
    })?;
    key.verify_strict(bytes, &Signature::from_bytes(&signature_bytes))
        .map_err(|_| AegisError::InvalidSignature {
            message: "manifeste non signé par la clé de confiance Aegis".to_string(),
        })?;
    Manifest::parse(bytes)
}

/// Valide le format d'une base de signatures et renvoie le nombre d'entrées.
///
/// Les règles appliquées sont exactement celles que le moteur impose au
/// chargement : une base acceptée ici ne peut pas faire échouer `SignatureDb`.
pub fn validate_feed(bytes: &[u8]) -> Result<u32, AegisError> {
    if bytes.len() > MAX_FEED_BYTES {
        return Err(AegisError::LimitExceeded {
            message: format!("flux de {} octets, maximum {}", bytes.len(), MAX_FEED_BYTES),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| AegisError::InvalidSignature {
        message: "flux de signatures non UTF-8".to_string(),
    })?;
    let mut count = 0u32;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() != 4 {
            return Err(AegisError::InvalidSignature {
                message: format!(
                    "ligne {} : 4 champs attendus, {} trouvés",
                    index + 1,
                    parts.len()
                ),
            });
        }
        if !is_sha256_hex(parts[0].trim()) {
            return Err(AegisError::InvalidSignature {
                message: format!("ligne {} : hash SHA-256 invalide", index + 1),
            });
        }
        if parts[1].trim().is_empty() {
            return Err(AegisError::InvalidSignature {
                message: format!("ligne {} : nom de menace vide", index + 1),
            });
        }
        let severity = parts[2].trim().to_ascii_lowercase();
        if !SEVERITIES.contains(&severity.as_str()) {
            return Err(AegisError::InvalidSignature {
                message: format!("ligne {} : gravité inconnue '{}'", index + 1, parts[2]),
            });
        }
        count += 1;
    }
    if count == 0 {
        return Err(AegisError::InvalidSignature {
            message: "flux sans aucune signature exploitable".to_string(),
        });
    }
    Ok(count)
}

/// Version ordonnée d'un flux (`MAJEUR.MINEUR.CORRECTIF[.BUILD]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Version {
    /// Composante majeure.
    pub major: u64,
    /// Composante mineure.
    pub minor: u64,
    /// Composante de correction.
    pub patch: u64,
    /// Numéro de construction optionnel, utilisé pour les republications.
    pub build: u64,
}

impl Version {
    /// Analyse une version. Deux composantes au minimum sont exigées.
    pub fn parse(raw: &str) -> Result<Self, AegisError> {
        let trimmed = raw.trim();
        let base = trimmed.split(['-', '+']).next().unwrap_or_default();
        let mut numbers = [0u64; 4];
        let mut seen = 0usize;
        for (index, part) in base.split('.').enumerate() {
            if index > 3 || part.is_empty() {
                return Err(invalid_version(raw));
            }
            numbers[index] = part.parse::<u64>().map_err(|_| invalid_version(raw))?;
            seen += 1;
        }
        if seen < 2 {
            return Err(invalid_version(raw));
        }
        Ok(Self {
            major: numbers[0],
            minor: numbers[1],
            patch: numbers[2],
            build: numbers[3],
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.build > 0 {
            write!(
                formatter,
                "{}.{}.{}.{}",
                self.major, self.minor, self.patch, self.build
            )
        } else {
            write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
        }
    }
}

fn invalid_version(raw: &str) -> AegisError {
    AegisError::config(format!(
        "version '{}' invalide : format MAJEUR.MINEUR[.CORRECTIF] attendu",
        raw.trim()
    ))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], AegisError> {
    let decoded = hex::decode(value.trim()).map_err(|_| AegisError::Crypto {
        message: format!("{label} : hexadécimal invalide"),
    })?;
    let length = decoded.len();
    decoded.try_into().map_err(|_| AegisError::Crypto {
        message: format!("{label} : {length} octets au lieu de {N}"),
    })
}

/// Empreinte SHA-256 d'un flux, en hexadécimal minuscule.
pub fn feed_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|Test-Un|medium|test";

    #[test]
    fn version_ordering_is_numeric() {
        let older = Version::parse("0.9.0").unwrap();
        let newer = Version::parse("0.10.0").unwrap();
        assert!(newer > older);
        assert_eq!(
            Version::parse("0.2").unwrap(),
            Version {
                major: 0,
                minor: 2,
                patch: 0,
                build: 0
            }
        );
        assert!(Version::parse("0.2.1.4").unwrap() > Version::parse("0.2.1").unwrap());
        assert!(Version::parse("nope").is_err());
        assert!(Version::parse("0").is_err());
    }

    #[test]
    fn validates_feed_format() {
        let feed = format!("# commentaire\n{LINE}\n");
        assert_eq!(validate_feed(feed.as_bytes()).unwrap(), 1);
        assert!(validate_feed(b"").is_err());
        assert!(validate_feed(b"pas|assez|champs").is_err());
        assert!(validate_feed(b"zz|nom|medium|test").is_err());
    }

    #[test]
    fn manifest_rejects_unknown_schema() {
        let json = br#"{"schema":9,"version":"1.0.0","published_at":"2026-01-01T00:00:00Z","feed_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","feed_bytes":10,"rule_count":1}"#;
        assert!(Manifest::parse(json).is_err());
    }
}
