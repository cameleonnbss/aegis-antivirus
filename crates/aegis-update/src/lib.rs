//! `aegis-update` — chaîne de mise à jour signée de la base de signatures.
//!
//! Un flux publié contient trois fichiers :
//! - `manifest.json` — description du flux (version, nombre de règles, empreinte) ;
//! - `manifest.sig` — signature Ed25519 détachée du manifeste, en hexadécimal ;
//! - `signatures.txt` — base au format `sha256|nom|gravite|categorie`.
//!
//! Rien n'est appliqué avant vérification de la signature, de l'empreinte et du
//! format. L'application est atomique (écriture temporaire puis `rename`) et la
//! version précédente est conservée pour un retour arrière.
//!
//! La récupération HTTP n'est pas implémentée ici : le service alimente un cache
//! local et le présente comme un répertoire de flux (`DirSource`).

#![forbid(unsafe_code)]

pub mod manifest;
pub mod updater;

pub use manifest::{
    validate_feed, verify_manifest, Manifest, Version, FEED_FILE, MANIFEST_FILE, MANIFEST_SCHEMA,
    MANIFEST_SIG_FILE, MAX_FEED_BYTES, MAX_MANIFEST_BYTES,
};
pub use updater::{AppliedFeed, DirSource, FeedSource, FeedUpdater, UpdateChannel, UpdateState};

/// Version du crate, exposée dans l'interface.
pub const UPDATE_CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");
