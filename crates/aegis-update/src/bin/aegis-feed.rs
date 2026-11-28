//! Publication d'un flux de signatures signé (Ed25519).
//!
//! ```text
//! aegis-feed keygen data/update/keys
//! aegis-feed sign data/signatures.txt 0.2.1 data/update/feed data/update/keys/aegis-feed.sk
//! aegis-feed show data/update/feed
//! ```

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;

use aegis_update::manifest::{
    feed_sha256, validate_feed, Manifest, Version, FEED_FILE, MANIFEST_FILE, MANIFEST_SCHEMA,
    MANIFEST_SIG_FILE,
};

const SECRET_FILE: &str = "aegis-feed.sk";
const PUBLIC_FILE: &str = "trusted.pub";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        usage();
        std::process::exit(1);
    }
    let result = match args[0].as_str() {
        "keygen" => keygen(Path::new(&args[1]), args.get(2).map(Path::new)),
        "sign" => sign(&args),
        "show" => show(Path::new(&args[1])),
        other => Err(format!("commande inconnue : {other}")),
    };
    if let Err(error) = result {
        eprintln!("erreur : {error}");
        std::process::exit(1);
    }
}

fn usage() {
    println!("aegis-feed — publication du flux de signatures");
    println!();
    println!("aegis-feed keygen <répertoire> [--existing <clé privée>]");
    println!("aegis-feed sign <flux.txt> <version> <répertoire de sortie> <clé privée>");
    println!("aegis-feed show <répertoire du flux>");
}

fn keygen(directory: &Path, existing: Option<&Path>) -> Result<(), String> {
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let key = match existing {
        Some(path) => read_signing_key(path)?,
        None => SigningKey::generate(&mut OsRng),
    };
    let secret = directory.join(SECRET_FILE);
    let public = directory.join(PUBLIC_FILE);
    fs::write(&secret, format!("{}\n", hex::encode(key.to_bytes())))
        .map_err(|error| error.to_string())?;
    fs::write(
        &public,
        format!("{}\n", hex::encode(key.verifying_key().to_bytes())),
    )
    .map_err(|error| error.to_string())?;
    println!("clé privée  : {}", secret.display());
    println!("clé publique: {}", public.display());
    println!();
    println!("Copiez la clé publique dans data/update/trusted.pub du poste à mettre à jour.");
    Ok(())
}

fn sign(args: &[String]) -> Result<(), String> {
    if args.len() < 5 {
        usage();
        return Err("arguments manquants pour sign".to_string());
    }
    let feed = fs::read(&args[1]).map_err(|error| error.to_string())?;
    let version = args[2].trim().to_string();
    Version::parse(&version).map_err(|error| error.to_string())?;
    let output = Path::new(&args[3]);
    let key = read_signing_key(Path::new(&args[4]))?;

    let rule_count = validate_feed(&feed).map_err(|error| error.to_string())?;
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA,
        version: version.clone(),
        published_at: Utc::now(),
        feed_sha256: feed_sha256(&feed),
        feed_bytes: feed.len() as u64,
        rule_count,
        notes: None,
    };
    let json = serde_json::to_vec_pretty(&manifest).map_err(|error| error.to_string())?;
    fs::create_dir_all(output).map_err(|error| error.to_string())?;
    fs::write(output.join(FEED_FILE), &feed).map_err(|error| error.to_string())?;
    fs::write(output.join(MANIFEST_FILE), &json).map_err(|error| error.to_string())?;
    fs::write(
        output.join(MANIFEST_SIG_FILE),
        format!("{}\n", hex::encode(key.sign(&json).to_bytes())),
    )
    .map_err(|error| error.to_string())?;

    println!(
        "flux signé : version {version}, {rule_count} règle(s), {} octets → {}",
        feed.len(),
        output.display()
    );
    Ok(())
}

fn show(directory: &Path) -> Result<(), String> {
    let bytes = fs::read(directory.join(MANIFEST_FILE)).map_err(|error| error.to_string())?;
    let manifest = Manifest::parse(&bytes).map_err(|error| error.to_string())?;
    println!("version    : {}", manifest.version);
    println!("publié le  : {}", manifest.published_at);
    println!("règles     : {}", manifest.rule_count);
    println!("octets     : {}", manifest.feed_bytes);
    println!("empreinte  : {}", manifest.feed_sha256);
    Ok(())
}

fn read_signing_key(path: &Path) -> Result<SigningKey, String> {
    let raw = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let decoded =
        hex::decode(raw.trim()).map_err(|_| "clé privée hexadécimale attendue".to_string())?;
    let seed: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| format!("clé de {} octets, 32 attendus", decoded.len()))?;
    Ok(SigningKey::from_bytes(&seed))
}
