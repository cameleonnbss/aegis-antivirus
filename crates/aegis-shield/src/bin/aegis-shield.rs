//! `aegis-shield` — outil de diagnostic de l'auto-protection.
//!
//! Permet de vérifier, sans démarrer le service complet, que le journal
//! d'audit est intact, que les fichiers critiques n'ont pas bougé et que le
//! jeton d'API est en place. C'est l'outil à utiliser quand l'interface signale
//! un problème d'auto-protection.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aegis_shield::audit::{AuditKey, AuditLog};
use aegis_shield::integrity::{read_manifest, verify_manifest};
use aegis_shield::selfcheck::read_fingerprint;
use aegis_shield::token::TokenStore;

const USAGE: &str = "\
aegis-shield — diagnostic d'auto-protection Aegis

Usage :
  aegis-shield audit verify --data <répertoire> [--key <hex>]
  aegis-shield audit append --data <répertoire> --key <hex> --event <nom> --detail <texte>
  aegis-shield integrity verify --data <répertoire> [--manifest <fichier>]
  aegis-shield integrity build --data <répertoire> [--manifest <fichier>]
  aegis-shield token check --data <répertoire>
  aegis-shield token issue --data <répertoire>

Le répertoire de données contient normally :
  runtime/audit.log    journal chaîné
  runtime/audit.head   sceau de tête
  runtime/api-token    jeton de l'exécution courante
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("erreur : {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(group) = args.first() else {
        print!("{USAGE}");
        return Ok(ExitCode::from(2));
    };
    let Some(action) = args.get(1) else {
        print!("{USAGE}");
        return Ok(ExitCode::from(2));
    };

    match (group.as_str(), action.as_str()) {
        ("audit", "verify") => audit_verify(args),
        ("audit", "append") => audit_append(args),
        ("integrity", "verify") => integrity_verify(args),
        ("integrity", "build") => integrity_build(args),
        ("token", "check") => token_check(args),
        ("token", "issue") => token_issue(args),
        ("--help", _) | ("help", _) => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            eprintln!("commande inconnue : {group} {action}");
            print!("{USAGE}");
            Ok(ExitCode::from(2))
        }
    }
}

/// Extrait une option depuis les arguments.
fn option(args: &[String], name: &str) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            return args.get(index + 1).cloned();
        }
        index += 1;
    }
    None
}

/// Extrait l'option obligatoire, ou renvoie une erreur.
fn required(args: &[String], name: &str) -> Result<String, String> {
    option(args, name).ok_or_else(|| format!("option manquante : {name}"))
}

/// Répertoire des données, par défaut le répertoire courant.
fn data_dir(args: &[String]) -> PathBuf {
    option(args, "--data")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn audit_paths(data: &Path) -> (PathBuf, PathBuf) {
    (
        data.join("runtime").join("audit.log"),
        data.join("runtime").join("audit.head"),
    )
}

fn audit_verify(args: &[String]) -> Result<ExitCode, String> {
    let data = data_dir(args);
    let (log_path, head_path) = audit_paths(&data);
    if !log_path.exists() {
        return Err(format!("journal absent : {}", log_path.display()));
    }

    // Sans clé, seule la structure et le chaînage peuvent être contrôlés.
    // La clé est nécessaire pour recalculer les MAC.
    let key = match option(args, "--key") {
        Some(hex) => AuditKey::from_hex(&hex).map_err(|error| error.to_string())?,
        None => {
            return Err(
                "clé absente : le recalcul des MAC exige la clé de journal (--key <hex>)".into(),
            )
        }
    };

    let log = AuditLog::open(&log_path, &head_path, key).map_err(|error| error.to_string())?;
    let chain = log.verify_with_head().map_err(|error| error.to_string())?;
    println!("entrées : {}", chain.entries);
    if chain.intact {
        println!("chaîne : intacte");
        Ok(ExitCode::SUCCESS)
    } else {
        println!("chaîne : ROMPUE");
        if let Some(seq) = chain.broken_at {
            println!("première entrée fautive : {seq}");
        }
        if let Some(reason) = chain.reason {
            println!("raison : {reason}");
        }
        Ok(ExitCode::FAILURE)
    }
}

fn audit_append(args: &[String]) -> Result<ExitCode, String> {
    let data = data_dir(args);
    let (log_path, head_path) = audit_paths(&data);
    let key = AuditKey::from_hex(&required(args, "--key")?).map_err(|error| error.to_string())?;
    let event = required(args, "--event")?;
    let detail = option(args, "--detail").unwrap_or_default();

    let mut log = AuditLog::open(&log_path, &head_path, key).map_err(|error| error.to_string())?;
    let entry = log
        .append(&event, &detail)
        .map_err(|error| error.to_string())?;
    println!("entrée {} écrite (mac {})", entry.seq, entry.mac);
    Ok(ExitCode::SUCCESS)
}

fn integrity_manifest_path(args: &[String], data: &Path) -> PathBuf {
    option(args, "--manifest")
        .map(PathBuf::from)
        .unwrap_or_else(|| data.join("integrity").join("manifest.json"))
}

fn integrity_verify(args: &[String]) -> Result<ExitCode, String> {
    let data = data_dir(args);
    let manifest_path = integrity_manifest_path(args, &data);
    let manifest = read_manifest(&manifest_path).map_err(|error| error.to_string())?;
    let report = verify_manifest(&manifest, &data, &[]).map_err(|error| error.to_string())?;

    println!("fichiers surveillés : {}", manifest.files.len());
    println!("racine de référence : {}", report.manifest_root);
    println!("racine calculée    : {}", report.computed_root);
    if report.intact {
        println!("intégrité : conforme");
        Ok(ExitCode::SUCCESS)
    } else {
        println!("intégrité : COMPROMISE");
        for anomaly in report.anomalies() {
            println!("  - {anomaly}");
        }
        Ok(ExitCode::FAILURE)
    }
}

fn integrity_build(args: &[String]) -> Result<ExitCode, String> {
    let data = data_dir(args);
    let manifest_path = integrity_manifest_path(args, &data);

    // Le moteur charge `data/rules/` et `data/rules/behavior/` : seuls ces
    // répertoires sont surveillés, pas un glob récursif qui signalerait des
    // fichiers jamais chargés par le service.
    let mut builder = aegis_shield::integrity::ManifestBuilder::new(&data);
    for directory in ["rules", "rules/behavior"] {
        let path = data.join(directory);
        if path.exists() {
            builder = builder
                .with_directory(&path)
                .map_err(|error| error.to_string())?;
        }
    }
    for file in ["signatures.txt", "signatures.sig"] {
        let path = data.join(file);
        if path.exists() {
            builder = builder
                .with_file(&path)
                .map_err(|error| error.to_string())?;
        }
    }

    let manifest = builder.build();
    aegis_shield::integrity::write_manifest(&manifest_path, &manifest)
        .map_err(|error| error.to_string())?;
    println!(
        "manifeste écrit : {} ({} fichiers)",
        manifest_path.display(),
        manifest.files.len()
    );
    println!("racine : {}", manifest.root_hash());
    Ok(ExitCode::SUCCESS)
}

fn token_check(args: &[String]) -> Result<ExitCode, String> {
    let data = data_dir(args);
    let store = TokenStore::in_data_dir(&data);
    match store.load() {
        Ok(_) => {
            println!("jeton : présent");
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            println!("jeton : absent ({error})");
            Ok(ExitCode::FAILURE)
        }
    }
}

fn token_issue(args: &[String]) -> Result<ExitCode, String> {
    let data = data_dir(args);
    let store = TokenStore::in_data_dir(&data);
    store.issue().map_err(|error| error.to_string())?;
    println!("jeton émis dans {}", store.path().display());
    Ok(ExitCode::SUCCESS)
}

/// Silence des avertissements sur les fonctions utilitaires non utilisées
/// quand la compilation conditionnelle retire un chemin.
#[allow(dead_code)]
fn _unused(path: &Path) -> bool {
    path.exists()
}

#[allow(dead_code)]
fn _unused_read_fingerprint() {
    let _ = read_fingerprint;
}
