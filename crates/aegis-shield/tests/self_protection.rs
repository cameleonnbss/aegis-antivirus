//! Tests d'intégration de `aegis-shield`.
//!
//! Ces tests exercent le crate comme le ferait un composant externe : à
//! travers son API publique uniquement. Ils couvrent les scénarios qui
//! comptent pour un antivirus en production — altération d'une règle,
//! troncature du journal, pilotage de l'API par un autre processus — plutôt
//! que les détails internes de chaque module.
//!
//! Aucun de ces tests n'écrit la chaîne EICAR sur disque : le crate ne fait
//! pas d'analyse de malware, il protège les fichiers du moteur, et les règles
//! de détection y sont représentées par du texte arbitraire.

use std::fs;
use std::path::Path;

use aegis_shield::audit::{AuditKey, AuditLog};
use aegis_shield::integrity::{build_manifest, verify_manifest, ManifestBuilder};
use aegis_shield::token::TokenStore;

/// Crée une arborescence de règles simulant le répertoire de données.
fn fake_data_dir(root: &Path) {
    fs::create_dir_all(root.join("rules/behavior")).unwrap();
    fs::write(
        root.join("rules/aegis.yar"),
        "rule demo { meta: severity = \"high\" condition: true }",
    )
    .unwrap();
    fs::write(root.join("rules/behavior/baseline.json"), "{\"rules\":[]}").unwrap();
    fs::write(root.join("signatures.txt"), "aabb|malware|high|test\n").unwrap();
}

#[test]
fn scenario_regle_alteree_detectionnee() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fake_data_dir(&data);

    let manifest = build_manifest(
        &data,
        &[data.join("rules/aegis.yar"), data.join("signatures.txt")],
    )
    .unwrap();
    assert!(verify_manifest(&manifest, &data, &[]).unwrap().intact);

    // Un attaquant remplace la règle par une règle inoffensive.
    fs::write(
        data.join("rules/aegis.yar"),
        "rule demo { meta: severity = \"info\" condition: true }",
    )
    .unwrap();

    let report = verify_manifest(&manifest, &data, &[]).unwrap();
    assert!(!report.intact, "la modification doit être détectée");
    assert!(report
        .anomalies()
        .iter()
        .any(|anomaly| anomaly.contains("rules/aegis.yar")));
}

#[test]
fn scenario_regle_ajoutee_detectionnee() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fake_data_dir(&data);

    let manifest = ManifestBuilder::new(&data)
        .with_directory(&data.join("rules"))
        .unwrap()
        .build();

    // règle plantée, chargée par le moteur qui ne filtre pas sur le nom.
    fs::write(
        data.join("rules/regle-plantee.yar"),
        "rule planted { condition: true }",
    )
    .unwrap();

    let files = vec![data.join("rules/regle-plantee.yar")];
    let report = verify_manifest(&manifest, &data, &files).unwrap();
    assert!(!report.intact);
    assert_eq!(report.unexpected.len(), 1);
}

#[test]
fn scenario_journal_tronque_detectionne() {
    let dir = tempfile::tempdir().unwrap();
    let key = AuditKey::from_bytes([0x7fu8; 32]);
    let log_path = dir.path().join("runtime/audit.log");
    let head_path = dir.path().join("runtime/audit.head");

    let mut log = AuditLog::open(&log_path, &head_path, key).unwrap();
    for index in 0..20 {
        log.append("event", &format!("événement {index}")).unwrap();
    }
    assert!(log.verify_with_head().unwrap().intact);

    // Troncature : les cinq dernières entrées disparaissent.
    let content = fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    fs::write(&log_path, lines[..15].join("\n")).unwrap();

    let report = log.verify_with_head().unwrap();
    assert!(!report.intact, "la troncature doit être détectée");
    assert!(report.reason.unwrap().contains("tronqué"));
}

#[test]
fn scenario_api_refusee_sans_jeton() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();

    let store = TokenStore::in_data_dir(&data);
    let token = store.issue().unwrap();

    // Un appelant qui ne connaît pas le jeton est refusé.
    assert!(!token.verify("0000000000000000000000000000000000000000000000000000000000000000"));
    // L'appelant légitime est accepté.
    assert!(token.verify(&store.load().unwrap().to_hex()));
}

#[test]
fn scenario_jeton_unique_par_execution() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let store = TokenStore::in_data_dir(&data);

    let first = store.issue().unwrap();
    let second = store.issue().unwrap();
    assert_ne!(first, second, "chaque exécution doit avoir son jeton");
    assert!(!first.verify(&second.to_hex()));
}

#[test]
fn scenario_manifeste_survit_a_un_redemarrage() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fake_data_dir(&data);

    let manifest = build_manifest(
        &data,
        &[data.join("rules/aegis.yar"), data.join("signatures.txt")],
    )
    .unwrap();

    // Un second processus relit le manifeste depuis le disque et vérifie.
    let manifest_path = dir.path().join("manifest.json");
    aegis_shield::integrity::write_manifest(&manifest_path, &manifest).unwrap();
    let reloaded = aegis_shield::integrity::read_manifest(&manifest_path).unwrap();

    let report = verify_manifest(&reloaded, &data, &[]).unwrap();
    assert!(report.intact);
    assert_eq!(report.manifest_root, report.computed_root);
}
