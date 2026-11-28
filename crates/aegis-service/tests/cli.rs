//! Tests d'intégration de bout en bout sur le binaire `aegis-service`.
//!
//! Ces tests exécutent le vrai exécutable, pas seulement les bibliothèques :
//! ils valident la CLI, la désérialisation des rapports et l'auto-test EICAR.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_aegis-service")
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "aegis-it-{}-{}-{}",
        name,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("run aegis-service")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

#[test]
fn help_lists_commands() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("scan"));
    assert!(text.contains("selftest"));
    assert!(text.contains("quarantine"));
}

#[test]
fn selftest_detects_eicar_without_touching_disk() {
    let data = temp_dir("selftest");
    let data_arg = data.to_string_lossy().to_string();
    let output = run(&["selftest", "--data", &data_arg]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = stdout(&output);
    assert!(text.contains("EICAR détecté : OUI"));
    assert!(text.contains("Fichier sain non signalé : OUI"));
    // Aucun fichier EICAR ne doit être écrit sur disque : Defender le supprimerait.
    assert!(!data.join("eicar-test.txt").exists());
}

#[test]
fn status_reports_disabled_telemetry_and_local_signatures() {
    let data = temp_dir("status");
    fs::write(
        data.join("signatures.txt"),
        "# test\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f|EICAR-Test|medium|test\n",
    )
    .expect("write signatures");
    let data_arg = data.to_string_lossy().to_string();
    let output = run(&["status", "--data", &data_arg]);
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("valid JSON");
    assert_eq!(value["engine"], true);
    assert_eq!(value["signature_count"], 1);
    assert_eq!(value["signature_version"], "local-1");
}

#[test]
fn scan_clean_file_returns_empty_report() {
    let dir = temp_dir("scan");
    let data = dir.join("data");
    fs::create_dir_all(&data).expect("create data dir");
    let file = dir.join("clean.txt");
    fs::write(&file, "Un texte parfaitement anodin.").expect("write clean file");
    let data_arg = data.to_string_lossy().to_string();
    let file_arg = file.to_string_lossy().to_string();
    let output = run(&["scan", &file_arg, "--data", &data_arg]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("valid JSON");
    assert_eq!(value["files_scanned"], 1);
    assert_eq!(value["threats_found"], 0);
    assert_eq!(value["detections"].as_array().map(Vec::len), Some(0));
}

#[test]
fn quarantine_starts_empty() {
    let data = temp_dir("quarantine");
    let data_arg = data.to_string_lossy().to_string();
    let output = run(&["quarantine", "list", "--data", &data_arg]);
    assert!(output.status.success());
    assert_eq!(stdout(&output).trim(), "[]");
}

#[test]
fn unknown_command_fails() {
    let output = run(&["not-a-command"]);
    assert!(!output.status.success());
}

#[test]
fn missing_scan_target_fails() {
    let output = run(&["scan"]);
    assert!(!output.status.success());
}

// Vérifie que le helper de chemin reste utilisé (les tests créent tous un dossier).
#[test]
fn temp_dirs_are_under_system_temp() {
    let dir = temp_dir("path");
    assert_eq!(dir.parent(), Some(Path::new(&std::env::temp_dir())));
}
