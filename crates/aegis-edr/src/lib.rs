//! Inventaire local des processus, inspiré des EDR.
//!
//! Aucune remontée distante : les données restent dans le service local et
//! sont exposées uniquement à l'interface sur 127.0.0.1.

use serde::{Deserialize, Serialize};
use sysinfo::{Pid, Process, System};

/// Instantané d'un processus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub path: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub suspicious: bool,
    pub reason: Option<String>,
}

/// Moniteur de processus local.
#[derive(Debug, Default)]
pub struct ProcessMonitor {
    system: System,
}

impl ProcessMonitor {
    pub fn new() -> Self {
        Self {
            system: System::new_all(),
        }
    }

    /// Rafraîchit l'inventaire et renvoie un instantané trié par PID.
    pub fn snapshot(&mut self) -> Vec<ProcessSnapshot> {
        self.system
            .refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut processes: Vec<ProcessSnapshot> = self
            .system
            .processes()
            .values()
            .map(snapshot_from_process)
            .collect();
        processes.sort_by_key(|process| process.pid);
        processes
    }

    /// Processes présentant un indicateur de risque simple.
    pub fn suspicious(&mut self) -> Vec<ProcessSnapshot> {
        self.snapshot()
            .into_iter()
            .filter(|process| process.suspicious)
            .collect()
    }
}

fn snapshot_from_process(process: &Process) -> ProcessSnapshot {
    let name = process.name().to_string_lossy().to_string();
    let lower = name.to_ascii_lowercase();
    let mut suspicious = false;
    let mut reason = None;

    // Ces signs ne prouvent pas une infection : ils signalent une vérification
    // manuelle. Aucune action automatique n'est prise sur cette base.
    for marker in ["powershell", "wscript", "mshta", "rundll32", "cmd.exe"] {
        if lower.contains(marker) {
            suspicious = true;
            reason = Some(format!("interpréteur ou lanceur : {}", marker));
            break;
        }
    }

    ProcessSnapshot {
        pid: process.pid().as_u32(),
        parent_pid: process.parent().map(Pid::as_u32),
        name,
        path: process
            .exe()
            .map(|path| path.to_string_lossy().to_string())
            .unwrap_or_default(),
        cpu_percent: process.cpu_usage(),
        memory_bytes: process.memory(),
        suspicious,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_contains_current_process() {
        let mut monitor = ProcessMonitor::new();
        let processes = monitor.snapshot();
        assert!(!processes.is_empty());
        let current = std::process::id();
        assert!(processes.iter().any(|process| process.pid == current));
    }
}
