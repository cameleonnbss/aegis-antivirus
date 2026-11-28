"use strict";

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

const state = {
  view: "dashboard",
  status: null,
  settings: null,
  proxy: "",
};

const viewTitles = {
  dashboard: "Vue d'ensemble",
  scan: "Analyse",
  quarantine: "Quarantaine",
  network: "Réseau",
  events: "Journaux",
  processes: "Processus",
  rules: "Règles",
  settings: "Paramètres",
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} o`;
  const units = ["Ko", "Mo", "Go"];
  let number = value / 1024;
  let index = 0;
  while (number >= 1024 && index < units.length - 1) {
    number /= 1024;
    index += 1;
  }
  return `${number.toFixed(1)} ${units[index]}`;
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString("fr-FR", {
    day: "2-digit", month: "2-digit", year: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

function verdictBadge(verdict) {
  if (!verdict) return "—";
  const key = typeof verdict === "string" ? verdict : Object.keys(verdict)[0];
  const label = { Clean: "sain", Suspicious: "suspect", Malicious: "menace", Skipped: "ignoré" }[key] || key;
  return `<span class="badge ${key.toLowerCase()}">${escapeHtml(label)}</span>`;
}

function actionBadge(action) {
  if (!action) return "—";
  const key = String(action);
  return `<span class="badge ${key.toLowerCase()}">${escapeHtml(key)}</span>`;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    method: options.method || "GET",
    headers: {
      "X-Aegis-Client": "aegis-ui",
      ...(options.body ? { "Content-Type": "application/json" } : {}),
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function showMessage(element, text, ok = true) {
  element.hidden = false;
  element.className = `message ${ok ? "ok" : "err"}`;
  element.textContent = text;
}

function setView(name) {
  state.view = name;
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  $$(".view").forEach((section) => section.classList.toggle("active", section.id === `view-${name}`));
  $("#view-title").textContent = viewTitles[name] || name;
  loadView(name);
}

async function loadView(name) {
  try {
    if (name === "dashboard") await loadDashboard();
    if (name === "quarantine") await loadQuarantine();
    if (name === "network") await loadNetwork();
    if (name === "events") await loadEvents();
    if (name === "processes") await loadProcesses();
    if (name === "rules") await loadRules();
    if (name === "settings") await loadSettings();
  } catch (error) {
    console.error(error);
  }
}

async function loadStatus() {
  const status = await api("/api/status");
  const settings = await api("/api/settings");
  state.status = status;
  state.settings = settings;
  const ok = status.engine
    && (!settings.realtime_enabled || status.realtime)
    && (!settings.network_enabled || status.network);
  const fullyEnabled = settings.realtime_enabled && settings.network_enabled;
  $("#status-dot").className = `status-dot ${ok ? "ok" : "bad"}`;
  $("#status-label").textContent = ok
    ? (fullyEnabled ? "Protection active" : "Protection configurée")
    : "Protection partielle";

  const mark = (value) => {
    const element = value ? "Activée" : "Désactivée";
    return `<span class="${value ? "ok" : "bad"}">${element}</span>`;
  };
  $("#card-engine").innerHTML = mark(status.engine);
  $("#card-realtime").innerHTML = mark(status.realtime);
  $("#card-network").innerHTML = mark(status.network);
  $("#card-blocked").textContent = String(status.threats_blocked ?? 0);
  $("#card-signatures").textContent = `${status.signature_count || 0} signatures · ${status.signature_version || "—"}`;
  $("#card-watch").textContent = status.realtime ? "Surveillance en cours" : "Surveillance désactivée";
  $("#card-proxy").textContent = "Proxy local 127.0.0.1";
  $("#card-mode").textContent = status.mode === "Observe" ? "Mode observation" : "Mode protection";
  return status;
}

async function loadDashboard() {
  await loadStatus();
  const data = await api("/api/events");
  const events = data.events || [];
  const decisions = data.decisions || [];
  const container = $("#recent-events");
  if (!events.length && !decisions.length) {
    container.className = "empty";
    container.textContent = "Aucun événement pour le moment.";
    return;
  }
  container.className = "";
  container.innerHTML = `<table><thead><tr><th>Heure</th><th>Type</th><th>Cible</th><th>Action</th></tr></thead><tbody>
    ${decisions.slice(0, 8).map((item) => `<tr>
      <td class="mono">${escapeHtml(formatDate(item.timestamp))}</td>
      <td>${escapeHtml(item.reason)}</td>
      <td class="path">${escapeHtml(item.target)}</td>
      <td>${actionBadge(item.action)}</td>
    </tr>`).join("")}
    ${events.filter((event) => event.Log).slice(0, 5).map((event) => `<tr>
      <td class="mono">—</td><td>Journal</td><td>${escapeHtml(event.Log.message)}</td><td>—</td>
    </tr>`).join("")}
  </tbody></table>`;
}

async function runScan() {
  const path = $("#scan-path").value.trim();
  const message = $("#scan-message");
  if (!path) {
    showMessage(message, "Indiquez un chemin à analyser.", false);
    return;
  }
  const button = $("#scan-btn");
  button.disabled = true;
  button.textContent = "Analyse en cours…";
  showMessage(message, "Analyse en cours, veuillez patienter.", true);
  try {
    const report = await api("/api/scan", { method: "POST", body: { path } });
    $("#report-meta").textContent = `${report.id.slice(0, 8)} · ${formatDate(report.finished_at)}`;
    $("#sum-files").textContent = String(report.files_scanned ?? 0);
    $("#sum-threats").textContent = String(report.threats_found ?? 0);
    $("#sum-bytes").textContent = formatBytes(report.bytes_scanned);
    $("#sum-skipped").textContent = String(report.skipped ?? 0);

    const table = $("#report-table");
    if (!report.detections || !report.detections.length) {
      table.className = "empty";
      table.textContent = "Aucun signalement.";
    } else {
      table.className = "";
      table.innerHTML = `<table><thead><tr><th>Verdict</th><th>Gravité</th><th>Chemin</th><th>Règle</th></tr></thead><tbody>
        ${report.detections.map((detection) => {
          const threat = detection.threats[0];
          return `<tr>
            <td>${verdictBadge(detection.verdict)}</td>
            <td>${escapeHtml(threat ? threat.severity : "—")}</td>
            <td class="path">${escapeHtml(detection.path)}</td>
            <td class="mono">${escapeHtml(threat ? threat.rule_id : "—")}</td>
          </tr>`;
        }).join("")}
      </tbody></table>`;
    }
    showMessage(message, `Analyse terminée : ${report.files_scanned} fichier(s), ${report.threats_found} signalement(s).`, true);
    await loadStatus();
  } catch (error) {
    showMessage(message, `Échec : ${error.message}`, false);
  } finally {
    button.disabled = false;
    button.textContent = "Lancer l'analyse";
  }
}

async function runSelfTest() {
  const message = $("#scan-message");
  showMessage(message, "Auto-test EICAR en mémoire en cours…", true);
  try {
    const result = await api("/api/selftest", { method: "POST" });
    showMessage(message, result.passed
      ? "Auto-test réussi : EICAR détecté et fichier sain accepté."
      : "Auto-test échoué.", result.passed);
  } catch (error) {
    showMessage(message, `Échec : ${error.message}`, false);
  }
}

async function loadQuarantine() {
  const data = await api("/api/quarantine");
  const entries = data.entries || [];
  const container = $("#quarantine-table");
  if (!entries.length) {
    container.className = "empty";
    container.textContent = "Aucun fichier en quarantaine.";
    return;
  }
  container.className = "";
  const destination = $("#restore-dest").value.trim() || "./data/restored";
  container.innerHTML = `<table><thead><tr><th>Date</th><th>Menace</th><th>Chemin d'origine</th><th>Taille</th><th></th></tr></thead><tbody>
    ${entries.map((entry) => `<tr>
      <td class="mono">${escapeHtml(formatDate(entry.quarantined_at))}</td>
      <td>${escapeHtml(entry.threat_name)}</td>
      <td class="path">${escapeHtml(entry.original_path)}</td>
      <td class="mono">${formatBytes(entry.size_bytes)}</td>
      <td><button class="link" data-restore="${escapeHtml(entry.id)}" data-dest="${escapeHtml(destination)}">Restaurer</button>
          <button class="link danger" data-delete="${escapeHtml(entry.id)}">Supprimer</button></td>
    </tr>`).join("")}
  </tbody></table>`;

  $$("[data-restore]").forEach((button) => button.addEventListener("click", async () => {
    try {
      await api("/api/quarantine/restore", {
        method: "POST",
        body: { id: button.dataset.restore, destination: button.dataset.dest },
      });
      await loadQuarantine();
    } catch (error) {
      window.alert(`Restauration impossible : ${error.message}`);
    }
  }));
  $$("[data-delete]").forEach((button) => button.addEventListener("click", async () => {
    if (!window.confirm("Supprimer définitivement cette entrée ?")) return;
    try {
      await api("/api/quarantine/delete", { method: "POST", body: { id: button.dataset.delete } });
      await loadQuarantine();
    } catch (error) {
      window.alert(`Suppression impossible : ${error.message}`);
    }
  }));
}

async function loadNetwork() {
  const data = await api("/api/network");
  state.proxy = data.proxy || "—";
  $("#proxy-address").textContent = state.proxy;
  const events = data.events || [];
  $("#blocked-count").textContent = String(data.blocked ?? events.filter((event) => event.action === "Block").length);
  const container = $("#network-table");
  if (!events.length) {
    container.className = "empty";
    container.textContent = "Aucune connexion observée.";
    return;
  }
  container.className = "";
  container.innerHTML = `<table><thead><tr><th>Heure</th><th>Domaine</th><th>Direction</th><th>Action</th><th>Motif</th></tr></thead><tbody>
    ${events.slice().reverse().slice(0, 50).map((event) => `<tr>
      <td class="mono">${escapeHtml(formatDate(event.timestamp))}</td>
      <td class="mono">${escapeHtml(event.domain)}</td>
      <td>${escapeHtml(event.direction)}</td>
      <td>${actionBadge(event.action)}</td>
      <td>${escapeHtml(event.reason)}</td>
    </tr>`).join("")}
  </tbody></table>`;
}

async function loadEvents() {
  const data = await api("/api/events");
  const decisions = data.decisions || [];
  const container = $("#events-table");
  if (!decisions.length) {
    container.className = "empty";
    container.textContent = "Aucune décision enregistrée.";
    return;
  }
  container.className = "";
  container.innerHTML = `<table><thead><tr><th>Heure</th><th>Cible</th><th>Action</th><th>Motif</th></tr></thead><tbody>
    ${decisions.slice().reverse().slice(0, 80).map((item) => `<tr>
      <td class="mono">${escapeHtml(formatDate(item.timestamp))}</td>
      <td class="path">${escapeHtml(item.target)}</td>
      <td>${actionBadge(item.action)}</td>
      <td>${escapeHtml(item.reason)}</td>
    </tr>`).join("")}
  </tbody></table>`;
}

async function loadSettings() {
  const data = await api("/api/settings");
  $("#setting-observe").checked = data.mode === "Observe";
  $("#setting-quarantine").checked = !!data.auto_quarantine;
  $("#setting-realtime").checked = !!data.realtime_enabled;
  $("#setting-network").checked = !!data.network_enabled;
  $("#setting-telemetry").checked = false;
}

async function saveSettings() {
  const message = $("#settings-message");
  const payload = {
    mode: $("#setting-observe").checked ? "observe" : "protect",
    auto_quarantine: $("#setting-quarantine").checked,
    realtime_enabled: $("#setting-realtime").checked,
    network_enabled: $("#setting-network").checked,
  };
  try {
    await api("/api/settings", { method: "POST", body: payload });
    showMessage(message, "Paramètres appliqués.", true);
    await loadStatus();
  } catch (error) {
    showMessage(message, `Échec : ${error.message}`, false);
  }
}

async function loadProcesses() {
  const data = await api("/api/processes");
  const processes = data.processes || [];
  const container = $("#processes-table");
  if (!processes.length) {
    container.className = "empty";
    container.textContent = "Aucun processus accessible.";
    return;
  }
  container.className = "";
  container.innerHTML = `<table><thead><tr><th>PID</th><th>Nom</th><th>Parent</th><th>CPU</th><th>Mémoire</th><th>Évaluation</th></tr></thead><tbody>
    ${processes.slice(0, 200).map((process) => `<tr>
      <td class="mono">${escapeHtml(process.pid)}</td>
      <td>${escapeHtml(process.name)}</td>
      <td class="mono">${escapeHtml(process.parent_pid ?? "—")}</td>
      <td class="mono">${Number(process.cpu_percent || 0).toFixed(1)}%</td>
      <td class="mono">${formatBytes(process.memory_bytes)}</td>
      <td>${process.suspicious ? `<span class="badge suspicious">à vérifier</span> ${escapeHtml(process.reason || "")}` : `<span class="badge clean">normal</span>`}</td>
    </tr>`).join("")}
  </tbody></table>`;
}

async function loadRules() {
  const data = await api("/api/rules");
  $("#yara-files").textContent = String(data.yara_files ?? 0);
  $("#behavior-rules").textContent = String(data.count ?? 0);
  const rules = data.rules || [];
  const container = $("#rules-table");
  if (!rules.length) {
    container.className = "empty";
    container.textContent = "Aucune règle comportementale chargée.";
    return;
  }
  container.className = "";
  container.innerHTML = `<table><thead><tr><th>Identifiant</th><th>Titre</th><th>Gravité</th><th>Déclencheur</th><th>Action</th></tr></thead><tbody>
    ${rules.map((rule) => `<tr>
      <td class="mono">${escapeHtml(rule.id)}</td>
      <td>${escapeHtml(rule.title)}</td>
      <td>${escapeHtml(rule.severity)}</td>
      <td class="mono">${escapeHtml(JSON.stringify(rule.trigger))}</td>
      <td>${actionBadge(rule.action)}</td>
    </tr>`).join("")}
  </tbody></table>`;
}

function bind() {
  $$(".nav-item").forEach((item) => item.addEventListener("click", () => setView(item.dataset.view)));
  $("#refresh-btn").addEventListener("click", () => loadDashboard());
  $("#scan-btn").addEventListener("click", runScan);
  $("#scan-path").addEventListener("keydown", (event) => { if (event.key === "Enter") runScan(); });
  $$("[data-path]").forEach((chip) => chip.addEventListener("click", () => {
    $("#scan-path").value = chip.dataset.path;
    runScan();
  }));
  $("#eicar-selftest").addEventListener("click", runSelfTest);
  $("#quarantine-refresh").addEventListener("click", loadQuarantine);
  $("#network-refresh").addEventListener("click", loadNetwork);
  $("#events-refresh").addEventListener("click", loadEvents);
  $("#processes-refresh").addEventListener("click", loadProcesses);
  $("#rules-refresh").addEventListener("click", loadRules);
  $("#settings-save").addEventListener("click", saveSettings);
  $("#signatures-reload").addEventListener("click", async () => {
    const message = $("#settings-message");
    try {
      const result = await api("/api/signatures/reload", { method: "POST" });
      showMessage(message, `Signatures rechargées : ${result.signatures ?? "—"}.`, true);
      await loadStatus();
    } catch (error) {
      showMessage(message, `Échec : ${error.message}`, false);
    }
  });
}

bind();
setView("dashboard");
setInterval(() => {
  if (state.view === "dashboard") loadStatus().catch(() => {});
}, 5000);
