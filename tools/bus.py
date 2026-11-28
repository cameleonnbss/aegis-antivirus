#!/usr/bin/env python3
"""Outil de coordination inter-sessions : claims, verrou de build, coherence du depot.

Pourquoi cet outil existe
-------------------------
Cinq agents IA travaillent sur le meme depot, sur une machine dont le disque a deja
tronque des fichiers. Les regles ecrites dans `coordination/RULES.md` etaient claires
mais non verifiees : rien ne signalait un chevauchement de zone, ni l'absence d'espace
avant un build, ni — cas reel du 2026-11-28 — un `Cargo.toml` declarant onze membres de
workspace alors que six repertoire existent, ce qui rend `main` non resolvable et la CI
inutilisable des le premier `cargo build`.

Tout est local, sans dependance, sans reseau, sans compilation : `check` lit l'arbre
git, pas le systeme de build.

Commandes
---------
    python tools/bus.py status                 qui tient quoi, ce qui chevauche, budget disque
    python tools/bus.py check [ref]            coherence d'un arbre (defaut : HEAD)
    python tools/bus.py claim <role> "<zone>" [--ttl 90] [--note "..."]
    python tools/bus.py release <role>
    python tools/bus.py build --acquire [--for aegis-service] [--min-free 2.5]
    python tools/bus.py build --release
    python tools/bus.py portal [--out FICHIER] [--serve]   portail HTML de l'activité
    python tools/bus.py note DECISIONS|BLOCKERS "<ligne>"
    python tools/bus.py --json status          pour la CI

Code de sortie : 0 ok, 1 problemes detectes, 2 erreur d'usage.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUS = ROOT.parent / "coordination"
TASKS = BUS / "TASKS"
LOCKS = BUS / ".locks"
BUILD_LOCK = LOCKS / "build.lock"

# Fichiers dont l'edition croisee a deja casse le workspace : un seul ecrivain.
SHARED_FILES = (
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "docs/OPEN-SOURCE.md",
    "docs/ARCHITECTURE.md",
    "docs/DETECTION.md",
    "docs/ROADMAP.md",
    "docs/RULES-GUIDE.md",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    "deny.toml",
)

# Seuil bas : un lien cargo de crate moyen coute ~1,5 Go, un GUI beaucoup plus.
DEFAULT_MIN_FREE_GB = 2.5


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def parse_when(value: str) -> dt.datetime | None:
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            stamp = dt.datetime.strptime(value.strip(), fmt)
            return stamp if stamp.tzinfo else stamp.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def git(*args: str, cwd: Path | None = None) -> str:
    result = subprocess.run(
        ["git", *args], cwd=str(cwd or ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if result.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} : {result.stderr.strip()}")
    return result.stdout


def free_gb(path: str | Path) -> float:
    try:
        usage = shutil.disk_usage(str(path))
        return round(usage.free / 1024**3, 2)
    except OSError:
        return -1.0


def _json_default(value):
    if isinstance(value, dt.datetime):
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(value)


# --- Claims -------------------------------------------------------------------
def read_claims() -> list[dict]:
    claims = []
    if not TASKS.is_dir():
        return claims
    for path in sorted(TASKS.glob("*.claim")):
        body = path.read_text(encoding="utf-8", errors="replace")
        entry = {"file": path.name, "role": None, "zone": None, "state": None, "started": None,
                 "ttl_minutes": None, "note": None, "expired": False, "clock_skew": False}
        for line in body.splitlines():
            key, sep, value = line.partition(":")
            if not sep:
                continue
            key, value = key.strip().lower(), value.strip()
            if key == "agent" or key == "role":
                entry["role"] = entry["role"] or value
            elif key == "zone":
                entry["zone"] = value
            elif key == "state":
                entry["state"] = value
            elif key == "started":
                entry["started"] = parse_when(value)
            elif key == "ttl_minutes":
                entry["ttl_minutes"] = int(value) if value.isdigit() else None
            elif key == "note":
                entry["note"] = value
        if entry["started"] and entry["started"] > now() + dt.timedelta(minutes=10):
            # Horodatage ecrit dans le futur : l'age serait negatif, le claim n'expirerait
            # jamais et le TTL deviendrait decoratif (cas reel des claims 08 et 09).
            entry["clock_skew"] = True
            try:
                entry["started"] = dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc)
            except OSError:
                entry["started"] = None
        if entry["state"] in ("done", "released", "closed"):
            entry["expired"] = True
        if entry["started"] and entry["ttl_minutes"] is not None:
            age = (now() - entry["started"]).total_seconds() / 60
            entry["expired"] = entry["expired"] or age > entry["ttl_minutes"]
        claims.append(entry)
    return claims


def zones_of(entry: dict) -> list[str]:
    """Zones declarees, normalisees : le bus melange `crates\\aegis-x` et `crates/aegis-x`, et
    deux ecritures differentes du meme chemin ne doivent pas passer pour deux zones distinctes."""
    zone = (entry.get("zone") or "").replace("\\", "/")
    return [re.sub(r"/{2,}", "/", part.strip()).rstrip("/").lower() for part in re.split(r"[,;]", zone) if part.strip()]


def overlaps(claims: list[dict]) -> list[tuple[dict, dict, str]]:
    found = []
    live = [c for c in claims if not c["expired"]]
    for i, left in enumerate(live):
        for right in live[i + 1:]:
            for zl in zones_of(left):
                for zr in zones_of(right):
                    if zl == zr or zr.startswith(zl + "/") or zl.startswith(zr + "/"):
                        found.append((left, right, f"{zl} ~ {zr}"))
    return found


def root_claim_roles() -> list[str]:
    """Roles dont le claim designe l'arbre ENTIER et non une zone. Trois sessions ont declare
    la racine : un tel claim ne prouve rien sur qui ecrit quoi et rend la detection
    d'ecrasement inoperante. Signale separement des fichiers orphelins."""
    bases = {str(ROOT).replace("\\", "/").lower(), str(ROOT.parent).replace("\\", "/").lower()}
    return [
        c["role"] or c["file"]
        for c in read_claims()
        if not c["expired"] and any(base in z for z in zones_of(c) for base in bases)
    ]


def unclaimed_dirty() -> list[str]:
    """Fichiers modifies dans l'arbre de travail sans claim actif : la categorie qui a produit les ecrasements."""
    try:
        porcelain = git("status", "--porcelain")
    except SystemExit:
        return []
    claims = [c for c in read_claims() if not c["expired"]]
    zones = [z for c in claims for z in zones_of(c) if not re.match(r"^[a-z]:", z)]
    dirty = []
    for line in porcelain.splitlines():
        path = line[3:].strip().strip('"')
        if not path or line[:2] == "??":
            continue
        if not any(path.startswith(z) or z.startswith(path) for z in zones):
            dirty.append(path)
    return sorted(set(dirty))


# --- Portail d'activite -------------------------------------------------------
STALE_LOCK_MINUTES = 45

ACTIVITY_KINDS = {
    "commit": ("commit", "k-commit"),
    "claim": ("claim", "k-claim"),
    "statut": ("statut", "k-statut"),
    "demande": ("demande", "k-demande"),
    "bloquant": ("bloquant", "k-bloquant"),
    "decision": ("decision", "k-decision"),
}

PORTAL_CSS = """
:root{color-scheme:dark;--bg:#0a0e13;--panel:#101821;--panel2:#0d141c;--line:#1d2a37;--ink:#e6edf3;--muted:#8b9db0;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--accent:#58a6ff}
*{box-sizing:border-box}
body{margin:0;padding:28px 32px 40px;background:radial-gradient(1200px 600px at 15% -10%,#13202d 0,transparent 60%),var(--bg);color:var(--ink);font:14px/1.55 ui-sans-serif,system-ui,"Segoe UI",Inter,sans-serif}
a{color:var(--accent)}
h1{margin:0;font-size:22px;letter-spacing:-.01em}
h1 span{color:var(--muted);font-weight:500}
h2{margin:0 0 10px;font-size:12px;text-transform:uppercase;letter-spacing:.12em;color:var(--muted);font-weight:600}
.top{display:flex;gap:20px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;margin-bottom:22px}
.sub{margin:6px 0 0;color:var(--muted);font-size:12.5px}
.mono,code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
code{font-size:12px;background:#0b131b;border:1px solid var(--line);border-radius:5px;padding:1px 5px;color:#c9d6e2}
.verdict{display:flex;flex-direction:column;gap:2px;padding:10px 16px;border-radius:10px;border:1px solid var(--line);font-weight:700;text-transform:uppercase;letter-spacing:.08em;font-size:12px;background:var(--panel)}
.verdict small{font-weight:500;letter-spacing:0;text-transform:none;color:var(--muted);font-size:11.5px;max-width:360px}
.verdict.v-ok{border-color:#1f4d2b;color:var(--ok)}
.verdict.v-warn{border-color:#4d3a12;color:var(--warn)}
.verdict.v-bad{border-color:#5a1f1c;color:var(--bad)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;display:flex;flex-direction:column;gap:3px}
.card .label{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted)}
.card strong{font-size:19px;font-weight:650}
.card .hint{font-size:11.5px;color:var(--muted)}
.card.ok strong{color:var(--ok)}
.card.warn strong{color:var(--warn)}
.card.bad strong{color:var(--bad)}
section{margin-bottom:26px}
table{width:100%;border-collapse:collapse;font-size:13px;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
table.claims{table-layout:fixed}
td code{overflow-wrap:anywhere;white-space:normal}
.claims th:nth-child(1){width:18%}.claims th:nth-child(2){width:30%}.claims th:nth-child(3){width:10%}.claims th:nth-child(4){width:11%}.claims th:nth-child(5){width:9%}.claims th:nth-child(6){width:22%}
.trees td{font-size:12.5px}
.trees th:nth-child(1){width:23%}.trees th:nth-child(2){width:16%}.trees th:nth-child(3){width:9%}.trees th:nth-child(4){width:36%}.trees th:nth-child(5){width:16%}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);font-weight:600;padding:9px 12px;border-bottom:1px solid var(--line);background:var(--panel2)}
td{padding:9px 12px;border-bottom:1px solid #16212c;vertical-align:top}
tr:last-child td{border-bottom:0}
.muted{color:var(--muted)}
.ok{color:var(--ok)}
.warn{color:var(--warn)}
.bad{color:var(--bad)}
.empty{color:var(--muted);font-style:italic;margin:0}
.alert{border:1px solid #5a1f1c;background:#1a0f0e;border-radius:9px;padding:10px 14px;color:#ffb3ab;font-size:13px;margin:0 0 12px}
.timeline{list-style:none;margin:0;padding:0;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
.ev{display:grid;grid-template-columns:92px 80px 1fr;gap:10px;align-items:baseline;padding:8px 14px;border-bottom:1px solid #16212c}
.ev:last-child{border-bottom:0}
.when{color:var(--muted);font-size:12px}
.kind{font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;border-radius:999px;padding:1px 8px;border:1px solid var(--line);text-align:center}
.k-commit{color:#9ecbff;border-color:#1d3b5c}
.k-claim{color:#7ee787;border-color:#1f4d2b}
.k-statut{color:#d2a8ff;border-color:#3b2b5c}
.k-demande{color:#ffd08a;border-color:#5c441d}
.k-bloquant{color:#ff9f97;border-color:#5a1f1c}
.k-decision{color:#8fd3c7;border-color:#1f4d47}
.what{min-width:0}
ul.plain{margin:0;padding:0;list-style:none;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
ul.plain li{padding:9px 14px;border-bottom:1px solid #16212c;font-size:13px}
ul.plain li:last-child{border-bottom:0}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.chip{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;color:#ffb3ab;background:#1a0f0e;border:1px solid #5a1f1c;border-radius:5px;padding:2px 7px}
footer{color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
@media (max-width:640px){body{padding:18px 14px 30px}.ev{grid-template-columns:1fr}.when{font-size:11px}}
"""


def _run_git(args: list[str], cwd: Path | None = None) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args], cwd=str(cwd or ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace",
        )
    except OSError:
        return None
    return result.stdout if result.returncode == 0 else None


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _utc(stamp: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(stamp, dt.timezone.utc)


def _ago(when: dt.datetime | None) -> str:
    if when is None:
        return "date inconnue"
    seconds = (now() - when).total_seconds()
    if seconds < 0:
        return "à venir"
    if seconds < 90:
        return "à l'instant"
    if seconds < 3600:
        return f"il y a {int(seconds // 60)} min"
    if seconds < 86400:
        return f"il y a {int(seconds // 3600)} h"
    return f"il y a {int(seconds // 86400)} j"


def _clock(when: dt.datetime | None) -> str:
    if when is None:
        return "?"
    if (when.hour, when.minute, when.second) == (0, 0, 0):
        # Les decisions sont datees au jour : afficher « 01:00 » serait un faux detail.
        return when.astimezone().strftime("%d/%m")
    return when.astimezone().strftime("%d/%m %H:%M")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _plain(text, limit: int = 200) -> str:
    cleaned = " ".join(str(text or "").replace("**", "").split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _first_heading(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#"):
            return line.lstrip("# ").strip()
    return ""


def _last_line(text: str) -> str:
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line:
            return line
    return ""


def disk_info(path: str) -> dict:
    try:
        usage = shutil.disk_usage(path)
    except OSError:
        return {"free_gb": -1.0, "total_gb": 0.0, "used_pct": 0.0}
    total = usage.total or 1
    return {
        "free_gb": round(usage.free / 1024**3, 2),
        "total_gb": round(usage.total / 1024**3, 1),
        "used_pct": round(usage.used / total * 100, 1),
    }


def git_worktrees() -> list[dict]:
    raw = _run_git(["worktree", "list", "--porcelain"])
    if raw is None:
        return []
    trees: list[dict] = []
    current: dict = {}
    for line in raw.splitlines() + [""]:
        if not line.strip():
            if current.get("path"):
                trees.append(current)
            current = {}
            continue
        key, _, value = line.partition(" ")
        if key == "worktree":
            current["path"] = value
        elif key == "HEAD":
            current["head"] = value
        elif key == "branch":
            current["branch"] = value.rsplit("/", 1)[-1]
        elif key == "detached":
            current["branch"] = "detache"
    return trees


def tree_activity(tree: dict) -> dict:
    path = tree["path"]
    info = {
        "path": path,
        "branch": tree.get("branch", "?"),
        "head": (tree.get("head") or "")[:7],
        "subject": "",
        "when": None,
        "dirty": 0,
        "ahead": None,
        "behind": None,
        "error": None,
    }
    log = _run_git(["log", "-1", "--format=%ct|%s"], path)
    if log and log.strip():
        stamp, _, subject = log.strip().partition("|")
        try:
            info["when"] = _utc(float(stamp))
        except ValueError:
            info["when"] = None
        info["subject"] = subject
    else:
        info["error"] = "historique illisible"
    status = _run_git(["status", "--porcelain"], path)
    if status is not None:
        info["dirty"] = len([line for line in status.splitlines() if line.strip() and not line.startswith("??")])
    counts = _run_git(["rev-list", "--left-right", "--count", "origin/main...HEAD"], path)
    if counts and len(counts.split()) == 2:
        behind, ahead = counts.split()
        info["behind"], info["ahead"] = int(behind), int(ahead)
    return info


def open_blockers() -> list[dict]:
    items = []
    for line in _read_text(BUS / "BLOCKERS.md").splitlines():
        if not line.startswith("- ["):
            continue
        if "RÉSOLU" in line.upper():
            continue
        stamp, _, rest = line[3:].partition("]")
        items.append({"when": parse_when(stamp.strip()), "text": _plain(rest.strip(), 240)})
    return items


def recent_decisions(limit: int = 8) -> list[dict]:
    items = []
    for line in _read_text(BUS / "DECISIONS.md").splitlines():
        if not line.startswith("## "):
            continue
        head = line[3:].strip()
        when = None
        if head.startswith("["):
            stamp = head[1:].split("]", 1)[0]
            when = parse_when(stamp.split(" ")[0])
        title = head.split("—", 1)[-1].strip() if "—" in head else head
        items.append({"when": when, "title": _plain(title, 180)})
    return items[-limit:]


def statuses() -> list[dict]:
    rows = []
    folder = BUS / "STATUS"
    if not folder.is_dir():
        return rows
    for path in sorted(folder.glob("*.md")):
        if path.stem.lower() == "readme":
            continue
        text = _read_text(path)
        rows.append({
            "role": path.stem,
            "when": _utc(path.stat().st_mtime),
            "headline": _plain(_first_heading(text), 120),
            "latest": _plain(_last_line(text), 200),
        })
    return rows


def collect_events(trees: list[dict], claims: list[dict], limit: int = 40) -> list[dict]:
    events: list[dict] = []
    seen: set[str] = set()
    for tree in trees:
        log = _run_git(["log", "-10", "--format=%H|%ct|%s"], tree["path"]) or ""
        for row in log.splitlines():
            parts = row.split("|", 2)
            if len(parts) < 3:
                continue
            sha, stamp, subject = parts
            if sha in seen:
                continue
            seen.add(sha)
            try:
                when = _utc(float(stamp))
            except ValueError:
                continue
            events.append({
                "kind": "commit",
                "when": when,
                "title": subject,
                "detail": f"{sha[:7]} · {tree['branch']} · {Path(tree['path']).name}",
            })
    for claim in claims:
        if claim["started"]:
            events.append({
                "kind": "claim",
                "when": claim["started"],
                "title": f"{claim['role']} tient {claim['zone'] or '?'}",
                "detail": f"{claim['file']} · TTL {claim['ttl_minutes']} min",
            })
    for row in statuses():
        events.append({"kind": "statut", "when": row["when"],
                       "title": f"{row['role']} : {row['latest']}",
                       "detail": f"STATUS/{row['role']}.md"})
    requests = BUS / "REQUESTS"
    if requests.is_dir():
        for path in sorted(requests.glob("*.md")):
            if path.stem.lower() in ("readme", "readme-partition"):
                continue
            text = _read_text(path)
            events.append({"kind": "demande", "when": _utc(path.stat().st_mtime),
                           "title": _plain(_first_heading(text) or path.stem, 140),
                           "detail": f"REQUESTS/{path.name}"})
    for item in open_blockers():
        events.append({"kind": "bloquant", "when": item["when"],
                       "title": item["text"], "detail": "BLOCKERS.md"})
    for item in recent_decisions(12):
        events.append({"kind": "decision", "when": item["when"],
                       "title": item["title"], "detail": "DECISIONS.md"})
    floor = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    events.sort(key=lambda event: event["when"] or floor, reverse=True)
    return events[:limit]


def collect_portal(limit: int = 40) -> dict:
    claims = read_claims()
    conflicts = overlaps(claims)
    dirty = unclaimed_dirty()
    lock = lock_state()
    trees = [tree_activity(tree) for tree in git_worktrees()]
    disks = {"C:": disk_info("C:/"), "E:": disk_info("E:/")}
    coherence = check_ref("HEAD")
    events = collect_events(trees, claims, limit)
    blockers = open_blockers()
    decisions = recent_decisions()

    problems = []
    if conflicts:
        problems.append(f"{len(conflicts)} conflit(s) de zone")
    if root_claim_roles():
        problems.append("claim(s) trop large(s)")
    if dirty:
        problems.append(f"{len(dirty)} fichier(s) modifié(s) sans claim")
    if disks["C:"]["free_gb"] < DEFAULT_MIN_FREE_GB:
        problems.append("disque C: sous le seuil de build")
    if lock and lock.get("since"):
        age = (now() - lock["since"]).total_seconds() / 60
        if age > STALE_LOCK_MINUTES:
            problems.append("verrou de build périmé")
    if coherence["errors"]:
        problems.append(f"{len(coherence['errors'])} erreur(s) de cohérence")

    if not problems:
        state, label = "ok", "cohérent"
    elif conflicts or dirty or coherence["errors"]:
        state, label = "bad", "conflit"
    else:
        state, label = "warn", "à surveiller"

    return {
        "generated": now(),
        "repo": str(ROOT),
        "branch": (_run_git(["rev-parse", "--abbrev-ref", "HEAD"]) or "?").strip(),
        "head": (_run_git(["rev-parse", "--short", "HEAD"]) or "?").strip(),
        "claims": claims,
        "conflicts": conflicts,
        "overbroad": root_claim_roles(),
        "dirty": dirty,
        "lock": lock,
        "trees": trees,
        "disks": disks,
        "coherence": coherence,
        "events": events,
        "blockers": blockers,
        "decisions": decisions,
        "verdict": {"state": state, "label": label,
                    "detail": ", ".join(problems) or "aucun écart détecté"},
    }


def _card(label: str, value: str, hint: str = "", cls: str = "") -> str:
    hint_html = f'<span class="hint">{_esc(hint)}</span>' if hint else ""
    return (f'<div class="card {cls}"><span class="label">{_esc(label)}</span>'
            f"<strong>{value}</strong>{hint_html}</div>")


def _cards_html(data: dict) -> str:
    claims = data["claims"]
    live = [claim for claim in claims if not claim["expired"]]
    roles = {claim["role"] for claim in live if claim["role"]}
    lock = data["lock"]
    if lock:
        lock_value = _esc(lock.get("role") or "inconnu")
        lock_hint = _esc(_ago(lock.get("since")))
    else:
        lock_value, lock_hint = "libre", "personne ne compile"
    disks = data["disks"]
    c_free = disks["C:"]["free_gb"]
    cards = [
        _card("sessions", str(len(roles)), "rôles avec un claim actif"),
        _card("claims", f"{len(live)}/{len(claims)}", "actifs / au total"),
        _card("conflits", str(len(data["conflicts"])), "zones qui se recoupent",
              "bad" if data["conflicts"] else "ok"),
        _card("hors claim", str(len(data["dirty"])), "fichiers modifiés sans claim",
              "warn" if data["dirty"] else "ok"),
        _card("disque C:", f"{c_free} Go", f'{disks["C:"]["used_pct"]}% du volume occupé',
              "warn" if c_free < DEFAULT_MIN_FREE_GB else "ok"),
        _card("verrou build", lock_value, lock_hint, "warn" if lock else "ok"),
    ]
    return '<div class="cards">' + "".join(cards) + "</div>"


def _alerts_html(data: dict) -> str:
    blocks = []
    for left, right, why in data["conflicts"]:
        blocks.append('<p class="alert">CONFLIT ' + _esc(left["role"] or left["file"]) + " vs "
                      + _esc(right["role"] or right["file"]) + " sur " + _esc(why) + "</p>")
    if data["overbroad"]:
        blocks.append('<p class="alert">Claims trop larges (la racine est déclarée comme zone) : '
                      + _esc(", ".join(data["overbroad"])) + " — précisez crate par crate.</p>")
    return "".join(blocks)


def _claims_html(claims: list[dict]) -> str:
    if not claims:
        return '<p class="empty">Aucun claim actif : le bus ne protège rien pour l’instant.</p>'
    rows = []
    for claim in sorted(claims, key=lambda c: (c["expired"], c["role"] or "")):
        state = '<span class="bad">expiré</span>' if claim["expired"] else '<span class="ok">actif</span>'
        if claim.get("clock_skew"):
            state += ' <span class="warn">horodatage futur</span>'
        ttl = claim["ttl_minutes"]
        remaining = ""
        if not claim["expired"] and claim["started"] and ttl:
            left = max(0, int(ttl - (now() - claim["started"]).total_seconds() / 60))
            remaining = f"{left} min"
        rows.append(
            "<tr><td><strong>" + _esc(claim["role"] or claim["file"]) + "</strong></td>"
            + "<td><code>" + _esc(claim["zone"] or "—") + "</code></td>"
            + "<td>" + state + "</td>"
            + "<td>" + _esc(_ago(claim["started"])) + "</td>"
            + "<td>" + _esc(remaining or "—") + "</td>"
            + '<td class="muted">' + _esc(_plain(claim["note"] or "", 80)) + "</td></tr>"
        )
    return (
        '<table class="claims"><thead><tr><th>Rôle</th><th>Zone</th><th>État</th><th>Depuis</th><th>Reste</th><th>Note</th></tr></thead><tbody>'
        + "".join(rows) + "</tbody></table>"
    )


def _trees_html(trees: list[dict]) -> str:
    if not trees:
        return '<p class="empty">Aucun arbre git : ce fichier ne voit pas le dépôt.</p>'
    rows = []
    for tree in trees:
        flags = []
        if tree["error"]:
            flags.append('<span class="bad">illisible</span>')
        elif not tree["dirty"]:
            flags.append('<span class="ok">propre</span>')
        else:
            flags.append(f'<span class="warn">{tree["dirty"]} modif.</span>')
        if tree["ahead"]:
            flags.append(f'<span class="muted">{tree["ahead"]} commit(s) d’avance</span>')
        if tree["behind"]:
            flags.append(f'<span class="muted">{tree["behind"]} de retard</span>')
        rows.append(
            "<tr><td><strong>" + _esc(Path(tree["path"]).name) + "</strong><br>"
            + '<span class="muted mono">' + _esc(tree["path"]) + "</span></td>"
            + "<td><code>" + _esc(tree["branch"]) + "</code></td>"
            + '<td class="mono">' + _esc(tree["head"]) + "</td>"
            + "<td>" + _esc(_plain(tree["subject"], 90)) + '<br><span class="muted">'
            + _esc(_ago(tree["when"])) + "</span></td>"
            + "<td>" + " ".join(flags) + "</td></tr>"
        )
    return (
        '<table class="trees"><thead><tr><th>Arbre</th><th>Branche</th><th>HEAD</th><th>Dernier commit</th><th>État</th></tr></thead><tbody>'
        + "".join(rows) + "</tbody></table>"
    )


def _coherence_html(coherence: dict) -> str:
    blocks = []
    for error in coherence["errors"]:
        blocks.append('<p class="alert">ERREUR ' + _esc(error) + "</p>")
    for warning in coherence["warnings"]:
        blocks.append('<p class="muted">ALERTE ' + _esc(warning) + "</p>")
    return "".join(blocks)


def _events_html(events: list[dict]) -> str:
    if not events:
        return '<p class="empty">Rien à afficher.</p>'
    items = []
    for event in events:
        label, css = ACTIVITY_KINDS.get(event["kind"], (event["kind"], "k-commit"))
        items.append(
            '<li class="ev"><span class="when">' + _esc(_ago(event["when"])) + "</span>"
            + f'<span class="kind {css}">{_esc(label)}</span>'
            + '<span class="what">' + _esc(event["title"])
            + '<span class="muted mono"> ' + _esc(event["detail"]) + "</span></span></li>"
        )
    return '<ol class="timeline">' + "".join(items) + "</ol>"


def _dirty_html(dirty: list[str]) -> str:
    if not dirty:
        return ""
    return '<div class="chips">' + "".join('<span class="chip">' + _esc(path) + "</span>" for path in dirty[:24]) + "</div>"


def _blockers_html(blockers: list[dict]) -> str:
    if not blockers:
        return '<p class="empty">Aucun bloquant ouvert.</p>'
    return '<ul class="plain">' + "".join(
        '<li><span class="bad">!</span> <span class="muted mono">' + _esc(_clock(item["when"]))
        + "</span> " + _esc(item["text"]) + "</li>" for item in blockers) + "</ul>"


def _decisions_html(decisions: list[dict]) -> str:
    if not decisions:
        return '<p class="empty">Aucune décision consignée.</p>'
    return '<ul class="plain">' + "".join(
        '<li><span class="muted mono">' + _esc(_clock(item["when"])) + "</span> " + _esc(item["title"]) + "</li>"
        for item in reversed(decisions)) + "</ul>"


def render_portal(data: dict, refresh: int | None = None) -> str:
    verdict = data["verdict"]
    head = (
        '<!doctype html><html lang="fr"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        + (f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else "")
        + "<title>Aegis — portail d’activité</title><style>" + PORTAL_CSS + "</style></head><body>"
    )
    top = (
        '<header class="top"><div><h1>Aegis <span>portail d’activité</span></h1>'
        '<p class="sub">généré le ' + _esc(data["generated"].astimezone().strftime("%d/%m/%Y %H:%M:%S"))
        + " · " + _esc(data["branch"]) + " @ " + _esc(data["head"])
        + ' · <span class="mono">' + _esc(data["repo"]) + "</span></p></div>"
        + f'<span class="verdict v-{verdict["state"]}">{_esc(verdict["label"])}'
        + f'<small>{_esc(verdict["detail"])}</small></span></header>'
    )
    body = (
        "<main>" + _cards_html(data)
        + _alerts_html(data)
        + "<section><h2>Sessions et zones</h2>" + _claims_html(data["claims"]) + "</section>"
        + "<section><h2>Arbres de travail</h2>" + _trees_html(data["trees"])
        + _coherence_html(data["coherence"]) + "</section>"
        + "<section><h2>Activité récente</h2>" + _events_html(data["events"]) + "</section>"
        + ("<section><h2>Fichiers modifiés hors claim</h2>" + _dirty_html(data["dirty"]) + "</section>"
           if data["dirty"] else "")
        + "<section><h2>Bloquants ouverts</h2>" + _blockers_html(data["blockers"]) + "</section>"
        + "<section><h2>Dernières décisions</h2>" + _decisions_html(data["decisions"]) + "</section>"
        + "</main>"
    )
    footer = ('<footer>python tools/bus.py portal · données lues dans coordination/ et dans git, '
              'aucune requête réseau · <span class="mono">--serve</span> pour rafraîchir en direct'
              '</footer>')
    return head + top + body + footer + "</body></html>"


def _portal_json(data: dict) -> dict:
    return {
        "generated": data["generated"],
        "repo": data["repo"],
        "branch": data["branch"],
        "head": data["head"],
        "verdict": data["verdict"],
        "free_gb": {name: info["free_gb"] for name, info in data["disks"].items()},
        "claims": data["claims"],
        "conflicts": [[left["role"], right["role"], why] for left, right, why in data["conflicts"]],
        "overbroad_claims": data["overbroad"],
        "unclaimed_dirty": data["dirty"],
        "build_lock": data["lock"],
        "trees": data["trees"],
        "coherence": {"errors": data["coherence"]["errors"], "warnings": data["coherence"]["warnings"]},
        "blockers": data["blockers"],
        "events": data["events"][:20],
    }


def _serve_portal(port: int, refresh: int, limit: int, out: Path) -> int:
    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                data = collect_portal(limit)
            except (SystemExit, OSError, ValueError, KeyError, TypeError) as error:
                self._send(500, f"portail indisponible : {error}".encode("utf-8"), "text/plain; charset=utf-8")
                return
            if path == "/healthz":
                health = {
                    "ok": data["verdict"]["state"] != "bad",
                    "verdict": data["verdict"]["label"],
                    "generated": data["generated"].isoformat(timespec="seconds"),
                    "claims": len(data["claims"]),
                }
                self._send(200, json.dumps(health, default=_json_default).encode("utf-8"),
                           "application/json; charset=utf-8")
                return
            if path == "/api/activity":
                body = json.dumps(_portal_json(data), ensure_ascii=False, indent=2, default=_json_default)
                self._send(200, body.encode("utf-8"), "application/json; charset=utf-8")
                return
            if path not in ("/", "/index.html"):
                self._send(404, b"introuvable", "text/plain; charset=utf-8")
                return
            try:
                out.write_text(render_portal(data, refresh=refresh), encoding="utf-8")
            except OSError:
                pass
            self._send(200, render_portal(data, refresh=refresh).encode("utf-8"), "text/html; charset=utf-8")

        def log_message(self, fmt: str, *args) -> None:
            return

    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError as error:
        print(f"port {port} indisponible : {error}", file=sys.stderr)
        return 2
    print(f"portail en direct : http://127.0.0.1:{port}/   (Ctrl+C pour arrêter)")
    print(f"  donnée machine : http://127.0.0.1:{port}/api/activity")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("portail arrêté")
    finally:
        server.server_close()
    return 0


def cmd_portal(args: argparse.Namespace) -> int:
    data = collect_portal(args.limit)
    if args.json:
        print(json.dumps(_portal_json(data), ensure_ascii=False, indent=2, default=_json_default))
        return 0
    out = Path(args.out) if args.out else BUS / "portal" / "index.html"
    if not out.is_absolute():
        out = (ROOT / out).resolve()
    page = render_portal(data, refresh=args.refresh if args.serve else None)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    print(f"portail écrit : {out}")
    print(f"  verdict : {data['verdict']['label']} — {data['verdict']['detail']}")
    if args.serve:
        return _serve_portal(args.port, args.refresh, args.limit, out)
    return 0


# --- Coherence d'un arbre -----------------------------------------------------
def check_ref(ref: str) -> dict:
    """Le controle qui aurait arrete `main` : membres declares vs repertoire reels."""
    report = {"ref": ref, "errors": [], "warnings": [], "members": [], "present": [], "crates_total": 0}
    try:
        manifest = git("show", f"{ref}:Cargo.toml")
    except SystemExit as error:
        report["errors"].append(f"arbre illisible : {error}")
        return report

    block = re.search(r"members\s*=\s*\[(.*?)\]", manifest, re.S)
    members = re.findall(r'"([^"]+)"', block.group(1)) if block else []
    report["members"] = members

    listing = git("ls-tree", "-r", "--name-only", ref).splitlines()
    present = set(listing)
    report["crates_total"] = len({p.split("/")[1] for p in listing if p.startswith("crates/")})

    for member in members:
        crate = member.strip("/").split("/")[-1]
        if f"{member}/Cargo.toml" not in present:
            report["errors"].append(
                f"membre de workspace declare mais absent de l'arbre : {member}/Cargo.toml (crate `{crate}`)"
            )
        if f"{member}/src/lib.rs" not in present and f"{member}/src/main.rs" not in present:
            report["errors"].append(f"{member} : ni src/lib.rs ni src/main.rs — `cargo metadata` echouerait")

    if "Cargo.lock" not in present:
        report["errors"].append("Cargo.lock absent : un clone neuf resoudrait des versions differentes de la CI")

    if "data/rules" not in "".join(p.rsplit("/", 1)[0] for p in listing):
        report["warnings"].append("aucun data/rules dans l'arbre : le moteur YARA tourne a vide")
    if not any(p.startswith("data/rules/behavior/") for p in listing):
        report["warnings"].append("aucune regle comportementale livree (data/rules/behavior/)")

    # Le verrou de licence : les regles importees doivent rester attribuables.
    sigma = [p for p in listing if p.endswith("sigma_imported.json")]
    if sigma:
        try:
            payload = json.loads(git("show", f"{ref}:{sigma[0]}"))
            missing = [r.get("id", "?") for r in payload if not r.get("author")]
            if missing:
                report["errors"].append(f"{len(missing)} regle(s) DRL-1.1 sans author : {missing}")
        except (SystemExit, json.JSONDecodeError) as error:
            report["errors"].append(f"{sigma[0]} illisible : {error}")

    if any(p.startswith("crates/aegis-desktop/") for p in listing) and "aegis-desktop" not in "".join(members):
        report["warnings"].append("crates/aegis-desktop present mais non declare dans members")
    return report


# --- Verrou de build ----------------------------------------------------------
def lock_state() -> dict | None:
    """Etat du verrou, compatible avec les deux formats rencontres sur le bus :
    repertoire avec owner.txt (build-lock.ps1) et fichier texte simple (session #6).
    Sans horodatage dans le fichier, on retombe sur la date de modification : un verrou
    sans aucune reference temporelle ne peut pas expirer, ce qui bloque la vague."""
    if not BUILD_LOCK.exists():
        return None
    info = {"path": str(BUILD_LOCK), "role": None, "since": None}
    marker = BUILD_LOCK / "owner.txt"
    if marker.is_file():
        text = marker.read_text(encoding="utf-8", errors="replace").splitlines()
        info["role"] = text[0] if text else "inconnu"
        info["since"] = parse_when(text[1]) if len(text) > 1 else None
    elif BUILD_LOCK.is_file():
        text = BUILD_LOCK.read_text(encoding="utf-8", errors="replace").splitlines()
        info["role"] = text[0] if text else "inconnu"
    stamp = marker if marker.is_file() else BUILD_LOCK
    if info["since"] is None:
        try:
            info["since"] = dt.datetime.fromtimestamp(stamp.stat().st_mtime, dt.timezone.utc)
            info["since_is_mtime"] = True
        except OSError:
            pass
    return info


def cmd_build(args: argparse.Namespace) -> int:
    role = args.role or os.environ.get("AEGIS_ROLE", "session-inconnue")
    if args.release:
        if BUILD_LOCK.is_dir():
            shutil.rmtree(str(BUILD_LOCK), ignore_errors=True)
        elif BUILD_LOCK.exists():
            BUILD_LOCK.unlink()
        print("verrou de build libere")
        return 0

    holder = lock_state()
    if holder:
        age = None
        if holder.get("since"):
            age = round((now() - holder["since"]).total_seconds() / 60, 1)
        stale = age is not None and age > args.stale_minutes
        if stale:
            print(f"verrou perime ({holder['role']} depuis {age} min > {args.stale_minutes}) — reprise possible avec --take")
            if not args.take:
                return 1
            shutil.rmtree(str(BUILD_LOCK), ignore_errors=True)
        else:
            print(f"verrou tenu par {holder['role']} ({age if age is not None else '?'} min) — attendez ou --take si perime")
            return 1

    free = free_gb(args.disk)
    if free < args.min_free:
        print(f"REFUS : {free} Go libres sur {args.disk} < {args.min_free} Go requis pour un lien cargo")
        print("liberez de l'espace (cibles mortes) AVANT de compiler : c'est la panne du 2026-11-28.")
        return 1

    LOCKS.mkdir(parents=True, exist_ok=True)
    if BUILD_LOCK.is_file():
        BUILD_LOCK.unlink()
    BUILD_LOCK.mkdir(parents=True, exist_ok=True)
    (BUILD_LOCK / "owner.txt").write_text(f"{role}\n{now().strftime('%Y-%m-%dT%H:%M:%S')}\n{args.for_ or ''}\n", encoding="utf-8")
    print(f"verrou pris par {role} — cible partagee recommandee : C:/aegis-wave-target — espace {free} Go")
    return 0


# --- Commandes ----------------------------------------------------------------
def cmd_status(args: argparse.Namespace) -> int:
    claims = read_claims()
    conflicts = overlaps(claims)
    dirty = unclaimed_dirty()
    shared_dirty = [p for p in dirty if p in SHARED_FILES]
    lock = lock_state()
    disks = {"C:": free_gb("C:/"), "E:": free_gb("E:/")}
    targets = []
    for candidate in ("E:/aegis-target", "E:/aegis-agent-target", "E:/aegis-workbuddy-target",
                      "E:/aegis-target-qwen", "C:/aegis-wave-target", "C:/aegis-dt", "C:/aegis-docsqa-target"):
        path = Path(candidate)
        if path.exists():
            targets.append(candidate)

    if getattr(args, "json", False):
        print(json.dumps({
            "overbroad_claims": root_claim_roles(),
            "claims": [{k: (v.strftime('%Y-%m-%dT%H:%M:%SZ') if isinstance(v, dt.datetime) else v) for k, v in c.items()} for c in claims],
            "overlaps": [[l["file"], r["file"], why] for l, r, why in conflicts],
            "unclaimed_dirty": dirty,
            "shared_files_dirty": shared_dirty,
            "build_lock": lock,
            "free_gb": disks,
            "cargo_targets": targets,
        }, indent=2, ensure_ascii=False, default=_json_default))
    else:
        print("== Claims ==")
        for claim in claims:
            flag = "EXPIRE" if claim["expired"] else "actif"
            print(f"  [{flag}] {claim['file']} role={claim['role']} zone={claim['zone']} note={(claim['note'] or '')[:60]}")
        print("\n== Chevauchements ==")
        if conflicts:
            for left, right, why in conflicts:
                print(f"  CONFLIT {left['role']} vs {right['role']} sur {why}")
        else:
            print("  aucun")
        if root_claim_roles():
            print("\n== Claims trop larges (racine declaree comme zone) ==")
            print("  " + ", ".join(root_claim_roles()))
            print("  -> precisez crate par crate : un claim racine ne protege personne")
        print("\n== Fichiers modifies sans claim precis ==")
        for path in dirty[:40]:
            marker = "  PARTAGE " if path in SHARED_FILES else "          "
            print(f"{marker}{path}")
        if not dirty:
            print("  aucun")
        print("\n== Verrou de build ==")
        print(f"  {lock['role']} depuis {lock['since']}" if lock else "  libre")
        print("\n== Disque ==")
        for name, value in disks.items():
            verdict = "OK" if value >= DEFAULT_MIN_FREE_GB else "TENDU"
            print(f"  {name} : {value} Go libres [{verdict}]")
        if targets:
            print("  cibles cargo presentes : " + ", ".join(targets))
    bad = bool(conflicts or shared_dirty) or bool(root_claim_roles())
    if args.strict and dirty:
        bad = True
    return 1 if bad else 0


def cmd_check(args: argparse.Namespace) -> int:
    report = check_ref(args.ref)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"Arbre {report['ref']} : {len(report['members'])} membre(s) declare(s), {report['crates_total']} crate(s) sur disque")
        for error in report["errors"]:
            print(f"  ERREUR  {error}")
        for warning in report["warnings"]:
            print(f"  ALERTE  {warning}")
        if not report["errors"] and not report["warnings"]:
            print("  coherent : `cargo metadata` resoudra ce workspace")
    return 1 if report["errors"] else 0


def cmd_claim(args: argparse.Namespace) -> int:
    TASKS.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "-", args.zone.lower()).strip("-")[:40]
    path = TASKS / f"{args.role}-{slug}.claim"
    existing = [c for c in read_claims() if not c["expired"]]
    others = [c for c in existing if (c["role"] or "") != args.role]
    mine = {"role": args.role, "zone": args.zone, "expired": False, "file": path.name}
    conflicts = [c for c in overlaps(others + [mine]) if args.role in (c[0]["role"], c[1]["role"])]
    if conflicts and not args.force:
        for left, right, why in conflicts:
            other = right if left["role"] == args.role else left
            print(f"REFUS : {other['file']} tient deja une zone qui recoupe la tienne ({why})")
            print(f"        role adverse : {other['role']} — passe par REQUESTS/<role>.md au lieu d'ecrire")
        return 1
    path.write_text(
        f"agent: {args.role}\nzone: {args.zone}\nstarted: {now().strftime('%Y-%m-%dT%H:%M:%S+00:00')}\n"
        f"ttl_minutes: {args.ttl}\nstate: in-progress\nnote: {args.note or ''}\n",
        encoding="utf-8", newline="\n",
    )
    print(f"claim ecrit : {path.relative_to(BUS)}")
    return 0


def cmd_release(args: argparse.Namespace) -> int:
    matches = list(TASKS.glob(f"{args.role}-*.claim")) if TASKS.is_dir() else []
    for path in matches:
        body = path.read_text(encoding="utf-8", errors="replace")
        body = re.sub(r"^state:.*$", "state: done", body, flags=re.M)
        body += f"released: {now().strftime('%Y-%m-%dT%H:%M:%S+00:00')}\n"
        path.write_text(body, encoding="utf-8", newline="\n")
        print(f"libere : {path.relative_to(BUS)}")
    if not matches:
        print(f"aucun claim pour {args.role}")
    return 0


def cmd_note(args: argparse.Namespace) -> int:
    target = BUS / f"{args.file}.md"
    if not target.is_file():
        print(f"{target} introuvable", file=sys.stderr)
        return 2
    stamp = now().strftime("%Y-%m-%d %H:%M")
    line = args.text if args.file == "DECISIONS" else f"- [{stamp}] {args.role} — {args.text}"
    with target.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(("\n" if args.file == "DECISIONS" else "") + line.rstrip() + "\n")
    print(f"append -> {target.name} (append-only, pas de reecriture)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Coordination inter-sessions pour Aegis.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("status")
    p.add_argument("--json", action="store_true", help="sortie machine pour la CI")
    p.add_argument("--strict", action="store_true", help="les fichiers modifies sans claim font echouer")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("check")
    p.add_argument("ref", nargs="?", default="HEAD")
    p.add_argument("--json", action="store_true", help="sortie machine pour la CI")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("claim")
    p.add_argument("role")
    p.add_argument("zone")
    p.add_argument("--ttl", type=int, default=90)
    p.add_argument("--note")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_claim)

    p = sub.add_parser("release")
    p.add_argument("role")
    p.set_defaults(func=cmd_release)

    p = sub.add_parser("build")
    p.add_argument("--acquire", action="store_true")
    p.add_argument("--release", action="store_true")
    p.add_argument("--take", action="store_true", help="reprendre un verrou perime")
    p.add_argument("--role")
    p.add_argument("--for", dest="for_", default="")
    p.add_argument("--min-free", type=float, default=DEFAULT_MIN_FREE_GB)
    p.add_argument("--disk", default="C:/")
    p.add_argument("--stale-minutes", type=int, default=45)
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("note")
    p.add_argument("file", choices=("DECISIONS", "BLOCKERS"))
    p.add_argument("text")
    p.add_argument("--role", default=os.environ.get("AEGIS_ROLE", "inconnu"))
    p.set_defaults(func=cmd_note)

    p = sub.add_parser("portal")
    p.add_argument("--out", default=None, help="fichier HTML (défaut : coordination/portal/index.html)")
    p.add_argument("--json", action="store_true", help="données brutes au lieu du HTML")
    p.add_argument("--serve", action="store_true", help="sert le portail sur 127.0.0.1")
    p.add_argument("--port", type=int, default=8788)
    p.add_argument("--refresh", type=int, default=15)
    p.add_argument("--limit", type=int, default=40, help="nombre d'événements de la chronologie")
    p.set_defaults(func=cmd_portal)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
