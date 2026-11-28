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
    python tools/bus.py note DECISIONS|BLOCKERS "<ligne>"
    python tools/bus.py --json status          pour la CI

Code de sortie : 0 ok, 1 problemes detectes, 2 erreur d'usage.
"""

from __future__ import annotations

import argparse
import datetime as dt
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
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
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
                 "ttl_minutes": None, "note": None, "expired": False}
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

    # Version : un `aegis --version` faux rend fausse toute affirmation de release,
    # et une epingle de `workspace.dependencies` qui ne correspond plus a
    # `[workspace.package]` casse `cargo metadata` pour tout le monde.
    workspace_version = None
    package_block = re.search(r"\[workspace\.package\](.*?)(?:\n\[|$)", manifest, re.S)
    if package_block:
        found = re.search(r'version\s*=\s*"([^"]+)"', package_block.group(1))
        workspace_version = found.group(1) if found else None
    pins = dict(re.findall(r'^(aegis-[a-z]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"', manifest, re.M))
    if workspace_version:
        drifting = sorted(name for name, value in pins.items() if value != workspace_version)
        if drifting:
            report["errors"].append(
                f"[workspace.dependencies] epingle une autre version que [workspace.package] "
                f"({workspace_version}) : {', '.join(drifting)}"
            )
        lock = git("show", f"{ref}:Cargo.lock") if "Cargo.lock" in present else ""
        locked = dict(re.findall(r'name = "(aegis-[a-z]+)"\nversion = "([^"]+)"', lock))
        stale = sorted(name for name, value in locked.items() if value != workspace_version)
        if stale:
            report["errors"].append(f"Cargo.lock pas rafraichi pour : {', '.join(stale)}")
    # Un banner grave en dur dans le source ment meme quand Cargo.toml est juste :
    # mesure du 2026-11-28, le binaire publie en v0.3.3 affichait « Aegis 0.1.0 ».
    if workspace_version:
        try:
            hits = git("grep", "-n", "-I", r"Aegis [0-9]\+\.[0-9]\+\.[0-9]\+", ref, "--", "*.rs")
        except SystemExit:
            hits = ""
        for line in hits.splitlines():
            found = re.search(r"Aegis (\d+\.\d+\.\d+)", line)
            parts = line.split(":", 2)
            path = parts[1] if parts[0] == ref and len(parts) > 2 else parts[0]
            if found and found.group(1) != workspace_version:
                report["warnings"].append(
                    f"version gravee en dur dans {path}:{parts[2].split(':')[0] if parts[0] == ref else parts[1]} "
                    f"({found.group(1)} != {workspace_version}) — remplacer par env!(\"CARGO_PKG_VERSION\")"
                )

    try:
        tags = [t for t in git("tag", "--sort=-v:refname").splitlines() if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
    except SystemExit:
        tags = []
    if tags and workspace_version and tags[0][1:] != workspace_version:
        report["warnings"].append(
            f"libere publique {tags[0]} mais workspace en {workspace_version} : "
            f"`Aegis --version` et le flux `aegis-update` ne diront pas la verite"
        )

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

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
