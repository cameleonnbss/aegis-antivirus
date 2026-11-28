#!/usr/bin/env python3
"""Valide le contenu de `data/` sans compiler Rust, sans réseau et sans dépendance.

Pourquoi ce script existe
-------------------------
`aegis_yara::YaraEngine::load_dir` et `aegis_rules::RuleSet::load_dir` propagent
`Err` jusqu'à `State::new`, appelé au démarrage du service : **une seule règle
mal formelle empêche `aegis-service` de démarrer**, avec pour seul message un
`AegisError::Config` noyé dans les journaux. Ce linter reproduit exactement le
sous-ensemble accepté par le parseur Rust et échoue avec un rapport lisible.

Il vérifie aussi la représentation SériaLise réellement attendue :
`aegis_common::ThreatSeverity` et `aegis_common::PolicyAction` sont dérivés
**sans** `#[serde(rename_all)]` : ils attendent donc les noms exacts des
variantes Rust (`"Critical"`, `"Warn"`, …), alors que
`data/signatures.txt`, lui, est lu par `parse_severity()` qui accepte les
formes minuscules. Confondre les deux formats casse le service.

Le garde-fou EICAR est là pour la même raison pratique : Microsoft Defender
supprime à la volée tout fichier contenant la chaîne de test (os error 225), ce
qui avait fait échouer `selftest` et tronqué des fichiers de build le 2026-11-28.

Usage
-----
    python tools/lint_rules.py                     # rapport lisible, code 1 si erreurs
    python tools/lint_rules.py --format github     # annotations ::error/::warning
    python tools/lint_rules.py --format json       # machine, pour la CI
    python tools/lint_rules.py --strict            # les avertissements font échouer

Sorties : 0 = conforme, 1 = erreurs (ou avertissements si --strict), 2 = erreur d'usage.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --- Représentations serde réelles des crates ---------------------------------
# source : crates/aegis-common/src/lib.rs (derive Serialize/Deserialize sans rename_all)
SEVERITIES = ("Unknown", "Info", "Low", "Medium", "High", "Critical")
ACTIONS = ("Allow", "Warn", "Block", "Quarantine", "Observe")
# source : crates/aegis-rules/src/lib.rs — Trigger avec #[serde(tag="type", rename_all="snake_case")]
TRIGGERS: dict[str, tuple[str, ...]] = {
    "file_path_contains": ("value",),
    "blocked_domain_contains": ("value",),
    "canary_modified": (),
    "process_name_contains": ("value",),
}
RULE_REQUIRED = ("id", "title", "description", "severity", "trigger", "action")

# Un import DRL doit rester attribuable : l'auteur et la licence voyagent avec la règle.
DRL_LICENSE = "DRL-1.1"

# Chaîne de test EICAR reconstituée à l'exécution : ce fichier ne doit jamais la
# contenir en clair sur disque (voir plus haut).
_EICAR_TOKEN = "RWJDQVItU3RhbmRhcmQtYW50aXZpcnVzLXRlc3QtZmlsZQ=="

HEX_STRING_RE = re.compile(r"^\{\s*(?:[0-9A-Fa-f?]{2}\s*)+\}$")
REGEX_STRING_RE = re.compile(r"^/.+/$")
UNSUPPORTED_MODIFIERS = ("wide", "ascii", "fullword", "xor", "icase", "at", "base64", "base64wide")
# Syntaxe YARA réelle que le moteur local ignore silencieusement.
SIGNAL_HINT_RE = re.compile(r"(filesize|entrypoint|for\s+[\d*]+\s+of|\bany\s+of\s*\(|\ball\s+of\s*\(|\$\w+\s+at\b|import\s+\")", re.I)


@dataclass
class Finding:
    path: str
    message: str
    line: int | None = None
    level: str = "error"


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    checked_files: int = 0
    rules: int = 0
    rule_files: int = 0
    behavior_rules: int = 0
    sig_rows: int = 0

    def error(self, path: Path, message: str, line: int | None = None) -> None:
        self.findings.append(Finding(str(path), message, line, "error"))

    def warn(self, path: Path, message: str, line: int | None = None) -> None:
        self.findings.append(Finding(str(path), message, line, "warning"))

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "error"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "warning"]


# --- YARA : miroir du parseur Rust -------------------------------------------
def parse_condition_rust(value: str) -> tuple[bool, str]:
    """Reproduit `parse_condition` de crates/aegis-yara/src/lib.rs.

    Retourne (ok, raison). Le moteur n'accepte que `any of them`, `all of them`
    et `N of them` : tout le reste provoque une erreur de chargement.
    """
    lowered = value.strip().lower()
    if lowered in ("any of them", "all of them"):
        return True, ""
    first = lowered.split()[:1]
    if first and re.fullmatch(r"\d+", first[0]):
        return True, ""
    return False, f"condition non supportée par le moteur : {value.strip()!r} (seuls « any of them », « all of them » et « N of them » sont acceptés)"


def lint_yar_file(path: Path, report: Report) -> None:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        report.error(path, "fichier non UTF-8")
        return
    except OSError as error:
        report.error(path, f"lecture impossible : {error}")
        return

    report.checked_files += 1
    report.rule_files += 1

    # Suppressions explicites, comme dans tout linter qui se respecte : un motif court
    # assumé (nom de famille de malware) doit être justifié dans le fichier, pas tus.
    file_allows_short = bool(re.search(r"^//\s*linter:\s*allow-short-needle\b", text, re.M | re.I))

    if _EICAR_TOKEN in text or _decode_eicar() in text:
        report.error(path, "contient la chaîne de test EICAR : Defender supprimerait ce fichier, aucune règle ne doit la stocker")

    current: str | None = None
    current_line = 0
    section = ""
    seen_rules = 0
    seen_strings = 0
    rule_allows_short = False
    ids: list[tuple[str, int]] = []

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("//"):
            if current is not None and re.match(r"linter:\s*allow-short-needle\b", line[2:].strip(), re.I):
                rule_allows_short = True
            continue

        if line.startswith("rule "):
            if current is not None:
                report.error(path, f"règle « {current} » fermée implicitement par « {line} » : accolade manquante", current_line)
            identifier = line[len("rule "):].strip().split()[:1]
            identifier = identifier[0].rstrip("{") if identifier else ""
            if identifier in ("private", "global"):
                report.error(path, f"qualificateur « {identifier} » non supporté par le moteur", number)
            if not identifier:
                report.error(path, "identifiant de règle manquant", number)
                continue
            if not identifier.replace("_", "").isalnum():
                report.warn(path, f"identifiant « {identifier} » inhabituel : il servira d'ID de règle dans les alertes", number)
            current, current_line, section = identifier, number, ""
            seen_rules += 1
            seen_strings = 0
            rule_allows_short = False
            ids.append((identifier, number))
            continue

        if line.startswith("strings:"):
            section = "strings"
            continue
        if line.startswith("condition:"):
            if current is None:
                report.error(path, "condition hors règle", number)
                continue
            section = "condition"
            ok, reason = parse_condition_rust(line[len("condition:"):])
            if not ok:
                report.error(path, f"règle « {current} » : {reason}", number)
            continue
        if line == "}":
            if current is not None and seen_strings == 0:
                report.warn(path, f"règle « {current} » sans chaîne : elle ne correspondra jamais", current_line)
            current, section = None, ""
            continue

        if line.startswith(("meta:", "scopes:", "include:", "private:")):
            section = line.split(":")[0]
            if section == "meta":
                report.warn(path, f"règle « {current} » : bloc meta: ignoré par le moteur, la description ne remontera pas dans l'alerte", number)
            continue

        if section == "strings" and line.startswith("$"):
            if "=" not in line:
                report.error(path, f"règle « {current} » : chaîne sans « = »", number)
                continue
            seen_strings += 1
            name, _, right = line.partition("=")
            right = right.strip()
            # Le parseur Rust fait `right.trim().trim_end_matches("nocase")` puis retire les
            # guillemets aux extrémités : tout ce qui suit la dernière guillemet fermante est
            # donc avalé dans la valeur recherchée. Les modificateurs ne sont testés qu'à
            # cet endroit, sinon un motif comme "boxore" (qui contient « xor ») serait
            # signalé à tort.
            quoted = re.findall(r'"[^"]*"', right)
            tail = (right[right.rfind('"') + 1:] if quoted else right).lower()
            if quoted and any(re.search(r"\b%s\b" % mod, tail) for mod in UNSUPPORTED_MODIFIERS):
                report.error(path, f"règle « {current} » {name.strip()} : modificateur non supporté {tail.strip()!r}, il serait absorbé dans la valeur recherchée", number)
            if HEX_STRING_RE.match(right) or right.startswith("{"):
                report.error(path, f"règle « {current} » {name.strip()} : chaîne hexadécimale non supportée (elle serait comparée littéralement)", number)
            if REGEX_STRING_RE.match(right):
                report.error(path, f"règle « {current} » {name.strip()} : chaîne regex non supportée", number)
            if SIGNAL_HINT_RE.search(right):
                report.error(path, f"règle « {current} » : syntaxe YARA avancée non supportée par le moteur local", number)
            value = right.replace("nocase", "").strip()
            value = value.strip('"')
            if not value:
                report.error(path, f"règle « {current} » {name.strip()} : valeur de chaîne vide, la règle deviendrait une correspondance universelle", number)
            elif re.search(r"\\\\|\\[nt]", value):
                # Le parseur ne traite que `\"` : un antislash double reste littéral et la
                # règle ne correspond plus jamais à un chemin Windows réel.
                report.error(path, f"règle « {current} » {name.strip()} : séquence échappée {value!r} non déséchappée par le moteur — écrire un antislash simple (chemin Windows)", number)
            elif len(value) < 5:
                if not (rule_allows_short or file_allows_short):
                    report.warn(path, f"règle « {current} » {name.strip()} : motif de {len(value)} caractères, risque élevé de faux positifs (justifiez par « // linter: allow-short-needle »)", number)
            elif len(value) < 7 and "\\" not in value and " " not in value:
                if not (rule_allows_short or file_allows_short):
                    report.warn(path, f"règle « {current} » {name.strip()} : motif court {value!r} sans contexte, faux positifs possibles (justifiez par « // linter: allow-short-needle »)", number)
            if "*" in value or "?" in value:
                report.warn(path, f"règle « {current} » {name.strip()} : le moteur compare en sous-chaîne, les jokers ne sont pas interprétés", number)

    if current is not None:
        report.error(path, f"règle « {current} » non fermée en fin de fichier", current_line)
    if seen_rules == 0:
        report.error(path, "aucune règle dans ce fichier : le moteur le compte comme fichier chargé pour zéro règle")

    for identifier, number in ids:
        YAR_IDS.setdefault(identifier, []).append((str(path), number))


YAR_IDS: dict[str, list[tuple[str, int]]] = {}


def _decode_eicar() -> str:
    try:
        return base64.b64decode(_EICAR_TOKEN).decode("ascii")
    except Exception:  # pragma: no cover - garde-fou
        return ""


# --- Règles comportementales JSON -------------------------------------------
def lint_behavior_file(path: Path, report: Report) -> None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        report.error(path, f"lecture impossible : {error}")
        return
    except json.JSONDecodeError as error:
        report.error(path, f"JSON invalide : {error.msg} (ligne {error.lineno})")
        return

    report.checked_files += 1
    if not isinstance(payload, list):
        report.error(path, "racine attendue : un tableau JSON de règles")
        return

    for index, rule in enumerate(payload):
        if not isinstance(rule, dict):
            report.error(path, f"règle #{index} : objet attendu", None)
            continue
        report.behavior_rules += 1
        label = str(rule.get("id", f"#{index}"))

        for key in RULE_REQUIRED:
            if key not in rule:
                # `serde` exige ces champs : l'absence fait échouer load_dir.
                report.error(path, f"règle {label} : champ obligatoire « {key} » manquant")

        severity = rule.get("severity")
        if severity is not None and severity not in SEVERITIES:
            hint = severity.capitalize() if isinstance(severity, str) and severity.capitalize() in SEVERITIES else None
            report.error(
                path,
                f"règle {label} : severity {severity!r} invalide — ThreatSeverity attend le nom exact de la variante Rust"
                + (f", écrivez {hint!r}" if hint else f" (valeurs : {', '.join(SEVERITIES)})"),
            )

        action = rule.get("action")
        if action is not None and action not in ACTIONS:
            report.error(path, f"règle {label} : action {action!r} invalide (valeurs : {', '.join(ACTIONS)})")

        trigger = rule.get("trigger")
        if isinstance(trigger, dict):
            kind = trigger.get("type")
            if kind not in TRIGGERS:
                report.error(path, f"règle {label} : trigger.type {kind!r} inconnu (valeurs : {', '.join(TRIGGERS)})")
            else:
                for required in TRIGGERS[kind]:
                    value = trigger.get(required)
                    if not isinstance(value, str) or not value:
                        report.error(path, f"règle {label} : trigger « {kind} » nécessite « {required} » non vide")
                    elif required == "value" and len(value) < 3:
                        report.warn(path, f"règle {label} : motif {value!r} trop court, faux positifs probables")
                extra = set(trigger) - {"type", *TRIGGERS[kind]}
                if extra:
                    report.warn(path, f"règle {label} : clés trigger ignorées {sorted(extra)}")
        elif trigger is not None:
            report.error(path, f"règle {label} : trigger doit être un objet avec un champ « type »")

        # Conformité DRL-1.1 : les règles importées restent attribuables.
        if rule.get("license") == DRL_LICENSE or rule.get("source") == "sigma":
            if not rule.get("author"):
                report.error(path, f"règle {label} : licence {DRL_LICENSE} sans champ author (attribution obligatoire, y compris dans les alertes)")
            if not rule.get("reference"):
                report.warn(path, f"règle {label} : règle importée sans URI d'origine (clause 2 de la DRL-1.1)")

        for unknown in sorted(set(rule) - set(RULE_REQUIRED) - {"author", "reference", "license", "source", "sigma_id", "fidelity", "notes", "tactic", "technique"}):
            # serde ignore les champs inconnus : utile, mais ils n'atteindront jamais l'UI ni l'alerte.
            report.warn(path, f"règle {label} : clé « {unknown} » ignorée par BehaviorRule (non affichée dans l'alerte)")


# --- Autres fichiers de données ---------------------------------------------
def lint_signatures(path: Path, report: Report) -> None:
    if not path.exists():
        report.error(path, "base de signatures absente : le moteur démarre avec 0 signature")
        return
    report.checked_files += 1
    valid_hash = re.compile(r"^[0-9a-f]{64}$")
    severities_lower = {s.lower() for s in SEVERITIES}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        report.sig_rows += 1
        parts = line.split("|")
        if len(parts) != 4:
            report.error(path, f"ligne {number} : 4 champs séparés par « | » attendus (sha256|nom|gravite|categorie), lu {len(parts)}")
            continue
        digest, name, severity, category = (p.strip() for p in parts)
        if not valid_hash.match(digest.lower()):
            report.error(path, f"ligne {number} : SHA-256 invalide", number)
        if severity not in severities_lower:
            # Ici c'est parse_severity() qui lit, et lui accepte la minuscule :
            # le linter vérifie seulement la cohérence du fichier.
            report.error(path, f"ligne {number} : gravité {severity!r} inconnue de parse_severity (utiliser {sorted(severities_lower)})")
        if not name:
            report.error(path, f"ligne {number} : nom de menace vide")
        if _decode_eicar().lower() in name.lower():
            report.warn(path, f"ligne {number} : nom contenant la marque EICAR, à distinguer d'un fichier réellement porteur")


def lint_flat_list(path: Path, report: Report, kind: str, pattern: re.Pattern[str]) -> None:
    if not path.exists():
        report.warn(path, f"fichier absent : {kind} désactivé")
        return
    report.checked_files += 1
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not pattern.match(line):
            report.error(path, f"ligne {number} : entrée {kind} invalide {line!r}", number)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Valide data/ contre les parsers réels des crates Rust.")
    parser.add_argument("--root", default=None, help="racine du dépôt (déduit par défaut)")
    parser.add_argument("--format", choices=("text", "github", "json"), default="text")
    parser.add_argument("--strict", action="store_true", help="les avertissements font échouer")
    args = parser.parse_args(argv)

    root = Path(args.root) if args.root else Path(__file__).resolve().parent.parent
    data = root / "data"
    if not data.is_dir():
        print(f"erreurs : {data} introuvable (racine {root})", file=sys.stderr)
        return 2

    report = Report()
    rules_dir = data / "rules"
    for path in sorted(rules_dir.glob("*.yar")) if rules_dir.is_dir() else []:
        lint_yar_file(path, report)
    behavior_dir = rules_dir / "behavior"
    for path in sorted(behavior_dir.glob("*.json")) if behavior_dir.is_dir() else []:
        lint_behavior_file(path, report)
    lint_signatures(data / "signatures.txt", report)
    lint_flat_list(data / "blocklist.txt", report, "blocklist", re.compile(r"^[A-Za-z0-9._*:-]+$"))
    lint_flat_list(data / "ioc.txt", report, "IOC", re.compile(r"^(domain|ip|hash):[A-Za-z0-9._:/-]+$"))

    for identifier, where in sorted(YAR_IDS.items()):
        if len(where) > 1:
            origin = ", ".join(f"{p}:{n}" for p, n in where)
            for path, number in where:
                report.error(Path(path), f"identifiant de règle dupliqué « {identifier} » ({origin}) : l'alerte serait ambiguë", number)

    if not (rules_dir.is_dir() and any(rules_dir.glob("*.yar"))):
        report.warn(rules_dir, "aucun fichier .yar : le moteur YARA tourne à vide")
    if not (behavior_dir.is_dir() and any(behavior_dir.glob("*.json"))):
        report.warn(behavior_dir, "aucun fichier de règles comportementales")

    strict = args.strict and report.warnings
    ok = not report.errors and not strict

    if args.format == "json":
        print(json.dumps({
            "ok": ok,
            "checked_files": report.checked_files,
            "yara_files": report.rule_files,
            "behavior_rules": report.behavior_rules,
            "signature_rows": report.sig_rows,
            "errors": len(report.errors),
            "warnings": len(report.warnings),
            "findings": [vars(f) for f in report.findings],
        }, indent=2, ensure_ascii=False))
    elif args.format == "github":
        for f in report.findings:
            location = f"{f.path}:{f.line}" if f.line else f.path
            print(f"::{f.level} file={f.path},line={f.line or 1}::{location} — {f.message}")
        print(f"::notice::règles contrôlées : {report.rule_files} fichier(s) .yar, {report.behavior_rules} règle(s) comportementale(s), {report.sig_rows} signature(s)")
    else:
        for f in report.findings:
            location = f"{f.path}:{f.line}" if f.line else f.path
            print(f"{f.level.upper():8} {location}\n         {f.message}")
        print(
            f"\n{report.checked_files} fichier(s) contrôlé(s) — {report.rule_files} fichier(s) .yar, "
            f"{report.behavior_rules} règle(s) comportementale(s), {report.sig_rows} signature(s) ; "
            f"{len(report.errors)} erreur(s), {len(report.warnings)} avertissement(s)"
        )
        print("CONFORME" if ok else "NON CONFORME")

    if not ok:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
