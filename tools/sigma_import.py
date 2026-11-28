#!/usr/bin/env python3
"""Importe des règles Sigma (SigmaHQ, licence DRL-1.1) vers le format `aegis-rules`.

Ce qu'il fait vraiment
----------------------
1. Lit un sous-ensemble utile du YAML Sigma (scalars, listes, sélecteurs
   `Champ|modificateur`, blocs `detection`/`condition`) **sans dépendance externe** —
   ni PyYAML ni réseau : le poste de build n'a ni l'un ni l'autre de garanti.
2. Projette chaque règle sur les déclencheurs réellement exprimables par
   `aegis_rules::Trigger` : `process_name_contains`, `file_path_contains`,
   `blocked_domain_contains`, `canary_modified`.
3. **Refuse de mentir.** `aegis-realtime` ne fournit aujourd'hui que le *nom* du
   processus à `RuleSet::evaluate_process` : ni ligne de commande, ni image
   complète, ni parent. Une règle Sigma qui repose sur `CommandLine` ne peut donc
   pas être convertie fidèlement. Elle est listée dans le rapport `non importée`
   avec le champ manquant, plutôt qu'amputée silencieusement en générateur de
   faux positifs (ex. `certutil.exe` est un binaire Microsoft signé, légitime).
4. Conserve l'attribution exigée par la DRL-1.1 : `author`, `sigma_id`,
   `reference`, `license`. La clause « matches » de la DRL impose aussi que
   l'auteur apparaisse dans l'alerte affichée — voir `docs/RULES-GUIDE.md` et la
   demande `REQUESTS/deepai-docs-qa.md` (le struct `BehaviorRule` ne porte pas
   encore ces champs).

Usage
-----
    python tools/sigma_import.py rapport --file regle.yml
    python tools/sigma_import.py import --file regle.yml -o data/rules/behavior/imported.json
    python tools/sigma_import.py import --dir SigmaHQ/rules/windows --limit 50

La commande `rapport` n'écrit rien : elle indique, règle par règle, ce qui est
importable et ce qui manque au moteur. C'est le pilotage de la dette fonctionnelle.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

LICENSE = "DRL-1.1"
ATTRIBUTION_URL = "https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md"

# level: Sigma -> ThreatSeverity (noms EXACTS des variantes Rust, cf. aegis-common)
LEVEL_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Info",
    "info": "Info",
}
# Gravité -> action par défaut. On n'exécute jamais un blocage automatique sur du
# « medium » : le mode observation reste la politique par défaut du projet.
ACTION_MAP = {
    "Critical": "Block",
    "High": "Block",
    "Medium": "Warn",
    "Low": "Warn",
    "Info": "Observe",
}

# Champs Sigma exprimables aujourd'hui vs ce qui manque au moteur.
SUPPORTED_FIELDS = {"Image", "OriginalFileName", "ParentImage", "TargetFilename", "CommandLine"}
PROCESS_FIELDS = {"Image", "OriginalFileName", "ParentImage"}
MISSING_SUPPORT = {
    "CommandLine": "la ligne de commande n'est pas captée par aegis-realtime (Trigger::ProcessNameContains ne teste que le nom)",
    "ParentCommandLine": "aucun champ parent/ligne de commande dans les événements processus",
    "TargetObject": "les événements registre ne sont pas instrumentés",
    "EventID": "seuls les événements fichier/réseau/processus existent",
    "SourceName": "pas de collecte du journal d'événements Windows",
    "User": "pas d'identité dans l'inventaire processus",
    "Hashes": "le hachage n'est pas disponible dans les règles comportementales",
    "Details": "pas de collecte d'audit détaillé",
    "ImageLoaded": "pas de API-load events",
    "QueryResults": "pas de collecte DNS par requête sortante détaillée",
}


# --- Lecture YAML minimum -----------------------------------------------------
# Les fichiers Sigma sont du YAML régulier mais avec des blocs imbriqués
# (séquences de mappings, scalaires multi-modificateurs). Une bibliothèque
# externe n'est pas garantiée sur le poste de build : ce parseur couvre le
# sous-ensemble réellement rencontré et signale ce qu'il ne comprend pas.

KEY_RE = re.compile(r"^([A-Za-z0-9_.|\- ]+)\s*:(?:\s+(.*)|\s*)$")


def _scalar(value: str) -> Any:
    value = value.strip()
    if value in ("", "~", "null"):
        return None
    if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
        return value[1:-1]
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        return [_scalar(part) for part in inner.split(",")] if inner else []
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return value


def _is_key(text: str) -> bool:
    return bool(KEY_RE.match(text))


def _keysplit(text: str) -> tuple[str, str]:
    match = KEY_RE.match(text)
    return match.group(1).strip(), (match.group(2) or "").strip()


def _lines(raw: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for line in raw.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        # Les règles Sigma annotent leurs mots-clés : 'shadow'  # commentaire.
        # Un dièse précédé d'un espace ne se rencontre ni dans une URL ni dans
        # un chemin Windows : borne de troncature sûre.
        text = re.split(r"\s#", line.rstrip(), maxsplit=1)[0].rstrip()
        if not text.strip():
            continue
        out.append((len(text) - len(text.lstrip(" ")), text.strip()))
    return out


def _parse_block(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[Any, int]:
    if lines[index][1].startswith("- "):
        return _parse_list(lines, index, indent)
    return _parse_map(lines, index, indent)


def _parse_map(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[dict[str, Any], int]:
    node: dict[str, Any] = {}
    while index < len(lines):
        current_indent, text = lines[index]
        if current_indent < indent or (current_indent == indent and text.startswith("- ")):
            break
        if current_indent > indent or not _is_key(text):
            index += 1
            continue
        key, rest = _keysplit(text)
        index += 1
        if rest:
            node[key] = _scalar(rest)
            continue
        if index < len(lines) and lines[index][0] > indent:
            node[key], index = _parse_block(lines, index, lines[index][0])
        elif index < len(lines) and lines[index][0] == indent and lines[index][1].startswith("- "):
            node[key], index = _parse_list(lines, index, indent)
        else:
            node[key] = None
    return node, index


def _parse_list(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    while index < len(lines):
        current_indent, text = lines[index]
        if current_indent != indent or not text.startswith("- "):
            break
        content = text[2:].strip()
        body_indent = current_indent + 2
        index += 1
        if not content:
            if index < len(lines) and lines[index][0] >= body_indent:
                value, index = _parse_block(lines, index, lines[index][0])
                items.append(value)
            continue
        if not _is_key(content):
            items.append(_scalar(content))
            continue
        node: dict[str, Any] = {}
        key, rest = _keysplit(content)
        if rest:
            node[key] = _scalar(rest)
        elif index < len(lines) and lines[index][0] >= body_indent:
            node[key], index = _parse_block(lines, index, lines[index][0])
        else:
            node[key] = None
        while index < len(lines) and lines[index][0] >= body_indent and not lines[index][1].startswith("- "):
            sub, index = _parse_map(lines, index, lines[index][0])
            node.update(sub)
        items.append(node)
    return items, index


def _walk(raw: str) -> dict[str, Any]:
    lines = _lines(raw)
    if not lines:
        return {}
    value, _ = _parse_block(lines, 0, lines[0][0])
    return value if isinstance(value, dict) else {}


# --- Conversion ---------------------------------------------------------------
def _basename(value: str) -> str:
    return re.split(r"[\\/]", value)[-1].strip().strip("'\"")


def _flatten_values(node: Any) -> list[str]:
    out: list[str] = []

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            for value in item.values():
                walk(value)
        elif isinstance(item, (list, tuple)):
            for value in item:
                walk(value)
        elif isinstance(item, str) and item.strip():
            out.append(item.strip())

    walk(node)
    return out


def extract_detections(rule: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Retourne [(nom_du_selecteur, champ_sigma, {"modifier": …, "values": [...]})]."""
    detection = rule.get("detection") or {}
    if not isinstance(detection, dict):
        return []
    extracted: list[tuple[str, str, dict[str, Any]]] = []

    def add(name: str, body: Any) -> None:
        if isinstance(body, dict):
            for key, value in body.items():
                field, _, modifier = str(key).partition("|")
                extracted.append((name, field.strip(), {"modifier": modifier, "values": _flatten_values(value)}))
        elif isinstance(body, list):
            for entry in body:
                if isinstance(entry, (dict, list)):
                    add(name, entry)
                elif isinstance(entry, str) and entry.strip():
                    extracted.append((name, "keyword", {"modifier": "contains", "values": [entry.strip()]}))
        elif isinstance(body, str) and body.strip():
            extracted.append((name, "keyword", {"modifier": "contains", "values": [body.strip()]}))

    for name, body in detection.items():
        if name == "condition":
            continue
        add(name, body)
    return extracted


# Utilitaires livrés par Windows : les bloquer sur le seul nom du processus casse
# le système. Une règle qui ne peut pas exprimer sa condition de ligne de commande
# ne doit jamais devenir une règle « blocage sur nom de binaire Microsoft ».
LEGIT_SYSTEM_BINARIES = {
    "svchost", "powershell", "pwsh", "wmic", "cmd", "conhost", "dllhost",
    "certutil", "bitsadmin", "rundll32", "regsvr32", "mshta", "msiexec",
    "vssadmin", "diskshadow", "wbadmin", "taskkill", "schtasks", "reg",
    "net", "net1", "netsh", "sc", "ping", "curl", "takeown", "icacls",
    "attrib", "wevtutil", "pnputil", "msbuild", "installutil", "regasm",
}

# Une règle « fidélité réduite » est refusée par défaut : voir convert_rule().
ALLOW_REDUCED = False


def _file_token(value: str) -> str:
    """Fragment de chemin utilisable comme sous-chaîne (le moteur compare en contains)."""
    token = value.strip().strip("'\"").replace("\\\\", "\\").lower().lstrip("\\/")
    return token


def _is_filter(name: str) -> bool:
    return name.lower().startswith("filter")


def referenced_selections(condition: Any, available: set[str]) -> set[str]:
    """Sélections réellement utilisées par la condition (alias `all of selection*` inclus)."""
    if not isinstance(condition, str):
        return set(available)
    used: set[str] = set()
    for name in sorted(available, key=len, reverse=True):
        if re.search(r"\b%s\b" % re.escape(name), condition):
            used.add(name)
    for group in re.findall(r"\b(?:all|any|1)\s+of\s+([A-Za-z0-9_*]+)", condition):
        if group.endswith("*"):
            used |= {name for name in available if name.startswith(group[:-1])}
        else:
            used.add(group)
    return used or set(available)


def condition_shape(condition: Any) -> tuple[bool, bool]:
    """(utilise_et, utilise_ou) : décide si amputer un sélecteur change le sens de la règle."""
    text = str(condition or "").lower()
    return (" and " in text or "all of" in text), (" or " in text or "any of" in text)


def convert_rule(rule: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str], list[str]]:
    """Renvoie (règle_aegis_ou_None, motifs_de_rejet, avertissements)."""
    rejects: list[str] = []
    warnings: list[str] = []
    title = str(rule.get("title") or "").strip()
    author = str(rule.get("author") or "").strip()
    sigma_id = str(rule.get("id") or "").strip()
    if not title or not author:
        return None, ["règle Sigma sans title ou sans author : attribution DRL-1.1 impossible"], warnings

    level = str(rule.get("level") or "").strip().lower()
    severity = LEVEL_MAP.get(level)
    if severity is None:
        severity = "Medium"
        warnings.append("level %r inconnu, repli prudent sur Medium" % level)

    references = rule.get("references") or []
    if isinstance(references, list) and references:
        reference = str(references[0])
    elif isinstance(references, str):
        reference = references
    else:
        reference = ""

    detections = extract_detections(rule)
    available = {name for name, _field, _spec in detections}
    detection = rule.get("detection") or {}
    condition = detection.get("condition") if isinstance(detection, dict) else None
    used = referenced_selections(condition, available)
    uses_and, uses_or = condition_shape(condition)
    logsource = rule.get("logsource") or {}
    category = str(logsource.get("category") or "") if isinstance(logsource, dict) else ""

    process_tokens: list[str] = []
    file_tokens: list[str] = []
    dropped: set[str] = set()
    used_filters = sorted(name for name in used if _is_filter(name))
    for name, field, spec in detections:
        if name not in used:
            continue
        if _is_filter(name):
            # Un filtre Sigma est une NEGATION ; aegis-rules n'a pas d'exclusion par
            # règle : on ne peut que le signaler, jamais le transformer en détection.
            continue
        if field in MISSING_SUPPORT:
            rejects.append("%s porte sur %r : %s" % (name, field, MISSING_SUPPORT[field]))
            dropped.add(name)
            continue
        if field in PROCESS_FIELDS:
            for value in spec["values"]:
                token = _basename(value)
                if token.lower().endswith((".exe", ".dll")):
                    token = token[:-4]
                if len(token) >= 4 and re.fullmatch(r"[A-Za-z0-9_.\-]+", token):
                    process_tokens.append(token.lower())
        elif field in {"TargetFilename", "FileName", "CreationFileName", "SourceFilename", "TargetFilename|endswith"}:
            for value in spec["values"]:
                token = _file_token(value)
                if len(token) >= 6:
                    file_tokens.append(token)
        elif field in {"keyword", "category", "product", "ServiceName"}:
            for value in spec["values"]:
                token = _file_token(value)
                if len(token) >= 6:
                    file_tokens.append(token)
        else:
            rejects.append("%s porte sur %r : aucun déclencheur équivalent dans aegis-rules" % (name, field))

    # Une règle dont on ampute un sélecteur ne détecte plus la même chose : ce
    # qu'il reste est souvent « le nom d'un binaire Microsoft », donc un faux
    # positif massif. Par défaut on refuse, et on explique quoi ajouter au moteur.
    essential_loss = bool(rejects)
    if essential_loss and not ALLOW_REDUCED:
        return None, sorted(set(rejects)), warnings
    if rejects:
        warnings.append(
            "fidélité réduite : %s — la détection porte sur un sous-ensemble de la condition d'origine"
            % " ; ".join(sorted(set(rejects)))
        )

    tokens = file_tokens or process_tokens
    if not tokens:
        return None, sorted(set(rejects)) or ["aucun sélecteur exprimable par le moteur local"], warnings

    if file_tokens:
        # Le moteur compare en sous-chaîne : une simple extension (« .jpeg. ») n'est
        # pas un motif, c'est un générateur de faux positifs sur tout chemin la
        # contenant. On n'accepte qu'un fragment de chemin concret et discriminant.
        usable = [
            token
            for token in set(file_tokens)
            if len(token) >= 8 and ("\\" in token or "/" in token or not re.fullmatch(r"\.[a-z0-9._-]+", token))
        ]
        if not usable:
            return None, [
                "le motif importable est une extension/chaîne trop courte pour une comparaison en sous-chaîne "
                "(le moteur local ne sait pas exprimer « double extension »)"
            ], warnings
        file_tokens = usable

    # Le schéma local ne compose pas plusieurs conditions : on retient le motif le
    # plus discriminant (chemin complet de préférence, puis le plus long).
    value = sorted(set(tokens), key=lambda token: ("\\" in token or "/" in token, len(token)))[-1]
    trigger = {"type": "file_path_contains" if file_tokens else "process_name_contains", "value": value}

    action = ACTION_MAP[severity]
    if used_filters:
        # Filtres perdus = faux positifs attendus : jamais de blocage automatique.
        if action == "Block":
            action = "Warn"
        warnings.append(
            "filtres Sigma non applicables (%s) : le moteur n'a pas d'exclusion par règle, "
            "action ramenée à Warn" % ", ".join(used_filters)
        )
    if not file_tokens and value in LEGIT_SYSTEM_BINARIES:
        # Nom seul sur un binaire signé Microsoft : jamais de blocage, et on le dit.
        if action == "Block":
            action = "Warn"
        warnings.append(
            "%r est un utilitaire livré par Windows : correspondance sur le nom seul, action ramenée à Warn "
            "(le blocage nécessiterait le déclencheur process_launch avec ligne de commande)" % value
        )

    tactic = ""
    for tag in rule.get("tags") or []:
        text = str(tag)
        if text.startswith("attack.") and not text.startswith("attack.t"):
            tactic = text.split(".", 1)[1]
            break

    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:40]
    prefix = category.replace("_", ".") if category else "win"
    aegis_rule = {
        "id": "behavior.sigma.%s.%s" % (prefix, slug),
        "title": title[:120],
        "description": (
            "Import de la règle Sigma %s (niveau d'origine %s). %s"
            % (sigma_id or "sans id", level or "non précisé", str(rule.get("description") or "").strip())
        )[:460],
        "severity": severity,
        "trigger": trigger,
        "action": action,
        "author": author,
        "reference": reference or ATTRIBUTION_URL,
        "license": LICENSE,
        "sigma_id": sigma_id,
        "source": "sigma",
        "tactic": tactic,
        "fidelity": "reduite" if warnings else "nominale",
        "notes": (" ; ".join(warnings))[:400] or (
            "correspondance sur le nom du processus uniquement" if not file_tokens else "correspondance sur le chemin de fichier"
        ),
    }
    return aegis_rule, [], warnings


def load_rules(paths: list[Path]) -> list[tuple[Path, dict[str, Any] | None, str]]:
    loaded: list[tuple[Path, dict[str, Any] | None, str]] = []
    for path in paths:
        try:
            parsed = _walk(path.read_text(encoding="utf-8"))
        except OSError as error:
            loaded.append((path, None, f"lecture : {error}"))
            continue
        except Exception as error:  # analyse refusée : on le dit, on ne devine pas
            loaded.append((path, None, f"YAML non compris : {error}"))
            continue
        loaded.append((path, parsed, ""))
    return loaded


def cmd_report(args: argparse.Namespace) -> int:
    paths = collect(args)
    imported = rejected = 0
    for path, rule, error in load_rules(paths):
        if rule is None:
            print(f"SKIP            {path.name}\n         cause : {error}")
            rejected += 1
            continue
        converted, rejects, warnings = convert_rule(rule)
        if converted is None:
            print(f"NON IMPORTABLE  {path.name}\n         cause : {(rejects or ['aucun sélecteur exprimable'])[0]}")
            rejected += 1
        else:
            note = f" — {warnings[0][:90]}" if warnings else ""
            print(f"IMPORTABLE      {path.name} [{converted['severity']}/{converted['action']}] -> {converted['trigger']['type']}={converted['trigger']['value']}{note}")
            imported += 1
    print(f"\n{imported} importable(s), {rejected} en attente de support moteur sur {len(paths)} fichier(s)")
    print("Le blocage est structurel : aegis-realtime ne transmet que le nom du processus,")
    print("les sélections Sigma reposant sur CommandLine sont donc inexprimables.")
    print("Voir REQUESTS/deepai-docs-qa.md (déclencheur « process_launch » avec ligne de commande).")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    paths = collect(args)
    rules: list[dict[str, Any]] = []
    skipped: list[tuple[str, list[str]]] = []
    for path, rule, error in load_rules(paths):
        if rule is None:
            skipped.append((path.name, [error or "non analysé"]))
            continue
        converted, rejects, _ = convert_rule(rule)
        if converted is None:
            skipped.append((path.name, rejects))
            continue
        rules.append(converted)
        if args.limit and len(rules) >= args.limit:
            break

    rules, merged = dedupe_subsumed(rules)
    if merged:
        print("\nrègles subsumées (un motif plus large les absorbe déjà) :", file=sys.stderr)
        for rule_id, value in merged:
            print("  - %s (%r)" % (rule_id, value), file=sys.stderr)

    payload = json.dumps(rules, indent=2, ensure_ascii=False)
    if args.output:
        Path(args.output).write_text(payload + "\n", encoding="utf-8")
        print(f"{len(rules)} règle(s) écrite(s) dans {args.output}")
    else:
        print(payload)
    if skipped:
        print(f"\n{len(skipped)} règle(s) non importée(s) :", file=sys.stderr)
        for name, reasons in skipped[:20]:
            print(f"  - {name} : {reasons[0]}", file=sys.stderr)
    return 0


def dedupe_subsumed(rules: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    """Écarte les règles dont le motif est absorbé par un motif plus large déjà gardé.

    Le moteur compare en sous-chaîne : si le motif A est contenu dans le motif B,
    tout événement matché par B l'est aussi par A. Garder les deux produirait deux
    alertes pour un seul événement, donc une seule règle est conservée.
    """
    kept: list[dict[str, Any]] = []
    merged: list[tuple[str, str]] = []
    for rule in sorted(rules, key=lambda item: len(item["trigger"]["value"])):
        value = rule["trigger"]["value"]
        if any(other in value for other in (item["trigger"]["value"] for item in kept if item["trigger"]["type"] == rule["trigger"]["type"])):
            merged.append((rule["id"], value))
            continue
        kept.append(rule)
    return kept, merged


def collect(args: argparse.Namespace) -> list[Path]:
    paths: list[Path] = [Path(value) for value in (args.file or [])]
    if args.dir:
        root = Path(args.dir)
        cap = args.limit or 200
        paths.extend(sorted(root.rglob("*.yml"))[:cap])
    paths = [p for p in paths if p.is_file()]
    if not paths:
        raise SystemExit("aucun fichier Sigma fourni (--file ou --dir)")
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import Sigma -> règles comportementales Aegis (DRL-1.1)")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("rapport", "import"):
        sub_parser = sub.add_parser(name)
        sub_parser.add_argument("--file", action="append", type=str)
        sub_parser.add_argument("--dir", type=str)
        sub_parser.add_argument("--limit", type=int, default=0)
        sub_parser.add_argument("-o", "--output", type=str)
        sub_parser.add_argument(
            "--allow-reduced",
            action="store_true",
            help="importer quand même les règles amputées d'un sélecteur (déconseillé)",
        )
    args = parser.parse_args(argv)
    global ALLOW_REDUCED
    ALLOW_REDUCED = bool(getattr(args, "allow_reduced", False))
    handler = cmd_report if args.command == "rapport" else cmd_import
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
