# Guide des règles de détection

À lire **avant** d'ouvrir une pull-request touchant `data/`. Ce guide décrit la
grammaire réellement acceptée par le code, pas celle de YARA ni de Sigma. Les écarts
sont des bogues connus, listés à la fin ; y ajouter une règle qui les exploite casse
le service.

## Règle zéro : ne jamais écrire la chaîne EICAR sur disque

Defender la supprime à la volée (`os error 225`) et a déjà détruit des fichiers du
dépôt. Les tests l'utilisent **en mémoire** (`Engine::scan_bytes`). Les outils du dépôt
la reconstituent à partir de sa forme encodée et refusent toute règle qui la contient.

## Règle une : un fichier invalide = service qui ne démarre pas

`YaraEngine::load_dir` et `RuleSet::load_dir` propagent `Err` jusqu'à `State::new`.
Il n'y a pas de « chargement partiel » ni de journal d'erreur visible dans l'interface.
Deux incidents du 2026-11-28 :

| Incident | Symptôme | Cause exacte |
|---|---|---|
| `condition:` sur une ligne, valeur sur la suivante | `aegis-service daemon` échoue au démarrage | le parseur lit `line.trim_start_matches("condition:").trim()` et trouve une chaîne vide |
| `severity: "critical"` en minuscules | idem | `ThreatSeverity` n'a pas de `#[serde(rename_all)]` : Serde attend les noms **exacts** des variantes Rust |

Contrôles obligatoires, tous deux verts avant commit :

```bash
python tools/lint_rules.py --strict          # statique, ne compile rien
cargo test -p aegis-yara -p aegis-rules      # charge le contenu réellement livré
```

Le linter est dans le workflow `rules.yml` (indépendant de `ci.yml`).

## Écrire une règle YARA : sous-ensemble accepté

Le moteur est un parseur maison de ~200 lignes (`crates/aegis-yara/src/lib.rs`).

Accepté :

```yara
rule Nom_De_Regle
{
    // commentaire de ligne entière, en français, avec l'intention et la sévérité visée
    strings:
        $a = "texte exact" nocase
        $b = "autre texte"
    condition: any of them          // ou : all of them  |  N of them
}
```

Refusé — **et le refus est silencieux ou catastrophique** :

| Syntaxe YARA réelle | Ce qui se passe ici |
|---|---|
| `condition:` puis la valeur sur la ligne suivante | **erreur de chargement** → service mort |
| `any of ($a, $b)`, `1 of ($x*)`, `$a and $b`, `filesize > 100` | **erreur de chargement** |
| `$a = { 4D 5A 90 00 }` (hex) | la valeur est comparée **littéralement** : la règle ne correspond jamais |
| `$a = /regex/` | idem, comparaison littérale |
| `$a = "texte" wide` / `ascii` / `fullword` / `base64` | le mot est **avalé dans la valeur recherchée** (`trim_end_matches` ne retire que `nocase`) |
| `$a = "chemin\\dos"` | le parseur ne désèche pas : il cherche deux antislashes, donc **jamais de correspondance** sur un chemin Windows. Écrire un antislash simple |
| `meta:` (`description`, `severity`, `author`, `reference`) | bloc **ignoré**. La sévérité n'est pas lue : tout match devient `High` |
| `import "pe"`, boucles, tableaux | non pris en charge |
| `private rule` / `global rule` | l'identifiant lu est « private » / « global » |
| commentaire de fin de ligne (`$a = "x" // note`) | la suite de la ligne est absorbée dans la valeur |

Le linter signale chacun de ces cas ; `tools/lint_rules.py` est la référence, pas ce tableau.

### Qualité d'un motif

- un motif de **moins de 5 caractères** est une erreur de revue, sauf s'il n'apparaît
  jamais seul (`all of them` / `N of them`) — alors on le justifie :

  ```yara
  rule Ransomware_Vssadmin_For_C_All
  {
      // linter: allow-short-needle  (« /for= » n'est jamais seul : all() avec « delete shadows »)
      strings:
          $a = "delete shadows" nocase
          $b = "/for=" nocase
      condition: all of them
  }
  ```

- **deux motifs** dès qu'un terme a un usage légitime (`sleep(`, `mutex`, `nvidia-smi`,
  `certutil`, `jitter`…) ;
- jamais de nom de règle dupliqué entre deux fichiers : le moteur déduplique les
  `rule_id` identiques, la seconde règle devient invisible ;
- pas de sous-ensemble de motif : si `"diskshadow"` est présent, `"shadow"` ne sert à rien.

### Test obligatoire

Ajouter au fichier de test du crate (ou au vôtre) un cas positif **et** un cas négatif,
avec un contenu réel mais inoffensif :

```rust
let hits = engine.scan(b"batch: vssadmin.exe delete shadows /for=c: /all /quiet")?;
assert!(hits.iter().any(|id| id.contains("Vssadmin")));
```

Le test `benign_document_does_not_match` de `crates/aegis-yara/tests/shipped_rules.rs`
contient cinq documents inoffensifs (recette, facture, notes, CSV, page HTML) : une
nouvelle règle qui les fait matcher n'est pas fusionnable.

## Écrire une règle comportementale (JSON)

`data/rules/behavior/*.json` — un tableau d'objets. **Un seul déclencheur par règle**,
aucune composition booléenne, pas d'exclusion.

```json
{
  "id": "behavior.persistence.startup-folder",
  "title": "Écriture dans le dossier Démarrage",
  "description": "Une persistance classique : binaire déposé dans Programs\\Startup.",
  "severity": "High",
  "trigger": { "type": "file_path_contains", "value": "programs\\startup" },
  "action": "Block"
}
```

Valeurs exactes attendues par Serde :

- `severity` : `Unknown`, `Info`, `Low`, `Medium`, `High`, `Critical`
  (majuscule initiale — contrairement à `data/signatures.txt`, lu par `parse_severity()`
  qui lui accepte `high`, `critical`…) ;
- `action` : `Allow`, `Warn`, `Block`, `Quarantine`, `Observe` ;
- `trigger.type` : `file_path_contains`, `blocked_domain_contains`, `canary_modified`,
  `process_name_contains` (`value` requis pour les trois autres, absent pour `canary_modified`).

Règles de revue :

1. `action: "Block"` uniquement avec `severity` `High` ou `Critical` (contrôlé par test) ;
2. `value` ≥ 4 caractères, en minuscules (la comparaison est insensible à la casse sur
   le chemin, **contenu** tel quel dans le JSON pour les domaines) ;
3. un `id` préfixé par le domaine : `behavior.<domaine>.<detail>` ;
4. les clés inconnues (`author`, `reference`, `notes`, …) sont **ignorées** par Serde :
   elles documentent le dépôt, pas l'alerte. Les conserver est obligatoire pour la
   DRL-1.1, les afficher est une demande en cours.

## Importer depuis SigmaHQ

Les règles Sigma sont sous **DRL-1.1** : l'auteur doit rester identifié, y compris dans
les messages d'alerte. Utilisation :

```bash
python tools/sigma_import.py rapport --dir sigma/rules/windows/file     # ce qui est possible
python tools/sigma_import.py import  --dir sigma/rules/windows/file -o data/rules/behavior/sigma_imported.json
```

Le convertisseur **refuse** par défaut toute règle dont il doit amputer un sélecteur :
une règle `CommandLine` réduite à « le processus s'appelle svchost » bloquerait le
service hôte de Windows. Le rapport `rapport` dit précisément **quel champ moteur
manque** — c'est l'alimentation du backlog. Il ne faut jamais utiliser `--allow-reduced`
pour remplir un tableau de bord.

Le convertisseur signale aussi les filtres Sigma (`filter_main_*`) qu'il ne peut pas
exprimer, et **rétrograde l'action à `Warn`** dans ce cas : une règle sans exclusion ne
doit pas bloquer.

## Inscrire une source de règles

- les règles adaptées d'un projet (Raccine, SigmaHQ, corpora WAF) gardent un en-tête :
  `author`, licence, URI ;
- une règle entièrement nouvelle est sous `AGPL-3.0-or-later` comme le dépôt ;
- toute intégration est récapitulée dans `docs/OPEN-SOURCE.md`.

## Bogues connus à corriger avant d'élargir le corpus

| # | Fait | Effet | Correction visée |
|---|---|---|---|
| 1 | sévérité YARA forcée à `High` | toute règle à signal faible devient `Malicious` | lire `meta.severity` (ROADMAP W1) |
| 2 | `meta:` ignoré | description/auteur absents de l'alerte | capturer le bloc `meta` (W1) |
| 3 | chargement non récursif | `data/rules/mon_sous_dossier/` ignoré sans bruit | `walkdir` ou avertissement (W1) |
| 4 | pas de `process_launch` | ~100 % des règles Sigma `process_creation` inimportables | nouveau déclencheur (W2) |
| 5 | YARA exécuté sous `enable_signatures` | un scan « heuristique seule » n'exécute aucune règle | option indépendante (W1) |
