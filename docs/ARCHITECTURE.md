# Architecture

Document technique. Il décrit l'état **réel** du dépôt, pas l'état visé : les écarts
entre les contrats figés et le code compilé sont signalés explicitement, parce que
c'est ce qui a coûté deux jours de builds cassés à l'équipe.

Dernière vérification : 2026-11-28, sur la branche `main` locale (commit `aad3a30`) et
l'exécutable `crown AV/Aegis.exe`.

## Vue d'ensemble

```
                 ┌──────────────────────────────────────────────┐
                 │              aegis-desktop (egui)            │
                 │  application native, cliente de l'API locale │
                 └───────────────────────┬──────────────────────┘
                                         │ HTTP/1.1 127.0.0.1
                                         │ en-tête x-aegis-client: aegis-ui
┌────────────────────────────────────────▼───────────────────────────────────────┐
│                                 aegis-service                                  │
│  CLI (daemon|scan|selftest) · serveur HTTP boucle locale · file de tâches       │
└───┬───────────────┬───────────────────┬──────────────────┬───────────────┬─────┘
    │               │                   │                  │               │
┌───▼────┐   ┌──────▼──────┐    ┌───────▼──────┐   ┌───────▼─────┐  ┌──────▼─────┐
│ engine │   │  realtime   │    │   network    │   │     edr     │  │   update   │
│ scan   │   │ notify +    │    │ DNS/IOC +    │   │ sysinfo     │  │ Ed25519    │
│ + quar.│   │ canaries    │    │ proxy HTTP   │   │ inventaire  │  │ atomique + │
│        │   │ ransomware  │    │              │   │ processus   │  │ rollback   │
└───┬────┘   └──────┬──────┘    └───────┬──────┘   └──────┬──────┘  └──────┬─────┘
    │               │                   │                  │               │
┌───▼───────────────▼───────────────────▼──────────────────▼───────────────▼─────┐
│  aegis-common : types partagés (Detection, Threat, Verdict, PolicyAction,       │
│  FileEvent, NetworkEvent, ScanOptions) + module `contract` (contrats figés)     │
└────────────────────────────────────────────────────────────────────────────────┘
    │                                   │
┌───▼─────────┐                   ┌─────▼──────────┐
│ aegis-yara  │  règles .yar      │  aegis-rules   │  règles comportementales JSON
└─────────────┘                   └────────────────┘
```

Les crates dépendants ne connaissent que `aegis-common`. Aucun crate de détection
n'appelle le réseau, sauf `aegis-update` (téléchargement du flux de signatures) et
`aegis-desktop` (client HTTP de la boucle locale).

## Crates livrés

| Crate | Binaire/librairie | Rôle | Dépendances lourdes |
|---|---|---|---|
| `aegis-common` | lib | Types partagés, contrats, erreurs | — |
| `aegis-engine` | lib | Signatures SHA-256, heuristique, scan parallèle, quarantaine AES-256-GCM | `rayon`, `walkdir`, `aes-gcm` |
| `aegis-yara` | lib | Sous-ensemble YARA local (parseur maison) | — (aucune dépendance externe) |
| `aegis-rules` | lib | Règles comportementales JSON (inspirées de Sigma) | — |
| `aegis-realtime` | lib | `notify`, fichiers-appâts, garde anti-ransomware | `notify` |
| `aegis-network` | lib | Filtre DNS/IOC, proxy HTTP/CONNECT local | `hickory-*` non requis |
| `aegis-edr` | lib | Inventaire processus | `sysinfo` |
| `aegis-import` | lib + CLI | Import ClamAV `.hdb`/`.hsb`/`.hfb` → format local | — |
| `aegis-update` | lib + CLI | Flux de signatures signé Ed25519, application atomique, rollback | `ed25519-dalek` |
| `aegis-service` | `aegis-service.exe` | Démon, API locale, CLI `daemon`/`scan`/`selftest` | — |
| `aegis-desktop` | `aegis-desktop.exe` | **Application de bureau native** (egui/eframe) | `eframe` |

## Ce qui est réellement synchrone, et ce que promettent les contrats

Le module `aegis_common::contract` contient les **contrats asynchrones** figés avant
l'implémentation (`ScanEngine`, `RealtimeGuard`, `NetworkSource`, `UiBridge`,
`SignatureUpdater`). L'implémentation livrée est, elle, largement **synchrone** :

- `Engine::scan_file` / `scan_bytes` / `scan_path` sont des méthodes synchrones,
  parallélisées en interne avec Rayon ;
- `RealtimeMonitor::start` lance des threads et communique par `std::sync::mpsc` ;
- `NetworkGuard::start` idem ;
- `aegis-desktop` parle au service par HTTP sur la boucle locale, **pas** par IPC
  partagé.

`aegis-network::contract_impl` et `aegis-realtime` implémentent les traits `async`
(`async-trait`) pour le chemin de test, mais le démon n'utilise pas ce chemin. Le
crate `aegis-ipc` prévu dans la conception initiale **n'existe pas**.

Conséquence pratique pour un contributeur : brancher un nouveau moteur sur les
contrats asynchrones est possible, mais le démon appelle les méthodes synchrones.
Toute migration doit être décidée dans `coordination/DECISIONS.md`, pas faite en
passant.

## Flux de données

1. **Analyse à la demande** : `POST /api/scan` → `Engine::scan_path` (Rayon, limites
   `ScanOptions::default()` : récursif, profondeur 24, 256 Mio par fichier,
   exclusions) → `Detection` → journal en mémoire + `GET /api/reports`.
2. **Détection, trois couches, un seul verdict** :
   hash de signature (`SIG.*`) → heuristique (`HEUR.*`) → règles YARA (`YARA.*`).
   Le verdict est calculé séparément de l'action de politique : un match produit une
   `Threat`, la politique décide `Allow`/`Warn`/`Block`/`Quarantine`/`Observe`.
3. **Temps réel** : `notify` sur les racines surveillées → déduplication →
   garde anti-ransomware (fenêtre de 10 s, seuils 15 modifications / 8 renommages) →
   règles comportementales (`aegis-rules`) → décision + alerte.
4. **Réseau** : requête DNS/HTTP du navigateur → `DnsFilter`/`IocMatcher` →
   décision `Block`/`Allow` → événement → corrélation de règles.
5. **Mise à jour** : `aegis-update` récupère le manifeste, vérifie la signature
   Ed25519 **avant** d'écrire, applique atomiquement (fichier temporaire + renommage),
   garde la version précédente pour le rollback.

## Format et limites des règles

Le chargeur de règles est **le point de défaillance le plus critique du produit** :
`YaraEngine::load_dir` et `RuleSet::load_dir` remontent `Err` jusqu'à `State::new`,
donc un seul fichier mal formé empêche le service de démarrer. Deux incidents de ce
type ont été corrigés le 2026-11-28 (voir `docs/RULES-GUIDE.md`). Les contrôleurs :

- `tools/lint_rules.py` (statique, aucune compilation, exécuté en CI) ;
- `crates/aegis-yara/tests/shipped_rules.rs` et
  `crates/aegis-rules/tests/shipped_behavior.rs` (chargent le contenu réellement livré).

Faits à connaître : les listes sont **non récursives** (`fs::read_dir`) — un
sous-dossier de `data/rules/` est ignoré silencieusement ; les blocs `meta:` sont
ignorés, donc la sévérité voulue d'une règle YARA n'est pas lue ; les antislashes ne
sont pas déséchappés (seule la séquence `\"` l'est).

## Persistance locale

Tout est sous le répertoire passé à `--data` :

| Fichier | Contenu | Chiffré |
|---|---|---|
| `signatures.txt` | base de signatures `sha256\|nom\|gravite\|categorie` | non |
| `rules/*.yar` | règles de contenu | non |
| `rules/behavior/*.json` | règles comportementales | non |
| `blocklist.txt`, `ioc.txt` | DNS/IOC | non |
| `settings.json` | réglages (écriture atomique) | non |
| `quarantine.json`, `quarantine/` | entrées et blobs | **oui, AES-256-GCM** |
| `quarantine.key` | clé de la quarantaine | non (d'où `docs/THREAT-MODEL.md` §5) |

Aucune écriture hors de ce répertoire, sauf le cache de mise à jour.

## Ports et interface

- Service HTTP : `127.0.0.1:8787` (option `--port`). Non exposé sur la carte réseau,
  et refusé si l'adresse de liaison n'est pas une boucle locale.
- Protection CSRF : toute route `/api/*` exige `x-aegis-client: aegis-ui`.
- L'interface embarquée servie par le service reste un **outil de diagnostic** ; la
  surface produit est `aegis-desktop`.

## Choix assumés

1. **Un seul binaire, pas de runtime.** Le service est un exécutable autonome ;
   l'application de bureau est un second exécutable qui lui parle en HTTP local.
   Node, Electron et un webview distant sont volontairement absents.
2. **User-mode en v0.x.** Un minifilter exige un pilote signé WHQL : hors de portée
   du projet aujourd'hui, et dit comme tel (`docs/COMPARISON.md`).
3. **Pas de MITM TLS.** Le proxy filtre le nom de domaine et le SNI, relaie le flux
   chiffré sans le déchiffrer.
4. **Pas de LLM, pas de télémétrie.** Le moteur est déterministe et auditable ;
   `docs/PRIVACY.md` est une contrainte, pas une recommandation.
