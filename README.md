# Aegis 0.3.0

Antivirus local **défensif**, écrit en Rust, avec interface web embarquée servie en local.
Ce dépôt est un projet fonctionnel : il se compile, se teste et s'exécute.

## Ce que fait Aegis

- **Analyse par signatures SHA-256** : base locale chargée depuis `data/signatures.txt`.
- **Heuristique statique** : entropie des exécutables PE, API d'injection, commandes obfusquées, fichier de test EICAR.
- **Analyse récursive parallèle** (Rayon), avec limites de taille et de profondeur.
- **Quarantaine chiffrée** AES-256-GCM, restauration avec vérification SHA-256.
- **Protection temps réel user-mode** : surveillance du système de fichiers (`notify`), déduplication, fichiers-appâts anti-ransomware.
- **Protection réseau locale** : filtre DNS/IOC et proxy HTTP/CONNECT sur `127.0.0.1`, avec blocage par domaine.
- **Règles de type YARA** (v0.2) : sous-ensemble local de `data/rules/*.yar`, intégré au moteur de scan (sans dépendance lourde).
- **Règles comportementales** (v0.2) : format JSON inspiré de Sigma, appliqué aux événements fichier, réseau et processus.
- **Inventaire EDR local** (v0.2) : liste des processus, CPU, mémoire, indicateurs simples à vérifier manuellement.
- **Application de bureau native** (v0.2) : fenêtre eframe/egui qui pilote le service via l'API locale.
- **Mises à jour signées** (v0.2) : flux Ed25519 + SHA-256, vérification avant application, rollback.
- **Interface locale** : tableau de bord, analyse, quarantaine, réseau, journaux, processus, règles, paramètres, thème sombre.
- **Aucune télémétrie**, aucun appel LLM, aucun envoi de fichier hors du poste.

## Limites importantes

Ce n'est **pas** un produit commercial équivalent à Bitdefender ou Kaspersky :

- pas de pilote noyau signé (minifilter) : la protection temps réel est **user-mode** et contournable par un processus disposant des droits administrateur ;
- pas de moteur YARA complet dans cette version v0.1 : signatures par hash + heuristique deterministe ;
- pas d'inspection TLS par MITM : le proxy filtre les noms de domaine et relaie le flux chiffré sans le déchiffrer ;
- aucune promesse de détection universelle, aucun « 100 % » ;
- format de base de signature local, non compatible directement avec les bases commerciales.

Ces limites sont voulues et documentées pour rester honnête sur le niveau de protection réel.

## Compilation

Rust 1.98 ou supérieur (édition 2021).

```bash
cd aegis
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
```

Sur Windows avec un nom d'utilisateur contenant des accents, le linker MinGW échoue si le
répertoire `target` est dans un chemin non ASCII. Utiliser un répertoire de build ASCII :

```bat
set CARGO_TARGET_DIR=C:\aegis-target
cargo build --release --workspace
```

Le script `build.bat`, situé dans le dossier parent `crown AV`, fait cela automatiquement
et copie l'exécutable dans `crown AV\`.

## Utilisation

### Interface graphique locale

Depuis le dossier `crown AV` (parent de `aegis`) :

```bat
lancer.bat
```

Puis ouvrir <http://127.0.0.1:8787/>. Le proxy local écoute sur le port 8788.

Sans le script :

```bash
aegis-service daemon --port 8787 --data ./data --watch "C:\Users\..."
```

### Application de bureau native

```bash
cargo run -p aegis-desktop -- --port 8787
```

La fenêtre n'a pas de logique de sécurité : elle affiche et pilote le service local.
Voir `crates/aegis-desktop/README.md` et `docs/UPDATE.md` pour les mises à jour signées.

### Ligne de commande

```bash
aegis-service status
aegis-service scan "C:\chemin\a\analyser"
aegis-service selftest
aegis-service quarantine list
aegis-service quarantine restore <id> ./data/restored
aegis-service quarantine delete <id>
aegis-service signatures reload
```

### Configuration du proxy

Dans les paramètres réseau du système, définir le proxy HTTP/HTTPS sur `127.0.0.1:8788`.
Pour tester le blocage, visiter `http://malware.test/` : la connexion doit être refusée
avec un message « Bloqué par Aegis ».

## Formats de données

`data/signatures.txt` — une entrée par ligne :

```
# sha256|nom|gravite|categorie
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f|EICAR-Standard-Antivirus-Test-File|medium|test
```

`data/blocklist.txt` — un domaine par ligne (format hosts accepté).
`data/ioc.txt` — `domain:...`, `ip:...` ou `hash:...` par ligne.

Le fichier de test EICAR n'est jamais écrit sur disque par les tests ou l'auto-test.
L'interface propose un auto-test en mémoire ; un fichier EICAR réel détecté sur disque
reste soumis à la politique configurée, sans exception basée sur son nom.

`data/rules/*.yar` — règles YARA locales (sous-ensemble), interprétées au démarrage du service.
`data/rules/behavior/*.json` — règles comportementales :

```json
{
  "id": "behavior.canary.modified",
  "title": "Fichier-appât modifié",
  "description": "...",
  "severity": "critical",
  "trigger": { "type": "canary_modified" },
  "action": "Block"
}
```

Les déclencheurs disponibles sont `file_path_contains`, `blocked_domain_contains`,
`canary_modified` et `process_name_contains`.

## Architecture

```
crates/aegis-common     types partagés, erreurs, sérialisation
crates/aegis-engine     signatures, heuristique, scan parallèle, quarantaine
crates/aegis-realtime   surveillance notify, fichiers-appâts
crates/aegis-network    filtre DNS/IOC, proxy HTTP CONNECT
crates/aegis-yara       moteur de règles .yar locales (sous-ensemble YARA)
crates/aegis-rules      règles comportementales JSON (Sigma-like)
crates/aegis-edr        inventaire des processus
crates/aegis-import     import de listes et flux de menaces externes
crates/aegis-update     flux de signatures signées Ed25519
crates/aegis-desktop    application de bureau native eframe/egui
crates/aegis-service    CLI, API HTTP locale, interface embarquée
ui/                     tableau de bord HTML/CSS/JS sans dépendance
data/                   signatures et listes locales
```

Le moteur émet un **verdict**, la politique applicative décide de l'**action**
(autoriser, avertir, bloquer, quarantainer, observer). Cette séparation permet le mode
observation et évite les blocages automatiques involontaires.

## Tests

```bash
cargo test --workspace --all-targets
```

Les tests couvrent : détection EICAR par contenu, absence de faux positif sur un texte
anodin, entropie, compteurs et profondeur d'analyse, cycle complet quarantaine →
restauration avec contrôle d'intégrité, surveillance des fichiers-appâts, filtrage
réseau, persistance des paramètres, blocage des adresses IP IOC et lecture HTTP fragmentée.
La commande `aegis-service selftest` effectue le même contrôle EICAR sur l'exécutable réel,
en mémoire.

## Sécurité

- Aucun secret codé en dur. La clé de quarantaine est générée localement dans `data/quarantine.key` ; sur Windows, elle n'est pas protégée par DPAPI dans cette version.
- Les paramètres sont persistés atomiquement dans `data/settings.json`.
- Le serveur HTTP n'écoute que sur `127.0.0.1`, valide `Host`/`Origin` et exige un en-tête client pour les routes `/api/*`.
- Le proxy ne relaie que les destinations TCP sur les ports 80 et 443 et n'est pas un proxy ouvert.
- Aucune télémétrie : le champ `telemetry_enabled` est fixé à `false`.

## Dépôt et release

- Code source : <https://github.com/cameleonnbss/aegis-antivirus>
- Release `v0.1.0` : <https://github.com/cameleonnbss/aegis-antivirus/releases/tag/v0.1.0>
- L'archive Windows contient l'exécutable, les données de signatures et la documentation.
  Elle n'est **pas signée numériquement** dans cette version préliminaire.

Pour tester l'API locale en ligne de commande :

```bash
curl -H "x-aegis-client: aegis-ui" http://127.0.0.1:8787/api/status
```

## Licence

AGPL-3.0-or-later.
