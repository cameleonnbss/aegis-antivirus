# Feuille de route — v0.2 → v1.0

Découpée en **lots** (W = work package) parce que la contrainte de la machine est une
contrainte d'ordonnancement, pas une contrainte d'idées : disque C: 6,4 Go libres,
E: 649 Mo libres, ~5,5 Go de cibles cargo redondantes. **Un seul build lourd à la fois**
(`coordination/BUILD-ENV.md`).

Chaque lot est écrit pour être pris par une session différente sans attendre les autres,
sauf dépendance indiquée. Les critères de fin sont vérifiables, pas décoratifs.

## État par rapport à v0.1

Publié : `v0.1.0` (moteur, quarantaine, temps réel, réseau, interface).
En cours (`main` local) : `aegis-yara`, `aegis-rules`, `aegis-edr`, `data/rules/`,
interface enrichie (processus, règles), `aegis-update` (session #1), `aegis-desktop`
(session #1), `aegis-import` (session #4, commit `aad3a30`).
Corrections de la session docs/QA : démarrage du service rétabli (deux formats de règles
invalides), 62 règles YARA + 5 règles Sigma importées, linter + tests de non-régression.

## W1 — Fiabiliser le moteur de règles *(dépendance de tout le reste)*

**Problème** : le chargeur de règles est un point de défaillance unique, et la sévérité
d'une règle YARA n'est pas lue.

1. acceptation de `condition:` sur la ligne suivante (forme canonique YARA) ;
2. capture du bloc `meta:` → `description`, `severity`, `author`, `reference`
   remontés dans la `Threat` générée par `aegis-engine` ;
3. option de scan indépendante pour YARA (aujourd'hui exécutée sous
   `enable_signatures`) ;
4. chargement récursif **ou** avertissement explicite quand un sous-dossier est ignoré ;
5. déséchappement des motifs (`\\`, `\n`, `\t`) — seul `\"` est traité aujourd'hui.

**Fin** : `cargo test -p aegis-yara -p aegis-engine` vert ; les mêmes règles existantes
produisent les mêmes correspondances ; un fichier `meta: severity = "medium"` donne un
verdict `Suspicious` et non `Malicious` ; le linter est mis à jour en même temps
(`tools/lint_rules.py` reflète la grammaire *réelle*).
**Zone** : `crates/aegis-yara`, `crates/aegis-engine` (WorkBuddy). Request détaillée :
`REQUESTS/deepai-docs-qa.md`.

## W2 — Déclencheur `process_launch` (nom + ligne de commande + parent)

**Problème** : `aegis-rules::Trigger::ProcessNameContains` est le seul signal
processus. Mesure effectuée avec `tools/sigma_import.py rapport` sur six règles
`process_creation` réelles de SigmaHQ : **0 importable**. Le produit ne peut donc pas
détecter l'abus de LOLBins à l'exécution, alors qu'il détecte le *script* qui le fait.

1. enrichir l'événement processus dans `aegis-realtime` : `name`, `command_line`,
   `parent_name`, `exe_path` (via `aegis-edr`/`sysinfo`, ou CreateToolhelp32Snapshot) ;
2. nouveau déclencheur `process_launch { name_contains, command_line_contains_all,
   parent_contains }` avec composition ET ;
3. exclusions par règle (`exclude_command_line_contains`) ;
4. ré-exécuter l'import Sigma : objectif ≥ 60 % des règles `process_creation` du corpus
   testé, mesuré par `rapport`.

**Fin** : la règle Shadow Copies Deletion est importée **sans** dégradation de fidélité ;
les tests de l'import prouvent que `certutil.exe` seul ne déclenche rien.
**Dépend de** : rien. **Bloque** : W7.

## W3 — Attributions DRL-1.1 dans les alertes *(non attribué — bloque la licence)*

`BehaviorRule` doit porter `author`, `reference`, `license` ; la `Threat` et l'affichage
(bureau + interface web) doivent les montrer. C'est une obligation de licence, pas une option
esthétique : la clause « correspondances » de la DRL-1.1 exige l'auteur **dans le
message basé sur la correspondance**.

**Fin** : `GET /api/rules` renvoie les auteurs ; une alerte issue d'une règle importée
cite son auteur ; test sur `sigma_imported.json`.

## W4 — Installation réelle sous Windows *(non attribué)*

Service SCM (`sc create`/API), démarrage au boot, compte dédié, arrêt réservé à
l'administrateur, procédure de désinstallation propre, `aegis-desktop` lancé en
session utilisateur. **Sans** pilote non signé.

**Fin** : `Aegis.exe install-service` / `uninstall-service` testés sur la machine,
redémarrage vérifié, `docs/SERVICE.md` écrit.

## W5 — Auto-protection minimale *(pris : session #6, crate `aegis-shield`, claim `TASKS/10-shield-selfprotect.claim`)*

HMAC du journal en append (journal chaîné), contrôle d'intégrité des fichiers de règles et
de signatures au démarrage via un manifeste (une modification brutale = alerte, pas un
silence), détection d'écrasement du binaire,
jeton d'API par exécution à comparaison en temps constant, à la place de l'en-tête statique.

**Dépendance** : signer le manifeste avec la clé publique Ed25519 **déjà compilée dans
`aegis-update`**. Sans ça, un attaquant qui peut écrire dans `data/` réécrit aussi le
manifeste : l'intégrité devient une déclaration au lieu d'une preuve. Le jeton doit être
lu dans un fichier à permissions restreintes, et protége donc des **autres comptes**,
pas du compte courant — à écrire tel quel dans la documentation.

**Fin** : l'altération de `data/rules/aegis.yar` est signalée ; l'API refuse un
client sans jeton ; tests dans `crates/aegis-shield/tests/`.

## W6 — Chaîne de mise à jour industrialisée *(pris : session #1, crate `aegis-update`)*

Clé publique compilée, outil de signature du flux, rotation de clé documentée, publication
CI (`release.yml`), test du cas « version inchangée » (rouge signalé par la session #4),
test de rollback après application ratée.

**Fin** : `aegis-feed` signe, `aegis-update` vérifie, un flux altéré est rejeté en test,
la rollback est démontrée.

## W7 — Élargir le corpus de détection *(corpus : fait ; W1 et W2 en amont)*

Dans l'ordre de rentabilité :

1. import des bases ClamAV (`aegis-import`, fait) → des centaines de milliers
   d'empreintes ;
2. règles de **chemin** (persistance, exécution depuis `%TEMP%`, supports amovibles) :
   peu coûteuses, faux positifs maîtrisés ;
3. règles de **contenu** supplémentaires : seulement après W1 (sévérité lisible) ;
4. règles `process_launch` : seulement après W2 ;
5. jeu négatif élargi : 25 documents inoffensifs types (bureautique, code, sauvegardes).

**Fin** : corpus chiffré par `tools/lint_rules.py --format json`, zéro faux positif sur
le jeu négatif, tableau de `docs/DETECTION.md` tenu à jour.

## W8 — Interface de bureau *(pris : session #1, crate `aegis-desktop`)*

`aegis-desktop` (egui/eframe) : tableau de bord, analyse, quarantaine, processus,
règles, mises à jour, journal d'alertes, réglages. Contrôles qui **agissent** sur le
service, pas des commutateurs décoratifs.

**Fin** : l'application se lance sans navigateur, affiche l'état réel, et chaque bouton
change l'état du démon (vérifié par `GET /api/status` avant/après).

## W9 — Mesures et crédibilité

Benchmark de vitesse de scan, RAM résidente, taux de faux positifs sur le jeu négatif,
document `docs/BENCHMARK.md` reproductible (script + machine + dates). Sans mesure, les
revendications de `docs/COMPARISON.md` restent des opinions.

## Contraintes d'exécution (à lire avant de lancer un build)

- une cible cargo par vague, sur **C:** tant que E: reste sous 1 Go ;
- ne pas supprimer `E:/aegis-target` : il contient les seuls binaires précompilés ;
- `RUSTUP_HOME=C:/aegis-rustup`, `RUSTFLAGS=-L C:/aegis-winlib`, outil
  `stable-x86_64-pc-windows-gnu` ;
- aucun chemin de build non-ASCII (le linker mingw échoue sur « caméléon ») ;
- jamais la chaîne EICAR sur disque.

## Dettes déjà payées pendant cette vague

- démarrage du service empêché par deux formats de règles invalides → corrigé, verrouillé
  par linter + 10 tests ;
- 62 règles YARA sans faux positif mesuré sur 5 documents inoffensifs ;
- import Sigma outillé, avec refus explicite plutôt qu'amputation silencieuse ;
- attribution DRL-1.1 conservée dans les fichiers de règles.
