# Détection : ce que voit Aegis, ce qu'il ne voit pas

Ce document existe pour qu'on puisse dire « meilleur » sans mentir. Il remplace les
listes de fonctionnalités marketing par une matrice de visibilité : **une détection
n'existe que si l'événement qui la permet est réellement collecté.**

## Les trois couches de détection de fichiers

| Couche | Identifiant | Ce qu'elle compare | Coût | Faux positifs |
|---|---|---|---|---|
| Signature | `SIG.<hash8>` | SHA-256 exact du fichier contre `data/signatures.txt` | 1 hachage | quasi nuls |
| Heuristique | `HEUR.*` | motifs binaires et textuels : entropie des sections PE, import d'API d'injection, commandes obfusquées, fichier de test EICAR | lecture intégrale | dépend du seuil |
| Contenu (règles) | `YARA.<id>` | sous-ensemble YARA local, recherche de sous-chaînes sur le fichier décodé UTF-8 « lossy » | O(taille × motifs) | **maîtrisés par la revue** |

La couche « contenu » est exécutée **uniquement si `enable_signatures` est vrai**
(`crates/aegis-engine/src/lib.rs` : le bloc YARA est dans ce `if`). Un scan lancé avec
les heuristiques seules n'exécute donc aucune règle `.yar` — comportement surprenant,
documenté ici, corrigé dans `docs/ROADMAP.md` (W1).

## Verdict et politique sont deux décisions distinctes

`Threat` porte une sévérité ; `Detection::verdict` en découle ; l'**action** est prise
par la politique, pas par le détecteur. Règle du projet : rien n'est bloqué ni mis en
quarantaine sans une sévérité `High`/`Critical` **et** un mode de protection explicite.

Calcul réel du verdict (`scan_bytes`) :

- `Malicious` si une menace a `severity >= High` **ou** `confidence >= 0.99` ;
- `Suspicious` sinon, dès qu'il y a au moins une menace ;
- `Clean` si aucune ; `Skipped { reason }` si le fichier dépasse la limite `max_file_size_bytes`.

Piège à connaître : tout match YARA est écrit avec `severity = High`, `confidence = 0.9`
et `category = SuspiciousBehavior`, **quelle que soit la sévérité voulue par la règle**.
Le moteur ignore les blocs `meta:`. Écrire une règle à signal faible produit donc
directement un verdict `Malicious`. C'est la raison pour laquelle le corpus livré est
restrictif (62 règles, voir plus bas) et que `docs/RULES-GUIDE.md` impose deux motifs
combinaison dès qu'un terme est générique.

## Corpus livré (vérifiable par `tools/lint_rules.py --format json`)

| Fichier | Règles | Orienté |
|---|---|---|
| `data/rules/aegis.yar` | 3 | PowerShell encodé, copies d'ombre, injection de processus |
| `data/rules/aegis-ransomware.yar` | 16 | notes de rançon, suppression des secours, effacement des journaux |
| `data/rules/aegis-attack-tools.yar` | 17 | Mimikatz, LOLBins, fileless, AMSI, persistance |
| `data/rules/aegis-web-and-exploits.yar` | 15 | webshells, Log4Shell, Spring4Shell, traversées, SQLi temporel, hameçonnage |
| `data/rules/aegis-spyware-and-pua.yar` | 11 | capture de frappe, exfiltration, RAT, mineurs, adwares |
| **Total YARA** | **62** | |
| `data/rules/behavior/baseline.json` | 4 | appât, domaine C2, interpréteur, répertoire temporaire |
| `data/rules/behavior/sigma_imported.json` | 5 | persistance Démarrage/xlStart, vol de portefeuilles — importées de SigmaHQ sous **DRL-1.1**, auteurs conservés |

Les règles `sigma_imported.json` portent `author`, `reference`, `license`, `sigma_id`,
`fidelity`. Ces clés sont actuellement **silencieusement ignorées** par Serde : voir
`docs/OPEN-SOURCE.md` §DRL-1.1 et la demande `REQUESTS/deepai-docs-qa.md`.

## Ce que le moteur comportemental ne voit PAS (et ce que ça bloque)

`aegis-rules::Trigger` ne compose que quatre motifs, et l'événement disponible est pauvre :

| Donnée | Disponible ? | Conséquence |
|---|---|---|
| Nom du processus | oui (`process_name_contains`) | détection possible, mais non discriminante pour un binaire signé par Microsoft |
| **Ligne de commande** | **non** | bloque l'import de la quasi-totalité des règles Sigma `process_creation` (mesuré : 0/6 sur un échantillon réel, `tools/sigma_import.py rapport`) |
| Processus parent | oui dans `aegis-edr`, pas dans les règles | impossible d'écrire « svchost enfants de Task Scheduler » |
| Chemin de fichier | oui (`file_path_contains`) | persistance et appâts couverts |
| Registre (clefs, valeurs) | non | persistance Run non détectée **en comportemental** (elle l'est en contenu de script) |
| Ouverture de ports, connexions sortantes réelles | partiel (proxy + DNS) | beaconing non mesuré |
| Journaux Windows (Event ID) | non | corrélation-classique impossible |
| Hachage dans la règle | non | un `process_launch` signé ne peut pas être filtré par hash |

C'est le trou fonctionnel n° 1 du produit. La correction (déclencheur `process_launch`
avec `name`, `command_line`, `parent_name`, composition ET/OU, exclusions) est décrite
dans `docs/ROADMAP.md` (W2) et demandée dans `REQUESTS/deepai-docs-qa.md`.

## Protection réseau

- Filtre DNS sur des motifs de domaine (`data/blocklist.txt`) et IOC
  (`data/ioc.txt`, formats `domain:`, `ip:`, `hash:`).
- Proxy HTTP/CONNECT sur `127.0.0.1` : le SNI et le nom d'hôte sont visibles, la
  charge utile TLS **non** — pas d'inspection MITM, choix délibéré.
- Un blocage DNS ne prouve pas une compromission : il déclenche une règle, pas un verdict.

## Limites de performance mesurables

Par défaut : 256 Mio par fichier, profondeur 24, fichiers plus gros → `Skipped`. Les
règles YARA comparent des sous-chaînes sur **l'intégralité** du buffer décodé ; le
coût est proportionnel au nombre de motifs et à la taille du fichier. Avec 62 règles,
le scan d'une arborescence utilisateur reste dominé par le hachage SHA-256. Aucune
fenêtre glissante (streaming) n'est implémentée : un fichier plus gros que la limite
n'est **pas** analysé partiellement.

## Comment juger une nouvelle détection

Une contribution de règle passe par trois questions, dans l'ordre :

1. l'événement nécessaire est-il collecté ? (sinon : `docs/ROADMAP.md`)
2. le motif a-t-il un usage légitime plausible dans un fichier personnel ou un binaire
   signé ? (si oui : second motif obligatoire)
3. la sévérité réelle est-elle `High` ? (si non : ne pas livrer la règle tant que le
   raccord de sévérité n'existe pas)

Procédure complète et gabarits : `docs/RULES-GUIDE.md`.
