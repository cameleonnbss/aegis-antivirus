# Vie privée

Aegis est un logiciel défensif **local**. Ce fichier est une contrainte de conception,
pas une promesse commerciale : chaque affirmation est rattachée au code qui la garantit.

## Ce qui ne quitte jamais le poste

| Donnée | Sortie ? | Où c'est écrit dans le code |
|---|---|---|
| Contenu des fichiers analysés | non | `aegis-engine` lit le disque, n'envoie rien |
| Hachages SHA-256 | non | aucun client HTTP dans `aegis-engine` / `aegis-realtime` / `aegis-rules` |
| Journaux d'événements, décisions | non | mémoire + `data/`, exposés sur la boucle locale |
| Liste des processus | non | `aegis-edr`, lecture `sysinfo` locale |
| Résultats d'analyse | non | `GET /api/reports`, boucle locale uniquement |
| Aucun appel de type « réputation cloud », VirusTotal, télémétrie | non | **aucune dépendance HTTP sortante** hors `aegis-update` et le client de l'API locale |

Les seuls flux réseau sortants autorisés :

1. la récupération du flux de signatures (`aegis-update`, HTTPS, signature Ed25519
   vérifiée avant application) ;
2. le proxy local du trafic *demandé par vos applications* (`aegis-network`,
   `127.0.0.1`), qui relaie sans déchiffrer : **pas d'inspection TLS, pas de CA local**
   (décision `coordination/DECISIONS.md`, 2026-11-27).

Aucun LLM, aucune télémétrie, aucune statistique d'usage, aucune « amélioration du
produit par vos données ». Un antimaliciel qui envoie des échantillons n'est pas un
problème résolu, c'est un second problème.

## Où sont les données, et comment les retirer

| Emplacement | Contenu | Retrait |
|---|---|---|
| `data/quarantine/` | fichiers chiffrés AES-256-GCM | `POST /api/quarantine/delete` ou suppression du dossier |
| `data/quarantine.json`, `data/quarantine.key` | index et clé | idem |
| `data/settings.json` | réglages, exclusions (donc des chemins sensibles) | suppression du fichier |
| journaux en mémoire | événements fichier/réseau/processus | disparaissent à l'arrêt |
| cache de mise à jour | manifeste + flux | purgeable, régénéré |

Désinstallation complète = supprimer le binaire **et** le répertoire `data/`. Aucun
service résiduel n'est installé en v0.x (le service Windows est prévu en v0.3, il
faudra alors une procédure de désinstallation propre : `docs/ROADMAP.md`, W4).

## Points d'attention honnêtes

1. **La clé de quarantaine est dans le même répertoire que les blobs** : protection
   contre un autre utilisateur ou un disque saisi éteint, **pas** contre un malware du
   même compte. Durcissement prévu (DPAPI) — voir `docs/THREAT-MODEL.md` §5.
2. **Les chemins apparaissent dans les alertes** : si vous stockez des documents sous
   des noms sensibles, le journal local les mentionne. Il n'est jamais transmis.
3. **`aegis-desktop` lit l'API locale** : il n'ajoute aucune collecte, mais il
   suppose que la boucle locale est digne de confiance — raison pour laquelle un jeton
   par exécution est demandé (`docs/THREAT-MODEL.md` §5.2).
4. **Les listes d'IOC sont des listes locales** : elles peuvent contenir des domaines
   que vous jugez légitimes. Elles sont éditables, et une modification locale ne doit
   jamais être écrasée par une mise à jour sans accord (contrat de `aegis-update`).

## Conformité

Aegis ne traite pas de données personnelles *au nom d'un tiers* : il les lit sur le
poste de l'utilisateur, pour l'utilisateur, et ne les transmet à personne. En cas de
déploiement en entreprise, le poste reste sous le contrôle de l'exploitant, mais les
journaux peuvent révéler des habitudes de travail : la politique de rétention est alors
à la charge de l'exploitant, et le produit doit rester en mode `Observe` sur les postes
où un enregistrement complet n'est pas autorisé.

## Ce que ce fichier interdit d'écrire

Aucune fonctionnalité nouvelle ne doit ajouter : télémétrie par défaut, « amélioration
du moteur » par envoi d'échantillons, connecteurs cloud activés sans case cochée,
collecte de la liste des fichiers hors analyse demandée, ou déchiffrement TLS implicite.
Une pull-request qui le fait est refusée, et `docs/SECURITY` (`SECURITY.md`) reste la
voie de signalement.
