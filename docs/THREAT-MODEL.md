# Modèle de menace

Aegis tourne **en mode utilisateur**, sans pilote signé. Écrire un modèle de menace
commence donc par admettre ce que ça exclut, puis protéger ce qui est à portée.

## 1. Actifs à protéger

| Actif | Pourquoi | Attaquant plausible |
|---|---|---|
| Fichiers de l'utilisateur | rançongiciel, vol | malware téléchargé, e-mail, clé USB |
| Identifiants et jetons | vol | même catégorie |
| Intégrité du poste | persistance, rootkit | idem |
| Confidentialité locale | télémétrie, envoi d'échantillons | éditeur, opérateur du réseau, malware qui lirait l'API d'Aegis |
| Le produit lui-même | désactivation, mise à jour malveillante | malware présent avant l'installation d'Aegis |

## 2. Frontières de confiance

```
 [Internet] ─▶ [navigateur/apps] ─▶ [127.0.0.1:8787 API] ─▶ [aegis-service]
                                                              │
                                     [data/: règles, base, quarantaine, clé]
```

1. **Le réseau entrant n'existe pas** : la liaison est refusée si l'adresse n'est pas
   une boucle locale. Attaquant distant : surface nulle, sauf pivot sur un poste déjà
   occupé.
2. **L'API locale est accessible à tout processus de l'utilisateur**. Un malware
   exécuté sous le même compte peut donc : lister la quarantaine, demander une
   restauration, désactiver la protection, remplacer les fichiers de règles. C'est le
   point faible n° 1, structurel en user-mode.
3. **Le répertoire `data/` n'est pas protégé par le système d'exploitation** : un
   processus du même utilisateur peut réécrire `rules/*.yar`, `signatures.txt`,
   `settings.json` — donc **faire décider Aegis par l'attaquant**.
4. **`quarantine.key` est à côté des blobs chiffrés.** Le chiffrement protège contre la
   lecture par un utilisateur *different* ou un vol de disque éteint, pas contre le même
   compte. Ce n'est pas un mécanisme d'auto-défense.
5. **Le flux de mise à jour** : seule la vérification Ed25519 *avant* écriture empêche
   une base de signatures empoisonnée de devenir un vecteur d'exécution. Cette chaîne est
   dans `crates/aegis-update` ; sa clé publique est compilée dans le binaire, donc la
   rotation de clé est une procédure à écrire (`docs/ROADMAP.md`, W6).

## 3. Menaces et état réel

| # | Menace | Contre-mesure actuelle | Statut |
|---|---|---|---|
| T1 | Rançongiciel chiffre les documents | surveillance `notify`, appâts `.aegis_canary.dat`, seuils de rafale (15 modifications / 10 s, 8 renommages) | **partiel** : user-mode, donc l'attaque en différé ou par écriture directe sur secteur reste possible |
| T2 | Malware supprime les copies d'ombre | règles de contenu sur les scripts (`vssadmin`, `diskshadow`, `wbadmin`) | **partiel** : détecte le *script*, pas l'*exécution* ; le déclencheur `process_launch` manque |
| T3 | Malware se persistance (Run, Démarrage, WMI) | règles de chemin + règles de contenu | **partiel** : pas d'inspection du registre |
| T4 | Exfiltration vers un C2 | liste de domaines/IOC, proxy local | **faible** : listes courtes, pas de réputation, pas de TLS-inspection (choix) |
| T5 | Faux positif → mise en quarantaine d'un fichier utile | verdict séparé de l'action, restauration avec contrôle SHA-256 | **géré** ; la sévérité YARA forcée à `High` est le risque n° 1 de cette catégorie |
| T6 | Empoisonnement de la base de signatures | Ed25519, application atomique, rollback | **à prouver en CI** (tests de la session #1, un test rouge signalé) |
| T7 | Malware désactive Aegis | aucune | **absent** : pas de self-protection, pas de service Windows, pas d'intégrité des fichiers de règles |
| T8 | Utilisation d'Aegis comme outil d'attaque | aucune fonction de contournement, pas de charge utile, pas d'exploitation | **géré par conception** |
| T9 | Fuite de données par le produit | aucun appel sortant hors mise à jour, aucune télémétrie | **géré** (`docs/PRIVACY.md`) |
| T10 | Attaque sur l'API (CSRF, port détourné) | en-tête `x-aegis-client`, refus de liaison non-locale | **partiel** : pas d'authentification ni de jeton de session |

## 4. Ce qu'un attaquant administrateur peut faire

Un processus disposant des droits administrateur peut : tuer le service, supprimer
`data/`, charger un pilote, modifier l'heure pour contourner les fenêtres glissantes,
et remplacer `Aegis.exe`. **Aegis ne prétend pas résister à un attaquant
administrateur.** C'est la définition même du user-mode, et la raison pour laquelle le
projet documente cette limite au lieu de la masquer.

## 5. Priorités de durcissement (ordre conseillé)

1. **Intégrité des fichiers de décision** : journal en append + HMAC, et vérification
   de cohérence des règles/signatures au démarrage (une modification brutale est une
   alerte, pas un silence).
2. **Jeton d'API** : un secret aléatoire par exécution, écrit dans un fichier à
   permission restreinte, exigé par les routes `/api/*` à la place du simple en-tête
   statique.
3. **Séparation de la clé de quarantaine** : DPAPI par utilisateur (ou clé dérivée d'un
   secret hors `data/`), au lieu d'un fichier voisin.
4. **Service Windows réel** (`docs/ROADMAP.md`, W4) : démarrage au boot, compte de
   service, arrêt non autorisé à l'utilisateur ordinaire.
5. **Auto-protection minimale** : refus de suppression des règles, redémarrage surveillé,
   détection de l'écrasement de `Aegis.exe`.

Ces points ne demandent aucun pilote non signé et restent donc compatibles avec la
distribution d'un binaire autonome.

## 6. Ce qui ne sera pas résolu sans noyau

Observation fiable de chaque création de processus, blocage avant écriture, protection
contre le code déjà résident : cela suppose un minifilter, un certificat EV et du
passage en revue Microsoft. Annoncer le contraire serait mensonger — voir
`docs/COMPARISON.md`.
