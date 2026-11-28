# Sources open source étudiées et intégration

Aegis n'est pas une copie de code existant. Les idées et formats ci-dessous ont été étudiés
pour inspirer une architecture défensive cohérente. Les portions réellement intégrées en v0.1
sont indiquées explicitement ; le reste est une feuille de route honnête, pas une fonctionnalité
revendiquée comme terminée.

| Projet | Domaine | Ce qui est intégré en v0.1 | Ce qui reste à faire |
|---|---|---|---|
| **ClamAV** | antivirus open source | Format de base de signatures par hash, chargement local, analyse multithread, démon local. **v0.3 : import des bases `.hdb` / `.hsb` / `.hfb` intégré** (crate `aegis-import`, CLI `convert` / `merge` / `show`, fusion par empreinte, rapport des entrées MD5/SHA1 malformées) | Moteur bytecode, unpackers, scanners de formats de fichiers, bases CVD signées officielles (licence GPL à conserver dans le dépôt) |
| **YARA / YARA-X** | règles de détection de menaces | v0.2 : crate `aegis-yara`, sous-ensemble local chargé depuis `data/rules/*.yar`, exécuté dans `aegis-engine` | Compatibilité complète (modules, hex, regex), règles signées. Le sous-ensemble réellement accepté est documenté dans `docs/RULES-GUIDE.md` |
| **Sigma (SigmaHQ)** | règles de détection génériques | v0.2 : crate `aegis-rules`, règles JSON locales ; **v0.3 : import Outillage `tools/sigma_import.py`** qui convertit le sous-ensemble exprimable et **refuse** ce qui ne l'est pas | Déclencheur `process_launch` avec ligne de commande (bloque l'import de ~100 % des règles `process_creation`) |
| **OSQuery** | inventaire système | Modèle d'événements sérialisables (fichier, réseau, décision) | Collecte d'inventaire SQL-like des processus, ports, clés de registre |
| **Suricata** | IDS réseau | Correspondance d'IOC domaine/IP/hash, journal des connexions, blocage par domaine | Règles Suricata, inspection de charge utile, détection de beaconing avancée |
| **Falco** | détection runtime | Corrélation comportement → décision, fichiers-appâts anti-ransomware | Règles eBPF noyau, profilage de processus |
| **Wazuh** | EDR/SIEM | Journal des décisions, état de protection exposé par API locale | Agent remote, corrélation multi-hôtes, réponse active centralisée |
| **rkhunter / chkrootkit** | recherche de rootkits | Contrôle d'intégrité des fichiers-appâts | Vérification des binaries système, modules noyau, persistance |
| **MalwareBazaar / AbuseIPDB / MISP** | renseignement sur les menaces | Format d'IOC `domain:`, `ip:`, `hash:` compatible avec un export simplifié | Connecteurs API optionnels, avec consentement explicite de l'utilisateur |
| **URLhaus / OpenPhish** | listes phishing | Format de blocklist domaines | Mises à jour automatiques signées |
| **VirusTotal** | agrégation | Aucun appel (aucun fichier envoyé) | Intégration optionnelle par hash uniquement, désactivée par défaut |

## Principe de sélection

Un projet open source n'est intégré que si :

1. sa licence est compatible avec AGPL-3.0 ;
2. il peut fonctionner **entièrement en local** sans télémétrie ;
3. son empreinte reste compatible avec l'objectif de légèreté du service ;
4. l'intégration ne transforme pas Aegis en outil d'attaque ou de contournement.

## Licence particulière : DRL-1.1 (règles Sigma)

Les règles de SigmaHQ ne sont **pas** MIT/BSD : elles sont sous
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
SPDX `DRL-1.1`, dérivée de MIT. Deux obligations pèsent sur le produit, pas seulement
sur le dépôt :

1. **partage** : conserver l'auteur (`author`), une URI vers la règle d'origine et la
   mention de la licence — `tools/sigma_import.py` les écrit dans chaque règle JSON ;
2. **correspondances** : tout *message d'alerte* fondé sur une règle DRL doit conserver
   l'identification de l'auteur.

La clause 2 n'est **pas encore satisfaite** : `BehaviorRule` (crates/aegis-rules) ne
porte ni `author` ni `reference` ni `license`, donc les clés sont acceptées par le
chargeur puis ignorées par Serde, et l'alerte affichée ne cite personne. Correction
demandée dans `REQUESTS/deepai-docs-qa.md`. En attendant, les règles importées restent
lisibles dans `data/rules/behavior/sigma_imported.json`, où l'attribution est stockée.

## Pourquoi certains projets ne sont pas intégrés

- **ClamAV complet** : moteur lourd, bases volumineuses, dépendances C ; incompatible avec l'objectif
  d'un binaire Rust autonome et léger dans cette version.
- **YARA-X complet** : la v0.2 intègre un sous-ensemble local (strings, nocase,
  any/all/N of them). Le crate officiel `yara-x` apporte wasmtime et plus de 1 Go
  de dépendances : il a été écarté pour garder un binaire léger et un build fiable
  sur cette machine. Les modules avancés et les règles signées restent à faire.
- **Suricata / Snort** : conçus pour le trafic réseau côté serveur, pas pour un poste utilisateur
  avec un proxy local user-mode.
- ** tout connecteur cloud** : Aegis n'envoie aucun fichier ni hash à un service tiers sans
  consentement explicite, et aucun n'est activé dans cette version.

## Piste d'évolution recommandée

1. v0.2 (fait) : crate `aegis-yara` avec un sous-ensemble local, chargement de `data/rules/*.yar`,
   crate `aegis-rules` inspiré de Sigma, crate `aegis-edr` d'inventaire des processus.
2. v0.3 (en cours) : import des bases ClamAV `.hdb`/`.hsb`/`.hfb` (crate `aegis-import`),
   import Sigma outillé et borné (`tools/sigma_import.py`), mises à jour signées Ed25519
   (crate `aegis-update`), application de bureau native (crate `aegis-desktop`).
3. v0.4 : déclencheur `process_launch` (nom + ligne de commande + parent), qui débloque
   l'essentiel du corpus Sigma ; attribution DRL affichée dans les alertes.
4. v0.5 : collecte ETW structurée, inspirée de Falco, toujours en local.
5. v0.6 : corrélation multi-hôtes optionnelle, inspirée de Wazuh, désactivée par défaut.
