# Sources open source étudiées et intégration

Aegis n'est pas une copie de code existant. Les idées et formats ci-dessous ont été étudiés
pour inspirer une architecture défensive cohérente. Les portions réellement intégrées en v0.1
sont indiquées explicitement ; le reste est une feuille de route honnête, pas une fonctionnalité
revendiquée comme terminée.

| Projet | Domaine | Ce qui est intégré en v0.1 | Ce qui reste à faire |
|---|---|---|---|
| **ClamAV** | antivirus open source | Format de base de signatures par hash, chargement local, analyse multithread, démon local | Import des bases `.cvd`/`.hdb`, moteur bytecode, unpackers, scanners de formats de fichiers |
| **YARA / YARA-X** | règles de détection de menaces | Syntaxe de règle et identifiants de règle repris dans les `Threat.rule_id` | Intégration du crate `yara-x`, compilation et exécution de règles `.yar` |
| **Sigma** | règles de détection génériques | Séparation verdict / politique / décision, journal structuré des décisions | Moteur de règles Sigma/HQ côté endpoints |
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

## Pourquoi certains projets ne sont pas intégrés

- **ClamAV complet** : moteur lourd, bases volumineuses, dépendances C ; incompatible avec l'objectif
  d'un binaire Rust autonome et léger dans cette version.
- **YARA-X complet** : ajout possible en v0.2, mais la v0.1 reste déterministe et sans dépendance
  native supplémentaire pour garantir un build fiable sur la machine de développement.
- **Suricata / Snort** : conçus pour le trafic réseau côté serveur, pas pour un poste utilisateur
  avec un proxy local user-mode.
- ** tout connecteur cloud** : Aegis n'envoie aucun fichier ni hash à un service tiers sans
  consentement explicite, et aucun n'est activé dans cette version.

## Piste d'évolution recommandée

1. v0.2 : crate `aegis-yara` avec `yara-x`, chargement de `data/rules/*.yar`.
2. v0.3 : import des bases ClamAV `.hdb` (MD5/SHA256) et mises à jour signées Ed25519.
3. v0.4 : moteur de règles de comportement inspiré de Sigma, appliqué aux événements du service.
4. v0.5 : collecte eBPF/ETW structurée, inspirée de Falco, toujours en local.
