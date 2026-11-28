# Changelog

Toutes les modifications notables sont documentées dans ce fichier.
Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).
Versioning : [Semantic Versioning](https://semver.org/lang/fr/).

## [0.3.0] - 2026-11-28

### Ajouté

- Crate `aegis-import` : conversion et fusion de bases ClamAV, blocklists hosts,
  flux IOC et CSV MalwareBazaar, avec rapports de doublons et d'entrées ignorées.
- Outil `tools/sigma_import.py` : conversion contrôlée d'un sous-ensemble de règles Sigma,
  refus explicite de ce qui n'est pas exprimable.
- Crate `aegis-update` : flux de signatures signé Ed25519, vérification SHA-256, rollback.
- Crate `aegis-desktop` : application de bureau native eframe/egui.
- Serveur DNS local et règles de réseau supplémentaires.
- Documentation : architecture, comparaison, détection, confidentialité, modèle de
  menaces, guide de règles, feuille de route, procédure de mise à jour.
- Corrections de l'importateur : comptage des doublons, analyse des champs CSV cités,
  distinction entre domaines invalides et doublons.

## [0.2.0] - 2026-11-28

### Ajouté

- Crate `aegis-yara` : moteur de type YARA sans dépendance lourde, règles locales `data/rules/*.yar`, intégration dans le scan.
- Crate `aegis-rules` : règles comportementales JSON inspirées de Sigma, appliquées aux événements.
- Crate `aegis-edr` : inventaire local des processus avec indicateurs simples.
- Routes API `/api/processes` et `/api/rules`, écrans correspondants dans l'interface.
- Règles d'exemple : PowerShell encodé, suppression de copies d'ombre, injection de processus, appâts et domaines C2.
- Crate `aegis-update` : flux de signatures signé Ed25519, vérification SHA-256, rollback.
- Crate `aegis-desktop` : application de bureau native eframe/egui pilotant le service local.
- Serveur DNS local et diversification des règles de protection réseau.

### Modifié

- Le test EICAR n'écrit plus de fichier sur disque, conformément à la coordination inter-agents.

## [0.1.0] - 2026-11-28

### Ajouté

- Moteur d'analyse Rust : signatures SHA-256, heuristique PE, entropie, détection EICAR.
- Analyse récursive parallèle avec Rayon, limites de taille et de profondeur.
- Quarantaine chiffrée AES-256-GCM avec restauration contrôlée par SHA-256.
- Protection temps réel user-mode avec `notify` et fichiers-appâts anti-ransomware.
- Protection réseau : filtre DNS/IOC et proxy HTTP/CONNECT local avec blocage par domaine.
- Service local avec CLI et interface web embarquée (tableau de bord, analyse, quarantaine, réseau, journaux, paramètres).
- Séparation verdict / politique / action, avec mode observation.
- API locale protégée (en-tête client, validation de l'hôte et de l'origine).
- Tests automatisés : EICAR, texte sain, entropie, cycle quarantaine, CLI.
- Documentation : README, CONTRIBUTING, SECURITY, analyse des projets open source.
- Icône SVG et thème sombre sobre.

### Limites connues

- Protection user-mode, sans pilote noyau signé.
- Pas de moteur YARA complet, pas d'inspection TLS par MITM.
- Base de signatures locale réduite.
