# Changelog

Toutes les modifications notables sont documentées dans ce fichier.
Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).
Versioning : [Semantic Versioning](https://semver.org/lang/fr/).

## [0.3.3] - 2026-11-28

### Corrigé

- **Version du workspace alignée sur les releases publiées.** Le dépôt publiait
  `v0.3.0`, `v0.3.1`, `v0.3.2` (avec `aegis-setup-0.3.2-win64.exe`) pendant que
  `Cargo.toml` déclarait `0.1.0` : `Aegis.exe --help` affichait « Aegis 0.1.0 » et
  `aegis-update::UPDATE_CRATE_VERSION` valait `0.1.0` dans un flux de signatures
  Ed25519 qui se disait 0.3.2. Un numéro faux rend fausse toute affirmation de
  publication et rend le flux d'auto-mise à jour incohérent.
- `crates/aegis-shield/Cargo.toml` : `aegis-common` est épinglé en version, au lieu
  d'un simple chemin. C'était la dernière dépendance interne sans version, et le
  dernier motif de rejet du portillon `cargo-deny` (`wildcards = "deny"`).
- `deny.toml` : `wildcards = "deny-warn"` → `"deny"`. La valeur précédente n'existe
  pas dans l'énumération de cargo-deny (`allow` | `warn` | `deny`) : le job
  « Supply chain » échouait à la lecture du fichier, non sur une licence.

### Ajouté

- `tools/api_conformance.py` : sonde noire du service **en train de tourner**
  (en-tête absent, Host étranger, Origin cross-site, en-tête statique, jeton
  bidon, liste de quarantaine, POST sans identité, `/api/selftest`). Elle n'écrit
  jamais EICAR sur disque et n'arrête que le service qu'elle a démarré.
- `tools/bus.py check` : deux règles qui aurait attrapé la panne de ce jour —
  épingles `[workspace.dependencies]` différentes de `[workspace.package]`, et tag
  publié différent de la version du workspace.
- Portage dans `main` de `feat/shield-selfprotect` (auto-protection : journal HMAC,
  manifeste d'intégrité, jeton par exécution, tests `self_protection.rs`) et des
  correctifs d'export ClamAV.

### Constat mesuré, non corrigé (hors de ma zone)

- `aegis-service` ne dépend d'aucun crate `aegis-shield` et ne lit jamais
  `data/runtime/api-token` : sonde sur le binaire livré → jeton bidon accepté
  (`HTTP 200`) et `/api/quarantine` lisible avec le seul en-tête public
  `x-aegis-client: aegis-ui`. Demande chiffrée dans
  `coordination/REQUESTS/deepai-integrator.md`, critère de fermeture =
  `tools/api_conformance.py` en code de sortie 0.

### Documenté

- `CHANGELOG` ne disait rien de 0.3.0 à 0.3.2 ; les trois tags publiés
  n'avaient aucune entrée. Rattrapé ci-dessous.

## [0.3.2] - 2026-11-28

### Corrigé

- Packaging : sortie NSIS déplacée hors du répertoire du script (`release.yml`),
  pour que l'installeur et la archive zip soient récupérés par l'étape d'upload.

## [0.3.1] - 2026-11-28

### Corrigé

- Packaging : chemins absolus du manifeste NSIS et de l'icône dans le workflow
  de publication.

## [0.3.0] - 2026-11-28

### Ajouté

- `aegis-shield` : durcissement de l'auto-protection — vérification MAC du journal
  d'audit, manifeste d'intégrité, jeton d'API par exécution (256 bits, comparaison
  à temps constant, fichier `runtime` en 0600), empreinte du binaire.
- `aegis-realtime` : garde renforcée, propagation du jeton au client de bureau.
- CI : portillon de chaîne d'approvisionnement débloqué, contrôle du graphe de
  workspace.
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
