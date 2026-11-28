# Changelog

Toutes les modifications notables sont documentées dans ce fichier.
Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).
Versioning : [Semantic Versioning](https://semver.org/lang/fr/).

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
