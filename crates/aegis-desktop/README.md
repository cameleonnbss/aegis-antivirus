# aegis-desktop

Poste de travail natif d'Aegis : une vraie fenêtre (eframe/egui), pas une page web.

Le binaire ne prend aucune décision de sécurité. Il affiche et pilote le service local
`aegis-service` par son API HTTP sur la boucle locale (`127.0.0.1`), avec l'en-tête
`x-aegis-client: aegis-ui`, le même contrôle d'accès que l'interface embarquée.

## Lancement

```powershell
# 1. le service (une fois, dans un terminal)
cargo run -p aegis-service -- daemon --port 8787 --data .\data --watch C:\Users

# 2. la fenêtre
cargo run -p aegis-desktop
cargo run -p aegis-desktop -- --port 8787
```

Si le service n'est pas joignable, la fenêtre s'ouvre quand même et propose de réessayer :
aucun écran blanc, aucune erreur fatale.

## Écrans

| Écran | Source |
| --- | --- |
| Vue d'ensemble | `GET /api/status`, `GET /api/events`, `GET /api/reports` |
| Analyse | `POST /api/scan`, `POST /api/selftest` |
| Quarantaine | `GET /api/quarantine`, `POST /api/quarantine/restore`, `POST /api/quarantine/delete` |
| Processus | `GET /api/processes` |
| Règles | `GET /api/rules` |
| Réseau | `GET /api/network` |
| Journaux | `GET /api/events` (événements + décisions) |
| Mises à jour | `GET /api/update`, `POST /api/update/check`, `POST /api/update/rollback` |
| Paramètres | `GET /api/settings` |

## Architecture

- `src/main.rs` — arguments (`--port`), options de fenêtre, démarrage d'eframe ;
- `src/api.rs` — client HTTP bloquant (ureq), délais courts, décodage JSON ;
- `src/backend.rs` — fil d'arrière-plan : le réseau ne bloque jamais le rendu, l'interface
  interroge une boîte aux lettres (`std::sync::mpsc`) ;
- `src/app.rs` — rendu egui, navigation, tableaux générés depuis le JSON (les vues ne cassent
  pas si un champ est ajouté côté service).

## Vie privée

Aucune télémétrie, aucun appel externe : uniquement `127.0.0.1`. Les fichiers analysés ne
sortent jamais du poste.
