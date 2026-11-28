# Mises à jour signées de la base de signatures

La base de signatures est un fichier texte au format `sha256|nom|gravite|categorie`.
Elle est publiée sous forme de **flux signé** : rien n'est appliqué avant vérification de
la signature Ed25519, de l'empreinte SHA-256 et du format.

## 1. Générer les clés (une fois)

```powershell
cargo run -p aegis-update --bin aegis-feed -- keygen data\update\keys
```

Deux fichiers :

- `data\update\keys\aegis-feed.sk` — clé privée (32 octets hexadécimaux). **Ne jamais la
  mettre dans le dépôt** ; `data/update/keys/` doit rester ignoré par git ;
- `data\update\keys\trusted.pub` — clé publique à copier sur chaque poste dans
  `data\update\trusted.pub` (ou à fournir par `AEGIS_UPDATE_PUBKEY`).

Sans clé de confiance installée, le service démarre normalement mais l'API de mise à jour
reste désactivée (`enabled: false`) : aucun échec, aucune promotion silencieuse.

## 2. Publier une version

```powershell
cargo run -p aegis-update --bin aegis-feed -- sign data\signatures.txt 0.2.1 data\update\feed data\update\keys\aegis-feed.sk
```

Le répertoire `data\update\feed` contient alors :

| Fichier | Rôle |
| --- | --- |
| `signatures.txt` | la base, octet pour octet |
| `manifest.json` | schéma, version, date, empreinte, taille, nombre de règles |
| `manifest.sig` | signature Ed25519 détachée du manifeste, en hexadécimal |

## 3. Appliquer sur un poste

```powershell
aegis-service update status      # version installée, version publiée
aegis-service update apply       # vérifie, applique, recharge le moteur
aegis-service update rollback    # revient à la version précédente
```

Les mêmes opérations existent en HTTP local :

- `GET /api/update` → `{ enabled, channel, current, candidate, feed_dir }` ;
- `POST /api/update/check` → applique si la version publiée est plus récente ;
- `POST /api/update/rollback` → restaure la version précédente.

## Garanties

- **Signature d'abord** : manifeste vérifié par `ed25519-dalek` (`verify_strict`), taille du
  manifeste bornée à 256 Kio, flux à 64 Mio ;
- **Cohérence** : l'empreinte du flux et le nombre de règles doivent correspondre au manifeste, et
  le format de chaque ligne est validé avant écriture ;
- **Atomique** : écriture dans un fichier temporaire puis `rename`, jamais de base tronquée ;
- **Réversible** : la version précédente est sauvegardée dans `data/updates/backup/` et l'état
  complet dans `data/updates/state.json` ;
- **Pas de réseau dans ce crate** : la récupération se fait par une source de fichiers
  (`DirSource`, ou toute implémentation de `FeedSource`), ce qui permet un miroir interne, une
  clé USB ou un proxy d'entreprise sans changer la logique de vérification.

## Tests

```powershell
cargo test -p aegis-update
```

Couvre : ordre des versions, rejet d'un schéma inconnu, validation du format, refus d'un
manifeste altéré, refus de traversée de chemin, application puis retour arrière, refus de
réappliquer une version identique.
