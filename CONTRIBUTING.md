# Contribuer à Aegis

Merci de garder le projet dans son cadre : **défense uniquement**, local par défaut, aucune télémétrie.

## Règles de code

- Rust édition 2021, `cargo fmt --all` avant chaque commit.
- `cargo clippy --workspace --all-targets -- -D warnings` doit passer.
- Pas de `unwrap()` / `expect()` dans le code de production.
- Toute API publique doit avoir un doc-comment `///`.
- Toutes les erreurs sont propagées via `AegisError`.
- Aucun secret, token ou clé privée dans le dépôt.

## Ajouter une signature

Éditer `data/signatures.txt` :

```
sha256|nom|gravite|categorie
```

La gravité est `unknown|info|low|medium|high|critical`, la catégorie
`virus|trojan|ransomware|spyware|packed|test` ou `other:<texte>`.

## Ajouter un domaine bloqué

Éditer `data/blocklist.txt`, un domaine par ligne. Les formats hosts
(`0.0.0.0 domaine.tld`) sont acceptés.

## Ajouter un IOC

Éditer `data/ioc.txt` avec `domain:`, `ip:` ou `hash:` en préfixe.

## Commandes de test

```bash
cargo test --workspace
cargo run -p aegis-service -- selftest
```

Le test EICAR est exécuté **en mémoire** par `selftest` : aucune chaîne EICAR
n'est écrite sur disque. C'est une règle de coordination avec les autres agents.

## Ce qui n'est pas accepté

- code malveillant, rootkit, persistance furtive ;
- contournement de protections tierces ou d'EDR ;
- envoi de fichiers ou de données utilisateur vers un service externe sans consentement ;
- promesse de « détection universelle » dans le code, la documentation ou l'UI.

## Commits

Messages impératifs et courts, par lot cohérent : `add: ...`, `fix: ...`, `docs: ...`, `test: ...`.
