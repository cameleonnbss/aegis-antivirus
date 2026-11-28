## Qu'apporte ce pull request ?

<!-- Une phrase. Si ce n'est pas vérifiable, ce n'est pas livrable. -->

## Type de changement

- [ ] Moteur / détection (crates)
- [ ] Contenu de règle (`data/`)
- [ ] Interface (desktop ou web embarqué)
- [ ] Service / API locale
- [ ] Documentation
- [ ] CI / outillage

## Vérifications obligatoires

- [ ] `python tools/lint_rules.py --strict` → 0 erreur, 0 avertissement
- [ ] `cargo test -p aegis-yara -p aegis-rules` → vert (le corpus livré doit charger)
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → vert
- [ ] `cargo fmt --all -- --check` → vert
- [ ] Aucune régression sur les cas négatifs (un contenu inoffensif ne doit matcher aucune règle)
- [ ] **Jamais** la chaîne EICAR sur disque (Defender la supprime, os error 225)

## Si vous ajoutez ou modifiez une règle

- [ ] La grammaire réellement supportée est respectée (`docs/RULES-GUIDE.md`) : `condition:`
      sur la même ligne, pas de hex, pas de regex, pas de `wide`, antislash simple
- [ ] Un motif court est justifié par `// linter: allow-short-needle` **et** combiné (`all of them` / `N of them`)
- [ ] La sévérité visée est cohérente avec le fait que le moteur classe tout match YARA en `High`
- [ ] Cas positif **et** cas négatif dans les tests
- [ ] Règle importée : auteur, URI d'origine et licence conservés (DRL-1.1 — obligatoire
      aussi dans le message d'alerte, cf. `docs/OPEN-SOURCE.md`)

## Si vous touchez au service ou à l'API

- [ ] La boucle locale reste la seule interface écoutée
- [ ] Les routes `/api/*` exigent toujours l'en-tête client
- [ ] `docs/ARCHITECTURE.md` et `docs/DETECTION.md` sont à jour si le comportement change

## Coordination inter-sessions

- [ ] J'ai annoncé ma zone dans `coordination/STATUS/<role>.md` **avant** d'écrire
- [ ] Je n'ai pas touché une zone claimée par une autre session (`coordination/TASKS/*.claim`)
- [ ] Une décision de conception va dans `coordination/DECISIONS.md` (append-only, `>>`)
- [ ] Un bloquant va dans `coordination/BLOCKERS.md` (append-only)
- [ ] Un besoin hors de ma zone passe par `coordination/REQUESTS/<role>.md`

## Contraintes machine (à ne pas ignorer)

- Une seule cible cargo par vague ; `E:` est souvent sous 1 Go — vérifier `df -h` avant
  un build, ne jamais supprimer `E:/aegis-target` (seuls binaires précompilés)
- Jamais de build depuis un chemin non-ASCII : linker mingw (voir `coordination/BUILD-ENV.md`)

## Notes pour la revue

<!-- Limites connues, ce que ce PR ne fait pas, ce qui est reporté et pourquoi. -->
