# Aegis face à Defender, Avast, Bitdefender : comparaison honnête

La demande de départ était « meilleur que Defender/Avast ». Ce document répond
précisément, parce qu'une réponse globale (« oui » ou « non ») serait fausse et
invérifiable.

## Verdict en une phrase

**Aegis n'est pas un meilleur antimaliciel que Windows Defender en taux de détection,
et ne peut pas l'être dans son architecture actuelle** (user-mode, pas de corpus cloud,
pas de moteur d'apprentissage, pas de laboratoire de recherche). Aegis **est**
supérieur sur l'auditable, le local, le déterministe, l'absence de publicité et
l'absence de télémétrie. Ces deux phrases sont vérifiables ; les autres ne sont pas
encore prouvées.

## Matrice

| Capacité | Windows Defender | Avast / Bitdefender | Aegis | Écart réel |
|---|---|---|---|---|
| Pilote noyau (minifilter) | oui, signé WHQL | oui | **non** | structural : sans signature EV + revue Microsoft, pas rattrapable |
| Blocage *avant* écriture | oui | oui | non (observation + décision après événement) | structural en user-mode |
| Observation fiable de chaque création de processus | oui (ETW noyau) | oui | **non** | c'est le trou n° 1 de `aegis-rules` (pas de `CommandLine`) |
| Taux de détection mesuré (AMTSO/AV-TEST) | élevé, testé | élevé, testé | **inconnu** | aucun benchmark public ; à produire, sinon la revendication est nulle |
| Réputation cloud / hachages à la demande | oui | oui | non (volontaire) | arbitrage vie privée assumé |
| Apprentissage automatique | oui | oui | non (heuristique déterministe) | choix de conception |
| Base de signatures | millions, mise à jour plusieurs fois/jour | idem | quelques dizaines, éditables | `aegis-import` importe les bases ClamAV `.hdb`/`.hsb`/`.hfb` (v0.3) |
| Inspection TLS | possible | oui (option) | **non** | choix explicite, pas une absence subie |
| Télémétrie | oui (configurable) | oui, + upsell | **aucune** | avantage net |
| Code auditable / licence | non | non | **oui** (AGPL-3.0, Rust) | avantage net |
| Publicité, bundles, pages « protéger » | non | **oui** | non | avantage net |
| Empreinte disque / RAM | moyenne | forte | ~2 Mio de binaire, un processus | avantage net |
| Fonctionne hors ligne, mise à jour vérifiée | oui | oui | oui (Ed25519, rollback) | équivalent si la chaîne est éprouvée |
| EDR local (processus, ports, règles) | partiel (Defender for Endpoint = cloud) | cloud | **oui, local** | avantage si la collecte est étendue |
| Support multi-poste, console | oui (entreprise) | oui | non | hors périmètre actuel |
| Coût | inclus | abonnement | gratuit | — |

## Ce que « meilleur » devrait vouloir dire ici, et comment le prouver

Sans mesure, la comparaison est une opinion. Le projet doit donc produire :

1. **Un jeu d'échantillons de référence.** `data/` ne doit contenir **aucun**
   échantillon réel. La voie propre est le fichier de test EICAR **en mémoire** (déjà
   le cas) plus un jeu de *traces* : lignes de commande, chemins, extraits de texte
   neutres, reproduits par des tests. Un taux de détection sur échantillons réels
   nécessite un accord explicite, une réserve privée, et des comparaisons avec les
   conclusions d'outils tiers.
2. **Un jeu négatif.** Les documents inoffensifs de `crates/aegis-yara/tests/shipped_rules.rs`
   (recette, facture, notes, CSV, page HTML) sont le début d'un contrôle de faux
   positifs. Un contributeur qui casse ce test ne fusionne pas.
3. **Une mesure de coût.** Durée d'analyse d'un profil utilisateur type, RAM résidente,
   nombre d'événements par heure en `Observe`. Sans ça, « léger » est un mot vide.

## Là où Aegis peut objectivement être meilleur

- **Transparence** : chaque détection est un fichier lisible (`data/rules/…`) avec son
  auteur, sa justification, son test. Un utilisateur peut désactiver une règle sans
  désactiver le produit.
- **Réactivité locale** : une règle contre une campagne précise s'écrit en dix minutes,
  se teste, se signe, se déploie. Pas de cycle de revue éditeur.
- **Absence d'effet de bord commercial** : pas de bundle, pas de page d'upsell, pas de
  collecte. Sur ce point, la comparaison avec Avast est tranchée.
- **Auditabilité** : un binaire Rust, des règles en texte, une API locale documentée :
  un tiers peut vérifier ce que le produit fait.

## Ce qu'il ne faut pas écrire dans le README

Pas de « 100 % de détection », pas de « meilleur que Defender », pas de
« protection complète ». La formulation acceptée, déjà dans `README.md` : *antivirus
local défensif, user-mode, documenté avec ses limites*. Un projet qui vend ce qu'il ne
peut pas prouver finit par ne plus être cru — et un utilisateur qui croit son poste
protégé fait des risques différents.
