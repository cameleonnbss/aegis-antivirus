# Politique de sécurité

## Portée

Aegis 0.1 est un logiciel de sécurité **défensif** en phase initiale. Il n'a pas fait l'objet
d'un audit indépendant. Ne l'utilisez pas comme seule protection sur un poste critique.

## Signaler une vulnérabilité

N'ouvrez pas d'issue publique pour une vulnérabilité. Contactez le mainteneur via
GitHub Security Advisories du dépôt, ou par message privé. Joignez :

- la version et la plateforme ;
- les étapes de reproduction ;
- l'impact attendu ;
- une proposition de correction si vous en avez une.

## Données traitées

- Les fichiers sont lus localement pour analyse.
- Aucun fichier, hash ou journal n'est envoyé sur Internet.
- Le serveur de l'interface écoute uniquement sur `127.0.0.1`.
- Le proxy local écoute uniquement sur `127.0.0.1` et n'accepte que les ports 80/443.
- La clé de quarantaine est générée localement (`data/quarantine.key`) et n'est jamais
  transmise. Si elle est perdue, les fichiers chiffrés ne peuvent plus être restaurés.

## Limitations connues

- Protection temps réel **user-mode** : contournable par un processus disposant des droits
  administrateur.
- Pas de pilote noyau signé, pas d'inspection TLS par MITM.
- Base de signatures locale réduite : la détection dépend des signatures chargées et de
  l'heuristique intégrée.
- Le fichier de test EICAR est détecté comme menace de test, par conception.

## Versions prises en charge

Seule la version `0.1.x` est maintenue. Les correctifs de sécurité sont publiés sous forme
de patch.
