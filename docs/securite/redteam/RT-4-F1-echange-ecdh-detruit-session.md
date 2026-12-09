# RT4-F1 : un échange ECDH invalide détruit la session chiffrée en cours

> Rapport de faille de la red team (Clara). Rédigé avec l'aide de Claude à partir des tests QA-3 (PR #95), **validé par Clara le 09/12/2026**.
> Règle de vérification (CLAUDE.md §5) : ce qui n'a pas été reproduit sur un vrai flux réseau est marqué comme tel.

| Champ | Contenu |
|---|---|
| Identifiant | RT4-F1 |
| Menaces STRIDE | D2 (déni de service), E2 ; proche de T2 pour le rejeu |
| Composant | `ServiceCanalChiffreCrypto.etablirCanalDepuisMessageIPhone` (MAC-3, PR #91) |
| Découverte | Lecture du code puis test unitaire QA-3 (`echangeECDHInvalideNeCoupePasLaSession`, PR #95). **Pas encore reproduit sur un vrai flux TCP.** |
| Statut | **Latent** : le flux TCP n'appelle pas encore l'échange de clés (MAC-8, #92). Devient exploitable dès le branchement. Non corrigé. |
| Gravité (échelle de `STRIDE.md`) | Probabilité 2 (attaquant sur le réseau local, aucun secret requis), impact 2 (perte de la session, alertes bloquées jusqu'à un nouvel échange) : **Moyen** (estimation à confirmer avec Aida) |

## Description

Chaque erreur de validation dans `etablirCanalDepuisMessageIPhone` (taille de clé, clé hors courbe, signature invalide, aucun appairage) appelle `verrouillerEnSecurite`. Cette fonction met à `nil` les deux clés de session et passe l'état à « verrouillé ». Elle détruit donc aussi une session légitime déjà ouverte.

## Reproduction (test unitaire)

1. Appairer un iPhone et ouvrir le canal (`canal.estOuvert == true`).
2. Appeler `etablirCanalDepuisMessageIPhone` avec une clé éphémère valide et une signature de 64 octets quelconques.
3. Constater que `canal.estOuvert` passe à `false` : les messages suivants de l'iPhone légitime sont refusés.

## Impact

Un attaquant du réseau local, sans être appairé, peut couper la session de l'iPhone légitime à volonté. Pendant la démo : plus aucune alerte jusqu'à un nouvel échange, qui exige une action de l'iPhone.

## Correction proposée (à décider par Aida)

Valider d'abord le message entrant sans toucher à l'état courant, et ne remplacer ou détruire les clés de session que si l'échange est entièrement valide. Un échange refusé ne modifie rien.

Question liée, non réglée : un échange valide mais rejoué remplace la session (point 4 de la revue d'Aida sur MAC-3). Elle appelle une décision de conception (preuve de fraîcheur côté Mac).

Comparaison utile : le même défaut a été corrigé dans le limiteur de MAC-6 (commit `7906df0`) après la revue d'Aida : « échouer en sécurité » ne doit pas vouloir dire « détruire une session légitime ».

## Limites de ce rapport

- Trouvé dans le code et en test unitaire ; non exploité sur un vrai flux TCP.
- La gravité est une estimation.
- Le test `withKnownIssue` de la PR #95 passera en échec le jour où le bug sera corrigé : retirer alors l'enveloppe.

## Suivi

- Tests : PR #95 (QA-3).
- Correction : à créer après décision d'Aida, avec relecture d'Aida (code crypto).
- Lien : MAC-8 (#92).
