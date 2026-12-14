# RT4-F1 : un échange ECDH invalide détruit la session chiffrée en cours

> Rapport de faille de la red team (Clara). Rédigé avec l'aide de Claude à partir des tests QA-3 (PR #95), **validé par Clara le 09/12/2026**. Corrigé le 09/12/2026 après la revue d'Aida (PR #96) : la cause est double et l'anti-rejeu est concerné.
> Règle de vérification (CLAUDE.md §5) : ce qui n'a pas été reproduit sur un vrai flux réseau est marqué comme tel.

| Champ | Contenu |
|---|---|
| Identifiant | RT4-F1 |
| Menaces STRIDE | D2 (déni de service), E2 ; proche de T2 pour le rejeu |
| Composant | `ServiceCanalChiffreCrypto.etablirCanalDepuisMessageIPhone` (MAC-3, PR #91) |
| Découverte | Lecture du code puis test unitaire QA-3 (`echangeECDHInvalideNeCoupePasLaSession`, PR #95). **Pas encore reproduit sur un vrai flux TCP.** |
| Statut | **Corrigée et fusionnée le 11/12/2026** (PR A de MAC-8, #102). Mise à jour du 14/12 : le flux TCP appelle l'échange de clés depuis #108, la correction est donc **active** (elle n'est plus « latente »). Un échange invalide est seulement refusé : la session ouverte et le compteur anti-rejeu restent intacts. Reproduit sur la boucle locale (`AttaquesReseauTests`, `ChaineReseauCompleteTests`) ; **non rejoué sur un iPhone en réseau réel**. Le rejeu d'un échange valide (RT4-F3) n'est pas traité par cette correction. |
| Gravité (échelle de `STRIDE.md`) | Probabilité 2 (attaquant sur le réseau local, aucun secret requis), impact 2 (perte de la session, alertes bloquées jusqu'à un nouvel échange) : **Moyen** (estimation à confirmer avec Aida) |

## Description

La session en cours est détruite par **deux appels distincts**, dans `ServiceCanalChiffreCrypto.etablirCanalDepuisMessageIPhone` :

1. **`purgerCanalEnMemoire()` dès la première ligne** (« toujours repartir d'un état propre »), **avant toute validation**. La session est donc détruite dès qu'un message arrive, même parfaitement invalide.
2. **`verrouillerEnSecurite(...)` dans chaque cas d'erreur** (aucun appairage, taille de clé, clé hors courbe, signature invalide, accord de clé impossible). Il met à `nil` les deux clés de session et passe l'état à « verrouillé ».

Retirer seulement le second appel ne suffirait pas : le premier détruit la session avant toute validation.

Une troisième dépendance est cachée dans le vue-modèle : `CentraleMacViewModel.ouvrirCanalChiffre` appelle `reinitialiserEtatAntiRejeu()` **avant** l'échange. Aujourd'hui c'est sans conséquence, car la session est détruite en même temps. Voir la correction.

## Reproduction (test unitaire)

1. Appairer un iPhone et ouvrir le canal (`canal.estOuvert == true`).
2. Appeler `etablirCanalDepuisMessageIPhone` avec une clé éphémère valide et une signature de 64 octets quelconques.
3. Constater que `canal.estOuvert` passe à `false` : les messages suivants de l'iPhone légitime sont refusés.

## Impact

Un attaquant du réseau local, sans être appairé, peut couper la session de l'iPhone légitime à volonté. Pendant la démo : plus aucune alerte jusqu'à un nouvel échange, qui exige une action de l'iPhone.

## Correction proposée (à décider par Aida)

1. **Valider d'abord, sans toucher à l'état courant** : retirer `purgerCanalEnMemoire()` du début de `etablirCanalDepuisMessageIPhone`, et ne l'appeler qu'une fois l'échange entièrement validé, au moment de remplacer les clés. Retirer aussi `verrouillerEnSecurite` des cas d'erreur : un échange refusé ne modifie rien. Les deux appels sont à traiter.
2. **Déplacer la remise à zéro de l'anti-rejeu** : dans `ouvrirCanalChiffre`, n'appeler `reinitialiserEtatAntiRejeu()` qu'**après un échange réussi**. Sans cela, une fois le point 1 corrigé, la session survivrait avec un anti-rejeu vide : un attaquant enverrait un échange invalide, puis rejouerait les trames capturées de la session en cours, acceptées dans la fenêtre de ±60 s.

Le rejeu d'un échange **valide** n'est pas réglé par cette correction : c'est RT4-F3.

Comparaison utile : le même défaut a été corrigé dans le limiteur de MAC-6 (commit `7906df0`) après la revue d'Aida : « échouer en sécurité » ne doit pas vouloir dire « détruire une session légitime ».

## Limites de ce rapport

- Trouvé dans le code et en test unitaire ; non exploité sur un vrai flux TCP.
- La gravité est une estimation.
- Le test `withKnownIssue` de la PR #95 passera en échec le jour où le bug sera corrigé : retirer alors l'enveloppe.

## Suivi

- Tests : PR #95 (QA-3).
- **Test à ajouter avec la correction** : « échange invalide, puis rejeu d'une trame de la session en cours : refusé ». Il ne peut pas être écrit utilement avant la correction (aujourd'hui la session est détruite, le rejeu est refusé pour une mauvaise raison).
- Correction : PR A de MAC-8 (`ServiceCanalChiffreCrypto.etablirCanalDepuisMessageIPhone`, `CentraleMacViewModel.ouvrirCanalChiffre`), relecture d'Aida obligatoire (code crypto). Tests : `CryptoCasLimitesTests` (les `withKnownIssue` de QA-3 sont devenus de vrais tests).
- Lien : MAC-8 (#92), RT4-F3 (rejeu d'un échange valide).
