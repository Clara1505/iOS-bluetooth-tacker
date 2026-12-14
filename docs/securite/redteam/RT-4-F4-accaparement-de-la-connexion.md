# RT4-F4 : un client non authentifié peut garder l'unique connexion de la centrale

> Rapport de faille de la red team (Clara). Rédigé avec l'aide de Claude, **validé par Clara le 09/12/2026**. **À relire par Aida** (le correctif touche au flux crypto de MAC-8).
> Règle de vérification (CLAUDE.md §5) : ce qui a été reproduit est dit tel quel ; le reste est marqué comme hypothèse.

| Champ | Contenu |
|---|---|
| Identifiant | RT4-F4 |
| Menaces STRIDE | D2 ; proche de S1 et E2 |
| Composant | `ServiceReceptionAlertes` (MAC-1, MAC-6) : plafond d'une connexion et délai d'inactivité de 10 s |
| Découverte | Test avec un **vrai client TCP** sur la boucle locale (127.0.0.1) contre le vrai serveur, le 09/12/2026 (`AttaquesReseauTests`, branche `test/RT-4-attaques-reseau`). **Reproduit** sur le Mac de Clara (macOS 14.8.9), pas sur le hotspot du groupe ni avec un iPhone. |
| Statut | **Corrigée et fusionnée** (PR C de MAC-8, #105, 11/12/2026). Mise à jour du 14/12 : la centrale accepte **2 connexions simultanées** ; quand les 2 places sont prises, elle évince la plus ancienne connexion qui n'a envoyé **aucune trame acceptée** (`ServiceReceptionAlertes`), et une connexion qui a fait accepter une trame n'est jamais évincée par un inconnu. La limite que ce rapport signalait (éviction non codée) est donc levée. Le test `accaparementDeLaPlace` n'est plus en `withKnownIssue`. Reproduit sur la boucle locale ; **non rejoué sur un hotspot ni avec un iPhone**. |
| Gravité (échelle de `STRIDE.md`) | Probabilité 2 (il faut être sur le réseau local ; le port est dans le QR et le service est annoncé par Bonjour), impact 2 (la centrale ne reçoit plus rien de l'iPhone tant que l'attaquant reste connecté ; aucune fuite) : **4, Moyen**. Estimation à confirmer avec Aida. |

## Description

La centrale n'accepte qu'**une seule connexion** à la fois (protection contre D2) et coupe une connexion silencieuse au bout de **10 s**. Mais le délai est réarmé à chaque trame reçue, et une trame au bon format est acceptée sans que le client ait prouvé son identité (aucun appairage ni échange ECDH n'est exigé pour garder la connexion). Un client du réseau local peut donc envoyer une trame toutes les quelques secondes et **occuper l'unique place aussi longtemps qu'il veut**. Tout autre client, y compris l'iPhone légitime, est refusé.

## Reproduction

1. Démarrer le serveur de la centrale.
2. Un client TCP se connecte, puis envoie une trame au bon format (alerte JSON en clair, **fictive**) toutes les 4 s.
3. Au bout de 16 s (bien après les 10 s), le client attaquant est **toujours connecté**.
4. Un second client (l'iPhone légitime) se connecte : il est **coupé immédiatement**.

Résultat observé le 09/12 : `accapareur_toujours_connecte=true`, `legitime_refuse=true`.

## Impact

- Déni de service de la centrale : plus aucune alerte de l'iPhone n'arrive tant que l'attaquant reste connecté. Pendant la démo, il suffit d'un appareil quelconque sur le hotspot.
- Pas de fuite de donnée, pas d'alerte falsifiée acceptée : les alertes en clair sont refusées par le ViewModel (`alerteEnClairRefusee`).
- **[Hypothèse non testée]** Si l'attaquant se reconnecte dès que la place se libère, il peut aussi gagner la course contre l'iPhone.

## Observation voisine : aucune barrière avant le décodage

Dans le même test, **2 000 trames valides en clair** envoyées d'affilée ont toutes été traitées en environ 0,4 s, sans fermeture de connexion ni limite. Constat fait avec un test d'observation temporaire, non conservé dans le dépôt. Ce n'est pas une faille séparée : c'est la même cause (rien n'est exigé avant le décodage). Le limiteur de MAC-6 agit dans le ViewModel et ne compte pas les rejets « avant crypto ». À traiter avec la correction de F4.

## Correction proposée (à décider par Aida)

Appliquer la règle déjà validée pour MAC-8 : **toute connexion qui n'a pas réussi l'échange ECDH signé dans les 10 s suivant la connexion est fermée**, quel que soit le nombre de trames envoyées ; et **une seule connexion appairée** à la fois. Le délai de 10 s ne se réarme plus par des trames non authentifiées. Un plafond de trames par fenêtre et par connexion (déjà prévu dans MAC-8) couvre l'observation sur l'inondation.

Ce que cette proposition **ne contient pas** : « bannir l'adresse de l'attaquant ». Sur un hotspot, l'adresse est facile à changer et peut être celle d'un proche légitime.

## Limites de ce rapport

- Reproduit sur la boucle locale uniquement, avec un client écrit pour l'occasion ; pas sur le hotspot ni avec le vrai iPhone.
- La gravité est une estimation.
- Le test `withKnownIssue` (`accaparementDeLaPlace`) passera en échec le jour où le bug sera corrigé : retirer alors l'enveloppe.

## Suivi

- Test : `CentraleMac/Tests/AttaquesReseauTests.swift`, test `accaparementDeLaPlace`.
- Correction : avec MAC-8 (#92), relecture d'Aida obligatoire.
- Liens : RT2-10, RT2-16, RT2-17 (scénarios de `RT-2-scenarios-attaque.md`), RT4-F1 à RT4-F3.
