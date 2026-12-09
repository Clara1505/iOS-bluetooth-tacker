# RT4-F2 : une seule demande d'appairage invalide détruit l'appairage en cours

> Rapport de faille de la red team (Clara). Rédigé avec l'aide de Claude, **validé par Clara le 09/12/2026**.
> Règle de vérification (CLAUDE.md §5) : ce qui n'a pas été reproduit sur un vrai flux réseau est marqué comme tel.

| Champ | Contenu |
|---|---|
| Identifiant | RT4-F2 |
| Menaces STRIDE | D2, E2 ; proche de S1 |
| Composant | `ServiceAppairageCrypto.traiterDemandeAppairageIPhone` et `echouerEnSecurite` (MAC-2, PR #73) |
| Découverte | Lecture du code, puis test unitaire jetable le 09/12 (supprimé), repris dans QA-3 sous forme de test `withKnownIssue` (PR #95). **Pas reproduit sur un vrai flux TCP.** |
| Statut | **Latent** : le flux TCP n'appelle pas encore l'appairage (MAC-8, #92). Non corrigé. |
| Gravité (échelle de `STRIDE.md`) | Probabilité 2 (il faut connaître l'adresse et le port, affichés dans le QR), impact 1 (il suffit de régénérer le QR) : **Faible**, mais gênant pendant la démo. Estimation à confirmer avec Aida. |

## Description

Quand le QR code est affiché, `traiterDemandeAppairageIPhone` accepte une demande. Si elle est invalide (signature, clé, nonce), `echouerEnSecurite` efface la clé d'identité du Mac, la charge du QR et la clé de l'iPhone en attente, puis passe l'état à « rejeté ». Le QR affiché n'est plus utilisable.

## Reproduction (test unitaire)

1. Afficher le QR (`demarrerNouvelAppairage`).
2. Envoyer une demande dont la signature de preuve est quelconque.
3. L'état devient `rejete(raison: "La signature de preuve de l'iPhone est invalide.")`.
4. Envoyer ensuite la demande **valide** du vrai iPhone : elle est refusée (`etatAppairageInvalide`).

## Impact

Quiconque connaît l'adresse et le port peut empêcher l'appairage en envoyant une demande invalide avant l'iPhone légitime. L'utilisateur doit régénérer le QR. Pas de fuite de clé ni d'appairage forcé : c'est un déni de service sur la phase d'appairage, qui ne touche pas la confidentialité.

## Correction proposée (à décider par Aida)

Un refus de demande ne doit pas détruire le QR ni la clé du Mac : le service reste en « QR affiché » et compte les échecs. Au bout de N échecs (ou d'un délai), il peut invalider le QR. Même principe que pour RT4-F1 et MAC-6 : un message invalide ne détruit pas l'état d'une session légitime.

Exception à discuter : un nonce de QR déjà consommé par une demande valide ne doit pas pouvoir être réutilisé.

## Lien avec MAC-8

Aida demande dans MAC-8 « une seule connexion appairée à la fois » et « un échec d'authentification ne doit plus effacer les clés du canal ». RT4-F1 et RT4-F2 sont les deux endroits du code où ce principe n'est pas encore respecté.

## Limites de ce rapport

- Trouvé en test unitaire seulement ; non exploité sur un vrai flux TCP.
- La gravité est une estimation.
- Le test `withKnownIssue` de la PR #95 passera en échec le jour où le bug sera corrigé : retirer alors l'enveloppe.

## Suivi

- Test : PR #95 (QA-3).
- Correction : à créer après décision d'Aida, avec relecture d'Aida (code crypto).
- Lien : MAC-8 (#92), RT4-F1.
