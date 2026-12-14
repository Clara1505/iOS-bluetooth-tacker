# RT4-F2 : une seule demande d'appairage invalide détruit l'appairage en cours

> Rapport de faille de la red team (Clara). Rédigé avec l'aide de Claude, **validé par Clara le 09/12/2026**.
> Règle de vérification (CLAUDE.md §5) : ce qui n'a pas été reproduit sur un vrai flux réseau est marqué comme tel.

| Champ | Contenu |
|---|---|
| Identifiant | RT4-F2 |
| Menaces STRIDE | D2, E2 ; proche de S1 |
| Composant | `ServiceAppairageCrypto.traiterDemandeAppairageIPhone` et `echouerEnSecurite` (MAC-2, PR #73) |
| Découverte | Lecture du code, puis test unitaire jetable le 09/12 (supprimé), repris dans QA-3 sous forme de test `withKnownIssue` (PR #95). **Pas reproduit sur un vrai flux TCP.** |
| Statut | **Corrigée et fusionnée le 11/12/2026** (PR A de MAC-8, #102). Mise à jour du 14/12 : active depuis le branchement du flux TCP (#108). Une demande invalide est seulement refusée, le QR reste utilisable ; le QR expire à date fixe (**600 s**, valeur proposée, à valider par Aida), jamais après N échecs. **Observation du 14/12 non expliquée** : un QR de plus de 10 minutes a donné « Centrale injoignable » sur l'iPhone au lieu de « connexion coupée » (cause non établie, voir RT3-F10). |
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

Une demande d'appairage invalide est **seulement rejetée** : elle ne détruit ni le QR ni la clé du Mac, et l'état reste « QR affiché ». On s'appuie sur la limitation de débit et la fermeture de la connexion fautive (MAC-6, MAC-8), et le QR **expire au bout d'un délai fixe**.

Ce que cette proposition **ne contient pas** : « invalider le QR au bout de N échecs ». Une première version du rapport le proposait ; la revue d'Aida (PR #96) a montré que cela recrée le déni de service (l'attaquant envoie N demandes au lieu d'une).

Exception à conserver : un nonce de QR déjà consommé par une demande valide ne doit pas pouvoir être réutilisé.

## Lien avec MAC-8

Aida demande dans MAC-8 « une seule connexion appairée à la fois » et « un échec d'authentification ne doit plus effacer les clés du canal ». RT4-F1 et RT4-F2 sont les deux endroits du code où ce principe n'est pas encore respecté.

## Limites de ce rapport

- Trouvé en test unitaire seulement ; non exploité sur un vrai flux TCP.
- La gravité est une estimation.
- Le test `withKnownIssue` de la PR #95 passera en échec le jour où le bug sera corrigé : retirer alors l'enveloppe.

## Suivi

- Test : PR #95 (QA-3).
- Correction : PR A de MAC-8 (`ServiceAppairageCrypto.traiterDemandeAppairageIPhone`), relecture d'Aida obligatoire (code crypto). Tests : `CryptoCasLimitesTests` (le `withKnownIssue` de QA-3 est devenu un vrai test, plus 100 demandes invalides, QR déjà utilisé, expiration).
- Lien : MAC-8 (#92), RT4-F1.
