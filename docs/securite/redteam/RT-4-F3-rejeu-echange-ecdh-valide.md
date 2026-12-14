# RT4-F3 : le rejeu d'un ancien échange ECDH valide remplace la session en cours

> Rapport de faille de la red team (Clara). Rédigé avec l'aide de Claude à la demande d'Aida (revue de la PR #96), **validé par Clara le 09/12/2026**.
> Règle de vérification (CLAUDE.md §5) : ce qui n'a pas été reproduit sur un vrai flux réseau est marqué comme tel.

| Champ | Contenu |
|---|---|
| Identifiant | RT4-F3 |
| Menaces STRIDE | T2 (rejeu), D2, E2 |
| Composant | `ServiceCanalChiffreCrypto.etablirCanalDepuisMessageIPhone` (MAC-3, PR #91) |
| Découverte | Revue d'Aida de MAC-3 (point 4), confirmée par un test unitaire QA-3 (`rejeuDUnAncienEchangeECDH`, PR #95, en `withKnownIssue`). **Pas reproduit sur un vrai flux TCP.** |
| Statut | **Non corrigée, et exploitable depuis le branchement du flux TCP (#108)** : elle n'est plus « latente ». **Décision d'Aida (13/12/2026)** : faille connue, documentée et testée (`withKnownIssue`), correction après la démo (confirmation de clé). Pas reproduite sur un iPhone en réseau réel. **Mise à jour du 14/12** : Aida valide de la laisser après la démo (message relayé par Clara) : ce n'est pas une faille de lecture ni de falsification d'une alerte. |
| Gravité (échelle de `STRIDE.md`) | Probabilité 2, impact 2 : **Moyen** (estimation d'Aida, à confirmer) |

## Description

Un échange ECDH valide (clé éphémère de l'iPhone + signature de son identité) capturé sur le réseau peut être **rejoué tel quel**. Le Mac le revérifie, le trouve valide (la signature couvre la clé éphémère de l'iPhone et la clé d'identité du Mac, pas une valeur fraîche choisie par le Mac), dérive de **nouvelles clés de session** et remplace la session en cours. L'iPhone légitime, qui ne connaît pas ces nouvelles clés, ne peut plus envoyer d'alertes.

Faille distincte de RT4-F1 : **aucune signature n'est falsifiée** (le message rejoué est authentique), et la correction de RT4-F1 ne la règle pas.

## Reproduction (test unitaire)

1. Appairer un iPhone, ouvrir le canal, noter l'échange ECDH signé `E1`.
2. Chiffrer un message avec les clés de la session en cours : il est accepté.
3. Rejouer `E1` auprès du Mac : accepté, nouvelles clés dérivées.
4. Renvoyer le message de l'étape 2 : refusé (`integriteOuDechiffrementAESGCMEchoue`). La session légitime est perdue.

## Impact

Même impact que RT4-F1 : un attaquant du réseau local qui a capturé un seul échange légitime coupe à volonté la session de l'iPhone, sans falsifier quoi que ce soit.

## Correction proposée (à décider ensemble par Aida et Onur)

Deux pistes, aucune n'est choisie :
- **Valeur aléatoire du Mac signée par l'iPhone** : le Mac envoie un défi frais, que l'iPhone signe dans l'échange. Un échange capturé devient inutilisable. C'est une modification du protocole (`PROTOCOLE.md`).
- **Confirmation de clé avant de passer à « ouvert »** : la session n'est considérée ouverte qu'après un premier message authentifié avec les nouvelles clés ; l'ancienne session reste valable jusqu'à cette confirmation.

La correction de RT4-F1 (ne rien détruire avant validation) est un préalable, mais ne suffit pas.

## Limites de ce rapport

- Test unitaire seulement, non exploité sur un vrai flux TCP.
- Gravité estimée par Aida.
- Le test `withKnownIssue` de la PR #95 passera en échec le jour où le bug sera corrigé : retirer alors l'enveloppe.

## Suivi

- Test : PR #95 (QA-3), `rejeuDUnAncienEchangeECDH`.
- Correction : à créer après décision d'Aida et Onur, avec relecture d'Aida (code crypto et protocole).
- Lien : MAC-8 (#92), RT4-F1.
