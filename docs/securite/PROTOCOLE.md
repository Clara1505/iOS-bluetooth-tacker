# PROTOCOLE : échanges iPhone ↔ centrale Mac

> **Version 1 (brouillon)**, 10/12/2026. Rédaction : Aida (crypto). À valider par Onur (code de la centrale).
> Référence de MAC-8 (#92). Complète `CHOIX_CRYPTO.md` (§3.2 à §3.3) et `docs/architecture/transport.md`.
> Règle de vérification (CLAUDE.md §5) : chaque point est marqué **[Dans le code]** (lu dans `dev` au commit `95b5c3f`) ou **[À implémenter]** (décidé, pas encore codé, MAC-8).
> **Une fois validé, ce document ne change plus sans relecture d'Aida.** Toute modification d'un libellé, d'une taille ou d'un ordre d'octets casse la compatibilité entre l'iPhone et la centrale.

## 1. Conventions

- Entiers : **big-endian**, taille fixe.
- Clés publiques P-256 : `rawRepresentation` CryptoKit, **64 octets** (X ‖ Y, sans préfixe).
- Signatures ECDSA P-256 : `rawRepresentation` CryptoKit, **64 octets** (r ‖ s).
- `‖` : concaténation d'octets. Les libellés sont encodés en UTF-8, sans octet de fin.
- Corps JSON : `JSONEncoder` CryptoKit/Foundation par défaut. Les champs `Data` sont en **Base64**, les dates en **ISO-8601 (`.iso8601`), à la seconde**. Clés triées (`.sortedKeys`) à l'encodage.
- Toute la sécurité est applicative : le réseau local est considéré comme hostile (frontière F3).

## 2. Libellés fixes

| Usage | Libellé | Statut |
|---|---|---|
| Version du QR | `antitracker-qr-v2` | **[À implémenter]** (v1 dans le code, voir §4) |
| Preuve de l'iPhone (appairage) | `antitracker-preuve-iphone-v1` | [Dans le code] |
| Preuve du Mac (appairage) | `antitracker-preuve-mac-v1` | [Dans le code] |
| Code court et empreinte mutuelle | `antitracker-empreinte-v1` | [Dans le code] |
| Signature ECDH de l'iPhone | `antitracker-ecdh-iphone-v1` | [Dans le code] |
| Signature ECDH du Mac | `antitracker-ecdh-mac-v1` | [Dans le code] |
| Sel HKDF (fixe) | `antitracker-hkdf-sel-v1` | [Dans le code] |
| `info` HKDF iPhone → Mac (préfixe) | `antitracker-canal-v1-i2m` | [Dans le code] |
| `info` HKDF Mac → iPhone (préfixe) | `antitracker-canal-v1-m2i` | [Dans le code] |
| AAD AES-GCM iPhone → Mac | `antitracker-aad-i2m-v1` | [Dans le code] |
| AAD AES-GCM Mac → iPhone | `antitracker-aad-m2i-v1` | [Dans le code] |
| Signature d'un événement d'alerte | `antitracker-evenement-alerte-v1` | [Dans le code] |

Chaque usage a son propre libellé : une signature produite pour un usage ne peut pas être réutilisée pour un autre.

## 3. Trames TCP

### 3.1 Format **[À implémenter]**

```
[ taille : 4 octets, UInt32 big-endian ][ type : 1 octet ][ corps : taille − 1 octets ]
```

- `taille` couvre **type + corps**. Bornes : `2 ≤ taille ≤ 65 536` (plafond actuel `CadrageTrameTCP.tailleMaxMessage`).
- Aujourd'hui **[Dans le code]**, la trame est `[taille][corps]` sans octet de type, et le corps est une alerte JSON en clair, refusée par le vue-modèle (`alerteEnClairRefusee`).

### 3.2 Types

| Type | Sens | Corps | Taille max du corps |
|---|---|---|---|
| `0x01` | iPhone → Mac | JSON `DemandeAppairageIPhone` | 1 024 |
| `0x02` | Mac → iPhone | JSON `ReponseAppairageMac` | 1 024 |
| `0x03` | iPhone → Mac | JSON `MessageEchangeECDHIPhone` | 1 024 |
| `0x04` | Mac → iPhone | JSON `ReponseEchangeECDHMac` | 1 024 |
| `0x05` | iPhone → Mac | Bloc AES-GCM combiné (§7) | 29 à 65 535 |

### 3.3 Rejets avant toute opération CryptoKit **[À implémenter]**

Le Mac **ferme la connexion**, sans appeler CryptoKit et sans rien répondre, si :
- la taille est hors bornes, globalement ou pour le type ;
- le type est inconnu ;
- le type est du sens Mac → iPhone (`0x02`, `0x04`) ;
- le type est hors séquence pour l'état courant (§5).

Le Mac **n'envoie jamais de message d'erreur** : une trame refusée ne reçoit pas de réponse. Ces rejets ne comptent pas comme des échecs d'authentification dans le limiteur (MAC-6).

## 4. QR code d'appairage

**[Dans le code]** (`ChargeUtileQRAppairage`, v1) : JSON d'au plus 1 024 octets.

| Champ | Contenu |
|---|---|
| `version` | `antitracker-qr-v1` |
| `nomService` | nom Bonjour, 1 à 63 octets UTF-8 |
| `port` | port TCP d'écoute, > 0 |
| `empreinteClePubliqueMac` | SHA-256 de la clé publique d'identité du Mac (32 octets) |
| `nonceAppairage` | 16 octets aléatoires (CryptoKit), nouveaux à chaque QR |

**[À implémenter] (v2)** :
- `version` passe à `antitracker-qr-v2`. Un QR v1 est refusé (aucun client v1 n'existe).
- Ajout de `adresseHote` : adresse IPv4 du Mac sur le réseau du hotspot, en notation pointée (`"172.20.10.3"`). Le client se connecte à `adresseHote:port`.
- **Pas de Bonjour pour la démo** : le client ne s'en sert pas. Le champ `nomService` et l'annonce peuvent rester.
- Mettre l'adresse dans le QR ne pose pas de problème de sécurité : le QR est affiché sur l'écran du Mac, et l'authenticité du Mac repose sur l'empreinte de sa clé, pas sur l'adresse.

## 5. Ordre des échanges

```
iPhone                                    Mac
  | (scanne le QR : adresse, port, empreinte, nonce)
  |---- 0x01 DemandeAppairageIPhone ------>|  vérifie nonce, clé, preuve
  |<--- 0x02 ReponseAppairageMac ----------|  tout de suite ; état « attente confirmation »
  | vérifie empreinte + preuve du Mac      |
  | affiche le code court                  |  affiche le code court
  |          (l'utilisateur compare les deux codes et confirme sur le Mac)
  |                                        |  état « appairé »
  |   (reconnexion possible ici, §8)       |
  |---- 0x03 MessageEchangeECDHIPhone ---->|  vérifie la signature, dérive les clés
  |<--- 0x04 ReponseEchangeECDHMac --------|  état du canal « ouvert »
  | vérifie la signature, dérive les clés  |
  |---- 0x05 bloc chiffré (événement) ---->|  déchiffre, vérifie signature et anti-rejeu
  |---- 0x05 ... ------------------------->|  (pas d'accusé de réception)
```

Types acceptés par le Mac selon l'état :

| État de l'appairage / du canal | Types acceptés |
|---|---|
| QR affiché | `0x01` |
| Attente de confirmation du code court | aucun (`0x03` refusé tant que l'utilisateur n'a pas confirmé) |
| Appairé, canal fermé | `0x03` |
| Appairé, canal ouvert | `0x05`, et `0x03` (nouvelle session, voir RT4-F1 et F3 au §10) |

L'appairage vit dans la mémoire du Mac, pas dans la connexion : après le `0x02`, le client peut se reconnecter et envoyer directement un `0x03`.

## 6. Appairage (MAC-2) **[Dans le code]**

**Demande `0x01`** (`DemandeAppairageIPhone`) : `clePubliqueIPhoneBrute` (64), `nonceAppairage` (16), `signaturePreuveIPhone` (64).
Données signées par la clé d'identité de l'iPhone (Secure Enclave sur l'iPhone) :

```
"antitracker-preuve-iphone-v1" ‖ nonceAppairage (16) ‖ empreinteClePubliqueMac (32) ‖ clePubliqueIPhone (64)
```

**Réponse `0x02`** (`ReponseAppairageMac`) : `clePubliqueMacBrute` (64), `nonceAppairage` (16), `signaturePreuveMac` (64).
Données signées par la clé d'identité du Mac (générée en mémoire à chaque QR) :

```
"antitracker-preuve-mac-v1" ‖ nonceAppairage (16) ‖ clePubliqueIPhone (64) ‖ clePubliqueMac (64)
```

L'iPhone vérifie dans cet ordre : nonce égal à celui du QR (comparaison en temps constant), `SHA-256(clePubliqueMac) == empreinteClePubliqueMac` du QR (protection contre l'homme du milieu, S1), puis la signature du Mac.

**Code court et empreinte mutuelle**, calculés des deux côtés :

```
h = SHA-256("antitracker-empreinte-v1" ‖ clePubliqueMac (64) ‖ clePubliqueIPhone (64) ‖ nonceAppairage (16))
code court   = (UInt32 big-endian de h[0..3]) mod 1 000 000, affiché « NNN NNN »
empreinte    = h[4..7] en hexadécimal majuscule, affichée « XXXX-XXXX »
```

## 7. Canal chiffré (MAC-3) **[Dans le code]**

**Échange `0x03`** (`MessageEchangeECDHIPhone`) : `clePubliqueEphemeralIPhoneBrute` (64, P-256 KeyAgreement, nouvelle à chaque session), `signatureIdentiteIPhone` (64).

```
signé par l'identité de l'iPhone : "antitracker-ecdh-iphone-v1" ‖ éphIPhone (64) ‖ identitéMac (64)
```

**Réponse `0x04`** (`ReponseEchangeECDHMac`) : `clePubliqueEphemeralMacBrute` (64), `signatureIdentiteMac` (64).

```
signé par l'identité du Mac : "antitracker-ecdh-mac-v1" ‖ éphMac (64) ‖ éphIPhone (64) ‖ identitéIPhone (64)
```

**Dérivation** : secret ECDH P-256, puis HKDF-SHA256 avec un sel fixe, deux clés AES-256 (une par sens) :

```
sel           = "antitracker-hkdf-sel-v1"
info i2m      = "antitracker-canal-v1-i2m" ‖ éphIPhone (64) ‖ éphMac (64)
info m2i      = "antitracker-canal-v1-m2i" ‖ éphIPhone (64) ‖ éphMac (64)
clé i2m, m2i  = HKDF-SHA256(secret, sel, info, 32 octets)
empreinte de session (affichage) = SHA-256(éphIPhone ‖ éphMac)[0..3] en hexadécimal
```

**Bloc chiffré** (corps du `0x05`) : `AES.GCM.seal` avec la clé du sens et l'AAD du sens, format combiné CryptoKit :

```
nonce (12, aléatoire CryptoKit) ‖ texte chiffré ‖ étiquette (16)
```

- Bloc de 29 à 65 535 octets. **[À implémenter]** : plafonner le texte clair à **65 507 octets** à l'émission (aujourd'hui 65 536, d'où un bloc que la réception refuse : problème connu de QA-3).
- Jamais de nonce passé à la main.

**Constat [observé le 09/12, macOS 14.8.9]** : `P256.KeyAgreement.PublicKey(rawRepresentation:)` accepte un point hors de la courbe (64 octets nuls). Le refus n'a lieu qu'à l'accord de clé (`accordECDHImpossible`). La sécurité repose donc sur ce refus, couvert par les tests de QA-3. À revérifier sur l'iPhone.

## 8. Événement d'alerte signé (MAC-4) **[Dans le code]**

Texte clair d'un `0x05` : JSON (`.sortedKeys`, dates `.iso8601`) de `EvenementAlerteSigne` :
`alerte`, `compteur` (UInt64), `nonce` (16 octets), `horodatage` (date), `signatureECDSA` (64).

`alerte` : `id` (UUID), `niveau`, `idHache` (32 octets, HMAC-SHA256 de l'identifiant Bluetooth, TRU-6), `balayagesRefs` (1 à 64 UUID), `date`.

**Données signées** par la clé d'identité de l'iPhone :

```
"antitracker-evenement-alerte-v1"
‖ compteur (8, UInt64)
‖ nonce (16)
‖ horodatage (8, Int64, secondes Unix tronquées vers le bas)
‖ alerte.id (16, octets de l'UUID)
‖ alerte.niveau (rawValue UTF-8 : "info" | "alerte" | "critique")
‖ alerte.idHache (32)
‖ nombre de balayagesRefs (4, UInt32)
‖ balayagesRefs (16 chacun)
‖ alerte.date (8, Int64, secondes Unix tronquées vers le bas)
```

Les dates sont **tronquées à la seconde** des deux côtés, car le JSON `.iso8601` perd les fractions de seconde.

**Vérification par le Mac, dans cet ordre** : appairage, format de l'alerte, taille du nonce, **signature**, puis compteur strictement croissant, nonce jamais vu (au plus 2 048 gardés en mémoire), horodatage à ±60 s de l'horloge du Mac. L'état n'est mis à jour que si tout réussit.

**Compteur** : il repart à 1 à chaque nouvelle session (le Mac remet l'anti-rejeu à zéro à l'ouverture du canal). Valeur 0 refusée.

**Niveaux [À implémenter]** : l'iPhone n'envoie que `info` et `alerte`. Le Mac **refuse** un événement `critique` venant de l'iPhone (comme une alerte invalide) : ce niveau est réservé à la centrale. Les valeurs brutes de l'enum ne changent pas, car elles font partie des données signées.

## 9. Connexions TCP (MAC-6, MAC-8)

**[Dans le code]** : une seule connexion simultanée ; délai d'inactivité de 10 s réarmé par toute trame complète ; limiteur global de 10 trames/s, blocage de 5 s après 3 falsifications (échec AES-GCM ou signature) sans détruire de clé.

**[À implémenter] (MAC-8, correction de RT4-F4)**, état tenu **par connexion** dans `ServiceReceptionAlertes` :
- Une connexion qui n'envoie pas de trame valide (`0x01` ou `0x03` accepté) dans les **10 s** suivant son ouverture est fermée.
- Ensuite, le délai d'inactivité n'est **réarmé que par une trame authentifiée** (`0x03` ou `0x05` accepté), jamais par une trame non authentifiée.
- Compteur de trames et fenêtre de débit **par connexion**.
- Le vue-modèle renvoie au service le verdict (trame acceptée ou refusée), pour que le service sache si la connexion est authentifiée.
- **Au plus 2 connexions simultanées, dont au plus 1 authentifiée.** Une connexion non authentifiée ne peut donc pas bloquer l'iPhone.
- Après un `0x01` / `0x02`, la connexion peut être fermée par le délai pendant que l'utilisateur compare le code court : le client se reconnecte et envoie un `0x03`. Le client de démonstration doit gérer cette reconnexion.

## 10. Failles connues liées au protocole

| Faille | Résumé | Traitement décidé |
|---|---|---|
| RT4-F1 | Un `0x03` invalide détruit la session ouverte (`purgerCanalEnMemoire()` en tête de `etablirCanalDepuisMessageIPhone`, `verrouillerEnSecurite` dans les erreurs) | PR crypto séparée, **avant** MAC-8. L'anti-rejeu n'est remis à zéro qu'après un échange réussi |
| RT4-F2 | Une `0x01` invalide détruit le QR et la clé du Mac | Même PR que F1. Le QR expire au bout d'un délai fixe, pas au bout de N échecs |
| RT4-F3 | Un `0x03` valide rejoué remplace la session | Confirmation de clé si le temps le permet ; sinon faille connue présentée à l'oral |
| RT4-F4 | Un client non authentifié garde l'unique connexion | Dans MAC-8 (§9) |

Rapports : `docs/securite/redteam/`. Tests : `CryptoCasLimitesTests` et `AttaquesReseauTests` (en `withKnownIssue`).

## 11. Hors du périmètre de la v1

- Messages du Mac vers l'iPhone sur le canal chiffré (le sens m2i est dérivé, mais aucun type ne l'utilise).
- Accusé de réception des alertes.
- Code d'envoi côté iPhone : pour la démo du 15/12, le client est un exécutable de simulation dans le paquet `CentraleMac` (option A), présenté comme tel à l'oral.
