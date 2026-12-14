# PROTOCOLE : échanges iPhone ↔ centrale Mac

> **Version 1.1**, 11/12/2026. Rédaction : Aida (crypto). v1 relue par Onur (#101).
> Référence de MAC-8 (#92). Complète `CHOIX_CRYPTO.md` (§3.2 à §3.3) et `docs/architecture/transport.md`.
> Règle de vérification (CLAUDE.md §5) : chaque point est marqué **[Dans le code]** (lu dans `dev` au commit `346b25b`, avec la PR qui l'a introduit) ou **[À implémenter]** (décidé, pas encore codé).
> **Ce document ne change plus sans relecture d'Aida.** Toute modification d'un libellé, d'une taille ou d'un ordre d'octets casse la compatibilité entre l'iPhone et la centrale. Historique des versions : §12.

## 1. Conventions

- Entiers : **big-endian**, taille fixe.
- Clés publiques P-256 : `rawRepresentation` CryptoKit, **64 octets** (X ‖ Y, sans préfixe).
- Signatures ECDSA P-256 : `rawRepresentation` CryptoKit, **64 octets** (r ‖ s).
- `‖` : concaténation d'octets. Les libellés sont encodés en UTF-8, sans octet de fin.
- Corps JSON : `JSONEncoder` de Foundation. Les champs `Data` sont en **Base64**, les dates en **ISO-8601 (`.iso8601`), à la seconde**. Clés triées (`.sortedKeys`) à l'encodage.
- Toute la sécurité est applicative : le réseau local est considéré comme hostile (frontière F3).

## 2. Libellés fixes **[Dans le code]**

| Usage | Libellé |
|---|---|
| Version du QR | `antitracker-qr-v2` (#103) |
| Preuve de l'iPhone (appairage) | `antitracker-preuve-iphone-v1` |
| Preuve du Mac (appairage) | `antitracker-preuve-mac-v1` |
| Code court et empreinte mutuelle | `antitracker-empreinte-v1` |
| Signature ECDH de l'iPhone | `antitracker-ecdh-iphone-v1` |
| Signature ECDH du Mac | `antitracker-ecdh-mac-v1` |
| Sel HKDF (fixe) | `antitracker-hkdf-sel-v1` |
| `info` HKDF iPhone → Mac (préfixe) | `antitracker-canal-v1-i2m` |
| `info` HKDF Mac → iPhone (préfixe) | `antitracker-canal-v1-m2i` |
| AAD AES-GCM iPhone → Mac | `antitracker-aad-i2m-v1` |
| AAD AES-GCM Mac → iPhone | `antitracker-aad-m2i-v1` |
| Signature d'un événement d'alerte | `antitracker-evenement-alerte-v1` |

Chaque usage a son propre libellé : une signature produite pour un usage ne peut pas être réutilisée pour un autre.

## 3. Trames TCP **[Dans le code, #103]**

### 3.1 Format

```
[ taille : 4 octets, UInt32 big-endian ][ type : 1 octet ][ corps : taille − 1 octets ]
```

- `taille` couvre **type + corps**. Bornes : `2 ≤ taille ≤ 65 536` (`CadrageTrameTCP.tailleMinMessage`, `tailleMaxMessage`).
- Le chemin des alertes JSON en clair n'existe plus (`decoderAlerte` et `alerteEnClairRefusee` retirés, #103).

### 3.2 Types (`TypeTrameTCP`)

| Type | Sens | Corps | Taille du corps |
|---|---|---|---|
| `0x01` | iPhone → Mac | JSON `DemandeAppairageIPhone` | 1 à 1 024 |
| `0x02` | Mac → iPhone | JSON `ReponseAppairageMac` | 1 à 1 024 |
| `0x03` | iPhone → Mac | JSON `MessageEchangeECDHIPhone` | 1 à 1 024 |
| `0x04` | Mac → iPhone | JSON `ReponseEchangeECDHMac` | 1 à 1 024 |
| `0x05` | iPhone → Mac | Bloc AES-GCM combiné (§7) | 29 à 65 535 |

### 3.3 Rejets avant toute opération CryptoKit

Le Mac lit l'en-tête, puis l'octet de type, et **ferme la connexion avant de lire le corps**, sans appeler CryptoKit et sans rien répondre, si :
- la taille totale est hors bornes ;
- le type est inconnu (`typeInconnu`) ;
- le type est du sens Mac → iPhone (`typeSensInterdit`) ;
- le type n'est pas accepté dans l'état courant (`typeHorsSequence`, table du §5) ;
- la taille du corps est hors des bornes du type (`corpsHorsBornes`).

Le Mac **n'envoie jamais de message d'erreur** : une trame refusée ne reçoit pas de réponse. Ces rejets ne comptent pas comme des falsifications dans le limiteur de MAC-6.

**Ce filtre est un tri préalable, pas une garantie.** Les types acceptés sont recopiés depuis l'état du vue-modèle, qui peut être en retard sur l'état réel des services (par exemple un QR qui vient d'expirer). Les services crypto revérifient toujours l'état : la PR D ne doit pas s'appuyer sur ce filtre seul.

## 4. QR code d'appairage **[Dans le code, #103 et #104]**

`ChargeUtileQRAppairage`, JSON d'au plus 1 024 octets :

| Champ | Contenu |
|---|---|
| `version` | `antitracker-qr-v2` (un QR v1 est refusé) |
| `nomService` | nom Bonjour, 1 à 63 octets UTF-8 (non utilisé par le client) |
| `adresseHote` | adresse IPv4 du Mac, notation pointée stricte : 4 groupes de 0 à 255, sans zéro initial, ni `0.0.0.0`, ni multidiffusion ou au-delà (`≥ 224`), ni nom d'hôte |
| `port` | port TCP d'écoute, > 0 |
| `empreinteClePubliqueMac` | SHA-256 de la clé publique d'identité du Mac (32 octets) |
| `nonceAppairage` | 16 octets aléatoires (CryptoKit), nouveaux à chaque QR |

**Choix de l'adresse** (`AdresseReseauLocale.adresseIPv4Principale`) : première interface `en*` active (ordre des noms), hors bouclage. Sont écartées :
- `169.254.x.x` (adresse auto-attribuée, pas de vrai réseau) ;
- `192.0.0.0/24`, qui contient l'adresse technique **CLAT** `192.0.0.2`. **Constat du 11/12** (Clara, hotspots d'un iPhone 17 et d'un iPhone 14, deux opérateurs) : sur ces hotspots, le Mac ne reçoit en IPv4 que `192.0.0.2`, injoignable depuis l'iPhone, et des adresses IPv6. **[Hypothèse]** : ces hotspots ne donnent que de l'IPv6 aux clients. Non vérifié sur l'iPhone 7 (iOS 15).

**Mode local** : sans adresse utilisable, le QR porte `127.0.0.1` et la centrale affiche un avertissement orange : seul un client tournant sur ce Mac peut se connecter, et la centrale **refuse toute connexion qui ne vient pas du bouclage** (`accepterSeulementLeBouclage`, #108). C'est le **plan de secours** de la démo du 15/12 (client de simulation) ; la démo elle-même se fait avec un vrai iPhone (ci-dessous). L'indicateur est remis à faux à la purge.

**Bonjour** : l'annonce `_antitracker._tcp` reste active, mais le client ne s'en sert pas.

Mettre l'adresse dans le QR ne pose pas de problème de sécurité : le QR est affiché sur l'écran du Mac, et l'authenticité du Mac repose sur l'empreinte de sa clé, pas sur l'adresse. Une mauvaise adresse rend l'appairage impossible, pas dangereux.

**Connexion d'un vrai iPhone [Dans le code, #122 à #126]** : sur un Wi-Fi qui donne une adresse IPv4 au Mac, l'iPhone lit l'adresse dans le QR et se connecte. Testé sur l'iPhone 7 le 13/12 (Wi-Fi personnel) et le 14/12 (Wi-Fi de l'école). Prérequis : la permission « Réseau local » accordée sur l'iPhone.

**[À décider après le 15/12]** : hotspot qui ne donne que de l'IPv6. Piste principale : accepter une adresse IPv6 dans `adresseHote`, donc un QR **v3**. Bonjour reste une piste, non testée sur ces hotspots. Décision avec Onur.

## 5. Ordre des échanges

```
iPhone                                    Mac
  | (scanne le QR : adresse, port, empreinte, nonce)
  |---- 0x01 DemandeAppairageIPhone ------>|  vérifie expiration, nonce, clé, preuve
  |<--- 0x02 ReponseAppairageMac ----------|  tout de suite ; état « attente confirmation »
  | vérifie empreinte + preuve du Mac      |
  | affiche le code court                  |  affiche le code court
  |          (l'utilisateur compare les deux codes et confirme sur le Mac)
  |                                        |  état « appairé »
  |   (reconnexion possible ici, §9)       |
  |---- 0x03 MessageEchangeECDHIPhone ---->|  vérifie la signature, dérive les clés
  |<--- 0x04 ReponseEchangeECDHMac --------|  état du canal « ouvert »
  | vérifie la signature, dérive les clés  |
  |---- 0x05 bloc chiffré (événement) ---->|  déchiffre, vérifie signature et anti-rejeu
  |---- 0x05 ... ------------------------->|  (pas d'accusé de réception)
```

**[Dans le code, #108]** : la centrale traite les trames reçues et renvoie `0x02` et `0x04` sur la connexion. **[Dans le code, #125, #126]** : côté iPhone, `SessionCentrale` enchaîne appairage, ouverture du canal et envoi des alertes.

**Types acceptés par le Mac selon l'état [Dans le code, #103]** (`TypeTrameTCP.typesAcceptes`) :

| État de l'appairage / du canal | Types acceptés |
|---|---|
| Non appairé, QR rejeté ou expiré | aucun |
| QR affiché | `0x01` |
| Attente de confirmation du code court | aucun (`0x03` refusé tant que l'utilisateur n'a pas confirmé) |
| Appairé, canal fermé ou verrouillé | `0x03` (le seul moyen de rouvrir une session ; la vérification crypto reste complète) |
| Appairé, canal ouvert | `0x05` et `0x03` (nouvelle session, voir RT4-F3 au §10) |

L'appairage et la session chiffrée vivent dans la mémoire du Mac, **pas dans la connexion TCP** : après un `0x02`, le client peut se reconnecter et envoyer un `0x03` ; avec un canal ouvert, il peut se reconnecter et envoyer directement un `0x05`.

## 6. Appairage (MAC-2) **[Dans le code]**

**Demande `0x01`** (`DemandeAppairageIPhone`) : `clePubliqueIPhoneBrute` (64), `nonceAppairage` (16), `signaturePreuveIPhone` (64).
Données signées par la clé d'identité de l'iPhone (Secure Enclave, clé gardée **en mémoire seulement**, nouvelle à chaque appairage et jamais enregistrée, #123) :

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

**Robustesse (correction de RT4-F2, #102)** :
- Une demande invalide (nonce, clé ou signature) est **seulement refusée** : le QR et la clé du Mac restent utilisables.
- Le QR **expire à date fixe : 600 s** après sa génération (`qrCodeExpire`). Il n'est jamais invalidé « au bout de N échecs », ce qui recréerait le déni de service.
- Un QR déjà utilisé reste inutilisable : la première demande valide fait passer à « attente de confirmation ».
- Un échec **interne** de signature du Mac détruit l'état (échouer en sécurité).
- **[À implémenter]** : vérifier l'expiration aussi au moment de la confirmation du code court (aujourd'hui, seule la réception de la demande est contrôlée) ; utiliser une horloge monotone plutôt que `Date()`.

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

**Robustesse (correction de RT4-F1, #102)** :
- Un échange invalide ne touche pas à la session en cours : les clés ne sont remplacées qu'une fois le nouvel échange entièrement vérifié.
- Sans canal ouvert, un échange invalide met le canal à l'état « verrouillé » (aucune clé à protéger). Sans appairage valide, tout est verrouillé.
- L'anti-rejeu (§8) n'est remis à zéro **qu'après un échange réussi**.
- Les échanges invalides **ne passent pas par le limiteur de MAC-6** : ils sont seulement refusés, et la connexion qui les envoie est coupée (§9).

**Bloc chiffré** (corps du `0x05`) : `AES.GCM.seal` avec la clé du sens et l'AAD du sens, format combiné CryptoKit :

```
nonce (12, aléatoire CryptoKit) ‖ texte chiffré ‖ étiquette (16)
```

- Bloc de 29 à 65 535 octets. Le texte clair est plafonné à **65 507 octets** à l'émission (`tailleMaximaleTexteClair`, #102).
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

Le niveau est signé sans indication de longueur. Ce n'est pas exploitable tant que le Mac n'accepte que les valeurs connues de l'enum, mais ce champ ne doit jamais devenir une chaîne libre.

**Vérification par le Mac, dans cet ordre** : appairage, format de l'alerte, **niveau** (`critique` refusé), taille du nonce, **signature**, puis compteur strictement croissant, nonce jamais vu (au plus 2 048 gardés en mémoire), horodatage à ±60 s de l'horloge du Mac. L'état n'est mis à jour que si tout réussit.

**Compteur** : il repart à 1 à chaque nouvelle session (l'anti-rejeu est remis à zéro après un échange réussi, §7). Valeur 0 refusée.

**Niveaux (#105)** : l'iPhone n'envoie que `info` et `alerte`. Le Mac **refuse** un événement `critique` venant de l'iPhone (`niveauCritiqueRefuse`), sans toucher au compteur ni aux nonces, et sans le compter comme une falsification : ce niveau est réservé à la centrale. Les valeurs brutes de l'enum ne changent pas, car elles font partie des données signées.

## 9. Connexions TCP **[Dans le code, #105]**

État tenu **par connexion** dans `ServiceReceptionAlertes` (valeurs de production, réglables dans `init` pour les tests) :

- **Au plus 2 connexions simultanées, dont au plus 1 authentifiée.** Quand les 2 places sont prises, la plus ancienne connexion **qui n'a encore fait accepter aucune trame** est évincée (#108) ; s'il n'y en a pas, la nouvelle connexion est refusée.
- **Authentification d'une connexion** : une trame `0x03` ou `0x05` acceptée. La nouvelle connexion authentifiée **remplace** l'ancienne (reconnexion de l'iPhone, cohérent avec le remplacement des clés).
- **Échéance unique par connexion** : une connexion a **10 s** pour envoyer une première trame acceptée (`0x01`, `0x03` ou `0x05`), sinon elle est coupée. Une `0x01` acceptée accorde une seule échéance de plus ; elle ne la réarme jamais ensuite. Seule une trame **authentifiée** acceptée réarme l'échéance. Une connexion authentifiée silencieuse plus de 10 s est coupée : le client se reconnecte (§5).
- **Débit par connexion** : 10 trames par fenêtre de 1 s au maximum. Au-delà, la connexion est coupée (`debitConnexionDepasse`) ; les autres connexions ne sont pas touchées.
- **Verdict du vue-modèle** : le service transmet chaque trame avec une fonction `verdict`, et ne lit pas la trame suivante avant la réponse. `refusee`, ou l'absence de récepteur, **coupe la connexion**, même authentifiée. Sans réponse, l'échéance coupe la connexion.
- **Écoute** : toutes les interfaces sauf le cellulaire (`prohibitedInterfaceTypes = [.cellular]`), réseau local seulement (`acceptLocalOnly`).

Ces règles corrigent **RT4-F4** : un envoi au compte-gouttes ne prolonge plus une connexion non authentifiée.

**Côté iPhone [Dans le code, #129, #132]** :
- **Canal inactif** : avant un envoi, si la dernière trame date de plus de **8 s**, l'iPhone rouvre le canal (échange `0x03` / `0x04` complet et signé, compteur remis à 1) ; la centrale coupe à 10 s.
- **Fermeture par la centrale** : vérifiée chaque seconde quand la liaison est connectée. Une fermeture après au moins **9 s** d'inactivité est normale (le prochain envoi rouvre le canal) ; une fermeture plus tôt est signalée à l'utilisateur.
- **Confirmation trop tôt** : si l'ouverture du canal échoue pour une raison réseau, l'appairage est gardé et l'utilisateur peut réessayer ; une vérification cryptographique échouée efface l'appairage.

**Décisions de la PR D [Dans le code, #108]** :
- **Éviction** : la plus ancienne connexion **qui n'a encore envoyé aucune trame acceptée**, et non « la plus ancienne non authentifiée » : pendant l'appairage, la connexion de l'iPhone n'est pas encore authentifiée, et un attaquant qui ouvre des connexions en boucle l'évincerait.
- **Limiteur de MAC-6** : plus de fenêtre de débit globale (`3e0af9d`), et le blocage de 5 s après 3 falsifications n'est plus déclenché ; le débit est limité par connexion. Couper la connexion fautive suffit comme sanction.
- **Mode local** : refus de toute connexion qui ne vient pas du bouclage quand le QR porte `127.0.0.1` (§4).
- **Authentification et RT4-F3 [À implémenter après le 15/12]** : un `0x03` accepté ne prouve pas que le client détient les clés de session (il peut être rejoué). Une fois RT4-F3 corrigé, seule la **confirmation de clé** ou un `0x05` valide authentifie une connexion.

## 10. Failles connues liées au protocole

| Faille | Résumé | Statut |
|---|---|---|
| RT4-F1 | Un `0x03` invalide détruisait la session ouverte | **Corrigée (#102)** : rien n'est détruit avant validation, anti-rejeu remis à zéro seulement après un échange réussi |
| RT4-F2 | Une `0x01` invalide détruisait le QR et la clé du Mac | **Corrigée (#102)** : demande seulement refusée, QR expiré à date fixe (600 s) |
| RT4-F3 | Un `0x03` valide rejoué remplace la session (et, depuis #105, la connexion authentifiée) | **Ouverte**. Confirmation de clé si le temps le permet ; sinon faille connue présentée à l'oral. Test en `withKnownIssue` |
| RT4-F4 | Un client non authentifié gardait l'unique connexion | **Corrigée (#105)**. Limite restante : deux connexions silencieuses renouvelées en boucle occupent les deux places jusqu'à leur échéance (éviction en place, #108, §9) |
| RT3-F7 | « Révoquer et régénérer QR » ne ferme pas la connexion réseau ; l'iPhone ne s'en aperçoit qu'à l'envoi suivant | **Ouverte**. Ne permet ni de lire ni de falsifier une alerte ; correction après la démo (décision d'Aïda, 14/12) |

Rapports : `docs/securite/redteam/`. Tests : `CryptoCasLimitesTests` et `AttaquesReseauTests`.

## 11. Hors du périmètre de la v1

- Messages du Mac vers l'iPhone sur le canal chiffré (le sens m2i est dérivé, mais aucun type ne l'utilise).
- Accusé de réception des alertes.
- Fermeture de la session avec la centrale quand l'app iPhone passe en arrière-plan (décision du 13/12 : pas avant la démo).
- Connexion d'un vrai iPhone sur un hotspot qui ne donne que de l'IPv6 (§4).

## 12. Historique des versions

| Version | Date | Changements |
|---|---|---|
| 1 | 10/12/2026 | Version initiale (#101), relue par Onur |
| 1.1 | 11/12/2026 | Passage en « [Dans le code] » des §3, §4, §7 (plafond), §8 (`critique`) et §9 après #102 à #105 ; constat CLAT et mode local (§4) ; `0x03` accepté canal verrouillé et reconnexion directe en `0x05` (§5) ; expiration du QR à 600 s (§6) ; statuts de RT4-F1, F2 et F4 (§10) ; décisions pour la PR D (§9) |
| 1.2 | 14/12/2026 | Connexion d'un vrai iPhone en IPv4 testée (§4) ; traitement des trames, éviction et mode local passés en « [Dans le code] » (#108, §5, §9) ; clé d'identité de l'iPhone en mémoire seulement (#123, §6) ; comportement de l'iPhone face à l'inactivité et aux fermetures (#129, #132, §9) ; RT3-F7 (§10) ; simulateur retiré du §11 |