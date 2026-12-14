# Script de la démo du 15/12/2026 (proposition, à valider par l'équipe)

> **Statut : proposition de Claude.** Ce que l'on montre est ce qui a été **testé** sur l'iPhone 7 (fiche `docs/qualite/TESTS_PAR_PR.md`) ; d'après Clara (14/12), la chaîne complète a aussi fonctionné sur l'iPhone 11 Pro Max (iOS 17), sans détail consigné. Ce qui ne l'a pas été est marqué **[non testé]** et n'est pas présenté comme acquis. Critère d'Aida : si la chaîne réelle a marché sur l'iPhone 7 le 14/12 au soir, on la montre ; sinon, client simulé sur le Mac et vidéo.

Durée visée : 6 à 8 minutes. Rôles à répartir par l'équipe (qui parle, qui manipule l'iPhone, qui manipule le Mac).

## 0. Avant de passer (à faire dans le couloir, voir `CHECKLIST_JOUR_J.md`)
- App réinstallée la veille (expire après 7 jours), lancée **une fois** pour accorder caméra, Bluetooth, localisation, **réseau local**.
- iPhone : code de verrouillage actif, Wi-Fi de la démo, Bluetooth activé. Mac : même Wi-Fi, centrale lancée, **QR frais** (il expire après 10 minutes).
- App lancée **depuis l'écran d'accueil de l'iPhone**, pas depuis Xcode ; Xcode n'est pas projeté (l'adresse de la centrale s'écrit dans sa console).

## 1. Cadrage (30 s, à l'oral)
« Un iPhone qui devient un équipement de sécurité : il détecte un traceur Bluetooth caché sur soi. L'iPhone est le capteur, le Mac est la centrale. Pas de GPS continu, pas de scan en arrière-plan, rien n'est gardé sur la centrale après la séance. »

## 2. Contrôle de sécurité (1 min 30)
1. Sur l'iPhone, toucher « Contrôle de sécurité » : balayage Bluetooth d'environ 30 s ; pendant l'attente, expliquer la règle : inconnu **proche** (≥ -60 dBm) **et resté là** (≥ 20 s) = alerte, sinon info [seuils : hypothèse, à régler avec un vrai traceur].
2. Montrer la liste des appareils et leurs niveaux.
- **Point d'attention** : dans une salle avec du monde, la liste peut contenir beaucoup d'appareils inconnus de passants (hypothèse, non mesurée) : ne pas la lire en entier ni la projeter de près.
- **[non testé]** un traceur AirTag réel (IOS-9) ; ne pas affirmer qu'il est détecté.

## 3. Liste de confiance (1 min 30)
1. Sur un appareil de la liste qui est à nous (casque, montre) : « C'est le mien », saisir un nom (15 caractères max, sans accent), **Touch ID**.
2. « Mes appareils de confiance » : l'appareil est listé, l'historique montre l'ajout (« authentifié (biométrie ou code) » si #129 est fusionnée).
3. Relancer un contrôle : l'appareil est « Confiance », sans alerte. **Risque** : l'identifiant iOS peut avoir changé (H1) ; **enrôler un appareil testé la veille** (consigne d'Aida) et prévoir de le dire à l'oral si cela échoue.
4. Dire : l'authentification protège la liste ; on ne peut pas prouver qu'un appareil nous appartient (risque résiduel RR10 / E1).

## 4. Liaison avec la centrale (2 min)
1. Mac : afficher le QR d'appairage (valable 10 minutes).
2. iPhone : « Scanner le QR code de la centrale » : l'empreinte de la clé du Mac est vérifiée contre celle du QR, puis un **code court de 6 chiffres** s'affiche des deux côtés. Les comparer à voix haute (c'est la protection contre un homme du milieu).
3. Confirmer **sur le Mac d'abord**, puis toucher « J'ai confirmé sur le Mac » (si on touche trop tôt : message et « Réessayer », sans refaire le QR, après #129).
4. Lancer un contrôle qui contient un appareil inconnu : l'alerte (identifiant haché, niveau, rien d'autre) arrive dans l'historique de la centrale. Dire ce qui part et ce qui ne part pas : **ni position, ni nom, ni identifiant brut**.
5. Montrer, sans le refaire en entier, un message de sécurité : « Se déconnecter » oublie l'appairage et les clés (rien n'est écrit sur disque).

## 5. Ce qu'on dit sur la sécurité (1 min, STRIDE)
- Canal : ECDH éphémère signé, HKDF-SHA256, AES-GCM ; compteur strictement croissant contre le rejeu.
- Clé d'identité de l'iPhone dans la Secure Enclave, en mémoire seulement, nouvelle à chaque appairage.
- Limites assumées, dites **avant** qu'on nous les demande : RT4-F3 (rejeu d'un échange de clés valide, faille connue, testée, correction après la démo), H1 (identifiants qui changent), iPhone 7 ancien (RR9), protocole conçu par l'équipe (RR7).

## 6. Plan B : que faire si…
| Panne | Cause probable | Action |
|---|---|---|
| « Centrale injoignable » | Wi-Fi qui isole les clients, permission « Réseau local » non accordée, iPhone et Mac sur des réseaux différents | Vérifier la permission dans Réglages > Confidentialité > Réseau local ; sinon **Wi-Fi perso (box ou routeur)**, **pas** le partage de connexion d'un iPhone (le Mac n'y reçoit pas d'IPv4, d'après Aida) |
| QR refusé | Plus de 10 minutes | Régénérer le QR sur le Mac |
| Codes courts différents | Mauvais QR ou attaque | Toucher « Les codes sont différents » et recommencer : **c'est aussi une démonstration** |
| « Réessayer » apparaît | Confirmation avant le Mac | Confirmer sur le Mac puis « Réessayer » |
| L'ajout à la liste échoue | iPhone sans code de verrouillage | Activer un code avant la démo ; le message le dit |
| L'appareil enrôlé redevient inconnu | Identifiant iOS changé (H1) | Le dire : effet dans le sens de la sécurité (alerte en trop, pas en moins) |
| Rien ne marche | — | **Client simulé** : `swift run CentraleMacApp --demo` puis `swift run SimulateurIPhone` dans un autre terminal (à répéter avant) ; sinon **vidéo de secours** (PM-10) |
| Écran qui se verrouille | — | L'appairage est conservé en arrière-plan [non testé : combien de temps] ; sinon refaire l'appairage (2 minutes) |

## 7. Ce qu'on ne montre pas
Xcode et sa console ; la liste complète des appareils d'une salle (identifiants de passants) ; la caméra pointée sur autre chose que le QR ; tout identifiant, adresse ou clé affiché à l'écran.
