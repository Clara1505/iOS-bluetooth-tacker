# RT-3 : rapport de failles n°1, attaque de l'app iPhone (MVP)

> Rapport de la red team (Clara). Rédigé avec l'aide de Claude le 14/12/2026, **à valider par Clara**, **à relire par Aida** (gravités et risques résiduels).
> Règle de vérification (CLAUDE.md §5) : ce qui a été constaté sur l'iPhone 7 est dit tel quel ; tout le reste est marqué **hypothèse** ou **non testé**.
> Ce rapport complète le rapport n°2 (RT-4, failles RT4-F1 à F4, chaîne iPhone ↔ centrale). Aucun identifiant d'appareil, adresse réseau ni clé n'y figure.

## 1. Périmètre et méthode

| Champ | Contenu |
|---|---|
| Cible | App iPhone (MVP) : balayage, niveaux d'alerte, liste de confiance, liaison avec la centrale |
| Période | 08/12 au 14/12/2026 |
| Matériel | iPhone 7 (iOS 15.8.7), MacBook Air 2018 (macOS 14.8.9), Xcode 16.2. iPhone 11 Pro Max (Face ID, iOS 17, version exacte non consignée ; 17.4.1 d'après CLAUDE.md, non confirmé) : utilisé le 14/12 pour le test TRU-4 ; vrai traceur (AirTag) : **non utilisé** |
| Méthode | Scénarios de `RT-2-scenarios-attaque.md` (RT2-01 à RT2-26) ; tests automatiques (`CasLimitesQA2Tests`, `CryptoCasLimitesTests`, `AttaquesReseauTests`, `Contrat/`) ; tests manuels de la fiche `docs/qualite/TESTS_PAR_PR.md` (§10 à §16) |
| Gravités | Échelle de `STRIDE.md` ; **estimations de la red team, à confirmer par Aida** |

## 2. Résultat en bref

11 défauts relevés (RT3-F1 à RT3-F11). **5 corrigés et fusionnés**, **1 corrigé et fusionné** (RT3-F11, #134), 1 atténué, 1 limite de la plateforme, 1 risque résiduel accepté par Aida, **1 ouvert** (RT3-F7) et **1 sans cause établie** (RT3-F10). Une faille de confidentialité a été constatée par Clara le 14/12 (RT3-F11 : feuilles lisibles dans le sélecteur d'apps) et corrigée ; aucune autre n'a été constatée **dans ce qui a été testé**, ce qui ne prouve pas leur absence (voir §4).

## 3. Failles et défauts

| ID | Défaut | Menace | Gravité (estimation) | Découverte | État au 14/12 |
|---|---|---|---|---|---|
| RT3-F1 | Liste de confiance : doublon accepté, plafond absent, nom non validé à la suppression | T3, D3 | Faible à moyen | Tests QA-2 (`withKnownIssue`), 09/12 | **Corrigée** (#119, 12/12) ; tests QA2-19 à 21 |
| RT3-F2 | Alertes massives en lieu fréquenté (B1) : tout appareil est « inconnu » tant que la liste est vide | D1 | Moyen | Tests de Clara, 08/12 | **Atténuée** : l'enrôlement (« C'est le mien ») est branché sur les écrans (#128) et testé sur l'iPhone 7 (TRU4-1 à TRU4-11). Reste lié à H1 |
| RT3-F3 | Historique de la liste : le mode d'authentification écrit (« biométrie ») était la méthode **disponible**, pas celle utilisée (iOS ne la donne pas) | R2 | Faible | Revue du code, 13/12 | **Corrigée** (#129) : valeur « authentifié (biométrie ou code) » ; les anciennes valeurs restent lisibles |
| RT3-F4 | Une alerte pouvait être perdue **sans erreur** si la centrale avait déjà coupé la connexion (délai d'inactivité de 10 s) | D4 | Moyen | Revue d'Aida de #126, 13/12 | **Corrigée** (#129) : le canal est rouvert avant l'envoi s'il date de plus de 8 s. Testé : ROB-5 |
| RT3-F5 | QR généré avant le démarrage de la centrale affiché mais inutilisable ; connexion fermée par la centrale non signalée à l'iPhone | D4 | Faible | Tests de Clara (ROB), 14/12 | **Corrigée** (#132). Le premier correctif avait introduit une **régression** (la fermeture normale par inactivité passait pour une panne et l'envoi était sauté), reproduite contre la vraie centrale et corrigée avant tout test sur l'iPhone. Testé : ROB-10, ROB-11 |
| RT3-F6 | Confirmation touchée avant le Mac : l'appairage était perdu, il fallait régénérer le QR | D4 (disponibilité) | Faible | Revue d'Aida de #126 | **Corrigée** (#129) : bouton « Réessayer ». Testé : ROB-2, ROB-3 |
| RT3-F7 | « Révoquer et régénérer QR » ne ferme pas la connexion réseau de la centrale (le service d'écoute n'a pas de fonction pour cela). L'iPhone ne s'en aperçoit qu'à l'envoi suivant ; **hypothèse non testée** : la première alerte envoyée après une révocation peut être perdue sans erreur visible | D4, E2 | Moyen (estimation) | Revue du code, 14/12 | **Ouverte**. Signalée à Aida (#132), correction **après la démo**, à décider par elle **Aida (14/12) : validé de la laisser après la démo** : elle ne permet ni de lire ni de falsifier une alerte, c'est une panne de disponibilité documentée. |
| RT3-F8 | La console Xcode montre l'adresse et le port de la centrale (lignes `[connection]` écrites par iOS) | I2 | Faible | LIA-12, ROB-9 | **Limite de la plateforme**, pas notre code (aucun `print`, `NSLog` ni `os_log`, contrôle du 13/12). Parade : lancer l'app depuis l'écran d'accueil et ne pas projeter Xcode. **Hypothèse non testée** : pas de ces lignes hors lancement Debug |
| RT3-F9 | N'importe quel appareil inconnu peut être enrôlé, y compris un traceur glissé par un tiers ; un proche qui connaît le code de l'iPhone peut aussi enrôler | S3, E1, R2 | Moyen | Scénarios RT2-23, RT2-24 | **Risque résiduel accepté par Aida** (RR10, RR6) : protégé par l'authentification, l'avertissement affiché (« N'ajoutez que vos propres appareils ») et l'historique |
| RT3-F11 | Aperçu multitâche : les feuilles ouvertes (liste de confiance, « Nouvel appareil », liaison avec la centrale) restaient **lisibles** dans le sélecteur d'apps ; seule la racine était masquée | I3 | Moyen (estimation) | Test TRU-4 de Clara (T3, T4), iPhone 7, 14/12 | **Corrigée dans #134, fusionnée le 14/12** : fenêtre blanche posée au passage en arrière-plan. Une première correction (`ScenePhase` sur la feuille) a **échoué** au test de Clara ; la seconde est **confirmée OK sur l'iPhone 7** (T3, T4). Confirmée aussi sur l'iPhone 11 Pro Max (Face ID, iOS 17) |
| RT3-F10 | Un QR de plus de 10 minutes donne « Centrale injoignable » sur l'iPhone, au lieu du message « connexion coupée » attendu | D4 | Faible | LIA-10, 14/12 | **Cause non établie**. Le Mac n'était pas en veille ; hypothèses non testées : adresse ou port changé, centrale redémarrée. **Retest de Clara le 14/12 : même message** (« Centrale injoignable »). Décision de Clara : on le laisse en l'état, non corrigé et non expliqué. Le QR est bien refusé et rien n'est envoyé : effet de sécurité correct, message trompeur **Précision d'Aida (14/12)** : le message vient d'un **échec de connexion TCP**, pas de l'expiration du QR. C'est cohérent avec la lecture du code (`connexionImpossible`) mais **n'explique pas pourquoi la connexion échoue** ; aucun test ne la confirme. |

## 4. Scénarios de RT-2 et ce qui est établi

| Scénarios | Résultat |
|---|---|
| RT2-01 (Bluetooth coupé, permission refusée) | Couvert par les tests automatiques (contrôle impossible jamais affiché comme « aucun traceur », `niveaux-alerte.md` §2) ; **non rejoué à la main sur l'iPhone 7** |
| RT2-03 (annonces BLE vides, très longues, tronquées) | Couvert par les 3 tests « Noms annoncés » sur l'iPhone 7 (QA2-22) ; aucune faille T5 constatée |
| RT2-07 à RT2-11 (QR, appairage, codes différents, essais répétés) | Couvert par les tests de la centrale, `Contrat/` et les tests manuels LIA-3 à LIA-10, ROB-2 à ROB-4 (LIA-10 : voir RT3-F10) |
| RT2-12 à RT2-18 (rejeu, falsification, trames malformées, flood, accaparement) | Couvert sur la boucle locale (RT4-F1 à F4) ; **RT4-F3 reste ouverte** ; non rejoué sur un iPhone en réseau réel |
| RT2-19 (réseau coupé pendant une alerte) | Couvert : coupure du Wi-Fi ou arrêt de la centrale pendant un envoi (LIA-11, ROB-6) : message « connexion perdue », pas de plantage |
| RT2-21 (console) | Couvert : aucun identifiant, clé, code ni nom écrit par notre code (LIA-12, ROB-9, TRU4-11) ; voir RT3-F8 |
| RT2-23 (annuler la biométrie) | Couvert sur l'iPhone 7 avec Touch ID (TRU4-4) : rien n'est ajouté. **Face ID : testé par Clara le 14/12 sur l'iPhone 11 Pro Max (iOS 17, version exacte non consignée), « tout fonctionne »** (détail des étapes non consigné) |
| RT2-24 (un proche ajoute un traceur) | Constaté : l'ajout est possible, par conception (RT3-F9) |
| RT2-26 (aperçu multitâche) | Vignette blanche sur l'écran principal (COM-9). **Les feuilles étaient lisibles** (RT3-F11, trouvée par le test TRU-4 du 14/12) ; corrigé dans #134, T3 et T4 OK sur l'iPhone 7 après correction |
| RT2-02, RT2-04, RT2-05 (lieu très fréquenté avec iPhones qui émettent, suivi, H1) | **Non testés** : demandent un traceur réel (AirTag) |
| RT2-06 (faire passer un inconnu pour un appareil de confiance) | **Non testé** : dépend du critère « même appareil » (H1) |
| RT2-20 (valeur marqueur fictive et purge de fin de séance), RT2-22 (comptes déconnectés en fin de séance) | **Non testés** |
| RT2-25 (fichier de la liste modifié, ancienne version correctement signée) | **Non testé sur le vrai Keychain** : le stockage de la liste n'a pas de test d'intégrité (fiche §10) |

## 5. Limites de ce rapport

- Les constats ont été faits surtout sur l'**iPhone 7** (iOS 15.8.7, ancien : RR9). Le test TRU-4 a aussi été fait sur l'iPhone 11 Pro Max (iOS 17), et **la chaîne complète y a aussi fonctionné d'après Clara (14/12)** ; le détail de ce second test (réseau, étapes, version exacte d'iOS) n'est pas consigné. Pour la chaîne réseau, les attaques ont été jouées sur la boucle locale ou un Wi-Fi de confiance ; pas de hotspot attaqué, pas de vrai attaquant sur le réseau de l'école.
- **Aucun vrai traceur** (AirTag) n'a été utilisé : H1 et H2 restent des hypothèses.
- Les gravités sont des estimations.
- **Audit croisé de l'app de l'autre groupe (SEC-7, SEC-8) non réalisé, faute de temps** avant la démo du 15/12 (Clara, 14/12). Si notre app a été auditée par un autre groupe (SEC-9), aucun rapport n'est consigné dans le dépôt.
- Rapport écrit avec l'aide de Claude à partir des résultats consignés dans la fiche de tests ; chaque affirmation renvoie à un test ou à une revue de code, à vérifier avant la soutenance.

## 6. Relecture d'Aida (14/12/2026)

D'après le message d'Aida relayé par Clara le 14/12 (ses commentaires de relecture ne sont **pas visibles** sur GitHub au moment de cette mise à jour : à retrouver pour l'historique de revues) :
- **#133** relue : **gravités validées**, RT3-F10 complété (voir la ligne RT3-F10).
- **#134** relue (I3) : OK pour fusion ; RT3-F11 est corrigée et fusionnée.
- **RT3-F7 et RT4-F3 restent après la démo** : aucune ne permet de lire ou de falsifier une alerte, ce sont des pannes de disponibilité (RT3-F7) et un rejeu documenté et testé (`withKnownIssue`, RT4-F3), décision d'Aida.

## 7. Suivi

- Corrections : #119 (F1), #128 (F2), #129 (F3, F4, F6), #132 (F5), #134 (F11, fusionnée le 14/12). Ouvert : F7 (après la démo, décision d'Aida), F10 (retesté le 14/12, même message, laissé en l'état).
- Liens : `RT-2-scenarios-attaque.md`, `RT-4-F1` à `RT-4-F4`, `STRIDE.md` (RR6, RR9, RR10, ajouté le 14/12 par Aida, #137), fiche `TESTS_PAR_PR.md`.
- Issue : #55 (RT-3).
