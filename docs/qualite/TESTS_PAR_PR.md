# Fiche de tests manuels par PR et par fonctionnalité

> **Statut : proposition préparée avec Claude le 26/11/2026 (PM-11), à valider par Clara.**
> Rédigée **sans pouvoir compiler** : aucun résultat attendu ci-dessous n'a encore été vérifié.
> Tout « attendu » est une **hypothèse** jusqu'à la première exécution. Le résultat réel est noté dans la colonne « Résultat ».

## 1. À quoi sert cette fiche

Seule Clara compile et teste (MacBook Air 2018, Xcode 16.2, voir `CLAUDE.md` §5). Les autres écrivent le code sans le compiler.
Pour chaque PR, Clara déroule les tests de la section 3 puis ceux de la fonctionnalité concernée (section 4 ou 5).
Un test en échec est renvoyé au **responsable indiqué** avec : l'ID du test, le fichier concerné et ce qui a été observé
(message d'erreur Xcode copié tel quel, ou capture).

Règles pour ne pas fausser les résultats :
- Les résultats de balayages réels (noms d'appareils, identifiants) ne sont **ni commités, ni collés dans un prompt** (`CLAUDE.md` §5). Noter seulement « N appareils vus », jamais les identifiants.
- Un test réussi ne prouve pas que la fonction est sûre. Un test raté est un résultat utile : il est noté, pas corrigé en silence.

## 2. Appareils et préparation

| Appareil | Rôle | Remarque |
|---|---|---|
| iPhone 7 (iOS 15.8.7) | Appareil principal de test, Touch ID | Cible minimale. **Hypothèse non testée** : l'installation depuis Xcode 16.2 fonctionne. |
| iPhone 11 Pro Max (iOS 17.4.1) | Second appareil, Face ID | Disponible de temps en temps seulement. Les tests marqués « 11PM » le demandent. |
| MacBook Air 2018 (macOS 14.8.9, Xcode 16.2) | Compilation, tests unitaires, centrale Mac | |
| Traceur réel (AirTag ou équivalent) | Tests de suivi | Optionnel, à prêter si possible. Les tests marqués « traceur » sont à sauter sinon. |

Avant chaque série : Xcode > Product > Clean Build Folder, puis compiler. L'app expire après 7 jours : la réinstaller avant chaque démo (PM-8).

## 3. Tests communs à toutes les PR

| ID | Étapes | Attendu (hypothèse) | Si KO : fichier et responsable |
|---|---|---|---|
| COM-1 | Ouvrir `IOSBluetoothTracker.xcodeproj` dans Xcode 16.2, choisir le schéma `IOSBluetoothTracker`, Product > Build | Compilation sans erreur | Fichier cité par Xcode ; auteur de la PR |
| COM-2 | Regarder les avertissements (triangle jaune) | Aucun avertissement nouveau par rapport à `dev`. Un avertissement « deprecated » sur `disableAutocorrection` est connu et toléré | Auteur de la PR |
| COM-3 | Product > Test (Cmd+U) sur un simulateur iOS 15 ou 17 | **96 tests** Swift Testing passent (80 avant PM-11 + 16 ajoutés). Le total de la PR peut être plus grand. Aucun test supprimé sans explication | Test en échec : auteur du test ; si c'est du code de sécurité : Aida |
| COM-4 | Si COM-3 ne lance aucun test Swift Testing (0 test exécuté, ou erreur « module Testing introuvable ») | **Hypothèse à confirmer** : Swift Testing n'est pas utilisable avec une cible iOS 15. Noter le message exact, puis décision de repli sur XCTest (issue #50 QA-1) | Clara et Aida |
| COM-5 | Brancher l'iPhone 7, le choisir comme destination, Product > Run | L'app s'installe et s'ouvre sans plantage. Si « Untrusted Developer » : Réglages > Général > Gestion des appareils | Clara (signature) |
| COM-6 | Idem sur l'iPhone 11 Pro Max (11PM) | Idem | Clara |
| COM-7 | Rechercher dans le diff de la PR les API interdites (liste `CLAUDE.md` §7 : `@Observable`, `NavigationStack`, `Task.sleep(for:`, `.autocorrectionDisabled`...) | Aucune occurrence | Auteur de la PR |
| COM-8 | Rechercher `print(`, `!` sur donnée externe, `try!`, `fatalError`, secret en dur | Aucun cas sur donnée sensible ou externe | Auteur ; Aida si crypto |
| COM-9 | Mettre l'app en arrière-plan puis ouvrir le sélecteur d'applications | L'aperçu est masqué (pas de contenu lisible) | Fichier `ProtectionDonnees.swift` ; auteur de TRU-4 |

## 4. Tests par fonctionnalité iPhone

**Point important constaté sur `dev` (à confirmer à l'exécution) :** `IOSBluetoothTrackerApp` n'affiche que l'écran « Contrôle de sécurité ».
Les écrans d'enrôlement (TRU-1) et de liste de confiance (TRU-5) ne sont **pas atteignables** depuis l'app, même avec le hacheur HMAC branché (TRU-6) :
leur comportement ne se vérifie donc que par les tests unitaires. **Correction du 09/12 :** ces vues n'ont pas de `#Preview` (seule `BalayageVue.swift` en a trois),
la vérification visuelle prévue au départ n'est pas réalisable pour l'instant.

### IOS-2 – Balayage Bluetooth de 30 s (responsable : Rachel)

| ID | Étapes | Attendu (hypothèse) | Si KO : fichier et responsable |
|---|---|---|---|
| IOS2-1 | Premier lancement sur iPhone 7, appuyer sur « Contrôle de sécurité » | La demande de permission Bluetooth apparaît avec le texte du projet. Après « Autoriser », le balayage démarre (« Balayage en cours… ») | `ServiceBalayageBluetooth.swift`, `project.pbxproj` (clé `NSBluetoothAlwaysUsageDescription`) ; Rachel |
| IOS2-2 | Laisser finir le balayage | Il dure environ 30 s, le bouton est grisé pendant ce temps, puis un résultat s'affiche | `ServiceBalayageBluetooth.swift` (`Attente.dormir`), `BalayageVueModele.swift` ; Rachel |
| IOS2-3 | **Test de la migration** : pendant un balayage, vérifier que l'app ne plante pas à l'arrivée des premières annonces | Aucun plantage. **Hypothèse non testée** : `MainActor.assumeIsolated` fonctionne sur iOS 15. S'il plante : noter le message Xcode (probablement dans `ServiceBalayageBluetooth.swift`), repli prévu avec `Task { @MainActor in }` | Rachel et Clara |
| IOS2-4 | Refuser la permission (Réglages > Confidentialité > Bluetooth) puis relancer un contrôle | Message « l'accès au Bluetooth est refusé », **jamais** « Aucun appareil détecté » (D4) | `BalayageVue.swift` ; Rachel |
| IOS2-5 | Éteindre le Bluetooth (Centre de contrôle) puis lancer un contrôle | Message « le Bluetooth est éteint », jamais une liste vide (D4) | Idem |
| IOS2-6 | Éteindre le Bluetooth **pendant** un balayage | Message « le balayage a été interrompu » à la fin, jamais une liste vide (D4) | `ServiceBalayageBluetooth.swift` ; Rachel |
| IOS2-7 | Appuyer sur le bouton plusieurs fois très vite | Un seul balayage à la fois (le bouton est désactivé), pas de plantage | `BalayageVueModele.swift` ; Rachel |

### IOS-3 – Liste des appareils (responsable : Rachel)

| ID | Étapes | Attendu (hypothèse) | Si KO : fichier et responsable |
|---|---|---|---|
| IOS3-1 | Lancer un contrôle dans un endroit avec des appareils Bluetooth (téléphones, casques...) | La liste « N appareil(s) détecté(s) » s'affiche. L'écran **ne montre pas** d'identifiant, seulement le nom (ou « Appareil sans nom ») et le signal en dBm | `BalayageVue.swift` ; Rachel |
| IOS3-2 | Défiler la liste | Les appareils sont triés : niveau le plus grave d'abord, puis signal le plus fort | `ReglesAlerte.swift` ; Rachel |
| IOS3-3 | Faire un contrôle dans un lieu sans aucun appareil Bluetooth (rare) | « Aucun appareil détecté » seulement si le balayage a abouti | `BalayageVue.swift` ; Rachel |
| IOS3-4 | Vérifier l'affichage sur iPhone 7 (petit écran) | Rien de coupé, liste lisible, bouton visible | `BalayageVue.swift` ; Rachel |

### IOS-5 – Niveaux info / alerte (responsable : Rachel)

| ID | Étapes | Attendu (hypothèse) | Si KO : fichier et responsable |
|---|---|---|---|
| IOS5-1 | Contrôle avec au moins un appareil détecté (liste de confiance non branchée) | Bandeau « Appareils inconnus à proximité… » (info) ou « Alerte : un appareil inconnu est resté près de vous… » selon la durée de présence. **Aucun appareil n'est marqué « Confiance »** (échec en sécurité) | `ReglesAlerte.swift`, `BandeauNiveauVue` ; Rachel |
| IOS5-2 | Rester à proximité d'un même appareil (ex. un second téléphone posé près de l'iPhone 7) pendant tout le balayage | L'appareil passe en « Alerte ». **Hypothèse** : les identifiants vus par iOS peuvent changer, donc ce test peut échouer sans que le code soit en cause | Clara (à noter pour RR2) ; Rachel |
| IOS5-3 | Lancer deux contrôles de suite, sans bouger | Aucun plantage ; le résultat du second remplace celui du premier | `BalayageVueModele.swift` ; Rachel |
| IOS5-4 | Traceur : activer un AirTag à proximité, faire un contrôle | À noter **tel qu'observé** (visible ou non, nom affiché ou non). Ne présenter aucun résultat comme acquis avant le test (règle de vérification) | Clara ; Rachel et Aida |

### TRU-1 à TRU-5 – Liste de confiance (responsable : Eva, crypto : Aida)

Ces fonctions sont couvertes par les tests unitaires (COM-3). Tests manuels possibles **seulement si l'écran est branché** :

| ID | Étapes | Attendu (hypothèse) | Si KO : fichier et responsable |
|---|---|---|---|
| TRU-A | ~~Dans Xcode, ouvrir l'aperçu (`#Preview`) des vues d'enrôlement et de liste~~ **Non réalisable** : ces vues n'ont pas de `#Preview`. À reprendre si des aperçus sont ajoutés (PR séparée avec Eva) ou quand les écrans seront atteignables | Les écrans s'affichent avec des données fictives ; texte « biométrie (Face ID ou Touch ID) » dans les réglages | `EnrolementVue.swift`, `ListeConfianceVue.swift`, `ReglesVue.swift` ; Eva |
| TRU-B | Vérifier les tests `ListeDeConfianceTests`, `ModificateurListeTest`, `EnrolementTests`, `ListeConfianceVueModeleTests` dans COM-3 | Tous passent, y compris avec le mode `.biometrie` | Eva ; Aida (sécurité) |
| TRU-C | Test `MigrationIOS15Tests` « format sérialisé » | Le mode biométrie reste écrit `"faceID"` | `Modele.swift` ; Aida (format signé) |
| TRU-D (11PM, iPhone 7) | **Dès que l'écran sera branché (TRU-6)** : ajouter puis retirer un appareil, en annulant l'authentification une fois | Annulation : liste inchangée et message d'erreur. **Hypothèse non testée** : Touch ID sur iPhone 7 déclenche bien `userPresence`. Voir RT2-23 | Eva ; Aida |

## 5. Tests de la centrale Mac (responsable : Onur, crypto : Aida)

**État constaté sur la pile de PR d'Onur (à confirmer) :** 32 tests sur 36 passent avec Xcode 16.2 ; 4 sont en échec de façon intermittente. Les causes suspectées (non prouvées) :
(A) exécution hors du thread principal, (B) précision des dates dans l'historique, (C) arrondi différent des horodatages dans les données signées.
Ces points seront traités **après** la migration, dans les PR d'Onur ; le code crypto est relu par Aida.

| ID | Étapes | Attendu (hypothèse) | Si KO : fichier et responsable |
|---|---|---|---|
| MAC-T1 | Dans un terminal : `cd CentraleMac` puis `swift build` | « Build complete » | `Package.swift` ; Onur |
| MAC-T2 | `swift test` (répéter 5 fois) | 36 tests. **Les 4 échecs connus ne sont pas à corriger dans la PR de migration.** Noter lesquels échouent, à chaque fois | `CentraleMacViewModel.swift`, `ServiceHistoriqueChiffreCrypto.swift`, `ServiceEvenementsSignesCrypto.swift` ; Onur puis Aida |
| MAC-T3 | `swift run CentraleMacApp` | La fenêtre de la centrale s'ouvre | `App/CentraleMacApp.swift` ; Onur |
| MAC-T4 (MAC-2) | Afficher le QR code d'appairage | Le QR s'affiche avec une empreinte courte lisible | `GenerateurQRCode.swift`, `CentraleMacView.swift` ; Onur |
| MAC-T5 (MAC-7) | Fermer la centrale et chercher des fichiers d'historique ou de clés sur le disque | Aucune donnée d'historique ni clé laissée sur le disque (règle ARCH-7 conservée sur le Mac de Clara) | Onur ; Aida |
| MAC-T6 | Vérifier que `Package.swift` déclare `.iOS(.v17)` | **Décision en attente** : ce réglage ne concerne que la bibliothèque, pas l'app iPhone. Ne pas le modifier sans décision de l'équipe | Onur et Aida |

## 6. Tests de la migration PM-11 (cette PR)

| ID | Étapes | Attendu (hypothèse) | Si KO |
|---|---|---|---|
| MIG-1 | COM-1 à COM-3 | Voir section 3 | Clara me renvoie les messages d'erreur |
| MIG-2 | Les tests `AttenteTests` et `MigrationIOS15Tests` (16 tests) | Tous passent | Idem |
| MIG-3 | IOS2-1 à IOS2-7 sur iPhone 7 | Comportement identique à celui de `dev` avant migration | Idem |
| MIG-4 | ~~Écrans « Liste » et « Réglages » en aperçu (TRU-A)~~ **Non réalisable** (pas de `#Preview`, voir TRU-A) | Navigation en pile, titre visible, pas de double colonne | `ListeConfianceVue.swift`, `ReglesVue.swift` |

## 7. Suivi des bugs trouvés

Remplir au fil des tests (aucun identifiant d'appareil réel).

| N° | Test | Observé | Fichier | Responsable | État |
|---|---|---|---|---|---|
| B1 | IOS5-1, IOS3-2 | À l'école (lieu très fréquenté), les 2 balayages donnent 200 appareils (plafond atteint) et **tous** en « Alerte », y compris les appareils de Clara (liste de confiance non branchée, TRU-6). Les seuils (proche ≥ -60 dBm, présent ≥ 20 s) ne distinguent pas un traceur d'un appareil voisin. Cause possible, **non testée** : identifiants Bluetooth changeants (RR2) | `ReglesAlerte.swift` (seuils), ARCH-4 | Rachel et le groupe (décision sur les seuils) ; Aida (RR2) | Ouvert, défaut de conception. À retester dans un lieu calme |
| B2 | IOS2-7 | Pendant un nouveau balayage, l'ancien message « interrompu » reste affiché sous « Balayage en cours… » (`resultat` n'est pas remis à `nil` au démarrage) | `BalayageVueModele.swift` (`lancerControle`) | Rachel | Ouvert, mineur. Comportement déjà présent sur `dev`, pas causé par PM-11 |

## 8. Résultats des tests du 02/12/2026 (Clara, iPhone 7 en iOS 15.8.7, Xcode 16.2)

Les 96 tests unitaires et les 2 tests d'interface passent (rapport Xcode, test exécuté avec l'iPhone 7 comme destination).
Quelques tests montrent un losange gris dans le navigateur de tests : leur statut exact n'a pas été vérifié dans le rapport (Cmd+9). **À contrôler.**

| ID | Résultat | Remarque |
|---|---|---|
| COM-1 | OK | « Build Succeeded », Xcode 16.2 |
| COM-2 | OK | Navigateur de problèmes vide, aucun avertissement |
| COM-3 | OK | 96 tests Swift Testing |
| COM-4 | Sans objet | Swift Testing fonctionne avec une cible iOS 15 : hypothèse confirmée |
| COM-5 | OK | Installation et lancement sur iPhone 7. L'application `IOSBluetoothTrackerUITests-Runner` apparaît aussi : normal (lanceur des tests d'interface), à supprimer de l'iPhone |
| COM-6 | Non testé | iPhone 11 Pro Max indisponible |
| COM-7, COM-8 | À faire | Recherche dans le diff, à faire à la relecture de la PR |
| COM-9 | OK | Vignette du sélecteur d'applications entièrement blanche |
| IOS2-1 | OK | Permission demandée à l'appui sur le bouton |
| IOS2-2 | OK | Balayage d'environ 30 s, bouton grisé |
| IOS2-3 | OK | Aucun plantage : `MainActor.assumeIsolated` fonctionne sur iOS 15.8.7 (hypothèse confirmée sur cet iPhone) |
| IOS2-4 | OK | « l'accès au Bluetooth est refusé », jamais « Aucun appareil » |
| IOS2-5 | OK | « le Bluetooth est éteint » |
| IOS2-6 | OK | « le balayage a été interrompu » |
| IOS2-7 | OK | Un seul balayage à la fois ; voir B2 |
| IOS3-1 | OK | Nom (ou « Appareil sans nom ») et dBm, aucun identifiant affiché |
| IOS3-2 | OK | Tri par signal le plus fort |
| IOS3-3, IOS3-4 | À faire | |
| IOS5-1 | OK avec réserve | Aucun appareil « Confiance » (attendu) ; voir B1 |
| IOS5-2 à IOS5-4 | À faire | Dépendent d'un lieu calme et d'un traceur |
| TRU-A à TRU-D | À faire | Écrans non atteignables avant TRU-6 |
| MAC-T1 à MAC-T6 | À faire | Centrale Mac, après la migration |
| MIG-1 à MIG-3 | OK | |
| MIG-4 | À faire | Aperçus des écrans « Liste » et « Réglages » |

## 9. Résultats du 09/12/2026 (centrale Mac, Mac de Clara, macOS 14.8.9, Xcode 16.2)

Seuls les résultats rapportés par Clara sont marqués « OK ». Les lancements faits par Claude sont indiqués comme tels : ils comptent comme des vérifications automatiques, pas comme des tests manuels de Clara.

| ID | Résultat | Remarque |
|---|---|---|
| MAC-T1 | OK (lancé par Claude) | `swift build` : « Build complete » sur `dev` (924fb24) et sur la branche MAC-6 |
| MAC-T2 | OK (lancé par Claude) | 33 tests sur `dev` (924fb24) ; 37 tests sur la branche MAC-6 (8 lancements consécutifs sans échec). Remplace les « 36 tests dont 4 échecs connus » : les échecs venaient d'une course sur le fil principal et d'une troncature de l'horodatage, corrigées dans MAC-1, MAC-4 et MAC-7. À refaire par Clara |
| MAC-T3 | OK | `swift run CentraleMacApp` : la fenêtre s'ouvre |
| MAC-T4 | OK avec réserve | Le QR code est généré. La lisibilité de l'empreinte courte n'a pas été confirmée |
| MAC-T5 | Partiel | Fermeture de la fenêtre : aucun fichier d'historique ni de clé trouvé sur le disque. **Non testés** : Cmd+Q, plantage, `kill -9` |
| MAC-5 (ouverture de l'app) | OK | L'app s'ouvre avec le coffre d'historique chiffré |
| PR #82 (MAC-5), tests manuels | OK | « Les tests sont réalisés, aucun problème » (retour de Clara, détail des cas non consigné) |
| MAC-T6 | À faire | Décision en attente |

**Limites connues, non testées** : aucune alerte réelle n'arrive à la centrale. Le canal chiffré n'est pas branché sur le flux TCP (issue MAC-8, #92) et l'iPhone n'a aucun code d'envoi réseau. Rien ne permet donc d'affirmer qu'un iPhone peut envoyer une alerte à la centrale.

## 10. Tests de cas limites QA-3 (centrale Mac) et QA-2 (iPhone), 09/12/2026

| ID | Résultat | Remarque |
|---|---|---|
| QA3-1 | OK (lancé par Claude) | `swift test` dans `CentraleMac/` : `CryptoCasLimitesTests` (PR #95, fusionnée) passe, avec des problèmes connus RT4-F1, RT4-F2, RT4-F3 et plafonds (`withKnownIssue`). Lancement de Clara non consigné |
| RT4-1 | OK (lancé par Claude) | `AttaquesReseauTests` (PR #99, fusionnée) : vrai client TCP sur la boucle locale contre le vrai serveur de la centrale. `swift test` dans `CentraleMac/` : 74 tests passent avec 5 problèmes connus (RT4-F1, F2, F3, plafonds, F4). Lancement de Clara non consigné. Faille F4 reproduite sur la boucle locale seulement (voir `RT-4-F4-accaparement-de-la-connexion.md`) |
| QA2-1 à QA2-18 | OK sur iPhone 7 (retour de Clara) | `CasLimitesQA2Tests` lancée via Xcode sur l'**iPhone 7 (iOS 15.8.7)** : « tous les tests passent ». Destination confirmée par Clara le 10/12/2026 (tous les tests sur iPhone ont été faits sur l'iPhone 7, pas sur simulateur) |
| QA2-19 à QA2-21 | À faire (remplacé, voir §13) | Doublons refusés, liste plafonnée à 100, nom validé à la suppression : tests `withKnownIssue`, ajoutés après le retour de Clara. **Depuis le 12/12, les trois corrections sont codées (PR #119) et l'enveloppe `withKnownIssue` est retirée** : le résultat attendu n'est plus « réussite avec problème connu » mais réussite simple (voir TRU3-1) |
| QA2-22 | OK sur iPhone 7 (retour de Clara) | Les 3 tests « Noms annoncés » (`nettoyerNom`, qui dépend de `CharacterSet.controlCharacters`) font partie des 18 premiers : ils passent sur l'iPhone 7 en iOS 15.8.7. Aucune faille T5 constatée. Non vérifié sur une autre version d'iOS |

**PR #97 (QA-2)** : fusionnée. Les trois corrections décidées par Clara (doublons, plafond de 100, validation du nom) sont codées dans la **PR #119** (ouverte le 12/12, en attente de relecture par Aida et par un autre membre) : voir §13.

**Non couvert** : `StockageListeDeConfianceSecure` (Keychain, Secure Enclave) n'a aucun test d'intégrité. Il toucherait la vraie liste de l'iPhone : procédure de sauvegarde et validation d'Aida et de Clara nécessaires avant de l'écrire.

## 11. Résultats des tests de TRU-6 (Clara, 08 et 09/12/2026, iPhone 7 en iOS 15.8.7, Xcode 16.2)

Branche `feat/TRU-6-hachage-purge`, commit `13995b9` (hacheur HMAC-SHA256, purge 72 h, premier lancement ; PR #86 d'Eva).
Ce code contenait déjà la migration PM-11 (fusion de la branche PM-11 par Eva) : aucune modification de code n'a été nécessaire pour Xcode 16.2 / iOS 15.

| ID | Résultat | Remarque |
|---|---|---|
| COM-1 | OK | « Build Succeeded » le 08/12 |
| COM-2 | OK | Navigateur de problèmes vide |
| COM-3 | OK | **115 tests passés** sur l'iPhone 7 (iOS 15.8.7), aucun échec ni test ignoré. Cohérent avec 96 (PM-11) + 17 (TRU-6) + 2 tests d'interface ; la décomposition est déduite, pas lue suite par suite |
| COM-5 | OK | Lancement 1 (création de la clé) et lancement 2 (relecture de la clé) : aucun plantage, balayage abouti dans les deux cas |
| COM-6 | Non testé | iPhone 11 Pro Max indisponible |
| COM-7, COM-8 | Fait par Claude, à confirmer | Recherche dans le code ajouté par TRU-6 : aucune API postérieure à iOS 15 (seulement des commentaires qui les citent), aucun `!`, `try!`, `fatalError`, `print` ni secret en dur. À confirmer par un relecteur humain |
| COM-9 | OK | Vignette du sélecteur d'applications entièrement blanche (double appui sur le bouton Home) |
| TRU-A | Non réalisable | Pas de `#Preview` sur les vues d'enrôlement, de liste et de réglages |
| TRU-B, TRU-C | OK | Inclus dans les 115 tests verts (suites TRU-3 et TRU-5 vues en vert dans le rapport) |
| TRU-D | Non réalisable | L'app n'affiche que l'écran de balayage : aucun accès aux écrans d'enrôlement et de liste |
| MIG-4 | Non réalisable | Voir TRU-A |

Tests propres à TRU-6 (suites vues en vert dans le rapport Xcode) :

| Suite | Tests | Résultat |
|---|---|---|
| Hachage des identifiants (TRU-6, I5) | 8, dont le vecteur public RFC 4231 (HMAC-SHA256 vérifié sur l'iPhone 7) | OK |
| Purge à 72 h (TRU-6, I5) | 6, dont 71 h 59 conservée, 72 h exactement supprimée, date dans le futur supprimée | OK |
| Premier lancement (TRU-6, I5) | 3, dont la nouvelle tentative après échec | OK |

**Limites de ces résultats :**
- `MagasinCleKeychain` (vrai Keychain) n'a **aucun test automatique** : seul un magasin en mémoire est testé. Sur l'appareil, on a seulement constaté l'absence de plantage.
- L'écran ne distingue pas « hacheur actif » de « échec silencieux » (`creerVerificateur` renvoie `nil`, tout appareil reste inconnu). Le bon fonctionnement du HMAC dans l'app sur l'appareil n'est donc **pas démontré**.
- La réinstallation propre (suppression de l'app puis premier lancement) n'a pas été faite.
- Au premier lancement de cette version, la liste de confiance et la clé HMAC déjà présentes sur l'iPhone sont supprimées (CHOIX_CRYPTO §3.8) : comportement voulu.
- Le défaut B1 (alertes massives en lieu fréquenté) reste ouvert : la liste de confiance est vide, donc tout appareil reste « inconnu ».

## 12. Centrale Mac : chaîne réseau de MAC-8 (PR A à D), 11/12/2026

Mac de Clara, macOS 14.8.9, Xcode 16.2. Les lancements de `swift test` indiqués « Claude » sont des vérifications automatiques, pas des tests manuels de Clara. Aucune adresse réseau réelle n'est consignée ici.

| ID | Résultat | Remarque |
|---|---|---|
| MAC8-1 | OK (lancé par Claude) | `swift test` dans `CentraleMac/` sur la branche de la PR D : 120 tests passent sur la branche de la PR D (fusionnée), 1 problème connu (RT4-F3). Sur la branche de la PR E (#111, depuis fusionnée) : 127 tests, 1 problème connu, y compris sous charge CPU (4 processus). À refaire par Clara |
| MAC8-2 | OK (lancé par Claude) | `ChaineReseauCompleteTests` : vrai client TCP sur le bouclage contre le vrai service, le vrai vue-modèle et les vrais services crypto. Appairage, code court identique, canal, alerte signée enregistrée, rejeu refusé et connexion coupée. `critique` refusé. Intrus falsifié coupé sans bloquer l'iPhone authentifié. Revue d'Aida : 20 blocs falsifiés en moins d'1 s ne font pas refuser le bloc valide de l'iPhone (fenêtre de débit globale retirée du vue-modèle) |
| MAC8-3 | OK (lancé par Claude) | Tests de mutation (7 règles cassées exprès) : toutes détectées après ajout d'un test pour le mode local. Lancés avant la correction de la revue d'Aida ; le nouveau test a été vérifié séparément (il échoue si on remet l'ancienne limite) |
| MAC8-4 | Partiel | Hotspot, résultat de Clara : sur iPhone 17 (Bouygues) et iPhone 14 (Orange), le Mac n'obtient pas d'adresse IPv4 utilisable (seulement l'adresse technique CLAT) ; la centrale passe en mode local et affiche l'adresse de bouclage, en orange. Réseau IPv6 seul : **hypothèse**, non vérifiée. iPhone 7 (iOS 15) : non testé. **Décision du 12/12 : Wi-Fi commun pour la démo** (voir §13, MAC8-11) |
| MAC8-6 | OK (lancé par Claude) | PR E (#111, depuis fusionnée) : `SimulateurIPhoneTests`, 7 tests. Fichier du QR en `0600`, supprimé quand le QR disparaît, rien écrit sans `--demo`, fichiers hostiles refusés ; chaîne complète du simulateur sur vrai TCP ; alerte `critique` refusée ; coupure pour inactivité puis reconnexion et reprise des alertes. Mutations : 4 sur 5 détectées (la vérification du type de réponse côté simulateur ne l'est pas) |
| MAC8-7 | OK (retour de Clara, 11/12) | Test manuel de la PR E (branche `feat/MAC-8-client-simulation-demo`, MacBook Air 2018). **OK** : appairage (code court affiché par le simulateur) ; canal chiffré ouvert après confirmation ; 23 alertes fictives envoyées à raison d'une toutes les 3 s, niveaux `info` et `alerte` en alternance (sortie du simulateur) ; **reconnexion** : après une pause de 15 s (Ctrl-Z puis `fg`), le simulateur affiche « Connexion perdue », « Reconnecté, nouveau canal ouvert », et les alertes reprennent ; fichier `antitracker-demo-qr.json` absent après l'appairage. **OK aussi** : le code court affiché par la centrale est identique à celui du simulateur (retour de Clara). **OK aussi** : le compteur « Tous (N) » de la fenêtre de la centrale augmente (retour de Clara, valeur exacte non consignée), donc la centrale reçoit bien les alertes. Deux premiers essais en échec, causes corrigées : QR affiché avant « Démarrer » (`connexionImpossible`), puis délai de 10 s dépassé pendant la comparaison des codes. Remarques : la numérotation saute une alerte à la reconnexion (le numéro compte les tentatives) ; l'alerte envoyée juste avant la détection de la coupure est probablement perdue (non vérifié) |
| MAC8-5 | À faire | `swift run CentraleMacApp`, puis fermeture : vérifier qu'aucun fichier d'historique ni de clé ne reste sur le disque (MAC-T5). Cmd+Q, plantage et `kill -9` restent non testés |
| QA2-19 à QA2-21 | À faire (remplacé, voir §13) | Voir TRU3-1 : les corrections sont codées dans la PR #119 |

> **Mise à jour du 13/12 : le paragraphe ci-dessous est en partie dépassé.** L'iPhone sait maintenant s'appairer, ouvrir le canal et envoyer des alertes (#122 à #126) ; une chaîne complète a fonctionné sur l'iPhone 7 le 13/12 (voir §14).

**Limites connues, non testées** (mises à jour le 12/12) : l'app iPhone a maintenant un client TCP, le contrôle d'adresse et un lecteur de QR (PR #115, fusionnée), mais **aucun code d'appairage, de canal ni d'envoi d'alerte** : l'iPhone n'envoie encore rien à la centrale, et le lecteur de QR n'est branché sur aucun écran. La connexion d'un vrai iPhone à la centrale n'a jamais été essayée. Le Wi-Fi commun est choisi pour la démo (décision du 12/12), avec une vidéo de secours ; si la chaîne complète n'a pas marché sur l'iPhone 7 le 14/12 en fin de journée, la démonstration utilisera le client simulé sur le Mac (PR E), à dire à l'oral. RT4-F3 (rejeu d'un échange de clés valide) reste ouvert.

## 13. Tests du 12/12/2026 : iPhone (transport, position, liste de confiance) et bibliothèque partagée

Aucun résultat de ce paragraphe n'a encore été constaté sur l'iPhone 7 : la colonne « Attendu (hypothèse) » dit ce qui devrait arriver, d'après les tests lancés sur un harnais macOS (pas sur l'iPhone) et la compilation pour iOS 15. À faire par Clara, qui consigne ensuite le résultat. Aucune position, adresse réseau ni identifiant réel dans les remarques.

| ID | PR | À faire | Attendu (hypothèse) | Résultat |
|---|---|---|---|---|
| MAC8-8 | #116 (bibliothèque partagée, `crypto`) | `swift run CentraleMacApp --demo` et `swift run SimulateurIPhone` depuis la branche `refactor/MAC-8-bibliotheque-partagee`, les 5 étapes du test manuel de la PR E (MAC8-7) | Comme avant la PR : appairage, code court identique, alertes reçues, reconnexion | **Commit 1 (`8dee7c6`) : OK (retour de Clara, 12/12).** Commit 2 (`5929c1f`, cadrage TCP déplacé) : à faire |
| MAC8-9 | #116 | `swift test` dans `CentraleMac/` | 129 tests passent, 1 problème connu (RT4-F3) | OK (lancé par Claude, sur les deux commits). À refaire par Clara |
| MAC8-10 | #115 (transport iPhone, fusionnée) | Compiler l'app et lancer `LiaisonCentraleTests` (22 tests) sur l'iPhone 7 | 22 tests passent (ils passent sur un harnais macOS ; Swift Testing sur iOS 15 : hypothèse déjà validée par les autres tests) | À faire |
| MAC8-11 | #115 | **Sur place, Wi-Fi de l'école** : Mac et iPhone sur le même Wi-Fi ; vérifier que le Mac et l'iPhone se voient (isolation des clients possible), l'adresse affichée sous le QR, et la fenêtre « réseau local » de l'iPhone 7 | Inconnu : à tester avant le 15/12. Si l'isolation des clients est active, la connexion échoue : vidéo de secours | À faire |
| MAC8-12 | #115 | Scan du QR par la caméra (fenêtre de permission, lecture) | **Non testable le 12/12** : `LecteurQRCodeVue` n'était branché sur aucun écran. Branché par #126 : voir LIA-4 (§14) | Voir §14 |
| IOS7-1 | #118 (position) | Compiler et lancer `PositionBalayageTests` (13 tests) sur l'iPhone 7 | 13 tests passent | À faire |
| IOS7-2 | #118 | Premier contrôle de sécurité après installation : fenêtres de permission Bluetooth et position, autoriser les deux | Le contrôle aboutit ; « Position relevée pour ce contrôle » s'affiche, sans coordonnées. Les deux fenêtres ne se gênent pas (à vérifier) | À faire |
| IOS7-3 | #118 | Refuser la position (Réglages > l'app > Position > Jamais), relancer un contrôle | Le contrôle aboutit quand même, sans le message de position | À faire |
| IOS7-4 | #118 | Pendant un contrôle, lire la console Xcode (I2) | Aucune coordonnée ni identifiant | À faire |
| IOS7-5 | #118 | Répondre à la fenêtre de permission en plus de 20 s | Le contrôle aboutit, sans position pour ce contrôle (délai de 20 s) | À faire |
| IOS7-6 | #118 | Après le contrôle, vérifier qu'aucune icône de localisation ne reste affichée | L'icône disparaît : pas de suivi continu | À faire |
| TRU3-1 | #119 (liste de confiance, `crypto`) | Lancer `CasLimitesQA2Tests`, `EnrolementTests` et les tests de la liste sur l'iPhone 7 (QA2-19 à QA2-21 inclus) | Tous passent, **sans** problème connu | À faire |
| TRU3-2 | #119 | Enrôler un appareil, puis le même une seconde fois | « Cet appareil est déjà dans votre liste » ; **aucune demande de biométrie** pour le refus ; la liste n'a qu'une entrée | À faire |
| TRU3-3 | #119 | Plafond de 100 | Non testable à la main (100 appareils) : couvert par `plafondDe100Appareils` et `centiemeAppareilAccepte` | Via TRU3-1 |
| MAC8-5 | | (inchangé) `swift run CentraleMacApp`, puis fermeture : aucun fichier d'historique ni de clé ne reste | | À faire |

> **Mise à jour du 13/12 :** MAC8-12 est devenu testable avec #126 (voir §14, LIA-4) ; MAC8-10 et IOS7-1 à IOS7-6 restent à faire, ainsi que MAC8-8 (commit 2). Les envois de position à la centrale restent hors périmètre.

**Limites connues** : les tests de ce paragraphe lancés par Claude l'ont été sur un harnais macOS ou par compilation pour iOS, jamais sur l'iPhone 7. Les tests de mutation montrent que les tests détectent la plupart des casses volontaires, pas toutes (la suppression de l'annulation de la lecture de position n'est détectée par aucun test). Le stockage chiffré de la position et son envoi à la centrale ne sont pas codés (IOS-7, étapes 2 et 3).

## 14. Liaison iPhone ↔ centrale : session (#125, fusionnée) et écrans (#126), 13/12/2026

**Point au 13/12.** #122 (iPhone sur la bibliothèque partagée), #123 (clé d'identité), #124 et #125 (session iPhone → centrale) sont fusionnées dans `dev`. #126 (écrans de liaison et envoi des alertes) est ouverte. La chaîne complète (appairage, canal, alerte enregistrée) **n'a jamais été essayée sur un vrai iPhone** : tout ce qui est indiqué « lancé par Claude » l'a été sur un harnais macOS, en TCP sur le bouclage du Mac, ou par compilation pour iOS. Les paragraphes « Limites connues » des §12 et §13 qui disent que l'iPhone n'envoie rien sont dépassés par ces PR. Date limite d'Aida : si la chaîne n'a pas marché sur l'iPhone 7 le 14/12 en fin de journée, la démonstration utilise le client simulé sur le Mac et la vidéo de secours.

Aucun résultat de la colonne « Attendu (hypothèse) » n'est constaté tant que Clara n'a pas rempli « Résultat ». Ne consigner ici ni adresse réseau, ni identifiant d'appareil, ni code d'appairage réel : écrire « adresse sous le QR : conforme / non conforme », par exemple.

**Préparation (une fois).** Brancher l'iPhone 7 (iOS 15.8.7) et l'installer depuis Xcode 16.2 (⌘R) sur `dev` après la fusion de #126, ou sur la branche `feat/MAC-8-ecrans-liaison-centrale` avant. L'iPhone et le Mac sont sur le **même Wi-Fi**. Sur le Mac : `cd CentraleMac && swift run CentraleMacApp` (**sans** `--demo`), cliquer « Démarrer », puis afficher le QR code d'appairage. Le QR expire au bout de 10 minutes.

| ID | PR | À faire | Attendu (hypothèse) | Résultat |
|---|---|---|---|---|
| LIA-1 | #123, #125, #126 | ⌘U sur l'iPhone 7 : `IdentiteIPhoneTests` (8 sur l'iPhone, dont `secureEnclaveDeBout`), `SessionCentraleTests` (16), `LiaisonCentraleVueModeleTests` (37), `LiaisonCentraleTests` (22) | Tous passent (ils passent sur un harnais macOS). Le test `secureEnclaveDeBout` s'exécute (il n'est pas ignoré) | OK (retour de Clara, 13/12, iPhone 7) : ⌘U passé sur la branche de #128 (qui contient #126), voir TRU4-1. Le décompte exact des tests n'est pas consigné |
| LIA-2 | #123 | Lire le résultat de `secureEnclaveDeBout` | La Secure Enclave crée une clé **sans biométrie** sur iOS 15.8.7 et la signature se vérifie. **Hypothèse non testée** ; s'il échoue, noter le message exact | OK (retour de Clara, 13/12, iPhone 7) : `secureEnclaveDeBout` passe, lancé sur `test/MAC-8` (même test que sur #126). Hypothèse confirmée pour cette clé : création et signature sans biométrie sur iOS 15.8.7 |
| LIA-3 | #126 | Mac : sous le QR, lire l'adresse affichée (sans la recopier ici) | Adresse du Wi-Fi (pas celle de bouclage, pas d'avertissement orange). Voir MAC8-4 et MAC8-11 | OK (retour de Clara, 13/12, iPhone 7) |
| LIA-4 | #126 | iPhone : « Centrale Mac : non connectée » > « Scanner le QR code de la centrale » ; accepter la caméra | Aperçu de la caméra, le QR est lu sans appui supplémentaire. **Hypothèse non testée** sur l'iPhone 7 | OK (retour de Clara, 13/12, iPhone 7) : scan de la caméra |
| LIA-5 | #126 | Accepter la fenêtre « Réseau local » d'iOS ; comparer le code court des deux écrans | La fenêtre apparaît au premier appairage (hypothèse : non vérifiée avec `NWConnection`) ; les deux codes sont identiques | OK (retour de Clara, 13/12, iPhone 7) : codes identiques. Le premier essai de connexion avait donné « Centrale injoignable » : permission « Réseau local » (voir ci-dessous) |
| LIA-6 | #126 | **Confirmer sur le Mac d'abord**, puis toucher « J'ai confirmé sur le Mac » | « Connectée » sur l'iPhone ; le Mac affiche le canal ouvert | OK (retour de Clara, 13/12, iPhone 7) |
| LIA-7 | #126 | Lancer un « Contrôle de sécurité » avec au moins un appareil inconnu à proximité | « Envoi des alertes à la centrale… » puis « N alerte(s) envoyée(s) » ; les alertes apparaissent sur le Mac (niveaux info / alerte), au plus 20 | OK (retour de Clara, 13/12, iPhone 7) : alertes reçues par la centrale (nombre et niveaux exacts non consignés) |
| LIA-8 | #126 | Contrôle sans appareil inconnu, puis avec seulement des appareils de la liste de confiance | Aucune alerte envoyée, pas de message d'erreur | Non testé le 14/12 (retour de Clara, 14/12, iPhone 7) : des appareils Bluetooth sont toujours présents autour de Clara. Reste une limite documentée |
| LIA-9 | #126 | Nouvel appairage : toucher « J'ai confirmé » **avant** de confirmer sur le Mac | Message d'erreur en français (centrale qui coupe), bouton « Recommencer » ; aucune alerte envoyée | OK (retour de Clara, 13/12, iPhone 7) |
| LIA-10 | #126 | Scanner un QR vieux de plus de 10 minutes | Refus, message qui parle de QR expiré ou de connexion coupée ; rien envoyé | **Partiel** (retour de Clara, 14/12, iPhone 7) : le QR de plus de 10 minutes est bien refusé et rien n'est envoyé, mais le message affiché est « Centrale injoignable » au lieu d'un message sur l'expiration. **Cause non établie** : un QR expiré devrait faire couper la connexion par la centrale (message « connexion coupée »), pas la rendre injoignable. **Hypothèse « Mac en veille » réfutée** (Clara, 14/12 : le Mac ne s'était pas mis en veille). **Retest de Clara le 14/12 : même message « Centrale injoignable ».** Décision de Clara : laissé en l'état. Message trompeur, effet de sécurité correct (QR refusé, rien envoyé). Hypothèses restantes, non testées : adresse ou port du Mac changé, centrale redémarrée entre la génération du QR et le scan  |
| LIA-11 | #126 | Pendant un envoi, couper le Wi-Fi du Mac, ou arrêter la centrale | « Connexion perdue » et bouton « Se reconnecter » ; une fois la centrale relancée et réappairée, l'envoi reprend. Le résultat du contrôle reste affiché | OK (retour de Clara, 13/12, iPhone 7) : « Connexion perdue » puis reconnexion correcte |
| LIA-12 | #126 | Lire la console Xcode pendant tout le parcours (I2, I5) | Aucune adresse, clé, code, identifiant ni position | **Partiel** (retour de Clara, 13/12, iPhone 7) : aucun `print` ni journal de l'app dans le code (vérifié par recherche dans les sources). Mais la console Xcode contient des lignes **d'iOS** (`[connection] … tcp, attribution: developer`) qui écrivent l'adresse et le port de la centrale, et des erreurs `tcp_input … flags=[R.]` (connexion refusée par le Mac, pendant les essais d'échec). Aucune clé, code ni identifiant d'appareil vu dans les lignes collées. **Hypothèse** : ces lignes n'existent que lors d'un lancement depuis Xcode (Debug). L'adresse n'est pas consignée ici |
| LIA-13 | #123, #126 | Fermer l'app (glisser vers le haut) puis la relancer | « Non connectée » : rien n'est gardé, l'appairage est à refaire (décision d'Aida) ; refaire un appairage fonctionne | À faire |
| LIA-14 | #126 | Mac : `cd Contrat && swift test` | 3 tests passent (vue-modèle et session de l'iPhone contre la vraie centrale, en TCP sur le bouclage) | OK (lancé par Claude, 13/12, puis par Clara sur son Mac : 3 tests passent) |
| LIA-15 | #126 | **Sur place, Wi-Fi de l'école** : refaire LIA-3 à LIA-7 | Inconnu : isolation des clients possible. Si la connexion échoue : vidéo de secours (voir MAC8-11) | OK (retour de Clara, 14/12, iPhone 7, Wi-Fi de l'école) : appairage et envoi sur ce réseau |

**Premier essai du 13/12 :** « Centrale injoignable » alors que les deux appareils étaient sur le même Wi-Fi (pare-feu du Mac désactivé et centrale à l'écoute sur toutes les interfaces, vérifiés). **Cause confirmée par Clara : la permission « Réseau local » de l'iPhone.** Explication probable (hypothèse, non testée) : le client de #115 abandonne la connexion dès l'état `.waiting`, que iOS utilise pendant la fenêtre de permission, donc le premier essai échoue tant que la permission n'est pas accordée. À prévoir pour la démo : accorder la permission **avant** la démonstration, sur l'iPhone qui sera utilisé. Un correctif (patience sur `.waiting`) est proposé à l'équipe, pas codé.

**Limites connues.** La mise en page des écrans n'a pas été vérifiée par un test (le bouton, la caméra et les messages ont été vus par Clara le 13/12, sans remarque consignée). **Constat du 13/12 : la liste de confiance n'est accessible depuis aucun écran de l'app** (`EnrolementVue` et `ListeConfianceVue` ne sont utilisées nulle part dans l'app, vérifié par recherche dans les sources) : on ne peut donc pas enrôler un appareil à la main, ce qui empêche aussi LIA-8 avec la liste de confiance ; les corrections de #119 ne sont couvertes que par les tests automatiques. Le plafond de 20 alertes par contrôle est une proposition de Claude, pas une décision de l'équipe. Un contrôle sans appareil inconnu n'envoie rien. L'envoi de la position à la centrale est hors périmètre (décidé). RT4-F3 reste ouvert. Deux mutations sur 13 ne sont pas détectées (gardes redondantes, voir #126).

## 15. Liste de confiance branchée sur les écrans (branche `feat/TRU-1-ecrans-liste-de-confiance`), 13/12/2026

Aucun résultat de ce paragraphe n'est constaté : les attendus sont des hypothèses, d'après des tests sur un harnais macOS (authentification simulée) et la compilation pour iOS 15. À faire par Clara sur l'iPhone 7, avec la branche de cette PR (qui contient #126). L'iPhone doit avoir un code de verrouillage ; Touch ID est utilisé s'il est réglé.

| ID | À faire | Attendu (hypothèse) | Résultat |
|---|---|---|---|
| TRU4-1 | ⌘U sur l'iPhone 7 : `ServicesListeDeConfianceTests` (11) et les tests de la liaison | Tous passent | OK (retour de Clara, 13/12, iPhone 7) : ⌘U sur la branche de #128 (qui contient #126) |
| TRU4-2 | Lancer un contrôle avec un appareil à toi à proximité (un objet à toi qui émet en Bluetooth) ; sur sa ligne, toucher « C'est le mien » | L'écran « Nouvel appareil » s'ouvre, l'avertissement « N'ajoutez que vos propres appareils » est affiché | OK (retour de Clara, 13/12, iPhone 7) |
| TRU4-3 | Saisir un nom valide (ex. « Sac bleu »), toucher « Ajouter à ma liste » | L'invite Touch ID ou code apparaît ; après authentification : « Appareil ajouté ». **L'écran peut se figer pendant l'invite** (à noter si c'est gênant) | **Premier essai en échec, puis OK** (retour de Clara, 13/12, iPhone 7) : sans code de verrouillage ni Touch ID, « Une erreur est survenue : l'appareil n'a pas été ajouté » (la clé de la liste, `.userPresence`, ne peut pas être créée sans code : cause probable, confirmée par le fait que l'ajout marche une fois Touch ID activé). Corrigé dans le message (commit `1a8f322`). Une fois Touch ID activé : l'appareil est ajouté. Gel de l'écran pendant l'invite : non signalé |
| TRU4-4 | Refuser ou annuler l'invite d'authentification | « Authentification refusée : l'appareil n'a pas été ajouté » ; la liste reste inchangée | OK (retour de Clara, 13/12 soir, iPhone 7) : consigné d'après « TRU4 ok » du message, que j'interprète comme TRU4-4 (à confirmer par Clara) |
| TRU4-5 | Relancer un contrôle avec le même appareil | Il est « Confiance », sans alerte et sans envoi à la centrale. **Hypothèse H1** : l'identifiant iOS peut avoir changé, auquel cas il reste inconnu (noter ce qui arrive) | OK (retour de Clara, 13/12, iPhone 7) : l'appareil enregistré est reconnu comme de confiance (moment exact, aussitôt ou au contrôle suivant, non précisé) |
| TRU4-6 | Réenrôler le même appareil | « Cet appareil est déjà dans votre liste », **sans** invite d'authentification | Sans objet à la main (retour de Clara, 13/12, iPhone 7) : aucun bouton « C'est le mien » sur un appareil déjà ajouté, donc le message « déjà dans votre liste » ne peut pas s'afficher depuis l'écran ; couvert par les tests automatiques |
| TRU4-7 | Noms invalides : vide, avec accent (« Téléphone »), plus de 15 caractères | Message d'erreur, rien d'ajouté, pas d'invite | OK (retour de Clara, 13/12 soir, iPhone 7) : nom vide refusé, accents refusés. Nom de plus de 15 caractères : non précisé |
| TRU4-8 | « Mes appareils de confiance » | L'appareil ajouté et l'historique (« Ajout : Sac bleu (biométrie ou code, date) ») s'affichent | OK (retour de Clara, 13/12, iPhone 7) : la liste contient bien les appareils ajoutés ; l'historique montre l'ajout |
| TRU4-9 | Glisser sur l'appareil, « Retirer », s'authentifier | L'appareil disparaît, l'historique montre « Retrait » ; au contrôle suivant il est de nouveau inconnu | OK (retour de Clara, 13/12 soir, iPhone 7) |
| TRU4-10 | Fermer l'app puis la relancer | La liste est conservée (elle est chiffrée sur l'iPhone) ; l'appairage avec la centrale, lui, est à refaire | OK (retour de Clara, 13/12 soir, iPhone 7) : liste conservée après relance |
| TRU4-11 | Lire la console Xcode pendant le parcours | Aucun nom, identifiant, hachage ni code | OK (retour de Clara, 13/12 soir, iPhone 7) : console relue par l'assistant : aucun nom, identifiant d'appareil, hachage, code ni clé. Restent les lignes écrites par iOS (adresse et port de la centrale, lancement Debug depuis Xcode : même constat que LIA-12) ; un avertissement de contraintes d'affichage UIKit sur la barre de navigation (cause non analysée, sans effet signalé) ; l'arrêt « signal 9 » vient de l'arrêt de l'app depuis Xcode |

**Prérequis constaté le 13/12 : l'iPhone doit avoir un code de verrouillage** (Touch ID facultatif). Sans code, l'ajout échoue en sécurité ; le message a été rendu explicite (commit `1a8f322`) mais n'a pas été revu sur l'iPhone. **À prévoir aussi pour l'iPhone de la démo.**

**Limites connues.** Le mode d'authentification écrit dans l'historique était la méthode **disponible** (biométrie si l'iPhone en fait, sinon code), pas celle réellement utilisée (iOS ne la donne pas). **Depuis #129, c'est « authentifié (biométrie ou code) »** (décision d'Aida, 13/12), voir ROB-8. Après un enrôlement, l'écran du contrôle en cours n'est pas réévalué : l'appareil passe en « Confiance » au contrôle suivant. Le plafond de 100 appareils n'est pas testable à la main (couvert par les tests automatiques).

## 16. Robustesse de la liaison (PR #129, branche `feat/MAC-8-robustesse-liaison`), 13/12/2026

Aucun résultat de ce paragraphe n'est constaté : les attendus sont des hypothèses, d'après des tests sur un harnais macOS, `cd Contrat && swift test` (vraie centrale) et la compilation pour iOS 15. À faire par Clara sur l'iPhone 7, avec la branche de #129 (qui contient #126 et #128). La coupure de la centrale à 10 s sans trame n'a pas été vue sur iPhone.

| ID | À faire | Attendu (hypothèse) | Résultat |
|---|---|---|---|
| ROB-1 | ⌘U sur l'iPhone 7 ; sur le Mac : `cd Contrat && swift test` | Tous les tests passent ; 5 tests dans `Contrat/` | OK (retour de Clara, 14/12, iPhone 7) |
| ROB-2 | Appairage : scanner le QR, comparer le code, toucher « J'ai confirmé sur le Mac » **avant** de confirmer sur le Mac | Message orange (« … Confirmez sur le Mac, puis touchez « Réessayer » ») sous le **même** code court ; le bouton devient « Réessayer » ; pas de nouveau QR demandé | OK (retour de Clara, 14/12, iPhone 7) |
| ROB-3 | Après ROB-2, confirmer sur le Mac puis toucher « Réessayer » | Liaison « Centrale Mac connectée », le message orange disparaît | OK (retour de Clara, 14/12, iPhone 7) |
| ROB-4 | Après ROB-2, toucher « Les codes sont différents » | Retour à « Non connectée » ; un nouvel appairage repart avec un nouveau QR (le message orange ne reste pas affiché) | OK sur l'iPhone (retour de Clara, 14/12, iPhone 7). **Constat** : sur le Mac, le code court reste affiché (la centrale n'est pas prévenue que l'iPhone a refusé ; il faut aussi toucher « Refuser » sur le Mac, ou régénérer le QR) |
| ROB-5 | Liaison connectée. Lancer un contrôle **avec** un appareil inconnu, **attendre plus de 15 s**, puis relancer un contrôle avec un appareil inconnu | Les alertes du deuxième contrôle arrivent sur le Mac (compteur de la centrale reparti de 1, car nouveau canal) ; pas d'alerte perdue sans erreur | OK (retour de Clara, 14/12, iPhone 7, branche de #132) : résultat conforme à l'attendu |
| ROB-6 | Même scénario, mais **arrêter la centrale** pendant l'attente avant de relancer le contrôle | « Centrale Mac : connexion perdue » avec un message. Si la centrale est **redémarrée**, l'appairage (en mémoire du Mac) est perdu : refaire l'appairage avec un nouveau QR | **Partiel** (retour de Clara, 14/12, iPhone 7) : centrale arrêtée **pendant un contrôle** : message « connexion perdue » OK. Une tentative d'appairage avec la centrale arrêtée échoue : attendu, l'appairage est en mémoire du Mac et se perd à l'arrêt, il faut refaire l'appairage. La reconnexion après redémarrage de la centrale n'est donc **pas** possible par conception (corrigé dans l'attendu) |
| ROB-7 | Deux contrôles rapprochés (moins de 8 s) | Alertes reçues, sans réouverture de canal visible (comportement identique à LIA-5) | OK (retour de Clara, 14/12, iPhone 7) |
| ROB-8 | « Mes appareils de confiance » après un **nouvel** ajout avec cette version | La ligne d'historique indique « authentifié (biométrie ou code) » ; les anciennes lignes (« biométrie ») restent lisibles | OK (retour de Clara, 14/12, iPhone 7) |
| ROB-9 | Console Xcode pendant ROB-2 à ROB-6 | Aucune clé, code court, identifiant ni nom (hors lignes d'iOS sur l'adresse de la centrale, constatées en LIA-12) | OK (retour de Clara, 14/12, iPhone 7) : console relue par l'assistant : aucune clé, code court, identifiant d'appareil ni nom écrit par notre code. Lignes d'iOS sur l'adresse et le port de la centrale (lancement Debug depuis Xcode, comme LIA-12), et « Connection reset by peer » quand la centrale est arrêtée. Adresse non recopiée ici |
| ROB-10 | (PR #132) Mac : cliquer « Générer QR d'appairage » **avant** « Démarrer », puis « Démarrer » | Le QR affiché est remplacé par un QR valide (nouveau nonce) ; l'iPhone le scanne sans « centrale injoignable » | OK (retour de Clara, 14/12, iPhone 7, branche de #132) |
| ROB-11 | iPhone connecté ; sur le Mac, « Arrêter » (ou arrêter la centrale) **moins de 8 s après** l'appairage ou le dernier envoi, **sans lancer de contrôle** | En une ou deux secondes l'iPhone affiche « Centrale Mac : connexion perdue » avec un message. **Si on attend plus de 9 s avant d'arrêter la centrale**, l'écran reste « connecté » (fermeture par inactivité considérée comme normale) et signale la perte au prochain contrôle | OK (retour de Clara, 14/12, iPhone 7, branche de #132) : les deux variantes (arrêt rapide, arrêt après plus de 15 s) donnent le résultat attendu |

**Bugs constatés le 14/12** : (1) un QR généré **avant** le démarrage de la centrale reste affiché alors qu'il est inutilisable (port par défaut) ; (2) sur l'iPhone, une connexion fermée par la centrale (arrêt, révocation) n'était signalée qu'au prochain envoi. Corrigés dans la PR #132 (le premier correctif de la surveillance prenait la fermeture par inactivité de la centrale pour une panne : reproduit et corrigé le 14/12 avant tout test, voir le 2e commit de la PR) (branche `fix/MAC-8-etats-obsoletes`) (à tester : voir ROB-10 et ROB-11). Non corrigé : « Révoquer et régénérer QR » ne ferme pas la connexion réseau de la centrale (voir plus bas).

**Limites connues.** ROB-5 dépend de la coupure à 10 s décrite dans `ServiceReceptionAlertes` : elle est couverte par des tests de la centrale, pas observée depuis l'iPhone. La réouverture du canal est testée avec une horloge simulée, pas avec 8 s réelles. Le message orange de ROB-2 apparaît pour toute erreur de **transport** à la confirmation (centrale coupée, injoignable, délai), pas seulement pour une confirmation trop tôt.

## 17. TRU-4 : masquage de l'aperçu multitâche et fermeture de l'écran d'ajout (PR de correction, 14/12/2026)

Constat de Clara (iPhone 7, iOS 15.8.7, 14/12) avant correction : le masquage ne couvrait que l'écran racine, **pas les feuilles** (faille I3 : liste de confiance et écrans d'enrôlement et de liaison lisibles dans le sélecteur d'apps). Correction : chaque feuille se masque elle-même (`masquerApercuMultitache()` sur le contenu de `.sheet`). Deuxième constat : l'écran « Nouvel appareil » ne se fermait pas après l'ajout ; il se ferme maintenant seul au bout de 1,2 s (le bouton « Fermer » reste). Les attendus après correction sont des hypothèses : build iOS réussi, rien n'a été vu sur l'iPhone.

| ID | À faire | Attendu (hypothèse) | Résultat |
|---|---|---|---|
| TRU4-T1 | ⌘U sur l'iPhone 7, iPhone déverrouillé : `ProtectionDonneesTests` (4 tests) | Tous passent | OK (retour de Clara, 14/12) |
| TRU4-T2 | Écran principal avec des résultats, Accueil, double appui sur Accueil | Vignette blanche | OK (retour de Clara, 14/12, avant correction) |
| TRU4-T3 | « Mes appareils de confiance » ouvert, Accueil, double appui | Vignette blanche | **Échec** avec la 1re correction (`ScenePhase` sur la feuille), **OK** avec la fenêtre blanche `FenetreMasquage` (retour de Clara, 14/12, iPhone 7) |
| TRU4-T4 | « Nouvel appareil » ouvert, puis « Centrale Mac » ouvert, Accueil, double appui | Vignette blanche | **Échec** avec la 1re correction, **OK** avec la fenêtre blanche (retour de Clara, 14/12, iPhone 7) |
| TRU4-T5 | Appui long sur un nom ou un identifiant affiché | Pas de menu « Copier » | OK (retour de Clara, 14/12) |
| TRU4-12 | Ajouter un appareil (nom valide, Touch ID) | « Appareil ajouté. » s'affiche, puis l'écran se ferme tout seul au bout d'environ 1 s ; « Fermer » fonctionne aussi | OK (retour de Clara, 14/12) |
| TRU4-13 | Refus de l'authentification, nom invalide, doublon | L'écran **reste** ouvert avec le message d'erreur (il ne se ferme que sur « Appareil ajouté ») | OK (retour de Clara, 14/12). Défaut vu : le clavier restait ouvert et cachait le message ; corrigé (clavier fermé à l'appui sur « Ajouter »), **à revérifier** |
| TRU4-14 | Mêmes tests sur un iPhone avec **Face ID** | Identiques à l'iPhone 7 (Touch ID) | OK (retour de Clara, 14/12) : « tout fonctionne ». Appareil : **iPhone 11 Pro Max, iOS 17** (version exacte non consignée : 17.4.1 d'après CLAUDE.md, non confirmé). Le détail des étapes refaites n'est pas précisé |

**Deuxième tentative (14/12, après l'échec de la première correction).** Clara a constaté que T3 et T4 échouaient **encore** avec le masquage par `ScenePhase` posé sur chaque feuille : l'hypothèse « `ScenePhase` est mis à jour dans une feuille sur iOS 15 » était fausse ou insuffisante. Nouvelle correction : `FenetreMasquage`, une fenêtre UIKit blanche posée au niveau `alert + 1` au `willResignActive` et retirée au `didBecomeActive`, donc au-dessus de toutes les feuilles. Build iOS réussi ; **hypothèse non testée** : la fenêtre est posée avant la capture de l'aperçu. Le masquage par `ScenePhase` de la racine est conservé (T2 OK).

**Limites.** Le masquage par fenêtre dépend de l'ordre des événements iOS (hypothèse). Le masquage de la première tentative dépend de la phase de la scène (`ScenePhase`) vue depuis la feuille : hypothèse à confirmer par T3 et T4 après correction. Un écran système (invite Touch ID) n'est pas masqué par l'app. La fermeture automatique n'a pas de test automatique (comportement d'écran, vérifié seulement à la compilation).

## 18. Chaîne complète sur un second iPhone (iPhone 11 Pro Max), retour de Clara du 14/12/2026

Le 14/12/2026, Clara indique que la chaîne complète a aussi été testée sur l'**iPhone 11 Pro Max (iOS 17, version exacte non consignée ; 17.4.1 d'après `CLAUDE.md`, non confirmé)**, qui appartient à un autre membre du groupe, « donc tout fonctionne ». Le détail n'est pas consigné ; il est marqué comme tel ci-dessous plutôt que reconstitué.

| ID | À faire | Attendu | Résultat |
|---|---|---|---|
| LIA-11PM-1 | Appairage, code court, canal, envoi d'une alerte vers la centrale, depuis l'iPhone 11 Pro Max | Comme sur l'iPhone 7 (LIA-1 à LIA-9) | OK (retour de Clara, 14/12). **Non consigné** : réseau utilisé, étapes exactes, version précise d'iOS, nombre d'alertes |
| TRU4-14 | Face ID et tests de TRU-4 sur le même iPhone | Identiques à l'iPhone 7 | OK (voir §17) |
| 11PM-OBS | Observation : le Mac n'apparaît pas dans la liste des appareils détectés par cet iPhone alors qu'il apparaît depuis l'iPhone 7 | Non attendu précis | **Constat de Clara, non expliqué**. Hypothèses non testées : annonces Bluetooth irrégulières du Mac, comportement d'iOS 17 pour les appareils Apple. L'iPhone 11 voit d'autres appareils. Pas un défaut établi du code (le balayage ne filtre rien) |

**Limite.** Un test réussi sur un second iPhone ne prouve pas que la chaîne marche sur tout iPhone iOS 15 à 17 : seuls ces deux modèles ont servi.

