# Contrôle de cohérence du dépôt avant le tag de démo (13/12/2026)

> Contrôle **en lecture seule** fait par Claude sur `origin/dev` (après #126, #127, #128), avec `grep`. Ce n'est pas un audit : il ne remplace ni la relecture d'Aida (SEC-4) ni l'audit croisé (SEC-8). Une absence de résultat veut dire « non trouvé par ce motif », pas « absent ».

| Contrôle | Motif cherché | Résultat |
|---|---|---|
| Journalisation | `print(`, `NSLog`, `os_log`, `Logger(`, `debugPrint`, `dump(` hors tests | **Une seule occurrence** : `CentraleMac/Simulateur/main.swift` (`dire`), outil de démo sur le Mac, commenté « jamais de clé, ni de contenu d'alerte ». Rien dans l'app iPhone ni dans la bibliothèque partagée |
| Déballage forcé | `try!`, `fatalError`, `as!`, `preconditionFailure`, `!` après un identifiant, hors tests | **Aucun** dans le code (seules des occurrences de commentaires qui disent qu'il n'y en a pas) |
| API postérieures à iOS 15 (cible iPhone) | `@Observable`, `import Observation`, `@Bindable`, `NavigationStack`, `NavigationSplitView`, `Task.sleep(for:`, `ContinuousClock`, `Duration`, `autocorrectionDisabled`, `Regex`, `URL(filePath:`, `appending(path:`, `Grid`, `Gauge`, Charts, `ShareLink`, `presentationDetents`, `scrollContentBackground`, `ContentUnavailableView`, `sensoryFeedback`, `onChange` à deux paramètres | **Aucune utilisation** ; seulement des commentaires qui expliquent pourquoi on ne les utilise pas. Cible de déploiement : `IPHONEOS_DEPLOYMENT_TARGET = 15` |
| Secrets en dur | `api_key`, `password`, `secret`, `token` suivis d'une chaîne | **Aucun** |
| Fichiers à ne pas commiter | `.p12`, `.pem`, `.mobileprovision`, `xcuserdata`, `DerivedData`, `.env`, `.DS_Store` suivis par Git | **Aucun** |
| Adresses réseau | `192.168.x.x`, `10.x.x.x` dans le Swift et le Markdown | Seulement dans des **tests**, avec des valeurs fictives (`192.168.0.1`, `10.0.0.2`, `192.168.1.20`) |
| Dépendances tierces | `.package(` dans les `Package.swift`, `XCRemoteSwiftPackageReference` dans le projet Xcode | **Aucune dépendance distante** : seulement des paquets locaux (`../Partage`, `../CentraleMac`) ; aucune référence de paquet distant dans le projet Xcode |
| Permissions | clés `NS…UsageDescription` du projet | Bluetooth, Caméra, Localisation en cours d'utilisation, Réseau local et Face ID, avec un texte qui dit à quoi ça sert ; pas de permission « toujours » |

## Points à vérifier par un humain (non établis par ce contrôle)
1. **Texte de la permission Face ID** : « Face ID protège la modification de la liste de confiance. » L'iPhone 7 utilise Touch ID ; la clé existe pour Face ID seulement. À reformuler si l'équipe veut « biométrie ».
2. **`Info.plist` généré par Xcode** : les permissions sont dans `project.pbxproj` ; vérifier que les textes sont ceux de la dernière version.
3. **Localisation** : l'app la demande ; la position n'est pas envoyée à la centrale (décision d'Aida, 13/12). Vérifier que le texte de permission n'en dit pas plus que le comportement.
4. **Données réelles** : ce contrôle ne regarde pas le contenu des fichiers de données ni des captures. Avant le tag, relire à la main `docs/journal/*.md` et la fiche pour s'assurer qu'aucune adresse réelle, identifiant d'appareil ou clé n'y figure.
5. **`CLAUDE.md` §6** disait « clé renouvelée à chaque purge », ce qu'Aida dit faux (clé stable, `CHOIX_CRYPTO.md` §3.4). **Corrigé le 14/12 par Aida (#137).**
6. **`JOURNAL_PROMPTS.md`** : le regroupement des journaux (PM-6) n'est pas fait ; le fichier existe peut-être en non suivi sur le Mac de Clara, à ne pas commiter par erreur avant d'être relu.

## Ce que ce contrôle ne couvre pas
La correction du code crypto (relue par Aida), le comportement réel sur l'iPhone (voir la fiche), le contenu des fichiers.
