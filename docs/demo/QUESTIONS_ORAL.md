# Questions probables pour l'oral individuel (PM-7)

> **Statut : proposition de Claude, à relire par chacun.** Chaque membre doit pouvoir expliquer **tout** le code, quel que soit son rôle. Les réponses sont courtes, tirées du code et des documents du dépôt ; vérifiez-les dans les fichiers cités avant de les réciter. Une réponse qui commence par « Hypothèse » n'est pas un fait.

## A. Le produit et l'architecture
**1. Que fait l'app, en une phrase ?** Un bouton « Contrôle de sécurité » lance un balayage Bluetooth de 30 s, liste les appareils, signale les inconnus à trois niveaux (info, alerte, critique) ; l'iPhone est le capteur, le Mac la centrale. (`CLAUDE.md` §1)

**2. Pourquoi pas de scan en arrière-plan ni de GPS continu ?** iOS limite le scan en arrière-plan, et le suivi continu de la position serait lui-même une atteinte à la vie privée. Le balayage est à la demande, la position n'est relevée qu'au moment d'un balayage (et n'est pas envoyée à la centrale). (§5, §10)

**3. Pourquoi iOS 15 ?** L'iPhone 7 de Clara est en iOS 15.8.7 et les Macs prêtés ne signent pas l'app (PM-11). On évite donc toute API plus récente (`@Observable`, `NavigationStack`…). (`CLAUDE.md` §7)

**4. Architecture du code ?** MVVM : vues SwiftUI, vue-modèles `ObservableObject`, services derrière des `protocol` (faux dans les tests). Le code crypto est isolé dans `Partage/AntiTraceurPartage`. (`CLAUDE.md` §7)

**5. Pourquoi une bibliothèque partagée ?** L'iPhone et la centrale doivent appliquer **les mêmes** règles de signature, de chiffrement et de format ; un seul code évite qu'ils divergent. (`Partage/`)

## B. L'alerte
**6. Comment est calculé un niveau ?** `alerte` : appareil inconnu **proche** (signal ≥ -60 dBm) et **resté là** (au moins 20 s sur les 30 s). Sinon `info`. `critique` n'existe que côté Mac. Seuils : hypothèse, à régler avec un vrai traceur. (`Services/ReglesAlerte.swift`, `docs/architecture/niveaux-alerte.md`)

**7. Pourquoi un contrôle impossible n'est jamais « aucun traceur » ?** Menace D4 : afficher « tout va bien » quand le Bluetooth est coupé donnerait une fausse sécurité. (`niveaux-alerte.md` §2)

**8. Que fait-on d'un appareil de confiance ?** Il n'a pas de niveau, donc pas d'alerte et rien n'est envoyé à la centrale. (`ServicesListeDeConfiance`, tests)

## C. La liste de confiance
**9. Comment est protégée la liste ?** Chiffrée en AES-GCM, clé dans le Keychain « ThisDeviceOnly », contenu signé par une clé de la Secure Enclave protégée par `.userPresence` (biométrie, avec repli sur le code), avec un numéro de version contre le retour en arrière. (`CHOIX_CRYPTO.md` §3.6, `StockageListeDeConfiance.swift`)

**10. Pourquoi l'historique dit « authentifié (biométrie ou code) » ?** iOS ne dit pas laquelle des deux méthodes a servi ; écrire « biométrie » alors que c'était le code serait faux (décision d'Aida, 13/12). Les anciennes valeurs restent lisibles.

**11. Quel est le risque résiduel d'« C'est le mien » ?** On ne peut pas prouver qu'un appareil nous appartient : un traceur glissé par un tiers peut être enrôlé par erreur. Protections : authentification, avertissement affiché, historique. (RR10 / E1, RR6)

**12. Pourquoi l'ajout échoue sans code de verrouillage ?** La clé `.userPresence` ne peut pas être créée sans code : on **échoue en sécurité** plutôt que de stocker la liste sans protection. Constaté sur l'iPhone 7 le 13/12.

## D. Le canal iPhone ↔ Mac
**13. Comment les deux se font-ils confiance ?** Le Mac affiche un QR qui contient l'adresse, le port, l'**empreinte SHA-256 de sa clé** et un nonce (valable 600 s). L'iPhone vérifie l'empreinte (homme du milieu), signe une preuve avec sa clé d'identité ; un **code court de 6 chiffres** est calculé des deux côtés et comparé par l'utilisateur. (`PROTOCOLE.md` §4, §6)

**14. Pourquoi comparer un code court ?** Pour contrer un attaquant qui aurait substitué sa clé (S4) : l'humain compare ce que la machine ne peut pas vérifier seule. Hypothèse H4 : l'utilisateur le compare vraiment.

**15. Comment est protégé le canal ?** Clés ECDH P-256 **éphémères** à chaque session, signées par les clés d'identité, puis HKDF-SHA256 (sel fixe, `info` par sens) qui donne deux clés AES-256 ; les messages sont chiffrés en AES-GCM avec un nonce généré par CryptoKit. (`PROTOCOLE.md` §7, `CHOIX_CRYPTO.md` §3.2)

**16. Pourquoi un protocole « maison » et pas TLS ?** Décision du 23/11 : primitives CryptoKit uniquement, pas de cryptographie inventée, mais un enchaînement conçu par l'équipe (RR7). Compromis : moins éprouvé qu'un standard ; compensé par la documentation étape par étape et les tests QA-3. À dire franchement.

**17. Comment est empêché le rejeu ?** Compteur **strictement croissant** par session (mécanisme principal, il repart à 1 à chaque session), nonce de 16 octets, horodatage avec tolérance de 60 s. Les clés étant éphémères, un message d'une ancienne session ne se déchiffre plus. (`CHOIX_CRYPTO.md` §3.3)

**18. Quelle faille connaissez-vous et n'avez-vous pas corrigée ?** **RT4-F3** : rejeu d'un échange de clés valide. Décision d'Aida (13/12) : documentée, testée par `withKnownIssue`, corrigée après la démo (confirmation de clé). L'autre limite : H1.

**19. Que se passe-t-il si la centrale coupe la connexion ?** Elle coupe une connexion qui reste 10 s sans trame authentifiée. Depuis #129, l'iPhone rouvre le canal avant l'envoi s'il date de plus de 8 s ; sinon une alerte pouvait être perdue sans erreur. (`SessionCentrale.rafraichirCanalSiInactif`)

**20. Que peut envoyer l'iPhone ?** Un niveau (`info` ou `alerte`), un identifiant **haché**, un UUID de contrôle. **Jamais** : `critique` (refusé des deux côtés), position, nom, identifiant brut. Plafond de 20 alertes par contrôle, une alerte toutes les 0,2 s (la centrale limite à 10 trames/s). (`ConversionAlertes.swift`)

## E. Données et vie privée
**21. Comment sont hachés les identifiants ?** HMAC-SHA256 avec une clé secrète du Keychain « ThisDeviceOnly ». Précision d'Aida (13/12) : la clé est **stable** (`CHOIX_CRYPTO.md` §3.4) ; `CLAUDE.md` dit à tort « renouvelée à chaque purge » (à corriger). La centrale purge tout en fin de séance, elle ne relie donc pas deux séances.

**22. Que garde la centrale ?** Rien de persistant : appairage refait à chaque séance, historique et clés en mémoire, supprimés en fin de séance (ARCH-7, MAC-7).

**23. Que protège TRU-4 ?** Fichiers en protection « Complete », aperçu multitâche masqué (vignette blanche, constaté), presse-papiers limité. (`ProtectionDonnees.swift`)

## F. Tests et qualité
**24. Comment savez-vous que ça marche ?** Tests unitaires (Swift Testing), tests de cas limites et d'attaques sur la centrale, tests de **contrat** (`Contrat/` : le code iPhone contre la vraie centrale), et tests manuels sur l'iPhone 7 consignés dans `docs/qualite/TESTS_PAR_PR.md`. Un test qui passe ne prouve pas que c'est sûr : on a aussi cherché à casser (entrées malformées, rejeu, mutations).

**25. Qu'est-ce qui n'est pas testé ?** Un traceur réel (AirTag, IOS-9, H1 et H2), la coupure à 10 s observée depuis l'iPhone. **Mise à jour du 14/12** : Face ID et la chaîne complète ont été testés sur l'iPhone 11 Pro Max (iOS 17, version exacte non consignée), et la chaîne a fonctionné sur le Wi-Fi de l'école avec l'iPhone 7 ; le détail du test sur l'iPhone 11 (réseau, étapes) n'est pas consigné. Toute affirmation non testée est une hypothèse (`CLAUDE.md` §5).

**26. Pourquoi une partie du code n'a pas été compilée par son auteur ?** Les Macs prêtés ne signent pas l'app (PM-11) : seule Clara compile et teste, avec la fiche de tests.

## G. L'IA et l'équipe
**27. Comment avez-vous utilisé l'IA ?** Génération de code, tests, documentation, modèle de menaces ; tout relu et validé par un humain, journal des prompts tenu, jamais de secret dans un prompt. « L'IA propose, l'équipe décide » ; les écarts sont dans `docs/qualite/ECARTS_IA.md`.

**28. Un exemple d'écart relevé en relecture ?** Voir `ECARTS_IA.md`. Exemple du 13/12 : `CLAUDE.md` disait que la clé HMAC est « renouvelée à chaque purge » alors que le code et `CHOIX_CRYPTO.md` §3.4 la gardent stable ; Aida l'a relevé en relisant, et l'a corrigé le 14/12 (#137). Leçon : relire la documentation **contre le code**, pas seulement le code.

**29. Qui relit le code crypto ?** Aida, avant toute fusion (étiquette `crypto`). Un relecteur différent de l'auteur valide chaque PR, et une IA ne fusionne jamais.

## Pièges à éviter à l'oral
Ne pas dire « sûr » ou « fonctionne » sans dire sur quoi on l'a testé ; ne pas citer d'adresse, d'identifiant ou de clé ; dire « je ne sais pas, c'est une hypothèse » plutôt que d'inventer.
