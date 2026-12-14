# Liste de contrôle : veille et jour de la démo (15/12/2026)

> À cocher à la main. Tout est lié aux issues PM-8 (réinstaller l'app), PM-9 (tout poussé), PM-10 (vidéo et tag). Rien n'est supposé : une case non cochée est un doute.

## La veille (14/12)
- [ ] **Branche à démontrer fusionnée dans `dev`** ; PR relue par un autre membre ; #129 relue par Aida (étiquette `crypto`) et fusionnée, ou décision écrite de ne pas la prendre.
- [ ] `dev` à jour sur le Mac de Clara : `git checkout dev && git pull`.
- [ ] Journal de chaque membre à jour (`docs/journal/<prénom>.md`).
- [ ] **Réinstaller l'app sur l'iPhone 7** depuis Xcode (⌘R, destination iPhone 7). Elle expire après 7 jours : dernière installation connue à relever dans Xcode.
- [ ] Au premier lancement, **accorder** : Bluetooth, Caméra, Localisation (une fois), **Réseau local** (c'est lui qui a causé « Centrale injoignable » le 13/12).
- [ ] iPhone : **code de verrouillage activé**, Touch ID réglé, niveau de batterie suffisant, chargeur.
- [ ] Faire le parcours complet **une fois, de bout en bout, sur le réseau qui servira à la démo** : appairage, confirmation, un contrôle, une alerte reçue, enrôlement d'un appareil, relance, reconnaissance.
- [ ] **Enrôler l'appareil qui servira à la démo** et vérifier qu'il est reconnu (H1).
- [ ] **Mac : empêcher la mise en veille** pendant la démo (Réglages > Écran verrouillé / Batterie, ou dans un terminal : `caffeinate -d`, à laisser ouvert), et le laisser branché. Précaution générale (la veille du Mac n'est **pas** la cause du message « Centrale injoignable » vu le 14/12 pour un QR de plus de 10 minutes : le Mac ne s'était pas mis en veille, cause non établie, LIA-10).
- [ ] Wi-Fi de la démo choisi : box ou routeur personnel, **pas** le partage de connexion d'un iPhone ; noter son nom, son mot de passe n'est pas dans le dépôt.
- [ ] Plan B répété : `swift run CentraleMacApp --demo` puis `swift run SimulateurIPhone` (depuis le dossier `CentraleMac`).
- [ ] **Vidéo de secours (PM-10)** : enregistrer l'écran de l'iPhone et celui du Mac pendant un parcours réussi ; la copier hors du dépôt (aucun identifiant réel, aucune adresse visible).
- [ ] **Tag Git de la version démontrée** (action humaine) : `git tag -a demo-15-12 -m "Version démontrée le 15/12/2026"` puis `git push origin demo-15-12`.
- [ ] Vérifier que le dépôt ne contient ni secret, ni clé, ni profil de signature, ni `xcuserdata`, ni donnée de balayage réel (voir `docs/qualite/CONTROLE_COHERENCE.md`).

## Le matin du 15/12
- [ ] iPhone et Mac chargés, mêmes Wi-Fi, Bluetooth actif, **centrale lancée**, QR **non expiré** (le régénérer juste avant de passer).
- [ ] App lancée **depuis l'écran d'accueil** de l'iPhone (pas depuis Xcode).
- [ ] Xcode fermé sur la machine qui projette ; notifications du Mac désactivées ; aucun terminal avec une adresse visible.
- [ ] Vidéo de secours accessible hors ligne ; clé de secours ou second écran prévu.
- [ ] Répartition des rôles relue ; chacun sait expliquer l'ensemble du code (`docs/demo/QUESTIONS_ORAL.md`).
- [ ] Un « non » préparé : ce qu'on ne sait pas, on le dit (hypothèses H1, H2, RT4-F3).

## Fin de séance (PM-9, chaque fois)
- [ ] Tout est poussé ; rien ne reste uniquement sur le Mac de Clara.
- [ ] Données de démo et appairage supprimés sur la centrale (elle est sans état persistant).
- [ ] Déconnexion des comptes sur les Macs prêtés (E3).
