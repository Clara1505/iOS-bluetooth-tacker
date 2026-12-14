# iOS-bluetooth-tacker

## Tests sans iPhone : dossier `Contrat/`

Paquet Swift de test qui compile les fichiers de l'app iPhone par des **liens symboliques** (aucune copie) et les fait
tourner contre la **vraie centrale** (`CentraleMacCore`) sur le bouclage du Mac. Lancement : `cd Contrat && swift test`.
Il ne remplace pas un test sur l'iPhone (pas de Secure Enclave, pas de vrai réseau).
