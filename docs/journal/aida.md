# Journal des prompts – Aida

Chaque entrée contient la date et l'heure, l'auteur et le prompt envoyé à l'IA
(sans secret ni donnée réelle). Les entrées sont ajoutées après chaque session,
avant le commit correspondant.

Format d'une entrée :

- **Date et heure** : AAAA-MM-JJ HH:MM
- **Auteur** : Aida
- **Prompt** : texte envoyé

---

- **Date et heure** : 2026-11-23 14:32
- **Auteur** : Aïda
- **Prompt** : "Je suis Aïda, architecte sécurité. Pour la tâche SEC-1 du backlog joint, propose un plan de modèle de menaces STRIDE pour notre app, en respectant le CLAUDE.md joint et en suivant mon brouillon. Pour chaque menace : identifiant, composant visé, contre-mesure, tâche du backlog associée. Signale les menaces sans tâche P1 et les points qui sont des hypothèses non testées."

---

- **Date et heure** : 2026-11-23 16:46
- **Auteur** : Aïda
- **Prompt** : "rédige docs/securite/CHOIX_CRYPTO.md à partir des décisions que j'ai prises le (Face ID avec repli sur le code, HMAC-SHA256, purge 72 h, anti-rejeu par compteur, protocole maison CryptoKit, Mac prete). Pour chaque choix : la décision, la justification, les options écartées et les menaces STRIDE couvertes. Ajoute les pratiques crypto interdites et les tests à prevoir. Marque comme hypothèse tout ce qui n'est pas testé, et signale les incohérences."

---

- **Date et heure** : 2026-11-24 9:12
- **Auteur** : Aïda
- **Prompt** : "liste mes issues pour le jalon 2"

---

- **Date et heure** : 2026-11-24 9:23
- **Auteur** : Aïda
- **Prompt** : "Donne ta recommandation argumentée pour le choix de comment les clés seront conservées"

---

- **Date et heure** : 2026-11-24 9:26
- **Auteur** : Aïda
- **Prompt** : "Je conserve l'option B"

---

- **Date et heure** : 2026-11-24 10:21
- **Auteur** : Aïda
- **Prompt** : "explique le fonctionnement du Multipeer Connectivity et les recommandations d'Apple"

---

- **Date et heure** : 2026-11-24 10:21
- **Auteur** : Aïda
- **Prompt** : "propose des failles qu'on pourrait tester"

---

- **Date et heure** : 2026-12-09
- **Auteur** : Aïda
- **Prompt** : "relis le repo ios bluetooth tracker et la pr de Eva et Clara TRU 6 valide si les points CRYPTO sont repsectes"

---

- **Date et heure** : 2026-12-09
- **Auteur** : Aïda
- **Prompts** : "Pour #95 et #96 (échange de clés du canal) : vérifie que l'ECDH P-256 est éphémère et signé par les clés d'identité, que HKDF-SHA256 dérive une clé par sens avec un info distinct, et qu'un message invalide ne détruit pas la session en cours. Cherche aussi ce qui se passe si un échange VALIDE est rejoué."

---

- **Date et heure** : 2026-12-10
- **Auteur** : Aïda
- **Prompts** : "avec ce qui est sur dev proprose une correction du Protocole.md en changeant les [A implementer]"

---

- **Date et heure** : 2026-12-11
- **Auteur** : Aïda
- **Prompts** : "review les dernieres pr de Clara

---

- **Date et heure** : 2026-12-13 
- **Auteur** : Aïda
- **Prompts** : "pour la 125 je peux la merge?" ; "[fichier de Clara avec 17 décisions joint, omis] "clara a dit ca, verifie que ces decisions sont refletees dans les docs securite"

---

- **Date et heure** : 2026-12-14 10:40
- **Auteur** : Aïda
- **Prompt** : "je suis architecte dans ce projet est ce quil y a des choses qui sont pas encore faites?"

---

- **Date et heure** : 2026-12-14 10:42
- **Auteur** : Aïda
- **Prompt** : "attends ducoup je dois mettre a jour les documents"

---

- **Date et heure** : 2026-12-14 11:39
- **Auteur** : Aïda
- **Prompt** : "il faut review les trucs de clara Relectures et fusions dans l'ordre : #129, #132, #130, #131. je vais les fusionner a la main"