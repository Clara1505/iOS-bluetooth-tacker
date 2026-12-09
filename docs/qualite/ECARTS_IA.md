# Écarts aux règles d'usage de l'IA (CLAUDE.md) décidés le 09/12/2026

> **Statut : rédigé par Claude Code sur décision de Clara (cheffe de projet), le 09/12/2026. Document vivant, mis à jour au fil de l'eau.**
> Le `CLAUDE.md` reste **inchangé** dans le dépôt et ne doit jamais être modifié par une IA.
> Ce document trace les écarts volontaires, pour que la relecture et la soutenance puissent les expliquer.

## 1. Pourquoi

La soutenance et la démo ont lieu le **15/12/2026** et il n'y a **aucun temps de développement** ce jour-là.
Au 09/12, il reste à relire et corriger la pile de PR de la centrale Mac, à compléter les tests, à rédiger les
rapports de la red team et à finir les fonctions iPhone. Le temps manque : Clara accélère, **sans renoncer à la rigueur de sécurité**.

Jusqu'ici, le `CLAUDE.md` §9 interdisait à l'IA de compiler, committer, pousser ou toucher aux issues. Depuis le passage
sur le Mac de Clara (PM-11), l'IA peut compiler et tester **sur ce Mac, sous le contrôle de Clara**. Clara lève donc
volontairement certains interdits pour le reste du projet.

**Règle de priorité :** en cas de contradiction entre le `CLAUDE.md` et ce document, ce document gagne, **et seulement pour les points listés ci-dessous**.
Tout le reste du `CLAUDE.md` reste en vigueur.

## 2. Écarts décidés (ce que l'IA a le droit de faire)

| N° | Règle du CLAUDE.md concernée | Écart autorisé | Condition |
|---|---|---|---|
| E1 | §9 : « Claude ne peut pas compiler » ; §5 : seule Clara compile | Claude Code compile (`xcodebuild`, `swift build`) et lance les tests (simulateur, `swift test`) sur le Mac de Clara | Un résultat obtenu sur simulateur ou sur le Mac n'est **pas** un test sur iPhone : le Bluetooth réel, la biométrie, les permissions et l'installation restent validés par Clara (voir E8) |
| E2 | §9 : « Ne jamais committer » | Claude Code crée des branches locales et committe en local, par petits commits cohérents | Conventions de commit du §8 respectées ; les commits ont pour auteur le compte git local de Clara et portent la mention `Co-Authored-By` de Claude |
| E3 | §9 : « Ne jamais pousser » | Claude Code pousse une branche | **Après validation explicite de Clara à chaque push** (« Je pousse ? » puis « oui »). Une validation vaut pour un seul push. Jamais sur `dev` ni `main` |
| E4 | §9 : workflow GitHub exécuté par les membres | Claude Code ouvre ou met à jour une PR (en brouillon si le travail n'est pas terminé) | **Après validation explicite de Clara** du titre et de la description (« J'ouvre la PR ? »). Les cases « Relue par un membre différent de l'auteur » et « Relue par Aida » restent décochées jusqu'à ce que ce soit vrai |
| E5 | §9 : Claude ne touche pas aux issues | Claude Code crée, modifie, commente et ferme des issues | Après validation de Clara pour chaque action, sauf ce qui est couvert par le tableau du ménage initial qu'elle a validé. Fermeture seulement si le code, les tests et les critères d'acceptation le prouvent |
| E6 | §9 : Claude n'écrit pas la documentation à la place de l'équipe | Claude Code rédige la documentation (`docs/...`), y compris les rapports de la red team | Clara relit et valide chaque faille avant publication ; rien n'est présenté comme acquis sans exécution |
| E7 | §4 : Claude propose les entrées de journal à coller | Claude Code tient **le journal de Clara** (`docs/journal/clara.md`) : texte exact de ses prompts, ajouté avant chaque commit | Jamais de secret ni de donnée réelle. Les journaux des autres membres ne sont pas touchés. Le journal définitif `JOURNAL_PROMPTS.md` n'est généré que sur demande explicite de Clara |
| E8 | §5 : tests sur iPhone | Claude Code prépare la liste des tests à faire sur l'iPhone (ID de la fiche `TESTS_PAR_PR.md`, étapes, résultat attendu présenté comme hypothèse) | **Clara fait les tests iPhone et donne le résultat.** Aucun test iPhone n'est compté réussi sans son retour. Aucun identifiant Bluetooth réel n'est partagé |

## 3. Ce qui reste interdit à l'IA

- Fusionner une PR (Clara clique sur Merge, en « merge commit », dans `dev`).
- Fermer une PR, avec ou sans fusion.
- Pousser directement sur `dev` ou sur `main`.
- Modifier le `CLAUDE.md`.
- Déclarer prêt à fusionner du code crypto sans la relecture d'Aida (formule : « en attente de relecture d'Aida »).
- Ajouter une dépendance tierce sans prévenir Clara (frameworks Apple uniquement).
- Mettre dans le dépôt, un commit, un journal ou un prompt : secret, clé, certificat, profil de signature, données Bluetooth réelles.
- Faire un `push --force` sans l'annoncer à Clara et obtenir son accord (puis `--force-with-lease` seulement).
- Passer à l'étape suivante sans le go de Clara.

## 4. Garde-fous maintenus

1. **Le go de Clara avant chaque étape.** L'IA travaille sur une seule PR ou tâche à la fois. Quand elle est prête, elle s'arrête et résume : ce qui a été fait, ce qui a été testé, ce que Clara doit tester à la main, ce qu'Aida doit relire. Clara teste, fait relire, fusionne elle-même, puis donne le go.
2. **Relecture d'Aida pour tout le code crypto** (MAC-3 à MAC-7, TRU-2, QA-3) : l'IA prépare une note de relecture (fichiers et fonctions concernés, menace STRIDE, primitives CryptoKit, tests faits et non faits, doutes) et ajoute l'étiquette `crypto`. Elle n'a aucun pouvoir de validation.
3. **Un relecteur humain différent de l'auteur** pour chaque fusion (§8). Une PR produite par l'IA n'a pas d'« auteur humain » : la relecture humaine reste obligatoire et la fusion est faite par Clara.
4. **Règle de vérification (§5)** : ni compilation, ni test unitaire ne prouvent qu'un comportement Bluetooth ou Find My fonctionne. Toute affirmation non testée sur iPhone est une **hypothèse**.
5. **Chaque membre doit pouvoir expliquer le code à l'oral.** Après du code non trivial, l'IA l'explique assez clairement pour qu'il se défende.
6. **Traçabilité** : chaque PR produite par l'IA mentionne en fin de description : « Produite par Claude Code sur décision de Clara le 09/12, voir `docs/qualite/ECARTS_IA.md` ».
7. **Journal à jour avant chaque commit** (E7).

## 5. Risques de ces écarts, et mesures

| Risque | Mesure |
|---|---|
| Code que personne de l'équipe ne sait expliquer | Explication après chaque code non trivial ; PR petites ; relecture humaine obligatoire |
| Faux sentiment de sécurité (« ça compile et les tests passent ») | Tests d'attaque de la red team ; relecture d'Aida ; validation iPhone par Clara |
| Un test écrit par l'IA qui valide un code écrit par l'IA | Les tests de sécurité sont écrits ou validés par Aida (§7) ; tentative systématique de casser la fonction (entrées malformées, rejeu, valeurs extrêmes) |
| Push ou PR non voulus | Validation de Clara à chaque push et à chaque ouverture de PR ; jamais sur `dev` ni `main` |
| Modification de branches appartenant à d'autres membres | Corrections par commits clairs sur la branche concernée, indiqués comme venant de l'IA ; aucune réécriture d'historique sans l'accord de Clara, qui prévient l'auteur |

## 6. Journal des écarts (mises à jour)

| Date | Mise à jour |
|---|---|
| 09/12/2026 | Création du document. Écarts E1 à E8 décidés par Clara. |
