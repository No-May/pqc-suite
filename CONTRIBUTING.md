# Contribuer

Ce document dit comment une modification entre dans `main`, et ce qui la fait
refuser. Il est court parce que la plupart des règles sont appliquées par des
scripts plutôt que par une relecture.

## Avant la première modification

```bash
git clone https://github.com/No-May/pqc-suite.git
cd pqc-suite
scripts/setup-hooks.sh
```

Le clone passe par HTTPS : l'URL SSH `git@github.com:` exige une clé SSH
configurée sur le compte GitHub, ce qu'un contributeur externe n'a pas
forcément.

`scripts/setup-hooks.sh` positionne `core.hooksPath` et signale les outils
manquants.
Sans ce script, aucun contrôle local n'est actif : `core.hooksPath` n'est pas
transporté par `git clone`, donc un dépôt fraîchement cloné n'a aucun hook.

Prérequis de compilation dans [`docs/BUILD.md`](docs/BUILD.md).

## Le cycle

Branche, pull request, squash. Y compris en solo : le push direct sur `main` est
refusé par la ruleset du dépôt et par le hook `pre-push`.

```bash
git checkout -b feature/ce-que-ca-fait
# ... modifications ...
cargo fmt --all
cargo test --workspace
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features
scripts/security-scan.sh
```

Trois checks sont requis pour fusionner : `ci-complete`,
`security-audit-complete`, `secret-scan-complete`. Ce sont des jobs de synthèse
qui dépendent de tous les autres jobs de leur workflow ; ajouter un job étend la
garde sans toucher aux réglages du dépôt.

## Messages de commit

Conventional Commits, validé par le hook `commit-msg`. Les types et les portées
sont une liste fermée :

```
feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert
core|scan|migrate|compliance|rules|ci|hooks|deps|governance|security
```

La limite de longueur porte sur la description, pas sur le sujet entier : le
hook exige une première lettre en minuscule après `type(scope): `, puis 71
caractères au plus, soit 72 pour la description. Le préfixe ne compte pas.
`deps` est une portée, pas un type : une mise à jour de dépendance s'écrit
`chore(deps): ...`.

## Ce qui fait refuser une modification

**Une affirmation non vérifiée.** C'est la règle qui structure ce projet : une
affirmation non vérifiée devient fausse tôt ou tard sans que personne le
remarque. Une référence à une norme se lit dans le document primaire et cite son
édition datée. Un seuil, une taille de clé, un identifiant d'OID se vérifient,
ils ne se recopient pas de mémoire.

**Une garde qui ne peut pas échouer.** Un contrôle qui passe quand il n'a rien
vérifié ne protège rien. Tout contrôle « rien à faire » doit échouer :
`scripts/security-scan.sh` échoue si un outil manque, le job de synthèse échoue
si la liste des résultats amont est vide, `scripts/gitleaks-selftest.sh` échoue
si la configuration ne voit plus un secret posé devant elle.

**Un primitif inventé.** Un détecteur ne rapporte que ce que le fichier nomme.
`createHash(config.digest)` ne produit rien, et c'est le comportement correct :
rapporter une valeur que le fichier ne contient pas serait une invention. La
sous-détection est la défaillance choisie.

**Une règle sans source.** Toute ligne de `pqc-rules` cite un document daté. Un
test le vérifie (`every_reference_names_a_dated_edition`).

**Du code non testé.** Une affirmation testable est testée. Les tests portent
des noms de phrase parce qu'ils documentent une propriété, pas une fonction.

## Ajouter un langage

Un fichier dans `pqc-scan/src/lang/`, une entrée dans `lang::ALL`, une fixture
dans `pqc-scan/tests/fixtures/`. Le moteur ne bouge pas.

Les noms de nœuds et de champs de la grammaire se lisent sur un vrai arbre
syntaxique, pas dans la documentation de la grammaire. Chaque table d'API porte
en commentaire ce qui a été observé.

Deux tests sont obligatoires : le langage détecte ce qu'il doit détecter, et il
ne détecte rien dans un fichier qui lui ressemble sans en être
(`no_crypto.<ext>`). Les six langages ont les deux ; le second est celui qui se
perd, parce qu'un test d'absence reste vert quand le détecteur est cassé au
point de ne plus rien voir. C'est pour cela qu'un test positif l'accompagne
toujours.

## Rédaction

Code et commentaires en anglais, documentation en français. Pas d'emoji, pas de
cadratin (le projet n'utilise que le tiret court), pas de vocabulaire
promotionnel. Un commentaire explique **pourquoi**, jamais **quoi** : le quoi
est dans la ligne d'en dessous.

## Signaler une vulnérabilité

Voir [`docs/SECURITY.md`](docs/SECURITY.md). Ne pas ouvrir d'issue publique pour
une vulnérabilité.
