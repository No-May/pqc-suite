# Contribuer

Ce document dit comment une modification entre dans `main`, et ce qui la fait
refuser. Il est court parce que la plupart des regles sont appliquees par des
scripts plutot que par une relecture.

## Avant la premiere modification

```bash
scripts/setup-hooks.sh
```

Cette commande positionne `core.hooksPath` et signale les outils manquants.
Sans elle, aucun controle local n'est actif : `core.hooksPath` n'est pas
transporte par `git clone`, donc un depot fraichement clone n'a aucun hook.

Prerequis de compilation dans [`docs/BUILD.md`](docs/BUILD.md).

## Le cycle

Branche, pull request, squash. Y compris en solo : le push direct sur `main` est
refuse par la ruleset du depot et par le hook `pre-push`.

```bash
git checkout -b feature/ce-que-ca-fait
# ... modifications ...
cargo fmt --all
cargo test --workspace
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features
scripts/security-scan.sh
```

Trois checks sont requis pour fusionner : `ci-complete`,
`security-audit-complete`, `secret-scan-complete`. Ce sont des jobs de synthese
qui dependent de tous les autres jobs de leur workflow ; ajouter un job etend la
garde sans toucher aux reglages du depot.

## Messages de commit

Conventional Commits, valide par le hook `commit-msg`. Les types et les portees
sont une liste fermee :

```
feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert
core|scan|migrate|compliance|rules|ci|hooks|deps|governance|security
```

La limite de longueur porte sur la description, pas sur le sujet entier : le
hook exige une premiere lettre en minuscule apres `type(scope): `, puis 71
caracteres au plus, soit 72 pour la description. Le prefixe ne compte pas.
`deps` est une portee, pas un type : une mise a jour de dependance s'ecrit
`chore(deps): ...`.

## Ce qui fait refuser une modification

**Une affirmation non verifiee.** C'est la regle qui structure ce projet : une
affirmation non verifiee devient fausse tot ou tard sans que personne le
remarque. Une reference a une norme se lit dans le document primaire et cite son
edition datee. Un seuil, une taille de cle, un identifiant d'OID se verifient,
ils ne se recopient pas de memoire.

**Une garde qui ne peut pas echouer.** Un controle qui passe quand il n'a rien
verifie ne protege rien. Tout controle « rien a faire » doit echouer :
`scripts/security-scan.sh` echoue si un outil manque, le job de synthese echoue
si la liste des resultats amont est vide, `scripts/gitleaks-selftest.sh` echoue
si la configuration ne voit plus un secret pose devant elle.

**Un primitif invente.** Un detecteur ne rapporte que ce que le fichier nomme.
`createHash(config.digest)` ne produit rien, et c'est le comportement correct :
rapporter une valeur que le fichier ne contient pas serait une invention. La
sous-detection est la defaillance choisie.

**Une regle sans source.** Toute ligne de `pqc-rules` cite un document date. Un
test le verifie (`every_reference_names_a_dated_edition`).

**Du code non teste.** Une affirmation testable est testee. Les tests portent
des noms de phrase parce qu'ils documentent une propriete, pas une fonction.

## Ajouter un langage

Un fichier dans `pqc-scan/src/lang/`, une entree dans `lang::ALL`, une fixture
dans `pqc-scan/tests/fixtures/`. Le moteur ne bouge pas.

Les noms de noeuds et de champs de la grammaire se lisent sur un vrai arbre
syntaxique, pas dans la documentation de la grammaire. Chaque table d'API porte
en commentaire ce qui a ete observe.

Deux tests sont obligatoires : le langage detecte ce qu'il doit detecter, et il
ne detecte rien dans un fichier qui lui ressemble sans en etre
(`no_crypto.<ext>`). Les cinq langages ont les deux ; le second est celui qui se
perd, parce qu'un test d'absence reste vert quand le detecteur est casse au
point de ne plus rien voir. C'est pour cela qu'un test positif l'accompagne
toujours.

## Redaction

Code et commentaires en anglais, documentation en francais. Pas d'emoji, pas de
cadratin (le projet n'utilise que le tiret court), pas de vocabulaire
promotionnel. Un commentaire explique **pourquoi**, jamais **quoi** : le quoi
est dans la ligne d'en dessous.

## Signaler une vulnerabilite

Voir [`docs/SECURITY.md`](docs/SECURITY.md). Ne pas ouvrir d'issue publique pour
une vulnerabilite.
