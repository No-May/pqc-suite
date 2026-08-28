# Gouvernance du depot

## Visibilite

`No-May/pqc-suite` est **prive**. Le passage en public est conditionne a l'etape
17 du plan d'implementation : audit de securite interne complet, verification
zero secret sur tout l'historique, verification zero appel reseau. Aucun autre
declencheur.

Wiki, Projects et Discussions sont desactives : moins de surfaces ou un secret
peut etre colle par inadvertance, et moins de contenu a auditer avant publication.

## Acces

| Role | Titulaire | Droits |
|---|---|---|
| Owner | No-May | complet, gestion des secrets Actions |
| Maintainer | aucun | - |
| Contributor | aucun | fork + PR uniquement |

Aucun outside collaborator. 2FA obligatoire sur le compte proprietaire.

`CODEOWNERS` n'est pas applique automatiquement sur un compte Free en repo prive.
Le fichier est present a titre documentaire et deviendra actif au passage en
public.

## Branches

- `main` : etat livrable. Jamais de push direct.
- `develop` : integration.
- `feature/<sujet>`, `fix/<sujet>` : travail en cours.

### Protection

La ruleset GitHub `protect-main` cible la branche par defaut et applique :

- `Restrict deletions` : suppression de `main` interdite ;
- `Block force pushes` : reecriture d'historique interdite ;
- `Require linear history` : pas de commit de merge ;
- `Require a pull request before merging` : pas de push direct sur `main` ;
- `Require status checks to pass` : trois checks exiges, voir ci-dessous.

Les rulesets sont disponibles sur un compte Free ; les branch protection rules
classiques ne le sont pas. La regle de pull request ne peut etre activee qu'une
fois la branche `main` initialisee, sans quoi le premier push est refuse.

`Require signed commits` reste desactivee : aucune cle GPG n'est configuree.

### Checks requis

Trois noms, un par workflow :

```
ci-complete
security-audit-complete
secret-scan-complete
```

Ce sont des jobs de synthese. Chacun depend de tous les autres jobs de son
workflow et echoue si l'un d'eux n'a pas reussi. La ruleset ne connait donc
qu'un nom par workflow, et ajouter un job - ou une branche a une matrice - etend
la garde sans qu'aucun reglage du depot n'ait a etre touche.

Ce detour n'est pas de l'elegance. Un check requis se designe par son nom, et un
job de matrice publie `test (ubuntu-latest)` et ses jumeaux, jamais `test`.
Exiger `test` a bloque une pull request pour toujours, puisque ce nom n'est
jamais publie ; le retirer a rendu la suite de tests non exigee sans que rien ne
le signale. Les deux erreurs sont la meme : **une garde qui ne peut jamais
passer est aussi cassee qu'une garde qui passe toujours.**

Chaque job de synthese porte `if: always()`. Sans lui, un job amont en echec le
rend `skipped`, et un check requis skippe bloque la pull request aussi surement
qu'un check absent : la garde deviendrait un blocage permanent au lieu d'un
verdict. Et sa premiere verification est que la liste des resultats amont n'est
pas vide, pour la meme raison que le job `no-network` echoue quand il n'a rien
trace.

Ajouter un workflow suppose donc d'y ajouter un job de synthese et de le
declarer dans la ruleset. C'est la seule etape manuelle qui reste.

En complement, les hooks locaux refusent le commit et le push sur `main` sans
attendre l'aller-retour reseau.

### Fusion

Squash and merge exclusivement. Les merge commits et le rebase merge sont
desactives dans les reglages du depot. La branche source est supprimee
automatiquement apres fusion.

Meme en solo : branche, PR, fusion. La discipline est le seul substitut aux
reviews obligatoires, indisponibles en Free.

## Messages de commit

Conventional Commits 1.0.0, valide par `.git-hooks/commit-msg`.

```
feat(scan): add RSA-2048 detection in Python sources
fix(core): correct ML-KEM key size validation per FIPS 203
docs(governance): add secret management policy
```

Types : `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`,
`ci`, `chore`, `revert`.
Scopes : `core`, `scan`, `migrate`, `compliance`, `rules`, `ci`, `hooks`,
`deps`, `governance`, `security`.

## Dependances

Toute crate ajoutee est justifiee dans `docs/DEPENDENCIES.md` dans le meme
commit. `deny.toml` fait foi pour les licences autorisees et les crates
interdites. Dependabot ouvre des PR groupees le lundi ; elles passent par la CI
comme n'importe quelle autre.

## GitHub Actions

2000 minutes par mois sur le compte Free. Les workflows sont dimensionnes en
consequence :

- `ci.yml` : lint puis tests, matrice trois OS, cache cargo. La matrice ne
  demarre qu'apres le lint pour ne pas bruler trois runners sur une erreur de
  formatage.
- `security-audit.yml` : audit dependances et semgrep, sur PR et hebdomadaire.
- `secret-scan.yml` : gitleaks et trufflehog sur l'historique complet.

Aucun secret en dur dans les fichiers `.yml`. Si un secret devient necessaire, il
passe par Settings > Secrets and variables > Actions.

## Limites connues du compte gratuit

| Fonction | Statut | Contournement |
|---|---|---|
| Branch protection rules | indisponible | rulesets (disponibles) + hooks locaux |
| Required reviews | indisponible | discipline PR, pas d'automatisation possible |
| CODEOWNERS applique | indisponible | fichier documentaire |
| Secret scanning / push protection | indisponible | gitleaks (obligatoire), trufflehog (verifie seulement) |
| CodeQL | indisponible | semgrep, clippy, cargo audit |
| Runners self-hosted | non utilise | runners GitHub |
