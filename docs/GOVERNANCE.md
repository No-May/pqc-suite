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
- `Require a pull request before merging` : pas de push direct sur `main`.

Les rulesets sont disponibles sur un compte Free ; les branch protection rules
classiques ne le sont pas. La derniere regle ne peut etre activee qu'une fois la
branche `main` initialisee, sans quoi le premier push est refuse.

Deux regles restent desactivees, et il faut le savoir : `Require signed commits`
(aucune cle GPG configuree) et surtout `Require status checks to pass`. Une pull
request dont la CI est rouge peut donc etre fusionnee. Avec zero approbation
requise, rien n'empeche aujourd'hui de fusionner du code casse autrement que la
discipline.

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
