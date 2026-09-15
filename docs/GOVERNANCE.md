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
interdites. Dependabot suit deux cadences : `cargo` chaque lundi, avec les mises
a jour patch groupees en une seule PR pour ne pas saturer les minutes
d'Actions ; `github-actions` une fois par mois, parce que les SHA epingles ne
bougent qu'au rythme des versions d'actions. Les deux passent par la CI comme
n'importe quelle autre PR.

## GitHub Actions

2000 minutes par mois sur le compte Free. Les workflows sont dimensionnes en
consequence :

- `ci.yml` : `lint` puis trois jobs paralleles, tous conditionnes a lui pour ne
  pas bruler des runners sur une erreur de formatage. `test` rejoue la suite sur
  une matrice Linux / Windows / macOS, en `--offline` pour que l'echec dise que
  le projet ne se construit pas en air-gap. `msrv` compile avec la version Rust
  exactement annoncee dans le README, sans quoi ce chiffre devient faux en
  silence - c'est ce qui s'est produit avec 1.76. `no-network` trace les
  binaires sous `strace` et echoue s'il n'a trouve aucun binaire a tracer. Le
  job de synthese `ci-complete` depend des quatre.
- `security-audit.yml` : audit dependances et semgrep, sur PR et hebdomadaire.
- `secret-scan.yml` : gitleaks et trufflehog sur l'historique complet.

Aucun secret en dur dans les fichiers `.yml`. Si un secret devient necessaire, il
passe par Settings > Secrets and variables > Actions.

## Limites connues du compte gratuit, en depot prive

| Fonction | Statut | Contournement |
|---|---|---|
| Branch protection rules | indisponible | rulesets (disponibles) + hooks locaux |
| Required reviews | indisponible | discipline PR, pas d'automatisation possible |
| CODEOWNERS applique | indisponible | fichier documentaire |
| Secret scanning / push protection | indisponible | gitleaks (obligatoire), trufflehog (verifie seulement) |
| CodeQL | indisponible | semgrep, clippy, cargo audit |
| Signalement prive de vulnerabilite | indisponible | aucun canal ouvert, voir `SECURITY.md` |
| Runners self-hosted | non utilise | runners GitHub |

## Ce que le passage en public change

Le tableau ci-dessus decrit un regime qui cesse d'exister le jour de la
publication : cinq de ces six lignes sont gratuites sur un depot **public**. Le
danger n'est pas le tableau, c'est l'inertie qu'il produit - un document qui dit
qu'un controle n'existe pas est la meilleure raison de ne jamais l'activer.

Ces gestes appartiennent au meme lot que le passage en public, pas a un
« plus tard » :

1. **Secret scanning** et **push protection** (Settings > Advanced Security).
   Gratuits et generalement disponibles sur les depots publics. gitleaks reste
   en place : il tourne avant le push, la ou push protection tourne pendant.
2. **Code scanning CodeQL**, configuration par defaut. Il couvre le C compile
   par les `build.rs` des grammaires Tree-sitter, que semgrep ne lit pas.
3. **Private vulnerability reporting** (meme page). C'est ce qui ouvre le canal
   que `docs/SECURITY.md` decrit, et il n'existe pas avant.
4. **`CODEOWNERS` devient applique** : ajouter `Require review from Code Owners`
   a la ruleset `protect-main`.
5. **Settings > Actions > General > Fork pull request workflows** : exiger
   l'approbation pour tout collaborateur externe. Sur un evenement
   `pull_request`, GitHub execute le fichier de workflow **de la pull request** :
   sans ce reglage, la premiere PR d'un inconnu fait tourner du code qu'il a
   ecrit sur un runner. Le jeton y est en lecture seule et aucun secret n'est
   expose - aucun workflow n'utilise `pull_request_target` - mais l'execution
   doit rester un geste approuve.
6. **Le budget d'Actions cesse d'etre une contrainte** : les minutes sont
   gratuites sur un depot public. Le dimensionnement decrit plus haut peut etre
   relache, notamment la cadence de `secret-scan.yml`.

Ce qui reste indisponible apres publication se reduit a deux lignes : les
**required reviews** avec approbation d'un tiers, parce que le projet a un seul
mainteneur et que GitHub interdit d'approuver sa propre pull request, et les
**runners self-hosted**, dont le projet n'a pas l'usage.

### Ce qui a ete verifie avant la publication

Le passage en public est irreversible pour l'historique : tout ce qui a ete
commite devient lisible, y compris ce qu'un commit ulterieur a supprime.

- **Identite.** Les commits portent une seule identite,
  `No-May <105054175+No-May@users.noreply.github.com>`, l'adresse noreply de
  GitHub. Aucune adresse personnelle, aucun nom civil, aucun chemin de poste de
  travail dans l'arbre ni dans les messages de commit.
- **Secrets.** `gitleaks detect` sur l'arbre et sur l'historique, trufflehog en
  `--only-verified`, et `scripts/gitleaks-selftest.sh` qui prouve que la
  configuration voit encore un temoin pose devant elle - y compris sous un
  `target/` imbrique, cas qu'une exclusion trop large a laisse passer un temps.
- **Fixtures.** Les huit certificats de test ne contiennent aucun bloc de cle
  privee. Le hook `pre-commit` refuse desormais tout `.der` indexe qui n'est pas
  un certificat X.509 : `.gitignore` de-ignore ce repertoire pour les `.der`, et
  gitleaks ne lit pas d'ASN.1 binaire.
