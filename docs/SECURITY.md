# Politique de securite

## Perimetre

PQC-Suite s'execute integralement sur le poste de l'utilisateur. Aucun flux
sortant, aucun compte, aucune telemetrie. Les rapports produits appartiennent a
l'utilisateur et ne sont ecrits que dans le repertoire qu'il designe.

Trois proprietes sont verifiees a chaque niveau de la chaine :

| Propriete | Compilation | Dependances | Execution |
|---|---|---|---|
| Zero reseau | feature `network` desactivee par defaut | `deny.toml`, section `[bans]` | `scripts/verify-offline.sh` (strace) |
| Zero secret | regles `.semgrep/pqc.yaml` | — | — |
| Zero ecriture disque non demandee | regle `pqc-no-file-logging` | — | logs en memoire, sortie stderr |

## Signalement d'une vulnerabilite

Le repo etant prive, il n'y a pas de canal public. Ouvrir une issue avec le
label `security` ou contacter directement le proprietaire du depot.

Ne pas ouvrir de pull request contenant un exploit fonctionnel avant que le
correctif ne soit disponible.

## Gestion des secrets

Aucun secret n'a sa place dans le code source, l'historique Git, les issues, les
pull requests ou les fichiers de workflow.

Sont interdits, sans exception :

- toute chaine ressemblant a une cle d'API (`sk-`, `ghp_`, `xoxb-`, `AKIA...`) ;
- tout token JWT ou OAuth ;
- toute URL de la forme `scheme://utilisateur:motdepasse@hote` ;
- toute cle privee, PEM ou SSH ;
- tout certificat accompagne de sa cle privee.

Sont acceptes : les identifiants de standards publics (FIPS 203/204/205,
references ANSSI), les gabarits de configuration a valeurs fictives
(`.env.example`), et les cles de test generees a l'execution.

### Controles

Le compte GitHub est un compte Free : ni secret scanning, ni push protection, ni
CodeQL. Les equivalents sont locaux.

| Fonction GitHub payante | Remplacement | Ou |
|---|---|---|
| Push protection | hook `pre-commit` (gitleaks `protect --staged`) | `.git-hooks/pre-commit` |
| Secret scanning | `gitleaks detect` + `trufflehog` | `.github/workflows/secret-scan.yml` |
| CodeQL | `semgrep` + `cargo clippy` + `cargo audit` | `.github/workflows/security-audit.yml` |

Installation des hooks apres clone :

```bash
scripts/setup-hooks.sh
```

`core.hooksPath` est une configuration locale : elle n'est pas transportee par
`git clone`. Un clone sans cette commande n'a aucun controle actif.

### Si un secret a ete commite

1. Revoquer le secret aupres de son emetteur. C'est la seule mesure qui compte.
2. Reecrire l'historique (`git filter-repo`), puis forcer la mise a jour.
3. Relancer `scripts/security-scan.sh --full` pour confirmer.

La suppression du fichier dans un commit ulterieur ne supprime pas le secret :
l'objet Git reste accessible.

## Journalisation

Niveau par defaut `error`, sortie `stderr`, aucun fichier de log. Les chemins
scannes et les extraits de code ne sont ecrits nulle part sans demande explicite
(`--output`).

L'option `--anonymize` remplace les noms de fichiers par leur empreinte et
supprime les extraits de code des rapports.

## Versions supportees

Le projet est en developpement initial. Aucune version n'est encore publiee, donc
aucune n'est supportee.
