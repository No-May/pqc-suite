# Politique de securite

## Perimetre

PQC-Suite s'execute integralement sur le poste de l'utilisateur. Aucun flux
sortant, aucun compte, aucune telemetrie. Les rapports produits appartiennent a
l'utilisateur et ne sont ecrits que dans le repertoire qu'il designe.

Quatre proprietes sont verifiees a chaque niveau de la chaine :

| Propriete | Compilation | Analyse et dependances | Execution |
|---|---|---|---|
| Zero reseau | `network` seule refuse de compiler | `deny.toml`, section `[bans]` | `scripts/verify-offline.sh` (strace) |
| Zero secret | - | gitleaks : hook `pre-commit` et `secret-scan.yml` | - |
| Zero ecriture disque non demandee | - | regle semgrep `pqc-no-file-logging`, job `static-analysis` de `security-audit.yml` | aucun fichier cree, sortie stderr |
| Chaine de construction maitrisee | - | actions epinglees par SHA, `scripts/check-action-pins.sh` | - |

### Ce que la colonne « Compilation » garantit exactement

Les trois crates declarent une feature `network`, activee par personne, et une
feature `allow-network`. Activer `network` seule produit une erreur de
compilation ; activer les deux compile. La garde ne rend donc rien impossible :
elle oblige a ecrire l'intention dans un diff que quelqu'un relit.

La protection reelle est ailleurs : `deny.toml` interdit `reqwest`, `hyper`,
`ureq`, `curl` et les autres, et le job `no-network` de la CI trace un scan
complet avec `strace` pour verifier qu'aucun `socket(AF_INET)` n'est ouvert.
La CI verifie aussi que `cargo check --features network` echoue bien : une
affirmation de ce genre qui n'est pas testee finit par devenir fausse sans que
personne le remarque.

## Signalement d'une vulnerabilite

**Il n'y a pas de canal de signalement ouvert a ce jour.** Le depot est prive :
personne d'exterieur ne peut ni le lire ni y ouvrir quoi que ce soit. Cette
section decrit le canal qui sera en place a la publication, pas un canal
disponible maintenant.

A la publication : **signalement prive de GitHub**, onglet Security du depot,
bouton « Report a vulnerability ». Le rapport n'est visible que du mainteneur, et
la discussion se tient dans un espace prive jusqu'a ce qu'un correctif existe.

Pas d'adresse de courriel. Ce projet ne publie pas de contact nominatif : une
adresse dediee serait un point de collecte de plus a proteger, et une adresse
personnelle rattacherait le depot a une identite civile, ce que la gouvernance
de ce projet ecarte. Le canal GitHub couvre le besoin sans creer ni l'un ni
l'autre.

Ne pas ouvrir de pull request contenant un exploit fonctionnel avant que le
correctif ne soit disponible : une PR est publique des son ouverture sur un
depot public, et l'exploit le serait avec elle.

### Ce que le mainteneur s'engage a faire

Accuser reception sous sept jours, dire si le rapport est retenu, et publier un
avis GitHub une fois le correctif disponible. Le projet n'a ni prime ni delai
de correction contractuel : c'est un projet a un seul mainteneur, et annoncer un
engagement de service qu'il ne peut pas tenir vaudrait moins que de ne rien
annoncer.

**Prerequis de configuration.** Le signalement prive n'est pas un reglage qu'on
oublie d'activer : GitHub ne le propose **que sur les depots publics**. Sur un
depot prive, la section n'apparait pas dans Settings > Advanced Security, et
aucun contournement ne la fait apparaitre. Le geste est donc a faire au moment du
passage en public, dans le meme lot : Settings > Advanced Security > Private
vulnerability reporting > Enable.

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
references ANSSI) et les certificats de test du detecteur X.509, qui ne
contiennent aucune cle privee - les cles ayant servi a les signer ont ete jetees
a la generation.

Il n'y a pas de gabarit de configuration : l'outil ne lit aucune variable
d'environnement et n'a aucun fichier de configuration.

### Controles

Tant que le depot est prive sur un compte Free, ni secret scanning, ni push
protection, ni CodeQL ne sont disponibles. Les equivalents sont locaux.

| Fonction GitHub | Remplacement | Ou |
|---|---|---|
| Push protection | hook `pre-commit` (`gitleaks git --staged`) | `.git-hooks/pre-commit` |
| Secret scanning | `gitleaks detect` (+ `trufflehog`, voir ci-dessous) | `.github/workflows/secret-scan.yml` |
| CodeQL | `semgrep` + `cargo audit` + `cargo deny` | `.github/workflows/security-audit.yml` |
| - | `cargo clippy` | `.github/workflows/ci.yml` |

Ces trois fonctions sont gratuites sur un depot **public**. Elles s'ajoutent
alors aux controles locaux au lieu de les remplacer : push protection agit
pendant le push, le hook agit avant, et les deux ne voient pas la meme chose.
`docs/GOVERNANCE.md` porte la liste des reglages a activer le jour de la
publication.

Le hook prefere `gitleaks git --staged` et retombe sur `gitleaks protect
--staged` quand la sous-commande n'existe pas : `protect` est deprecie et
annonce pour retrait en v9, et un hook qui echoue parce que sa sous-commande a
disparu ne protege plus rien.

Installation des hooks apres clone :

```bash
scripts/setup-hooks.sh
```

`core.hooksPath` est une configuration locale : elle n'est pas transportee par
`git clone`. Un clone sans cette commande n'a aucun controle actif.

### Ce que trufflehog couvre, et ce qu'il ne couvre pas

`secret-scan.yml` lance trufflehog avec `--only-verified`, qui ne remonte que
les identifiants confirmes aupres de leur emetteur. Une cle privee commitee
n'est pas verifiable de cette facon et lui est donc invisible.

C'est gitleaks qui tient le role de remplacement du secret scanning ; trufflehog
n'est qu'un second filet, a fort taux de confirmation et a couverture etroite.
Presenter les deux comme equivalents serait trompeur.

### Si un secret a ete commite

1. Revoquer le secret aupres de son emetteur. C'est la seule mesure qui compte.
2. Reecrire l'historique (`git filter-repo`), puis forcer la mise a jour.
3. Relancer `scripts/security-scan.sh --full` pour confirmer.

La suppression du fichier dans un commit ulterieur ne supprime pas le secret :
l'objet Git reste accessible.

## Journalisation

Il n'y a pas de systeme de journalisation : aucune crate de log, aucun niveau,
aucune variable d'environnement qui en changerait le volume. Le binaire ecrit le
rapport sur la sortie standard et le message d'erreur sur `stderr`, et rien
d'autre. Aucun fichier n'est cree : rediriger le rapport est la decision de
l'appelant, pas une option de l'outil.

La regle semgrep `pqc-no-file-logging` garde cette propriete au niveau
`ERROR` - en `WARNING` elle etait affichee puis ignoree, donc elle ne gardait
rien. Elle couvre `std::fs::File::create`, `std::fs::write` et les
`OpenOptions` en `create` ou `append`, hors repertoires de test ou une
arborescence temporaire s'ecrit legitimement.

L'option `--anonymize` supprime les extraits de code et remplace chaque chemin
par un index prefixe du detecteur (`file-PY-0003`). Ce n'est pas une empreinte :
le projet n'a pas de dependance de hachage, et un hachage non cryptographique
sur des chemins courts se renverse par force brute. Voir ADR-010.

## Versions supportees

| Version | Supportee |
|---|---|
| 0.2.x | oui, sur la derniere version mineure publiee |
| < 0.2 | non |

Le projet est avant 1.0 : le support porte sur la derniere version publiee, et
une correction prend la forme d'une nouvelle version, jamais d'un correctif
retroporte. Un depot a un seul mainteneur qui annoncerait du retroportage
annoncerait un engagement qu'il ne tiendrait pas.
