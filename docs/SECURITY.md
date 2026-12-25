# Politique de sécurité

## Périmètre

PQC-Suite s'exécute intégralement sur le poste de l'utilisateur. Le scan
statique par défaut n'émet aucun flux sortant, sans compte ni télémétrie (seule
la sous-commande explicitement opt-in `pqc-scan probe`, ADR-048, ouvre des
connexions TCP vers les points d'accès TLS/SSH nommés par l'opérateur). Les
rapports produits appartiennent à l'utilisateur et ne sont écrits que dans le
répertoire qu'il désigne.

Quatre propriétés sont vérifiées à chaque niveau de la chaîne :

| Propriété | Compilation | Analyse et dépendances | Exécution |
|---|---|---|---|
| Zéro réseau | `network` seule refuse de compiler | `deny.toml`, section `[bans]` | `scripts/verify-offline.sh` (strace) |
| Zéro secret | - | gitleaks : hook `pre-commit` et `secret-scan.yml` | - |
| Zéro écriture disque non demandée | - | règle semgrep `pqc-no-file-logging`, job `static-analysis` de `security-audit.yml` | aucun fichier créé, sortie stderr |
| Chaîne de construction maîtrisée | - | actions épinglées par SHA, `scripts/check-action-pins.sh` | - |

### Ce que la colonne « Compilation » garantit exactement

Les trois crates déclarent une feature `network`, activée par personne, et une
feature `allow-network`. Activer `network` seule produit une erreur de
compilation ; activer les deux compile. La garde ne rend donc rien impossible :
elle oblige à écrire l'intention dans un diff que quelqu'un relit.

La protection réelle est ailleurs : `deny.toml` interdit `reqwest`, `hyper`,
`ureq`, `curl` et les autres, et le job `no-network` de la CI trace un scan
complet avec `strace` pour vérifier qu'aucun `socket(AF_INET)` n'est ouvert.
La CI vérifie aussi que `cargo check --features network` échoue bien : une
affirmation de ce genre qui n'est pas testée finit par devenir fausse sans que
personne le remarque.

## Signalement d'une vulnérabilité

Le dépôt est public. Le canal de signalement prévu est le **signalement privé
de GitHub** : onglet Security du dépôt, bouton « Report a vulnerability ». Le
rapport n'est visible que du mainteneur, et la discussion se tient dans un
espace privé jusqu'à ce qu'un correctif existe.

Ce signalement privé n'est pas activé sur le dépôt à ce jour : le bouton
« Report a vulnerability » n'apparaît donc pas encore dans l'onglet Security.
Pas d'adresse de courriel : ce projet ne publie pas de contact nominatif. Une
adresse dédiée serait un point de collecte de plus à protéger, et une adresse
personnelle rattacherait le dépôt à une identité civile, ce que la gouvernance
de ce projet écarte. Le canal GitHub couvre le besoin sans créer ni l'un ni
l'autre.

Ne pas ouvrir de pull request contenant un exploit fonctionnel avant que le
correctif ne soit disponible : une PR est publique dès son ouverture sur un
dépôt public, et l'exploit le serait avec elle.

### Ce que le mainteneur s'engage à faire

Accuser réception sous sept jours, dire si le rapport est retenu, et publier un
avis GitHub une fois le correctif disponible. Le projet n'a ni prime ni délai
de correction contractuel : c'est un projet à un seul mainteneur, et annoncer un
engagement de service qu'il ne peut pas tenir vaudrait moins que de ne rien
annoncer.

**Activation côté mainteneur.** GitHub ne propose le signalement privé que sur
les dépôts publics, où il s'active dans Settings > Advanced Security > Private
vulnerability reporting > Enable. Si le bouton « Report a vulnerability » n'est
pas encore visible dans l'onglet Security, le signalement privé n'a pas encore
été activé par le mainteneur.

## Gestion des secrets

Aucun secret n'a sa place dans le code source, l'historique Git, les issues, les
pull requests ou les fichiers de workflow.

Sont interdits, sans exception :

- toute chaîne ressemblant à une clé d'API (`sk-`, `ghp_`, `xoxb-`, `AKIA...`) ;
- tout token JWT ou OAuth ;
- toute URL de la forme `scheme://utilisateur:motdepasse@hote` ;
- toute clé privée, PEM ou SSH ;
- tout certificat accompagné de sa clé privée.

Sont acceptés : les identifiants de standards publics (FIPS 203/204/205,
références ANSSI) et les certificats de test du détecteur X.509, qui ne
contiennent aucune clé privée - les clés ayant servi à les signer ont été jetées
à la génération.

Il n'y a pas de gabarit de configuration : l'outil ne lit aucune variable
d'environnement et n'a aucun fichier de configuration.

### Contrôles

Le dépôt étant public, GitHub y rend disponibles gratuitement secret scanning,
push protection et CodeQL. Les équivalents locaux ci-dessous restent en place
et ne dépendent d'aucun réglage du dépôt.

| Fonction GitHub | Remplacement | Où |
|---|---|---|
| Push protection | hook `pre-commit` (`gitleaks git --staged`) | `.git-hooks/pre-commit` |
| Secret scanning | `gitleaks detect` (+ `trufflehog`, voir ci-dessous) | `.github/workflows/secret-scan.yml` |
| CodeQL | `semgrep` + `cargo audit` + `cargo deny` | `.github/workflows/security-audit.yml` |
| - | `cargo clippy` | `.github/workflows/ci.yml` |

Ces trois fonctions sont gratuites sur un dépôt **public**. Elles s'ajoutent
alors aux contrôles locaux au lieu de les remplacer : push protection agit
pendant le push, le hook agit avant, et les deux ne voient pas la même chose.
`docs/GOVERNANCE.md` porte la liste des réglages à activer le jour de la
publication.

Le hook préfère `gitleaks git --staged` et retombe sur `gitleaks protect
--staged` quand la sous-commande n'existe pas : `protect` est déprécié et
annoncé pour retrait en v9, et un hook qui échoue parce que sa sous-commande a
disparu ne protège plus rien.

Installation des hooks après clone :

```bash
scripts/setup-hooks.sh
```

`core.hooksPath` est une configuration locale : elle n'est pas transportée par
`git clone`. Un clone sans cette commande n'a aucun contrôle actif.

### Ce que trufflehog couvre, et ce qu'il ne couvre pas

`secret-scan.yml` lance trufflehog avec `--only-verified`, qui ne remonte que
les identifiants confirmés auprès de leur émetteur. Une clé privée commitée
n'est pas vérifiable de cette façon et lui est donc invisible.

C'est gitleaks qui tient le rôle de remplacement du secret scanning ; trufflehog
n'est qu'un second filet, à fort taux de confirmation et à couverture étroite.
Présenter les deux comme équivalents serait trompeur.

### Si un secret a été commité

1. Révoquer le secret auprès de son émetteur. C'est la seule mesure qui compte.
2. Réécrire l'historique (`git filter-repo`), puis forcer la mise à jour.
3. Relancer `scripts/security-scan.sh --full` pour confirmer.

La suppression du fichier dans un commit ultérieur ne supprime pas le secret :
l'objet Git reste accessible.

## Journalisation

Il n'y a pas de système de journalisation : aucune crate de log, aucun niveau,
aucune variable d'environnement qui en changerait le volume. Le binaire écrit le
rapport sur la sortie standard et le message d'erreur sur `stderr`, et rien
d'autre. Aucun fichier n'est créé : rediriger le rapport est la décision de
l'appelant, pas une option de l'outil.

La règle semgrep `pqc-no-file-logging` garde cette propriété au niveau
`ERROR` - en `WARNING` elle était affichée puis ignorée, donc elle ne gardait
rien. Elle couvre `std::fs::File::create`, `std::fs::write` et les
`OpenOptions` en `create` ou `append`, hors répertoires de test où une
arborescence temporaire s'écrit légitimement.

L'option `--anonymize` supprime les extraits de code et remplace chaque chemin
par un index préfixé du détecteur (`file-PY-0003`). Ce n'est pas une empreinte :
le projet n'a pas de dépendance de hachage, et un hachage non cryptographique
sur des chemins courts se renverse par force brute. Voir ADR-010.

## Versions supportées

| Version | Supportée |
|---|---|
| 0.3.x | oui, dernière version publiée |
| < 0.3 | non |

Le projet est avant 1.0 : le support porte sur la dernière version publiée, et
une correction prend la forme d'une nouvelle version, jamais d'un correctif
rétroporté. Un dépôt à un seul mainteneur qui annoncerait du rétroportage
annoncerait un engagement qu'il ne tiendrait pas.
