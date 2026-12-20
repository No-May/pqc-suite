# PQC-Suite

Inventaire cryptographique et evaluation de conformite post-quantique, pour du
code source, des certificats X.509 et des cles, des fichiers de dependances et
des SBOM, du Terraform et des configurations de serveurs et d'infrastructure.

**Hors ligne par construction** : le scan statique n'emet aucun appel reseau,
aucune telemetrie, aucun compte, aucune donnee envoyee nulle part. La feature
`network` refuse de compiler seule, et un job de CI trace un scan complet pour
verifier qu'aucune socket ne s'ouvre - parce qu'une affirmation de ce genre qui
n'est pas testee devient fausse tot ou tard sans que personne le remarque. Seule
la sous-commande explicitement opt-in `pqc-scan probe` (ADR-048) ouvre des
connexions TCP vers les points d'acces TLS/SSH nommes par l'operateur.

Sortie reelle sur l'exemple [`examples/demo`](examples/demo), avec le contexte
declare [`examples/pqc.toml`](examples/pqc.toml), reproductible telle quelle
depuis la racine du depot (`--as-of` fige la date d'evaluation) :

```
$ pqc-scan --profile anssi-2026 --as-of 2026-12-18 --context examples/pqc.toml examples/demo
...
examples/demo/payments/signing.py:8:38: high: RSA-SIGNATURE (score 70)
  anssi-2026: undetermined
  [declared-context] hybridisation with ML-DSA-65 declared in examples/pqc.toml (component paiements): section 2.2 (Modes d hybridation conformes) accepts a classical signature hybridised with a post-quantum one. The scan sees only the classical half and cannot check the combination, so the verdict is undetermined and relies on the declaration (relies on declaration - not verified by the scanner). Classical verdict of this site: not established by the scan
  source: ANSSI-PG-083 v3.00 (2026-03-20), section 2.2 (ReglePQSecuAsym, Modes d hybridation conformes)
  context: component paiements; Mosca x=10 + y=7 > z=15: exposed; priority P1
  return signing_key.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
  migrate to ML-DSA-65 hybridised with ECDSA
examples/demo/portal/session.py:6:12: high: MD5 (score 65)
  anssi-2026: non-compliant
  [literal] 128-bit digest, below the 256-bit minimum
  source: ANSSI-PG-083 v3.00 (2026-03-20), section 2.1.4 (RegleHachage.1)
  context: component portail-client
  return hashlib.md5(seed).hexdigest()
  migrate to SHA3-256
...
examples/demo/infra/nginx.conf:3: informational: TLS-1.2 (score 5)
  anssi-2026: compliant
  [interpretation] R3: « la version TLS 1.2 est également acceptée sous condition de suivre les recommandations de ce guide » (interpretation: accepted). Caveat: the conditions (cipher suites, groups, certificates) are evaluated by their own findings, not here. SDE-NT-35 v1.2 (2020) predates the post-quantum recommendations of ANSSI-PG-083
  source: ANSSI-PA-035 (SDE-NT-35) v1.2 (2020-03-26), section 2.1, R3
  context: component infrastructure
  ssl_protocols TLSv1.2 TLSv1.3
...
12 findings: 6 high, 6 informational
anssi-2026: 1 non-compliant, 4 undetermined, 5 recommendation-not-met, 0 transitional, 0 not-applicable, 2 compliant (as of 2026-12-18)
undetermined relying on a declaration: 1 (relies on declaration - not verified by the scanner; do not fail the run unless --strict-declarations)
coverage: 4 file(s) opened, 0 not analysed
context: examples/pqc.toml, CRQC horizon z=15 years (Choix de l'equipe, appuye sur Mosca et Piani, Quantum Threat Timeline Report 2025 (Global Risk Institute)); priorities: 1 P1, 0 P2, 0 P3, 4 P4
...
```

Les `...` marquent des lignes omises ; tout le reste est la sortie du binaire,
octet pour octet.

Quatre lectures, dans l'ordre.

**La signature RSA declaree hybride.** Le composant `paiements` declare
`pq_targeted = true` et `hybrid_with = "ML-DSA-65"`. Le scanner ne voit que la
moitie classique et ne peut pas verifier la combinaison : le site n'est ni
`compliant` ni `non-compliant`, il est `undetermined` avec la base
`declared-context`, et la justification dit qu'il repose sur une declaration.
L'inegalite de Mosca est calculee sur les durees declarees (x=10, y=7, z=15) :
le site est expose, et la matrice exposition x sensibilite le classe P1.

**Le MD5.** Le texte primaire fixe un minimum explicite ; le verdict est
`non-compliant`, base `literal`, avec la section citee.

**Le TLS 1.2.** Le guide ANSSI l'accepte « sous condition » : le verdict
`compliant` porte la base `interpretation`, et la reserve dit que les conditions
sont evaluees par leurs propres constats.

**Les dernieres lignes.** Le compte par verdict, le compte des verdicts
indetermines qui ne reposent que sur une declaration (non bloquants par defaut),
la couverture - ce que le scan **n'a pas ouvert** - et le contexte charge avec
l'horizon z et sa source. Un tableau de constats vide se lit de deux facons -
« il n'y a rien » et « personne n'a regarde » - et seule la ligne de couverture
les separe.

**Le `caveat`, ailleurs.** Quand un site ne dit pas l'usage d'une cle,
`rsa.GenerateKey(rand.Reader, 2048)` par exemple, l'outil ajoute une ligne
`caveat` et rapporte l'ambiguite au lieu de trancher, parce qu'une cible de
migration que le code contredit coute plus cher qu'une ligne a verifier.

## Ce que ca fait

- **Detection statique par arbre syntaxique** (Tree-sitter) sur **Python,
  JavaScript, TypeScript, Go, Rust et Java**. Pas d'expression reguliere : un
  appel est reconnu par sa position dans l'arbre, pas par sa forme dans le
  texte.
- **Inventaire de certificats X.509**, PEM et DER, avec extraction de la taille
  de cle : module RSA, courbe nommee, parametres implicites RFC 8410.
- **Inventaire des bibliotheques cryptographiques** depuis les fichiers de
  dependances (`Cargo.lock`, `package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `go.mod`/`go.sum`, `requirements.txt`, `poetry.lock`,
  `Pipfile.lock`, `pom.xml`, `gradle.lockfile`) et les SBOM CycloneDX JSON et
  SPDX JSON, avec la version telle qu'ecrite et, quand une note de version
  officielle le dit, la version depuis laquelle la bibliotheque prend en charge
  un mecanisme post-quantique (ADR-035, ADR-036). Aucun verdict, aucun effet
  sur le code de sortie.
- **Terraform** : `aws_kms_key` (specification et usage de cle),
  `tls_private_key` (algorithme, taille, courbe), Azure Key Vault
  (`azurerm_key_vault_key`) et GCP Cloud KMS (`google_kms_crypto_key`),
  valeurs litterales seulement (ADR-037, ADR-049). Seules les valeurs ecrites
  sont lues.
- **Fichiers de configuration et Kubernetes** : nginx, Apache mod_ssl,
  `sshd_config` et `ssh_config`, OpenSSL `.cnf`, ConfigMap et annotations
  ingress-nginx, options TLS Traefik, certificats `cert-manager.io/v1`
  `Certificate` et annotations TLS `Ingress` (`nginx` / `alb`) (ADR-039,
  ADR-049). Aucun defaut du serveur n'est deduit.
- **Categorie `protocol`** : versions SSL/TLS et SSH nommees par ces fichiers,
  et echanges de cles hybrides SSH `mlkem768x25519-sha256` et
  `sntrup761x25519-sha512` (ADR-038).
- **Quatre profils de conformite** - `anssi-2026` (ANSSI-PG-083),
  `nist-fips-203`, `bsi-tr-02102-1` et `cnsa-2.0` - qui ne disent pas la meme
  chose du meme code, un verdict par constat sur une echelle de six valeurs, et
  des **remediations specifiques au profil** avec citation datee du texte
  primaire sur les verdicts appelant une action (ADR-049).
- **Un contexte declare `pqc.toml`** : exposition, sensibilite, durees de
  Mosca, visee post-quantique, hybridation declaree, priorites P1-P4
  (ADR-030, ADR-031, ADR-034).
- **Un mode progression (cliquet)** pour la CI : `--baseline` et
  `--fail-on new` (ADR-032, ADR-033).
- **Un dossier de preuve** rejouable (`pqc-scan evidence`) et des **signatures
  detachees post-quantiques** (`keygen`, `sign`, `verify`).
- **Sonde reseau optionnelle (`pqc-scan probe`)** : interrogation opt-in de
  points d'acces TLS 1.3/1.2 (dont groupes hybrides ML-KEM et certificat
  feuille) et SSH en Rust pur, evaluee par les memes profils et formats
  (ADR-048).
- **Agregation multi-depots (`pqc-scan aggregate`)** : consolidation de
  plusieurs `report.json` et/ou dossiers `evidence/` en `text`, `json`,
  `html`, `csv` ou `cbom`, avec suivi de tendance `--previous` (ADR-047).
- **Six valeurs de `--format`** : texte, JSON, SARIF 2.1.0, CSV, un **rapport
  HTML interactif** autonome sans serveur avec feuille d'impression PDF
  (ADR-046), et un CBOM CycloneDX 1.6 (ADR-026). `ReportFormat` en declare
  sept : `anssi-xml` est dans le modele, pas encore dans la ligne de commande.
- **Un code de sortie qui est un contrat de CI** : `0` ne veut pas dire « rien
  ne s'est mal passe ».

## Modules

| Crate | Role | Etat |
|---|---|---|
| `pqc-core` | modele de findings, traits de detection, codes d'erreur | interfaces |
| `pqc-rules` | table des algorithmes et profils de conformite (ADR-009, ADR-016) | registre, quatre profils |
| `pqc-scan` | inventaire cryptographique | Python, JS, TS, Go, Rust, Java, certificats, dependances et SBOM, Terraform, configurations |

`pqc-sign-hybrid` (signature hybride ML-DSA + ECDSA P-384, ADR-044) est une
crate separee, hors du workspace, compilee seulement avec la feature
`hybrid-signing` et Rust 1.87 ou plus recent.

Le workspace ne contient que ces trois crates. `pqc-migrate` (plan de migration,
ADR-014) et `pqc-compliance` (rapports DORA article 25, NIS2) sont des
intentions d'architecture, pas du code : aucune crate de ce nom n'existe dans le
workspace. Les deux noms se lisent ailleurs - un commentaire de `Cargo.toml`,
les ADR, des portees de commit acceptees par le hook `commit-msg` - mais aucun
n'est declare comme membre. Un membre declare mais absent fait echouer toute commande
cargo, hooks compris, donc on ne declare que ce qui existe.

Les arbitrages d'architecture sont dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Prerequis

Rust 1.85 minimum, impose par `x509-cert` et ses dependances. Un job de CI
compile avec cette version exacte : le chiffre annonce ici est verifie, il n'est
pas declaratif. La feature optionnelle `hybrid-signing` demande Rust 1.87 ou
plus recent.

Details, pieges de plateforme et compilation hors ligne dans
[docs/BUILD.md](docs/BUILD.md).

### Installer un binaire publie

Chaque version publie cinq binaires - Linux x86_64 en glibc et en musl, macOS
Intel et Apple Silicon, Windows x86_64 - avec leur somme SHA-256 et une
nomenclature logicielle au format SPDX calculee depuis le meme `Cargo.lock`.

```bash
tar -xzf pqc-scan-<version>-x86_64-unknown-linux-gnu.tar.gz
sha256sum --check pqc-scan-<version>-x86_64-unknown-linux-gnu.tar.gz.sha256
./pqc-scan-<version>-x86_64-unknown-linux-gnu/pqc-scan --help
```

La somme protege contre une alteration en transit, pas contre un compromis du
depot. La chaine de publication sait ajouter deux signatures detachees,
ML-DSA-87 (CNSA 2.0) et SLH-DSA-SHA2-192s (ANSSI, BSI), mais les cles publiques
de publication ne sont pas encore generees : tant que
`docs/release-signing-mldsa87.pub` et `docs/release-signing-slhdsa192s.pub`
sont absents, les archives publiees ne portent pas de signature. Procedure et
verification : [docs/SIGNING.md](docs/SIGNING.md).

`aarch64-unknown-linux-gnu` n'est pas publie. La cible compile, c'est la chaine
de compilation croisee qui manque en integration continue.

### Installer depuis les sources

```bash
git clone https://github.com/No-May/pqc-suite.git
cd pqc-suite
cargo install --path pqc-scan --locked                       # Rust 1.85+
cargo install --path pqc-scan --locked --features hybrid-signing   # Rust 1.87+
```

Le build par defaut refuse explicitement les cles et signatures hybrides
(format v2) ; il ne les traite jamais comme des signatures ML-DSA ou SLH-DSA.

## Mise en place

```bash
git clone git@github.com:No-May/pqc-suite.git
cd pqc-suite
scripts/setup-hooks.sh
```

`setup-hooks.sh` positionne `core.hooksPath` et signale les outils manquants.
Sans cette commande, aucun controle local n'est actif : `core.hooksPath` n'est
pas transporte par `git clone`.

## Utilisation

```bash
cargo run --bin pqc-scan -- chemin/vers/le/projet
cargo run --bin pqc-scan -- --exclude target --exclude node_modules .
cargo run --bin pqc-scan -- --format json --exclude vendor .
cargo run --bin pqc-scan -- --format sarif . > pqc-scan.sarif
cargo run --bin pqc-scan -- --format csv . > constats.csv
cargo run --bin pqc-scan -- --format html . > rapport.html
cargo run --bin pqc-scan -- --format cbom . > cbom.cdx.json
cargo run --bin pqc-scan -- --anonymize --min-severity high .
```

`--format csv` sort une ligne plate par constat, avec la taille de cle eclatee
en `key_bits` et `named_curve` pour qu'un tableau croise puisse grouper dessus.
Toute valeur commencant par `=`, `+`, `-` ou `@` est neutralisee : un tableur
evaluerait la cellule comme une formule a l'ouverture, et l'extrait vient d'un
code que quelqu'un d'autre a ecrit (ADR-021).

Le rapport HTML ouvre sur trois chiffres : le nombre de **fichiers** touches
(l'unite de chantier, pas le nombre de constats), le nombre de constats, et la
part de non-conformes ecrite sur son denominateur. Suit une repartition par
primitif a remplacer, qui est ce a partir de quoi une migration se chiffre. Voir
ADR-022, y compris pour ce que ces chiffres ne disent pas.

`--format html` (et `report.html` dans `pqc-scan evidence`) produit un tableau
de bord interactif autonome en un seul fichier, sans serveur ni ressource
externe (CSP stricte `default-src 'none'`, script vanilla JS statique sans
interpolation ni `innerHTML`, CSS inline) : en-tete KPI dirigeant, filtres et
recherche en direct, colonnes triables, details depliables (justification,
citation primaire, remediation par profil, Mosca, extrait), inventaire des
bibliotheques repliable, bouton « Imprimer / PDF » et feuille `@media print`
optimisee pour l'export PDF (ADR-046). C'est le format qui se transmet ;
`--anonymize` s'y applique comme aux autres.

`--format cbom` sort un CBOM CycloneDX 1.6 : un composant
`cryptographic-asset` par primitif distinct, pas un par constat. C'est le format
qu'un outil de gestion de vulnerabilites sait ingerer, et la question a laquelle
il repond n'est pas « qu'as-tu trouve, et ou » mais « quelle cryptographie ce
systeme contient-il ». Le document n'ecrit que les champs dont une source datee
enonce la valeur ; ADR-026 liste les omissions et leur raison.

`--anonymize` supprime les extraits de code et remplace les noms de fichiers par
leur index : c'est ce qui rend un rapport transmissible a un tiers.

`--profile` evalue chaque constat contre un referentiel et rend un verdict :
`non-compliant`, `undetermined`, `recommendation-not-met`, `transitional`,
`not-applicable` ou `compliant`, avec sa citation, sa base (`literal`,
`interpretation` ou `declared-context`), son echeance et, pour les verdicts
appelant une action (`non-compliant`, `transitional`,
`recommendation-not-met`), une remediation specifique au profil avec citation
datee du texte primaire (voir [docs/VERDICTS.md](docs/VERDICTS.md), ADR-049).
`--as-of` fixe la date d evaluation des clauses datees. Les quatre profils integres ne disent pas la meme chose du meme
code - PG-083 refuse un ML-KEM-768 seul, FIPS 203 le normalise tel quel :

```bash
cargo run --bin pqc-scan -- --profile anssi-2026 .
cargo run --bin pqc-scan -- --profile nist-fips-203 .
cargo run --bin pqc-scan -- --profile bsi-tr-02102-1 .
cargo run --bin pqc-scan -- --profile cnsa-2.0 .
cargo run --bin pqc-scan -- --profile cnsa-2.0 --as-of 2032-01-01 .
```

Codes de sortie : `0` rien au-dessus de `--fail-on` et aucun verdict en echec,
`1` constats atteignant ce seuil ou verdict `non-compliant` ou `undetermined`,
`2` erreur d'invocation, `3` erreur de scan. Voir ADR-012 et ADR-016. Un verdict
`undetermined` fait echouer le run : un controle qui n'a pas pu s'appliquer ne
doit pas se declarer satisfait.

`pqc-scan --help` liste les options.

### Contexte declare

Un `pqc.toml` a la racine du scan (ou `--context FICHIER`, ou `--no-context`
pour l'ignorer) declare ce que le code ne dit pas, par composant : duree de
confidentialite (x) et de migration (y), `pq_targeted`, `exposure`
(`internet`, `internal`, `none`), `sensitivity` (texte libre) et
`sensitivity_level` (`public`, `internal`, `confidential`, `restricted`),
`hybrid_with` et `hybrid_paths`. La table `[risk]` fixe l'horizon CRQC z, sans
valeur par defaut, avec sa source. L'inegalite de Mosca x + y > z est calculee
pour les primitives cassees par Shor ; la priorite P1-P4 croise exposition et
niveau de sensibilite, et c'est une convention de pqc-scan, pas une norme.
Exemple commente : [`examples/pqc.toml`](examples/pqc.toml). Schema, effets sur
les verdicts et matrice : [docs/CONTEXT.md](docs/CONTEXT.md).

Un site hybride declare reste `undetermined` (base `declared-context`) et ne
fait pas echouer le run par defaut ; `--strict-declarations` le rend bloquant.

### Progression et cliquet en CI

```bash
pqc-scan --format json . > base.json           # sur la reference (ex. main)
pqc-scan --baseline base.json --fail-on new .   # cliquet pour la CI
```

`--baseline` classe chaque constat en nouveau, inchange ou corrige.
`--fail-on new` ne fait echouer que les constats nouveaux vulnerables au
quantique, non conformes ou indetermines ; `--fail-on new-including-grover`
fait aussi echouer sur les nouveaux constats affaiblis par Grover. Convention
de l'outil : un nouveau constat casse par Shor bloque meme si son verdict est
`transitional`. Details : [docs/BASELINE.md](docs/BASELINE.md). Workflows prets
a copier, avec televersement SARIF ou artefacts et dossier de preuve :
[`examples/ci/github-actions-ratchet.yml`](examples/ci/github-actions-ratchet.yml)
et [`examples/ci/gitlab-ci-ratchet.yml`](examples/ci/gitlab-ci-ratchet.yml).

### Dossier de preuve pour un audit

```bash
pqc-scan evidence --out preuve/ --as-of 2026-12-18 --profile anssi-2026 --context examples/pqc.toml examples/demo
```

Ecrit `report.json`, `report.sarif`, `report.html`, `cbom.cdx.json` et
`manifest.json` : version et SHA-256 du binaire, empreinte des regles, profil,
date `--as-of`, SHA-256 de chaque fichier scanne, du contexte declare et de
chaque rapport, et une correspondance reglementaire. A entrees egales, avec
`--as-of`, le manifeste est identique a l'octet. La section reglementaire dit
« relevant to », jamais « conforme » : elle relie les constats aux obligations
de la directive NIS 2 (article 21(2)(h)), du reglement d'execution (UE)
2024/2690 (annexe, points 9.1 et 9.2), de DORA (article 9(2)) et du RTS (UE)
2024/1774. Voir ADR-040 dans `docs/ARCHITECTURE.md`.

### Signature post-quantique

```bash
pqc-scan keygen --algorithm ml-dsa-87 --out preuve-signing     # ou ml-dsa-65 (defaut)
pqc-scan keygen --algorithm slh-dsa-sha2-192s --out preuve-slh # ou slh-dsa-sha2-128s, -256s
pqc-scan sign   --key preuve-signing.key preuve/manifest.json
pqc-scan verify --pub preuve-signing.pub preuve/manifest.json
```

Signatures detachees ML-DSA (FIPS 204) et SLH-DSA (FIPS 205, jeux SHA2 « s »),
ecrites dans `<fichier>.sig`. Avec la feature `hybrid-signing` (Rust 1.87+),
`--algorithm ml-dsa-65+ecdsa-p384` ou `ml-dsa-87+ecdsa-p384` produit une
signature hybride, valide seulement si les deux moities le sont. Formats,
choix d'algorithme par referentiel et limites :
[docs/SIGNING.md](docs/SIGNING.md).

### Sonde reseau optionnelle (TLS / SSH)

```bash
pqc-scan probe tls://example.com:443 ssh://bastion.example.com:22 --profile anssi-2026
pqc-scan probe --format html tls://example.com:443 > probe.html
```

Sous-commande strictement opt-in (ADR-048) en Rust pur (`std::net::TcpStream`,
zero dependance reseau ajoutee) : detecte la version TLS 1.3/1.2 negociee, le
groupe `key_share` (dont les hybrides `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024` et HelloRetryRequest), le certificat
X.509 feuille, ainsi que `kex_algorithms` (dont `mlkem768x25519-sha256` et
`sntrup761x25519-sha512@openssh.com`) et `server_host_key_algorithms` SSH. Le
scan statique par defaut reste 100 % hors ligne.

### Agregation multi-depots

```bash
pqc-scan aggregate --format html repo-a/report.json repo-b/evidence/ > synthese.html
pqc-scan aggregate --format json --previous hier.json repo-a/report.json repo-b/evidence/ > aujourd-hui.json
```

Consolide plusieurs `report.json` et/ou dossiers `evidence/` en une vue
unifiee (`text`, `json` au schema `pqc-scan-aggregate/1`, `html`, `csv` avec
colonne `source`, `cbom` CycloneDX 1.6), avec inventaire des bibliotheques
deduplique, avertissements si les profils ou dates `--as-of` divergent, et
suivi de tendance `--previous` (nouveaux / resolus par verdict et par depot ;
ADR-047).

## Controles locaux

```bash
scripts/security-scan.sh          # secrets, dependances, analyse statique
scripts/security-scan.sh --full   # ajoute le scan de tout l'historique Git
scripts/check-action-pins.sh      # actions GitHub epinglees par SHA
scripts/verify-offline.sh <bin>   # verifie l'absence d'appels reseau (Linux)
```

Un outil absent du PATH fait echouer `security-scan.sh` : un controle qui ne
tourne pas ne doit pas se declarer satisfait.

## Limites connues

Un outil d'inventaire cryptographique est juge sur ce qu'il rate autant que sur
ce qu'il trouve. Ce qui suit est a jour ; les arbitrages correspondants sont
dans `docs/ARCHITECTURE.md`.

- **Les seuils dates dependent de la date et de la taille connue.** Pour
  ANSSI-PG-083, un module RSA, DH ou DSA de 2048 bits est `transitional`
  jusqu'au 2030-12-31 puis `non-compliant` a partir de 2031, selon `--as-of`.
  Quand la taille n'est pas ecrite, ou quand la clause depend d'une duree de
  vie attendue qui n'est pas declaree, le verdict sort en `undetermined`
  plutot que d'etre devine.
- **Un profil `custom:<id>` n'est pas evalue.** Le chargement d'un profil depuis
  un fichier n'existe pas : le scan tourne, l'inventaire sort, et le rapport dit
  qu'aucune conformite n'a ete evaluee.
- **`Severity::Critical` n'est jamais emis.** Il est reserve aux donnees a
  exigence de confidentialite longue, qu'un detecteur statique ne connait pas.
- **La couverture des schemas de signature est finie.** RSA, ECDSA, DSA,
  Ed25519, Ed448, ML-DSA et SLH-DSA. Un schema absent de la table ne produit
  aucun constat, et c'est un silence, pas une erreur visible.
- **La taille de cle n'est lue que lorsqu'elle est ecrite.** Le module RSA et
  la courbe nommee sont lus dans les certificats (ADR-018), dans un entier
  litteral du code source (`key_size=2048`, `modulusLength: 2048`,
  `rsa.GenerateKey(rand.Reader, 1024)`) et dans les valeurs litterales de
  Terraform. Une taille calculee ou passee par une variable n'est pas rapportee.
- **Les imports ne sont pas resolus.** Un objet local nomme `crypto` portant une
  methode `createHash` produit un faux constat.
- **Un algorithme nomme par une variable est invisible.**
  `createHash(config.digest)` ne produit rien : rapporter une valeur que le
  fichier ne contient pas serait une invention.
- **ANSSI-XML n'est pas implemente.** Il est declare dans `ReportFormat` ; la
  ligne de commande ne le propose pas. Les formats disponibles sont `text`,
  `json`, `sarif` (ADR-017), `csv` (ADR-021), `html` (ADR-020) et `cbom`
  (ADR-026). Pas de XLSX : la dependance ne se justifie pas face au CSV.
- **La couverture d'analyse est comptee, pas ponderee.** Le rapport dit combien
  de fichiers aucun detecteur n'a ouverts, et par extension - « 412 fichiers
  `.go` non analyses ». Pas de pourcentage : le denominateur serait arbitraire
  (une image compte-t-elle ? un fichier de verrouillage ?) et le chiffre en
  dirait plus sur la forme du depot que sur le scan (ADR-023).
- **Les repertoires de metadonnees VCS sont ecartes du decompte.** `.git`,
  `.hg` et `.svn` ne sont ni analyses ni comptes comme non analyses : un depot
  aux objets non compresses y met des milliers de fichiers sans extension, et
  la ligne de couverture, qui est justement celle qui doit rester lisible,
  devient illisible. Les nommer comme racine du scan reste possible.
- **Non couverts** : inspection memoire, capture passive de trafic reseau
  (seule la sonde active opt-in `pqc-scan probe` interroge un point d'acces
  TLS/SSH designe), `java.security`, CloudFormation, et tout langage autre que
  les six listes plus haut. Les fichiers de dependances ne donnent que les
  bibliotheques nommees, pas ce que l'application negocie reellement.

## Comment ce projet est tenu

Une regle structure tout le reste : **une affirmation non verifiee devient
fausse tot ou tard sans que personne le remarque.** Elle a des consequences
visibles dans le code.

- Toute reference a une norme cite une **edition datee**, et un test le verifie.
- Tout controle « rien a faire » **echoue** au lieu de passer : le scan de
  securite local echoue si un outil manque, le job de synthese echoue si la
  liste des resultats amont est vide, et un auto-test verifie que la
  configuration de detection de secrets voit encore un secret pose devant elle.
- Un detecteur ne rapporte que ce que le fichier **nomme litteralement**. La
  sous-detection est la defaillance choisie ; l'invention ne l'est pas.
- Toute reference d'action GitHub est **epinglee par SHA**, et
  `scripts/check-action-pins.sh` refuse la regression. Pas de compte annonce
  ici : un chiffre juste le jour ou on l'ecrit est faux au commit suivant, et
  c'est le script qui doit porter la garantie.

Le detail des arbitrages est dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
sous forme de decisions datees avec leurs alternatives rejetees.

## Contribuer

Branche puis pull request, y compris en solo : le push direct sur `main` est
refuse par la ruleset serveur et par les hooks locaux.

[CONTRIBUTING.md](CONTRIBUTING.md) dit ce qui fait refuser une modification.
Voir aussi [docs/GOVERNANCE.md](docs/GOVERNANCE.md) et
[docs/SECURITY.md](docs/SECURITY.md). Le signalement prive des vulnerabilites
n'est pas encore active sur le depot ; `docs/SECURITY.md` decrit le canal prevu.

## Licence

AGPL-3.0-only.
