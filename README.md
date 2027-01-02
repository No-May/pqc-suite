# PQC-Suite

Inventaire cryptographique et évaluation de conformité post-quantique, pour du
code source, des certificats X.509 et des clés, des fichiers de dépendances et
des SBOM, du Terraform et des configurations de serveurs et d'infrastructure.

**Hors ligne par construction** : le scan statique n'émet aucun appel réseau,
aucune télémétrie, aucun compte, aucune donnée envoyée nulle part. La feature
`network` refuse de compiler seule, et un job de CI trace un scan complet pour
vérifier qu'aucune socket ne s'ouvre - parce qu'une affirmation de ce genre qui
n'est pas testée devient fausse tôt ou tard sans que personne le remarque. Seule
la sous-commande explicitement opt-in `pqc-scan probe` (ADR-048) ouvre des
connexions TCP vers les points d'accès TLS/SSH nommés par l'opérateur.

## Démarrage rapide

1. **Installer.** Télécharger l'archive de la [dernière version publiée](https://github.com/No-May/pqc-suite/releases/latest)
   (voir [Installer un binaire publié](#installer-un-binaire-publié)), ou compiler
   depuis les sources (Rust 1.85 minimum) :

   ```bash
   git clone https://github.com/No-May/pqc-suite.git
   cd pqc-suite
   cargo install --path pqc-scan --locked
   ```

2. **Scanner** un projet avec un profil de conformité :

   ```bash
   pqc-scan --profile anssi-2026 .
   ```

3. **Produire un rapport HTML** autonome, à ouvrir dans un navigateur :

   ```bash
   pqc-scan --format html . > rapport.html
   ```

`pqc-scan --help` liste toutes les options. Sans installation, remplacer
`pqc-scan` par `cargo run --bin pqc-scan --` depuis la racine du dépôt.

Sortie réelle sur l'exemple [`examples/demo`](examples/demo), avec le contexte
déclaré [`examples/pqc.toml`](examples/pqc.toml), reproductible telle quelle
depuis la racine du dépôt (`--as-of` fige la date d'évaluation) :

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

**La signature RSA déclarée hybride.** Le composant `paiements` déclare
`pq_targeted = true` et `hybrid_with = "ML-DSA-65"`. Le scanner ne voit que la
moitié classique et ne peut pas vérifier la combinaison : le site n'est ni
`compliant` ni `non-compliant`, il est `undetermined` avec la base
`declared-context`, et la justification dit qu'il repose sur une déclaration.
L'inégalité de Mosca est calculée sur les durées déclarées (x=10, y=7, z=15) :
le site est exposé, et la matrice exposition x sensibilité le classe P1.

**Le MD5.** Le texte primaire fixe un minimum explicite ; le verdict est
`non-compliant`, base `literal`, avec la section citée.

**Le TLS 1.2.** Le guide ANSSI l'accepte « sous condition » : le verdict
`compliant` porte la base `interpretation`, et la réserve dit que les conditions
sont évaluées par leurs propres constats.

**Les dernières lignes.** Le compte par verdict, le compte des verdicts
indéterminés qui ne reposent que sur une déclaration (non bloquants par défaut),
la couverture - ce que le scan **n'a pas ouvert** - et le contexte chargé avec
l'horizon z et sa source. Un tableau de constats vide se lit de deux façons -
« il n'y a rien » et « personne n'a regardé » - et seule la ligne de couverture
les sépare.

**Le `caveat`, ailleurs.** Quand un site ne dit pas l'usage d'une clé,
`rsa.GenerateKey(rand.Reader, 2048)` par exemple, l'outil ajoute une ligne
`caveat` et rapporte l'ambiguïté au lieu de trancher, parce qu'une cible de
migration que le code contredit coûte plus cher qu'une ligne à vérifier.

## Ce que ça fait

- **Détection statique par arbre syntaxique** (Tree-sitter) sur **Python,
  JavaScript, TypeScript, Go, Rust et Java**. Pas d'expression régulière : un
  appel est reconnu par sa position dans l'arbre, pas par sa forme dans le
  texte.
- **Inventaire de certificats X.509**, PEM et DER, avec extraction de la taille
  de clé : module RSA, courbe nommée, paramètres implicites RFC 8410.
- **Inventaire des bibliothèques cryptographiques** depuis les fichiers de
  dépendances (`Cargo.lock`, `package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `go.mod`/`go.sum`, `requirements.txt`, `poetry.lock`,
  `Pipfile.lock`, `pom.xml`, `gradle.lockfile`) et les SBOM CycloneDX JSON et
  SPDX JSON, avec la version telle qu'écrite et, quand une note de version
  officielle le dit, la version depuis laquelle la bibliothèque prend en charge
  un mécanisme post-quantique (ADR-035, ADR-036). Aucun verdict, aucun effet
  sur le code de sortie.
- **Terraform** : `aws_kms_key` (spécification et usage de clé),
  `tls_private_key` (algorithme, taille, courbe), Azure Key Vault
  (`azurerm_key_vault_key`) et GCP Cloud KMS (`google_kms_crypto_key`),
  valeurs littérales seulement (ADR-037, ADR-049). Seules les valeurs écrites
  sont lues.
- **Fichiers de configuration et Kubernetes** : nginx, Apache mod_ssl,
  `sshd_config` et `ssh_config`, OpenSSL `.cnf`, ConfigMap et annotations
  ingress-nginx, options TLS Traefik, certificats `cert-manager.io/v1`
  `Certificate` et annotations TLS `Ingress` (`nginx` / `alb`) (ADR-039,
  ADR-049). Aucun défaut du serveur n'est déduit.
- **Catégorie `protocol`** : versions SSL/TLS et SSH nommées par ces fichiers,
  et échanges de clés hybrides SSH `mlkem768x25519-sha256` et
  `sntrup761x25519-sha512` (ADR-038).
- **Quatre profils de conformité** - `anssi-2026` (ANSSI-PG-083),
  `nist-fips-203`, `bsi-tr-02102-1` et `cnsa-2.0` - qui ne disent pas la même
  chose du même code, un verdict par constat sur une échelle de six valeurs, et
  des **remédiations spécifiques au profil** avec citation datée du texte
  primaire sur les verdicts appelant une action (ADR-049).
- **Un contexte déclaré `pqc.toml`** : exposition, sensibilité, durées de
  Mosca, visée post-quantique, hybridation déclarée, priorités P1-P4
  (ADR-030, ADR-031, ADR-034).
- **Un mode progression (cliquet)** pour la CI : `--baseline` et
  `--fail-on new` (ADR-032, ADR-033).
- **Un dossier de preuve** rejouable (`pqc-scan evidence`) et des **signatures
  détachées post-quantiques** (`keygen`, `sign`, `verify`).
- **Sonde réseau optionnelle (`pqc-scan probe`)** : interrogation opt-in de
  points d'accès TLS 1.3/1.2 (dont groupes hybrides ML-KEM et certificat
  feuille) et SSH en Rust pur, évaluée par les mêmes profils et formats
  (ADR-048).
- **Agrégation multi-dépôts (`pqc-scan aggregate`)** : consolidation de
  plusieurs `report.json` et/ou dossiers `evidence/` en `text`, `json`,
  `html`, `csv` ou `cbom`, avec suivi de tendance `--previous` (ADR-047).
- **Six valeurs de `--format`** : texte, JSON, SARIF 2.1.0, CSV, un **rapport
  HTML interactif** autonome sans serveur avec feuille d'impression PDF
  (ADR-046), et un CBOM CycloneDX 1.6 (ADR-026). `ReportFormat` en déclare
  sept : `anssi-xml` est dans le modèle, pas encore dans la ligne de commande.
- **Un code de sortie qui est un contrat de CI** : `0` ne veut pas dire « rien
  ne s'est mal passé ».

## Modules

| Crate | Rôle | État |
|---|---|---|
| `pqc-core` | modèle de findings, traits de détection, codes d'erreur | interfaces |
| `pqc-rules` | table des algorithmes et profils de conformité (ADR-009, ADR-016) | registre, quatre profils |
| `pqc-scan` | inventaire cryptographique | Python, JS, TS, Go, Rust, Java, certificats, dépendances et SBOM, Terraform, configurations |

`pqc-sign-hybrid` (signature hybride ML-DSA + ECDSA P-384, ADR-044) est une
crate séparée, hors du workspace, compilée seulement avec la feature
`hybrid-signing` et Rust 1.87 ou plus récent.

Le workspace ne contient que ces trois crates. `pqc-migrate` (plan de migration,
ADR-014) et `pqc-compliance` (rapports DORA article 25, NIS2) sont des
intentions d'architecture, pas du code : aucune crate de ce nom n'existe dans le
workspace. Les deux noms se lisent ailleurs - un commentaire de `Cargo.toml`,
les ADR, des portées de commit acceptées par le hook `commit-msg` - mais aucun
n'est déclaré comme membre. Un membre déclaré mais absent fait échouer toute commande
cargo, hooks compris, donc on ne déclare que ce qui existe.

Les arbitrages d'architecture sont dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Prérequis

Rust 1.85 minimum, imposé par `x509-cert` et ses dépendances. Un job de CI
compile avec cette version exacte : le chiffre annoncé ici est vérifié, il n'est
pas déclaratif. La feature optionnelle `hybrid-signing` demande Rust 1.87 ou
plus récent.

Détails, pièges de plateforme et compilation hors ligne dans
[docs/BUILD.md](docs/BUILD.md).

### Installer un binaire publié

Chaque version publie cinq binaires - Linux x86_64 en glibc et en musl, macOS
Intel et Apple Silicon, Windows x86_64 - avec leur somme SHA-256 et une
nomenclature logicielle au format SPDX calculée depuis le même `Cargo.lock`.

```bash
tar -xzf pqc-scan-<version>-x86_64-unknown-linux-gnu.tar.gz
sha256sum --check pqc-scan-<version>-x86_64-unknown-linux-gnu.tar.gz.sha256
./pqc-scan-<version>-x86_64-unknown-linux-gnu/pqc-scan --help
```

La somme protège contre une altération en transit, pas contre un compromis du
dépôt. Les archives de la `v0.3.0` et le SBOM `pqc-suite.spdx.json` portent,
en plus de leur empreinte `.sha256`, deux signatures détachées post-quantiques
indépendantes :

| Signature | Référentiel | `key-id` | Clé publique |
|---|---|---|---|
| ML-DSA-87 | CNSA 2.0 | `7e4e499086aad216` | [`docs/release-signing-mldsa87.pub`](docs/release-signing-mldsa87.pub) |
| SLH-DSA-SHA2-192s | ANSSI, BSI | `192401f231b5829d` | [`docs/release-signing-slhdsa192s.pub`](docs/release-signing-slhdsa192s.pub) |

Les deux clés publiques sont aussi jointes aux fichiers de la publication.
`pqc-scan verify` lit la signature dans `<fichier>.sig` : copier d'abord la
signature voulue sous ce nom.

```bash
# Intégrité
sha256sum --check pqc-scan-0.3.0-x86_64-unknown-linux-gnu.tar.gz.sha256

# ML-DSA-87 (CNSA 2.0)
cp pqc-scan-0.3.0-x86_64-unknown-linux-gnu.tar.gz.mldsa87.sig pqc-scan-0.3.0-x86_64-unknown-linux-gnu.tar.gz.sig
pqc-scan verify --pub docs/release-signing-mldsa87.pub pqc-scan-0.3.0-x86_64-unknown-linux-gnu.tar.gz

# SLH-DSA-SHA2-192s (ANSSI, BSI)
cp pqc-scan-0.3.0-x86_64-unknown-linux-gnu.tar.gz.slhdsa192s.sig pqc-scan-0.3.0-x86_64-unknown-linux-gnu.tar.gz.sig
pqc-scan verify --pub docs/release-signing-slhdsa192s.pub pqc-scan-0.3.0-x86_64-unknown-linux-gnu.tar.gz
```

Comparer le `key-id` affiché avec celui du tableau. Le même procédé s'applique
aux autres archives et au SBOM. Une publication antérieure sans fichier
`.mldsa87.sig` ni `.slhdsa192s.sig` n'a pas été signée. Procédure complète :
[docs/SIGNING.md](docs/SIGNING.md).

`aarch64-unknown-linux-gnu` n'est pas publié. La cible compile, c'est la chaîne
de compilation croisée qui manque en intégration continue.

### Installer depuis les sources

```bash
git clone https://github.com/No-May/pqc-suite.git
cd pqc-suite
cargo install --path pqc-scan --locked                       # Rust 1.85+
cargo install --path pqc-scan --locked --features hybrid-signing   # Rust 1.87+
```

Le build par défaut refuse explicitement les clés et signatures hybrides
(format v2) ; il ne les traite jamais comme des signatures ML-DSA ou SLH-DSA.

## Utilisation

Les commandes ci-dessous supposent `pqc-scan` installé. Sans installation,
remplacer `pqc-scan` par `cargo run --bin pqc-scan --` depuis la racine du
dépôt.

```bash
pqc-scan chemin/vers/le/projet
pqc-scan --exclude target --exclude node_modules .
pqc-scan --format json --exclude vendor .
pqc-scan --format sarif . > pqc-scan.sarif
pqc-scan --format csv . > constats.csv
pqc-scan --format html . > rapport.html
pqc-scan --format cbom . > cbom.cdx.json
pqc-scan --anonymize --min-severity high .
```

`--format csv` sort une ligne plate par constat, avec la taille de clé éclatée
en `key_bits` et `named_curve` pour qu'un tableau croisé puisse grouper dessus.
Toute valeur commençant par `=`, `+`, `-` ou `@` est neutralisée : un tableur
évaluerait la cellule comme une formule à l'ouverture, et l'extrait vient d'un
code que quelqu'un d'autre a écrit (ADR-021).

Le rapport HTML ouvre sur trois chiffres : le nombre de **fichiers** touchés
(l'unité de chantier, pas le nombre de constats), le nombre de constats, et la
part de non-conformes écrite sur son dénominateur. Suit une répartition par
primitif à remplacer, qui est ce à partir de quoi une migration se chiffre. Voir
ADR-022, y compris pour ce que ces chiffres ne disent pas.

`--format html` (et `report.html` dans `pqc-scan evidence`) produit un tableau
de bord interactif autonome en un seul fichier, sans serveur ni ressource
externe (CSP stricte `default-src 'none'`, script vanilla JS statique sans
interpolation ni `innerHTML`, CSS inline) : en-tête KPI dirigeant, filtres et
recherche en direct, colonnes triables, détails dépliables (justification,
citation primaire, remédiation par profil, Mosca, extrait), inventaire des
bibliothèques repliable, bouton « Imprimer / PDF » et feuille `@media print`
optimisée pour l'export PDF (ADR-046). C'est le format qui se transmet ;
`--anonymize` s'y applique comme aux autres.

`--format cbom` sort un CBOM CycloneDX 1.6 : un composant
`cryptographic-asset` par primitif distinct, pas un par constat. C'est le format
qu'un outil de gestion de vulnérabilités sait ingérer, et la question à laquelle
il répond n'est pas « qu'as-tu trouvé, et où » mais « quelle cryptographie ce
système contient-il ». Le document n'écrit que les champs dont une source datée
énonce la valeur ; ADR-026 liste les omissions et leur raison.

`--anonymize` supprime les extraits de code et remplace les noms de fichiers par
leur index : c'est ce qui rend un rapport transmissible à un tiers.

`--profile` évalue chaque constat contre un référentiel et rend un verdict :
`non-compliant`, `undetermined`, `recommendation-not-met`, `transitional`,
`not-applicable` ou `compliant`, avec sa citation, sa base (`literal`,
`interpretation` ou `declared-context`), son échéance et, pour les verdicts
appelant une action (`non-compliant`, `transitional`,
`recommendation-not-met`), une remédiation spécifique au profil avec citation
datée du texte primaire (voir [docs/VERDICTS.md](docs/VERDICTS.md), ADR-049).
`--as-of` fixe la date d'évaluation des clauses datées. Les quatre profils intégrés ne disent pas la même chose du même
code - PG-083 refuse un ML-KEM-768 seul, FIPS 203 le normalise tel quel :

```bash
pqc-scan --profile anssi-2026 .
pqc-scan --profile nist-fips-203 .
pqc-scan --profile bsi-tr-02102-1 .
pqc-scan --profile cnsa-2.0 .
pqc-scan --profile cnsa-2.0 --as-of 2032-01-01 .
```

Au démarrage d'un scan, `pqc-scan` affiche la bannière ASCII `MAY-PQC` et sa
version sur la sortie d'erreur (`stderr`), uniquement si celle-ci est un terminal
interactif hors CI. Les rapports restent sur `stdout` et ne changent pas.
Pour désactiver la bannière, utiliser `--no-banner` ou définir `PQC_NO_BANNER=1`
(toute valeur non vide la désactive). Elle est en couleur, sauf si `NO_COLOR`
est défini ou si le terminal ne signale pas la prise en charge des couleurs ANSI.
Elle n'apparaît pas avec `--help`, `--version`, en cas d'erreur d'invocation
(code 2), ni pour les sous-commandes (`aggregate`, `evidence`, `keygen`,
`probe`, `sign`, `verify`).

Codes de sortie : `0` rien au-dessus de `--fail-on` et aucun verdict en échec,
`1` constats atteignant ce seuil ou verdict `non-compliant` ou `undetermined`,
`2` erreur d'invocation, `3` erreur de scan. Voir ADR-012 et ADR-016. Un verdict
`undetermined` fait échouer le run : un contrôle qui n'a pas pu s'appliquer ne
doit pas se déclarer satisfait.

`pqc-scan --help` liste les options.

### Contexte déclaré

Un `pqc.toml` à la racine du scan (ou `--context FICHIER`, ou `--no-context`
pour l'ignorer) déclare ce que le code ne dit pas, par composant : durée de
confidentialité (x) et de migration (y), `pq_targeted`, `exposure`
(`internet`, `internal`, `none`), `sensitivity` (texte libre) et
`sensitivity_level` (`public`, `internal`, `confidential`, `restricted`),
`hybrid_with` et `hybrid_paths`. La table `[risk]` fixe l'horizon CRQC z, sans
valeur par défaut, avec sa source. L'inégalité de Mosca x + y > z est calculée
pour les primitives cassées par Shor ; la priorité P1-P4 croise exposition et
niveau de sensibilité, et c'est une convention de pqc-scan, pas une norme.
Exemple commenté : [`examples/pqc.toml`](examples/pqc.toml). Schéma, effets sur
les verdicts et matrice : [docs/CONTEXT.md](docs/CONTEXT.md).

Un site hybride déclaré reste `undetermined` (base `declared-context`) et ne
fait pas échouer le run par défaut ; `--strict-declarations` le rend bloquant.

### Progression et cliquet en CI

```bash
pqc-scan --format json . > base.json           # sur la référence (ex. main)
pqc-scan --baseline base.json --fail-on new .   # cliquet pour la CI
```

`--baseline` classe chaque constat en nouveau, inchangé ou corrigé.
`--fail-on new` ne fait échouer que les constats nouveaux vulnérables au
quantique, non conformes ou indéterminés ; `--fail-on new-including-grover`
fait aussi échouer sur les nouveaux constats affaiblis par Grover. Convention
de l'outil : un nouveau constat cassé par Shor bloque même si son verdict est
`transitional`. Détails : [docs/BASELINE.md](docs/BASELINE.md). Workflows prêts
à copier, avec téléversement SARIF ou artefacts et dossier de preuve :
[`examples/ci/github-actions-ratchet.yml`](examples/ci/github-actions-ratchet.yml)
et [`examples/ci/gitlab-ci-ratchet.yml`](examples/ci/gitlab-ci-ratchet.yml).

### Dossier de preuve pour un audit

```bash
pqc-scan evidence --out preuve/ --as-of 2026-12-18 --profile anssi-2026 --context examples/pqc.toml examples/demo
```

Écrit `report.json`, `report.sarif`, `report.html`, `cbom.cdx.json` et
`manifest.json` : version et SHA-256 du binaire, empreinte des règles, profil,
date `--as-of`, SHA-256 de chaque fichier scanné, du contexte déclaré et de
chaque rapport, et une correspondance réglementaire. À entrées égales, avec
`--as-of`, le manifeste est identique à l'octet. La section réglementaire dit
« relevant to », jamais « conforme » : elle relie les constats aux obligations
de la directive NIS 2 (article 21(2)(h)), du règlement d'exécution (UE)
2024/2690 (annexe, points 9.1 et 9.2), de DORA (article 9(2)) et du RTS (UE)
2024/1774. Voir ADR-040 dans `docs/ARCHITECTURE.md`.

### Signature post-quantique

```bash
pqc-scan keygen --algorithm ml-dsa-87 --out preuve-signing     # ou ml-dsa-65 (défaut)
pqc-scan keygen --algorithm slh-dsa-sha2-192s --out preuve-slh # ou slh-dsa-sha2-128s, -256s
pqc-scan sign   --key preuve-signing.key preuve/manifest.json
pqc-scan verify --pub preuve-signing.pub preuve/manifest.json
```

Signatures détachées ML-DSA (FIPS 204) et SLH-DSA (FIPS 205, jeux SHA2 « s »),
écrites dans `<fichier>.sig`. Avec la feature `hybrid-signing` (Rust 1.87+),
`--algorithm ml-dsa-65+ecdsa-p384` ou `ml-dsa-87+ecdsa-p384` produit une
signature hybride, valide seulement si les deux moitiés le sont. Formats,
choix d'algorithme par référentiel et limites :
[docs/SIGNING.md](docs/SIGNING.md).

### Sonde réseau optionnelle (TLS / SSH)

```bash
pqc-scan probe tls://example.com:443 ssh://bastion.example.com:22 --profile anssi-2026
pqc-scan probe --format html tls://example.com:443 > probe.html
```

Sous-commande strictement opt-in (ADR-048) en Rust pur (`std::net::TcpStream`,
zéro dépendance réseau ajoutée) : détecte la version TLS 1.3/1.2 négociée, le
groupe `key_share` (dont les hybrides `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024` et HelloRetryRequest), le certificat
X.509 feuille, ainsi que `kex_algorithms` (dont `mlkem768x25519-sha256` et
`sntrup761x25519-sha512@openssh.com`) et `server_host_key_algorithms` SSH. Le
scan statique par défaut reste 100 % hors ligne.

### Agrégation multi-dépôts

```bash
pqc-scan aggregate --format html repo-a/report.json repo-b/evidence/ > synthese.html
pqc-scan aggregate --format json --previous hier.json repo-a/report.json repo-b/evidence/ > aujourd-hui.json
```

Consolide plusieurs `report.json` et/ou dossiers `evidence/` en une vue
unifiée (`text`, `json` au schéma `pqc-scan-aggregate/1`, `html`, `csv` avec
colonne `source`, `cbom` CycloneDX 1.6), avec inventaire des bibliothèques
dédupliqué, avertissements si les profils ou dates `--as-of` divergent, et
suivi de tendance `--previous` (nouveaux / résolus par verdict et par dépôt ;
ADR-047).

## Contrôles locaux

```bash
scripts/security-scan.sh          # secrets, dépendances, analyse statique
scripts/security-scan.sh --full   # ajoute le scan de tout l'historique Git
scripts/check-action-pins.sh      # actions GitHub épinglées par SHA
scripts/verify-offline.sh <bin>   # vérifie l'absence d'appels réseau (Linux)
```

Un outil absent du PATH fait échouer `security-scan.sh` : un contrôle qui ne
tourne pas ne doit pas se déclarer satisfait.

## Limites connues

Un outil d'inventaire cryptographique est jugé sur ce qu'il rate autant que sur
ce qu'il trouve. Ce qui suit est à jour ; les arbitrages correspondants sont
dans `docs/ARCHITECTURE.md`.

- **Les seuils datés dépendent de la date et de la taille connue.** Pour
  ANSSI-PG-083, un module RSA, DH ou DSA de 2048 bits est `transitional`
  jusqu'au 2030-12-31 puis `non-compliant` à partir de 2031, selon `--as-of`.
  Quand la taille n'est pas écrite, ou quand la clause dépend d'une durée de
  vie attendue qui n'est pas déclarée, le verdict sort en `undetermined`
  plutôt que d'être deviné.
- **Un profil `custom:<id>` n'est pas évalué.** Le chargement d'un profil depuis
  un fichier n'existe pas : le scan tourne, l'inventaire sort, et le rapport dit
  qu'aucune conformité n'a été évaluée.
- **`Severity::Critical` n'est jamais émis.** Il est réservé aux données à
  exigence de confidentialité longue, qu'un détecteur statique ne connaît pas.
- **La couverture des schémas de signature est finie.** RSA, ECDSA, DSA,
  Ed25519, Ed448, ML-DSA et SLH-DSA. Un schéma absent de la table ne produit
  aucun constat, et c'est un silence, pas une erreur visible.
- **La taille de clé n'est lue que lorsqu'elle est écrite.** Le module RSA et
  la courbe nommée sont lus dans les certificats (ADR-018), dans un entier
  littéral du code source (`key_size=2048`, `modulusLength: 2048`,
  `rsa.GenerateKey(rand.Reader, 1024)`) et dans les valeurs littérales de
  Terraform. Une taille calculée ou passée par une variable n'est pas rapportée.
- **Les imports ne sont pas résolus.** Un objet local nommé `crypto` portant une
  méthode `createHash` produit un faux constat.
- **Un algorithme nommé par une variable est invisible.**
  `createHash(config.digest)` ne produit rien : rapporter une valeur que le
  fichier ne contient pas serait une invention.
- **ANSSI-XML n'est pas implémenté.** Il est déclaré dans `ReportFormat` ; la
  ligne de commande ne le propose pas. Les formats disponibles sont `text`,
  `json`, `sarif` (ADR-017), `csv` (ADR-021), `html` (ADR-020) et `cbom`
  (ADR-026). Pas de XLSX : la dépendance ne se justifie pas face au CSV.
- **La couverture d'analyse est comptée, pas pondérée.** Le rapport dit combien
  de fichiers aucun détecteur n'a ouverts, et par extension - « 412 fichiers
  `.go` non analysés ». Pas de pourcentage : le dénominateur serait arbitraire
  (une image compte-t-elle ? un fichier de verrouillage ?) et le chiffre en
  dirait plus sur la forme du dépôt que sur le scan (ADR-023).
- **Les répertoires de métadonnées VCS sont écartés du décompte.** `.git`,
  `.hg` et `.svn` ne sont ni analysés ni comptés comme non analysés : un dépôt
  aux objets non compressés y met des milliers de fichiers sans extension, et
  la ligne de couverture, qui est justement celle qui doit rester lisible,
  devient illisible. Les nommer comme racine du scan reste possible.
- **Non couverts** : inspection mémoire, capture passive de trafic réseau
  (seule la sonde active opt-in `pqc-scan probe` interroge un point d'accès
  TLS/SSH désigné), `java.security`, CloudFormation, et tout langage autre que
  les six listés plus haut. Les fichiers de dépendances ne donnent que les
  bibliothèques nommées, pas ce que l'application négocie réellement.

## Comment ce projet est tenu

Une règle structure tout le reste : **une affirmation non vérifiée devient
fausse tôt ou tard sans que personne le remarque.** Elle a des conséquences
visibles dans le code.

- Toute référence à une norme cite une **édition datée**, et un test le vérifie.
- Tout contrôle « rien à faire » **échoue** au lieu de passer : le scan de
  sécurité local échoue si un outil manque, le job de synthèse échoue si la
  liste des résultats amont est vide, et un auto-test vérifie que la
  configuration de détection de secrets voit encore un secret posé devant elle.
- Un détecteur ne rapporte que ce que le fichier **nomme littéralement**. La
  sous-détection est la défaillance choisie ; l'invention ne l'est pas.
- Toute référence d'action GitHub est **épinglée par SHA**, et
  `scripts/check-action-pins.sh` refuse la régression. Pas de compte annoncé
  ici : un chiffre juste le jour où on l'écrit est faux au commit suivant, et
  c'est le script qui doit porter la garantie.

Le détail des arbitrages est dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
sous forme de décisions datées avec leurs alternatives rejetées.

## Contribuer

```bash
git clone https://github.com/No-May/pqc-suite.git
cd pqc-suite
scripts/setup-hooks.sh
```

`setup-hooks.sh` positionne `core.hooksPath` et signale les outils manquants.
Sans cette commande, aucun contrôle local n'est actif : `core.hooksPath` n'est
pas transporté par `git clone`.

Branche puis pull request, y compris en solo : le push direct sur `main` est
refusé par la ruleset serveur et par les hooks locaux.

[CONTRIBUTING.md](CONTRIBUTING.md) dit ce qui fait refuser une modification.
Voir aussi [docs/GOVERNANCE.md](docs/GOVERNANCE.md) et
[docs/SECURITY.md](docs/SECURITY.md). Le signalement privé des vulnérabilités
n'est pas encore activé sur le dépôt ; `docs/SECURITY.md` décrit le canal prévu.

## Licence

AGPL-3.0-only.
