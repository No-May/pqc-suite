# PQC-Suite

Inventaire cryptographique et evaluation de conformite post-quantique, pour du
code source et des certificats X.509.

**Hors ligne par construction** : aucun appel reseau, aucune telemetrie, aucun
compte, aucune donnee envoyee nulle part. La feature `network` refuse de
compiler seule, et un job de CI trace un scan complet pour verifier qu'aucune
socket ne s'ouvre - parce qu'une affirmation de ce genre qui n'est pas testee
devient fausse tot ou tard sans que personne le remarque.

Sortie reelle sur les fixtures du depot, reproductible telle quelle :

```
$ pqc-scan --profile anssi-2026 pqc-scan/tests/fixtures
...
pqc-scan/tests/fixtures/legacy_crypto.go:25:12: high: RSA-KEY-TRANSPORT [2048 bits] (score 75)
  anssi-2026: non-compliant
  key, _ := rsa.GenerateKey(rand.Reader, 2048)
  migrate to ML-KEM-768 hybridised with ECDH
  caveat: key generation does not state the usage; confirm against the signing or decryption call
...
75 findings: 54 high, 21 informational
anssi-2026: 54 non-compliant, 0 undetermined, 20 recommendation-not-met, 0 not-applicable, 1 compliant
coverage: 20 file(s) opened, 0 not analysed
```

Deux lignes portent l'essentiel.

**Le `caveat`.** `rsa.GenerateKey` produit une cle que l'appelant utilisera pour
signer ou pour dechiffrer ; le site d'appel ne le dit pas. L'outil rapporte
l'ambiguite au lieu de trancher, parce qu'une cible de migration que le code
contredit coute plus cher qu'une ligne a verifier.

**La derniere ligne.** Elle dit ce que le scan **n'a pas ouvert**, par extension
de fichier. Un tableau de constats vide se lit de deux facons - « il n'y a
rien » et « personne n'a regarde » - et seule cette ligne les separe. Sur les
fixtures, aucun fichier n'echappe aux detecteurs. Sur un depot reel, le second
terme domine et se detaille par extension : manifestes, documentation et
fichiers sans extension ne sont revendiques par aucun detecteur. Le chiffre
n'est pas reproduit ici, il change a chaque commit ; il se lit en fin de scan.

## Ce que ca fait

- **Detection statique par arbre syntaxique** (Tree-sitter) sur **Python,
  JavaScript, TypeScript, Go, Rust et Java**. Pas d'expression reguliere : un
  appel est reconnu par sa position dans l'arbre, pas par sa forme dans le
  texte.
- **Inventaire de certificats X.509**, PEM et DER, avec extraction de la taille
  de cle : module RSA, courbe nommee, parametres implicites RFC 8410.
- **Fichiers de configuration et Terraform** : versions de protocole, groupes
  d'echange de cles et cles d'hote nommes par nginx, Apache, OpenSSH, OpenSSL,
  Kubernetes et Traefik, cles declarees en Terraform (ADR-037, ADR-038,
  ADR-039). Seules les valeurs ecrites sont lues.
- **Deux referentiels de conformite** - ANSSI-PG-083 et NIST FIPS 203 - qui ne
  disent pas la meme chose du meme code, et un verdict par constat sur une
  echelle de cinq valeurs.
- **Six valeurs de `--format`** : texte, JSON, SARIF 2.1.0, CSV, un rapport
  HTML autonome imprimable, et un CBOM CycloneDX 1.6 (ADR-026). `ReportFormat`
  en declare sept : `anssi-xml` est dans le modele, pas encore dans la ligne de
  commande.
- **Un code de sortie qui est un contrat de CI** : `0` ne veut pas dire « rien
  ne s'est mal passe ».

## Modules

| Crate | Role | Etat |
|---|---|---|
| `pqc-core` | modele de findings, traits de detection, codes d'erreur | interfaces |
| `pqc-rules` | table des algorithmes et profils de conformite (ADR-009, ADR-016) | registre, quatre profils |
| `pqc-scan` | inventaire cryptographique (sources, certificats) | Python, JS, TS, Go, Rust, Java, certificats |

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
pas declaratif.

Details, pieges de plateforme et compilation hors ligne dans
[docs/BUILD.md](docs/BUILD.md).

### Installer un binaire publie

Chaque version publie cinq binaires - Linux x86_64 en glibc et en musl, macOS
Intel et Apple Silicon, Windows x86_64 - avec leur somme SHA-256 et une
nomenclature logicielle au format SPDX calculee depuis le meme `Cargo.lock`.

```bash
tar -xzf pqc-scan-0.2.0-x86_64-unknown-linux-gnu.tar.gz
sha256sum --check pqc-scan-0.2.0-x86_64-unknown-linux-gnu.tar.gz.sha256
./pqc-scan-0.2.0-x86_64-unknown-linux-gnu/pqc-scan --help
```

La somme protege contre une alteration en transit, pas contre un compromis du
depot : il n'y a pas encore de cle de signature, et `docs/SECURITY.md` le dit
plutot que de laisser croire l'inverse.

`aarch64-unknown-linux-gnu` n'est pas publie. La cible compile, c'est la chaine
de compilation croisee qui manque en integration continue.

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

`--format html` produit un fichier autonome : CSS inline, aucune police
distante, aucun script, une feuille `@media print` qui bascule en encre sur
blanc pour l'impression ou l'export PDF. C'est le format qui se transmet ;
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
`not-applicable` ou `compliant`, avec sa citation, sa base (`literal` ou
`interpretation`) et son echeance (voir [docs/VERDICTS.md](docs/VERDICTS.md)).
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

Un `pqc.toml` a la racine (ou `--context FICHIER`) declare, par composant,
la visee post-quantique, les durees de Mosca et l'exposition : voir
[docs/CONTEXT.md](docs/CONTEXT.md).

### Progression et cliquet en CI

`--baseline rapport.json --fail-on new` ne fait echouer que les constats
nouveaux : voir [docs/BASELINE.md](docs/BASELINE.md) (exemple GitHub Actions).

### Dossier de preuve pour un audit

```bash
pqc-scan evidence --out preuve/ --as-of 2026-12-14 --profile anssi-2026 ./src
```

Produit les rapports et un `manifest.json` rejouable (binaire, regles, date,
SHA-256 de chaque fichier). La section reglementaire dit « relevant to », jamais
« conforme » : voir ADR-040 dans `docs/ARCHITECTURE.md`.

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

- **Les regles datees de l'ANSSI ne sont pas modelisees.** Module RSA d'au moins
  3072 bits a partir de 2031, securite post-quantique visee au-dela du 1er
  janvier 2030 : ces seuils demandent la taille de cle et la duree de vie
  attendue du systeme, que le scan n'a pas. Les verdicts concernes sortent en
  `undetermined` plutot que d'etre devines.
- **Un profil `custom:<id>` n'est pas evalue.** Le chargement d'un profil depuis
  un fichier n'existe pas : le scan tourne, l'inventaire sort, et le rapport dit
  qu'aucune conformite n'a ete evaluee.
- **`Severity::Critical` n'est jamais emis.** Il est reserve aux donnees a
  exigence de confidentialite longue, qu'un detecteur statique ne connait pas.
- **La couverture des schemas de signature est finie.** RSA, ECDSA, DSA,
  Ed25519, Ed448, ML-DSA et SLH-DSA. Un schema absent de la table ne produit
  aucun constat, et c'est un silence, pas une erreur visible.
- **La taille de cle n'est extraite que des certificats.** Le module RSA et la
  courbe nommee sont lus et rapportes (ADR-018) ; un `key_size=2048` ecrit dans
  du code source ne l'est pas encore.
- **Aucun seuil date n'est applique.** La taille est rapportee, pas encore
  confrontee a une regle : le module RSA d'au moins 3072 bits a partir de 2031
  demande en plus une duree de vie attendue, que la ligne de commande ne sait
  pas recevoir.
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
- **Non couverts** : fichiers de configuration, manifestes de dependances,
  inspection memoire, et tout langage autre que les six listes plus haut.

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
[docs/SECURITY.md](docs/SECURITY.md). Le depot etant prive, il n'y a pas encore
de canal de signalement de vulnerabilite ouvert : GitHub ne propose le
signalement prive que sur les depots publics.

## Licence

AGPL-3.0-only.
