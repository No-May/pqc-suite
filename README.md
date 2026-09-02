# PQC-Suite

Outillage d'inventaire, de migration et de conformite cryptographique
post-quantique. Fonctionne integralement hors ligne : aucun appel reseau, aucune
telemetrie, aucun compte.

Etat : interfaces, base de connaissances cryptographique, detection statique
Python / JavaScript / TypeScript, inventaire de certificats X.509, et une ligne
de commande utilisable.

## Modules

| Crate | Role | Etat |
|---|---|---|
| `pqc-core` | modele de findings, traits de detection, codes d'erreur | interfaces |
| `pqc-scan` | inventaire cryptographique (sources, certificats, dependances) | sources Python/JS/TS, certificats |
| `pqc-migrate` | plan de migration et analyse d'impact (ADR-014) | a venir |
| `pqc-compliance` | rapports ANSSI, DORA article 25, NIS2 | a venir |
| `pqc-rules` | table des algorithmes et profils de conformite (ADR-009, ADR-016) | registre, deux profils |

Les arbitrages d'architecture sont dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Prerequis

Rust 1.85 minimum, impose par `x509-cert` et ses dependances. Le toolchain de
developpement est epingle dans `rust-toolchain.toml` ; un job de CI verifie que
le workspace compile bien avec la version minimale annoncee.

Outillage de securite, requis pour que les hooks soient actifs :
`gitleaks`, `cargo-audit`, `cargo-deny`, `trufflehog`, `semgrep`.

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
cargo run --bin pqc-scan -- --format json --exclude vendor .
cargo run --bin pqc-scan -- --format sarif . > pqc-scan.sarif
cargo run --bin pqc-scan -- --format csv . > constats.csv
cargo run --bin pqc-scan -- --format html . > rapport.html
cargo run --bin pqc-scan -- --anonymize --min-severity high .
```

`--format csv` sort une ligne plate par constat, avec la taille de cle eclatee
en `key_bits` et `named_curve` pour qu'un tableau croise puisse grouper dessus.
Toute valeur commencant par `=`, `+`, `-` ou `@` est neutralisee : un tableur
evaluerait la cellule comme une formule a l'ouverture, et l'extrait vient d'un
code que quelqu'un d'autre a ecrit (ADR-021).

`--format html` produit un fichier autonome : CSS inline, aucune police
distante, aucun script, une feuille `@media print` qui bascule en encre sur
blanc pour l'impression ou l'export PDF. C'est le format qui se transmet ;
`--anonymize` s'y applique comme aux autres.

`--anonymize` supprime les extraits de code et remplace les noms de fichiers par
leur index : c'est ce qui rend un rapport transmissible a un tiers.

`--profile` evalue chaque constat contre un referentiel et rend un verdict :
`non-compliant`, `undetermined`, `recommendation-not-met`, `not-applicable` ou
`compliant`. Les deux profils integres ne disent pas la meme chose du meme
code - PG-083 refuse un ML-KEM-768 seul, FIPS 203 le normalise tel quel :

```bash
cargo run --bin pqc-scan -- --profile anssi-2026 .
cargo run --bin pqc-scan -- --profile nist-fips-203 .
```

Codes de sortie : `0` rien au-dessus de `--fail-on` et aucun verdict en echec,
`1` constats atteignant ce seuil ou verdict `non-compliant` ou `undetermined`,
`2` erreur d'invocation, `3` erreur de scan. Voir ADR-012 et ADR-016. Un verdict
`undetermined` fait echouer le run : un controle qui n'a pas pu s'appliquer ne
doit pas se declarer satisfait.

`pqc-scan --help` liste les options.

## Controles locaux

```bash
scripts/security-scan.sh          # secrets, dependances, analyse statique
scripts/security-scan.sh --full   # ajoute le scan de tout l'historique Git
scripts/check-action-pins.sh      # actions GitHub epinglees par SHA
scripts/verify-offline.sh <bin>   # verifie l'absence d'appels reseau (Linux)

Un outil absent du PATH fait echouer `security-scan.sh` : un controle qui ne
tourne pas ne doit pas se declarer satisfait.
```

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
- **ANSSI-XML et le resume executif ne sont pas implementes.** Ils sont declares
  dans `ReportFormat` ; la ligne de commande ne les propose pas. Les formats
  disponibles sont `text`, `json`, `sarif` (ADR-017), `csv` (ADR-021) et `html`
  (ADR-020). Pas de XLSX : la dependance ne se justifie pas face au CSV.
- **Non couverts** : fichiers de configuration, manifestes de dependances,
  inspection memoire, langages autres que Python, JavaScript et TypeScript.

## Contribution

Branche puis pull request, y compris en solo. Push direct sur `main` refuse par
la ruleset serveur et par les hooks locaux. Messages de commit au format
Conventional Commits.

Voir [docs/GOVERNANCE.md](docs/GOVERNANCE.md) et
[docs/SECURITY.md](docs/SECURITY.md).

## Licence

AGPL-3.0-only.
