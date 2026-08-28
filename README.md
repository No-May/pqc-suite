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
| `pqc-rules` | table des algorithmes, compilee (ADR-009) | registre |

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
cargo run --bin pqc-scan -- --anonymize --min-severity high .
```

`--anonymize` supprime les extraits de code et remplace les noms de fichiers par
leur index : c'est ce qui rend un rapport transmissible a un tiers.

Codes de sortie : `0` rien au-dessus de `--fail-on`, `1` constats atteignant ce
seuil, `2` erreur d'invocation, `3` erreur de scan. Voir ADR-012.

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

- **`--profile` n'a aucun effet sur les verdicts.** Le profil est enregistre
  dans le rapport, mais aucun moteur de conformite ne l'applique encore. Un scan
  `nist-fips-203` rend le meme resultat qu'un scan `anssi-2026`.
- **`Severity::Critical` n'est jamais emis.** Il est reserve aux donnees a
  exigence de confidentialite longue, qu'un detecteur statique ne connait pas.
- **Ed25519 n'est pas reconnu.** Ni la table des algorithmes ni la table d'OID
  ne le portent : un certificat Ed25519 ne produit aucun constat.
- **La taille de cle n'est pas extraite.** Le rapport dit « RSA », pas
  « RSA-2048 ». Sans consequence sur le verdict aujourd'hui, bloquant le jour ou
  les seuils dates de l'ANSSI seront appliques.
- **Les imports ne sont pas resolus.** Un objet local nomme `crypto` portant une
  methode `createHash` produit un faux constat.
- **Un algorithme nomme par une variable est invisible.**
  `createHash(config.digest)` ne produit rien : rapporter une valeur que le
  fichier ne contient pas serait une invention.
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
