# PQC-Suite

Outillage d'inventaire, de migration et de conformite cryptographique
post-quantique. Fonctionne integralement hors ligne : aucun appel reseau, aucune
telemetrie, aucun compte.

Etat : interfaces, base de connaissances cryptographique et detection
statique Python, JavaScript et TypeScript.

## Modules

| Crate | Role | Etat |
|---|---|---|
| `pqc-core` | modele de findings, traits de detection, codes d'erreur | interfaces |
| `pqc-scan` | inventaire cryptographique (sources, certificats, dependances) | sources Python, JS, TS |
| `pqc-migrate` | assistance a la migration RSA/ECDSA vers ML-KEM/ML-DSA | a venir |
| `pqc-compliance` | rapports ANSSI, DORA article 25, NIS2 | a venir |
| `pqc-rules` | table des algorithmes, compilee (ADR-009) | registre |

Les arbitrages d'architecture sont dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Prerequis

Rust 1.76 minimum. Le toolchain est epingle dans `rust-toolchain.toml`.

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

## Controles locaux

```bash
scripts/security-scan.sh          # secrets, dependances, analyse statique
scripts/security-scan.sh --full   # ajoute le scan de tout l'historique Git
scripts/verify-offline.sh <bin>   # verifie l'absence d'appels reseau (Linux)
```

## Contribution

Branche puis pull request, y compris en solo. Push direct sur `main` refuse par
la ruleset serveur et par les hooks locaux. Messages de commit au format
Conventional Commits.

Voir [docs/GOVERNANCE.md](docs/GOVERNANCE.md) et
[docs/SECURITY.md](docs/SECURITY.md).

## Licence

AGPL-3.0-only.
