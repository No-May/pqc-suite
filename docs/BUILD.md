# Compilation

## Prerequis

| | Version | Pourquoi cette version |
| --- | --- | --- |
| Rust | **1.85 minimum** | imposee par `x509-cert`, `der` et `hashbrown`. Un job de CI compile avec cette version exacte, faute de quoi le chiffre annonce deviendrait faux en silence. |
| Toolchain de developpement | 1.98.0 | epinglee par `rust-toolchain.toml`. C'est la version qui produit le formatage et les avertissements de reference ; une autre peut compiler mais diverger sur `cargo fmt`. |
| Compilateur C | requis | les grammaires Tree-sitter embarquent du C genere. `cc` sur Linux et macOS, les outils de build MSVC sur Windows. |

Aucun acces reseau n'est necessaire a l'execution. Il l'est a la compilation,
pour telecharger les crates.

## Compiler

```bash
git clone git@github.com:No-May/pqc-suite.git
cd pqc-suite
cargo build --release --bin pqc-scan
```

Le binaire sort dans `target/release/pqc-scan`.

Pour un environnement hors ligne ou sous contrainte, figer les dependances
d'abord :

```bash
cargo vendor > .cargo/config.toml   # sur une machine connectee
cargo build --release --offline --locked
```

## Verifier avant de proposer une modification

```bash
cargo fmt --all --check
cargo test --workspace
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features
cargo deny check
scripts/security-scan.sh
```

`scripts/security-scan.sh` echoue si un outil manque du PATH. Ce n'est pas une
severite excessive : un scan qui annonce « aucun probleme » alors qu'une partie
des controles n'a pas tourne affirme une couverture qu'il n'a pas.

Outils attendus : `gitleaks`, `actionlint`, `cargo-audit`, `cargo-deny`,
`semgrep`, et `trufflehog` pour `--full`.

## Plateformes

Compile et teste en integration continue sur Linux, macOS et Windows.

Les binaires publies couvrent cinq cibles : `x86_64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`,
`x86_64-pc-windows-msvc`.

**`aarch64-unknown-linux-gnu` n'est pas publie.** La compilation croisee vers
cette cible demande soit un runner ARM, soit une chaine croisee dans un
conteneur, et aucun des deux n'est en place. Le compiler soi-meme fonctionne ;
c'est la publication d'un binaire qui manque, pas le support de la plateforme.

## Verifier un binaire publie

```bash
sha256sum --check pqc-scan-<version>-<cible>.tar.gz.sha256
```

La somme protege contre une alteration en transit. Elle ne protege pas contre un
compromis du depot : le projet ne porte pas encore de cle de signature, et
`docs/SECURITY.md` le dit plutot que de laisser croire l'inverse.

Chaque publication porte aussi une nomenclature logicielle au format SPDX
(`pqc-suite.spdx.json`), calculee depuis le meme `Cargo.lock` que les binaires.

## Pieges connus

**Windows, `link.exe`.** Git Bash place `/usr/bin` en tete du PATH et y fournit
le `link` des coreutils GNU, qui masque celui de MSVC. Le message est trompeur :
`link: extra operand`. Epingler le linker MSVC dans
`%USERPROFILE%\.cargo\config.toml`, hors du depot.

**`rust-toolchain.toml`.** Il epingle 1.98.0. Un environnement qui ne peut pas
telecharger cette version doit deplacer le fichier avant d'appeler cargo, et le
remettre ensuite.

**Compilation lente au premier build.** Les cinq grammaires Tree-sitter
compilent du C. Les builds suivants sont incrementaux.
