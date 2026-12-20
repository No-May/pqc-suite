# Progression et cliquet : `--baseline`

Comparer un scan au precedent, classer chaque constat en **nouveau**,
**inchange** ou **corrige**, et ne faire echouer la CI que sur ce qu'un
changement introduit. Decisions : ADR-032 (empreintes) et ADR-033 (baseline,
`--fail-on new`) dans `docs/ARCHITECTURE.md`.

## Empreintes (ADR-032)

Chaque constat du rapport JSON porte `fingerprint` :

```text
fp1:<FNV-1a 64 bits, 16 hex>:<rang>
```

- Entree du hachage : detecteur, primitive, chemin **relatif a la racine du
  scan** (separateur `/`), extrait de source avec les blancs compactes.
- Ni ligne ni colonne : deplacer du code, ajouter des lignes au-dessus ou
  reindenter ne change pas l'empreinte. Scanner le meme arbre depuis un autre
  repertoire non plus.
- Deux sites identiques dans un fichier sont distingues par leur rang dans
  l'ordre de lecture (`:1`, `:2`...). Ajouter un site identique *au-dessus*
  d'un autre fait apparaitre le dernier rang comme nouveau ; le compte reste
  juste.
- Ce qui change l'empreinte : renommer ou deplacer le fichier, modifier
  l'appel lui-meme. C'est voulu : c'est un autre constat.
- FNV-1a n'est pas cryptographique et n'a pas a l'etre (entree : votre propre
  rapport ; une collision fusionne deux constats dans un compte).
- Sous `--anonymize`, extraits et noms de fichiers sont remplaces : les
  empreintes ne sont stables qu'entre deux scans faits dans le meme mode, et
  l'index anonyme d'un fichier change si des fichiers sont ajoutes.

SARIF publie aussi l'empreinte dans `partialFingerprints.pqcScanFingerprint/v1`.

## Utilisation

```sh
pqc-scan --format json . > base.json           # sur la reference (ex. main)
pqc-scan --baseline base.json .                 # nouveau / inchange / corrige
pqc-scan --baseline base.json --fail-on new .   # cliquet pour la CI
```

- `--baseline FICHIER` : un rapport `--format json` de pqc-scan (lecteur JSON
  interne, limite de 64 Mo et de profondeur 64). Un rapport anterieur aux
  empreintes est refuse (code 2) : rescanner la reference.
- `--fail-on new-including-grover` (exige `--baseline`) : comme `new`, et
  fait aussi echouer le run pour un constat **nouveau** portant sur une
  primitive affaiblie par Grover (AES-128, 3DES...), meme si son verdict n'est
  ni non conforme ni indetermine. Option pour les equipes strictes.
- `--fail-on new` (exige `--baseline`) : les nouveaux constats affaiblis par
  Grover ne bloquent pas par defaut, sauf si leur verdict est non conforme ou
  indetermine (SHA-1, MD5...) : code 1 seulement si un constat
  **nouveau** est vulnerable au quantique (primitive cassee par Shor), ou a un
  verdict `non-compliant` ou `undetermined`. Les constats inchanges ne font
  plus echouer le run : c'est le principe du cliquet, la dette existante est
  suivie par la serie de progression.
- **Convention de l'outil** : un constat nouveau casse par Shor bloque meme
  si son verdict est `transitional`. Ce n'est pas une exigence du
  referentiel, qui tolere l'algorithme jusqu'a son echeance, mais un choix de
  l'outil pour ne pas laisser grossir la dette (ADR-033). Le run le signale
  sur la sortie d'erreur.

## Sites hybrides declares

Un constat **nouveau** dont le verdict est indetermine seulement parce qu'il
repose sur une declaration (site hybride declare, ADR-034) ne fait pas echouer
`--fail-on new` par defaut, meme si sa moitie classique est cassee par Shor.
`--strict-declarations` le rend bloquant. La mention « relies on declaration -
not verified by the scanner » et le comptage sont ceux de `docs/CONTEXT.md`.

## Sorties

- JSON : `fingerprint` toujours ; avec `--baseline`, `baselineStatus` par
  constat, objet `baseline` (`new`, `unchanged`, `fixed`, `fixedFindings`) et
  `progress.history` (`asOf`, `findings`, `nonCompliant`). La serie est
  reprise de la baseline et prolongee (100 points au plus) : passer le rapport
  precedent comme baseline suffit a garder l'historique.
- texte : `baseline: new|unchanged` par constat, une ligne de comptes et une
  ligne `progress: 2026-11-01 40 (12 non-compliant) -> ...`.
- HTML : section « Progress » (comptes et tableau de la serie).
- SARIF : `result.baselineState` (`new` / `unchanged`, SARIF 2.1.0 `3.27.24) et
  `runs[0].properties.baseline`.
- CSV : colonnes `fingerprint` et `baseline_status` ajoutees en fin de ligne.
- CBOM : `metadata.properties` `pqc-scan:baseline-*`.

Sans `--baseline`, seules les empreintes (JSON, SARIF) sont ajoutees.

## Exemple GitHub Actions

A copier dans `.github/workflows/pqc.yml`. Il scanne la branche cible pour
obtenir la baseline, scanne la PR avec `--fail-on new`, puis televerse le
SARIF dans l'onglet Security (code scanning). Comme dans la CI du depot, les
actions sont epinglees par SHA de commit complet, avec la version en commentaire.

```yaml
name: pqc-scan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # televersement SARIF

jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0

      - name: Installer pqc-scan
        run: cargo install --locked --git https://github.com/No-May/pqc-suite pqc-scan

      - name: Baseline (branche cible)
        if: github.event_name == 'pull_request'
        run: |
          git worktree add ../base "origin/$GITHUB_BASE_REF"
          # code 1 attendu si la reference a deja des constats : seul le JSON compte
          pqc-scan --format json ../base > baseline.json || [ $? -eq 1 ]

      - name: Scan avec cliquet
        if: github.event_name == 'pull_request'
        run: |
          pqc-scan --format sarif --baseline baseline.json . > pqc.sarif || true
          pqc-scan --baseline baseline.json --fail-on new .

      - name: Scan complet (main)
        if: github.event_name == 'push'
        run: pqc-scan --format sarif . > pqc.sarif || [ $? -eq 1 ]

      - name: Televerser le SARIF
        if: always() && hashFiles('pqc.sarif') != ''
        uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        with:
          sarif_file: pqc.sarif
          category: pqc-scan
```

Le chemin de la baseline (`../base`) differe de celui du scan (`.`) : les
empreintes utilisant des chemins relatifs a la racine, la comparaison reste
valable. Un `pqc.toml` present dans les deux arbres s'applique a chacun.
