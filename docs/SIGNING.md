# Signature ML-DSA, SLH-DSA et hybride : cles, formats, publication

*Voir ADR-041 et ADR-042 dans `docs/ARCHITECTURE.md`.*

## Commandes (hors ligne)

```bash
pqc-scan keygen --algorithm ml-dsa-65 --out release-signing   # ou ml-dsa-87 (CNSA 2.0)
pqc-scan sign   --key release-signing.key preuve/manifest.json preuve/report.json
pqc-scan verify --pub release-signing.pub preuve/manifest.json preuve/report.json
```

`keygen` refuse d'ecraser une cle existante et cree le fichier secret en mode
0600 (Unix). `verify` sort en 1 si une signature est invalide, absente ou faite
avec une autre cle, un autre jeu de parametres ou un autre contexte.

## Algorithme

ML-DSA pur (FIPS 204, pas HashML-DSA), signature *hedged* (alea frais de l'OS,
FIPS 204 section 3.4), chaine de contexte FIPS 204 `pqc-scan/v1`. Implementation :
crate `fips204` 0.5.1. Conformite verifiee par les vecteurs NIST ACVP keyGen
(`pqc-scan/tests/vectors/acvp-ml-dsa-keygen.tsv`, 5 cas ML-DSA-65 et 5 cas
ML-DSA-87) ; la crate execute elle-meme les vecteurs ACVP keyGen, sigGen et
sigVer et Wycheproof dans son depot. **Aucun audit independant publie** de cette
crate n'est connu a ce jour.

## Formats (texte, une valeur par ligne, hexadecimal minuscule)

Cle privee (`.key`, SECRETE) :

```
pqc-scan-private-key v1
algorithm: ml-dsa-65
key-id: <16 hex : debut du SHA-256 de la cle publique encodee>
seed: <64 hex : graine xi de 32 octets, FIPS 204 ML-DSA.KeyGen_internal>
```

La graine est la forme de stockage recommandee par RFC 9881 ; la cle etendue
est recalculee. Cle publique (`.pub`) :

```
pqc-scan-public-key v1
algorithm: ml-dsa-65
key-id: <16 hex>
public-key: <cle publique encodee FIPS 204 : 1952 octets (65) / 2592 (87)>
```

Signature detachee (`<fichier>.sig`) :

```
pqc-scan-signature v1
algorithm: ml-dsa-65
key-id: <16 hex>
context: pqc-scan/v1
signed-sha256: <SHA-256 du fichier signe, informatif>
signature: <3309 octets (65) / 4627 (87)>
```

Le message signe est le contenu brut du fichier. Interoperabilite : un outil
FIPS 204 tiers verifie la signature avec la cle publique brute, le message et le
contexte `pqc-scan/v1`.

## Signature des publications : ce que le mainteneur doit faire

Chaque publication porte **deux signatures detachees**, toutes deux
verifiables par un binaire compile avec Rust 1.85 (aucun besoin de la feature
`hybrid-signing`) :

| Signature | Algorithme | Secret | Cle publique dans le depot | Fichier publie |
|---|---|---|---|---|
| CNSA 2.0 | ML-DSA-87 | `PQC_SCAN_SIGNING_KEY` | `docs/release-signing-mldsa87.pub` | `<fichier>.mldsa87.sig` |
| ANSSI (seul), BSI | SLH-DSA-SHA2-192s | `PQC_SCAN_SIGNING_KEY_SLHDSA` | `docs/release-signing-slhdsa192s.pub` | `<fichier>.slhdsa192s.sig` |

Les fichiers signes sont les cinq archives et le SBOM. Chaque signature est
independante : si son secret est absent, l'etape emet un avertissement et la
publication sort sans cette signature. Si le secret existe mais que la cle
publique n'est pas commitee, ou que la cle n'est pas du bon algorithme,
l'etape echoue. La signature hybride n'est pas produite pour les
publications : elle ne serait pas verifiable par un build Rust 1.85.

1. Sur une machine de confiance, hors ligne de preference, generer les deux cles :

   ```bash
   pqc-scan keygen --algorithm ml-dsa-87 --out release-signing-mldsa87
   pqc-scan keygen --algorithm slh-dsa-sha2-192s --out release-signing-slhdsa192s
   ```

2. **D'abord**, commiter les cles publiques sous
   `docs/release-signing-mldsa87.pub` et `docs/release-signing-slhdsa192s.pub`
   (ou les envoyer au mainteneur qui les commite), et reporter leurs `key-id`
   ci-dessous. Cet ordre compte : un secret present sans sa `.pub` commitee
   fait **echouer** l'etape de signature, donc la publication. Creer les
   secrets dans le meme mouvement que le commit des `.pub`, jamais avant.

3. Ensuite seulement, copier **tout le contenu** de chaque cle privee dans son
   secret :

   ```bash
   gh secret set PQC_SCAN_SIGNING_KEY --repo No-May/pqc-suite < release-signing-mldsa87.key
   gh secret set PQC_SCAN_SIGNING_KEY_SLHDSA --repo No-May/pqc-suite < release-signing-slhdsa192s.key
   ```

   (ou Settings > Secrets and variables > Actions > New repository secret).

4. Conserver les cles privees hors ligne (sauvegarde chiffree), puis les
   effacer du poste de travail. Ne jamais les commiter.

### Verifier une publication

`pqc-scan verify` lit la signature dans `<fichier>.sig`. Copier d'abord la
signature voulue sous ce nom :

```bash
# CNSA 2.0
cp pqc-scan-<version>-<cible>.tar.gz.mldsa87.sig pqc-scan-<version>-<cible>.tar.gz.sig
pqc-scan verify --pub release-signing-mldsa87.pub pqc-scan-<version>-<cible>.tar.gz

# ANSSI, BSI
cp pqc-scan-<version>-<cible>.tar.gz.slhdsa192s.sig pqc-scan-<version>-<cible>.tar.gz.sig
pqc-scan verify --pub release-signing-slhdsa192s.pub pqc-scan-<version>-<cible>.tar.gz
```

Quelle signature verifier : **CNSA 2.0 → ML-DSA-87** ; **ANSSI →
SLH-DSA-SHA2-192s** ; **BSI → SLH-DSA-SHA2-192s** (le BSI recommande SLH-DSA
en 192 et 256). Verifier les deux ne coute rien et couvre les trois
referentiels. Comparer le `key-id` affiche avec ceux ci-dessous.

## Cles publiques de publication

Les deux cles publiques de signature des releases sont publiees dans ce depot :

- ML-DSA-87 (FIPS 204, CNSA 2.0) : `key-id` `7e4e499086aad216` - fichier
  `docs/release-signing-mldsa87.pub`.
- SLH-DSA-SHA2-192s (FIPS 205, ANSSI/BSI) : `key-id` `192401f231b5829d` -
  fichier `docs/release-signing-slhdsa192s.pub`.

Le `key-id` correspond aux 16 premiers caracteres hexadecimaux du SHA-256
des octets de la cle publique. Les cles privees ne sont jamais commitees.

## SLH-DSA (FIPS 205) et signature hybride : quel algorithme selon le referentiel

| `--algorithm` | Taille signature | Position des referentiels (tables de `pqc-rules`) | Disponible |
|---|---|---|---|
| `ml-dsa-65` (defaut) | 3 309 o | ANSSI : ML-DSA seul `non-compliant` (RegleSecuAsym, hybrider) | toujours |
| `ml-dsa-87` | 4 627 o | CNSA 2.0 : `compliant` (« ML-DSA-87 for all classification levels ») | toujours |
| `slh-dsa-sha2-128s` | 7 856 o | ANSSI : SLH-DSA `compliant` (PG-083 section 2.2.3) ; BSI : seuls 192/256 recommandes | toujours |
| `slh-dsa-sha2-192s` | 16 224 o | ANSSI `compliant` ; BSI : 192 recommande ; categorie NIST 3 | toujours |
| `slh-dsa-sha2-256s` | 29 792 o | ANSSI `compliant` ; BSI : 256 recommande ; categorie NIST 5 | toujours |
| `ml-dsa-65+ecdsa-p384`, `ml-dsa-87+ecdsa-p384` | ~3,4 / ~4,7 ko | ANSSI : hybridation par concatenation, valide ssi les deux signatures le sont (PG-083 v3.00 section 2.2) | `--features hybrid-signing`, Rust 1.87+ |

CNSA 2.0 : la FAQ NSA v2.2 dit de SLH-DSA « not part of CNSA and is not
approved for any use in NSS ». **CNSA → ML-DSA-87. ANSSI → SLH-DSA seul, ou
l'hybride ML-DSA + ECDSA P-384.**

Choix des jeux SLH-DSA : seuls les jeux **SHA2** et **« s »** sont proposes.
SHA2 parce que sa securite repose sur SHA-2, largement eprouve ; « s » parce
que la taille de signature prime sur la vitesse de signature pour des
artefacts signes rarement (dossiers de preuve, publications). Les jeux « f »
sont environ deux fois plus longs pour une signature plus rapide. `192s` est le
jeu conseille : categorie 3, comme ML-DSA-65, et dans la plage 192/256 du BSI.

SLH-DSA : signature pure (pas HashSLH-DSA), *hedged*, contexte FIPS 205
`pqc-scan/v1`. Implementation : crate `fips205` 0.5.0 (meme auteur que
`fips204`), `rust-version` 1.85. Conformite verifiee par 12 vecteurs NIST ACVP
keyGen (`pqc-scan/tests/vectors/acvp-slh-dsa-keygen.tsv`). Aucun audit
independant publie connu. La signature SLH-DSA est lente (plusieurs secondes
en mode debug).

### Format v1 pour SLH-DSA

Le format v1 est inchange ; le champ `algorithm` porte le jeu SLH-DSA. Le champ
`seed` contient SK.seed || SK.prf || PK.seed : 48 octets (128s), 72 (192s) ou
96 (256s). Cles publiques : 32, 48 ou 64 octets.

### Format v2 : hybride ML-DSA + ECDSA P-384

```
pqc-scan-private-key v2
algorithm: ml-dsa-65+ecdsa-p384
key-id: <16 hex : debut du SHA-256 des deux cles publiques concatenees>
mldsa-seed: <64 hex>
ecdsa-p384-scalar: <96 hex>

pqc-scan-public-key v2
algorithm: ml-dsa-65+ecdsa-p384
key-id: <16 hex>
mldsa-public-key: <...>
ecdsa-p384-public-key: <49 octets, point SEC1 compresse>

pqc-scan-signature v2
algorithm: ml-dsa-65+ecdsa-p384
key-id: <16 hex>
combiner: concat-and
context: pqc-scan/v1
signed-sha256: <...>
mldsa-signature: <...>
ecdsa-p384-signature: <96 octets, r || s>
```

**Combineur.** Chaque moitie signe le message lie aux deux cles publiques :
M' = "pqc-scan-hybrid-v2" || algorithm || longueur(pk ML-DSA) sur 4 octets ||
pk ML-DSA || pk ECDSA || M. La signature hybride est valide **si et seulement
si les deux moities sont valides** (composition ET). Lier les cles empeche de
retirer une moitie ou de recombiner des moities de cles differentes. ECDSA
P-384 est deterministe (RFC 6979), sur SHA-384("pqc-scan/v1/ecdsa-p384" ||
longueur(M') || M').

**Limite.** Un binaire compile sans `hybrid-signing` (dont une compilation
avec Rust 1.85) refuse explicitement les fichiers v2 et les algorithmes
hybrides, avec un message qui l'explique ; il ne les traite jamais comme des
signatures v1. Les binaires publies sont compiles avec la feature.
