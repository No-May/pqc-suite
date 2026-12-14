# Verdicts de conformite - lecture experte

*English summary at the end.*

## La regle

`pqc-scan` n'emet **`compliant`** ou **`non-compliant`** que lorsque le texte
primaire du referentiel le dit litteralement : approbation explicite,
interdiction explicite, minimum explicite non atteint, echeance explicite
depassee, ou liste explicitement exhaustive. Dans tous les autres cas, il emet
un verdict intermediaire et le dit. Chaque verdict est accompagne :

- de la **citation** datee (edition, section, tableau ou clause) ;
- d'une **justification** d'une ligne ;
- de sa **base** : `literal` (le texte le dit) ou `interpretation` (l'outil
  applique une clause a un cas que le texte ne nomme pas) ;
- de l'**echeance** dont il depend, le cas echeant.

Raison d'etre : un faux `non-compliant` ou un faux `compliant` coute plus cher
a un expert que l'absence de verdict. ADR-029 decrit la decision.

## Les six verdicts

| Verdict | Sens | Code de sortie |
|---|---|---|
| `non-compliant` | Le texte interdit, fixe un minimum non atteint, ou une echeance est depassee. | 1 |
| `undetermined` | Le texte a une regle mais le constat ne porte pas l'entree necessaire (taille, courbe, jeu de parametres, usage), ou le texte laisse la decision a un expert. | 1 |
| `recommendation-not-met` | Aucune regle n'est violee, une recommandation n'est pas suivie. | 0 |
| `transitional` | Accepte aujourd'hui, jusqu'a une echeance datee que le texte fixe, evaluee a la date `--as-of`. | 0 |
| `not-applicable` | Le texte ne nomme pas la primitive. | 0 |
| `compliant` | Le texte approuve explicitement. | 0 |

`--as-of YYYY-MM-DD` fixe la date de reference (par defaut : la date du scan,
UTC). Elle est enregistree dans le rapport.

## Profil par profil

- **anssi-2026** (PG-083 v3.00). RèglePQSécuAsym ne s'applique que « lorsqu'une
  sécurité post-quantique est visée ». RSA/DH/DSA : 2048 bits `transitional`
  jusqu'au 2030-12-31 (RègleFactorisation.1, RègleLogDiscretGFp.1), puis
  `non-compliant` ; 3072 bits et plus `recommendation-not-met`
  (RecoSécuLongTerme, base `interpretation` car la condition « utilisation
  au-delà de 2030 » est supposee). ML-KEM/ML-DSA seuls : `non-compliant`
  (texte explicite). SHA-256 : `recommendation-not-met` (le guide le dit en
  toutes lettres). X25519MLKEM768 : `undetermined` (X25519 non nomme).
- **nist-fips-203** (FIPS 203-205, NIST IR 8547). RSA, ECDSA, EdDSA, DH, ECDH :
  `transitional` jusqu'au 2035-12-31 (deprecies apres 2030, interdits apres
  2035), sous 112 bits `non-compliant`. FrodoKEM et Classic McEliece :
  `non-compliant`, car « At this time, ML-KEM is the only approved
  post-quantum key-establishment scheme » (section 4.1.2).
- **bsi-tr-02102-1** (2026-01). Le texte ne contient que des recommandations,
  mais il lie la « Konformität » au respect de ses recommandations
  (remarque 2.1). `non-compliant` : SHA-1 (« niemals »), taille sous le
  minimum, echeance depassee. Absence des tableaux (MD5, DES, 3DES, RC4,
  EdDSA, ML-KEM-512, ML-DSA-44) : `recommendation-not-met`.
- **cnsa-2.0** (FAQ NSA v2.2). CNSA 1.0 (RSA >= 3072, P-384, DH >= 3072) :
  `transitional` jusqu'au 2031-12-31. Hors CNSA (FrodoKEM, McEliece, HQC,
  EdDSA, DSA) : `non-compliant`, car « CNSA 2.0 algorithms will be required
  for all products that employ public-standard algorithms in NSS ».

La table complete est `pqc-rules/tests/golden/verdicts.tsv`.

## Cas qui demandent un jugement humain

1. ANSSI, X25519 : l'ordre de son sous-groupe (2^252) satisfait
   RègleCourbeElliptiqueGFp.1, mais PG-083 ne nomme pas Curve25519.
2. ANSSI, RC4 : non nomme ; ses biais publies violent RègleChiffFlot.
   `non-compliant` avec base `interpretation`.
3. ANSSI, RSA/ECC de taille conforme : `recommendation-not-met`, sauf si le
   produit vise une securite post-quantique (alors `non-compliant`). Le scan
   ne peut pas le savoir.
4. LMS/XMSS (ANSSI, BSI, CNSA) : conformes seulement sous condition (gestion
   d'etat, usage firmware) : `undetermined`.
5. Les combinateurs hybrides TLS (RFC 10024) au regard de la « fonction de
   dérivation de clés bien choisie » de l'ANSSI.

---

## English summary

`pqc-scan` emits **compliant** or **non-compliant** only when the primary
text literally supports it (explicit approval, explicit prohibition, explicit
minimum not met, explicit deadline passed, explicitly exhaustive list).
Otherwise it emits an honest intermediate verdict: **undetermined** (input
missing or expert judgement left open), **recommendation-not-met**,
**transitional** (accepted today until a dated deadline, evaluated at
`--as-of`, default today, recorded in the report) or **not-applicable**.
The CBOM (CycloneDX 1.6) carries the same fields as `properties` (`pqc-scan:verdict...`), with the profile and `--as-of` in `metadata.properties`; an asset whose sites disagree shows `varies`.

Every verdict carries its dated citation, a one-line rationale, its basis
(`literal` or `interpretation`) and its deadline. Only non-compliant and
undetermined fail a run. The reviewed golden table
`pqc-rules/tests/golden/verdicts.tsv` pins every (profile, primitive) pair.

## Base `declared-context` (ADR-030)

Avec un `pqc.toml`, un verdict ANSSI conditionne a « lorsqu'une sécurité
post-quantique est visée » est resolu a partir de la declaration
`pq_targeted` du composant. La base `declared-context` signale que la clause
citee etablit le verdict *si* la declaration est vraie. Detail et table de
reference : `docs/CONTEXT.md`, `pqc-rules/tests/golden/verdicts-context.tsv`.

## Indetermine fonde seulement sur une declaration (ADR-034)

Un site hybride declare (`hybrid_with`) est `undetermined`, base
`declared-context`, avec la mention « relies on declaration - not verified by
the scanner ». Ce verdict ne fait pas echouer le run, sauf avec
`--strict-declarations`. Detail : `docs/CONTEXT.md`.

