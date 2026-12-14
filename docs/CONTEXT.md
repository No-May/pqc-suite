# Contexte declare : `pqc.toml`

Fichier optionnel par lequel une equipe declare ce que le scanner ne peut pas
voir dans le code : duree de confidentialite des donnees, duree estimee de la
migration, visee post-quantique, exposition reseau, classe de sensibilite.
Decisions : ADR-030 (fichier et resolution des verdicts) et ADR-031 (risque
de Mosca, horizon CRQC sans valeur par defaut) dans `docs/ARCHITECTURE.md`.

## Decouverte

- `--context <FICHIER>` : lit ce fichier.
- Sinon, `pqc.toml` a la racine du scan (si la racine est un repertoire).
- `--no-context` : ne cherche pas `pqc.toml`.
- Sans fichier, la sortie est identique octet pour octet a celle d'une version
  sans cette fonctionnalite (la table de verdicts de reference est inchangee).
- `--anonymize` et un contexte sont incompatibles (code 2) : les motifs de
  chemin ont besoin des vrais chemins et les declarations decrivent le systeme.
  `--anonymize --no-context` reste possible.

## Exemple

```toml
version = 1

# Facultatif. Sans [risk], aucun resultat de Mosca n'est calcule.
[risk]
crqc_horizon_years = 15          # z, en annees a partir de la date du scan
crqc_horizon_source = "Choix RSSI 2026-12, appuye sur GRI Quantum Threat Timeline Report 2025"

[[component]]
name = "paiements"
paths = ["services/payments/**", "lib/crypto/*.py"]
confidentiality_years = 10       # x
migration_years = 4              # y
pq_targeted = true               # une securite post-quantique est visee
exposure = "internet"            # internet | internal | none
sensitivity = "restreint"        # vocabulaire libre de l'equipe
```

## Schema strict

Le fichier est lu avec un sous-ensemble strict de TOML (pas de dependance
d'analyse dans le binaire, ADR-004) : commentaires `#`, tables `[risk]` et
`[[component]]` uniquement, valeurs chaine `"..."` (echappements `\" \\ \n \t`),
entier decimal, `true`/`false`, tableau de chaines sur une ligne. Tout ce qui
est accepte a le meme sens pour un analyseur TOML complet ; tout le reste est
refuse.

| Cle | Table | Type | Obligatoire |
|---|---|---|---|
| `version` | racine | entier, `1` | oui |
| `crqc_horizon_years` | `[risk]` | entier 1..100 | avec `crqc_horizon_source` |
| `crqc_horizon_source` | `[risk]` | chaine non vide | avec `crqc_horizon_years` |
| `name` | `[[component]]` | chaine unique non vide | oui |
| `paths` | `[[component]]` | tableau non vide de motifs relatifs | oui |
| `confidentiality_years` | `[[component]]` | entier 0..100 | non |
| `migration_years` | `[[component]]` | entier 0..100 | non |
| `pq_targeted` | `[[component]]` | booleen | non |
| `exposure` | `[[component]]` | `internet`, `internal`, `none` | non |
| `sensitivity` | `[[component]]` | chaine non vide | non |

Cle inconnue, cle en double, mauvais type, valeur hors plage, table inconnue,
cle obligatoire absente : erreur `fichier:ligne: message` et code de sortie 2.
Une faute de frappe (`pq_target`) ne doit jamais etre ignoree en silence.

Motifs : relatifs a la racine du scan, separateur `/` ; `**` couvre zero ou
plusieurs segments, `*` une suite de caracteres dans un segment, `?` un
caractere. Un constat est rattache au **premier** composant dont un motif
correspond ; un constat sans composant n'a pas de contexte.

## Effet sur les verdicts (base `declared-context`)

Seul ANSSI-PG-083 conditionne des clauses a « lorsqu'une sécurité
post-quantique est visée ». Les autres profils ne changent pas.

- `pq_targeted = true` : RèglePQSécuAsym s'applique. La section 2.2
  (« Mécanismes non conformes ») dit : « Les mécanismes dont la sécurité repose
  sur ces problèmes uniquement ne respectent pas la règle RèglePQSécuAsym. »
  RSA, ECDSA, ECDH, Ed25519, Ed448, DH et DSA deviennent `non-compliant` (sauf
  verdict deja `non-compliant` litteral, conserve). Le site est lu comme un
  mecanisme classique seul : la moitie classique d'une hybridation conforme
  (section 2.2, « Modes d'hybridation conformes ») n'est pas marquee non
  conforme si l'equipe la declare avec `hybrid_with` (voir ci-dessous).
- `pq_targeted = false` : RecoPQHachage et RecoPQTailleCléSym ne s'appliquent
  pas. SHA-256, SHA3-256 et AES-128-GCM, dont c'etait le seul ecart, deviennent
  `compliant`.
- `hybrid_with = "..."` (avec `pq_targeted = true`) : les sites classiques
  asymetriques du composant, ou seulement ceux de `hybrid_paths` s'il est
  donne, sont declares hybrides avec ce mecanisme post-quantique. La section
  2.2 (« Modes d'hybridation conformes ») admet qu'un mecanisme classique
  hybride avec un mecanisme post-quantique satisfasse RèglePQSécuAsym. Le
  scanner ne voit que la moitie classique et ne peut pas verifier la
  combinaison : le site n'est **pas** marque non conforme, il devient
  `undetermined` avec la base `declared-context`, en citant la section 2.2
  (modes d'hybridation) ; la justification dit que le verdict repose sur la
  declaration et rappelle le verdict classique du site. Jamais `compliant`.
  - Si le verdict classique du site est deja `non-compliant`, il est conserve
    (une hybridation ne leve pas une non-conformite classique).
  - Si la contrepartie est d'un autre type (ML-DSA pour un echange de cles,
    ML-KEM pour une signature), la declaration ne couvre pas ce site : il reste
    `non-compliant`, et la justification le dit.
- Absent : comportement inchange.

Chaque verdict ainsi resolu cite le texte et nomme la declaration (fichier et
composant) dont il depend. Table de reference :
`pqc-rules/tests/golden/verdicts-context.tsv`.

Les autres verdicts `undetermined` (taille de cle inconnue, gestion d'etat
LMS/XMSS) ne dependent pas d'une donnee du schema et restent inchanges.

## Risque de Mosca

Inegalite de Mosca : `x + y > z`, avec x la duree de confidentialite declaree,
y la duree de migration declaree et z l'horizon CRQC choisi par l'utilisateur.
Calculee seulement pour les primitives que l'algorithme de Shor casse, et
seulement si x, y et z sont declares. Le rapport donne x, y, z, la marge
`x + y - z` et une priorite :

La priorite croise l'exposition declaree et le niveau de sensibilite declare
(`sensitivity_level`). `sensitivity` reste un texte libre ; l'equipe indique a
quel niveau correspond sa classe.

| Exposition \\ `sensitivity_level` | public | internal | confidential | restricted | non declare |
|---|---|---|---|---|---|
| internet | P3 | P2 | P1 | P1 | P1 |
| internal | P4 | P3 | P2 | P1 | P2 |
| none | P4 | P4 | P3 | P2 | P3 |
| non declaree | P3 | P3 | P2 | P1 | P2 |

Un constat qui n'est pas expose au sens de Mosca (x + y <= z) est P4. Quand le
niveau de sensibilite n'est pas declare, la ligne « non declare » reprend
l'echelle fondee sur la seule exposition.

Cette echelle est une convention de pqc-scan, pas une norme.

### Pourquoi pas de z par defaut

Un z livre par l'outil serait une prevision que l'outil ne peut pas justifier
pour le modele de menace de l'utilisateur. z est donc obligatoire pour obtenir
un resultat de Mosca, et sa source (texte libre) est imprimee dans chaque
rapport. Pour choisir z, la reference publique la plus suivie est :

- M. Mosca, M. Piani, *Quantum Threat Timeline Report 2025*, Global Risk
  Institute / evolutionQ, publie le 9 mars 2026 :
  https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/
  26 experts interroges ; un CRQC (casser RSA-2048 en 24 heures) y est juge
  « quite possible (28-49%) within the next 10 years, and likely (51-70%) in
  the next 15 ». Ce sont des probabilites agregees d'opinions, pas une date :
  le choix de z (et du niveau de risque accepte) reste celui de l'utilisateur.

## Ou le contexte apparait

- texte : ligne `context: component ...; Mosca x=.. + y=.. > z=..; priority Pn`
  par constat, ligne de synthese et formule en fin de rapport ;
- JSON : `context` (avec `sensitivityLevel` et `hybridWith`), `mosca`, `riskPriority` par constat, objet `context` racine
  (fichier, z, source, formule, matrice des priorites, comptes par priorite) ;
- SARIF : memes cles dans `properties` des resultats, `runs[0].properties.context` ;
- CSV : 9 colonnes ajoutees en fin de ligne ;
- HTML : ligne par constat et paragraphe dans la section Compliance ;
- CBOM : `metadata.properties` `pqc-scan:context-file`,
  `pqc-scan:crqc-horizon-years`, `pqc-scan:crqc-horizon-source`,
  `pqc-scan:priority:P1..P4`, `pqc-scan:mosca-formula` ; les verdicts resolus
  portent la base `declared-context`.

Toutes ces cles n'apparaissent que si un fichier de contexte a ete charge.

## Verdicts indetermines qui reposent seulement sur une declaration

Un site hybride declare reste `undetermined` (base `declared-context`). Sa
justification porte la mention « relies on declaration - not verified by the
scanner » dans tous les formats.

- **Code de sortie** : par defaut, un verdict indetermine dont la seule cause
  est une declaration **ne fait pas echouer** le run. Sinon, declarer un hybride
  ferait echouer la CI en permanence et pousserait a ne plus declarer.
  `--strict-declarations` rend ces verdicts bloquants (code 1).
- Ces sites sont aussi exemptes de la regle de severite (`--fail-on`, `high`
  par defaut). Leur severite reste affichee sans changement dans les rapports.
  `--strict-declarations` retablit les deux blocages, verdict et severite.
- **Comptage** : texte et HTML, ligne « undetermined relying on a declaration:
  N » ; JSON, objet `declarationOnlyUndetermined` (`count`, `failsRun`, `note`) ;
  SARIF, `runs[0].properties.declarationOnlyUndetermined` ; CSV, colonne
  `declaration_only` ; CBOM, `pqc-scan:declaration-only-undetermined`.
  Ces elements n'apparaissent que s'il existe au moins un tel verdict.

