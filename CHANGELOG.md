# Journal des modifications

Format inspire de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Le
projet suit le versionnage semantique tant que l'interface en ligne de commande
reste stable ; avant 1.0, une version mineure peut la changer.

## [Non publie]

### Ajoute

- Banniere ASCII `MAY-PQC` au demarrage d'un scan interactif, affichee sur
  stderr uniquement si celui-ci est un terminal hors CI. Desactivable avec
  `--no-banner` ou `PQC_NO_BANNER=1`. Les rapports sur stdout et les
  sous-commandes restent inchanges.

## [0.3.0] - 2026-12-20

### Ajoute

- **Agregation multi-depots (`pqc-scan aggregate`)** (ADR-047) :
  consolide plusieurs `report.json` et/ou dossiers `evidence/` en une vue
  unifiee (`text`, `json` au schema `pqc-scan-aggregate/1`, `html` autonome
  avec `@media print`, `csv` avec colonne `source`, et `cbom` CycloneDX 1.6
  unifie). Attribution par depot avec desambiguisation deterministe,
  inventaire des bibliotheques deduplique avec liste `sources`, avertissements
  explicites en cas de profils ou dates `--as-of` heterogenes, et calcul de
  tendance `--previous <AGGREGATED_JSON>` (nouveaux / resolus par verdict et
  par depot).
- **Sonde reseau optionnelle `pqc-scan probe`** (ADR-048) : sous-commande
  strictement opt-in pour interroger des points d'acces TLS 1.3/1.2 et SSH en
  Rust pur (`std::net::TcpStream`, zero dependance reseau ajoutee, scan
  statique 100 % hors ligne preserve). Detecte la version negociee, le groupe
  `key_share` (dont les hybrides `X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024` et HelloRetryRequest), le certificat X.509 feuille via
  `CertificateDetector`, ainsi que les algorithmes `kex_algorithms` (dont
  `mlkem768x25519-sha256` et `sntrup761x25519-sha512@openssh.com`) et
  `server_host_key_algorithms` SSH, evalues par les memes profils et formats
  (`text`, `json`, `sarif`, `csv`, `html`, `cbom`).
- **Remediations specifiques au profil** (ADR-049) : chaque verdict appelant
  une action (`non-compliant`, `transitional`, `recommendation-not-met`) porte
  desormais une remediation structuree (`ProfileRemediation`: recommandation et
  citation datee du texte primaire) pour les quatre profils (`anssi-2026`,
  `nist-fips-203`, `bsi-tr-02102-1`, `cnsa-2.0`), omise pour `compliant`,
  `not-applicable` et `undetermined`. Exposee en texte, JSON et SARIF
  (`verdictRemediation`, champ optionnel additif), HTML et CSV
  (`verdict_remediation`, `verdict_remediation_reference`).
- **Detecteurs IaC cloud** (ADR-049) : Terraform Azure Key Vault
  (`azurerm_key_vault_key` : `key_type`, `key_size`, `curve`, `key_opts`),
  Terraform GCP Cloud KMS (`google_kms_crypto_key` : `purpose` et
  `version_template.algorithm`), Kubernetes `cert-manager.io/v1` `Certificate`
  (`spec.privateKey.algorithm` et `size`), et annotations TLS `Ingress`
  (`nginx.ingress.kubernetes.io/ssl-protocols`, `ssl-ecdh-curve` et
  `alb.ingress.kubernetes.io/ssl-policy` lorsque la version TLS est nommee
  explicitement), sans jamais deduire de valeur par defaut.
- **Rapport HTML interactif et impression PDF** (ADR-046) : `--format html` et
  `report.html` dans `pqc-scan evidence` produisent un tableau de bord autonome
  en un seul fichier sans serveur ni ressource externe (CSP stricte
  `default-src 'none'`, script vanilla JS statique sans interpolation ni
  `innerHTML`). En-tete KPI dirigeant (profil, `--as-of`, verdicts, priorites
  P1-P4, exposition Mosca, nombre de bibliotheques), barre de filtres et puces
  interactives (verdict, priorite, severite, menace quantique, categorie,
  recherche libre), compteur en direct, reinitialisation, colonnes triables,
  details depliables (justification, citation primaire, `basis`, echeance,
  Mosca, extrait), inventaire des bibliotheques repliable avec filtre, bouton
  « Imprimer / PDF » et feuille `@media print` optimisee pour l'export PDF.
  Correction au passage d'un doublon de la section Conformite dans le HTML.

- **Vitrine et exemples** : `README.md` decrit l'ensemble des fonctions depuis
  v0.2.0 (verdicts et bases, quatre profils, dependances et SBOM, Terraform,
  configurations, categorie `protocol`, contexte `pqc.toml`, cliquet, dossier
  de preuve, signatures ML-DSA, SLH-DSA et hybride) avec une sortie reelle
  commentee. `examples/pqc.toml` (contexte declare commente),
  `examples/demo/` (arborescence d'exemple scannee par le README) et
  `examples/ci/` (workflows GitHub Actions et GitLab CI en mode cliquet, avec
  SARIF et dossier de preuve ; actions GitHub epinglees par SHA).

- **Fichiers de configuration** (ADR-039) : nginx, Apache mod_ssl,
  sshd_config/ssh_config, OpenSSL `.cnf`, ConfigMap/annotations ingress-nginx et
  options TLS Traefik. Versions de protocole, groupes d'echange de cles (dont
  hybrides ML-KEM), algorithmes de cle d'hote et noms de chiffrement RC4/3DES/DES
  litteraux. Aucun defaut du serveur n'est deduit. `java.security` n'est pas lu
  (listes de restriction).
- **SARIF** : l'inventaire des bibliotheques est porte par la `properties` du
  run (`pqc-scan:components`).

- **Versions de protocole** (ADR-038) : categorie de registre `protocol`
  (SSL 2.0 a TLS 1.3, SSH-1, SSH-2), verdicts par profil seulement quand un
  texte primaire les couvre (ANSSI-SDE-NT-35 v1.2, NIST SP 800-52r2, BSI
  TR-02102-2 et -4) ; sinon `not-applicable`, sans effet sur le code de sortie.
  Lignes d'echange de cles hybride SSH `mlkem768x25519-sha256` et
  `sntrup761x25519-sha512`. CBOM : `assetType: protocol`.

- **Terraform** (ADR-037) : `aws_kms_key` (specification et usage de cle) et
  `tls_private_key` (algorithme, taille, courbe), valeurs litterales seulement.
  Usage de cle non declare : defaut documente du fournisseur applique en
  interpretation pour KMS/RSA, sinon verdict commun des usages candidats ou
  `undetermined` (`Finding::alternatives`, `Finding::assumption`).

- **Inventaire des dependances** (ADR-035, ADR-036) : `Cargo.lock`,
  `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`/`go.sum`,
  `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `pom.xml`,
  `gradle.lockfile`, CycloneDX JSON et SPDX JSON. Les bibliotheques
  cryptographiques nommees sont rapportees avec la version telle qu'ecrite,
  et une table compilee de faits sources (« la bibliotheque prend en charge X
  depuis la version N », notes de version officielles, date de lecture)
  compare la version nommee. Rendu en texte, JSON, HTML et CBOM (composants
  `library`). Aucun verdict, aucun effet sur le code de sortie.

- **Publications signees deux fois** : ML-DSA-87 (secret `PQC_SCAN_SIGNING_KEY`) et
  SLH-DSA-SHA2-192s (secret `PQC_SCAN_SIGNING_KEY_SLHDSA`), fichiers `.mldsa87.sig` et
  `.slhdsa192s.sig`, verifiables par un build Rust 1.85 (ADR-045).
- **SLH-DSA (FIPS 205)** : `keygen --algorithm slh-dsa-sha2-{128s,192s,256s}`,
  signature post-quantique conforme ANSSI seule, crate `fips205`, 12 vecteurs NIST
  ACVP keyGen (ADR-043).
- **Hybride ML-DSA + ECDSA P-384** derriere la feature `hybrid-signing`
  (Rust 1.87+), format v2, composition ET (ADR-044). Le build par defaut reste
  en Rust 1.85.
- **Signature ML-DSA (FIPS 204)** : `pqc-scan keygen`, `sign`, `verify` (ML-DSA-65,
  ML-DSA-87 pour CNSA 2.0), crate `fips204`, vecteurs NIST ACVP keyGen (ADR-041).
  Publications signees si le secret `PQC_SCAN_SIGNING_KEY` existe (ADR-042,
  `docs/SIGNING.md`).
- **`pqc-scan evidence`** : dossier de preuve reproductible (rapports JSON, SARIF,
  HTML, CBOM et `manifest.json` : SHA-256 du binaire, empreinte des regles,
  profil, `--as-of`, SHA-256 des fichiers scannes, correspondance
  reglementaire « relevant to » ANSSI/NIST/BSI/CNSA et NIS 2/DORA verifiee sur
  EUR-Lex). Manifeste identique a l'octet a entrees egales (ADR-040).
- Cliquet : un nouveau site hybride declare ne bloque pas `--fail-on new` par
  defaut, seulement avec `--strict-declarations` (ADR-034).
- **`--fail-on new-including-grover`** : option du cliquet qui fait aussi
  echouer sur les nouveaux constats affaiblis par Grover (ADR-033). Exemple
  GitHub Actions epingle par SHA de commit.
- **Progression et cliquet** : empreinte `fingerprint` stable aux deplacements de
  lignes, `--baseline <rapport.json>` (nouveau / inchange / corrige, serie
  dans le temps) et `--fail-on new` pour la CI ; exemple GitHub Actions avec
  SARIF (ADR-032, ADR-033, docs/BASELINE.md).
- Les sites indetermines seulement a cause d'une declaration sont aussi
  exemptes de la regle de severite `--fail-on` par defaut ;
  `--strict-declarations` retablit les deux blocages (ADR-034).
- **`--strict-declarations`** : un verdict `undetermined` qui repose seulement
  sur une declaration (site hybride declare) ne fait plus echouer le run par
  defaut ; cette option le rend bloquant. Mention « relies on declaration - not
  verified by the scanner » et comptage dans tous les formats (ADR-034).
- **Sites hybrides declares** (`hybrid_with`, `hybrid_paths`) : la moitie classique
  d'un hybride declare n'est pas marquee non conforme sous `pq_targeted = true`
  (undetermined, base declared-context, section 2.2). **Matrice de priorite**
  exposition x `sensitivity_level` (ADR-034).
- **Contexte declare `pqc.toml`** (`--context`, `--no-context`) : par
  composant, duree de confidentialite, duree de migration, `pq_targeted`,
  exposition, sensibilite. Resolution litterale des clauses ANSSI conditionnees
  a la visee post-quantique (base `declared-context`), risque de Mosca
  x + y > z avec horizon z obligatoire et cite, priorite P1-P4, dans tous les
  formats (ADR-030, ADR-031, docs/CONTEXT.md).
- **Java** : sixieme langage du detecteur statique. Les cinq fabriques de la JCA
  (`MessageDigest`, `Signature`, `Cipher`, `KeyPairGenerator`/`KeyFactory`,
  `KeyAgreement`) sont reconnues, avec ou sans le prefixe de package. Une
  transformation `Cipher` (`RSA/ECB/OAEPPadding`) est resolue sur son premier
  segment (ADR-025).
- **`--format cbom`** : CBOM CycloneDX 1.6, un composant `cryptographic-asset`
  par primitif distinct (ADR-026). Valide contre le schema officiel, voir
  `scripts/validate-cbom.sh`.
- Noms JCA `SHA*withECDSA` et `SHA384/512withRSA` dans la table des algorithmes.
- `scripts/validate-cbom.sh` : validation d'un CBOM contre les schemas CycloneDX
  1.6 fournis localement (aucun telechargement).
- Detection : MD5, DES/3DES, RC4, X25519/X448/Ed25519/Ed448 (cryptography),
  idiomes PyCryptodome (`RSA.generate`, `DES3.new`, `PKCS1_OAEP`...), chaines
  de chiffrement node:crypto (`createCipheriv('aes-128-cbc')`,
  `createSign('RSA-SHA256')`), algorithmes JWT (PyJWT `algorithm=`,
  jsonwebtoken `{ algorithm }`, jose `importPKCS8(pem, alg)`), crypto/md5,
  crypto/des, crypto/rc4 et crypto/mlkem en Go, et adoption post-quantique
  (liboqs `KeyEncapsulation("Kyber768")`), rapportee en constat informatif.
- Taille de cle lue dans le code quand elle est un entier litteral
  (`key_size=2048`, `modulusLength: 2048`, `RSA.generate(3072)`,
  `rsa.GenerateKey(rand.Reader, 1024)`) ; le score RSA/DH/DSA en depend
  (85 sous 2048 bits, 75 de 2048 a 3071, 70 au-dela ou inconnu).
- Profil `nist-fips-203` : un module RSA/DH declare sous 2048 bits rend
  `non-compliant` au lieu de `undetermined` (NIST IR 8547, tableaux 2 et 4).
- Registre : 17 nouvelles lignes, 35 au total. Primitives classiques interdites
  (MD5, DES, 3DES, RC4) ; jeux de parametres post-quantiques distincts
  (ML-KEM-512/1024, ML-DSA-44/87, variantes SLH-DSA en alias) ; FN-DSA (FIPS 206
  non publie), HQC (selectionne le 11/03/2025, non publie), FrodoKEM,
  Classic McEliece, LMS/HSS et XMSS (SP 800-208) ; groupes hybrides TLS 1.3 de
  la RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).
  OID ML-KEM / ML-DSA / SLH-DSA en alias (verifies : NIST CSOR, RFC 9935, 9881, 9909), alias liboqs (Kyber768, Dilithium3...).
- CBOM : primitive CycloneDX pour chaque ligne du registre et categorie NIST
  de ML-KEM-512/1024 et ML-DSA-44/87 (FIPS 203, FIPS 204).
- Les deux profils couvrent chaque nouvelle ligne avec une reference datee ;
  un mecanisme qu'une source ne nomme pas rend `not-applicable`, jamais
  `compliant`.
- Profil `bsi-tr-02102-1` : BSI TR-02102-1 (edition 2026-01), 35 lignes citees par
  section et tableau. Seuils dates non devines (cle classique seule jusqu'a
  2031, signatures jusqu'a 2035, DSA jusqu'a 2029 : `undetermined`) ; modules
  RSA/DH sous 3000 bits et courbes sous 250 bits rendus `non-compliant`. ADR-027.
- Profil `cnsa-2.0` : NSA CNSA 2.0 (FAQ v2.2, 2026-10), 35 lignes. Mesure l'etat final
  (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) et non la transition ; RSA/ECC,
  SHA-256, SHA-3 general, AES-128, ML-KEM-768 sont `non-compliant`. Dates de
  CNSSP 15 (2027-01-01, 2030-12-31, 2031-12-31) citees, jamais evaluees. ADR-028.
- Regle des verdicts (ADR-029, docs/VERDICTS.md) : `compliant`/`non-compliant` seulement
  si le texte primaire le dit. Nouveau verdict `transitional` (accepte jusqu'a
  une echeance datee, ne fait pas echouer), option `--as-of` (date de
  reference, ecrite dans le rapport), base `literal`/`interpretation`, citation
  et justification dans tous les formats, table de verdicts de reference
  (`pqc-rules/tests/golden/verdicts.tsv`).
- Requalification (ADR-029) : ANSSI, RSA/ECC/DH de taille conforme ne sont plus
  `non-compliant` (RèglePQSécuAsym ne vaut que si une securite post-quantique
  est visee) et X25519MLKEM768 passe a `undetermined` ; NIST, RSA/ECC/EdDSA/DH
  `transitional` jusqu'au 2035-12-31 ; BSI, absence des tableaux =>
  `recommendation-not-met` ; CNSA 2.0, CNSA 1.0 `transitional` jusqu'au
  2031-12-31, FrodoKEM/McEliece/HQC `non-compliant`.
- CBOM CycloneDX 1.6 : verdict, base (`literal`/`interpretation`), echeance,
  justification et citation dans `properties` de chaque composant ; profil et
  date de reference dans `metadata.properties`. Verdicts differents selon les
  sites d'un meme primitif : `varies` et liste des verdicts distincts.

### Modifie

- **README** : mentions devenues fausses corrigees (deux referentiels au lieu
  de quatre, regles datees ANSSI « non modelisees », taille de cle lue seulement
  dans les certificats, configurations et manifestes « non couverts », depot
  « prive », absence de signature presentee sans la procedure de
  [docs/SIGNING.md](docs/SIGNING.md)).
- **Dependabot** : `exclude-paths: pqc-scan/tests/**` sur les entrees cargo et
  github-actions de la racine de `dependabot.yml`, pour que les mises a jour de
  version ignorent les fixtures de test volontairement obsoletes.
- **Documentation (`README.md` et `docs/SECURITY.md`)** : documentation des
  quatre nouveautes de la v0.3.0 (HTML interactif/PDF, remediations par profil
  et IaC cloud, `pqc-scan probe`, `pqc-scan aggregate`), mention de la base
  `declared-context` dans la section `--profile`, et mise a jour de
  `docs/SECURITY.md` pour refleter le statut public du depot.

### Corrige

- Hook `pre-commit` : `cargo audit` ecrivait l'arbre de sa base d'avis dans
  l'index du depot (GIT_INDEX_FILE herite pendant `git commit`), ce qui faisait
  echouer le commit avec « invalid object ». Les variables GIT_* sont retirees
  pour cet appel.

- **OID du CBOM** : le champ `oid` etait deduit du premier alias numerique de la
  ligne. Il donnait `ecdsa-with-SHA256` pour ECDSA, `sha1WithRSAEncryption` pour
  RSA-SIGNATURE et l'OID de X25519 pour ECDH, et portait un prefixe `oid:` que
  CycloneDX n'utilise pas. Les OID sont maintenant une liste explicite (dix
  primitifs qui en ont un seul), sans prefixe ; les familles multi-OID n'en
  portent pas.
- Dependances : `serde_json` 1.0.157 (RUSTSEC-2026-0649 et -0650), `serde`
  1.0.230 (1.0.229 retiree du registre) ; licence `Zlib` autorisee pour
  `foldhash` (build uniquement).
- Citations ANSSI-PG-083 v3.00 incoherentes entre `table.rs` et `profile.rs`
  (SHA-1 et condensats : section 2.1.4 ; AES : section 2.1.1 ;
  ReglePQSecuAsym : section 2.2), verifiees sur le PDF officiel.
- NIST IR 8547 cite dans son edition finale (octobre 2026) au lieu du brouillon
  de novembre 2024.
- Profil `anssi-2026` : SHA-256 et SHA3-256 rendent `recommendation-not-met`
  (RecoPQHachage, section 2.1.4) au lieu de `compliant`.

## [0.2.0] - 2026-09-02

Premiere version publiee : detecteurs Python, JavaScript, TypeScript, Go et Rust,
inventaire de certificats X.509, profils `anssi-2026` et `nist-fips-203`,
formats texte, JSON, SARIF, CSV et HTML, mesure de couverture.

