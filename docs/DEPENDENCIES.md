# Dependances

Chaque crate ajoutee au workspace est listee ici, avec la raison de son ajout et
l'alternative ecartee. Une PR qui ajoute une dependance sans entree
correspondante est refusee.

Criteres : maintenue, pas de code reseau, licence compatible avec `deny.toml`,
surface d'API justifiee par l'usage reel.

## Etat actuel

Quatorze dependances externes, toutes dans `pqc-scan`, plus une dependance de
developpement (`serde_json`) qui n'est jamais liee dans le binaire livre.

`tree-sitter` et ses six grammaires (Python, JavaScript, TypeScript, Go, Rust,
Java), `walkdir`, `lexopt`, `x509-cert`, `der`. Elles imposent au workspace un MSRV de
1.85, annonce dans `README.md` et verifie par la CI.

`pqc-core` n'a aucune dependance et ne doit pas en acquerir (ADR-004).
`pqc-rules` non plus : sa table est compilee, pas parsee (ADR-009).

Les crates internes ne sont pas listees ici : elles ne font pas partie de la
chaine d'approvisionnement, leur code est dans ce depot et passe par la meme
revue. Elles sont declarees avec chemin ET version explicite, `cargo deny`
traitant une dependance sans version comme un joker.

### tree-sitter 0.26

Utilisee par : `pqc-scan`
Raison       : analyse syntaxique incrementale, tolerante aux erreurs. Un
               scanner doit rendre un resultat sur du code qui ne compile pas,
               ce qu'un parseur strict ne permet pas. L'alternative etait des
               expressions regulieres, ecartee par ADR-010.
Alternatives : `rustpython-parser`, limite a Python, alors que six langages
               sont couverts et qu'une abstraction commune evite six
               modelisations distinctes. `syn` ne couvre que Rust.
Licence      : MIT
Reseau       : non
Note         : declare `rust-version` 1.77, sous le plancher 1.85 du workspace,
               qui vient de `x509-cert`. Tire `regex` et `regex-syntax` pour son
               moteur de requetes, que le detecteur n'utilise pas : la marche
               dans l'arbre est explicite.

La version 0.26 et non 0.27 : **0.27 declare `rust-version` 1.90**, ce qui
releverait la MSRV du workspace de 1.85 a 1.90. Relever le plancher exclut des
environnements dont la chaine de compilation est figee - exactement le public
vise par un outil hors-ligne destine a des systemes sous contrainte. Un gain de
version mineure ne le justifie pas. A rediscuter le jour ou une autre
dependance impose 1.90 de toute facon.

Le passage de 0.25 a 0.26 a demande une adaptation : `Node::child(i)` prend
desormais un `u32` alors que `child_count()` rend toujours un `usize`. La marche
dans l'arbre passe par un curseur (`node.walk()` puis `node.children()`) plutot
que par un cast : un `try_into()` serait a refaire a la prochaine version qui
rebouge ce type.

### tree-sitter-python 0.25

Utilisee par : `pqc-scan`
Raison       : grammaire Python pour tree-sitter. Une grammaire par langage,
               ajoutee au moment ou le detecteur correspondant arrive.
Alternatives : aucune, c'est la grammaire de reference du projet tree-sitter.
Licence      : MIT
Reseau       : non

### tree-sitter-javascript 0.25

Utilisee par : `pqc-scan`
Raison       : grammaire JavaScript, couvre aussi JSX. Meme argument que pour
               `tree-sitter-python` : la grammaire est generee depuis la
               specification du langage, la reecrire n'a pas de sens.
Alternatives : aucune serieuse en Rust pur. Les parseurs JS complets (swc, oxc)
               apportent une chaine de compilation entiere pour un besoin qui se
               limite a lire des sites d'appel.
Licence      : MIT
Reseau       : non

### tree-sitter-typescript 0.23

Utilisee par : `pqc-scan`
Raison       : grammaire TypeScript et TSX. Une grammaire distincte est
               necessaire : la grammaire JavaScript produit un noeud d'erreur a
               chaque annotation de type.
Alternatives : analyser les `.ts` avec la grammaire JavaScript. Rejete, les
               erreurs de parsing font manquer des appels.
Licence      : MIT
Reseau       : non

La version 0.23 et non 0.26 : c'est la derniere publiee, et elle s'interface
avec `tree-sitter` 0.26 via `tree-sitter-language`, qui est le point de
compatibilite entre grammaires et bibliotheque. Les sept crates partagent un
seul `tree-sitter-language` dans l'arbre de dependances, verifie au
`cargo tree`.

### tree-sitter-go 0.25

Utilisee par : `pqc-scan`
Raison       : grammaire Go. Go est l'un des deux langages ou s'ecrit
               aujourd'hui de l'infrastructure destinee a vivre au-dela de 2030,
               et sa bibliotheque standard porte la cryptographie directement,
               ce qui rend le nom du primitif lisible au site d'appel.
Alternatives : aucune, c'est la grammaire de reference du projet tree-sitter.
Licence      : MIT
Reseau       : non

### tree-sitter-rust 0.24

Utilisee par : `pqc-scan`
Raison       : grammaire Rust. Meme argument que pour Go, avec une difference
               qui se lit dans la table : Rust n'a pas de cryptographie en
               bibliotheque standard, donc chaque entree nomme une crate tierce
               et le site d'appel est une fonction associee a un type plutot
               qu'un chemin de module.
Alternatives : `syn` parse du Rust valide et abandonne sur un fichier qui ne
               compile pas. Un scanner doit rendre un resultat sur du code
               casse, ce qu'ADR-010 pose comme exigence.
Licence      : MIT
Reseau       : non

### tree-sitter-java 0.23

Utilisee par : `pqc-scan`
Raison       : grammaire Java. C'est le langage ou la detection statique rend le
               plus : la JCA passe par des fabriques `getInstance` qui prennent
               le nom de l'algorithme en chaine, donc le primitif est ecrit au
               site d'appel. Une entree de table par fabrique couvre tout le
               langage, la ou Go et Rust demandent une entree par fonction.
Alternatives : aucune, c'est la grammaire de reference du projet tree-sitter.
               `javaparser` est une bibliotheque Java, hors chaine de
               construction Rust.
Licence      : MIT
Reseau       : non

En 0.23 et non 0.25 comme les autres : c'est la derniere version publiee de
cette grammaire. Elle s'interface avec `tree-sitter` 0.26 par
`tree-sitter-language`, le meme point de compatibilite que
`tree-sitter-typescript` 0.23 utilise deja.

### walkdir 3.1

Utilisee par : `pqc-scan`
Raison       : parcours recursif qui gere les boucles de liens symboliques et
               les erreurs de permission par entree. Une recursion maison sur
               `std::fs::read_dir` fait une trentaine de lignes mais boucle
               indefiniment sur un lien cyclique - un deni de service declenche
               par le depot inspecte.
Alternatives : `ignore`, plus riche (regles .gitignore) mais tire `regex` et
               `globset` pour une fonction dont le scanner n'a pas besoin.
Licence      : Unlicense OR MIT, retenue au titre de MIT
Reseau       : non

### lexopt 0.3

Utilisee par : `pqc-scan` (binaire)
Raison       : parsing d'arguments. Une crate, aucune dependance transitive.
               Voir ADR-012 pour le rejet de `clap`.
Alternatives : `clap` (macro derive plus trois crates de rendu terminal pour une
               surface de huit options), `pico-args` (ne gere pas `--opt=valeur`
               ni les arguments non-UTF-8 de la meme facon).
Licence      : MIT
Reseau       : non

### x509-cert 0.3

Utilisee par : `pqc-scan`
Raison       : decodage X.509. `openssl-sys` est interdit (voir plus bas), et
               ecrire un decodeur DER a la main pour l'outil dont toute la
               valeur est l'exactitude aurait ete le choix fragile : le parsing
               de certificat est un nid a CVE classique.
Alternatives : `x509-parser` (rusticata), rejetee sur la taille de l'arbre -
               30 crates transitives contre 12, dont `nom`, `time` et
               `num-bigint` dont le projet n'a presque pas l'usage. Decodeur
               ecrit a la main, rejete ci-dessus.
Licence      : Apache-2.0 OR MIT
Reseau       : non

Retenue aussi parce qu'elle vient de RustCrypto, l'organisation qui publie les
implementations ML-KEM et ML-DSA vers lesquelles ce projet oriente les
migrations : la crate et la cible vivent dans le meme ecosysteme. Elle declare
`forbid(unsafe_code)`, et elle apporte le decodage PEM via `pem-rfc7468`, ce qui
evite une dependance de plus.

### der 0.8

Utilisee par : `pqc-scan`
Raison       : trait `Decode`, necessaire pour appeler `Certificate::from_der`.
               Deja tiree par `x509-cert` ; declaree explicitement parce que le
               code la nomme.
Alternatives : sans objet, c'est la crate de base de `x509-cert`.
Licence      : Apache-2.0 OR MIT
Reseau       : non

### serde_json 1.0.157 (lecture des lockfiles et SBOM)

Utilisee par : `pqc-scan`, lecteur de dependances (ADR-035) et tests
Raison       : lire `package-lock.json`, `Pipfile.lock`, CycloneDX JSON et SPDX
               JSON. Un parseur JSON ecrit a la main sur une entree non fiable
               serait une surface d'attaque nouvelle ; serde_json est deja dans
               `Cargo.lock` et relu. Utilisee uniquement en lecture, via
               `Value` : aucun derive serde, les rapports restent ecrits par
               `json.rs` (ADR-004 inchange).
Licence      : MIT OR Apache-2.0
Reseau       : non
Note         : 1.0.157 minimum (RUSTSEC-2026-0649, RUSTSEC-2026-0650 : la
               seconde concerne justement l'entree non fiable). Le fichier
               depasse `MAX_FILE_BYTES` n'est pas lu.

### serde_json 1.0 (dependance de developpement, historique)

Utilisee par : `pqc-scan`, tests d'integration uniquement
Raison       : relire la sortie JSON produite a la main. Une comparaison de
               chaines ne prouverait que la coherence du writer avec lui-meme.
               Jamais liee dans le binaire livre.
Alternatives : aucune - c'est precisement l'independance de l'implementation qui
               fait la valeur du test.
Licence      : MIT OR Apache-2.0
Reseau       : non
Note         : la version 1.0.157 est un minimum de securite : les versions
               anterieures sont touchees par RUSTSEC-2026-0649 (validation
               sautee pour RawValue) et RUSTSEC-2026-0650 (debordement de pile
               sur entree non fiable). tree-sitter tire aussi serde_json, mais
               en dependance de **build** : elle sert au script de construction
               et n'est pas liee dans le binaire livre. Les versions recentes
               tirent foldhash (licence Zlib, au moins depuis 1.0.154), ajoutee
               a la liste de deny.toml : permissive, compatible AGPL-3.0, et
               elle aussi limitee a la phase de build.

### sha2 0.11

Utilisee par : `pqc-scan` (binaire)
Raison       : SHA-256 du dossier de preuve (binaire, fichiers scannes, rapports,
               regles ; ADR-040). Reecrire une fonction de hachage pour un outil
               de securite serait le mauvais choix.
Alternatives : `ring` et `aws-lc-rs` apportent du C et une chaine de
               compilation pour un condensat.
Licence      : MIT OR Apache-2.0
Reseau       : non
Note         : 0.11.0 et non 0.11.1+, qui declarent `rust-version` 1.88,
               au-dessus du plancher 1.85. `fips205` tire encore `sha2` 0.10
               pour son propre usage.

### fips204 0.5.2

Utilisee par : `pqc-scan` (binaire)
Raison       : ML-DSA (FIPS 204) pour `keygen`, `sign` et `verify` (ADR-041).
               Une implementation maison d'un schema de signature reticulaire
               serait le choix le plus risque possible.
Alternatives : RustCrypto `ml-dsa` : 0.1.2/0.1.3 (correctifs de temps constant)
               exigent Rust 1.87 ; 0.1.1 n'a pas ces correctifs. `libcrux-ml-dsa`
               0.0.x, MSRV 1.88. `aws-lc-rs` : code C. Detail dans ADR-041.
Licence      : MIT OR Apache-2.0
Reseau       : non
Note         : MSRV 1.85, sans `unsafe`, tire `sha3` 0.10, `keccak`, `zeroize`,
               `rand_core` 0.6. Aucun audit independant publie connu. 0.5.2
               minimum : 0.5.1 est touchee par RUSTSEC-2026-0707 (branches
               introduites par le compilateur sur des coefficients secrets, sur
               certaines cibles).

### rand_core 0.6 (feature getrandom)

Utilisee par : `pqc-scan` (binaire)
Raison       : `OsRng` pour la graine de `keygen` ; meme version que celle de
               `fips204`, qui l'utilise pour la signature hedged. Tire
               `getrandom` 0.2 (appel systeme, pas de reseau).
Alternatives : `getrandom` seul : equivalent, mais `fips204` expose deja
               `rand_core` 0.6 ; un seul chemin d'alea est plus simple a relire.
Licence      : MIT OR Apache-2.0
Reseau       : non

### fips205 0.5

Utilisee par : `pqc-scan` (binaire)
Raison       : SLH-DSA (FIPS 205), ADR-043. Meme auteur et meme API que `fips204`.
Alternatives : RustCrypto `slh-dsa`, non retenue pour rester sur une seule famille
               d'API ; implementation maison, exclue.
Licence      : MIT OR Apache-2.0
Reseau       : non

### p384 0.14, sha2 0.11.0, getrandom 0.4 (crate optionnelle `pqc-sign-hybrid`)

Utilisee par : `pqc-sign-hybrid`, liee seulement avec `hybrid-signing` (ADR-044)
Raison       : ECDSA P-384, moitie classique de la signature hybride. `p384` 0.14
               tire `crypto-bigint` 0.7.12, corrige de RUSTSEC-2026-0387.
Alternatives : `p384` 0.13, compatible 1.85 mais touchee par RUSTSEC-2026-0387.
Licence      : Apache-2.0 OR MIT (`subtle` : BSD-3-Clause)
Reseau       : non
Note         : `sha2` 0.11.0 et non 0.11.1+, qui exige Rust 1.88 ; la feature
               est testee sur 1.87.

## Format des entrees

```
### <crate> <version>

Utilisee par : <crates du workspace>
Raison       : <ce qu'elle apporte et pourquoi l'ecrire soi-meme n'a pas de sens>
Alternatives : <crates evaluees et motif du rejet>
Licence      : <SPDX>
Reseau       : non | oui (justification obligatoire)
```

## Interdictions permanentes

Les crates suivantes sont bloquees par `deny.toml`, section `[bans]` :
`reqwest`, `hyper`, `hyper-util`, `ureq`, `curl`, `curl-sys`,
`tokio-tungstenite`, `openssl-sys`.

`openssl-sys` est exclu pour deux raisons : il lie une bibliotheque systeme dont
la version varie d'une distribution a l'autre, ce qui casse la reproductibilite
du build, et il tire une pile TLS complete dont le projet n'a pas l'usage. Le
parsing de certificats se fait sur les octets, sans handshake.

## Vendoring

`cargo vendor` alimente `vendor/`, ignore par Git. Il sert aux builds en
environnement air-gap et a l'audit hors ligne des sources tierces :

```bash
cargo vendor --locked > .cargo/config.toml
cargo build --offline
```
