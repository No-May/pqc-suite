# Architecture

Decisions prises, au format ADR : contexte, decision, consequences. Etat courant
uniquement. Les alternatives ecartees sont citees avec leur motif de rejet.

Une decision qui change fait l'objet d'une revision de son ADR dans la meme PR
que le code concerne.

---

## ADR-001 - Mono-repo plutot que multi-repo

**Contexte.** Cinq crates prevues (`pqc-core`, `pqc-scan`, `pqc-migrate`,
`pqc-compliance`, `pqc-rules`), un seul mainteneur, un compte GitHub gratuit.

**Decision.** Un seul depot, workspace Cargo.

**Consequences.** Une seule configuration de securite a maintenir : hooks,
workflows, ruleset, scan de secrets. Un changement d'interface dans `pqc-core`
et ses repercussions arrivent dans la meme PR, donc la CI les voit ensemble.

En contrepartie, la CI rejoue tout a chaque modification, meme quand seule la
documentation change. Sur un projet Rust de cette taille, c'est sous les 2000
minutes mensuelles du compte gratuit ; a revoir si le temps de build depasse la
dizaine de minutes.

**Ecarte.** Un depot par crate : multiplie par cinq la surface de configuration
de securite pour un gain nul tant qu'il n'y a pas de cycle de release
independant.

---

## ADR-002 - `pqc-core` ne contient que des contrats

**Contexte.** Quatre detecteurs, six formats de rapport, deux moteurs
d'evaluation. Sans point de rendez-vous, chacun invente sa representation d'un
resultat.

**Decision.** `pqc-core` definit le modele de donnees, les traits et les codes
d'erreur. Aucune logique de detection, aucune donnee d'algorithme, aucune E/S.

**Consequences.** La crate compile en une seconde et se teste sans fixture. Les
implementations peuvent evoluer separement tant que les contrats tiennent.

Le cout est une indirection supplementaire : ajouter un champ a `Finding`
impose de toucher `pqc-core` avant la crate qui en a besoin. C'est voulu - ce
frottement est ce qui empeche le modele de deriver.

**Ecarte.** Mettre le modele dans `pqc-scan` et faire dependre les autres de
lui : rend `pqc-compliance` dependant d'un scanner dont il n'utilise rien.

---

## ADR-003 - Codes d'erreur numeriques et stables

**Contexte.** Les codes apparaissent dans la sortie CLI, dans les identifiants
de regles SARIF et dans les rapports XML soumis a un auditeur. Un utilisateur
peut les filtrer dans un pipeline.

**Decision.** Chaque variante de `CoreError` porte un code `PQC-xxxx`, alloue
par plages : 1000 acces fichier, 1100 certificats, 1200 registre, 1300 profils,
1400 regles, 1500 rapports. Renommer une variante est libre ; changer son code
ne l'est pas.

**Consequences.** Un test verifie l'unicite des codes et la presence du code
dans chaque message. Les plages laissent de la place sans renumerotation.

`CoreError::is_recoverable` distingue ce qui interrompt un scan de ce qui se
signale et se poursuit : un langage non supporte est attendu sur n'importe
quelle base de code reelle et ne doit pas vider un inventaire.

Cette derniere phrase decrit une intention, pas du code en fonctionnement.
`UnsupportedLanguage` n'est construit nulle part : `collect_files` filtre par
extension, et un fichier non couvert n'est jamais visite. Cinq des huit
variantes de `CoreError` sont dans ce cas, marquees comme telles dans
`error.rs`. C'est acceptable dans une crate de contrats (ADR-002), a condition
de ne pas les presenter comme du comportement observable.

---

## ADR-004 - Aucune dependance dans `pqc-core`

**Contexte.** `thiserror` supprimerait une trentaine de lignes d'implementation
de `Display` et `Error`. `serde` serait necessaire des le premier rapport JSON.

**Decision.** Zero dependance dans cette crate. `Display` et `Error` ecrits a la
main.

**Consequences.** La crate de base du projet n'ajoute rien a la chaine
d'approvisionnement. `cargo audit` sur `pqc-core` n'a rien a analyser.

Le prix est reel : chaque nouvelle variante d'erreur demande un bras de `match`
dans `Display`. Trente lignes de code ennuyeux valent mieux qu'une dependance
transitive dans le composant que tout le reste importe.

**Revision anticipee.** `serde` deviendra difficile a eviter quand
`pqc-compliance` serialisera les rapports. Si cela arrive, la derivation sera
placee derriere une feature optionnelle plutot qu'imposee a `pqc-core`, avec
l'entree correspondante dans `DEPENDENCIES.md`.

---

## ADR-005 - Le registre est un trait, les donnees vivent dans `pqc-rules`

**Contexte.** La table des algorithmes suit les publications ANSSI et NIST. Elle
change a un rythme different du code.

**Decision.** `AlgorithmRegistry` est un trait dans `pqc-core`. Son
implementation et la table sont dans `pqc-rules` (voir ADR-009).

**Consequences.** Un test substitue un registre de trois entrees au lieu de
charger le corpus complet. Une organisation en environnement confine peut
fournir sa propre table sans recompiler la logique de detection.

La normalisation des identifiants appartient au registre, pas aux appelants :
`RSA-2048`, `rsaEncryption` et l'OID correspondant se resolvent vers la meme
entree via `resolve`. Tout ce qui est en aval compare des `AlgorithmId`, jamais
des chaines brutes. Sans cette regle, chaque detecteur reimplemente sa propre
table de correspondance et elles divergent.

**Ecarte.** Un `enum` exhaustif des algorithmes : impose une release du binaire
pour chaque publication ANSSI.

---

## ADR-006 - Le score et le verdict de conformite sont deux choses distinctes

**Contexte.** Un RSA-2048 dans un service interne est techniquement grave, et
peut rester conforme si le profil applicable accorde une periode de transition.

**Decision.** `RuleEngine` produit une severite et un score. `ComplianceRuleSet`
produit un verdict par rapport a un profil. Les deux traits sont separes et ne
se connaissent pas.

**Consequences.** Un rapport peut afficher « critique, mais conforme jusqu'au
delai X » sans contorsion. Le moteur de score se teste sans charger de profil.

`Verdict::NotApplicable` existe pour que l'absence de regle sur un primitif se
voie dans le rapport, au lieu d'etre confondue avec une conformite. Un auditeur
a besoin de voir le trou dans la couverture.

---

## ADR-007 - Les generateurs de rapport retournent une `String`

**Contexte.** `docs/SECURITY.md` promet qu'aucune donnee n'est ecrite sur disque
sans demande explicite. Une promesse dans un document ne se verifie pas.

**Decision.** `ReportGenerator::render` retourne le rapport rendu. Aucun trait
de `pqc-core` ne touche au systeme de fichiers en ecriture.

**Consequences.** La propriete se lit dans la signature : la seule facon
d'ecrire un rapport est que l'appelant le decide. Les renderers se testent par
comparaison de chaines, sans repertoire temporaire.

Limite acceptee : un rapport HTML sur un tres gros inventaire tient
integralement en memoire avant d'etre ecrit. Le seuil ou cela poserait probleme
est loin des tailles visees.

---

## ADR-008 - Code en anglais, documentation en francais

**Contexte.** Le projet vise le territoire francais et sa documentation
reglementaire est francaise. Le code, lui, est destine a devenir open source.

**Decision.** Identifiants, commentaires et rustdoc en anglais. `README.md` et
`docs/` en francais.

**Consequences.** Frontiere nette, pas de melange a l'interieur d'un fichier.
Une contribution externe lit le code sans traduction ; un auditeur ANSSI lit la
documentation dans sa langue.

Le mapping reglementaire sera francais quand il sera ecrit, y compris les
citations de clauses, qui ne se traduisent pas sans perte. Aucun fichier ne le
porte a ce jour : `docs/` ne contient pas de `COMPLIANCE.md`.

---

## ADR-009 - La base de connaissances est compilee, pas chargee

**Contexte.** La table des algorithmes decide si un systeme est declare conforme.
Le cahier des charges evoque un corpus YAML, modifiable sans recompilation, pour
les environnements confines.

**Decision.** La table est une donnee `const` dans `pqc-rules`. Aucun fichier
lu, aucun format parse, aucune dependance ajoutee.

**Consequences.** Trois proprietes en decoulent.

La table fait partie de l'artefact audite. Un fichier pose a cote du binaire est
modifiable par quiconque a un acces disque, sans laisser de trace ; une table
compilee change le condensat du binaire.

Les incoherences sont attrapees par des tests, avant livraison plutot qu'au
premier scan : cible de remplacement inexistante, remplacement changeant de
famille de primitive, cible elle-meme vulnerable, alias en double, alias
masquant un identifiant. Cette derniere serie a d'ailleurs paye immediatement,
voir la note ci-dessous.

Le composant le plus sensible du projet n'acquiert pas `serde` ni un parseur
YAML. Le cout est une recompilation a chaque publication ANSSI ou NIST, ce qui
correspond au rythme reel de ces publications.

**Ecarte.** Corpus YAML charge au runtime : deplace au runtime des erreurs que le
compilateur attrape, et ajoute deux dependances au composant qui arbitre la
conformite. Surcharge YAML derriere une feature optionnelle : meme chaine
d'approvisionnement, avec en plus deux chemins de code a tester.

**Point d'extension.** Le besoin de personnalisation reste couvert sans parseur :
`AlgorithmRegistry` est un trait (ADR-005), une organisation fournit sa propre
implementation.

### Note de modelisation : RSA en transport de cle

Le test « un remplacement reste dans la meme famille de primitive » a rejete la
premiere version de la table : `RSA-ENCRYPTION` etait classe `Encryption` et
pointait vers `ML-KEM-768`, un `KeyExchange`.

Le nom etait le probleme. Dans les artefacts que cet outil examine - suites TLS,
certificats, configurations - `rsaEncryption` designe du transport de cle, et
c'est exactement ce qu'un KEM remplace. L'entree s'appelle desormais
`RSA-KEY-TRANSPORT`, avec `RSA-ENCRYPTION` conserve en alias. Le chiffrement de
charge utile par RSA-OAEP migre vers la meme cible, en construction KEM-DEM.

### Note de modelisation : SHA-256 n'est pas signale

Le tableau du cahier des charges associe SHA-256 a SHA-3-256. La table ne le
marque pas comme necessitant une migration.

Grover ramene la resistance a la preimage de SHA-256 de 2^256 a 2^128, hors de
portee, et la resistance aux collisions n'est pas affectee dans un modele
realiste. Le NIST comme l'ANSSI conservent SHA-256 apres migration
post-quantique. Le signaler produirait un constat sur chaque appel de hachage
d'une base de code et noierait les constats qui comptent.

Remplacer SHA-256 par SHA-3-256 reste un choix d'hygiene defendable ; ce n'est
pas une exigence post-quantique, et l'outil ne doit pas le presenter comme telle.
AES-128 est traite differemment : 64 bits de securite residuelle face a Grover
le placent sous la recommandation post-quantique de l'ANSSI, d'ou deux lignes
distinctes pour AES la ou les autres primitives sont sans parametre. Voir la
note de verification ci-dessous pour ce que cette recommandation dit
exactement - le statut retenu n'est pas `Deprecated`.

---

### Note : extension du registre (decembre 2026)

Dix-sept lignes ajoutees, chacune citant une edition datee lue dans la source.
Trois choix meritent d'etre ecrits plutot que tus :

- **Les jeux de parametres ML-KEM et ML-DSA deviennent des lignes**, alors que
  RSA reste sans parametre. Ce n'est pas une entorse a la regle « sans parametre
  la ou il ne change pas le verdict » : ML-KEM-512 est accepte mais deconseille
  par PG-083 section 2.2.2 (« preferable d'utiliser [...] ML-KEM-768 »), le
  statut differe donc. SLH-DSA reste une ligne, ses douze jeux etant des
  alias : aucune source ne les distingue.
- **Un standard non publie n'est jamais `compliant`.** FN-DSA (FIPS 206 « in
  development » sur la page du projet PQC du NIST au 13/12/2026) et HQC
  (selectionne le 11/03/2025, NIST IR 8545 ; « after publication, HQC will also
  be an approved [...] scheme », NIST IR 8547 section 4.1.2) rendent
  `not-applicable` sous les deux profils. FrodoKEM et Classic McEliece rendent
  `non-compliant` sous `nist-fips-203` (NIST IR 8547 section 4.1.2 : ML-KEM est
  le seul KEM approuve) ; PG-083 accepte FrodoKEM hybride (section 2.2.2) et
  ne nomme pas Classic McEliece, que le BSI recommande (TR-02102-1 2026-01,
  section 2.4.2).
- **RC4 cite la RFC 7465, pas l'ANSSI**, qui ne le nomme pas : meme
  raisonnement que pour DSA.

Les groupes hybrides TLS de la RFC 10024 sont `compliant` sous `anssi-2026` :
c'est le « mode d'hybridation conforme » de la section 2.2 (KEM classique +
KEM post-quantique). C'est une lecture : PG-083 ne nomme pas X25519, mais
Curve25519 satisfait litteralement RegleCourbeElliptiqueGFp.1.

---

## ADR-010 - Detection statique par AST, jamais par expression reguliere

**Contexte.** Le principe `no_vibe_coding` proscrit les regex fragiles. Un
scanner cryptographique est particulierement expose : un motif textuel sur
`sha1` signale une methode nommee `sha1` sur un objet quelconque, et rate
`from hashlib import sha1 as digest`.

**Decision.** La detection lit l'arbre syntaxique produit par Tree-sitter et
compare les sites d'appel a une table explicite d'API de bibliotheques. Aucune
expression reguliere ne touche au code source. Une API absente de la table ne
produit rien.

**Consequences.**

Le detecteur distingue `hashlib.sha1(...)` d'une methode homonyme sur un objet
local. Une fixture le verifie : `tests/fixtures/no_crypto.py` contient des
identifiants qui ressemblent a de la cryptographie sans en etre, et le scan doit
rendre une liste vide.

La marche dans l'arbre est iterative, pas recursive. Le scanner lit du code que
l'utilisateur n'a pas ecrit ; une expression profondement imbriquee ne doit pas
epuiser la pile.

Le cout est une couverture qui n'avance qu'au rythme de la table. C'est le
comportement voulu : une lacune connue vaut mieux qu'un constat invente.

**Ecarte.** Regex sur le source : faux positifs sur les homonymes, faux negatifs
sur les alias d'import. Analyse de flot de donnees : resoudrait les alias, pour
un cout sans rapport avec le gain a ce stade.

### Deux lacunes assumees

`algorithms.AES` est volontairement absent de la table. La longueur de cle est
un argument d'execution, et AES-128 et AES-256 tombent de part et d'autre de la
marge de Grover. Choisir l'un des deux serait une invention ; choisir le plus
favorable masquerait un risque reel. Un test verifie qu'aucun constat AES n'est
emis par le detecteur Python.

La generation de cle asymetrique ne dit pas si la cle signera ou transportera.
`rsa.generate_private_key` et `ec.generate_private_key` portent donc un
`caveat` qui remonte jusqu'au rapport, plutot qu'un choix silencieux. Les sites
qui levent l'ambiguite - `padding.OAEP` pour le transport, `padding.PSS` pour la
signature - sont mappes sans reserve.

### Severite provisoire

Le detecteur derive une severite et un score du seul primitif observe.
`Severity::Critical` n'est jamais emis : il est reserve aux donnees dont
l'exigence de confidentialite est longue, information qu'un fichier source ne
porte pas. Le moteur de regles affine ensuite contre le profil applicable
(ADR-006).

### Anonymisation

Sous `--anonymize`, les extraits de code sont supprimes et le chemin est
remplace par un index prefixe du detecteur (`file-PY-0003`, `file-CERT-0001`).
La correlation reste possible a l'interieur d'un rapport, pas entre deux
rapports.

Le prefixe n'est pas decoratif. Chaque detecteur numerote sa propre liste de
fichiers et un rapport en agrege plusieurs : sans lui, `file-0000` designerait
un fichier Python, un fichier JavaScript et un certificat dans le meme
document. Une correlation intra-rapport ne serait pas seulement limitee, elle
serait fausse.

Un condensat stable d'un scan a l'autre demanderait une fonction de hachage,
donc une dependance cryptographique que le workspace n'a pas encore. A traiter
quand elle arrivera, pas avant : un hachage non cryptographique sur des chemins
courts se reverse par force brute et donnerait une fausse garantie.

### Convention de nommage : `key`

Dans ce projet, `key` designe du materiel de cle cryptographique et rien
d'autre. Toute autre notion prend un nom explicite : `callee` pour un site
d'appel, `occurrence_id` pour un compteur, `identifier` pour un identifiant.

La regle n'est pas cosmetique. Les tables d'API de `pqc-scan/src/lang/`
(`python.rs`, `javascript.rs`, `go.rs`, `rust.rs`) declaraient un champ
`key: &'static str` : gitleaks a signale `key: "padding.PSS"` sous sa regle
`generic-api-key`, et il avait raison de le faire. Un identifiant nomme `key`
recevant une chaine litterale est exactement le motif qu'un scanner de secrets
existe pour attraper.

Le correctif a ete de renommer le champ, pas d'ajouter le fichier a la liste
d'exclusion de `.gitleaks.toml`. Affaiblir le detecteur de secrets d'un projet
cryptographique pour accommoder un nom mal choisi aurait echange une vraie
protection contre une commodite.

## ADR-011 - Un moteur, une description par langage

### Contexte

Le detecteur Python a ete ecrit en un seul module : parcours de l'arbre,
correspondance des appels, construction des constats. Ajouter JavaScript par
copie de ce module aurait duplique la notation, l'anonymisation, la
construction des identifiants et le tri - quatre endroits ou une correction
future s'applique une fois et manque les autres.

### Decision

Le code est separe en deux. `pqc-scan::source` porte le moteur : parcours,
resolution contre le registre, notation, identifiants, anonymisation. Il ne
connait aucune grammaire. `pqc-scan::lang` porte une description par langage,
un `LanguageSpec` : extensions revendiquees, grammaire Tree-sitter, table
d'API, et deux fonctions d'extraction propres a la grammaire - lire le chemin
appele a un site d'appel, lire le nieme argument litteral.

Un `LanguageSpec` est une valeur, pas un trait implemente par un type. Il n'y a
rien a specialiser : chaque langage fournit les memes sept champs, dont trois
pointeurs de fonction. Un trait aurait impose des generiques ou des objets-trait
pour ne rien gagner.

Ajouter un langage, c'est ajouter un fichier dans `lang/` et une entree dans
`lang::ALL`. Rien du chemin de parcours ou de rapport ne change.

### Consequences

Le prefixe des identifiants de constat vient du spec (`PY-`, `JS-`, `TS-`), donc
un scan multi-langages ne peut pas produire deux constats de meme identifiant.
Un test verifie que deux langages ne revendiquent pas la meme extension : le cas
echeant, le meme fichier serait analyse par deux grammaires et compte deux fois.

JavaScript et TypeScript partagent la table et les fonctions d'extraction mais
restent deux specs. Les extensions different, et un `.ts` analyse par la
grammaire JavaScript produit un noeud d'erreur a chaque annotation de type.
TypeScript utilise la grammaire TSX, superset pour les constructions lues ici.

### Alternative rejetee

Un `SourceDetector<L: SourceLanguage>` generique. Meme resultat, avec un
parametre de type qui remonte dans chaque signature publique et un `PhantomData`
dans la structure. Le cout est reel et le benefice nul : rien n'est monomorphise
utilement, le pointeur de fonction n'est pas sur un chemin chaud.

### Note de modelisation : l'algorithme nomme par un argument

La premiere table ne savait qu'une chose : le callee determine le primitif.
`hashlib.sha1()` suffit. En JavaScript, la surface reelle est ailleurs :
`crypto.createHash('sha1')`, `crypto.subtle.digest('SHA-1', data)`,
`crypto.generateKeyPairSync('rsa', ...)`. Le callee seul n'y designe aucun
algorithme.

Une entree declare donc soit `Resolution::Fixed`, soit
`Resolution::Argument { index }`. Dans le second cas le moteur lit le litteral
et le passe a `AlgorithmRegistry::resolve`, qui normalise et suit les alias.
Un argument qui n'est pas un litteral - une variable, un template interpole -
ne resout rien. `createHash(config.digest)` est invisible pour cet outil, et
c'est le comportement correct : rapporter une valeur que le fichier ne contient
pas serait une invention.

Ce mecanisme sert aussi Python, ou `hashlib.new("sha1")` posait le meme
probleme.

### Note de modelisation : le chemin appele, entier ou rien

La premiere version retombait sur le nom de methode nu quand le receveur
n'etait pas un identifiant simple. `key.public_key().encrypt(...)` donnait
`encrypt`. Aucune entree de table ne s'appelait ainsi, donc la faille est restee
theorique - mais elle attendait la premiere entree a un segment de trop.

Le moteur construit maintenant le chemin complet (`crypto.subtle.digest`,
`forge.md.sha256.create`) et ne rend rien quand un maillon n'est pas un
identifiant : resultat d'appel, indexation, acces calcule. Une entree est donc
aussi precise que le source l'est.

Limite connue : les imports ne sont pas resolus. Un objet local nomme `crypto`
et portant une methode `createHash` produit un constat. Cela demanderait un
suivi des liaisons, hors du perimetre d'un detecteur qui lit un fichier a la
fois.

## ADR-012 - Le code de sortie est le contrat avec la CI

### Contexte

`pqc-scan` doit servir a deux lecteurs : un humain qui lit un terminal et un
pipeline qui decide de casser un build. Les deux ont besoin de choses
differentes du meme run.

### Decision

Quatre codes de sortie, documentes dans `--help` :

| Code | Signification |
|---|---|
| 0 | scan termine, rien au-dessus de `--fail-on` |
| 1 | constats au niveau de `--fail-on` ou au-dessus |
| 2 | erreur d'invocation |
| 3 | erreur de scan (racine absente, illisible) |

Le code 0 ne signifie donc pas « rien ne s'est mal passe ». Un scan qui trouve
un primitif casse a fait son travail et doit quand meme faire echouer le build.
Separer 2 et 3 permet a un pipeline de distinguer « le pipeline est mal
configure » de « le depot analyse pose probleme », ce qui n'est pas la meme
astreinte pour celui qui recoit l'alerte.

`--fail-on` vaut `high` par defaut et `--min-severity` vaut `informational` :
par defaut le rapport est complet et l'echec est selectif. Les deux seuils sont
independants pour qu'un inventaire exhaustif puisse etre produit sans casser le
build, et inversement.

### Consequences

Un constat filtre par `--min-severity` ne peut pas declencher `--fail-on` : le
filtre s'applique avant. C'est voulu - remonter un echec pour un constat absent
du rapport serait inexplicable pour celui qui lit la sortie - mais cela veut
dire qu'un `--min-severity high --fail-on medium` ne fait jamais echouer : le
filtre retire les constats `medium` avant que le seuil ne les voie.

### Sortie JSON ecrite a la main

ADR-004 renvoie la decision sur `serde` aux rapporteurs de `pqc-compliance`,
qui devront produire SARIF, HTML et XML depuis les memes donnees. Prendre serde
maintenant pour une seule forme plate et figee trancherait cette question par
accident.

Le module `json` du binaire ecrit donc le document directement. Le perimetre est
volontairement reduit : pas de parsing, pas de type `Value`, pas de reflexion.
La seule partie qui peut etre fausse sans qu'un test s'en apercoive est
l'echappement des chaines - un extrait de code est de la donnee utilisateur -
donc c'est la que sont les tests.

Les tests d'integration relisent la sortie avec `serde_json`, en dependance de
developpement. Comparer la sortie a une chaine attendue ne prouverait que sa
coherence avec elle-meme ; la faire analyser par une implementation
independante est ce qui transforme « c'est du JSON valide » en constat.

### `lexopt` plutot que `clap`

La surface est de huit options et un argument positionnel. `clap` apporterait
une macro derive, une crate de couleur et une crate de largeur de terminal pour
produire un texte d'aide que le fichier ecrit en vingt lignes. `lexopt` est une
crate sans dependance et la boucle de parsing reste lisible, ce qui compte plus
ici que l'ergonomie : un `--exclude` mal analyse scanne silencieusement un
repertoire que l'utilisateur voulait exclure.

Un nom de profil inconnu n'est pas une erreur mais un `ComplianceProfile::Custom`.
Les organisations sous LPM ou SecNumCloud portent leurs propres profils, et la
ligne de commande n'a pas a rejeter un nom qu'elle ne connait pas.

### Note : un controle qui s'auto-dispense

Le job `no-network` de la CI a ete vert de sa creation jusqu'a la PR #9 sans
jamais tracer un seul binaire. Le workspace n'en produisait aucun, le glob ne
correspondait a rien, et la garde `if [ ${#binaries[@]} -eq 0 ]` sortait en
code 0 avec le message « aucun binaire a verifier ».

L'echec n'a ete visible qu'au moment ou le premier binaire est apparu : le
script n'avait pas le bit d'execution dans l'index Git - il a ete cree depuis
Windows, ou `core.fileMode` est faux - et le job est tombe en code 126.

Deux corrections, la seconde etant la vraie lecon. Le bit d'execution est pose
dans l'index (`git update-index --chmod=+x`), et le job echoue desormais quand
il n'a rien verifie. Un controle qui se declare satisfait faute de matiere est
pire qu'un controle absent : il produit une coche verte pour une garantie qu'il
ne tient pas. La regle vaut pour tous les jobs de ce depot.

Le job trace aussi un scan complet, pas seulement `--help` : c'est le chemin ou
une dependance ouvrirait une socket si elle devait le faire.

### Note : revue des gardes « rien a faire »

La lecon du job `no-network` a ete appliquee au reste de la chaine de controle.
Quatre autres endroits se declaraient satisfaits sans avoir rien verifie.

`scripts/security-scan.sh` sautait silencieusement tout outil absent du PATH.
Sur un poste sans semgrep ni trufflehog - la configuration reelle du poste de
developpement - il affichait « aucun probleme detecte » apres avoir execute deux
controles sur cinq. Un outil absent est desormais un echec, et le script liste
ce qui n'a pas tourne.

Le hook `pre-push` sautait le scan gitleaks quand la branche n'avait pas
d'amont, c'est-a-dire a sa premiere poussee - le moment ou tous les commits sont
nouveaux, donc celui ou le scan compte le plus. Il se rabat maintenant sur
`origin/main..HEAD`. Un gitleaks absent du PATH y est aussi un echec et non un
saut.

Le job `static-analysis` lancait `semgrep --error --config .semgrep/` sans
verifier que le dossier contienne une regle. Un dossier vide ou un fichier
tronque aurait donne un scan vert. Le job compte maintenant les identifiants de
regle avant de lancer le scan.

Le controle evident aurait ete `semgrep --validate`, ecarte apres essai : cette
commande interroge `semgrep.dev/c/p/semgrep-rule-lints`. Elle aurait introduit
un appel reseau dans la CI d'un projet dont l'argument central est de ne pas en
faire, et aurait echoue sur un runner air-gap. Meme motif que le rejet de
`--config=auto`.

### Note : la feature `network` n'appliquait rien

`docs/SECURITY.md` affirmait que la feature `network` etait « desactivee par
defaut » et qu'elle constituait la garantie « zero reseau » au niveau
compilation. Les trois `Cargo.toml` declaraient bien `network = []`, mais aucun
`#[cfg(feature = "network")]` n'existait dans le code : la feature ne changeait
rien, ni activee ni desactivee. La documentation decrivait une protection
absente.

Deux issues possibles : retirer l'affirmation, ou l'implementer. La seconde
coute huit lignes, alors la voici. `network` seule declenche un `compile_error!`
dans chaque crate ; une feature `allow-network` la libere. La garde ne rend rien
impossible - elle oblige a ecrire l'intention dans un diff relisible. La
protection reelle reste `deny.toml` et `strace`.

`--all-features` active les deux, donc la CI reste verte, et un nouveau job
verifie que `cargo check --features network` echoue bien. Une affirmation non
testee devient fausse tot ou tard sans que personne le remarque : c'est
exactement ce qui venait de se produire.

### Note : actions GitHub epinglees par SHA

Les workflows referencaient leurs actions par tag (`actions/checkout@v7`) et,
pour trufflehog, par branche (`@main`). Une action tierce s'execute dans le
runner avec le jeton du depot ; referencee par une ref mobile, elle peut changer
sans qu'aucun diff ne le montre. Le proprietaire de l'action deplace le tag, et
le run suivant execute du code que personne ici n'a relu. C'est le vecteur des
compromissions de chaine d'approvisionnement CI observees ces dernieres annees,
et `@main` en est la forme la plus exposee.

Les references sont desormais des SHA de commit, avec la version lisible en
commentaire de fin de ligne. Dependabot est deja configure pour
`github-actions` et maintient les deux ensemble. Aucun compte n'est ecrit ici :
un chiffre juste le jour ou on l'ecrit est faux au commit suivant, et c'est
`scripts/check-action-pins.sh` qui doit porter la garantie.

Un cas particulier : `dtolnay/rust-toolchain` deduit le toolchain a installer du
nom de la ref. Sous la forme `@stable`, c'est le nom qui porte l'information.
Epinglee par SHA, l'action ne peut plus rien deduire et le toolchain passe
explicitement en entree `with: toolchain: stable`.

`scripts/check-action-pins.sh` verifie qu'aucune reference ne repasse en tag ou
en branche. Il couvre aussi les images de conteneur de job (`container: image:`),
et pas seulement les lignes `uses:` : une image referencee par tag est mutable
exactement comme une action, le checkout s'execute a l'interieur et elle voit le
jeton du job. Il tourne dans `security-audit.yml` avant l'installation des outils,
qui prend le gros du temps du job, et dans `scripts/security-scan.sh` en local.
Comme les autres controles depuis la revue precedente, il echoue s'il ne trouve
aucune action a verifier.

## ADR-013 - Decodage X.509 par `x509-cert`, et ce qu'un certificat rapporte

### Contexte

`deny.toml` interdit `openssl-sys` : dependance native dont la version varie
d'une distribution a l'autre, ce qui casse la reproductibilite du build, et pile
TLS complete dont le projet n'a pas l'usage. Restaient deux options, ecrire un
decodeur DER ou prendre une crate Rust pure.

### Decision

`x509-cert`, de RustCrypto. Douze crates transitives contre trente pour
`x509-parser`, `forbid(unsafe_code)`, decodage PEM inclus. Elle vient de
l'organisation qui publie les implementations ML-KEM et ML-DSA vers lesquelles
cet outil oriente les migrations.

Le decodeur ecrit a la main a ete ecarte. Le parsing de certificat est un nid a
CVE classique, et la strategie de test prevoit deja du fuzzing dessus : ecrire
soi-meme la partie la plus exposee d'un outil dont toute la valeur est
l'exactitude aurait ete le choix fragile, pas le choix minimaliste.

### Deux constats par certificat, pas un

Un certificat porte sa cryptographie a deux endroits, et ils repondent a deux
questions differentes. L'algorithme de signature dit comment l'emetteur l'a
signe : c'est le probleme de qui doit reemettre la chaine. La cle publique du
sujet dit quelle est la cle du porteur : c'est le probleme de qui doit la faire
tourner. Les deux sont rapportes separement.

### L'OID de signature est composite

`sha1WithRSAEncryption` nomme a la fois un schema de signature et un condensat.
Ne rapporter que la moitie signature perdrait le SHA-1, qui sur un certificat
est un constat d'aujourd'hui et non un constat quantique - les collisions SHA-1
sont pratiques depuis 2017.

Une table explicite d'OID composites les separe en paire. Meme regle que
les tables de langage : un OID absent de la table ne produit pas de devine, il
produit seulement la moitie signature, que les alias du registre resolvent
deja. `RSASSA-PSS` y figure sans condensat : il le porte dans les parametres
d'algorithme, pas dans l'OID.

Ed25519 etait un cas different, et une lacune assumee : absent de la table
d'OID **et** du registre, il ne produisait aucun constat, silencieusement.
**Revise par ADR-019** : EdDSA est desormais une ligne du registre, Ed25519 et
Ed448 sont dans la table d'OID, et un certificat Ed25519 produit ses deux
constats avec un verdict PG-083. La verification tient en une commande :
`pqc-scan pqc-scan/tests/fixtures/certificates/ed25519.pem`.

### Jamais d'extrait

`Finding::evidence` reste `None` pour tout constat de ce detecteur, meme sans
`--anonymize`. Un fichier `.pem` est un conteneur : celui qui porte un
certificat porte aussi souvent la cle privee juste a cote. Un detecteur qui
copierait des octets d'un tel fichier dans un rapport finirait par y copier du
materiel de cle. Il n'y a de toute facon aucune ligne source a montrer.

Pour la meme raison, `.key` ne figure pas dans les extensions revendiquees.

### Un fichier illisible : erreur ou saut

Un `.pem` qui n'est pas un certificat est le cas ordinaire dans une arborescence
reelle - c'est une cle privee. Le sauter est la bonne reponse, comme
`collect_files` saute un fichier illisible : un mauvais fichier ne doit pas
annuler un inventaire.

Mais si la racine du scan EST ce fichier, la question posee est differente :
l'utilisateur demande ce que contient ce certificat-la. La reponse est alors
`CoreError::MalformedCertificate`, code PQC-1101, et le binaire sort en 3.

### Taille de cle : extraite, mais sans effet sur le verdict

Le detecteur avait ete ecrit sans lire la longueur du module RSA ni la courbe
nommee, au motif que la taille ne change aucun verdict sous la table actuelle -
toutes les tailles de RSA sont `Broken` ou `Deprecated`.

**Revise par ADR-018.** Les deux sont lues et rapportees : la sortie CSV porte
`key_bits` et `named_curve`, et le texte affiche la courbe entre crochets. Le
raisonnement d'origine tient toujours sur son autre moitie : la taille est une
observation, pas une entree de decision, et aucun seuil date ne s'y applique
encore.

### Note : quand une exclusion de gitleaks est legitime

L'arrivee de `x509-cert` a fait passer `gitleaks detect --source . --no-git` de
zero a six constats. Diagnostic : ils viennent tous de
`target/debug/deps/libpem_rfc7468-*.rmeta`, les metadonnees de compilation de la
crate `pem-rfc7468` que `x509-cert` tire pour le decodage PEM. Le texte
signale est l'exemple de documentation de cette crate - un litteral de cle
Ed25519, accompagne dans son propre source de la mention « NOTE: do not actually
put private key literals into your source code!!! ».

Ce n'est pas une fuite. Mais laisser le constat aurait ete pire qu'une fuite
absente : `scripts/security-scan.sh` aurait signale six problemes a chaque
execution, sur chaque poste, indefiniment. Un detecteur qui crie au loup a
chaque passage finit ignore, et c'est alors le vrai constat qui passe inapercu.

`target/` est donc exclu dans `.gitleaks.toml`. Cette decision contredit en
apparence celle prise pour le champ `key` des tables d'API de
`pqc-scan/src/lang/`, ou l'allowlist avait
ete refusee. Le critere qui separe les deux :

> Une exclusion ne se justifie que si elle ne couvre rien qui puisse atteindre
> un commit.

`target/` est ignore par Git : rien de ce qu'il contient ne peut partir dans
l'historique, et rien de ce qu'il contient n'a ete ecrit ici.
`pqc-scan/src/lang/` part dans l'historique, donc l'exclure aurait ouvert un
angle mort reel - le correctif etait de renommer le champ.

L'exclusion vise le segment de chemin exact : `(^|/)target/`. Verifie par sonde,
un bloc de cle privee factice est toujours detecte dans `pqc-scan/src/` comme
dans un repertoire nomme `mytarget/`, et seul `target/` est ignore.

Portee de l'incident, pour memoire : nulle cote CI. Le job `secret-scan` analyse
l'historique Git et le hook `pre-commit` analyse l'index ; ni l'un ni l'autre ne
voit `target/`. Seul le scan de l'arbre de travail etait touche.

### Note : verification des references de la table

Les references de `pqc-rules` avaient ete ecrites de memoire et n'avaient jamais
ete confrontees aux documents. Sur un outil de conformite, une reference fausse
est pire qu'une reference absente : elle prete a un verdict une autorite
empruntee. Passe de verification mene le 28 aout 2026 contre les sources
primaires. Quatre erreurs, dont deux portaient sur le fond et pas seulement sur
la citation.

**« ANSSI, RGS annexe B1 » designait le mauvais document.** Le RGS v2.0 annexe B1
existe, mais c'est un texte de fevrier 2014, anterieur au post-quantique, qui ne
dit rien du sujet. Le document reellement applicable est ANSSI-PG-083,
« Regles et recommandations concernant le choix et le dimensionnement des
mecanismes cryptographiques », version 3.00 du 20 mars 2026.

**AES-128 n'est pas deprecie par l'ANSSI.** La table le classait `Deprecated`.
PG-083 section 2.1.1 fixe le minimum a 128 bits par RegleTailleCleSym, qu'AES-128
respecte. Ce qu'il ne respecte pas est RecoPQTailleCleSym : « lorsqu'une securite
post-quantique est visee, il est recommande d'employer des cles symetriques d'au
moins 192 bits ». Le statut est corrige en `Compliant`, la migration restant
portee par `QuantumRisk::Weakened`. Consequence secondaire : AES-192 satisfait
deja la recommandation, alors que la table ne propose que AES-256 comme cible.
L'outil est donc plus strict que la source qu'il cite, ce qui est un choix
defendable mais devait etre ecrit plutot que tu.

**La source citee pour DSA ne parlait pas de DSA.** PG-083 ne traite pas la DSA
classique, seulement ECDSA et ECKCDSA. Le statut `Forbidden` s'appuie desormais
sur FIPS 186-5 section 4 : « This standard no longer approves the DSA for digital
signature generation ». Une reference americaine pour une regle americaine, plutot
qu'une autorite francaise invoquee a tort.

**NIST IR 8547 est un brouillon.** Cite comme s'il etait final, il n'est publie
qu'en Initial Public Draft, novembre 2024, et le passage sur les fonctions de
hachage est en section 4.1.3 et non 3. Le suffixe `ipd` figure maintenant dans la
citation. A re-verifier avant publication : un brouillon peut etre remplace.

Les sections d'ANSSI-PG-083 et de NIST IR 8547 ont ete lues dans les PDF
eux-memes, pas deduites d'un resume.

Un invariant a ete ajoute au passage : `every_reference_names_a_dated_edition`
refuse une citation sans millesime. C'est exactement ainsi que « ANSSI, RGS
annexe B1 » avait pu designer pendant des mois un document de 2014 sans que rien
ne le signale. Le test a ete verifie par sonde, en retirant la date de FIPS 202.

### Note : seconde passe de verification (13 decembre 2026)

Relecture des citations contre les PDF officiels : ANSSI-PG-083 v3.00
(messervices.cyber.gouv.fr, fichier anssi-guide-mecanismes-crypto-3.00.pdf) et
NIST IR 8547 dans son edition **finale d'octobre 2026** (nvlpubs.nist.gov,
approuvee le 21/10/2026). Cinq corrections :

- **SHA-1 et les condensats** : le profil citait PG-083 section 2.1.3, qui traite
  des MAC. Les fonctions de hachage sont en section 2.1.4 (RegleHachage,
  RecoPQHachage) ; la table avait raison.
- **AES-128 / AES-256** : le profil citait la section 2.1.4 pour
  RecoPQTailleCleSym ; la recommandation est en section 2.1.1. La table avait
  raison.
- **ReglePQSecuAsym** est enoncee dans l'introduction de la section 2.2, pas en
  2.2.1.1 (qui est la factorisation). Les lignes RSA, ECDSA, ECDH, EdDSA et DH
  citent desormais « section 2.2 (ReglePQSecuAsym) » puis la section du probleme
  mathematique (2.2.1.1 ou 2.2.1.2).
- **SHA-256 et SHA3-256 sous `anssi-2026`** passent de `compliant` a
  `recommendation-not-met` : la section 2.1.4 les nomme explicitement comme non
  conformes a RecoPQHachage (empreintes d'au moins 384 bits recommandees). Meme
  raisonnement que pour AES-128 ; ne pas l'appliquer rendait l'outil plus
  laxiste que sa source. Aucun effet sur le code de sortie
  (`recommendation-not-met` ne fait pas echouer, ADR-016). SHA-384 et SHA-512
  satisfont la recommandation par leur taille d'empreinte.
- **NIST IR 8547 n'est plus un brouillon.** Le suffixe `ipd` est retire ; la
  citation sur SHA-2/SHA-3 (« NIST does not expect to need to transition away... »)
  est en section 2.1.3 de l'edition finale, les tableaux AES (tableau 6) et
  condensats (tableau 8) en section 4.1.3 - et non 4.1.2 pour AES. SP 800-131A
  Rev. 3 reste a l'etat de brouillon (ipd du 21/10/2024, pas d'edition finale sur
  le CSRC au 13/12/2026).

Un invariant est ajoute : `anssi_citations_agree_with_the_algorithm_table`
exige que, lorsque la table et le profil citent PG-083 pour la meme primitive,
les numeros de section du profil figurent dans la reference de la table.

## ADR-014 - `pqc-migrate` planifie une migration, il ne la fait pas

### Contexte

Le cahier des charges decrit `pqc-migrate` comme un « assistant de migration
code-by-code » : transformation d'AST via Tree-sitter avec preservation du
formatage, « migration automatique entre librairies crypto », et un mode dry-run
produisant un diff Git.

Aucune ligne n'en a encore ete ecrite. C'est le bon moment pour constater que ce
perimetre ne peut pas etre tenu honnetement.

### Pourquoi la reecriture automatique n'est pas realisable

Un codemod fonctionne quand deux conditions tiennent : la transformation
preserve la semantique, et elle est locale au fichier. `go fix`, les editions
Rust, un renommage d'API remplissent les deux. La migration post-quantique n'en
remplit aucune.

**Ce n'est pas un changement de code, c'est un changement de protocole.**
Remplacer RSA en transport de cle par ML-KEM change le format sur le fil. Les
deux extremites doivent changer ensemble. Un outil qui reecrit un cote produit un
systeme qui compile et n'interopere plus - une panne en production, pas une
erreur de compilation.

**Ce n'est pas une substitution d'appel.** RSA-OAEP expose `encrypt(donnees)`.
ML-KEM expose une encapsulation qui rend un couple (chiffre, secret partage),
apres quoi un DEM - AES-GCM - chiffre reellement les donnees. On passe d'un appel
a une construction KEM-DEM. Et puisque l'ANSSI recommande l'hybridation
(PG-083 v3.00, section 2.2.2), la cible n'est pas ML-KEM mais ML-KEM compose avec
un mecanisme classique : un cran de restructuration de plus.

**Les tailles changent d'un ordre de grandeur, et le fichier reecrit ne dit pas
ou cela casse.** Cle d'encapsulation ML-KEM-768 : 1184 octets, chiffre 1088
octets (FIPS 203, table 3), contre 256 octets pour un module RSA-2048. Signature
ML-DSA-65 : 3309 octets (FIPS 204, table 2), contre 64 octets pour une signature
ECDSA P-256 brute. Une colonne de base de donnees dimensionnee, un tampon fixe,
un code QR, une carte a puce, une hypothese sur la taille d'un enregistrement :
tout cela casse, et rien de tout cela n'est visible dans l'AST.

**Le reste ne vit pas dans le code.** Chaine de certification, support HSM,
formats de stockage de cles, procedures de rotation et de restauration,
disponibilite d'implementations de qualite production dans l'ecosysteme vise.

### Decision

`pqc-migrate` produit un **plan de migration** et une **analyse d'impact**. Il ne
reecrit pas le code, sauf pour un sous-ensemble etroit, explicitement enumere,
active a la demande.

Trois sorties :

1. **Plan.** Pour chaque constat : la cible, la forme recommandee (hybridation le
   cas echeant), ce qui doit changer aux deux extremites, les contraintes
   declenchees - taille, format persiste, interoperabilite - et l'ordre des
   operations.
2. **Impact.** Le graphe des usages : quels sites d'appel partagent une cle,
   quels certificats la portent, ce qu'un changement entraine ailleurs.
3. **Reecritures locales.** Uniquement les transformations qui preservent la
   semantique et ne traversent aucune frontiere : un condensat non
   interoperable - cle de cache, empreinte de fichier, deduplication - passant de
   SHA-1 a SHA-256. Diff en dry-run, jamais applique sans confirmation.

Tout le reste est **refuse avec un motif**. Le refus motive est une
fonctionnalite, pas une lacune : il indique ou est le travail reel.

### Consequences

Le plan n'a d'interet que si les regles de conformite existent : les seuils dates
de PG-083 (module RSA d'au moins 3072 bits a partir de 2031, securite
post-quantique visee au-dela du 1er janvier 2030) sont precisement ce qu'un plan
doit ordonner. `pqc-migrate` depend donc du moteur de conformite, pas l'inverse.

`Remediation` devra pouvoir exprimer une hybridation. Aujourd'hui elle ne porte
qu'une cible unique, ce qui suffit a dire « ML-KEM-768 » et pas a dire « ML-KEM-768
compose avec ECDH ».

La description publique du projet doit cesser de promettre une migration
automatique. C'est corrige dans `README.md` en meme temps que cet ADR.

### Alternatives ecartees

**Le reecriveur d'AST tel que specifie.** Ecarte pour les raisons ci-dessus. Ce
n'est pas une question de difficulte d'implementation : l'information necessaire
n'est pas dans le code source.

**Abandonner la crate.** Ecarte aussi. La valeur de planification est reelle et
c'est meme la partie que personne ne fait : les outils existants s'arretent a
l'inventaire.

### Reserve honnete

Il existe un cas ou une migration automatisee se concoit : un systeme ferme dont
on controle les deux extremites et dont le format est interne - du chiffrement au
repos avec une enveloppe versionnee. Meme la, il faut migrer les donnees deja
stockees, ce qui est un plan de bascule et non un correctif de code. La
conclusion tient.

## ADR-015 - Une cible de migration est une composition, pas un identifiant

### Contexte

L'outil ecrivait « migrate to ML-KEM-768 » et « migrate to ML-DSA-65 ».
`Replacement` ne portait qu'un `AlgorithmId`, donc il ne pouvait rien dire
d'autre.

ANSSI-PG-083 v3.00, lu le 28 aout, est explicite sur les deux :

> Utilise sans hybridation et quel que soit le jeu de parametres utilise, le
> mecanisme d'encapsulation de cles ML-KEM ne respecte pas la regle
> RegleSecuAsym. (section 2.2.2)

> Utilise sans hybridation et quel que soit le jeu de parametres utilise, le
> mecanisme de signature numerique ML-DSA ne respecte pas la regle
> RegleSecuAsym. (section 2.2.3)

L'outil ne se contentait donc pas de proposer autre chose que ce que l'ANSSI
recommande : il recommandait une configuration que la reference qu'il cite
declare non conforme. Sur un outil de conformite ANSSI, c'est le pire mode de
defaillance possible - il ne se trompe pas en silence, il se trompe avec
autorite.

### Decision

`Replacement::target` devient un `MigrationTarget` a deux formes :

- `Direct(id)` - le mecanisme remplace l'observe seul.
- `Hybrid { post_quantum, classical }` - il doit etre compose avec un mecanisme
  classique.

Toute primitive asymetrique cassee par Shor pointe desormais vers une cible
hybride. Un invariant le verifie, `every_broken_asymmetric_primitive_migrates_to_a_hybrid`,
de sorte qu'une entree future ajoutee avec une cible nue fait echouer la suite.

Le hachage garde une cible directe : la regle ne concerne que l'asymetrique.
SHA-3-256 remplace SHA-1 seul.

### Ce que la sortie donne, et pourquoi elle surprend

Sur un constat ECDH, le rapport dit maintenant :

    high: ECDH (score 70)
      migrate to ML-KEM-768 hybridised with ECDH

Le mecanisme signale reapparait dans sa propre remediation. Ce n'est pas une
erreur, c'est le sens de l'hybridation : on ne retire pas ECDH, on lui adjoint
ML-KEM. Le constat dit « ECDH seul ne suffit plus », la remediation dit avec quoi
le composer. C'est vraisemblablement l'information la plus utile que l'outil
produise, et elle etait impossible a exprimer avant ce changement.

### Consequences sur le format JSON

Le champ plat `target` disparait. La remediation porte `form`, `post_quantum` et
`classical`. Un consommateur qui lisait `target` echoue desormais bruyamment, au
lieu de lire la moitie post-quantique et de recommander une configuration non
conforme. Pour un changement de cette nature, une rupture visible vaut mieux
qu'une compatibilite trompeuse. Un test verifie qu'aucune cle `target` ne
reapparait.

### SLH-DSA, la raison pour laquelle la distinction n'est pas cosmetique

Une entree a ete ajoutee a la table. PG-083 section 2.2.3 : SLH-DSA « peut donc
etre utilise tel quel apres 2030 », sa securite reposant sur une fonction de
hachage conforme, ce qui satisfait a la fois RegleSecuAsym et ReglePQSecuAsym.

C'est la seule primitive post-quantique de la table conforme sans hybridation.
Sans elle, `MigrationTarget` aurait pu se reduire a « toujours hybride » et le
type n'aurait rien apporte. Ses signatures sont en revanche nettement plus
volumineuses que celles de ML-DSA : c'est un choix de conception, pas un
remplacement transparent.

### Limite connue

L'outil ne propose pas SLH-DSA comme alternative a l'hybridation de signature :
`Remediation` ne porte qu'une cible. PG-083 recommande par ailleurs, en cas
d'hybridation de signatures, que les deux mecanismes disposent d'une preuve de
securite dans le meme modele d'adversaire - une contrainte que l'outil ne sait
pas encore exprimer non plus. Les deux sont dans la liste d'avant-publication.

## ADR-016 - Le profil de conformite est une table, dans `pqc-rules`

**Contexte.** `--profile` etait accepte, transporte, affiche dans le rapport, et
ne changeait aucun verdict. Un scan `nist-fips-203` rendait exactement le meme
resultat qu'un scan `anssi-2026`. Meme classe de defaut que la feature `network`
avant sa correction : une option qui existe et ne fait rien.

**Decision.** Chaque profil est une table compilee, une ligne par primitive,
citant la clause dont le verdict est tire. Les tables vivent dans `pqc-rules`,
a cote de la table des algorithmes.

**Pourquoi pas dans `pqc-compliance`.** Le commentaire du trait le supposait,
et c'etait une erreur de couche. Un profil est de la connaissance
cryptographique versionnee, pas un rapport : c'est lui qui decide si un systeme
est declare conforme, donc il releve du meme raisonnement qu'ADR-009 - il
appartient a l'artefact qui a ete audite. Le placer dans le crate de reporting
aurait de plus force `pqc-scan` a dependre de la couche qui le consomme.

**Pourquoi les tables ne derivent pas de la table des algorithmes.** Les deux
disent quelque chose de la meme primitive, et ce ne sont pas les memes
affirmations : `AnssiStatus` dit ce que vaut un primitif, un profil dit ce que
telle publication en fait. Une derivation silencieuse ferait disparaitre le jour
ou les deux divergeraient - et cette divergence est precisement ce qu'une revue
doit voir.

### Les deux profils doivent differer

Un test l'exige. PG-083 sections 2.2.2 et 2.2.3 : ML-KEM et ML-DSA seuls ne
satisfont pas RegleSecuAsym, quel que soit le jeu de parametres. FIPS 203 et 204
normalisent exactement ce deploiement sans compagnon classique. Sur la meme
arborescence de fixtures, `anssi-2026` refuse ce que `nist-fips-203` accepte, et
la ou PG-083 tranche, FIPS 203 laisse indetermine faute de seuil date. Aucun
chiffre n'est ecrit ici : c'est le test
`the_two_profiles_disagree_on_at_least_one_primitive` de `pqc-rules/src/profile.rs`
qui porte la garantie, et lui seul suit les tables quand elles bougent. Sans cet
invariant, `--profile` pourrait redevenir une etiquette sans que personne ne le
remarque.

Un second invariant exige que chaque profil couvre chaque primitive du
registre : ajouter une ligne a la table des algorithmes sans decider ce que
chaque cadre en dit produirait un `not-applicable` silencieux.

### Cinq verdicts, parce que les sources en distinguent cinq

PG-083 separe les « Regles » des « Recommandations ». Confondre les deux
rendrait l'outil plus strict que le document qu'il cite : AES-128 ne viole
aucune Regle et rate RecoPQTailleCleSym. D'ou `recommendation-not-met`.

`undetermined` couvre le cas ou le profil a une regle et le scan n'a pas
l'entree pour l'appliquer - les seuils dates sur le module RSA, qu'aucun
detecteur n'extrait aujourd'hui. `compliant` serait une invention, `non-
compliant` un faux positif. Ce verdict fait echouer le run : meme raisonnement
que le job `no-network`, un controle qui n'a pas pu s'appliquer ne doit pas se
declarer satisfait.

`not-applicable` ne fait pas echouer : il signifie que le profil est muet, et
echouer dessus rendrait rouge tout scan d'une pile non couverte sans rien dire
d'actionnable.

### Consequence sur le code de sortie

Le contrat d'ADR-012 s'etend : `1` couvre desormais aussi un verdict
`non-compliant` ou `undetermined`, independamment de `--fail-on`. Un
`--fail-on critical` ne veut donc plus dire « n'echoue quasiment jamais ». C'est
assume : la severite est une aide au tri, le verdict est ce que l'outil affirme.

### Limites connues

Les regles datees de PG-083 - module RSA d'au moins 3072 bits a partir de 2031,
securite post-quantique visee au-dela du 1er janvier 2030 - ne sont pas
modelisees. Elles demandent deux entrees que le scan n'a pas : la taille de cle
et la duree de vie attendue du systeme. Le profil `nist-fips-203` rend donc
`undetermined` sur les primitives dont le verdict depend de la taille, plutot
que de conclure a partir de rien.

Un profil `Custom` n'a pas de surface d'evaluation dans ce binaire : le scan
tourne, l'inventaire sort, et le rapport dit qu'aucune conformite n'a ete
evaluee. Le chargement d'un profil depuis un fichier reste a faire.

## ADR-017 - SARIF avant les autres formats de rapport

**Contexte.** `ReportFormat` declare six formats depuis ADR-002 - `Json`,
`Sarif`, `Csv`, `Html`, `AnssiXml`, `ExecutiveSummary`, enumeres par
`ReportFormat::ALL` - et aucun n'etait implemente. La ligne de commande, elle, expose
cinq valeurs a `--format` : `text`, `json`, `sarif`, `csv`, `html`. Les deux
listes ne coincident pas et n'ont pas a coincider. `text` est un rendu terminal
qui n'est pas un format de rapport livrable, donc il n'est pas dans
`ReportFormat` ; `anssi-xml` et le resume executif sont declares mais pas
implementes, donc la ligne de commande ne les propose pas.

**Decision.** SARIF 2.1.0 en premier, expose par `--format sarif`. C'est le seul
format de la liste qu'un tiers ingere sans ecrire une ligne de code : GitHub code
scanning, GitLab et la plupart des IDE le lisent nativement. HTML et ANSSI-XML
servent a produire un document ; SARIF sert a rendre l'outil utilisable dans une
chaine qui n'est pas la notre, ce qui est le premier vrai test d'utilite.

Le sous-ensemble produit est petit : un driver, ses regles, un resultat par
constat. Chaque champ optionnel present porte une information que le scan a
reellement etablie. `informationUri` est absent - ce serait une adresse reseau
dans un outil qui met un point d'honneur a n'en resoudre aucune.

### `level` vient du verdict, pas de la severite

La severite est un tri que cet outil calcule ; le verdict est ce que dit la
publication citee. Un consommateur qui agit sur `level` agit donc sur le
referentiel, ce qui est ce sur quoi il doit agir.

`undetermined` sort en `warning` et non en `error`, alors qu'il fait echouer le
code de sortie. Les deux ne mesurent pas la meme chose : le code de sortie dit
« ce controle n'a pas pu s'appliquer, ne declare pas le run reussi », `error`
dirait « ce site est defectueux », ce que le scan n'a pas etabli.

Faute de profil evaluable, la correspondance retombe sur la severite, et
`properties.levelSource` indique laquelle des deux echelles a produit `level`.
Un lecteur ne doit pas avoir a le deviner.

### `partialFingerprints` publie l'identifiant de constat

`FindingId` est derive de la localisation et du primitif observe, jamais d'un
compteur, precisement pour qu'un rapport compare au precedent distingue
« toujours la » de « nouveau ». C'est la definition d'une empreinte SARIF, donc
l'identifiant est publie plutot que recalcule par le consommateur.

### Le chemin est un URI relatif a la racine scannee

Deux raisons, et la seconde est silencieuse. SARIF veut une reference URI, et un
chemin Windows porte des antislashs qu'un consommateur lit comme des echappements
plutot que comme des separateurs. Surtout, une plateforme rattache les resultats
aux fichiers par un chemin relatif a la racine du depot : un chemin absolu ne
correspond a rien, le rapport s'affiche et **chaque annotation atterrit dans le
vide**. Un test verifie l'absence d'antislash et de racine absolue.

### Formulation de la remediation

`MigrationTarget::instruction` phrase la consigne par rapport au primitif
observe. Sur un constat ECDH, la cible est l'hybridation ML-KEM-768 + ECDH :
rendue telle quelle, la phrase disait « migrer ECDH vers ML-KEM-768 hybride avec
ECDH », ce qui se lit comme une circularite et fait conclure a un outil casse.
Elle dit desormais « garder ECDH et le combiner avec ML-KEM-768 ». La consigne
est identique, seul le verbe change - l'hybridation est une addition, pas un
remplacement.

### Limites connues

HTML, ANSSI-XML et le resume executif restent declares dans `ReportFormat` sans
implementation ; la ligne de commande ne les propose pas, pour ne pas annoncer
une sortie que personne ne peut obtenir.

Le rapport ne porte ni `invocations`, ni `automationDetails`, ni
`versionControlProvenance`. Les trois demandent des informations que le scan ne
possede pas - horodatage d'invocation, identite de la chaine appelante, revision
du depot - et les inventer pour remplir le document serait exactement ce que ce
projet reproche a un champ decoratif.

## ADR-018 - La taille de cle est une observation, pas une identite

**Contexte.** Le rapport disait « RSA », jamais « RSA-2048 ». Toutes les regles
datees en dependent - module d'au moins 2048 bits jusqu'a fin 2030, 3072 a
partir de 2031 - et le profil `nist-fips-203` rendait `undetermined` sur cinq
primitives faute de cette entree.

**Decision.** La taille est portee par le constat, dans un champ `strength`, et
non par l'identifiant du primitif.

**Pourquoi pas dans l'identifiant.** ADR-009 pose que le registre est sans
parametre la ou le parametre ne change pas le verdict post-quantique : Shor
casse RSA-2048 et RSA-4096 de la meme facon, donc les deux resolvent vers la
meme ligne. Introduire `RSA-2048` comme identifiant distinct multiplierait la
table par le nombre de tailles observables et ferait dependre la resolution
d'une valeur que la moitie des sites ne declarent pas. La taille est une
propriete de ce qui a ete observe, pas de ce qui a ete reconnu.

`KeyStrength::Unknown` est la valeur par defaut et reste le cas courant. Un
detecteur qui devinerait une taille fabriquerait exactement l'entree qu'une
regle de conformite s'apprete a consommer.

### Ce qui est lu, et ou

Les certificats seulement. La cle publique du sujet porte ses parametres : le
module pour RSA, dans la cle elle-meme (RFC 8017 annexe A.1.1) ; l'OID de la
courbe pour les cles elliptiques, dans les parametres de l'algorithme.

L'algorithme de signature n'en recoit aucune : il designe la cle de l'emetteur,
dont ce certificat ne dit rien. Y reporter la taille du sujet l'attribuerait a
la mauvaise cle - un test le verifie.

Le decodage passe par `der` et non par une lecture manuelle des octets. Un
analyseur de longueurs ecrit a la main sur une entree fournie par autrui est
precisement ce que ce projet refuse ailleurs.

### Le comptage se fait en bits

Un module de 2048 bits tient sur 256 octets, mais un module de 2047 bits aussi.
Compter les octets et multiplier par huit rend 2048 dans les deux cas, et se
trompe exactement a la frontiere ou une regle de seuil decide. La longueur est
donc calculee sur le bit de poids fort, avec un test qui couvre le cas a 2047.

Une remarque de meme nature sur P-521 : le champ est un premier de Mersenne, et
l'arrondir a 512 sous-estimerait la cle.

### Aucun verdict ne change encore

La taille est rapportee dans les trois formats, et aucun profil ne s'en sert.
C'est delibere : appliquer un seuil demande de le tirer d'un document primaire
verifie, et d'une duree de vie attendue que la ligne de commande ne recoit pas.
Les citations du profil `nist-fips-203` ont ete corrigees en consequence - elles
disaient « qu'aucun detecteur n'extrait », ce qui vient de devenir faux.

### Limite connue

Les sites de code source ne sont pas couverts. `key_size=2048` en Python est un
argument nomme, `modulusLength: 2048` en JavaScript une propriete d'objet
litteral : ni l'un ni l'autre n'est atteignable par le seul crochet
d'extraction existant, qui lit une chaine en position. C'est un crochet de
grammaire supplementaire par langage, pas une extension de celui-ci.

### Note : la taille lue dans le code (decembre 2026)

La limite ci-dessus est levee pour les sites qui ecrivent la taille en entier
litteral. Chaque langage gagne deux crochets de grammaire -
`named_literal` (argument nomme Python, propriete d'objet litteral JavaScript)
et `positional_integer` - et une ligne de table dit ou lire la taille
(`Size::Named("key_size")`, `Size::Positional(1)`). `key_size=bits` ne produit
rien : une variable n'est pas une taille, et la deviner fabriquerait l'entree
qu'une regle datee consomme.

Deux consommateurs, et pas plus :

- **Le score**, pour les primitives a module (RSA, DH, DSA) : 85 sous 2048 bits
  (en deca de RegleFactorisation.1 / RegleLogDiscretGFp.1, PG-083 sections
  2.2.1.1 et 2.2.1.2), 75 de 2048 a 3071 bits (conforme jusqu'a fin 2030
  seulement, regles .2), 70 au-dela ou si la taille est inconnue. La severite
  reste High : Shor casse toutes ces tailles, le score ordonne le travail.
- **Le profil `nist-fips-203`** : NIST IR 8547 (2026-10), tableaux 2 et 4,
  n'approuve plus que les parametres d'au moins 112 bits de securite classique,
  soit un module d'au moins 2048 bits (SP 800-57 partie 1 rev. 5, tableau 2).
  En dessous, le verdict devient `non-compliant` ; a partir de 2048 bits, il
  reste `undetermined`, la duree de vie attendue (deprecie apres 2030, interdit
  apres 2035) n'etant toujours pas une entree du scan.

Le profil `anssi-2026` ne change pas : ReglePQSecuAsym condamne deja ces
primitives quelle que soit leur taille.

## ADR-019 - EdDSA est une ligne, pas un alias d'ECDSA

**Contexte.** Ed25519 n'etait ni dans la table des algorithmes ni dans la table
d'OID. Un certificat Ed25519 ne produisait donc **aucun constat** : ni verdict
faux, ni verdict du tout. Pour un outil d'inventaire c'est le pire mode de
defaillance, parce qu'un rapport propre et un fichier non lu se ressemblent.

**Decision.** Ed25519 et Ed448 sont deux lignes distinctes de la table, avec
leurs OID et leurs cibles de migration propres.

**Pourquoi pas des alias d'ECDSA.** La famille est la meme - logarithme discret
sur courbe elliptique, casse par Shor de la meme facon - et l'alias aurait ete
tentant. Il produit une consigne fausse. ADR-015 pose que l'hybridation conserve
la moitie classique, et ADR-017 que la consigne nomme le primitif observe : un
constat Ed25519 range sous ECDSA ferait dire au rapport « garder ECDSA et le
combiner avec ML-DSA-65 » sur un certificat qui ne contient pas d'ECDSA. Faux
sur le nom, et faux sur ce qu'il faut deployer.

X25519 et X448 restent en revanche des alias d'ECDH : la ligne ECDH est deja
generique sur l'echange de cles, sa cible est ML-KEM-768 hybride avec ECDH, et
aucune consigne n'y nomme une courbe.

### Parametres implicites

RFC 8410 section 3 impose que le champ `parameters` soit **absent** pour les
courbes d'Edwards et de Montgomery : l'OID seul fixe la courbe. Le certificat
enonce donc bien la taille, mais pas la ou les autres familles la mettent.
Rendre `Unknown` sous-estimerait ce que l'artefact dit, donc une table d'OID a
parametres implicites est consultee en premier.

Les quatre OID (1.3.101.110 a 1.3.101.113) ont ete decodes depuis des cles et
des certificats produits par OpenSSL 3.0, pas recopies. Les tailles sont celles
du corps de base, comme pour les courbes NIST, pour que les deux soient
comparables.

### Une observation au passage

Le test `an_uncovered_oid_yields_nothing_from_the_table` citait `1.3.101.112`
comme exemple d'OID non couvert. En fermant le trou, il a echoue. Un test qui
documente une limite la signale le jour ou elle disparait : il nomme desormais
un arc d'entreprise prive, que jamais aucun schema standard n'occupera.

### Limite connue

Ed448 est couvert parce que le meme document le definit et que la verification
coutait le meme effort. Les autres schemes de signature restent absents, et un
schema absent de la table ne produit aucun constat. La liste couverte est
enumeree dans la section « Limites connues » du README.

## ADR-020 - Le rapport HTML est un fichier unique, sans reseau

**Contexte.** Trois formats existaient : texte pour le terminal, JSON pour un
script, SARIF pour une plateforme. Aucun ne se transmet. Le destinataire d'un
inventaire cryptographique est le plus souvent un RSSI qui doit le porter en
comite, et qui ne va pas lire du SARIF.

**Decision.** Un rapport HTML autonome, `--format html`, rendu sur la sortie
standard comme les autres.

**Aucune ressource externe.** Pas de `<link>`, pas de `@import`, pas de police
distante, aucun script. Le CSS est inline et les polices sont une pile qui se
termine sur la police systeme : JetBrains Mono et Inter sont utilisees quand
elles sont installees, rien n'est telecharge quand elles ne le sont pas. Le
zero-reseau de l'outil ne servirait a rien si son livrable ouvrait une connexion
sur le poste de l'auditeur. Un test enumere `http://`, `https://`, `//fonts.`,
`<link` et `@import` et echoue si l'un d'eux apparait.

**L'echappement est la surface de securite du module.** Les autres formats
emettent de la donnee ; celui-ci emet un document qu'un navigateur execute. Un
constat porte un extrait du source scanne, et ce source est fourni par
l'attaquant des lors qu'on scanne un depot qu'on n'a pas ecrit : un fichier
contenant `<script>` placerait ce script dans un rapport que l'auditeur ouvre.
Le chemin du fichier vient du systeme de fichiers, qui n'est pas plus digne de
confiance : un repertoire peut porter des chevrons dans son nom. Tout ce qui est
interpole passe donc par `escape`, y compris les valeurs que le projet produit
lui-meme - une valeur sure aujourd'hui cesse de l'etre le jour ou sa provenance
change, et se souvenir de laquelle est laquelle est exactement le raisonnement
qui echoue.

**Imprimable.** Le rendu ecran est sombre, conformement au design system. A
l'impression un fond sombre vide une cartouche et sort illisible sur la plupart
des imprimantes, donc `@media print` bascule en encre sur blanc. Un seul
document, deux supports, pas de second format a maintenir.

**Jamais la couleur seule.** WCAG 2.1 AA, critere 1.4.1 : le verdict et la
severite sont ecrits a cote de la couleur qui les porte. Un rapport imprime en
niveaux de gris, ou lu par un daltonien, ne perd rien.

**Pas d'horodatage.** Deux scans d'une arborescence inchangee produisent des
documents identiques octet pour octet, et un test l'impose. Une date de
generation casserait cette propriete pour une ligne dont personne n'a besoin :
le rapport decrit un etat du systeme de fichiers, pas un instant. C'est ce qui
rend lisible le diff entre deux rapports.

**Un scan vide ne vaut pas un quitus.** La section vide dit explicitement que
l'absence de constat n'est pas un certificat de conformite et renvoie aux
limites connues. Un tableau vide se lit comme une bonne nouvelle ; c'est la
seule chose qu'il ne doit pas dire.

### Les formats acceptes viennent d'une seule table

`--format` etait une suite de bras de `match` d'un cote et une chaine ecrite a
la main dans `--help` de l'autre. Ajouter `html` demandait de modifier les deux,
et le jour ou on n'en modifie qu'un, l'outil refuse une option qu'il documente.
Les deux sont desormais derives de `Format::ACCEPTED`, et un test verifie que
chaque nom accepte apparait bien dans `--help`.

## ADR-021 - Le CSV est une surface d'execution, pas un simple export

**Contexte.** Les formats existants servent une machine (JSON, SARIF) ou un
lecteur (HTML). Il manquait celui que lit une personne qui pilote une machine :
un analyste qui veut un tableau croise par primitif, un filtre sur un
repertoire, un decompte par verdict.

**Decision.** `--format csv`, une ligne plate par constat, treize colonnes.

**Les valeurs sont eclatees, pas mises en forme.** `P-256 (256 bits)` est une
chaine qu'un humain lit et qu'un tableau croise ne sait pas grouper. Le CSV
porte `key_bits` et `named_curve` dans deux colonnes distinctes. C'est la
difference entre un export lisible et un export exploitable.

**Le danger est l'ouverture du fichier, pas son ecriture.** Excel et LibreOffice
evaluent comme une formule toute cellule dont la valeur commence par `=`, `+`,
`-` ou `@`, a l'ouverture, sans autre garde-fou qu'un avertissement que
l'utilisateur clique. Un constat porte un extrait du source scanne et un chemin
lu sur le disque, tous deux fournis par l'attaquant des lors qu'on scanne un
depot qu'on n'a pas ecrit. Une ligne de code commencant par `=` devient donc une
formule dans le tableur de l'auditeur, et cette position a deja servi a atteindre
le shell.

C'est la meme classe de defaut que le balisage non echappe d'ADR-020, dans un
autre support : **le rapport n'est pas le terminus de la donnee, et le lecteur
suivant execute ce qu'on lui tend.** La parade est celle que les tableurs
definissent eux-memes - prefixer d'une apostrophe, qu'ils retirent a l'affichage
en traitant le reste comme du texte. La valeur reste lisible, ce qui compte :
supprimer l'extrait retirerait la preuve que la ligne existe pour porter.

La tabulation et le retour chariot sont dans la liste des amorces au meme titre
que les quatre caracteres connus : Excel les accepte comme blancs avant une
formule, donc `\t=cmd` passerait une garde qui ne regarde que `=`, `+`, `-` et
`@`.

Le neutralisant s'applique a **tous** les champs, y compris ceux que le projet
produit lui-meme. Une garde dont la justesse depend de qui l'appelle est une
garde qui casse le jour ou un appelant change ; et les colonnes numeriques ici
sont toutes des valeurs positives que le programme met en forme.

**RFC 4180, et deux ecarts assumes.** Les enregistrements sont separes par CRLF,
comme la section 2.1 l'exige. Le document s'ouvre sur une marque d'ordre des
octets UTF-8, que la RFC ne prevoit pas : sans elle, Excel sous Windows lit un
chemin accentue en mojibake, et les chemins accentues sont la norme chez les
utilisateurs vises. Le cout est un `\u{feff}` en tete pour un parseur naif ; la
sortie JSON existe pour ce lecteur-la.

**Pas de XLSX.** Il faudrait `rust_xlsxwriter`, qui tire un compresseur et une
implementation de ZIP, pour un format que le CSV couvre a l'usage. Contre
`DEPENDENCIES.md`, contre le build reproductible, contre la surface d'audit. Un
analyste ouvre le CSV et enregistre en XLSX. La question se reposera le jour ou
plusieurs onglets ou une mise en forme conditionnelle seront demandes.

**Une colonne `verdict` n'est jamais vide.** Un run sans profil applicable ecrit
`not-evaluated`. Une cellule vide serait indiscernable d'un verdict que le
profil a refuse de rendre, et les deux enonces sont differents.

### Verification, pas citation

Le comportement decrit ci-dessus a ete reproduit, pas repris d'une source. Un
CSV a deux lignes - `=1+1` nu et `'=1+1` neutralise - converti en XLSX par
LibreOffice avec l'evaluation des formules activee a l'import, donne dans
`xl/worksheets/sheet1.xml` :

    <c r="B2" t="n"><f aca="false">1+1</f><v>2</v></c>   <!-- nu : formule vivante -->
    <c r="B3" t="s"><v>4</v></c>                          <!-- neutralise : chaine -->

ou l'entree 4 de `sharedStrings.xml` vaut `&apos;=1+1`. La cellule nue est
devenue une formule evaluee ; la cellule neutralisee est restee du texte.

A noter pour qui rejouerait le test : LibreOffice n'evalue **pas** les formules
a l'import CSV par defaut depuis qu'il a durci ce point, il faut l'activer dans
le filtre d'import. Excel, lui, les evalue par defaut. Le test a donc ete mene
avec le reglage qui reproduit le comportement d'Excel, pas avec celui qui
arrangeait la demonstration.

### Un accesseur plutot qu'un `match`

`KeyStrength` est `non_exhaustive`, donc un `match` depuis une autre crate exige
un bras generique - et un bras generique est exactement l'endroit ou une
variante nouvelle disparait sans erreur de compilation. `named_curve()` a ete
ajoute a cote de `bits()` pour que le rapporteur n'ait pas a matcher du tout.

## ADR-022 - Les chiffres de tete d'un rapport, et celui qu'on n'ecrit pas

**Contexte.** Le rapport ouvrait sur un decompte par severite et un decompte par
verdict. Les deux sont exacts et aucun ne repond a la question qu'un RSSI pose
en comite : combien de chantiers, sur quoi, et quelle part du parc.

**Decision.** Trois chiffres en tete, plus une repartition par primitif. Le
calcul vit dans `pqc-core::summary`, pas dans le rapporteur : deux rapporteurs
qui comptent chacun de leur cote finissent par ne pas dire la meme chose du meme
scan.

**Le fichier, pas le constat.** Quarante-cinq constats sur six fichiers, ce sont
six chantiers, pas quarante-cinq. Le nombre de fichiers distincts est l'unite de
travail ; le nombre de constats reste affiche a cote, nomme comme ce qu'il est.

**La repartition par primitif est le plan de migration.** « 12 RSA, 8 ECDSA »
se chiffre ; « 45 constats » ne se chiffre pas. Seuls les constats portant une
cible de migration y figurent : un primitif pour lequel l'outil n'a rien a
proposer gonflerait le plan d'une ligne sans reponse.

### Le pourcentage porte son denominateur

Une part de non-conformes ecrite « 71 % » est une metrique de vanite : elle monte
quand on ajoute du code conforme, et elle ne bouge pas quand on migre un systeme.
Le denominateur n'est pas maitrise par le lecteur - un depot plus gros produit
plus de constats sans que le risque change.

Elle est donc ecrite **`32 / 45`**, numerateur sur denominateur, et le
sous-titre precise « of the findings evaluated ». Le chiffre reste disponible
pour qui le reclame, sans la forme qui survit a une diapositive en perdant son
sens.

Un run sans profil applicable n'ecrit pas `0`. Un zero se lit comme un resultat
propre alors qu'il signale une absence d'evaluation ; la case dit explicitement
qu'aucun profil n'a ete applique.

### La barre, et ce qu'elle n'est pas

Une barre horizontale par primitif, triee par taille decroissante, chaque barre
etiquetee de son compte. **Une seule teinte pour toute la serie** : le primitif
est nomme dans sa propre ligne, donc la couleur ne porte aucune identite, et une
seconde teinte se lirait comme un statut a cote des badges de severite et de
verdict - la seule chose qu'elle ne doit pas signifier. La teinte est un bleu
sourd, distinct des cinq couleurs de statut deja utilisees.

Barre de 18 px (sous le plafond de 24), extremite arrondie de 4 px cote donnee et
carree cote origine, 2 px de fond entre deux lignes. Pas d'axe : chaque barre
porte son compte, donc un axe repeterait ce que la ligne dit deja.

Pas de survol non plus. Une infobulle demanderait du script, ce qu'ADR-020
interdit et qu'un test verifie ; et elle n'aurait rien a montrer que la ligne
n'affiche pas. A l'impression, `print-color-adjust: exact` demande le remplissage
des barres, mais le compte est ecrit a cote : une imprimante qui supprime les
fonds retire le graphique, pas la donnee.

### Ce que ces chiffres ne disent pas

Rien sur la part de l'arborescence qu'aucun detecteur n'a ouverte. C'est le trou
le plus large du rapport, plus large qu'aucun de ces chiffres, et il demande une
information que les constats ne portent pas : il faudrait que les detecteurs
remontent ce qu'ils ont lu, ignore faute de parseur, et echoue a lire.

Tant que ce n'est pas mesure, le rapport enonce ces compteurs et **se tait sur
la couverture** plutot que de laisser croire que le scan a tout vu. Le module
`summary` le dit dans sa documentation, a l'endroit ou quelqu'un ira chercher a
ajouter le chiffre.

## ADR-023 - La couverture se compte, elle ne se pondere pas

**Contexte.** Un outil d'inventaire est juge sur ce qu'il rate autant que sur ce
qu'il trouve, et les deux se ressemblent dans un rapport qui ne liste que des
constats : un tableau vide se lit « il n'y a rien » et « personne n'a regarde »,
sans que rien ne les separe.

**Decision.** Le scan inventorie l'arborescence et rapporte trois nombres :
fichiers ouverts, fichiers qu'aucun detecteur ne revendique, entrees illisibles.
Les seconds sont detailles par extension.

### Pas de pourcentage

Un taux de couverture demande un denominateur, et il n'y en a pas de defendable.
Les images comptent-elles ? Les fichiers de verrouillage ? Les dependances
vendorisees ? Une arborescence avec un `node_modules` afficherait quelques
pourcents et alarmerait sans raison, la meme arborescence filtree en afficherait
quatre-vingt-dix. Le chiffre parlerait de la forme du depot, pas du scan.

Ce qui est defendable est un compte par extension. **« 412 fichiers `.go` non
analyses »** nomme exactement ce qui manque, et designe le correctif - ecrire un
`LanguageSpec` pour Go - la ou un pourcentage ne designe rien. Un test verifie
qu'aucun `%` n'atteint cette section du rapport.

### La mesure vient du chemin de code qui fait le travail

L'inventaire passe par `walk::inventory`, dans le meme module et avec le meme
predicat d'extension que `collect_files` que les detecteurs utilisent, et la
liste des extensions revendiquees est **derivee** des declarations des
detecteurs eux-memes (`claimed_extensions`), jamais tenue a la main.

L'alternative etait un parcours separe classant les extensions contre une liste
propre. Rejetee : un chiffre de couverture produit par un autre chemin de code
que l'analyse est exactement la sorte d'affirmation qui derive sans que personne
le remarque, et ce projet a deja paye ce defaut plusieurs fois.

### Illisible n'est pas non couvert

Un fichier ignore faute de parseur est une limite de l'outil ; une entree que le
processus ne peut pas lire est une condition sur la machine. Les confondre
cacherait un probleme de droits derriere un parseur manquant, donc les deux sont
comptes separement.

### Ce que cela a immediatement trouve

Le premier scan du depot par lui-meme a rapporte 10 252 fichiers non analyses,
dont 7 689 `.o`, malgre un `--exclude target`. La cause n'etait pas la
couverture mais l'exclusion : avec `.` pour racine, les candidats s'appellent
`./target/debug/x`, dont le premier composant est `.`, et le test de prefixe ne
correspondait jamais. L'exclusion ne faisait rien depuis toujours, en silence.

`ScanRequest::is_excluded` ecarte desormais les composants `.` des deux cotes.
`..` est conserve : un chemin qui remonte n'est pas le meme emplacement, et le
traiter comme tel laisserait une exclusion couvrir une arborescence voisine.

C'est l'argument pour cette fonctionnalite, obtenu en la construisant : un
compteur de ce qui n'a pas ete regarde rend visibles les silences du reste.

## ADR-024 - Cinq langages, et ce que chaque table refuse de dire

**Contexte.** Trois langages suffisaient a demontrer le moteur. Go et Rust sont
les deux ou l'on ecrit aujourd'hui de l'infrastructure qui vivra au-dela de 2030,
et leur absence etait la premiere ligne de la section « limites connues ».

**Decision.** Un `LanguageSpec` pour chacun. Le moteur n'a pas bouge : un
fichier, une entree dans `lang::ALL`, une fixture.

**Les grammaires ont ete lues, pas supposees.** Les noms de noeuds et de champs
viennent d'un arbre syntaxique reel imprime pour l'occasion : en Go un appel est
un `call_expression` dont le callee qualifie est un `selector_expression` avec
les champs `operand` et `field` ; en Rust c'est un `scoped_identifier` avec
`path` et `name`, ou un `field_expression` pour un appel de methode. La
documentation d'une grammaire est une source secondaire.

### Trois entrees deliberement absentes

`aes.NewCipher` en Go n'enonce ni la longueur de cle ni le mode - les deux sont
portes par la tranche passee et par l'enveloppe construite autour. L'inscrire
obligerait a choisir un des identifiants dimensionnes du registre, donc a
inventer.

MD5 en Rust : la base de regles ne porte aucune ligne pour lui. Un detecteur qui
nomme un primitif que le registre ne resout pas produit un constat qu'aucun
profil ne peut evaluer.

Un appel a turbofish - `Oaep::new::<Sha256>()` - produit un noeud
`generic_function` sans chemin simple, et ne resout rien. La sous-detection est
la defaillance choisie : un callee tronque rattacherait un primitif a un appel
que le fichier ne fait pas. Un test le fige.

## ADR-025 - Java, et la chaine de transformation

**Contexte.** Les cinq premiers langages couvrent ce qui s'ecrit aujourd'hui.
Java couvre ce qui tourne : banque, assurance, administration, systemes dont la
cryptographie a ete ecrite avant que la question quantique ne se pose. C'est la
population que l'echeance ANSSI 2030 vise en premier, et c'etait le trou le plus
visible de l'inventaire.

**Decision.** Un sixieme `LanguageSpec`, et une troisieme forme de resolution.

Java se lit plus directement que Go ou Rust. La JCA n'expose pas une fonction
par primitif : elle expose cinq fabriques - `MessageDigest`, `Signature`,
`Cipher`, `KeyPairGenerator`, `KeyAgreement` - qui prennent le nom de
l'algorithme en chaine. Douze entrees de table, avec et sans le prefixe
`java.security.` ou `javax.crypto.`, couvrent la bibliotheque standard.

### Pourquoi `Resolution::Transformation` existe

`Cipher.getInstance` ne prend pas un nom d'algorithme mais une transformation :
`"RSA/ECB/OAEPPadding"`, `"AES/GCM/NoPadding"`. Seul le segment avant le premier
`/` nomme le primitif. `Resolution::Argument` aurait cherche la chaine entiere
dans le registre et n'aurait rien trouve - une non-detection silencieuse sur la
fabrique la plus utilisee du langage.

La variante decoupe sur `/` et resout le premier segment. Elle ne lit pas les
deux autres : le mode et le remplissage sont des proprietes de conformite
reelles, mais le registre ne porte aucune ligne qui les distingue, et les
inscrire dans le constat sans qu'un profil puisse les evaluer serait du texte
decoratif.

### Ce que la table refuse de dire

`Cipher.getInstance("AES/...")` ne resout rien, et `javax.crypto.KeyGenerator`
est absent pour la meme raison : `"AES"` n'enonce pas de longueur de cle. Elle
est portee par la `SecretKey` passee a `init()`, parfois construite trois
classes plus loin. Le registre n'a que `AES-128-GCM` et `AES-256-GCM` ; choisir
entre les deux serait inventer.

Les fabriques de generation de cles portent une reserve explicite :
`KeyPairGenerator.getInstance("RSA")` produit une cle que l'appelant utilisera
pour signer ou pour dechiffrer, et le registre a deux lignes distinctes pour ces
deux usages. Le site d'appel ne dit pas laquelle.

`javax.net.ssl` et `java.security.KeyStore` sont absents : ils nomment des
protocoles et des conteneurs, pas des primitifs.

**Consequence assumee.** Une fabrique appelee avec une variable -
`Cipher.getInstance(config.getTransformation())` - ne produit rien. C'est la
surface que Java cache a un lecteur statique, et elle est large dans du code
pilote par configuration. Le rapport de couverture compte le fichier comme lu,
ce qui distingue « rien trouve » de « pas ouvert » (ADR-023) mais ne distingue
pas « rien trouve » de « rien de lisible ».

## ADR-026 - CBOM CycloneDX, et les champs qu'on n'ecrit pas

**Contexte.** Les cinq formats existants repondent tous a « qu'as-tu trouve, et
ou ». Un ecosysteme pose une autre question : « quelle cryptographie ce systeme
contient-il ». C'est un inventaire d'actifs, pas une liste d'occurrences, et
c'est le format qu'un outil de gestion de vulnerabilites sait ingerer.

**Decision.** `--format cbom`, CycloneDX 1.6, un composant
`cryptographic-asset` par primitif distinct. Un primitif trouve a quarante sites
est un composant, pas quarante.

### Pourquoi 1.6 et pas 1.7

1.7 existe et c'est l'edition alignee sur ECMA-424. Ses champs
`algorithmFamily` et `ellipticCurve` renvoient a un fichier de schema separe,
`cryptography-defs.schema.json`. Un validateur qui ne resout pas cette reference
externe echoue, ou pire, passe sans rien verifier. 1.6 est autoportant : un
document emis ici se valide de la meme facon partout. Le jour ou ce n'est plus
l'arbitrage, la montee de version est une constante.

Le document emis a ete valide contre le `bom-1.6.schema.json` officiel. La
validation n'est pas rejouee dans la CI - elle demanderait une dependance de
validation JSON Schema pour un seul format - donc des tests structurels figent
ce qui comptait dans cette validation : chaque valeur `primitive` appartient a
l'enumeration de 1.6, chaque ligne du registre a une correspondance, et les
categories NIST restent dans l'intervalle du schema.

### La regle d'omission

`algorithmProperties` a douze champs optionnels. Ce redacteur en ecrit deux.

- `classicalSecurityLevel` et `parameterSetIdentifier` demandent une longueur de
  cle. Le scan en lit une dans un certificat et aucune dans du code source : le
  champ serait present sur la moitie d'un inventaire, absent sur l'autre, sans
  que rien ne dise laquelle.
- `nistQuantumSecurityLevel` n'est ecrit que la ou un FIPS enonce la categorie -
  ML-KEM-768 et ML-DSA-65, categorie 3. Ecrire `0` pour RSA se lirait comme une
  mesure ; c'est une inference sur un schema que les categories NIST n'ont pas
  ete construites pour classer.
- `mode` et `padding` sont portes par la chaine de transformation en Java et par
  rien ailleurs. Les emettre pour un seul langage ferait decrire le scanner
  plutot que le systeme.
- `executionEnvironment`, `implementationPlatform` et `certificationLevel` sont
  des proprietes de deploiement. Un scanner de sources ne les observe pas.

Le schema n'en exige aucun. `assetType` est le seul champ requis de
`cryptoProperties`, et `additionalProperties: false` s'applique partout - donc
une cle inconnue est un rejet dur alors qu'une cle absente ne l'est pas.

### Deux consequences de ce `additionalProperties: false`

Le verdict de conformite n'a pas de champ. CycloneDX 1.6 ne modelise aucun
jugement de conformite, et c'est la raison d'etre de ce projet. Il part dans
`description`, avec le nombre de sites, plutot que dans une cle personnalisee
que tout validateur refuserait.

`serialNumber` est omis plutot que rempli. Son motif exige un UUID, le projet
n'a aucune source d'alea - un scanner qui ouvre `/dev/urandom` pour etiqueter un
rapport fait quelque chose que l'utilisateur n'a pas demande - et une valeur
fixe affirmerait que deux scans sans rapport sont le meme document.

### Addendum : l'OID n'est pas le premier alias numerique

La premiere version du writer deduisait `oid` du premier alias de la ligne ne
contenant que des chiffres et des points, au motif que les OID sont deja dans la
table et qu'une seule source evite la derive. Le raisonnement tenait pour les
lignes a un seul OID ; il produisait un faux plausible pour les autres. Verifie
sur les fixtures : ECDSA sortait `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`, une
suite signature + condensat), RSA-SIGNATURE sortait `1.2.840.113549.1.1.5`
(`sha1WithRSAEncryption`) et ECDH sortait `1.3.101.110`, qui est la cle X25519
alors que la ligne couvre aussi P-256 et P-384. Un CBOM se recoupe par OID : une
valeur fausse mais bien formee est pire qu'une valeur absente.

Corrige de deux facons. Les OID sont une liste explicite dans `pqc-rules`, limitee
aux dix primitifs qui en ont un seul ; ECDSA, ECDH et RSA-SIGNATURE n'en portent
pas. Un test verifie que chaque OID declare est bien un alias de sa ligne (pas
de seconde liste qui derive) et que ces trois familles n'en ont pas. Et la
valeur est ecrite sans prefixe : la forme `oid:1.2...` n'est pas celle du schema
ni de ses exemples.

Le schema ne contraint pas ce champ (une simple chaine), donc la validation
officielle ne l'aurait jamais attrape. C'est ce que montre cet addendum :
valider un document contre son schema prouve sa forme, pas son contenu.

### Validation contre le schema officiel

`scripts/validate-cbom.sh <repertoire-des-schemas> <cbom.json>` valide un document
contre `bom-1.6.schema.json` (avec `spdx.schema.json` et `jsf-0.82.schema.json`,
qu'il reference). Les schemas sont fournis par l'appelant : le script ne
telecharge rien. Il n'est pas dans la CI, qui n'a pas de dependance de
validation JSON Schema ; il a ete rejoue a la main sur les fixtures et sur le
repertoire des certificats, sans erreur.

## ADR-027 - Un profil BSI : tout est recommandation, et les dates ne se devinent pas

**Contexte.** Le profil par defaut suit l'ANSSI, le second le NIST. Les equipes
allemandes et beaucoup d'equipes europeennes sont tenues par la directive
technique BSI TR-02102-1 (edition 2026-01). Les numeros ADR-025 et ADR-026 sont
reserves a la branche `feature/java-cbom`, d'ou le saut de numerotation.

**Decision.** Un troisieme profil statique, `bsi-tr-02102-1`, dans la table
`BSI_TR_02102` de `pqc-rules/src/profile.rs` (ADR-016 : un profil est une table, pas
du code). Il couvre les 35 lignes du registre ; chaque ligne cite la section ou
le tableau de la directive. Les numeros ont ete releves dans le PDF de
l'edition 2026-01 (sections 2.1 a 2.4.4, 3.1, 3.2, 4, 5.3 a 5.3.4.3, tableaux
2.1 a 2.7, 3.1, 4.1, 5.3 a 5.8, B.3) et non reconstruits de memoire.

**La directive ne contient que des recommandations.** Contrairement a la
PG-083 (« Regle... » / « Reco... »), le texte du BSI n'emploie que « wird
empfohlen ». Le profil lit donc les verdicts ainsi :

- `non-compliant` : hors de ce que la directive recommande - absent de ses
  tableaux (MD5, DES, 3DES, RC4, EdDSA, ML-KEM-512, ML-DSA-44), « jamais »
  (SHA-1, remarque 4.2 (i)), ou taille sous le minimum enonce ;
- `recommendation-not-met` : un mecanisme recommande mais employe seul, la ou la
  directive demande l'hybridation (ML-KEM-768/1024, ML-DSA-65/87 : sections 2.1,
  2.2, 5.3.4) ;
- `compliant` : AES, SHA-2, SHA3-256, LMS/XMSS (ces deux derniers la ou l'etat peut etre
  gere surement, section 5.3.4.3) ;
- `not-applicable` : la directive se tait (FN-DSA) ou annonce une recommandation
  future (HQC, section 2.4.4).

*Revu par ADR-029.* La relecture a montre que la directive lie elle-meme la
« Konformität » au respect de ses recommandations (remarque 2.1 ; historique
des versions, « Verlängerung der Konformität von RSA-Schlüsseln »). Le profil
garde donc `non-compliant` pour SHA-1 (« niemals »), une taille sous le
minimum et une echeance depassee, et rend `recommendation-not-met` pour ce qui
est seulement absent des tableaux (MD5, DES, 3DES, RC4, EdDSA, ML-KEM-512,
ML-DSA-44). Les seuils dates deviennent `transitional` (ADR-029).

Ce choix initial etait un arbitrage, pas une lecture litterale : un utilisateur qui
voudrait que « non recommande » ne fasse pas echouer le scan peut utiliser un
profil `custom:`. Il est signale dans la description de la PR.

**Les seuils dates ne sont pas devines.** La directive ne recommande l'echange de
cles classique seul que jusqu'a fin 2031 (sections 2.1, 2.3, tableau 2.2), les
signatures classiques jusqu'a fin 2035 (section 2.1) et DSA jusqu'en 2029
(tableau 5.3, note 1). Le scan ne recoit pas la duree de vie du systeme
(ADR-018) : RSA, DH, ECDSA, ECDH, DSA restent `undetermined` - la valeur honnete
tant qu'il manque l'echeance. Ce qui est lisible dans le fichier est utilise :
un module RSA/DH declare sous 3000 bits, ou une courbe nommee sous 250 bits,
rend `non-compliant` (tableau 2.2, section 5.3.3), quelle que soit l'echeance.

**Ce que le profil ne sait pas dire.** Les lignes SLH-DSA, FrodoKEM et
Classic McEliece regroupent plusieurs jeux de parametres dont la directive ne
recommande qu'une partie (192/256 ; 976/1344 ; 460896, 6688128, 8192128) : sans
le jeu de parametres, `undetermined`. Les groupes TLS hybrides sont
`undetermined` aussi : la directive n'accepte que les combinateurs du tableau
2.1 (CatKDF, KeyCombine) et les courbes brainpool du tableau B.3, et le nom
d'un groupe TLS n'enonce ni l'un ni l'autre. Les courbes NIST et Curve25519
n'etant pas au tableau B.3, ECDSA/ECDH ne peuvent etre `compliant` sans connaitre
la courbe ; le profil ne le declare jamais.

## ADR-028 - Un profil CNSA 2.0 : l'etat final, pas la transition

**Contexte.** La NSA publie les exigences CNSA 2.0 dans l'avis PP-22-1338
(version 1.0, septembre 2022) et dans la FAQ PP-26-3194 (version 2.2, octobre
2026), qui la met a jour. Le texte de la FAQ fait foi : c'est lui qui est cite.
L'URL « 2025 » de l'avis sert en realite le texte de 2022. Les sites
media.defense.gov et nsa.gov refusent curl (403) ; les PDF ont ete lus par un
outil de fetch.

**Decision.** Un quatrieme profil statique, `cnsa-2.0`, table `CNSA_2_0`. Chaque
ligne cite la section de la FAQ (ses sections sont nommees, pas numerotees) ou
une question exacte. Resume : ML-KEM-1024 et ML-DSA-87 uniquement ; AES-256 ;
SHA-384 ou SHA-512 ; SHA-3 et SHAKE refuses comme hachage general ; SLH-DSA
refuse ; FN-DSA non anticipe ; LMS et XMSS seulement pour signer firmware et
logiciels ; HSS et XMSS^MT interdits ; HashML-DSA non autorise ; RSA et ECC « a
remplacer », quelle que soit la taille.

*Revu par ADR-029 :* les algorithmes CNSA 1.0 (RSA >= 3072, P-384, DH >= 3072)
sont `transitional` jusqu'au 2031-12-31 puis `non-compliant`, evalues a la
date `--as-of` ; FrodoKEM, Classic McEliece et HQC sont `non-compliant`
(« CNSA 2.0 algorithms will be required for all products that employ
public-standard algorithms in NSS »). Le paragraphe suivant decrit le choix
initial.

**Les dates sont citees, pas evaluees.** CNSSP 15 impose CNSA 2.0 dans toute
nouvelle acquisition au 1er janvier 2027, retire les equipements qui ne le
supportent pas au 31 decembre 2030 et le rend obligatoire au 31 decembre 2031
(FAQ, section « Timeframe ») ; l'objectif de NSM-10 est 2035. Jusque-la CNSA 1.0
(RSA >= 3072 bits, P-384, SHA-384) reste accepte. Le profil mesure le point
d'arrivee : un RSA-3072 est `non-compliant` meme s'il reste admis aujourd'hui.
Aucun verdict ne depend de la date du scan - un outil hors ligne et
reproductible (ADR-018) ne lit pas l'horloge pour changer de verdict - et les
references portent les dates pour que le lecteur juge.

**Ce que le profil ne sait pas dire.**

- Le registre fusionne LMS avec HSS et XMSS avec XMSS^MT, que la NSA exclut. Les
  deux lignes restent `undetermined` (usage firmware non lisible dans le fichier).
- HashML-DSA se resout sur la ligne ML-DSA : ML-DSA-87 est `compliant` meme si le
  fichier nomme la variante pre-hash.
- Hybrides : seule une construction identifiee par la NSA est « CNSA 2.0
  compliant ». La seule que la FAQ nomme est celle d'IKEv2 ; aucun groupe TLS.
  Les deux groupes en ML-KEM-768 sont `non-compliant` (le parametre suffit),
  SecP384r1MLKEM1024 reste `undetermined`.
- FrodoKEM, Classic McEliece et HQC ne sont pas nommes par la FAQ : `not-applicable`
  (« ne dire que ce que le texte nomme »), alors qu'ils ne sont evidemment pas
  dans la liste CNSA 2.0. A trancher par l'utilisateur.

## ADR-029 - Un verdict ne dit que ce que le texte dit : base, citation, date de reference

**Contexte.** Le public de l'outil est fait d'experts. Un `non-compliant` qui
est en realite conforme, ou un `compliant` qui ne l'est pas, est le pire
defaut possible : il detruit la confiance dans tous les autres verdicts. La
relecture des textes primaires a montre trois ecarts de ce type dans les
profils precedents :

- ANSSI : RSA, ECDSA, ECDH et DH etaient `non-compliant` au titre de
  RèglePQSécuAsym. Or cette regle ne s'applique que « lorsqu'une sécurité
  post-quantique est visée » (PG-083, section 2.2). Hors de ce cas, RSA-2048
  est conforme a RègleFactorisation.1 jusqu'a fin 2030 et RSA-3072 au-dela ;
  le guide *recommande* la securite post-quantique pour une utilisation
  au-dela du 1er janvier 2030 (RecoSécuLongTerme).
- ANSSI : X25519MLKEM768 etait `compliant` alors que X25519 n'est nomme nulle
  part dans PG-083.
- CNSA 2.0 : les algorithmes CNSA 1.0 etaient `non-compliant` alors que la NSA
  ecrit « In the interim, CNSA 1.0 compliance continues to be required ».

**Regle.** Un profil n'emet `compliant` ou `non-compliant` que si le texte
primaire le soutient litteralement : approbation explicite, interdiction
explicite, minimum explicite non atteint, echeance explicite depassee, ou
liste explicitement exhaustive. Sinon il emet le verdict intermediaire honnete
(`recommendation-not-met`, `undetermined` ou `transitional`).

**Decision 1 - un verdict `transitional`.** Le texte accepte la primitive
aujourd'hui et fixe une fin datee. Il se place entre `recommendation-not-met`
et `not-applicable` dans l'ordre d'attention et **ne fait pas echouer** un
run (contrat de sortie inchange : seuls `non-compliant` et `undetermined`
donnent le code 1). Une fois l'echeance passee, la ligne bascule vers le
verdict que le texte prevoit (`non-compliant` pour NIST « disallowed after
2035 », CNSA « mandated by 2031-12-31 », BSI « bis Ende 2031 » ;
`undetermined` pour la date BSI des signatures, qui n'est que
« voraussichtlich »).

**Decision 2 - `--as-of <YYYY-MM-DD>`.** Les verdicts dates sont calcules a
une date de reference : par defaut la date du scan (UTC), ou celle passee en
argument. Elle est ecrite dans le rapport (JSON `compliance.asOf`, SARIF
`properties.asOf`, resume texte « (as of ...) », HTML) : rejouer un scan
avec la meme date donne les memes verdicts. Cela nuance ADR-018 : la duree de
vie du systeme reste inconnue, mais la date d'evaluation est desormais un
parametre explicite et trace.

**Decision 3 - chaque verdict porte sa source.** `Evaluation` (pqc-core)
transporte le verdict, la citation datee, une justification d'une ligne, la
**base** (`literal` ou `interpretation`) et l'echeance eventuelle. Tous les
formats l'impriment : texte (`[literal, deadline ...] ...` puis
`source: ...`), JSON et SARIF (`verdictReference`, `verdictRationale`,
`verdictBasis`, `verdictDeadline`), CSV (quatre colonnes ajoutees en fin
de ligne pour ne pas decaler les colonnes existantes), HTML, et CBOM.

**CBOM (CycloneDX 1.6).** Le schema n'a aucun champ de conformite et refuse
toute cle inconnue ; il offre en revanche `properties`, une liste de paires
nom/valeur prevue pour cela. Le verdict y est donc ecrit sous
`pqc-scan:verdict`, avec `:basis`, `:deadline`, `:rationale` et
`:reference` ; `metadata.properties` porte `pqc-scan:profile` et
`pqc-scan:as-of`. Un composant regroupe tous les sites d'un primitif, et ces
sites peuvent differer par la taille de cle : quand leurs verdicts different,
`pqc-scan:verdict` vaut `varies` et chaque verdict distinct est liste
(`pqc-scan:verdict-1`, ... avec `:sites`), du plus grave au moins grave.
Sans profil applicable, aucune propriete de verdict n'est ecrite. Les documents
ont ete revalides avec `scripts/validate-cbom.sh` pour les cinq profils.

**Decision 4 - une table de verdicts de reference.**
`pqc-rules/tests/golden/verdicts.tsv` fige, pour chaque couple (profil,
primitive), le verdict au 2026-12-13 et au 2036-01-01 sans taille connue, la
base, l'echeance, la citation et la justification. Tout changement de verdict
devient un diff relu ; `PQC_BLESS=1 cargo test` regenere la table.

**Detail par profil et cas soumis a jugement humain :** `docs/VERDICTS.md`.


## ADR-030 - Contexte declare (`pqc.toml`) et base `declared-context`

**Contexte.** ADR-029 laisse certains verdicts ANSSI dependre d'une condition
que le code ne montre pas : RèglePQSécuAsym, RecoPQHachage et
RecoPQTailleCléSym ne valent que « lorsqu'une sécurité post-quantique est
visée ». Seule l'equipe peut le dire.

**Decision.**

- Fichier optionnel `pqc.toml` (decouvert a la racine, ou `--context`,
  `--no-context` pour l'ignorer), schema strict, erreurs avec numero de ligne
  et code 2. Format : sous-ensemble strict de TOML lu par un analyseur maison
  d'environ 300 lignes, pour ne pas lier `serde` ni un analyseur d'entree non
  fiable dans le binaire (ADR-004, docs/DEPENDENCIES.md). Tout ce qu'il accepte
  a le meme sens en TOML complet.
- Nouvelle base `declared-context` : la clause citee etablit le verdict si la
  declaration est vraie. L'outil ne peut pas la verifier ; la justification
  nomme le fichier et le composant.
- ANSSI, `pq_targeted = true` : primitives classiques asymetriques
  `non-compliant`, citant la section 2.2 (« Mécanismes non conformes »).
  `pq_targeted = false` : SHA-256, SHA3-256, AES-128-GCM `compliant` (seul
  ecart : une RecoPQ). Autres profils inchanges : aucune de leurs clauses n'est
  conditionnee ainsi.
- Sans fichier : sortie identique, table `verdicts.tsv` inchangee. Nouvelle
  table `verdicts-context.tsv`.
- Incompatible avec `--anonymize` (code 2).

**Consequence.** Un site classique qui est la moitie d'une hybridation
conforme sera marque `non-compliant` si le composant declare
`pq_targeted = true` ; la justification le dit. Affiner (declaration par
motif de chemin plus fin) reste a la main de l'equipe.

## ADR-031 - Risque de Mosca sans horizon par defaut

**Contexte.** L'inegalite de Mosca (x + y > z) a besoin d'un horizon z
d'arrivee d'un ordinateur quantique cryptographiquement pertinent. Aucune
source n'en donne une date ; le rapport du Global Risk Institute (Mosca et
Piani, *Quantum Threat Timeline Report 2025*, publie le 9 mars 2026) donne des
probabilites agregees d'experts (28-49 % a 10 ans, 51-70 % a 15 ans).

**Decision.** z n'a pas de valeur par defaut : `crqc_horizon_years` et
`crqc_horizon_source` sont exiges ensemble, et la source est imprimee dans
chaque rapport avec la formule. Mosca est calcule seulement pour les
primitives que Shor casse (`QuantumRisk::Broken`) et seulement si x, y et z
sont declares. Priorite P1-P4 (exposition reseau), presentee comme une
convention de l'outil. Detail : `docs/CONTEXT.md`.


## ADR-032 - Empreintes stables aux deplacements de lignes

**Contexte.** `FindingId` numerote les occurrences d'une primitive dans un
fichier : inserer un appel au-dessus en renumerote un autre. Une comparaison
avec un scan precedent a besoin d'une identite plus stable.

**Decision.** `fp1:<FNV-1a 64>:<rang>` sur (detecteur, primitive, chemin
relatif a la racine, extrait aux blancs compactes), sans ligne ni colonne ; le
rang separe les sites identiques d'un fichier. Publiee dans le JSON
(`fingerprint`) et le SARIF (`partialFingerprints.pqcScanFingerprint/v1`).
FNV-1a, implemente en quelques lignes, suffit : ce n'est pas une fonction de
securite. Le prefixe `fp1` permet de changer de schema sans confusion.
Limites (fichier renomme, `--anonymize`) : `docs/BASELINE.md`.

## ADR-033 - Baseline, cliquet `--fail-on new` et serie de progression

**Contexte.** Une equipe qui adopte l'outil sur un code existant ne peut pas
tout corriger avant d'activer la CI. Il faut empecher la regression sans
bloquer sur la dette.

**Decision.**

- `--baseline <rapport.json>` : lecteur JSON interne (RFC 8259, profondeur 64,
  64 Mo), pas de `serde_json` dans le binaire (ADR-004). Rapport sans
  empreintes ou d'un autre outil : code 2.
- Classement nouveau / inchange / corrige par empreinte, dans tous les formats
  (`baselineState` natif en SARIF).
- `--fail-on new` : code 1 seulement pour un constat nouveau vulnerable a Shor,
  `non-compliant` ou `undetermined`. Les verdicts en echec deja presents ne
  font plus echouer le run dans ce mode, choix explicite de l'utilisateur.
- **Convention de l'outil, pas exigence d'un referentiel** : un constat
  nouveau casse par Shor bloque le cliquet meme si son verdict est
  `transitional` (ou `compliant` a la date `--as-of`). Aucun referentiel
  n'interdit d'introduire aujourd'hui un algorithme qu'il tolere jusqu'a une
  echeance ; l'outil choisit de ne pas laisser grossir la dette a migrer. Le
  run l'ecrit sur la sortie d'erreur (`ratchet: ... tool convention
  (ADR-033), not a requirement of <profil>`), et `--help` le dit.
- Serie `progress.history` reprise de la baseline et prolongee (100 points),
  affichee en texte et HTML : les comptes dans le temps sans stockage externe.
- Exemple GitHub Actions avec televersement SARIF : `docs/BASELINE.md`.
## ADR-034 - Sites hybrides declares et matrice de priorite

Complete ADR-030 et ADR-031, apres relecture.

**Sites hybrides.** Un composant peut declarer `hybrid_with` (mecanisme
post-quantique reconnu par ANSSI-PG-083 section 2.2 : ML-KEM, FrodoKEM,
ML-DSA, SLH-DSA, LMS, XMSS), et facultativement `hybrid_paths` pour restreindre
la declaration a une partie du composant. Sous `pq_targeted = true`, la moitie
classique d'un hybride declare n'est pas marquee non conforme : elle devient
`undetermined`, base `declared-context`, citant la section 2.2 (« Modes
d'hybridation conformes »). `undetermined` plutot que `compliant` : le scanner
ne voit pas la combinaison (concaténation, KDF) et un `compliant` reposerait
sur la seule declaration. Un verdict classique deja non conforme est conserve ;
une contrepartie d'un autre type ne couvre pas le site.

**Matrice de priorite.** La priorite croise exposition et `sensitivity_level`
(public, internal, confidential, restricted) ; voir la table de
`docs/CONTEXT.md`. Convention de l'outil. Quand le niveau n'est pas declare, on
retrouve l'echelle fondee sur la seule exposition.

## ADR-033 (revision) - Grover et cliquet

Par defaut, `--fail-on new` ne bloque pas sur un nouveau constat affaibli par
Grover dont le verdict n'est ni `non-compliant` ni `undetermined`.
`--fail-on new-including-grover` ajoute ces constats aux causes d'echec, pour
les equipes strictes. Un verdict non conforme reste bloquant quel que soit le
mode (SHA-1, MD5).
## ADR-034 (revision) - Indetermine fonde sur une declaration et code de sortie

Un site hybride declare garde le verdict `undetermined`, base
`declared-context`. Ce verdict ne fait pas echouer le run par defaut :
`Evaluation::declaration_only` le marque, et `Evaluation::fails_gated_run` ne le
compte que sous `--strict-declarations`. Les verdicts `non-compliant` et les
autres `undetermined` gardent leur effet. La regle de severite de `--fail-on`
est inchangee. La justification porte « relies on declaration - not verified by
the scanner », et chaque format compte ces verdicts (docs/CONTEXT.md).

Effet sur la table des codes de sortie (ADR-012, completee par ADR-029) :

| Code | Signification |
|---|---|
| 0 | scan termine, rien au niveau de `--fail-on` ou au-dessus, aucun verdict `non-compliant`, aucun `undetermined` autre que ceux qui reposent seulement sur une declaration (sauf `--strict-declarations`) |
| 1 | constat au niveau de `--fail-on` ou au-dessus, verdict `non-compliant`, `undetermined` non declaratif, ou `undetermined` declaratif sous `--strict-declarations` |

## ADR-034 (revision, cliquet) - Declarations et `--fail-on new`

Dans le cliquet, un constat nouveau indetermine seulement a cause d'une
declaration ne bloque pas par defaut, meme si la primitive est cassee par Shor ;
`--strict-declarations` le rend bloquant. Meme regle que pour le code de
sortie hors cliquet.

## ADR-034 (revision 2) - Exemption de la regle de severite

Les sites indetermines seulement a cause d'une declaration sont aussi exemptes
de la regle de severite de `--fail-on`, par defaut ; leur severite reste
affichee sans changement. `--strict-declarations` retablit les deux blocages
(verdict et severite). Verifie sur `hybrid-only` : code 0 par defaut, code 1
avec `--strict-declarations`. La table des codes de sortie de la revision
precedente se lit desormais ainsi : un tel site ne declenche le code 1 par
aucune des deux regles, sauf sous `--strict-declarations`.

## ADR-035 - Une bibliotheque n'est pas un primitif : l'inventaire des dependances

**Contexte.** En production, la cryptographie vit surtout dans les
bibliotheques. Un lockfile nomme `rustls 0.23.27` ; il ne dit pas quel groupe
une connexion negocie. Faire de cette ligne un `Finding` obligerait a lui
donner un `AlgorithmId` que le fichier ne nomme pas, donc a l'inventer.

**Decision.** Un type distinct, `pqc_core::component::Component`, porte ce que
le fichier ecrit (ecosysteme, nom, version verbatim, format, chemin, ligne) et
les faits de preparation post-quantique sources (ADR-036). Il voyage dans
`ReportInput::components`, a cote des constats. Il ne porte aucun verdict et ne
change pas le code de sortie : aucun referentiel ne juge une bibliotheque.

- Seuls les paquets presents dans `pqc_rules::libraries::LIBRARIES` sont
  rapportes. Un lockfile de 900 paquets n'en rapporte que les bibliotheques
  cryptographiques.
- La version n'est jamais resolue : une plage (`>=46`), une propriete Maven
  (`${bc.version}`) ou une version de distribution (`3.0.13-0ubuntu3.5`) est
  rapportee telle quelle et n'est pas comparee (`not-comparable`).
- Les formats sont tous ecrits par une machine : un lecteur par format suffit.
  Les formats JSON passent par `serde_json` (docs/DEPENDENCIES.md), les autres
  par un lecteur de lignes propre au format. Aucune expression reguliere.
- Les fichiers sont reclames par nom exact (`Cargo.lock`, pas `*.lock`) ou par
  suffixe SBOM (`.cdx.json`, `.spdx.json`, `bom.json`) ; la couverture compte
  ce que le lecteur ouvre, avec le meme predicat.
- `go.mod` : la directive `go` est une version minimale du langage ; elle est
  rapportee comme composant `go` parce qu'elle fixe la bibliotheque standard
  `crypto/tls` minimale, avec cette condition ecrite dans chaque fait.
- CBOM : un composant `library` par paquet et par fichier, `purl` ecrit
  seulement quand la version est un numero simple, les faits dans
  `properties` (`pqc-scan:readiness-N...`).

**Limites.** SARIF et CSV ne portent pas encore l'inventaire (une ligne CSV
suppose un algorithme, un resultat SARIF un probleme) : a trancher dans une PR
dediee. Les dependances transitives ne sont rapportees que si le lockfile les
nomme ; un `pom.xml` sans lockfile ne nomme que les dependances directes.

## ADR-036 - La table de preparation des bibliotheques : un fait source ou rien

**Decision.** `pqc_rules::libraries::READINESS` ne contient que des faits
lus dans la note de version ou le changelog officiel du projet, avec l'URL, la
date de publication quand la source la donne, et la date de lecture. La table
porte une edition (`TABLE_VERSION`) imprimee dans chaque rapport.

- Une bibliotheque absente de la table n'est pas « non prete » : elle n'est
  pas verifiee, et le rapport ne dit rien.
- La phrase emise est toujours « la bibliotheque prend en charge X depuis la
  version N », suivie de la comparaison avec la version nommee. Jamais
  « l'application utilise du post-quantique ».
- Les conditions de la source sont recopiees (fournisseur aws-lc-rs pour
  rustls 0.23.22, backend AWS-LC/BoringSSL pour cryptography 47.0.0, GODEBUG
  pour Go).
- Une crate de liaison (`openssl-sys`, `aws-lc-sys`, `pyopenssl`) n'a pas de
  ligne : sa version n'est pas celle de la bibliotheque liee. Un test le fige.
- Entrees non retenues faute de source primaire lisible a la date de
  redaction : Bouncy Castle (premiere version ML-KEM non retrouvee dans les
  notes de version consultees), BoringSSL (pas de versions publiees),
  golang.org/x/crypto (pas de notes de version).

**Sources lues le 2026-12-14.** OpenSSL 3.5 release notes ; Go 1.24 et Go 1.26
release notes ; rustls 0.23.22 et 0.23.27 (GitHub releases) ; aws-lc-rs
v1.12.0 (GitHub releases) ; pyca/cryptography changelog (47.0.0, 48.0.0).

## ADR-037 - Terraform : la specification de cle ecrite, et rien d'autre

**Contexte.** Les cles des services geres (AWS KMS) et les cles generees par
Terraform (`tls_private_key`) sont declarees dans le code d'infrastructure,
avec leur taille. C'est souvent la seule trace ecrite de ces cles.

**Decision.** Un detecteur `TerraformDetector` (nouveau `DetectorKind::Configuration`)
lit les fichiers `.tf` et ne rapporte que les valeurs litterales des blocs
`resource` de premier niveau. Valeurs verifiees le 2026-12-14 dans la
documentation des fournisseurs :

- `aws_kms_key` (registry.terraform.io, hashicorp/aws) : `customer_master_key_spec`
  ou `key_spec` (`RSA_2048/3072/4096`, `ECC_NIST_P256/P384/P521`,
  `ECC_SECG_P256K1`, `ML_DSA_44/65/87`, `ECC_NIST_EDWARDS25519`) et
  `key_usage` (`SIGN_VERIFY`, `ENCRYPT_DECRYPT`, `KEY_AGREEMENT`).
  RSA + `SIGN_VERIFY` donne `RSA-SIGNATURE`, RSA + `ENCRYPT_DECRYPT` donne
  `RSA-KEY-TRANSPORT`, ECC + `SIGN_VERIFY` donne `ECDSA`, ECC + `KEY_AGREEMENT`
  donne `ECDH`, avec la taille ou la courbe.
- `tls_private_key` (hashicorp/tls) : `algorithm` (`RSA`, `ECDSA`, `ED25519`),
  `rsa_bits`, `ecdsa_curve` (`P224` a `P521`). Une cle RSA y est classee
  `RSA-SIGNATURE` avec une reserve ecrite dans la remediation : le fichier ne
  dit pas si elle signe ou transporte.

**Ce qui n'est pas rapporte.** Une valeur issue d'une variable ou d'une
interpolation ; un attribut absent, meme quand le fournisseur documente un
defaut (`key_usage` vaut `ENCRYPT_DECRYPT` par defaut, `rsa_bits` 2048) : le
defaut n'est pas ecrit dans le fichier. `SYMMETRIC_DEFAULT`, `HMAC_*` et `SM2`
n'ont pas de ligne dans le registre. Les blocs imbriques et les modules ne
sont pas suivis.

**Usage de cle non declare (decision du 2026-12-14).**

- `aws_kms_key` sans `key_usage` : le defaut documente du fournisseur,
  `ENCRYPT_DECRYPT`, est applique a une cle RSA (donc `RSA-KEY-TRANSPORT`). Le
  verdict est alors toujours de base `interpretation`, la rationale porte
  l'hypothese (« key_usage is not written; the aws provider documents ... »),
  et la remediation porte une reserve. Une valeur ecrite mais non litterale
  (variable) n'est jamais remplacee par le defaut : rien n'est rapporte.
- Une cle ECC KMS sans `key_usage` : AWS KMS documente les specifications ECC
  pour la signature ou la derivation de secrets partages, pas pour le
  chiffrement (docs.aws.amazon.com/kms, « Key spec reference »). Le defaut
  `ENCRYPT_DECRYPT` ne peut pas s'appliquer : l'usage est non declare.
- `tls_private_key` `RSA` : le fichier nomme un type de cle, pas un usage. Usage
  non declare.
- Un usage non declare est porte par `Finding::alternatives` (autres lignes du
  registre que la meme observation peut designer). Le profil evalue chaque
  candidat : si les verdicts concordent, ce verdict est emis (la rationale
  liste les candidats) ; sinon le verdict est `undetermined` et la rationale
  donne chaque candidat avec son verdict. Aucun candidat n'est choisi parce
  qu'il arrange. Exemple : un RSA-4096 non declare est `recommendation-not-met`
  chez l'ANSSI (les deux usages concordent) mais `undetermined` chez le BSI en
  2033 (fin 2031 pour l'echange de cles, fin 2035 pour les signatures).

**Limites.** `aws_acm_certificate`, `google_kms_crypto_key` et
`azurerm_key_vault_key` ne sont pas encore couverts.


## ADR-038 - Les versions de protocole : une categorie `protocol`, un verdict seulement ou un texte le couvre

**Contexte.** Une configuration nomme des versions de protocole (`TLSv1`,
`ssl_protocols`, `Protocol 1`) avant de nommer le moindre algorithme. Le
registre ne connaissait que des primitives.

**Decision.** Nouvelle variante `Primitive::Protocol` et nouvelle valeur
`QuantumRisk::NotApplicable` : une version de protocole n'est pas attaquee par
un ordinateur quantique, l'echange de cles qu'elle porte l'est, et celui-ci est un
constat a part. Huit lignes : `SSL-2.0`, `SSL-3.0`, `TLS-1.0` a `TLS-1.3`, `SSH-1`,
`SSH-2`. Le champ `status` d'une ligne de protocole est un classement grossier
tire du texte le plus proche ; il ne sert qu'a la notation provisoire. Le verdict
vient des lignes de chaque profil.

**Verdicts, textes lus le 2026-12-14** (PDF dans `/workspace/pqc-gaps-sources`) :

- **ANSSI**, guide « Recommandations de securite relatives a TLS »,
  SDE-NT-35/ANSSI/SDE/NP v1.2 (2020-03-26), section 2.1. R4 : « Les versions
  SSLv2, SSLv3, TLS 1.0 et TLS 1.1 sont a proscrire » : `non-compliant`. R3 :
  « La version TLS 1.3 doit etre prise en charge et privilegiee » : `compliant`
  (la version seulement). « La version TLS 1.2 est egalement acceptee sous
  condition de suivre les recommandations de ce guide » : `compliant`, base
  `interpretation` (decision du 2026-12-14). La rationale porte une reserve
  explicite : les conditions (suites de chiffrement, groupes, certificats) sont
  evaluees par leurs propres constats, pas par celui de la version. Elle indique
  aussi que SDE-NT-35 v1.2 (2020) est anterieur aux recommandations
  post-quantiques d'ANSSI-PG-083.
  Ce guide n'est **pas** ANSSI-PG-083 (mecanismes cryptographiques) : c'est une
  publication distincte, de 2020, anterieure aux recommandations
  post-quantiques. Rien n'est lu pour SSH : `not-applicable`.
- **NIST** SP 800-52 Rev. 2 (2019-08), section 3.1. SSL 2.0 et 3.0 : « shall
  not » : `non-compliant`. TLS 1.0 : « shall not use » pour les serveurs du
  gouvernement, mais « may be configured when necessary » pour les serveurs
  ouverts au public : la categorie du serveur n'est pas dans la configuration,
  donc `undetermined`. TLS 1.1 : « should not » (gouvernement), « generally
  discouraged » (autres) : `recommendation-not-met`. TLS 1.2 : « shall be
  configured to use » : `compliant`. TLS 1.3 : `compliant`. SSH : `not-applicable`.
- **BSI** TR-02102-2 (2026-01), section 3.2, tableau des versions : TLS 1.3
  (2032+) `compliant` ; TLS 1.2 « only recommended until the end of 2031 » :
  `transitional` avec echeance 2031-12-31, puis `non-compliant` apres (remarque
  2.1 de TR-02102-1) ; TLS 1.0 et 1.1 « not recommended » :
  `recommendation-not-met` ; SSL 2.0 et 3.0 absentes du tableau :
  `recommendation-not-met` (convention d'absence de l'ADR-027, pas une
  interdiction). TR-02102-4 (2026-01), section 3.2 : SSH-2 « recommended »
  `compliant`, SSH-1 « not recommended » `recommendation-not-met`.
- **CNSA 2.0** FAQ v2.2 : aucune mention de TLS ni de SSH, `not-applicable`.

**Ce que « informatif » veut dire.** Quand aucun texte lu ne couvre une version
pour un profil, la ligne porte `not-applicable` : le constat est dans
l'inventaire (et dans le CBOM, `assetType: protocol`), sans effet sur le code de
sortie. Un verdict n'est jamais invente pour combler le vide. Les verdicts de
version ne jugent que la version, jamais les suites de chiffrement ni les groupes.

**Hybrides SSH.** `mlkem768x25519-sha256` (OpenSSH 9.9, 2024-09-19, par defaut
depuis OpenSSH 10.0) et `sntrup761x25519-sha512` (nom IANA depuis OpenSSH 9.9,
anciennement `@openssh.com`) sont des lignes de registre distinctes, jamais
confondues avec ML-KEM seul. ANSSI : `undetermined` en interpretation (meme
lecture que pour `X25519MLKEM768` : X25519 n'est pas nomme en 2.2.1.2). NIST :
`mlkem768x25519` `compliant` en interpretation (une construction hybride est
approuvee si une entree l'est ; la derivation SSH n'est pas examinee),
`sntrup761x25519` `undetermined`. **En attente de revue** : l'analyse de la derivation de cle SSH des hybrides face a SP 800-56C (et a SP 800-227) n'est pas faite ; ces deux verdicts NIST sont conserves tels quels jusqu'a cette revue. BSI : TR-02102-4 ne liste que des methodes
classiques et annonce `mlkem768nistp256-sha256` et `mlkem1024nistp384-sha384` ;
`mlkem768x25519` `undetermined`, `sntrup761x25519` `recommendation-not-met`
(absent des tableaux). CNSA : `non-compliant` (ML-KEM-1024 exige ; NTRU Prime
n'est pas un algorithme CNSA). Pas de `non-compliant` ANSSI invente.

**Limites.** Les hybrides `mlkem768nistp256-sha256` et `mlkem1024nistp384-sha384`
et la signature hybride `ssh-mldsa44-ed25519` (OpenSSH 10.6p1) n'ont pas de ligne.
Les noms de groupes TLS pre-normalisation (`X25519Kyber768Draft00`) non plus : un
algorithme different de ML-KEM, aucun texte lu ne le couvre.


## ADR-039 - Fichiers de configuration : ce qu'ils nomment, jamais ce qu'ils laissent par defaut

**Contexte.** nginx, Apache, OpenSSH, OpenSSL et Kubernetes fixent les versions
de protocole, les groupes d'echange de cles et les algorithmes de cle d'hote
dans des fichiers de configuration. Un detecteur `ConfigDetector`
(`DetectorKind::Configuration`) les lit, par ligne, sans interpretation. Les
noms sont ceux de la documentation officielle, relue le 2026-12-14.

**Ce qui est lu.**

- nginx (ngx_http_ssl_module) : `ssl_protocols`, `ssl_ecdh_curve`,
  `ssl_ciphers`, `ssl_conf_command` (commandes `Groups`, `Curves`,
  `MinProtocol`, `MaxProtocol`, `Protocol`, `CipherString`).
- Apache mod_ssl 2.4 : `SSLProtocol`, `SSLProxyProtocol`, `SSLCipherSuite`,
  `SSLProxyCipherSuite`, `SSLOpenSSLConfCmd` (memes commandes).
- OpenSSH, sshd_config(5) : `KexAlgorithms`, `HostKeyAlgorithms`,
  `PubkeyAcceptedAlgorithms` (et `PubkeyAcceptedKeyTypes`),
  `HostbasedAcceptedAlgorithms`, `CASignatureAlgorithms`, `Protocol`, et
  `Ciphers` pour le seul `3des-cbc`. Fichiers `sshd_config`, `ssh_config` et
  `*.conf` sous `sshd_config.d`/`ssh_config.d`. La taille d'un groupe
  Diffie-Hellman vient du numero de groupe (RFC 4253 section 8.1 : groupes 1 et
  14 ; RFC 8268 : groupes 15 a 18), la courbe de son nom (RFC 5656).
- OpenSSL `.cnf`, SSL_CONF_cmd(3) : `MinProtocol`, `MaxProtocol`, `Protocol`,
  `Groups`, `Curves`, `CipherString`, et `default_md` pour les condensats
  nommes (`md5`, `sha1`, `sha256`, `sha384`, `sha512`).
- Kubernetes (YAML) : cles de ConfigMap d'ingress-nginx `ssl-protocols`,
  `ssl-ciphers`, `ssl-ecdh-curve` ; annotations
  `nginx.ingress.kubernetes.io/ssl-ciphers`, `.../proxy-ssl-protocols`,
  `.../proxy-ssl-ciphers` ; options TLS de Traefik `minVersion`, `maxVersion`
  (seulement la forme `VersionTLS1x`) et `curvePreferences`. Il n'existe pas
  d'annotation d'ingress-nginx par Ingress pour les protocoles du client : seule
  la ConfigMap les fixe.

**Ce qui n'est pas rapporte.** Un nom retire ou nie (`-SSLv3`, `!RC4`, `-ssh-rsa`),
`all`, `auto`, une valeur par defaut non ecrite, une variable (`$var`, `{{ }}`),
un motif (`ecdsa-sha2-*`), un commentaire. `SSLProtocol all -SSLv3` ne nomme
aucune version : le fichier active TLS 1.0 et 1.1 sans les ecrire, et ce constat
manque. C'est la limite principale, volontaire : le deduire serait lire le
defaut du serveur, pas le fichier.

**Suites de chiffrement.** Une chaine OpenSSL n'est lue que pour quatre noms
litteraux de ciphers(1) : `RC4`, `3DES` (et `DES-CBC3`), `DES`, et `kRSA`
(echange de cles RSA). Les suites completes ne sont pas decomposees : cela
supposerait une table des suites que ce depot n'a pas verifiee. Un groupe
classique cite a cote d'un groupe hybride dans la meme directive porte une
reserve (« repli classique »).

**java.security : volontairement non lu.** Les cles de `java.security` qui
touchent au TLS (`jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms`,
`jdk.tls.legacyAlgorithms`) sont des listes de restriction : nommer un
algorithme dans une liste d'interdits n'est pas l'utiliser. Rapporter ces noms
serait un faux inventaire ; conclure de leur absence que l'algorithme est
autorise serait deduire, ce que la regle interdit. Aucune cle positive verifiee
dans la documentation ne reste.

**Couverture.** Les extensions `conf`, `cnf`, `yaml` et `yml` et les noms
`sshd_config` et `ssh_config` sont revendiques : ces fichiers sont ouverts, et
comptes comme tels, meme quand aucune directive connue n'y figure.

**Sortie.** Aucun nouveau format. Les constats passent par les verdicts et par
tous les formats ; les versions de protocole sortent en CBOM avec
`assetType: protocol`. Le SARIF porte aussi l'inventaire des bibliotheques
(ADR-035) dans la `properties` du run (`pqc-scan:components`), format du JSON ;
le CSV reste un tableau de constats, sans ligne de bibliotheque, pour ne pas
changer ses colonnes.

## ADR-040 - Dossier de preuve reproductible (`pqc-scan evidence`)

**Contexte.** Un auditeur ne lit pas un rapport, il le rejoue. Il lui faut
savoir quel binaire, quelles regles, quelle date d'evaluation et quels
fichiers ont produit chaque constat.

**Decision.** `pqc-scan evidence --out <DIR> [--as-of D] <PATH>` ecrit
`report.json`, `report.sarif`, `report.html`, `cbom.cdx.json` et
`manifest.json` (schema `pqc-scan-evidence/1`). Le manifeste porte : version,
SHA-256 du binaire en cours d'execution (`null` s'il est illisible, jamais
devine), `rulesSha256` (SHA-256 des sources `registry.rs`, `table.rs`,
`profile.rs` embarquees par `pqc_rules::rule_sources`), profil, `asOf` et
son origine, racine, exclusions, SHA-256 et taille de chaque fichier regulier
sous la racine (tries, separateur `/`, liens non suivis, le dossier de sortie
exclu), SHA-256 de chaque rapport, et une section `regulatoryMapping`.

**Determinisme.** Meme binaire + meme arbre + meme `--as-of` = manifeste
identique a l'octet (test `pqc-scan/tests/evidence.rs`). Sans `--as-of`, la
date du jour est utilisee et le manifeste le dit (`asOfSource`).

**Correspondance reglementaire : « relevant to », jamais « compliance ».**
Pour chaque constat, le verdict des quatre profils integres (ANSSI PG-083,
NIST IR 8547, BSI TR-02102-1, CNSA 2.0) avec sa citation, sa base et son
echeance, issus des tables d'ADR-029. S'y ajoutent sept clauses europeennes,
verifiees le 2026-12-14 sur le texte officiel EUR-Lex, qui demandent une
politique cryptographique, un choix d'algorithmes, une gestion de cles ou de
l'agilite cryptographique : NIS 2 (directive (UE) 2022/2555) art. 21(2)(h) ;
reglement d'execution (UE) 2024/2690, annexe, points 9.1 et 9.2 a) a c) ;
DORA (reglement (UE) 2022/2554) art. 9(2) ; RTS (reglement delegue (UE)
2024/1774) art. 6(2), 6(4), 7(1) et 7(4). Ces textes ne fixent aucune liste
d'algorithmes : un inventaire est une *entree* de ces obligations, pas la
preuve qu'elles sont tenues.

**Confidentialite.** `--anonymize` omet la liste des fichiers (seul le
compte reste) et les exclusions ; `--file-hashes none` omet la liste sans
anonymiser les rapports.

**Limite.** Le SHA-256 du binaire n'a de valeur que si le binaire est lui-meme
verifie (signature de publication, ADR-042).

**Contexte declare et code de sortie (integration avec ADR-030 a ADR-034).**
`evidence` effectue le meme scan qu'un run simple : `pqc.toml` (ou
`--context`), `--baseline` et `--strict-declarations` s'appliquent aux
rapports du dossier, et le code de sortie vient de la meme fonction
(`fails_gate`) : un indetermine qui repose seulement sur une declaration ne
fait echouer ni par son verdict ni par sa severite, sauf
`--strict-declarations`. Le manifeste porte `context` (fichier et SHA-256,
ou `none`) et `strictDeclarations`, pour qu'un rejeu prouve qu'il a utilise
les memes declarations.

**Schema.** L'identifiant reste `pqc-scan-evidence/1` : le format n'a jamais
ete publie, et les champs `context` et `strictDeclarations` sont additifs (un
lecteur de la version precedente les ignore). Un changement incompatible
changerait le numero.


## ADR-041 - Signature ML-DSA : crate `fips204`, pas d'hybride pour l'instant

**Contexte.** Un dossier de preuve (ADR-040) et un binaire publie n'ont de
valeur que s'ils sont authentifies. Un outil post-quantique doit signer en
post-quantique : ML-DSA (FIPS 204).

**Choix de l'implementation.**
- RustCrypto `ml-dsa` : 0.1.3 et 0.1.2 corrigent des defauts de temps
  constant (0.1.2 « Fixed constant time issues », 0.1.3 multiplications
  dependantes des operandes sur Cortex-M3) mais declarent `rust-version`
  1.87. La seule version compatible avec la MSRV 1.85 (0.1.1) n'a pas ces
  correctifs : ecartee.
- `fips204` 0.5.1 (integritychain) : `rust-version` 1.85, sans `unsafe`,
  `no_std`, trois dependances (`sha3` 0.10, `rand_core` 0.6, `zeroize`),
  revendique le temps constant par tentative (revue de source et mesures
  dudect), et execute les vecteurs NIST ACVP, Wycheproof et CCTV. **Retenue.**
  Aucun audit independant publie n'est connu, pas plus que pour `ml-dsa`.
- `libcrux-ml-dsa` (verifie formellement en partie) : 0.0.x, MSRV 1.88 sur
  la derniere version. `aws-lc-rs` : C et chaine de compilation. Ecartees.

Les vecteurs NIST ACVP keyGen (10 cas, ML-DSA-65 et -87) sont rejoues dans les
tests de `pqc-scan` pour verifier l'implementation effectivement liee.

**Pas d'hybride, et pourquoi c'est dit.** La table ANSSI de ce projet classe
ML-DSA seul `non-compliant` (PG-083, RegleSecuAsym : hybrider avec une
signature classique) et le BSI le recommande hybride. Le partenaire classique
pertinent est ECDSA P-384 (nomme par l'ANSSI, recommande par le BSI). Or la
pile RustCrypto P-384 compatible 1.85 (`p384` 0.13) tire `crypto-bigint`
0.5.5, vise par RUSTSEC-2026-0387 (correctif en 0.7.6, MSRV 1.87). Ed25519 ne
resoudrait rien : non nomme par l'ANSSI, non recommande par le BSI (meme
table). Decision : ML-DSA seul, format versionne (`v1`) pour ajouter une
composante ECDSA P-384 quand la MSRV atteindra 1.87. Consequence assumee : une
signature `pqc-scan` n'est pas une signature conforme PG-083 ; elle l'est
au sens CNSA 2.0 avec `ml-dsa-87`. ML-DSA-65 par defaut (categorie 3).

**Parametres.** ML-DSA pur, hedged, contexte `pqc-scan/v1`, graine de 32
octets stockee (RFC 9881), auto-verification avant ecriture de chaque
signature. Formats : `docs/SIGNING.md`.

## ADR-042 - Les publications sont signees en ML-DSA, si la cle existe

**Decision.** Un job `sign` de `release.yml`, apres `build` et `sbom` :
compile `pqc-scan` depuis le tag (`--locked`), signe les cinq archives et le
SBOM avec la cle du secret `PQC_SCAN_SIGNING_KEY` (ecrite en 0600 dans
`RUNNER_TEMP`, effacee par `trap`), verifie contre `docs/release-signing.pub` (noms remplaces par ADR-045)
et depose les `.sig` et la cle publique. Les sommes SHA-256 restent.

**Secret absent : avertissement et succes.** Le depot ne peut pas creer le
secret lui-meme ; bloquer toute publication en attendant serait pire. Les
notes de publication disent comment reconnaitre une publication non signee.
**Secret present mais cle publique non commitee : echec**, car une signature
verifiee contre une cle que personne ne peut connaitre ne prouve rien.


## ADR-043 - SLH-DSA (FIPS 205) : une signature post-quantique conforme ANSSI seule

**Contexte.** ADR-041 a laisse ML-DSA seul, que la table ANSSI du projet classe
`non-compliant` (RegleSecuAsym : hybrider). La meme table classe SLH-DSA
`compliant` : « ANSSI-PG-083 v3.00 (2026-03-20), section 2.2.3 », « named
conformant to RegleSecuAsym and ReglePQSecuAsym, usable as is after 2030 ».
PG-083 section 2.2 precise, pour les mecanismes de signature « basés sur une ou
plusieurs primitives symétriques, par exemple une fonction de hachage », qu'ils
sont « conformes aux règles RègleSécuAsym et RèglePQSécuAsym. Pour ces
mécanismes, le recours à l'hybridation demeure conforme, mais optionnel. »

**Decision.** `keygen --algorithm slh-dsa-sha2-{128s,192s,256s}`, crate
`fips205` 0.5.0 (meme auteur que `fips204`, `rust-version` 1.85, vecteurs ACVP
dans son depot). 12 vecteurs NIST ACVP keyGen rejoues dans les tests. Format v1
conserve : le champ `algorithm` distingue les jeux. CNSA 2.0 exclut SLH-DSA
(« not part of CNSA and is not approved for any use in NSS ») : ML-DSA-87 reste
le choix CNSA. Jeux SHA2 « s » seulement ; 192s conseille (categorie 3, plage
BSI 192/256). Le defaut de `keygen` reste ML-DSA-65, pour ne pas changer le
comportement existant.

## ADR-044 - Hybride ML-DSA + ECDSA P-384 derriere une feature Rust 1.87

**Decision de l'utilisateur :** prendre en charge les deux MSRV. Le build par
defaut reste en 1.85 (scanner, ML-DSA, SLH-DSA). La feature `hybrid-signing`
de `pqc-scan` lie la crate `pqc-sign-hybrid` (ECDSA P-384, `p384` 0.14 avec
`crypto-bigint` 0.7.12, hors RUSTSEC-2026-0387), qui declare
`rust-version = 1.87`.

**Hors workspace.** `pqc-sign-hybrid` est exclue du workspace
(`exclude`) : sinon `cargo check --workspace` en 1.85 la compilerait. Le job
`msrv` ne passe plus `--all-features` ; un job `hybrid-signing` compile et
teste la feature sur 1.87. Les binaires de publication sont compiles avec
`--features hybrid-signing`.

**Combineur.** Concatenation des deux signatures, valide si et seulement si
les deux le sont (PG-083 v3.00, section 2.2, « Modes d'hybridation
conformes », signatures). Chaque moitie signe un message lie aux deux cles
publiques et a l'identifiant du combineur, pour empecher le retrait d'une
moitie. Format v2. ECDSA P-384 est nomme par l'ANSSI (section 2.2.1.2) et
recommande par le BSI.

**Limite.** Un binaire compile en 1.85 ne peut pas verifier les signatures
hybrides ; il les refuse explicitement.

**Licence.** `subtle` (BSD-3-Clause) est tiree par la pile P-384. Au
2026-12-14, `cargo deny check` reste vert sans l'ajouter a la liste, la crate
n'etant pas dans le graphe du workspace.

## ADR-045 - Publications signees deux fois : ML-DSA-87 et SLH-DSA-SHA2-192s

*Numerotation : la plage 040-044 reservee au flux preuve/signature est
pleine (ADR-040 a ADR-044 attribues) ; ce numero est conserve hors plage
plutot que de renumeroter des ADR deja cites.*

**Decision de l'utilisateur.** Chaque archive et le SBOM recoivent deux
signatures detachees : ML-DSA-87 (CNSA 2.0), depuis le secret
`PQC_SCAN_SIGNING_KEY`, et SLH-DSA-SHA2-192s (conforme ANSSI seul, dans la
plage recommandee par le BSI), depuis `PQC_SCAN_SIGNING_KEY_SLHDSA`. Les deux
sont verifiables par un build Rust 1.85. Fichiers publies :
`<fichier>.mldsa87.sig` et `<fichier>.slhdsa192s.sig`, plus les cles
publiques `release-signing-mldsa87.pub` et `release-signing-slhdsa192s.pub`.
Cles publiques du depot : `docs/release-signing-mldsa87.pub` et
`docs/release-signing-slhdsa192s.pub`.

**Independance.** Chaque secret absent donne un avertissement et saute
seulement sa signature. Secret present sans cle publique commitee, ou cle d'un
autre algorithme : echec.

**Implementation.** `scripts/release-sign.sh`, appele une fois par
algorithme. `pqc-scan sign` ecrit `<fichier>.sig` ; le script verifie puis
renomme en `<fichier>.<suffixe>.sig`. Pour verifier, l'utilisateur copie la
signature voulue en `<fichier>.sig`. Le signataire est compile sans
`hybrid-signing`.

**Hybride non produit** pour les publications : il exigerait la feature
Rust 1.87 pour etre verifie, et SLH-DSA couvre deja l'exigence ANSSI
d'hybridation. Ecarte pour rester simple.

## ADR-043 - complement

Variantes SHAKE de SLH-DSA : non proposees pour l'instant. Travail futur
possible si un utilisateur en a besoin ; le format v1 les accueillerait par
le champ `algorithm`.

## ADR-046 - Rapport HTML interactif autonome et impression PDF sans serveur

**Contexte.** `pqc-scan` reste un outil hors ligne sans serveur : une Web UI
hebergee casserait le modele d'audit en environnement isole et ajouterait une
surface reseau. Pourtant, les auditeurs et RSSI ouvrent `report.html` (produit
par `--format html` et dans `pqc-scan evidence`) dans un navigateur pour
filtrer les constats par verdict, priorite P1-P4, menace quantique ou fichier,
puis l'impriment en PDF pour le dossier COMEX / conformite.

**Decision.** Enrichir `HtmlReport` en tableau de bord interactif en un seul
fichier HTML autonome, sans aucune ressource externe (zero CDN, zero police
distante, zero appel reseau) et muni d'une politique CSP stricte en balise
`<meta>` (`default-src 'none'; style-src 'unsafe-inline'; script-src
'unsafe-inline'; img-src 'self' data:;`).

**Surface de securite XSS.** Les ressources statiques (`CSP`, `STYLE`, `SCRIPT`)
vivent dans `html_assets.rs` sous forme de constantes compilees sans aucune
interpolation. Toutes les metadonnees par constat sont emises dans des attributs
HTML `data-*` echappes par `escape()`, et le script vanilla JS ne passe jamais
par `innerHTML` (uniquement `textContent`, `classList`, `setAttribute`,
`details.open` et deplacement de noeuds `<tr>`). Un fichier malveillant
contenant `</script><script>...` ne peut ni injecter de balise ni sortir du
bloc `<script>`.

**Degradation gracieuse et impression PDF.** Sans JavaScript, tous les constats
restent visibles et les details (`<details class="finding-details">`) ainsi
que l'inventaire des bibliotheques (`<details open>`) restent utilisables
nativement. La feuille `@media print` bascule en noir sur blanc, definit
`@page`, masque la barre de filtres et les boutons (`.no-print`), repete les
en-tetes de tableau (`thead { display: table-header-group; }`), evite les
coupures de lignes/cartes (`break-inside: avoid`), et un hook `beforeprint` /
bouton « Imprimer / PDF » (`window.print()`) deplie automatiquement tous les
details avant impression puis restaure leur etat ensuite. Le rendu reste
deterministe a l'octet pres (aucun horodatage).

## ADR-047 - Agregation multi-depots (pqc-scan aggregate)

**Probleme.** Une organisation n'audite pas un seul depot mais des dizaines ou
des centaines de services. Consolider a la main les rapports JSON ou dossiers
de preuve `evidence/` pour obtenir un tableau de bord global, un CBOM unifie
et une tendance dans le temps est fastidieux et source d'erreurs.

**Decision.** Ajout de la sous-commande `pqc-scan aggregate <INPUT>...`
(`--format text|json|html|csv|cbom`, `--out <PATH>`,
`--previous <AGGREGATED_JSON>`). Chaque `<INPUT>` est soit un `report.json`
produit par `pqc-scan --format json`, soit un repertoire `evidence/` produit
par `pqc-scan evidence` (lecture de `report.json` et des metadonnees de
`manifest.json` : `rulesSha256`, `fileCount`, `profile`, `asOf`).

**Rigueur et non-confusion des profils.** Une entree illisible, mal formee ou
non produite par `pqc-scan` echoue avec le code de sortie 2. Les libelles de
source sont derives de `root` / `manifest.json` / nom de fichier et
desambigues de maniere deterministe (`#1`, `#2`) en cas de collision. Si des
entrees utilisent des profils de conformite ou des dates `--as-of` differents,
chaque source conserve ses propres metadonnees et un avertissement explicite
est emis (stderr et champ `warnings`) afin de ne jamais melanger silencieusement
des referentiels incompatibles.

**Schema et tendance.** Le format JSON publie le schema versionne
`pqc-scan-aggregate/1`, reutilisable tel quel en entree de `--previous` pour
calculer les ecarts (nouveaux, resolus, inchanges) par verdict et par depot via
une difference de multi-ensembles sur `(source, fingerprint)`. L'inventaire
des bibliotheques est deduplique par `(ecosystem, name, version)` avec la liste
des `sources`. Le format `cbom` produit un CycloneDX 1.6 unifie (actifs
cryptographiques et bibliotheques avec propriete `pqc-scan:sources`), et le
format `html` reste autonome, hors ligne, echappe et imprimable (`@media print`).
Toutes les sorties sont deterministes (aucun horodatage ni UUID aleatoire).

## ADR-048 - Sonde TLS/SSH optionnelle (`pqc-scan probe`)

**Contexte.** L'analyse statique de fichiers de configuration (ADR-039) ne lit
que ce que la configuration nomme explicitement : elle ne voit ni les defauts
compiles dans OpenSSL/OpenSSH, ni le certificat effectivement servi derriere un
repartiteur de charge ou un proxy inverse, ni le groupe `key_share` reellement
negocie en production.

**Decision.** Ajouter une sous-commande strictement optionnelle
`pqc-scan probe <TARGET>...` (`--protocol auto|tls|ssh`, `--timeout`,
`--sni`, `--profile`, `--as-of`, `--format`).

**Garantie hors ligne par defaut.** Le scan statique (`pqc-scan <PATH>`) et
`--help` n'appellent jamais ce module et n'ouvrent aucune socket : le job CI
`no-network` (`scripts/verify-offline.sh` sous `strace`) et la garde de
compilation `network` sans `allow-network` restent intacts et verts. Une
connexion TCP n'est ouverte que lorsque l'operateur invoque explicitement
`pqc-scan probe`.

**Zero dependance reseau externe.** L'echange TLS (ClientHello TLS 1.3/1.2 avec
SNI et `key_share` hybrides `X25519MLKEM768` / `SecP256r1MLKEM768` /
`SecP384r1MLKEM1024` + groupes classiques, parsing ServerHello /
HelloRetryRequest / ServerKeyExchange / Certificate, et repli TLS 1.2 au mieux
pour recuperer le certificat feuille lorsque TLS 1.3 le chiffre) et l'echange
SSH (banniere RFC 4253 + `SSH_MSG_KEXINIT`) sont ecrits en Rust pur au-dessus
de `std::net::TcpStream`, avec delais d'expiration et bornes strictes de
lecture. Aucune crate reseau n'est ajoutee au workspace : `deny.toml`,
`cargo audit` et la MSRV Rust 1.85 restent inchanges. Les certificats X.509
feuilles recuperes passent directement par `CertificateDetector::scan_der`
(`x509-cert`).

**Rigueur des verdicts.** Aucun verdict ni aucune citation n'est invente :
chaque version de protocole, groupe d'echange de cles, suite chiffree,
algorithme de cle d'hote SSH et certificat observe est projete sur les
identifiants existants de `pqc-rules` (`StaticRegistry`) et evalue par le
meme moteur de profils (`StaticProfile`) que le scan statique.

## ADR-049 - Remediations par profil et detecteurs IaC cloud (Azure, GCP, cert-manager, Ingress)

**Contexte.** La remediation portee par `Finding::remediation` vient de la table
d'algorithmes : elle est independante du profil choisi, alors que les quatre
referentiels divergent sur la cible (l'ANSSI exige l'hybridation de ML-KEM et
ML-DSA mais accepte SLH-DSA seul ; CNSA 2.0 impose ML-KEM-1024, ML-DSA-87,
AES-256 et SHA-384/512 sans SLH-DSA ni jeux 128 bits ; NIST FIPS 203/204/205
approuve ML-KEM, ML-DSA et SLH-DSA seuls ; BSI TR-02102 recommande l'hybridation
aux categories 3 et 5). Cote IaC, `TerraformDetector` ne couvrait que AWS KMS
et `tls_private_key`, et `ConfigDetector` ignorait `cert-manager.io/v1`
`Certificate` ainsi que `nginx.ingress.kubernetes.io/ssl-protocols` et
`alb.ingress.kubernetes.io/ssl-policy`.

**Decision.**
- `Evaluation` porte un champ optionnel `remediation: Option<ProfileRemediation>`
  (`recommendation` + `reference` datee), rempli par `StaticProfile` uniquement
  pour les verdicts appelant une action (`non-compliant`, `transitional`,
  `recommendation-not-met`) et uniquement quand le texte primaire du profil
  nomme litteralement une cible. Il est omis pour `compliant`,
  `not-applicable`, `undetermined` ou quand le texte est muet (ex. protocoles
  TLS/SSH sous CNSA 2.0, SSH sous ANSSI et NIST).
- Les formats de sortie exposent ce champ de maniere additive sans casser la
  compatibilite : `verdictRemediation` (objet optionnel omis si absent) en JSON
  et dans `properties` SARIF, `profile remediation (<profil>)` en texte,
  annotation par profil dans la colonne Remediation HTML, et colonnes
  `verdict_remediation` / `verdict_remediation_reference` ajoutees en fin de
  CSV.
- `TerraformDetector` ajoute :
  - `azurerm_key_vault_key` : `key_type` (`RSA`, `RSA-HSM`, `EC`, `EC-HSM`),
    `key_size`, `curve` (`P-256`, `P-384`, `P-521`, `P-256K`) et `key_opts`
    (listes HCL sur une ou plusieurs lignes) pour deduire l'usage signature vs
    transport de cle, en appliquant la regle d'usage non declare (ADR-037) si
    `key_opts` est absent ou mixte. Aucune taille ni courbe par defaut n'est
    deduite.
  - `google_kms_crypto_key` : `purpose` et bloc imbrique
    `version_template { algorithm = "..." }`. `GOOGLE_SYMMETRIC_ENCRYPTION` est
    mappe sur `AES-256-GCM` avec une hypothese explicite (`basis=interpretation`).
    L'absence d'`algorithm` ou `purpose = "MAC"` ne produit aucun constat.
- `ConfigDetector` ajoute dans `read_yaml` (avec gestion des manifestes
  multi-documents `---`) :
  - `cert-manager.io/v1` `Certificate` : `spec.privateKey.algorithm` (`RSA`,
    `ECDSA`, `Ed25519`) et `spec.privateKey.size`. Aucun defaut si `privateKey`
    ou `algorithm` est omis.
  - `networking.k8s.io/v1` `Ingress` : `nginx.ingress.kubernetes.io/ssl-protocols`,
    `nginx.ingress.kubernetes.io/ssl-ecdh-curve` et
    `alb.ingress.kubernetes.io/ssl-policy` uniquement lorsque le nom de
    politique nomme explicitement une version TLS (ex.
    `ELBSecurityPolicy-TLS13-1-2-2021-06`, `ELBSecurityPolicy-TLS-1-2-2017-01`).
    Les politiques sans version explicite (ex. `ELBSecurityPolicy-2016-08`) sont
    ignorees.

**Consequences.** Tous les nouveaux constats passent par `scan()` -> `Scanned`
-> `input()`, donc le dossier de preuve `pqc-scan evidence` et tous les
formats de rapport les integrent automatiquement.
