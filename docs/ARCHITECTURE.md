# Architecture

Decisions prises, au format ADR : contexte, decision, consequences. Etat courant
uniquement. Les alternatives ecartees sont citees avec leur motif de rejet.

Une decision qui change fait l'objet d'une revision de son ADR dans la meme PR
que le code concerne.

---

## ADR-001 — Mono-repo plutot que multi-repo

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

## ADR-002 — `pqc-core` ne contient que des contrats

**Contexte.** Quatre detecteurs, cinq formats de rapport, deux moteurs
d'evaluation. Sans point de rendez-vous, chacun invente sa representation d'un
resultat.

**Decision.** `pqc-core` definit le modele de donnees, les traits et les codes
d'erreur. Aucune logique de detection, aucune donnee d'algorithme, aucune E/S.

**Consequences.** La crate compile en une seconde et se teste sans fixture. Les
implementations peuvent evoluer separement tant que les contrats tiennent.

Le cout est une indirection supplementaire : ajouter un champ a `Finding`
impose de toucher `pqc-core` avant la crate qui en a besoin. C'est voulu — ce
frottement est ce qui empeche le modele de deriver.

**Ecarte.** Mettre le modele dans `pqc-scan` et faire dependre les autres de
lui : rend `pqc-compliance` dependant d'un scanner dont il n'utilise rien.

---

## ADR-003 — Codes d'erreur numeriques et stables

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

---

## ADR-004 — Aucune dependance dans `pqc-core`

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

## ADR-005 — Le registre est un trait, les donnees vivent dans `pqc-rules`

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

## ADR-006 — Le score et le verdict de conformite sont deux choses distinctes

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

## ADR-007 — Les generateurs de rapport retournent une `String`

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

## ADR-008 — Code en anglais, documentation en francais

**Contexte.** Le projet vise le territoire francais et sa documentation
reglementaire est francaise. Le code, lui, est destine a devenir open source.

**Decision.** Identifiants, commentaires et rustdoc en anglais. `README.md` et
`docs/` en francais.

**Consequences.** Frontiere nette, pas de melange a l'interieur d'un fichier.
Une contribution externe lit le code sans traduction ; un auditeur ANSSI lit la
documentation dans sa langue.

Le mapping reglementaire dans `COMPLIANCE.md` restera francais, y compris les
citations de clauses, qui ne se traduisent pas sans perte.

---

## ADR-009 — La base de connaissances est compilee, pas chargee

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

Le nom etait le probleme. Dans les artefacts que cet outil examine — suites TLS,
certificats, configurations — `rsaEncryption` designe du transport de cle, et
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
sortent effectivement des recommandations, d'ou deux lignes distinctes pour AES
la ou les autres primitives sont sans parametre.

---

## ADR-010 — Detection statique par AST, jamais par expression reguliere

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
qui levent l'ambiguite — `padding.OAEP` pour le transport, `padding.PSS` pour la
signature — sont mappes sans reserve.

### Severite provisoire

Le detecteur derive une severite et un score du seul primitif observe.
`Severity::Critical` n'est jamais emis : il est reserve aux donnees dont
l'exigence de confidentialite est longue, information qu'un fichier source ne
porte pas. Le moteur de regles affine ensuite contre le profil applicable
(ADR-006).

### Anonymisation

Sous `--anonymize`, les extraits de code sont supprimes et le chemin est
remplace par l'index du fichier dans le scan (`file-0003`). La correlation reste
possible a l'interieur d'un rapport, pas entre deux rapports.

Un condensat stable d'un scan a l'autre demanderait une fonction de hachage,
donc une dependance cryptographique que le workspace n'a pas encore. A traiter
quand elle arrivera, pas avant : un hachage non cryptographique sur des chemins
courts se reverse par force brute et donnerait une fausse garantie.

### Convention de nommage : `key`

Dans ce projet, `key` designe du materiel de clé cryptographique et rien
d'autre. Toute autre notion prend un nom explicite : `callee` pour un site
d'appel, `occurrence_id` pour un compteur, `identifier` pour un identifiant.

La regle n'est pas cosmetique. La table d'API de `pqc-scan` declarait un champ
`key: &'static str` : gitleaks a signale `key: "padding.PSS"` sous sa regle
`generic-api-key`, et il avait raison de le faire. Un identifiant nomme `key`
recevant une chaine litterale est exactement le motif qu'un scanner de secrets
existe pour attraper.

Le correctif a ete de renommer le champ, pas d'ajouter le fichier a la liste
d'exclusion de `.gitleaks.toml`. Affaiblir le detecteur de secrets d'un projet
cryptographique pour accommoder un nom mal choisi aurait echange une vraie
protection contre une commodite.

## ADR-011 — Un moteur, une description par langage

### Contexte

Le detecteur Python a ete ecrit en un seul module : parcours de l'arbre,
correspondance des appels, construction des constats. Ajouter JavaScript par
copie de ce module aurait duplique la notation, l'anonymisation, la
construction des identifiants et le tri — quatre endroits ou une correction
future s'applique une fois et manque les autres.

### Decision

Le code est separe en deux. `pqc-scan::source` porte le moteur : parcours,
resolution contre le registre, notation, identifiants, anonymisation. Il ne
connait aucune grammaire. `pqc-scan::lang` porte une description par langage,
un `LanguageSpec` : extensions revendiquees, grammaire Tree-sitter, table
d'API, et deux fonctions d'extraction propres a la grammaire — lire le chemin
appele a un site d'appel, lire le nieme argument litteral.

Un `LanguageSpec` est une valeur, pas un trait implemente par un type. Il n'y a
rien a specialiser : chaque langage fournit les memes six champs, dont deux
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
Un argument qui n'est pas un litteral — une variable, un template interpole —
ne resout rien. `createHash(config.digest)` est invisible pour cet outil, et
c'est le comportement correct : rapporter une valeur que le fichier ne contient
pas serait une invention.

Ce mecanisme sert aussi Python, ou `hashlib.new("sha1")` posait le meme
probleme.

### Note de modelisation : le chemin appele, entier ou rien

La premiere version retombait sur le nom de methode nu quand le receveur
n'etait pas un identifiant simple. `key.public_key().encrypt(...)` donnait
`encrypt`. Aucune entree de table ne s'appelait ainsi, donc la faille est restee
theorique — mais elle attendait la premiere entree a un segment de trop.

Le moteur construit maintenant le chemin complet (`crypto.subtle.digest`,
`forge.md.sha256.create`) et ne rend rien quand un maillon n'est pas un
identifiant : resultat d'appel, indexation, acces calcule. Une entree est donc
aussi precise que le source l'est.

Limite connue : les imports ne sont pas resolus. Un objet local nomme `crypto`
et portant une methode `createHash` produit un constat. Cela demanderait un
suivi des liaisons, hors du perimetre d'un detecteur qui lit un fichier a la
fois.
