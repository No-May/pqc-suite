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
implementation et le corpus YAML sont dans `pqc-rules`.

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
