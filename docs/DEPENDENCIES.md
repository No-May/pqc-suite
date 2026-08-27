# Dependances

Chaque crate ajoutee au workspace est listee ici, avec la raison de son ajout et
l'alternative ecartee. Une PR qui ajoute une dependance sans entree
correspondante est refusee.

Criteres : maintenue, pas de code reseau, licence compatible avec `deny.toml`,
surface d'API justifiee par l'usage reel.

## Etat actuel

Aucune dependance. `pqc-core` n'en a aucune et ne doit pas en acquerir : voir
`docs/ARCHITECTURE.md`, ADR-004.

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
