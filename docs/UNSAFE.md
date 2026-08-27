# Blocs unsafe

`unsafe_code = "forbid"` est declare dans `[workspace.lints.rust]`. Le workspace
ne compile pas si un bloc `unsafe` apparait.

## Etat actuel

Aucun bloc unsafe.

## Si une exception devient necessaire

Le seul cas anticipe est l'inspection memoire des processus (`runtime_scan` de
`pqc-scan`), qui passe par `ptrace` sous Linux et `ReadProcessMemory` sous
Windows. Ces appels sont encapsules dans les crates de la famille `nix` /
`windows-sys` ; si aucune abstraction sure n'existe, la crate concernee leve
`forbid` en `deny` avec un `#[allow(unsafe_code)]` local et une entree ici :

```
### <crate>::<module>::<fonction>

Invariant   : <ce qui doit etre vrai pour que le bloc soit correct>
Verification: <comment l'invariant est garanti par l'appelant>
Alternative : <pourquoi une API sure ne convient pas>
```
