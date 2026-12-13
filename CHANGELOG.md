# Journal des modifications

Format inspire de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Le
projet suit le versionnage semantique tant que l'interface en ligne de commande
reste stable ; avant 1.0, une version mineure peut la changer.

## [Non publie]

### Ajoute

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

### Corrige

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
