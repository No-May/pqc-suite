#!/usr/bin/env bash
# Signe les archives et le SBOM d'une publication avec une cle du depot, puis
# verifie les signatures contre la cle publique publiee (ADR-045).
#
# Usage : scripts/release-sign.sh <suffixe> <algorithme> <cle-publique>
#   suffixe       mldsa87 ou slhdsa192s ; la signature de F est F.<suffixe>.sig
#   algorithme    valeur attendue du champ algorithm de la cle et de la signature
#   cle-publique  chemin, relatif a la racine du depot, de la cle publique
#
# Entrees : SIGNING_KEY (contenu de la cle privee), GITHUB_REF_NAME,
# GITHUB_REPOSITORY, RUNNER_TEMP (dossier contenant assets/), GH_TOKEN.
# pqc-scan sign ecrit F.sig ; ce script le renomme pour que les deux signatures
# d'un meme fichier coexistent, et pqc-scan verify lit F.sig.
set -euo pipefail

suffix="$1"
algorithm="$2"
public_key="$3"
root="$GITHUB_WORKSPACE"
bin="$root/target/release/pqc-scan"

umask 077
key="$RUNNER_TEMP/release-signing-$suffix.key"
trap 'rm -f "$key"' EXIT
printf '%s\n' "$SIGNING_KEY" > "$key"

if ! grep -qx "algorithm: $algorithm" "$key"; then
  echo "la cle du secret n'est pas une cle $algorithm" >&2
  exit 1
fi

# La cle publique publiee dans le depot fait foi. Tant qu'elle n'y est pas, une
# signature verifiee contre une cle que personne ne connait ne prouverait rien.
pub="$root/$public_key"
if [ ! -f "$pub" ]; then
  echo "$public_key absent : publier la cle publique avant de signer (docs/SIGNING.md)" >&2
  exit 1
fi
if ! grep -qx "algorithm: $algorithm" "$pub"; then
  echo "$public_key n'est pas une cle $algorithm" >&2
  exit 1
fi

cd "$RUNNER_TEMP/assets"
shopt -s nullglob
files=(*.tar.gz pqc-suite.spdx.json)
if [ ${#files[@]} -ne 6 ]; then
  echo "attendu 6 fichiers a signer, trouve ${#files[@]}" >&2
  exit 1
fi

"$bin" sign --key "$key" "${files[@]}"
rm -f "$key"
"$bin" verify --pub "$pub" "${files[@]}"

for file in "${files[@]}"; do
  mv "$file.sig" "$file.$suffix.sig"
done
cp "$pub" "release-signing-$suffix.pub"
gh release upload "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" \
  ./*."$suffix".sig "release-signing-$suffix.pub" --clobber
