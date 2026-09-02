#!/usr/bin/env bash
# Prouve que la configuration gitleaks du depot attrape effectivement un secret.
#
# Un scan qui ne trouve rien et un scan mal configure produisent la meme sortie
# verte. Une exclusion trop large, un fichier de configuration renomme, une
# regle desactivee : rien de tout cela ne se voit dans un rapport vide. Ce
# script pose un secret temoin devant la configuration du depot et echoue si
# elle ne le voit pas.
#
# Le temoin est genere a l'execution, dans un repertoire temporaire hors du
# depot : aucune valeur detectable n'entre jamais dans l'arbre de travail, donc
# aucune exclusion n'est a maintenir ensuite.

set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
config="${repo_root}/.gitleaks.toml"

if ! command -v gitleaks >/dev/null 2>&1; then
    echo "gitleaks absent du PATH : l'auto-test n'a rien prouve" >&2
    exit 1
fi
if [ ! -f "$config" ]; then
    echo "configuration introuvable : ${config}" >&2
    exit 1
fi

workspace=$(mktemp -d)
cleanup() { rm -rf "$workspace"; }
trap cleanup EXIT

# Forme reconnue par la regle generique de gitleaks. Assemblee a l'execution
# pour que ce script ne contienne lui-meme aucune chaine detectable.
printf 'aws_secret_access_key = "%s"\n' \
    "$(head -c 40 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)" \
    > "${workspace}/canary.txt"

# gitleaks sort en 1 quand il trouve : c'est le resultat attendu ici, et son
# absence est l'echec.
if gitleaks detect --no-git --no-banner --redact \
        --config "$config" --source "$workspace" >/dev/null 2>&1; then
    echo "auto-test: gitleaks n'a pas vu un secret pose devant lui" >&2
    echo "la configuration ne protege rien tant que ce test ne passe pas" >&2
    exit 1
fi

echo "auto-test: la configuration detecte bien un secret temoin"
