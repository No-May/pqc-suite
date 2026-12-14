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
canary() {
    printf 'aws_secret_access_key = "%s"\n' \
        "$(head -c 40 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)"
}

# gitleaks sort en 1 quand il trouve : c'est le resultat attendu, et son absence
# est l'echec.
expect_detected() {
    local label="$1" file="$2"
    if gitleaks detect --no-git --no-banner --redact \
            --config "$config" --source "$workspace" >/dev/null 2>&1; then
        echo "auto-test: gitleaks n'a pas vu le temoin ${label} (${file})" >&2
        echo "la configuration ne protege rien tant que ce test ne passe pas" >&2
        exit 1
    fi
    rm -f "$file"
}

# 1. A la racine : le cas nominal.
canary > "${workspace}/canary.txt"
expect_detected "racine" "${workspace}/canary.txt"

# 2. Sous un `target/` imbrique. L'exclusion de `.gitleaks.toml` ne vise que le
# `target/` de la racine, parce que c'est le seul que `.gitignore` ecarte. Une
# exclusion ecrite sans ancre couvrait aussi ce chemin-ci, ou un secret est
# committable : cette sonde est celle qui aurait signale la difference entre les
# deux fichiers.
mkdir -p "${workspace}/pkg/tests/target"
canary > "${workspace}/pkg/tests/target/canary.txt"
expect_detected "target imbrique" "${workspace}/pkg/tests/target/canary.txt"

# 3. Chaque exclusion par chemin `target/` de .gitleaks.toml doit designer un
# repertoire que .gitignore ecarte : sinon un secret y serait committable et
# invisible au scan.
for excluded in target pqc-sign-hybrid/target; do
    if ! git -C "$repo_root" check-ignore -q --no-index "${excluded}/probe"; then
        echo "auto-test: ${excluded}/ est exclu par .gitleaks.toml mais pas ignore par .gitignore" >&2
        exit 1
    fi
done

# 4. Un `target/` sous la crate hybride mais plus profond que sa racine
# n'est pas couvert par l'ancre : il doit rester detecte.
mkdir -p "${workspace}/pqc-sign-hybrid/src/target"
canary > "${workspace}/pqc-sign-hybrid/src/target/canary.txt"
expect_detected "target imbrique (crate hybride)" "${workspace}/pqc-sign-hybrid/src/target/canary.txt"

echo "auto-test: la configuration detecte les temoins et s'accorde avec .gitignore"
