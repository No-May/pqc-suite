#!/usr/bin/env bash
# Scan de securite complet, execute localement.
#
# La CI ne lance pas ce script : `security-audit.yml` rejoue les memes controles
# en etapes separees, pour que l'echec designe l'outil en cause. Les deux listes
# doivent donc etre tenues ensemble.
#
# Remplace les fonctions de GitHub Advanced Security (CodeQL, secret scanning)
# indisponibles sur un compte Free en repo prive.
#
# Un outil absent est un echec, pas un controle en moins. Le script ne peut pas
# annoncer "aucun probleme detecte" alors qu'une partie des controles n'a pas
# tourne : ce serait affirmer une couverture qu'il n'a pas.
#
# Usage: scripts/security-scan.sh [--full]
#   --full  ajoute le scan de tout l'historique Git (trufflehog), lent.

set -uo pipefail

repo_root=$(git rev-parse --show-toplevel)
cd "$repo_root"

full=0
[ "${1:-}" = "--full" ] && full=1

status=0

# Un compteur plutot qu'un tableau : sous `set -u`, bash 3.2 - la version que
# macOS livre encore - traite `${#skipped[@]}` sur un tableau vide comme une
# variable non definie et tue le script juste avant qu'il n'affiche son verdict.
skipped_count=0
skipped_lines=""

run() {
    local label="$1"; shift
    echo
    echo "== ${label}"
    if ! "$@"; then
        echo "-- ${label}: echec"
        status=1
    fi
}

# Renvoie 0 si l'outil est disponible, sinon l'enregistre comme non execute.
available() {
    if command -v "$1" >/dev/null 2>&1; then
        return 0
    fi
    skipped_count=$((skipped_count + 1))
    skipped_lines="${skipped_lines}  $1 - $2
"
    return 1
}

# Ne depend d'aucun outil externe : ces controles tournent toujours.
run "actions epinglees" scripts/check-action-pins.sh
run "auto-test gitleaks" scripts/gitleaks-selftest.sh

if available actionlint "https://github.com/rhysd/actionlint/releases"; then
    # Les fichiers de workflow sont du code que rien d'autre ne relit, et c'est
    # le code dont dependent toutes les autres gardes. Un parseur YAML ne suffit
    # pas : il valide la syntaxe du document et rien du langage d'expression
    # GitHub, ce qui a deja laisse passer un workflow refuse a l'execution.
    run "actionlint" actionlint
fi

if available gitleaks "https://github.com/gitleaks/gitleaks/releases"; then
    run "gitleaks (arbre de travail)" gitleaks detect --no-git --redact --no-banner --source .
    run "gitleaks (historique)"       gitleaks detect --redact --no-banner --source .
fi

if [ "$full" -eq 1 ]; then
    if available trufflehog "https://github.com/trufflesecurity/trufflehog/releases"; then
        run "trufflehog (historique complet)" trufflehog git "file://${repo_root}" --only-verified --fail
    fi
fi

if available cargo-audit "cargo install cargo-audit --locked"; then
    run "cargo audit" cargo audit --deny warnings
    run "cargo audit (pqc-sign-hybrid)" cargo audit --deny warnings --file pqc-sign-hybrid/Cargo.lock
fi

if available cargo-deny "cargo install cargo-deny --locked"; then
    run "cargo deny" cargo deny --all-features check
fi

if available semgrep "pipx install semgrep"; then
    # --config=auto telecharge des regles : interdit ici, le projet doit rester
    # utilisable hors ligne.
    run "semgrep" semgrep --error --quiet --config .semgrep/
fi

echo
if [ "$skipped_count" -ne 0 ]; then
    echo "controles non executes, outil absent du PATH :"
    printf '%s' "$skipped_lines"
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "resultat: tous les controles ont tourne, aucun probleme detecte"
else
    echo "resultat: au moins un controle a echoue ou n'a pas tourne"
fi
exit "$status"
