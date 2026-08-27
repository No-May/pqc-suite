#!/usr/bin/env bash
# Scan de securite complet, execute localement et par .github/workflows/security-audit.yml.
#
# Remplace les fonctions de GitHub Advanced Security (CodeQL, secret scanning)
# indisponibles sur un compte Free en repo prive.
#
# Usage: scripts/security-scan.sh [--full]
#   --full  ajoute le scan de tout l'historique Git (trufflehog), lent.

set -uo pipefail

repo_root=$(git rev-parse --show-toplevel)
cd "$repo_root"

full=0
[ "${1:-}" = "--full" ] && full=1

status=0
run() {
    local label="$1"; shift
    echo
    echo "== ${label}"
    if ! "$@"; then
        echo "-- ${label}: echec"
        status=1
    fi
}

if command -v gitleaks >/dev/null 2>&1; then
    run "gitleaks (arbre de travail)" gitleaks detect --no-git --redact --no-banner --source .
    run "gitleaks (historique)"       gitleaks detect --redact --no-banner --source .
else
    echo "gitleaks absent, controle des secrets ignore"
    status=1
fi

if [ "$full" -eq 1 ] && command -v trufflehog >/dev/null 2>&1; then
    run "trufflehog (historique complet)" trufflehog git "file://${repo_root}" --only-verified --fail
fi

if command -v cargo-audit >/dev/null 2>&1; then
    run "cargo audit" cargo audit --deny warnings
fi

if command -v cargo-deny >/dev/null 2>&1; then
    run "cargo deny" cargo deny check
fi

if command -v semgrep >/dev/null 2>&1; then
    # --config=auto telecharge des regles : interdit ici, le projet doit rester
    # utilisable hors ligne. Les regles embarquees "r/rust" suffisent en local.
    run "semgrep" semgrep --error --quiet --config .semgrep/
fi

echo
if [ "$status" -eq 0 ]; then
    echo "resultat: aucun probleme detecte"
else
    echo "resultat: au moins un controle a echoue"
fi
exit "$status"
