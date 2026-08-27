#!/usr/bin/env bash
# Active les hooks versionnes du repo et verifie l'outillage requis.
# A relancer apres chaque clone : core.hooksPath est une config locale, elle
# n'est pas transportee par git clone.

set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
cd "$repo_root"

chmod +x .git-hooks/* 2>/dev/null || true
git config core.hooksPath .git-hooks

echo "core.hooksPath -> .git-hooks"

missing=0
check() {
    if command -v "$1" >/dev/null 2>&1; then
        printf '  %-14s ok\n' "$1"
    else
        printf '  %-14s ABSENT (%s)\n' "$1" "$2"
        missing=1
    fi
}

echo "Outillage:"
check cargo        "https://rustup.rs"
check gitleaks     "https://github.com/gitleaks/gitleaks/releases"
check cargo-audit  "cargo install cargo-audit --locked"
check cargo-deny   "cargo install cargo-deny --locked"
check trufflehog   "https://github.com/trufflesecurity/trufflehog/releases"
check semgrep      "pipx install semgrep"

if [ "$missing" -ne 0 ]; then
    echo
    echo "Des outils manquent. Les hooks tourneront en mode degrade (voir docs/SECURITY.md)."
    exit 1
fi
