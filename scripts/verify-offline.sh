#!/usr/bin/env bash
# Verifie qu'un binaire du workspace n'ouvre aucune socket.
#
# Linux uniquement (strace). Sur Windows et macOS, le controle equivalent est
# fait par cargo-deny (section [bans]) et par l'absence de feature `network`.
#
# Usage: scripts/verify-offline.sh <binaire> [arguments...]

set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <binaire> [arguments...]" >&2
    exit 2
fi

if ! command -v strace >/dev/null 2>&1; then
    echo "verify-offline: strace absent (paquet strace)" >&2
    exit 2
fi

trace=$(mktemp)
errors=$(mktemp)
trap 'rm -f "$trace" "$errors"' EXIT

# `process` est trace en plus de `network` pour que l'execve du programme
# apparaisse dans la trace. C'est la seule preuve positive disponible : une
# trace vide est aussi bien le resultat d'un binaire propre que celui d'un
# strace qui n'a jamais demarre (binaire absent, ptrace refuse par le noyau ou
# par le conteneur, strace incompatible). Sans cette distinction, le script
# annonce « aucun appel reseau » precisement quand il n'a rien verifie - la
# defaillance que ce projet refuse partout ailleurs.
#
# Le code de retour du programme trace n'est pas un echec : c'est le contenu de
# la trace qui nous interesse, et `pqc-scan` sort en 1 des qu'il trouve.
strace -f -e trace=network,process -o "$trace" "$@" >/dev/null 2>"$errors" || true

if ! grep -q 'execve(' "$trace"; then
    echo "verify-offline: aucun execve dans la trace, rien n'a ete execute" >&2
    [ -s "$errors" ] && cat "$errors" >&2
    exit 2
fi

# Seules les familles AF_INET et AF_INET6 constituent une violation. Un socket
# AF_UNIX ne sort pas de la machine : il sert aux notifications systeme et aux
# bus locaux. La resolution DNS, elle, ouvre bien un socket AF_INET et serait
# donc signalee.
violations=$(grep -E 'socket\(AF_INET6?' "$trace" || true)

if [ -n "$violations" ]; then
    echo "verify-offline: appels reseau detectes" >&2
    echo "$violations" >&2
    exit 1
fi

echo "verify-offline: aucun appel reseau (AF_INET/AF_INET6)"
