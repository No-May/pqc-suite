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
trap 'rm -f "$trace"' EXIT

# On ne fait pas echouer le script si le binaire retourne un code non nul :
# c'est le contenu de la trace qui nous interesse.
strace -f -e trace=network -o "$trace" "$@" >/dev/null 2>&1 || true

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
