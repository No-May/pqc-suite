#!/usr/bin/env bash
# Verifie que chaque action GitHub reference est epinglee sur un SHA de commit.
#
# Une action tierce s'execute dans le runner avec le jeton du depot. Referencee
# par tag ou par branche, elle peut changer sans que rien n'apparaisse dans un
# diff : le proprietaire de l'action deplace la ref, et le prochain run execute
# du code que personne ici n'a relu. Un SHA est immuable.
#
# La version lisible reste en commentaire de fin de ligne, ce que Dependabot
# maintient a jour en meme temps que le SHA.

set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
cd "$repo_root"

workflows=(.github/workflows/*.yml .github/workflows/*.yaml)
checked=0
unpinned=0

for workflow in "${workflows[@]}"; do
    [ -f "$workflow" ] || continue
    while IFS= read -r reference; do
        # Les actions locales (./chemin) n'ont pas de ref a epingler.
        case "$reference" in ./*) continue ;; esac

        checked=$((checked + 1))
        ref=${reference##*@}
        if ! printf '%s' "$ref" | grep -qE '^[0-9a-f]{40}$'; then
            echo "${workflow}: ${reference}" >&2
            unpinned=$((unpinned + 1))
        fi
    done < <(grep -oE 'uses:[[:space:]]*[^[:space:]]+' "$workflow" | sed -E 's/uses:[[:space:]]*//')
done

# Ne rien avoir a verifier n'est pas un succes : un dossier de workflows vide ou
# renomme rendrait ce controle silencieusement inutile.
if [ "$checked" -eq 0 ]; then
    echo "aucune action trouvee dans .github/workflows : le controle n'a rien prouve" >&2
    exit 1
fi

if [ "$unpinned" -ne 0 ]; then
    echo "${unpinned} action(s) non epinglee(s) sur un SHA de commit, sur ${checked}" >&2
    exit 1
fi

echo "actions epinglees: ${checked}/${checked}"
