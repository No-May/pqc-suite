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
    # Ancre sur la position de cle YAML - debut de ligne, tiret de liste
    # optionnel. Sans elle, le motif attrapait aussi le mot `uses:` ecrit dans un
    # commentaire, et signalait comme action non epinglee un fragment de phrase.
    done < <(grep -oE '^[[:space:]]*-?[[:space:]]*uses:[[:space:]]*[^[:space:]]+' "$workflow" \
        | sed -E 's/^[[:space:]]*-?[[:space:]]*uses:[[:space:]]*//')

    # Une image de conteneur de job est du code tiers exactement comme une
    # action : le checkout s'execute a l'interieur et elle voit le jeton du job.
    # Referencee par tag elle est mutable, et le controle ci-dessus ne la voyait
    # pas parce qu'il ne lit que `uses:`. La garde comptait 25/25 en laissant
    # passer le seul point non epingle du depot.
    while IFS= read -r image; do
        checked=$((checked + 1))
        case "$image" in
            *@sha256:*) ;;
            *)
                echo "${workflow}: image non epinglee par digest: ${image}" >&2
                unpinned=$((unpinned + 1))
                ;;
        esac
    done < <(grep -oE '^[[:space:]]*image:[[:space:]]*[^[:space:]]+' "$workflow" \
        | sed -E 's/^[[:space:]]*image:[[:space:]]*//')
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
