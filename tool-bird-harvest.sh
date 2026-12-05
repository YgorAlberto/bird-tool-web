#!/bin/bash
# Bird-Harvest: baixa as respostas, faz mirror e mini-fuzzing em pasta temporária.
# É essa pasta que a análise estática e a IA leem — as saídas das ferramentas
# continuam sendo apenas listas de links.
#
# Variáveis: BIRD_FUZZ_LIMIT (2000), BIRD_HARVEST_THREADS (12), BIRD_HARVEST_MIRROR (1),
#             BIRD_HARVEST_KEEP (0) — 1 mantém a pasta após o uso manual.

for target in $(cat target.txt); do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    scope="${BIRD_SCOPE_DOMAIN:-$target}"
    mkdir -p "$dir"
    urls="$dir/$target-FULL-URLs"
    args=(--scope-domain "$scope" --harvest-dir "$dir/.harvest"
          --json-output "$dir/$target-harvest.json"
          --list-output "$dir/$target-HARVEST-LIST"
          --urls-output "$dir/$target-HARVEST-URLS"
          --threads "${BIRD_HARVEST_THREADS:-12}"
          --fuzz-limit "${BIRD_FUZZ_LIMIT:-2000}"
          --clean)
    [[ -s "$urls" ]] && args+=(-f "$urls")
    # todos os subdomínios descobertos entram na coleta, mesmo sem link coletado
    if [[ -s target-full.txt ]]; then
        extra=()
        while IFS= read -r host; do
            [[ -z "$host" ]] && continue
            [[ "$host" == *"$scope" ]] || continue
            extra+=("https://$host/" "http://$host/")
        done < target-full.txt
        [[ ${#extra[@]} -gt 0 ]] && args+=("--extra-urls" "$(IFS=,; echo "${extra[*]}")")
    fi
    [[ "${BIRD_HARVEST_MIRROR:-1}" == "0" ]] && args+=(--no-mirror)
    python3 bird-harvest.py "${args[@]}"
done
