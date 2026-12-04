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
    [[ "${BIRD_HARVEST_MIRROR:-1}" == "0" ]] && args+=(--no-mirror)
    python3 bird-harvest.py "${args[@]}"
done
