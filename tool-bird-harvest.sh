#!/bin/bash
# Bird-Harvest: baixa as respostas, faz mirror e mini-fuzzing em pasta temporária
# FORA do diretório sincronizado (padrão: /tmp/bird-tool-web/<escopo>/<alvo>).
# A pasta é apagada no fim do fluxo (pela IA) ou com: ./tool-bird-harvest.sh --purge
#
# Variáveis: BIRD_HARVEST_BASE (/tmp/bird-tool-web), BIRD_FUZZ_LIMIT (2000),
#             BIRD_HARVEST_THREADS (12), BIRD_HARVEST_MIRROR (1)

BASE="${BIRD_HARVEST_BASE:-/tmp/bird-tool-web}"

# --purge: remove toda a coleta do escopo atual e sai
if [[ "${1:-}" == "--purge" ]]; then
    scope="${BIRD_SCOPE_DOMAIN:-$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)}"
    [ -n "$scope" ] && rm -rf "${BASE:?}/$scope" && echo "[parsing] coleta removida: $BASE/$scope"
    exit 0
fi

# alvos podem vir por argumento (o BIRD MAIN orquestra); sem argumento usa target.txt
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)

for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    scope="${BIRD_SCOPE_DOMAIN:-$target}"
    mkdir -p "$dir"

    # pasta temporária fora do repositório (fallback local se /tmp não for gravável)
    harvest_dir="$BASE/$scope/$target"
    if ! mkdir -p "$harvest_dir" 2>/dev/null; then
        harvest_dir="$dir/.harvest"
        mkdir -p "$harvest_dir"
        echo "[!] $BASE indisponível; usando $harvest_dir" >&2
    fi

    urls="$dir/$target-FULL-URLs"
    args=(--scope-domain "$scope" --harvest-dir "$harvest_dir"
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
