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

RUN_SCOPE="${BIRD_SCOPE_DOMAIN:-$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)}"

ok_count=0
fail_count=0
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    scope="${RUN_SCOPE:-$target}"
    mkdir -p "$dir"

    # Consolida as URLs descobertas em FULL-URLs (união com o que já existia).
    jq -r '.request.endpoint // empty' "$dir/$target-katana.json" > "$dir/$target-URL-katana" 2>/dev/null
    tmp_urls="$dir/$target-FULL-URLs.tmp"
    { cat "$dir/$target"-URL-* 2>/dev/null; cat "$dir/$target-FULL-URLs" 2>/dev/null; } | sort -u > "$tmp_urls" \
        && mv "$tmp_urls" "$dir/$target-FULL-URLs"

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
            [[ "$host" == "$scope" || "$host" == *".$scope" ]] || continue
            extra+=("https://$host/" "http://$host/")
        done < target-full.txt
        [[ ${#extra[@]} -gt 0 ]] && args+=("--extra-urls" "$(IFS=,; echo "${extra[*]}")")
    fi
    [[ "${BIRD_HARVEST_MIRROR:-1}" == "0" ]] && args+=(--no-mirror)

    started=$(date +%s)
    python3 bird-harvest.py "${args[@]}"
    rc=$?
    json="$dir/$target-harvest.json"
    fresh=0
    if [[ -s "$json" ]]; then
        mtime=$(stat -c %Y "$json" 2>/dev/null || echo 0)
        [[ "$mtime" -ge "$started" ]] && fresh=1
    fi
    if [[ "$fresh" -eq 1 ]]; then
        [[ "$rc" -ne 0 ]] && echo "[!] harvest: $target terminou com rc=$rc, mas o índice foi gerado" >&2
        ok_count=$((ok_count + 1))
    else
        echo "[!] harvest: sem índice para $target (rc=$rc)" >&2
        fail_count=$((fail_count + 1))
    fi
done

if [[ "$ok_count" -eq 0 ]]; then
    echo "[ERRO] harvest: nenhum alvo processado" >&2
    exit 1
fi
[[ "$fail_count" -gt 0 ]] && exit 1
exit 0
