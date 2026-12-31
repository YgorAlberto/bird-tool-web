#!/bin/bash
# Bird-CraftJS: análise estática. Prefere o material do Bird-Harvest (arquivos
# baixados/clonados com a URL de origem); sem harvest, cai para a lista de URLs.
# alvos podem vir por argumento (o BIRD MAIN orquestra); sem argumento usa target.txt
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)

RUN_SCOPE="${BIRD_SCOPE_DOMAIN:-$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)}"

ok_count=0
fail_count=0
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    mkdir -p "$dir"

    # Consolida as URLs descobertas em FULL-URLs (união com o que já existia).
    jq -r '.request.endpoint // empty' "$dir/$target-katana.json" > "$dir/$target-URL-katana" 2>/dev/null
    tmp_urls="$dir/$target-FULL-URLs.tmp"
    { cat "$dir/$target"-URL-* 2>/dev/null; cat "$dir/$target-FULL-URLs" 2>/dev/null; } | sort -u > "$tmp_urls" \
        && mv "$tmp_urls" "$dir/$target-FULL-URLs"

    input="$dir/$target-HARVEST-LIST"
    [[ -s "$input" ]] || input="$dir/$target-FULL-URLs"
    if [[ ! -s "$input" ]]; then
        echo "[!] craftjs: sem URLs para $target (pulando)" >&2
        continue
    fi

    args=(-f "$input"
          -o "$dir/$target-bird-craftjs"
          --json-output "$dir/$target-bird-craftjs.json"
          --routes-output "$dir/$target-ROUTES"
          --routes-fuzz-output "$dir/$target-ROUTES-FUZZ"
          --fuzz-hits-output "$dir/$target-FUZZ-HITS"
          --scope-domain "${RUN_SCOPE:-$target}"
          --include-subdomains
          --validate-limit "${BIRD_VALIDATE_LIMIT:-300}")
    [[ -s "$dir/$target-harvest.json" ]] && args+=(--harvest-index "$dir/$target-harvest.json")
    [[ -s "$dir/$target-HARVEST-LIST" ]] && args+=(--base-url "https://$target/")
    [[ "${BIRD_VALIDATE:-1}" == "1" ]] && args+=(--validate-endpoints)

    started=$(date +%s)
    python3 tool-bird-craftjs-v2.py "${args[@]}"
    rc=$?
    json="$dir/$target-bird-craftjs.json"
    fresh=0
    if [[ -s "$json" ]]; then
        mtime=$(stat -c %Y "$json" 2>/dev/null || echo 0)
        [[ "$mtime" -ge "$started" ]] && fresh=1
    fi
    if [[ "$fresh" -eq 1 ]]; then
        [[ "$rc" -ne 0 ]] && echo "[!] craftjs: $target terminou com rc=$rc, mas o relatório foi gerado" >&2
        ok_count=$((ok_count + 1))
    else
        echo "[!] craftjs: sem relatório para $target (rc=$rc)" >&2
        fail_count=$((fail_count + 1))
    fi
done

if [[ "$ok_count" -eq 0 ]]; then
    echo "[ERRO] craftjs: nenhum alvo analisado" >&2
    exit 1
fi
[[ "$fail_count" -gt 0 ]] && exit 1
exit 0
