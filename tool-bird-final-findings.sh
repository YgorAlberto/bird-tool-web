#!/bin/bash
# Uso: ./tool-bird-final-findings.sh [target ...]   (sem argumento: usa target.txt)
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

    if [[ ! -s "$dir/$target-FULL-URLs" ]]; then
        echo "[!] final-findings: sem URLs para $target (pulando)" >&2
        continue
    fi

    started=$(date +%s)
    python3 bird-final-findings.py -f "$dir/$target-FULL-URLs" \
        --json-output "$dir/$target-bird-final-findings.json" \
        --scope-domain "${RUN_SCOPE:-$target}" \
        --workers 8 --timeout 8 --connect-timeout 4
    rc=$?
    json="$dir/$target-bird-final-findings.json"
    fresh=0
    if [[ -s "$json" ]]; then
        mtime=$(stat -c %Y "$json" 2>/dev/null || echo 0)
        [[ "$mtime" -ge "$started" ]] && fresh=1
    fi
    if [[ "$fresh" -eq 1 ]]; then
        [[ "$rc" -ne 0 ]] && echo "[!] final-findings: $target terminou com rc=$rc, mas o relatório foi gerado" >&2
        ok_count=$((ok_count + 1))
    else
        echo "[!] final-findings: sem relatório para $target (rc=$rc)" >&2
        fail_count=$((fail_count + 1))
    fi
done

if [[ "$ok_count" -eq 0 ]]; then
    echo "[ERRO] final-findings: nenhum alvo analisado" >&2
    exit 1
fi
[[ "$fail_count" -gt 0 ]] && exit 1
exit 0
