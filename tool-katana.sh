#!/bin/bash
# Uso: ./tool-katana.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)

ok_count=0
fail_count=0
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    mkdir -p "$dir"
    cat "$dir/$target"-URL* 2>/dev/null | sort -u > "$dir/$target-URL-imput-katana"
    [[ -s "$dir/$target-URL-imput-katana" ]] || { echo "[!] katana: sem URLs para $target"; continue; }
    started=$(date +%s)
    timeout 600 katana -list "$dir/$target-URL-imput-katana" -hl -jc -jsl -kf all -d 3 -c 8 -rl 10 \
        -timeout 15 -retry 1 -no-incognito -ignore-query-params -jsonl -silent \
        -o "$dir/$target-katana.json"
    rc=$?
    json="$dir/$target-katana.json"
    fresh=0
    if [[ -s "$json" ]]; then
        mtime=$(stat -c %Y "$json" 2>/dev/null || echo 0)
        [[ "$mtime" -ge "$started" ]] && fresh=1
    fi
    if [[ "$fresh" -eq 1 ]]; then
        [[ "$rc" -ne 0 ]] && echo "[!] katana: $target terminou com rc=$rc, mas a saída foi gerada" >&2
        ok_count=$((ok_count + 1))
    else
        echo "[!] katana: sem saída para $target (rc=$rc)" >&2
        fail_count=$((fail_count + 1))
    fi
done

if [[ "$ok_count" -eq 0 ]]; then
    echo "[ERRO] katana: nenhum alvo processado" >&2
    exit 1
fi
[[ "$fail_count" -gt 0 ]] && exit 1
exit 0
