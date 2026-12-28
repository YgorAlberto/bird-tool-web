#!/bin/bash
# Uso: ./tool-katana.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    mkdir -p "$dir"
    cat "$dir/$target"-URL* 2>/dev/null | sort -u > "$dir/$target-URL-imput-katana"
    [[ -s "$dir/$target-URL-imput-katana" ]] || { echo "[!] katana: sem URLs para $target"; continue; }
    timeout 600 katana -list "$dir/$target-URL-imput-katana" -hl -jc -jsl -kf all -d 3 -c 8 -rl 10 \
        -timeout 15 -retry 1 -no-incognito -ignore-query-params -jsonl -silent \
        -o "$dir/$target-katana.json"
done
