#!/bin/bash
# Uso: ./tool-waybackurl.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    echo "$target" | waybackurls 2>/dev/null | sort -u > "OUT-WEB-BIRD/$target/$target-URL-waybackurls"
done
