#!/bin/bash
# Uso: ./tool-urlfinder.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    echo "$target" | urlfinder 2>/dev/null | sort -u > "OUT-WEB-BIRD/$target/$target-URL-urlfinder"
done
