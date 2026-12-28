#!/bin/bash
# Uso: ./tool-gau.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    gau --subs "$target" >> "OUT-WEB-BIRD/$target/$target-URL-gau" 2>/dev/null
done
