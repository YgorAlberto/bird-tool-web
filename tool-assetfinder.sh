#!/bin/bash
# Uso: ./tool-assetfinder.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    assetfinder -subs-only "$target" >> "OUT-WEB-BIRD/$target/$target-assetfinder" 2>/dev/null
done
