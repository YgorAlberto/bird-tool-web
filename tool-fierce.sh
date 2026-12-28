#!/bin/bash
# Uso: ./tool-fierce.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    fierce --domain "$target" >> "OUT-WEB-BIRD/$target/$target-fierce" 2>&1
done
