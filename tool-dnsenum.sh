#!/bin/bash
# Uso: ./tool-dnsenum.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    timeout 10m dnsenum --enum "$target" >> "OUT-WEB-BIRD/$target/$target-dnsenum" 2>/dev/null
done
