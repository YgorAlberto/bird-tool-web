#!/bin/bash
# Uso: ./tool-sublist3r.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    sublist3r -n -d "$target" 2>/dev/null | grep "$target" | grep -v "Enumerating" >> "OUT-WEB-BIRD/$target/$target-sublist3r"
done
