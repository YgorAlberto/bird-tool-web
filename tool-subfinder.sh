#!/bin/bash
# Uso: ./tool-subfinder.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    subfinder --all -d "$target" >> "OUT-WEB-BIRD/$target/$target-subfinder" 2>/dev/null
done
