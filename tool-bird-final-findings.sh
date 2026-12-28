#!/bin/bash
# Uso: ./tool-bird-final-findings.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    [[ -s "$dir/$target-FULL-URLs" ]] || continue
    python3 bird-final-findings.py -f "$dir/$target-FULL-URLs" \
        --json-output "$dir/$target-bird-final-findings.json" \
        --scope-domain "${BIRD_SCOPE_DOMAIN:-$target}" \
        --workers 8 --timeout 8 --connect-timeout 4
done
