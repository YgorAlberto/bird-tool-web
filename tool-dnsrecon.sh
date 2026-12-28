#!/bin/bash
# Uso: ./tool-dnsrecon.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    dnsrecon -d "$target" -c "OUT-WEB-BIRD/$target/$target-dnsrecon" >/dev/null 2>&1
done
