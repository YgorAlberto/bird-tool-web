#!/bin/bash
# Uso: ./tool-hakrawler.sh [target ...]   (sem argumento: usa target.txt)
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)
for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    mkdir -p "OUT-WEB-BIRD/$target"
    echo "http://$target" | hakrawler 2>/dev/null | sort -u >> "OUT-WEB-BIRD/$target/$target-URL-hakrawler"
    echo "https://$target" | hakrawler 2>/dev/null | sort -u >> "OUT-WEB-BIRD/$target/$target-URL-s-hakrawler"
done
