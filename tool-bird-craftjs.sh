#!/bin/bash
# Bird-CraftJS: análise estática. Prefere o material do Bird-Harvest (arquivos
# baixados/clonados com a URL de origem); sem harvest, cai para a lista de URLs.
# alvos podem vir por argumento (o BIRD MAIN orquestra); sem argumento usa target.txt
targets=("$@")
[[ ${#targets[@]} -eq 0 ]] && mapfile -t targets < <(cat target.txt 2>/dev/null)

for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    dir="OUT-WEB-BIRD/$target"
    mkdir -p "$dir"
    jq -r '.request.endpoint // empty' "$dir/$target-katana.json" > "$dir/$target-URL-katana" 2>/dev/null
    : > "$dir/$target-FULL-URLs"
    cat "$dir/$target"-URL* >> "$dir/$target-FULL-URLs" 2>/dev/null
    sort -u "$dir/$target-FULL-URLs" -o "$dir/$target-FULL-URLs"

    input="$dir/$target-HARVEST-LIST"
    [[ -s "$input" ]] || input="$dir/$target-FULL-URLs"

    args=(-f "$input"
          -o "$dir/$target-bird-craftjs"
          --json-output "$dir/$target-bird-craftjs.json"
          --routes-output "$dir/$target-ROUTES"
          --routes-fuzz-output "$dir/$target-ROUTES-FUZZ"
          --fuzz-hits-output "$dir/$target-FUZZ-HITS"
          --scope-domain "${BIRD_SCOPE_DOMAIN:-$target}"
          --include-subdomains
          --validate-limit "${BIRD_VALIDATE_LIMIT:-300}")
    [[ -s "$dir/$target-harvest.json" ]] && args+=(--harvest-index "$dir/$target-harvest.json")
    [[ -s "$dir/$target-HARVEST-LIST" ]] && args+=(--base-url "https://$target/")
    [[ "${BIRD_VALIDATE:-1}" == "1" ]] && args+=(--validate-endpoints)
    python3 tool-bird-craftjs-v2.py "${args[@]}"
done
