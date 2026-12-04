#!/bin/bash
# Análise IA em segundo plano. Lê o material baixado/clonado (Bird-Harvest) e faz a
# própria extração, sem depender do resultado filtrado do Bird-CraftJS.
scope="${BIRD_SCOPE_DOMAIN:-$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)}"
[ -z "$scope" ] && exit 1
args=(--out-dir OUT-WEB-BIRD --dashboard-dir dashboard --scope-domain "$scope")
harvest="OUT-WEB-BIRD/$scope/.harvest"
if [ -d "$harvest" ]; then
    args+=(--input-dir "$harvest" --harvest-index "OUT-WEB-BIRD/$scope/$scope-harvest.json")
fi
python3 bird-ai-analysis.py "${args[@]}" "${@}"
