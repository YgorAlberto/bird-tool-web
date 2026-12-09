#!/bin/bash
# Análise IA em segundo plano. Lê o material baixado/clonado (Bird-Harvest) de TODOS
# os subdomínios do escopo, faz a própria extração e apaga a pasta temporária no fim.
scope="${BIRD_SCOPE_DOMAIN:-$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)}"
[ -z "$scope" ] && exit 1
BASE="${BIRD_HARVEST_BASE:-/tmp/bird-tool-web}"
args=(--out-dir OUT-WEB-BIRD --dashboard-dir dashboard --scope-domain "$scope")
if [ -d "$BASE/$scope" ]; then
    args+=(--harvest-base "$BASE/$scope" --purge-harvest)
elif compgen -G "OUT-WEB-BIRD/*/.harvest" >/dev/null 2>&1; then
    args+=(--input-dir OUT-WEB-BIRD --purge-harvest)
fi
python3 bird-ai-analysis.py "${args[@]}" "${@}"
