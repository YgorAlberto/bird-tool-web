#!/bin/bash
# Análise IA em segundo plano. Lê o material baixado/clonado (Bird-Harvest) de TODOS
# os subdomínios do escopo e faz a própria extração, sem depender do Bird-CraftJS.
scope="${BIRD_SCOPE_DOMAIN:-$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)}"
[ -z "$scope" ] && exit 1
args=(--out-dir OUT-WEB-BIRD --dashboard-dir dashboard --scope-domain "$scope")
# raiz do OUT: a IA percorre .harvest de cada subdomínio do escopo
if compgen -G "OUT-WEB-BIRD/*/.harvest" >/dev/null 2>&1; then
    args+=(--input-dir OUT-WEB-BIRD)
fi
python3 bird-ai-analysis.py "${args[@]}" "${@}"
