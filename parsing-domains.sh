#!/bin/bash
# Coleta os subdomínios vistos nas saídas das ferramentas e complementa a lista
# com Certificate Transparency (crt.name), gravando tudo em target-full.txt sem
# duplicidade.
#
# Variáveis opcionais:
#   BIRD_CRT_NAME=0      desativa a consulta ao crt.name
#   BIRD_CRT_TIMEOUT=25  timeout em segundos da consulta
#   BIRD_CRT_MAX=50000   limite de linhas aceitas da resposta
#   BIRD_CRT_URL=...     endpoint alternativo (padrão: https://crt.name/v1/search)

cd OUT-WEB-BIRD/ || { echo "[parsing-domains] OUT-WEB-BIRD não encontrado" >&2; exit 1; }

# Escopo: 1) BIRD_SCOPE_DOMAIN (MAIN/ambiente) 2) .current-scope 3) target.txt.
# target.txt pode conter subdomínios validados; o escopo/apex fica em .current-scope.
scope="${BIRD_SCOPE_DOMAIN:-}"
if [ -z "$scope" ] && [ -s .current-scope ]; then
    scope=$(head -n 1 .current-scope 2>/dev/null)
fi
if [ -z "$scope" ]; then
    scope=$(head -n 1 ../target.txt 2>/dev/null)
fi
target=$(printf '%s' "$scope" | sed -E 's#^[A-Za-z][A-Za-z0-9+.-]*://##; s#/.*$##; s#:.*$##' | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
if [ -z "$target" ]; then
    echo "[parsing-domains] escopo vazio ou inválido (--scope não informado e target.txt vazio)" >&2
    exit 1
fi

grep -riah ".$target" | grep -v "grep" | grep -v "Trying" | grep -v "Scraping" | grep -v "\-\-\-" |grep -v "IN" | cut -d " " -f 1 | grep -via "\.arpa" | grep ".$target" | grep -via http | cut -d "," -f 1| sort -u > ../target-full.txt

# --- Certificate Transparency (crt.name) -------------------------------------
# A resposta é texto simples com um hostname por linha. Só entram nomes do
# escopo, normalizados e deduplicados na lista final.
crt_search() {
    curl -sS --max-time "${BIRD_CRT_TIMEOUT:-25}" \
         -A "Mozilla/5.0 (compatible; W-BRID subdomain-merge)" \
         "${BIRD_CRT_URL:-https://crt.name/v1/search}?apex=$1" 2>/dev/null
}

if [ "${BIRD_CRT_NAME:-1}" != "0" ]; then
    before=$(grep -c . ../target-full.txt 2>/dev/null)
    response=$(crt_search "$target")
    scope="$target"
    # O serviço exige o eTLD+1 e informa qual é quando recebe um subdomínio.
    apex=$(printf '%s' "$response" | sed -nE 's/.*eTLD\+1 is ([a-z0-9.-]+).*/\1/p' | head -n 1)
    if [ -n "$apex" ]; then
        scope="$apex"
        response=$(crt_search "$apex")
    fi
    printf '%s\n' "$response" \
    | tr -d '\r' | tr '[:upper:]' '[:lower:]' \
    | grep -E '^[a-z0-9]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]*[a-z0-9])?)+$' \
    | grep -E "(^|\.)${scope//./\\.}\$" \
    | head -n "${BIRD_CRT_MAX:-50000}" \
    >> ../target-full.txt
    sort -u ../target-full.txt -o ../target-full.txt
    after=$(grep -c . ../target-full.txt 2>/dev/null)
    echo "[parsing-domains] crt.name (CT · apex $scope): $((after - before)) subdomínio(s) novo(s) · total $after em target-full.txt"
fi
