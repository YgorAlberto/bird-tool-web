#!/bin/bash
# Bird-Subdomains: junta o que as ferramentas já coletaram com Certificate
# Transparency (crt.name), dnsdumpster e brute-force de rótulos comuns
# (staging, hml, dev, prd, prod, homolog, qa, uat...), gravando tudo único em
# target-full.txt para a validação e a segunda rodada do fluxo.
scope="${BIRD_SCOPE_DOMAIN:-$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)}"
if [ -z "$scope" ]; then
    scope=$(head -n 1 target.txt 2>/dev/null | sed -E 's#^[A-Za-z][A-Za-z0-9+.-]*://##; s#/.*$##; s#:.*$##' | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
fi
[ -z "$scope" ] && { echo "[ERRO] sem escopo (defina --scope no MAIN ou preencha target.txt)" >&2; exit 1; }
# alvo posicional opcional (o MAIN passa o alvo)
if [[ $# -gt 0 && "$1" != -* ]]; then scope="$1"; shift; fi
extra=()
[[ "${BIRD_SUB_CRT:-1}" == "0" ]] && extra+=(--no-crt)
[[ "${BIRD_SUB_DNSDUMPSTER:-1}" == "0" ]] && extra+=(--no-dnsdumpster)
[[ "${BIRD_SUB_BRUTE:-1}" == "0" ]] && extra+=(--no-brute)
[[ "${BIRD_SUB_GOBUSTER:-1}" == "0" ]] && extra+=(--no-gobuster)
WL="${BIRD_DNS_WORDLIST:-/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt}"
[[ -n "$WL" ]] && extra+=(--gobuster-wordlist "$WL")
python3 bird-subdomains.py \
    --scope-domain "$scope" \
    --out-dir OUT-WEB-BIRD \
    --full-list target-full.txt \
    --json-output "OUT-WEB-BIRD/$scope/$scope-subdomains.json" \
    --brute-limit "${BIRD_SUB_BRUTE_LIMIT:-1000}" \
    --brute-labels "${BIRD_SUB_BRUTE_LABELS:-1000}" \
    --threads "${BIRD_SUB_THREADS:-40}" \
    --timeout "${BIRD_SUB_TIMEOUT:-15}" \
    "${extra[@]}" "${@}"
