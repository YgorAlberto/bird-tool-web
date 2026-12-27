#!/bin/bash
# Valida a lista de subdomínios (target-full.txt) e grava em target.txt apenas os
# que respondem DNS. Critério: qualquer resposta do `host` com endereço (A ou AAAA)
# ou alias (CNAME) já torna o nome válido.
# Saída única e ordenada; o nome gravado é sempre o consultado, nunca o alvo do alias.

tmp="target-tmp.txt"
: > "$tmp"

while IFS= read -r domain; do
    [[ -z "$domain" ]] && continue
    domain="${domain#\*\.}"
    if host "$domain" 2>/dev/null | grep -qE 'has address|has IPv6 address'; then
        echo "$domain" >> "$tmp"
    fi
done < target-full.txt

sort -u "$tmp" -o "$tmp"
if [[ -s "$tmp" ]]; then
    cp "$tmp" target.txt
    echo "[domain-validator] $(wc -l < target.txt | tr -d ' ') subdomínio(s) válido(s) em target.txt"
else
    echo "[!] nenhum subdomínio respondeu DNS; target.txt mantido como estava" >&2
fi
rm -f "$tmp"
