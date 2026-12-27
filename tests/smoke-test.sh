#!/usr/bin/env bash
# Teste de fumaça do Bird-CraftJS + análise IA (modo determinístico).
# Não toca em OUT-WEB-BIRD/ nem em dashboard/: tudo roda em um diretório temporário.
#
#   bash tests/smoke-test.sh
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
FIXTURES="$SCRIPT_DIR/fixtures/site"
PORT="${SMOKE_PORT:-8799}"
SCOPE="127.0.0.1"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""
FAILURES=0

cleanup() {
    [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null
    [[ -n "${STUB_PID:-}" ]] && kill "$STUB_PID" 2>/dev/null
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() { echo "  [FALHA] $*"; FAILURES=$((FAILURES + 1)); }
ok()   { echo "  [ok] $*"; }

echo "== Bird-CraftJS / análise IA: teste de fumaça =="
[[ -d "$FIXTURES" ]] || { echo "fixtures ausentes: $FIXTURES"; exit 1; }

python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$FIXTURES" >"$TMP_DIR/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
    curl -fsS -o /dev/null "http://127.0.0.1:$PORT/index.html" 2>/dev/null && break
    sleep 0.2
done
curl -fsS -o /dev/null "http://127.0.0.1:$PORT/index.html" 2>/dev/null || { echo "servidor de fixtures não subiu"; exit 1; }

echo
echo "-- 1) Bird-CraftJS: análise estática (lista de alvos do escopo local)"
cat > "$TMP_DIR/targets.txt" <<TARGETS
http://127.0.0.1:$PORT/index.html
http://127.0.0.1:$PORT/assets/app.js
http://127.0.0.1:$PORT/assets/minified-chunk.js
http://127.0.0.1:$PORT/assets/chunk-1.mjs
http://127.0.0.1:$PORT/assets/style.css
http://127.0.0.1:$PORT/assets/bundle.map
http://127.0.0.1:$PORT/data.json
http://127.0.0.1:$PORT/sitemap.xml
http://127.0.0.1:$PORT/robots.txt
http://127.0.0.1:$PORT/assets/logo.png
TARGETS
python3 "$ROOT_DIR/tool-bird-craftjs-v2.py" \
    -f "$TMP_DIR/targets.txt" \
    --scope-domain "$SCOPE" --include-subdomains --max-assets 40 \
    --delay 0 --scan-timeout 60 \
    -o "$TMP_DIR/craft.txt" --json-output "$TMP_DIR/craft.json" \
    --routes-output "$TMP_DIR/craft-routes.txt" --routes-fuzz-output "$TMP_DIR/craft-fuzz.txt" \
    >"$TMP_DIR/craft.log" 2>&1
[[ $? -eq 0 ]] && ok "execução concluída" || fail "a ferramenta retornou erro"

python3 - "$TMP_DIR/craft.json" "$TMP_DIR/craft-routes.txt" "$TMP_DIR/craft-fuzz.txt" <<'PY'
import json, sys
path = sys.argv[1]
routes_file = sys.argv[2]
fuzz_file = sys.argv[3]
data = json.load(open(path, encoding="utf-8"))
failures = []

def check(condition, message):
    print(("  [ok] " if condition else "  [FALHA] ") + message)
    if not condition:
        failures.append(message)

endpoints = data.get("endpoints") or []
links = data.get("links") or []
urls = [row["url"] for row in endpoints]

check(bool(endpoints), f"{len(endpoints)} endpoint(s) reconstruído(s)")
check(not any("{" in url or "}" in url for url in urls), "nenhuma rota com chave pendente '{' ou '}'")
check(any(not row.get("host") for row in endpoints), "rotas relativas exportadas sem host inventado")
check(any(row.get("host_source") == "declared-base-relative" for row in endpoints if not row.get("host")),
      "baseURL relativa declarada aplicada à rota")
check(any(row.get("kind") == "html-form" for row in endpoints), "formulário HTML convertido em endpoint")
check(any(row.get("kind") == "openapi-path" for row in endpoints), "OpenAPI expandido em endpoints")
check(any("-bird-craftjs" not in value and value for value in urls), "inventário de endpoints preenchido")
check(bool(links), f"{len(links)} rota(s)/link(s) obtidos por scraping estático")
check(any(host["host"] == "api.example.com" for host in data.get("external_hosts") or []),
      "host externo da API inventariado sem ser requisitado")
check(not any("www.sitemaps.org" in (host.get("host") or "") for host in data.get("external_hosts") or []),
      "namespaces XML descartados")
check(all("curl" in row for row in endpoints), "curl de teste presente em todos os endpoints")
check(any("https://HOST" in row["curl"] for row in endpoints if not row.get("host")),
      "curl de rota relativa usa o marcador HOST")
stats = data.get("stats", {})
check(stats.get("json_documents", 0) >= 1 and stats.get("css_documents", 0) >= 1
      and stats.get("xml_documents", 0) >= 1 and stats.get("text_documents", 0) >= 1,
      "JSON, XML, CSS e texto analisados além de JS/HTML")
check(stats.get("input_skipped", 0) >= 1, "imagem ignorada pelo filtro de mídia")
check(stats.get("noise_suppressed", 0) >= 1, "indicadores de baixo sinal suprimidos")

# resíduos de código minificado / seletores / assets não podem aparecer como rota
all_urls = urls + [row["route"] for row in endpoints] + [row["value"] for row in links]
check(not any(":nth-" in url or "http:/" in url.replace("http://", "") for url in all_urls),
      "seletor CSS e URL colada descartados")
check(not any(url.rstrip("/").split("/")[-1].startswith(":") and url.rstrip("/").count("/") == 1 for url in all_urls),
      "rota composta apenas por :param descartada")
check(not any(url.split("?")[0].lower().endswith((".js", ".mjs", ".css")) for url in all_urls if not url.startswith("http")),
      "assets JS/CSS não entram como rota")
check(not any("/:createMutableStore" in url or url.endswith("/:n") for url in all_urls),
      "identificadores minificados não viram rota")
check(not any("?plano=:" in url or ":mensal" in url for url in all_urls),
      "placeholder de query não vira parâmetro")

import os
check(os.path.isfile(routes_file), "lista de rotas gerada")
check(os.path.isfile(fuzz_file), "lista FUZZ gerada")
routes = [line.strip() for line in open(routes_file, encoding="utf-8") if line.strip()] if os.path.isfile(routes_file) else []
fuzz = [line.strip() for line in open(fuzz_file, encoding="utf-8") if line.strip()] if os.path.isfile(fuzz_file) else []
check(any(route == "/api/v1/reports/:id/export" for route in routes), "rota válida presente na lista")
check(all(route.startswith("/") and "://" not in route for route in routes), "lista de rotas sem esquema/host")
check(any("FUZZ" in line for line in fuzz), "variante FUZZ gerada")
check(any("?range=7d" in route or "?format=csv" in route for route in routes),
      "query preservada na lista")
check(not any(route.rstrip("/").count("/") == 2 and route.rstrip("/").rsplit("/", 1)[-1] in {"v1", "v2", "v3", "api"} for route in routes),
      "base solta (/api/v1) fora da lista")
sys.exit(1 if failures else 0)
PY
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))

echo
echo "-- 1b) Bird-CraftJS: baseURL com host declarado (escopo example.com)"
python3 "$ROOT_DIR/tool-bird-craftjs-v2.py" \
    "$FIXTURES/assets/app.js" --base-url "https://app.example.com/" \
    --scope-domain example.com --include-subdomains \
    -o "$TMP_DIR/craft-b.txt" --json-output "$TMP_DIR/craft-b.json" >"$TMP_DIR/craft-b.log" 2>&1
[[ $? -eq 0 ]] && ok "execução concluída" || fail "a ferramenta retornou erro"

python3 - "$TMP_DIR/craft-b.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
failures = []
def check(condition, message):
    print(("  [ok] " if condition else "  [FALHA] ") + message)
    if not condition:
        failures.append(message)

endpoints = data.get("endpoints") or []
hosted = [row for row in endpoints if row.get("host")]
check(any(row.get("host_source") == "declared-base" for row in hosted), "baseURL absoluta usada como host do endpoint")
check(all(row["host"].endswith("example.com") for row in hosted), "host atribuído pertence ao escopo autorizado")
check(any(row.get("host_source") == "source-document" for row in endpoints) is False,
      "origem do arquivo não foi usada para inventar host")
check(any(host["host"] == "api.partner.example.net" for host in data.get("external_hosts") or []),
      "host de terceiro apenas inventariado (não requisitado)")
sys.exit(1 if failures else 0)
PY
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))

echo
echo "-- 1c) Bird-Harvest: download + mirror + mini-fuzz (pasta temporária)"
HARVEST="$TMP_DIR/harvest"
python3 "$ROOT_DIR/bird-harvest.py" \
    -f "$TMP_DIR/targets.txt" --scope-domain "$SCOPE" \
    --harvest-dir "$HARVEST" --json-output "$TMP_DIR/harvest-index.json" \
    --list-output "$HARVEST/LIST" --urls-output "$HARVEST/URLS" \
    --fuzz-limit 500 --threads 8 --delay 0 --timeout 4 --no-mirror \
    >"$TMP_DIR/harvest.log" 2>&1
[[ $? -eq 0 ]] && ok "execução concluída" || fail "bird-harvest.py retornou erro"
[[ -s "$HARVEST/harvest.json" ]] && ok "índice gerado" || fail "índice ausente"

python3 - "$HARVEST/harvest.json" "$HARVEST/LIST" <<'PYH'
import json, os, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
lista = sys.argv[2]
failures = []
def check(cond, msg):
    print(("  [ok] " if cond else "  [FALHA] ") + msg)
    if not cond: failures.append(msg)

stats = data.get("stats", {})
fuzz = data.get("fuzz") or []
check(stats.get("fuzz_paths", 0) >= 2000, f"wordlist com {stats.get('fuzz_paths')} caminhos")
check(len(fuzz) > 0, f"{len(fuzz)} caminho(s) descoberto(s) no mini-fuzz")
check(any(f["path"] == "/swagger.json" for f in fuzz), "swagger.json encontrado pelo fuzz")
check(any("admin" in f["path"] for f in fuzz), "painel /admin encontrado pelo fuzz")
check(len(data.get("files") or []) > 0, f"{len(data.get('files') or [])} arquivo(s) baixado(s)")
check(all(f["url"].startswith("http") for f in (data.get("files") or [])), "cada arquivo tem URL de origem")
check(os.path.isfile(lista) and len(open(lista).read().split()) > 0, "lista de arquivos locais gerada")
check(bool(data.get("origins")), "origens registradas")
sys.exit(1 if failures else 0)
PYH
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))

echo
echo "-- 1d) Bird-CraftJS e IA sobre o material coletado"
python3 "$ROOT_DIR/tool-bird-craftjs-v2.py" -f "$HARVEST/LIST" \
    --harvest-index "$HARVEST/harvest.json" --scope-domain "$SCOPE" --include-subdomains \
    --base-url "http://127.0.0.1:$PORT/" --max-assets 60 --delay 0 --scan-timeout 60 \
    -o "$TMP_DIR/craft3.txt" --json-output "$TMP_DIR/craft3.json" \
    --routes-output "$TMP_DIR/routes3.txt" >"$TMP_DIR/craft3.log" 2>&1
[[ $? -eq 0 ]] && ok "craft executado sobre o harvest" || fail "craft falhou no harvest"

python3 - "$TMP_DIR/craft3.json" <<'PYC'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
failures = []
def check(cond, msg):
    print(("  [ok] " if cond else "  [FALHA] ") + msg)
    if not cond: failures.append(msg)
endpoints = data.get("endpoints") or []
sources = [s for e in endpoints for s in (e.get("sources") or [])]
check(bool(endpoints), f"{len(endpoints)} endpoint(s) a partir do harvest")
check(all(s.startswith("http") for s in sources), "fontes são URLs de origem, não caminhos locais")
check(any(e.get("status") for e in endpoints if e.get("host")), "status HTTP preenchido pelo harvest")
check(not any("|" in (e.get("url") or "") for e in endpoints), "nenhuma URL com separador interno")
sys.exit(1 if failures else 0)
PYC
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))

mkdir -p "$TMP_DIR/out2/$SCOPE"
python3 "$ROOT_DIR/bird-ai-analysis.py" --out-dir "$TMP_DIR/out2" --dashboard-dir "$TMP_DIR/dash2" \
    --scope-domain "$SCOPE" --input-dir "$HARVEST" --harvest-index "$HARVEST/harvest.json" \
    --purge-harvest \
    --no-llm --page-limit 0 --fuzz-limit 0 --active-web-limit 0 --bucket-limit 0 \
    --rdap-limit 0 --sitemap-limit 0 --http-timeout 2 >"$TMP_DIR/ai2.log" 2>&1
[[ $? -eq 0 ]] && ok "IA executada sobre o harvest" || fail "IA falhou no harvest"

python3 - "$TMP_DIR/out2/$SCOPE/$SCOPE-bird-ai-findings.json" <<'PYA'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
failures = []
def check(cond, msg):
    print(("  [ok] " if cond else "  [FALHA] ") + msg)
    if not cond: failures.append(msg)
endpoints = data.get("api_endpoints") or []
sources = [s for e in endpoints for s in (e.get("sources") or [])]
check(bool(endpoints), f"{len(endpoints)} endpoint(s) extraídos pela IA")
check(all(s.startswith("http") for s in sources), "IA usa URL de origem como fonte")
check(not any("|" in (e.get("url") or "") for e in endpoints), "IA sem separador interno na URL")
check(not any(e.get("url", "").endswith("/:n") for e in endpoints), "IA não gera rota só com :param")
sys.exit(1 if failures else 0)
PYA
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))
[[ ! -d "$HARVEST" ]] && ok "pasta temporária apagada após a IA" || fail "coleta temporária permaneceu no disco"
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))

echo
echo "-- 2) Análise IA determinística (--no-llm)"
OUT="$TMP_DIR/OUT-WEB-BIRD"
mkdir -p "$OUT/$SCOPE"
cp "$FIXTURES/index.html"            "$OUT/$SCOPE/$SCOPE-katana-page.html"
cp "$FIXTURES/assets/app.js"         "$OUT/$SCOPE/$SCOPE-app.js"
cp "$FIXTURES/assets/style.css"      "$OUT/$SCOPE/$SCOPE-style.css"
cp "$FIXTURES/data.json"             "$OUT/$SCOPE/$SCOPE-data.json"
cp "$FIXTURES/robots.txt"            "$OUT/$SCOPE/robots.txt"
cp "$FIXTURES/sitemap.xml"           "$OUT/$SCOPE/sitemap.xml"
cp "$TMP_DIR/craft.json"             "$OUT/$SCOPE/$SCOPE-bird-craftjs.json"
cp "$TMP_DIR/craft.txt"              "$OUT/$SCOPE/$SCOPE-bird-craftjs"
cp "$TMP_DIR/craft-routes.txt"       "$OUT/$SCOPE/$SCOPE-ROUTES"
printf '{"findings":[{"description":"Total price discount voucher"}]}\n' > "$OUT/$SCOPE/$SCOPE-bird-final-findings.json"
printf '%s\n' "http://127.0.0.1:$PORT/index.html" > "$OUT/$SCOPE/$SCOPE-FULL-URLs"

python3 "$ROOT_DIR/bird-ai-analysis.py" \
    --out-dir "$OUT" --dashboard-dir "$TMP_DIR/dashboard" \
    --scope-domain "$SCOPE" --no-llm \
    --page-limit 5 --fuzz-limit 0 --active-web-limit 0 --bucket-limit 0 \
    --rdap-limit 0 --sitemap-limit 3 --http-timeout 3 >"$TMP_DIR/ai.log" 2>&1
[[ $? -eq 0 ]] && ok "execução concluída" || fail "a análise IA retornou erro"

python3 - "$OUT/$SCOPE/$SCOPE-bird-ai-findings.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
failures = []

def check(condition, message):
    print(("  [ok] " if condition else "  [FALHA] ") + message)
    if not condition:
        failures.append(message)

coverage = data.get("coverage") or {}
endpoints = data.get("api_endpoints") or []
check(data.get("status") == "ready", "payload publicado como ready")
check(coverage.get("analysis_complete") is True, "todos os arquivos textuais processados")
check(coverage.get("llm_enabled") is False, "LLM desativada em modo determinístico")
check(len(endpoints) > 0, f"{len(endpoints)} endpoint(s) de API no inventário")
check(any(row.get("host") for row in endpoints), "endpoints com host evidenciado no código")
check(any(not row.get("host") for row in endpoints), "endpoints relativos mantidos sem host")
check(all("/" in row.get("route", "") for row in endpoints), "campo route sempre presente")
check(coverage.get("links_discovered", 0) > 0, "rotas/links estáticos no payload")
check(coverage.get("external_hosts_discovered", 0) > 0, "hosts externos inventariados")
check(any(row["url"] == "/api/v1/leads" for row in endpoints), "rota relativa exportada como /api/v1/leads")
check(all(not row.get("host") or int(row.get("status") or 0) < 400 for row in endpoints),
      "URL completa listada só quando responde (fora 404/erro)")
check(all(row.get("sources") for row in endpoints), "todo endpoint diz onde foi encontrado (URL de origem)")
check(not any("/actuator/" in row["url"] or row["url"].rstrip("/").endswith(("/.env", "/metrics")) for row in endpoints),
      "caminho de infraestrutura fora do inventário de endpoints")
check(not any(row["url"].startswith("https://HOST") for row in endpoints), "nenhum host fabricado no JSON")

deep = (data.get("deep_analysis") or {})
summary = deep.get("summary") or {}
files = deep.get("files") or []
check(summary.get("files", 0) > 0, f"segunda leitura cobriu {summary.get('files', 0)} arquivo(s)")
kinds = set((summary.get("by_kind") or {}).keys())
check({"html", "json", "xml", "css"} <= kinds, f"tipos analisados: {', '.join(sorted(kinds))}")
check(any(item.get("sinks") for item in files), "sinks de cliente classificados por arquivo")
check(any(item.get("technology") for item in files), "tecnologias identificadas por arquivo")
check(all("risk_band" in item for item in files), "faixa de risco presente em todos os arquivos")
DERIVED = ("-bird-craftjs", "-bird-craftjs.json", "-bird-final-findings.json", "-ROUTES", "-ROUTES-FUZZ")
check(not any(item["path"].endswith(DERIVED) for item in files),
      "relatórios da própria suíte fora da segunda leitura")
check(coverage.get("files_processed", 0) == coverage.get("text_files_total", -1),
      "contagem de cobertura ignora os relatórios derivados")
check(sorted(summary.get("by_theme") or {}) != [], "temas atribuídos aos arquivos")
check(bool((summary.get("by_host") or {})), "leitura profunda agrupada por subdomínio")
check((data.get("coverage") or {}).get("deep_files_scanned", 0) > 0, "cobertura da leitura profunda registrada")
sys.exit(1 if failures else 0)
PY
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))

echo
echo "-- 3) parsing-domains.sh: merge de Certificate Transparency"
STUB_PORT=$((PORT + 1))
python3 - "$STUB_PORT" <<'PY' &
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

CT = {
    "example.com": [
        "example.com", "www.example.com", "api.example.com", "mail.example.com",
        "www.example.com", "dev.example.com", "*.wild.example.com",
        "outro-dominio.com", "invalid apex: not an apex (eTLD+1 is example.com)",
    ],
}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        apex = (parse_qs(urlparse(self.path).query).get("apex") or [""])[0]
        if apex not in CT:
            body = "invalid apex: not an apex (eTLD+1 is example.com)" if apex.count(".") > 1 else ""
        else:
            body = "\n".join(CT[apex])
        payload = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *_args):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY
STUB_PID=$!
sleep 0.7

CT_DIR="$TMP_DIR/ct"
mkdir -p "$CT_DIR/OUT-WEB-BIRD/example.com"
printf 'www.example.com\napi.example.com\napi.example.com\n' > "$CT_DIR/OUT-WEB-BIRD/example.com/example.com-subfinder"
echo "sub.example.com" > "$CT_DIR/target.txt"
(
    cd "$CT_DIR" || exit 1
    BIRD_CRT_URL="http://127.0.0.1:$STUB_PORT/search" bash "$ROOT_DIR/parsing-domains.sh"
) > "$TMP_DIR/ct.log" 2>&1
CT_STATUS=$?
kill "$STUB_PID" 2>/dev/null
[[ $CT_STATUS -eq 0 ]] && ok "execução concluída" || fail "parsing-domains.sh retornou erro"
cat "$TMP_DIR/ct.log" | sed 's/^/    /'

if [[ -f "$CT_DIR/target-full.txt" ]]; then
    LIST="$CT_DIR/target-full.txt"
    grep -qx "api.example.com" "$LIST" && ok "subdomínio da ferramenta presente" || fail "subdomínio local ausente"
    grep -qx "dev.example.com" "$LIST" && ok "subdomínio do crt.name incorporado" || fail "subdomínio CT ausente"
    grep -qx "outro-dominio.com" "$LIST" && fail "domínio fora do escopo entrou na lista" || ok "domínio fora do escopo descartado"
    grep -q '^\*' "$LIST" && fail "wildcard aceito na lista" || ok "wildcard descartado"
    grep -q "invalid apex" "$LIST" && fail "mensagem de erro virou hostname" || ok "mensagem de erro descartada"
    [[ $(sort "$LIST" | uniq -d | wc -l | tr -d ' ') -eq 0 ]] && ok "sem duplicidade" || fail "lista com duplicatas"
    # sub.example.com não é eTLD+1: a consulta deve cair para example.com
    grep -q "apex example.com" "$TMP_DIR/ct.log" && ok "fallback para o eTLD+1 aplicado" || fail "fallback de apex não aplicado"
else
    fail "target-full.txt não foi gerado"
fi


# ---------------------------------------------------------------------------
# Descrição de subdomínios (offline: sem DNS/HTTP externos)
# ---------------------------------------------------------------------------
echo
echo "-- 4) bird-subdomains.py: lista de rótulos e merge"
python3 - "$ROOT_DIR/bird-subdomains.py" <<'PYSUB'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("subs", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
labels = mod.build_labels(1000)
failures = []
def check(cond, msg):
    print(("  [ok] " if cond else "  [FALHA] ") + msg)
    if not cond: failures.append(msg)
check(len(labels) <= 1000, f"lista de rótulos limitada a 1000 ({len(labels)})")
for label in ("staging", "hml", "dev", "prd", "prod", "homolog", "qa", "uat"):
    check(label in labels, f"rótulo {label} presente")
check(any("-" in label for label in labels), "combinações com ambiente (api-dev, dev-api)")
sys.exit(1 if failures else 0)
PYSUB
[[ $? -eq 0 ]] || FAILURES=$((FAILURES + 1))

echo
if [[ $FAILURES -eq 0 ]]; then
    echo "== RESULTADO: OK =="
    exit 0
fi
echo "== RESULTADO: $FAILURES verificação(ões) falharam =="
exit 1
