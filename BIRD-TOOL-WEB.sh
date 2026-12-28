#!/bin/bash
# ═══════════════════════════════════════════════════════════════════════════
#  BIRD TOOL WEB — orquestrador
#
#  O MAIN concentra os laços "for target" das ferramentas. Cada etapa continua
#  em seu próprio script (harvest, craftjs, IA, dashboard, enumeração), que
#  pode ser chamado isoladamente para um alvo específico.
#
#  Uso: ./BIRD-TOOL-WEB.sh [opções]
#       ./BIRD-TOOL-WEB.sh --help
#       ./BIRD-TOOL-WEB.sh --version
# ═══════════════════════════════════════════════════════════════════════════
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

# Versão da ferramenta: 4 dígitos (A.B.C.D) em VERSION.
#   A = mudança significativa/complexa   B = nova etapa/feature
#   C = melhoria incremental             D = correção/ajuste básico
TOOL_VERSION=$(head -n 1 VERSION 2>/dev/null | tr -d '[:space:]')
if ! [[ "$TOOL_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    TOOL_VERSION="4.0.0.0"
fi
export TOOL_VERSION

# ─── padrões ───────────────────────────────────────────────────────────────
DNS_WORDLIST_DEFAULT="/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt"
DNS_WORDLIST="${BIRD_DNS_WORDLIST:-$DNS_WORDLIST_DEFAULT}"
AI_MODE="ask"                 # ask | yes | no
NO_PROMPT=0
SKIP_CHECKS=0
REMAKE_DASHBOARD=0
REDISCOVER_DNS=0
REDO_AI=0
REDO_SHODAN=0
OPEN_BROWSER=1
SHODAN_TOKEN_ARG=""
BIRD_ENRICH_ARGS=()
FORCE=0
NO_NUCLEI=0
NO_WEBCHECKS=0
CACHE_DIR="OUT-WEB-BIRD/.cache"

C_G=$'\033[0;32m'; C_B=$'\033[0;34m'; C_Y=$'\033[1;33m'; C_R=$'\033[0;31m'; C_N=$'\033[0m'
info() { echo "${C_B}[INFO]${C_N} $*"; }
ok()   { echo "${C_G}[OK]${C_N} $*"; }
warn() { echo "${C_Y}[WARN]${C_N} $*"; }
err()  { echo "${C_R}[ERRO]${C_N} $*" >&2; }

# ─── ajuda ─────────────────────────────────────────────────────────────────
usage() {
    cat <<EOF
BIRD TOOL WEB ${TOOL_VERSION} — orquestrador

Fluxo completo:
  ./BIRD-TOOL-WEB.sh

Opções:
  --with-ai                 já ativa a análise IA em segundo plano
  --no-ai                   não roda análise IA (e limpa a coleta temporária)
  --remake-dashboard        apenas regenera o dashboard HTML
  --rediscover-dns          refaz a descoberta/validação de subdomínios e sai
  --dns-wordlist CAMINHO    wordlist usada no brute-force DNS (gobuster)
  --redo-ai                 refaz a análise IA (em primeiro plano) e sai
  --redo-shodan             descarta o cache do Shodan e regenera o dashboard
  --shodan-token TOKEN      define o token do Shodan nesta execução
  --no-prompt               não faz perguntas (usa os padrões)
  --skip-checks             não verifica dependências nem oferece instalação
  --no-browser              não abre o dashboard no navegador
  --version                 mostra a versão da ferramenta (4 dígitos)
  --screenshot-limite N     máximo de screenshots no enriquecimento (0 desliga)
  --no-nuclei               não executa o Nuclei (mesmo se instalado)
  --no-webchecks            não executa as checagens CORS/redirect/OAuth
  --no-cache                ignora o cache incremental
  --force                   igual a --no-cache (refaz todas as etapas)
  -h, --help                esta ajuda

Variáveis: BIRD_AI_ENABLED, BIRD_SCOPE_DOMAIN, BIRD_HARVEST_BASE,
           BIRD_FUZZ_LIMIT, BIRD_DNS_WORDLIST, SHODAN_API_KEY
EOF
}

show_version() {
    echo "BIRD-TOOL-WEB ${TOOL_VERSION}"
    echo "  arquivo:  ./BIRD-TOOL-WEB.sh"
    echo "  formato:  A.B.C.D  (A = mudança significativa · B = nova etapa · C = melhoria · D = correção básica)"
}

# ─── argumentos ────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --with-ai)          AI_MODE="yes"; shift ;;
        --no-ai)            AI_MODE="no"; shift ;;
        --remake-dashboard) REMAKE_DASHBOARD=1; shift ;;
        --rediscover-dns)   REDISCOVER_DNS=1; shift ;;
        --dns-wordlist)     DNS_WORDLIST="${2:-}"; shift 2 ;;
        --redo-ai)          REDO_AI=1; shift ;;
        --redo-shodan)      REDO_SHODAN=1; shift ;;
        --shodan-token)     SHODAN_TOKEN_ARG="${2:-}"; shift 2 ;;
        --screenshot-limite) BIRD_ENRICH_ARGS+=(--shots "${2:-0}"); shift 2 ;;
        --no-nuclei)        NO_NUCLEI=1; shift ;;
        --no-webchecks)     NO_WEBCHECKS=1; shift ;;
        --no-cache|--force) FORCE=1; shift ;;
        --no-prompt|--yes|-y) NO_PROMPT=1; shift ;;
        --skip-checks)      SKIP_CHECKS=1; shift ;;
        --no-browser)       OPEN_BROWSER=0; shift ;;
        -h|--help)          usage; exit 0 ;;
        -V|--version)       show_version; exit 0 ;;
        *)                  warn "opção desconhecida: $1 (use --help)"; shift ;;
    esac
done

# ─── banner ────────────────────────────────────────────────────────────────
show_banner() {
    [[ -n "${BIRD_NO_BANNER:-}" ]] && return
    echo ""
    echo "╔════════════════════════════════════════════════════╗"
    echo "║                 BIRD TOOL WEB                       ║"
    echo "║            Pentest Automation Suite                ║"
    echo "╚════════════════════════════════════════════════════╝"
    echo "  BIRD-TOOL-WEB v${TOOL_VERSION}   ·   IA: ${AI_MODE}   ·   escopo: ${BIRD_SCOPE_DOMAIN:-?}"
    echo ""
}

# ─── perguntas ─────────────────────────────────────────────────────────────
# ask "pergunta" → 0 = sim
ask() {
    [[ "$NO_PROMPT" -eq 1 ]] && return 1
    local answer=""
    read -r -p "$1 [s/N]: " answer || true
    [[ "$answer" =~ ^[sS]$ ]]
}

# ─── dependências ──────────────────────────────────────────────────────────
# nome|comando de verificação|comando de instalação/atualização
TOOL_CHECKS=(
    "python3|python3 --version|sudo apt install -y python3 python3-pip"
    "jq|jq --version|sudo apt install -y jq"
    "curl|curl --version|sudo apt install -y curl"
    "wget|wget --version|sudo apt install -y wget"
    "host|host -V|sudo apt install -y dnsutils"
    "nmap|nmap --version|sudo apt install -y nmap"
    "assetfinder|assetfinder --help|go install github.com/tomnomnom/assetfinder@latest"
    "subfinder|subfinder -version|go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "sublist3r|sublist3r -h|pip install sublist3r"
    "urlfinder|urlfinder -h|go install -v github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest"
    "hakrawler|hakrawler -h|go install github.com/hakluke/hakrawler@latest"
    "waybackurls|waybackurls -h|go install github.com/tomnomnom/waybackurls@latest"
    "gau|gau --version|go install github.com/lc/gau/v2/cmd/gau@latest"
    "katana|katana -version|go install -v github.com/projectdiscovery/katana/cmd/katana@latest"
    "dnsenum|dnsenum --help|sudo apt install -y dnsenum"
    "dnsrecon|dnsrecon -h|sudo apt install -y dnsrecon"
    "fierce|fierce -h|sudo apt install -y fierce"
    "gobuster|gobuster version|go install github.com/OJ/gobuster/v3@latest"
)

check_tools() {
    [[ "$SKIP_CHECKS" -eq 1 ]] && return 0
    local missing=() entry name check install
    for entry in "${TOOL_CHECKS[@]}"; do
        IFS='|' read -r name check install <<< "$entry"
        command -v "$name" >/dev/null 2>&1 || missing+=("$entry")
    done
    [[ ${#missing[@]} -eq 0 ]] && { ok "Todas as ferramentas principais encontradas"; return 0; }

    warn "Ferramentas ausentes: ${#missing[@]}"
    for entry in "${missing[@]}"; do
        IFS='|' read -r name check install <<< "$entry"
        echo "  • $name  →  $install"
    done
    echo ""
    if [[ "$NO_PROMPT" -eq 0 ]]; then
        echo "Cole os comandos acima em outro terminal e aguarde."
        read -r -p "Pressione ENTER para verificar novamente (ou 'n' para continuar sem elas): " answer || true
        [[ "$answer" =~ ^[nN]$ ]] && return 0
        check_tools
    fi
}

# wordlists necessárias (o fuzzing de DNS usa a lista do seclists por padrão)
check_wordlists() {
    [[ "$SKIP_CHECKS" -eq 1 ]] && return 0
    while [[ -n "$DNS_WORDLIST" && ! -r "$DNS_WORDLIST" ]]; do
        warn "Wordlist de DNS não encontrada: $DNS_WORDLIST"
        echo "  Instalar: sudo apt install -y seclists"
        [[ "$NO_PROMPT" -eq 1 ]] && { warn "seguindo sem brute-force DNS (wordlist ausente)"; DNS_WORDLIST=""; break; }
        read -r -p "Caminho da wordlist (ENTER=tentar de novo, 'n'=seguir sem): " caminho || true
        if [[ "$caminho" =~ ^[nN]$ ]]; then DNS_WORDLIST=""; break; fi
        [[ -n "$caminho" ]] && DNS_WORDLIST="$caminho"
    done
    [[ -n "$DNS_WORDLIST" ]] && ok "Wordlist DNS: $DNS_WORDLIST"
    return 0
}

# token do Shodan (opcional)
check_shodan() {
    [[ -n "$SHODAN_TOKEN_ARG" ]] && export SHODAN_API_KEY="$SHODAN_TOKEN_ARG"
    if [[ -z "${SHODAN_API_KEY:-}" && -f "$HOME/.shodan-api" ]]; then
        SHODAN_API_KEY=$(head -n 1 "$HOME/.shodan-api" 2>/dev/null | tr -d '[:space:]')
        export SHODAN_API_KEY
    fi
    if [[ -n "${SHODAN_API_KEY:-}" ]]; then
        ok "Shodan API configurada"
        return 0
    fi
    [[ "$SKIP_CHECKS" -eq 1 || "$NO_PROMPT" -eq 1 ]] && { warn "Shodan sem token (InternetDB continua funcionando)"; return 0; }
    warn "Shodan sem token."
    echo "  Opções:"
    echo "    1) colar o token agora (fica só nesta execução)"
    echo "    2) gravar permanente: echo 'export SHODAN_API_KEY=\"SEU_TOKEN\"' >> ~/.bashrc"
    echo "    3) gravar em arquivo: echo 'SEU_TOKEN' > ~/.shodan-api && chmod 600 ~/.shodan-api"
    read -r -p "Colar token agora (ENTER para pular): " token || true
    if [[ -n "$token" ]]; then
        export SHODAN_API_KEY="$token"
        ok "Shodan configurada nesta execução"
    else
        warn "seguindo sem Shodan API (InternetDB gratuito continua ativo)"
    fi
}

check_ai() {
    if [[ "$AI_MODE" == "ask" ]]; then
        if [[ "$NO_PROMPT" -eq 1 ]]; then AI_MODE="no"; else
            if ask "Ativar análise IA em segundo plano após o relatório?"; then AI_MODE="yes"; else AI_MODE="no"; fi
        fi
    fi
    export BIRD_AI_ENABLED=0
    [[ "$AI_MODE" == "yes" ]] && export BIRD_AI_ENABLED=1
    if [[ "$AI_MODE" == "yes" ]] && ! command -v ollama >/dev/null 2>&1; then
        warn "Ollama não encontrado — instale com 'curl -fsSL https://ollama.ai/install.sh | sh'"
    fi
    info "Análise IA: $([[ "$BIRD_AI_ENABLED" == "1" ]] && echo ativada || echo desativada)"
}

# ─── escopo ────────────────────────────────────────────────────────────────
load_scope() {
    BIRD_SCOPE_DOMAIN=$(head -n 1 target.txt 2>/dev/null \
        | sed -E 's#^[A-Za-z][A-Za-z0-9+.-]*://##; s#/.*$##; s#:.*$##' \
        | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
    if [[ -z "$BIRD_SCOPE_DOMAIN" ]]; then
        err "Nenhum domínio válido em target.txt"
        exit 1
    fi
    export BIRD_SCOPE_DOMAIN
    mkdir -p "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN"
    echo "$BIRD_SCOPE_DOMAIN" > OUT-WEB-BIRD/.current-scope
    ok "Escopo: $BIRD_SCOPE_DOMAIN"
}

# ─── alvos (lidos do target.txt no momento de cada etapa) ──────────────────
load_targets() {
    TARGETS=()
    while IFS= read -r line; do
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" ]] && continue
        TARGETS+=("$line")
    done < target.txt
}

# ─── cache incremental ─────────────────────────────────────────────────────
cache_ok() {
    [[ "$FORCE" -eq 1 ]] && return 1
    [[ -f "$CACHE_DIR/$1.sha" && "$(cat "$CACHE_DIR/$1.sha" 2>/dev/null)" == "$2" ]]
}
cache_put() { mkdir -p "$CACHE_DIR"; echo "$2" > "$CACHE_DIR/$1.sha"; }

# ─── etapas ────────────────────────────────────────────────────────────────
stage() { echo ""; echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; echo "▶ $*"; echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; }

run_parallel() {
    local pids=()
    for script in "$@"; do
        ( "$script" "${TARGETS[@]}" ) &
        pids+=($!)
    done
    local pid
    for pid in "${pids[@]}"; do wait "$pid" || warn "etapa $pid retornou erro"; done
}

DISCOVERY=("./tool-assetfinder.sh" "./tool-sublist3r.sh" "./tool-subfinder.sh")
SECONDARY=("./tool-urlfinder.sh" "./tool-dnsrecon.sh" "./tool-dnsenum.sh" "./tool-fierce.sh" \
           "./tool-hakrawler.sh" "./tool-waybackurl.sh" "./tool-gau.sh")

stage_discovery() {
    load_scope
    stage "1/12 · Descoberta inicial (assetfinder, sublist3r, subfinder + URLs/DNS)"
    load_targets
    run_parallel "${DISCOVERY[@]}" "${SECONDARY[@]}"
}

stage_katana_first() {
    stage "2/12 · Katana (1ª passada)"
    load_targets
    ./tool-katana.sh "${TARGETS[@]}"
}

stage_parsing() {
    stage "3/12 · Consolidação de subdomínios"
    ./parsing-domains.sh
}

stage_subdomains() {
    stage "4/12 · Descoberta complementar (CT, dnsdumpster, brute-force e gobuster DNS)"
    local key
    key=$( { cat target-full.txt 2>/dev/null; echo "$DNS_WORDLIST"; } | sha1sum | cut -c1-16)
    if cache_ok subdomains "$key"; then
        info "cache: descoberta de subdomínios já processada (use --force para refazer)"
        return 0
    fi
    BIRD_DNS_WORDLIST="$DNS_WORDLIST" ./tool-bird-subdomains.sh
    cache_put subdomains "$key"
}

stage_validate() {
    stage "5/12 · Validação DNS dos subdomínios"
    ./domain-validator.sh
}

stage_secondary_round() {
    stage "6/12 · Segunda rodada nos subdomínios validados"
    load_targets
    run_parallel "${SECONDARY[@]}"
}

stage_katana_second() {
    stage "7/12 · Katana (2ª passada)"
    load_targets
    ./tool-katana.sh "${TARGETS[@]}"
}

stage_harvest() {
    stage "8/12 · Coleta (download + mirror + mini-fuzz em /tmp)"
    load_targets
    local key
    key=$( for t in "${TARGETS[@]}"; do cat "OUT-WEB-BIRD/$t/$t-FULL-URLs" 2>/dev/null; done | sha1sum | cut -c1-16)
    if cache_ok harvest "$key"; then
        info "cache: coleta já processada (use --force para refazer)"
        return 0
    fi
    ./tool-bird-harvest.sh "${TARGETS[@]}"
    cache_put harvest "$key"
}

stage_craftjs() {
    stage "9/12 · Bird-CraftJS (análise estática rota-first)"
    load_targets
    BIRD_SCOPE_DOMAIN="$BIRD_SCOPE_DOMAIN" ./tool-bird-craftjs.sh "${TARGETS[@]}"
}

stage_final() {
    stage "10/12 · Final Findings (HTTP/TLS/headers/métodos)"
    load_targets
    BIRD_SCOPE_DOMAIN="$BIRD_SCOPE_DOMAIN" ./tool-bird-final-findings.sh "${TARGETS[@]}"
}

stage_nuclei() {
    [[ "$NO_NUCLEI" -eq 1 ]] && { info "Nuclei desativado por --no-nuclei"; return 0; }
    stage "10b · Nuclei (templates sobre as URLs coletadas)"
    if command -v nuclei >/dev/null 2>&1; then
        python3 bird-nuclei.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
            --severity "${BIRD_NUCLEI_SEVERITY:-critical,high,medium}" || warn "Nuclei falhou (segue sem ele)"
    else
        warn "nuclei não encontrado — etapa ignorada (go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)"
    fi
}

stage_webchecks() {
    [[ "$NO_WEBCHECKS" -eq 1 ]] && { info "WebChecks desativado por --no-webchecks"; return 0; }
    stage "10c · WebChecks (CORS, open redirect e OAuth)"
    python3 bird-webchecks.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
        || warn "WebChecks falhou (segue sem ele)"
}

stage_score() {
    stage "10d · Score de exposição por subdomínio"
    python3 bird-score.py --out-dir OUT-WEB-BIRD --dashboard-dir dashboard \
        --scope-domain "$BIRD_SCOPE_DOMAIN" || warn "score falhou"
}

stage_snapshot() {
    stage "10e · Retrato da execução e diff"
    python3 bird-snapshot.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
        || warn "snapshot falhou"
}

stage_export() {
    stage "10f · Exportação (SARIF e ZAP)"
    python3 bird-export.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
        || warn "exportação falhou"
}

stage_enrich() {
    stage "11/12 · Enriquecimento (status HTTP, tamanho, favicon e screenshot)"
    if [[ -f bird-enrich.py ]]; then
        python3 bird-enrich.py --out-dir OUT-WEB-BIRD --dashboard-dir dashboard \
            --scope-domain "$BIRD_SCOPE_DOMAIN" "${BIRD_ENRICH_ARGS[@]}" || warn "enriquecimento falhou (segue sem ele)"
    else
        warn "bird-enrich.py ausente; seguindo sem enriquecimento"
    fi
}

stage_dashboard() {
    stage "12/12 · Relatório HTML"
    BIRD_AI_ENABLED="$BIRD_AI_ENABLED" ./tool-web-dashboard.sh
}

stage_ai_background() {
    if [[ "$BIRD_AI_ENABLED" == "1" ]]; then
        info "Iniciando análise IA em segundo plano..."
        nohup ./tool-web-ai-analysis.sh > "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-bird-ai.log" 2>&1 &
        info "PID da análise IA: $!"
        info "A coleta temporária (${BIRD_HARVEST_BASE:-/tmp/bird-tool-web}) será apagada ao final da IA."
    else
        ./tool-bird-harvest.sh --purge
    fi
}

# ─── execução ──────────────────────────────────────────────────────────────
show_banner
check_tools
check_wordlists
check_shodan
check_ai
load_scope

if [[ "$REMAKE_DASHBOARD" -eq 1 ]]; then
    stage_dashboard
    [[ "$OPEN_BROWSER" -eq 1 ]] && xdg-open "dashboard/index.html" 2>/dev/null &
    exit 0
fi

if [[ "$REDISCOVER_DNS" -eq 1 ]]; then
    stage_parsing
    stage_subdomains
    stage_validate
    ok "Subdomínios revalidados em target.txt: $(wc -l < target.txt | tr -d ' ')"
    exit 0
fi

if [[ "$REDO_AI" -eq 1 ]]; then
    ./tool-web-ai-analysis.sh
    exit 0
fi

if [[ "$REDO_SHODAN" -eq 1 ]]; then
    rm -rf "${BIRD_SHODAN_CACHE:-$HOME/.cache/bird-shodan}" 2>/dev/null
    stage_dashboard
    exit 0
fi

stage_discovery
stage_katana_first
stage_parsing
stage_subdomains
stage_validate
stage_secondary_round
stage_katana_second
stage_harvest
stage_craftjs
stage_final
stage_nuclei
stage_webchecks
stage_score
stage_snapshot
stage_export
stage_enrich
stage_dashboard
stage_ai_background

echo ""
echo "══════════════════════════════════════════════════════"
echo "            BIRD TOOL WEB — FINALIZADO"
echo "══════════════════════════════════════════════════════"
echo "  Data/Hora: $(date '+%d/%m/%Y %H:%M:%S')"
echo "  Resultados: OUT-WEB-BIRD/"
echo "  Relatório:  dashboard/"
[[ "$BIRD_AI_ENABLED" == "1" ]] && echo "  IA: em segundo plano — atualize a página ao terminar"
[[ "$OPEN_BROWSER" -eq 1 ]] && xdg-open "dashboard/index.html" 2>/dev/null &
exit 0
