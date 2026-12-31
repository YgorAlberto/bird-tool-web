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
#       ./BIRD-TOOL-WEB.sh --list-stages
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
OPEN_BROWSER=1
SHODAN_TOKEN_ARG=""
BIRD_ENRICH_ARGS=()
FORCE=0
NO_NUCLEI=0
NO_WEBCHECKS=0
CACHE_DIR="OUT-WEB-BIRD/.cache"

# ─── seleção de etapas / retomada ──────────────────────────────────────────
SCOPE_ARG=""
ONLY_SPEC=""
SKIP_SPEC=""
KEEP_WORKING=0
LIST_STAGES=0
MODE="normal"                 # normal | dashboard | rediscover | ai | shodan
LEGACY_FLAG_NAME=""
STATE_DIR=""
RESUME_ENABLED=0
RESUME_ACTIVE=0
FULL_FLOW=0
STRICT_MODE=0
ONLY_LIST=()
SKIP_LIST=()
SELECTED_STAGES=()
EXECUTED_STAGES=()
INCOMPLETE_STAGES=()
STAGE_DEP_MSG=""
STAGE_CACHE_HIT=0
VERIFY_FRESH_SINCE=""
PARSED_STAGE_LIST=()
PARSE_ERROR_MSG=""

C_G=$'\033[0;32m'; C_B=$'\033[0;34m'; C_Y=$'\033[1;33m'; C_R=$'\033[0;31m'; C_N=$'\033[0m'
info() { echo "${C_B}[INFO]${C_N} $*"; }
ok()   { echo "${C_G}[OK]${C_N} $*"; }
warn() { echo "${C_Y}[WARN]${C_N} $*"; }
err()  { echo "${C_R}[ERRO]${C_N} $*" >&2; }

# ─── catálogo de etapas ────────────────────────────────────────────────────
# Ordem canônica = ordem do fluxo completo.
STAGE_IDS=(discovery katana parsing subdomains validate secondary katana2 harvest craftjs final nuclei webchecks score snapshot export enrich dashboard ai)

declare -A STAGE_DESC=()
declare -A STAGE_DEPS=()
declare -A STAGE_ART=()

STAGE_DESC[discovery]="Descoberta de subdomínios e URLs (assetfinder, sublist3r, subfinder, urlfinder, dnsrecon, dnsenum, fierce, hakrawler, waybackurls, gau)"
STAGE_DEPS[discovery]="target.txt/escopo"
STAGE_ART[discovery]="OUT-WEB-BIRD/<alvo>/<alvo>-assetfinder, -subfinder, -sublist3r, -URL-*, -dnsrecon, -dnsenum, -fierce"

STAGE_DESC[katana]="Katana (1ª passada) nas URLs descobertas"
STAGE_DEPS[katana]="discovery (arquivos -URL-*)"
STAGE_ART[katana]="<alvo>-katana.json"

STAGE_DESC[parsing]="Consolida os subdomínios das saídas e do Certificate Transparency em target-full.txt"
STAGE_DEPS[parsing]="saídas do discovery (opcional; também consulta crt.name)"
STAGE_ART[parsing]="target-full.txt"

STAGE_DESC[subdomains]="Descoberta complementar: CT, dnsdumpster, brute-force de rótulos e gobuster DNS"
STAGE_DEPS[subdomains]="target-full.txt/saídas; wordlist DNS (gobuster opcional)"
STAGE_ART[subdomains]="OUT-WEB-BIRD/<escopo>/<escopo>-SUBDOMAINS e <escopo>-subdomains.json; atualiza target-full.txt"

STAGE_DESC[validate]="Valida DNS (A/AAAA) e grava em target.txt os subdomínios que respondem"
STAGE_DEPS[validate]="target-full.txt (parsing/subdomains)"
STAGE_ART[validate]="target.txt"

STAGE_DESC[secondary]="Segunda rodada de URL/DNS nos subdomínios validados (urlfinder, dnsrecon, dnsenum, fierce, hakrawler, waybackurls, gau)"
STAGE_DEPS[secondary]="target.txt validado (validate)"
STAGE_ART[secondary]="<subdomínio>-URL-*, -dnsrecon, -dnsenum, -fierce"

STAGE_DESC[katana2]="Katana (2ª passada) nos subdomínios validados"
STAGE_DEPS[katana2]="validate + secondary (URLs por subdomínio)"
STAGE_ART[katana2]="<subdomínio>-katana.json"

STAGE_DESC[harvest]="Baixa respostas, faz mirror com wget e mini-fuzz em diretório temporário"
STAGE_DEPS[harvest]="URLs (FULL-URLs/-URL-*/katana) ou target-full.txt"
STAGE_ART[harvest]="<alvo>-harvest.json (índice compacto), <alvo>-HARVEST-LIST, <alvo>-HARVEST-URLS, <alvo>-FULL-URLs"

STAGE_DESC[craftjs]="Bird-CraftJS: análise estática rota-first (rotas, links, achados e rotas para fuzz)"
STAGE_DEPS[craftjs]="HARVEST-LIST ou URLs descobertas (-URL-*/katana) por alvo"
STAGE_ART[craftjs]="<alvo>-bird-craftjs, <alvo>-bird-craftjs.json, <alvo>-ROUTES, <alvo>-ROUTES-FUZZ, <alvo>-FUZZ-HITS"

STAGE_DESC[final]="Bird Final Findings: HTTP, TLS, headers, cookies, CORS, métodos e exposição"
STAGE_DEPS[final]="URLs por alvo (-URL-*/katana/FULL-URLs)"
STAGE_ART[final]="<alvo>-bird-final-findings.json"

STAGE_DESC[nuclei]="Nuclei sobre as URLs do inventário (se instalado)"
STAGE_DEPS[nuclei]="inventário do craftjs ou URLs (FULL-URLs/HARVEST-URLS)"
STAGE_ART[nuclei]="OUT-WEB-BIRD/<escopo>/<escopo>-nuclei.json"

STAGE_DESC[webchecks]="Checagens ativas de CORS, open redirect e OAuth/OIDC"
STAGE_DEPS[webchecks]="endpoints do craftjs (<alvo>-bird-craftjs.json)"
STAGE_ART[webchecks]="OUT-WEB-BIRD/<escopo>/<escopo>-webchecks.json"

STAGE_DESC[score]="Score de exposição (0–100) por subdomínio"
STAGE_DEPS[score]="final/webchecks/nuclei/craftjs/IA (o que existir)"
STAGE_ART[score]="OUT-WEB-BIRD/<escopo>/<escopo>-scores.json e dashboard/assets/scores.js"

STAGE_DESC[snapshot]="Retrato da execução e diff com a anterior"
STAGE_DEPS[snapshot]="dados da execução no escopo"
STAGE_ART[snapshot]="OUT-WEB-BIRD/<escopo>/<escopo>-history.json e snapshots/"

STAGE_DESC[export]="Exporta achados para SARIF 2.1.0 e JSON compatível com ZAP"
STAGE_DEPS[export]="final/webchecks/nuclei/IA"
STAGE_ART[export]="OUT-WEB-BIRD/<escopo>/exports/<escopo>.sarif e <escopo>-zap.json"

STAGE_DESC[enrich]="Status HTTP, tamanho, tipo, favicon e screenshot das URLs do relatório"
STAGE_DEPS[enrich]="endpoints do craftjs ou api_endpoints da IA"
STAGE_ART[enrich]="OUT-WEB-BIRD/<escopo>/<escopo>-enrich.json e dashboard/assets/enrich.js"

STAGE_DESC[dashboard]="Gera o HTML com TUDO que existe em OUT-WEB-BIRD para o escopo (dashboard separado exige --scope)"
STAGE_DEPS[dashboard]="qualquer dado do escopo (saídas, target-full.txt ou pastas); --scope obrigatório quando roda sozinho"
STAGE_ART[dashboard]="dashboard/index.html, relatorio.html e demais páginas + assets"

STAGE_DESC[ai]="Análise IA (extração determinística + Ollama opcional) sobre o harvest/saídas"
STAGE_DEPS[ai]="harvest temporário ou arquivos do escopo; Ollama é opcional"
STAGE_ART[ai]="OUT-WEB-BIRD/<escopo>/<escopo>-bird-ai-findings.json, -bird-ai-manifest.json e dashboard/assets/ai-data.js"

# ─── utilidades ────────────────────────────────────────────────────────────
canonical_stage() {
    local name="${1,,}"
    case "$name" in
        discovery|descoberta|recon) echo discovery ;;
        katana|katana1|katana-1|katana-primeira) echo katana ;;
        parsing|parse|parse-domains) echo parsing ;;
        subdomains|subdominios|subs|bird-subdomains) echo subdomains ;;
        validate|validacao|validar|domain-validator) echo validate ;;
        secondary|segunda-rodada|segunda|secundaria) echo secondary ;;
        katana2|katana-2|katana-segunda) echo katana2 ;;
        harvest|bird-harvest|coleta) echo harvest ;;
        craftjs|bird-craftjs|bird-craft|bird-craf|bird-craft-js|craft|craft-js) echo craftjs ;;
        final|final-findings|bird-final-findings|findings) echo final ;;
        nuclei|bird-nuclei) echo nuclei ;;
        webchecks|bird-webchecks) echo webchecks ;;
        score|bird-score) echo score ;;
        snapshot|bird-snapshot|history|historico) echo snapshot ;;
        export|bird-export|exportacao) echo export ;;
        enrich|bird-enrich|enriquecimento) echo enrich ;;
        dashboard|relatorio|report|html) echo dashboard ;;
        ai|ia|bird-ai) echo ai ;;
        *) return 1 ;;
    esac
}

parse_stage_spec() {
    local spec="$1"
    local -a parts=()
    local part canon
    PARSED_STAGE_LIST=()
    PARSE_ERROR_MSG=""
    spec="${spec//[[:space:]]/,}"
    IFS=',' read -ra parts <<< "$spec"
    for part in "${parts[@]}"; do
        part="${part// /}"
        [[ -z "$part" ]] && continue
        if [[ "$part" == "all" || "$part" == "tudo" ]]; then
            PARSED_STAGE_LIST+=("${STAGE_IDS[@]}")
            continue
        fi
        if ! canon=$(canonical_stage "$part"); then
            PARSE_ERROR_MSG="etapa desconhecida: '$part'"
            return 1
        fi
        PARSED_STAGE_LIST+=("$canon")
    done
    return 0
}

selected_has() {
    local needle="$1" id
    for id in "${SELECTED_STAGES[@]}"; do
        [[ "$id" == "$needle" ]] && return 0
    done
    return 1
}

stage_index() {
    local target="$1" i
    for i in "${!STAGE_IDS[@]}"; do
        [[ "${STAGE_IDS[$i]}" == "$target" ]] && { echo "$i"; return 0; }
    done
    echo -1
}

normalize_domain() {
    local v="${1:-}"
    printf '%s' "$v" \
        | sed -E 's#^[A-Za-z][A-Za-z0-9+.-]*://##; s#/.*$##; s#:.*$##' \
        | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]' \
        | sed -E 's/^\.+//; s/\.+$//'
}

scope_host_match() {
    local h="${1,,}"
    [[ -n "$BIRD_SCOPE_DOMAIN" && ( "$h" == "$BIRD_SCOPE_DOMAIN" || "$h" == *".$BIRD_SCOPE_DOMAIN" ) ]]
}

# Lista de alvos efetiva: linhas de target.txt dentro do escopo; se não houver,
# o próprio escopo. É a base dos laços e do fingerprint de retomada.
effective_targets() {
    local line host seen=" " found=0
    if [[ -f target.txt ]]; then
        while IFS= read -r line; do
            host=$(normalize_domain "$line")
            [[ -z "$host" ]] && continue
            scope_host_match "$host" || continue
            [[ "$seen" == *" $host "* ]] && continue
            seen+="$host "
            found=1
            printf '%s\n' "$host"
        done < target.txt
    fi
    if [[ "$found" -eq 0 ]]; then
        printf '%s\n' "$BIRD_SCOPE_DOMAIN"
    fi
}

load_targets() {
    mapfile -t TARGETS < <(effective_targets)
}

targets_fingerprint() {
    effective_targets | sort -u | sha1sum | cut -d' ' -f1
}

# ─── ajuda ─────────────────────────────────────────────────────────────────
print_stage_help() {
    echo "Etapas (na ordem do fluxo completo):"
    local id idx
    for idx in "${!STAGE_IDS[@]}"; do
        id="${STAGE_IDS[$idx]}"
        echo ""
        echo "  $((idx + 1)). $id — ${STAGE_DESC[$id]}"
        echo "      depende de: ${STAGE_DEPS[$id]}"
        echo "      gera:        ${STAGE_ART[$id]}"
    done
    echo ""
    echo "  Nomes aceitos em --only/--skip: ${STAGE_IDS[*]} (e aliases como bird-craftjs, bird-harvest, final-findings, ia, html)."
}

usage() {
    cat <<EOF
BIRD TOOL WEB ${TOOL_VERSION} — orquestrador

Uso:
  ./BIRD-TOOL-WEB.sh [opções]

Fluxo completo (todas as etapas, em ordem):
  ./BIRD-TOOL-WEB.sh

Retomar de onde parou (usa o escopo salvo e o estado das etapas):
  ./BIRD-TOOL-WEB.sh --keep-working --scope exemplo.com.br

Rodar somente uma ou algumas etapas (vírgula):
  ./BIRD-TOOL-WEB.sh --only craftjs --scope exemplo.com.br
  ./BIRD-TOOL-WEB.sh --only harvest,dashboard --scope exemplo.com.br
  ./BIRD-TOOL-WEB.sh --only discovery,katana,craftjs --scope exemplo.com.br
  (dependências ausentes fazem a execução parar e dizer o que rodar antes)

Opções de fluxo:
  --scope DOMÍNIO           escopo/apex explícito. OBRIGATÓRIO quando o
                            dashboard é a única etapa (--only dashboard,
                            --remake-dashboard, --redo-shodan).
  --only LISTA              roda só as etapas da lista (ex.: craftjs,harvest).
  --skip LISTA              exclui as etapas da lista do fluxo (ex.: --skip nuclei,enrich).
  --keep-working            retoma a execução anterior do primeiro ponto não
                            concluído; etapas já validadas são puladas e as
                            seguintes são refeitas se uma anterior rodar.
  --list-stages             lista cada etapa, o que faz, dependências e artefatos.
  --dns-wordlist CAMINHO    wordlist usada no brute-force DNS (gobuster).

Opções existentes:
  --with-ai                 já ativa a análise IA em segundo plano
  --no-ai                   não roda análise IA (e limpa a coleta temporária)
  --remake-dashboard        só regenera o HTML (equivale a --only dashboard; exige --scope)
  --rediscover-dns          refaz parsing + descoberta/validação de subdomínios e sai
  --redo-ai                 refaz a análise IA (primeiro plano) e sai
  --redo-shodan             descarta o cache do Shodan e regenera o HTML (exige --scope)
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

Resumo das etapas:
EOF
    print_stage_help
    cat <<EOF

Retomada:
  O estado fica em OUT-WEB-BIRD/<escopo>/.state/. A retomada só pula uma etapa
  quando o marcador existe E o artefato continua presente; se uma etapa for
  reexecutada, os marcadores das etapas seguintes são apagados para nada ficar
  para trás. target.txt e o escopo são conferidos antes de retomar.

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
set_mode() {
    if [[ "$MODE" != "normal" ]]; then
        err "escolha apenas uma opção de execução isolada (--remake-dashboard, --rediscover-dns, --redo-ai, --redo-shodan)"
        exit 1
    fi
    MODE="$1"
    LEGACY_FLAG_NAME="$2"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --with-ai)          AI_MODE="yes"; shift ;;
        --no-ai)            AI_MODE="no"; shift ;;
        --remake-dashboard) set_mode dashboard --remake-dashboard; shift ;;
        --rediscover-dns)   set_mode rediscover --rediscover-dns; shift ;;
        --redo-ai)          set_mode ai --redo-ai; shift ;;
        --redo-shodan)      set_mode shodan --redo-shodan; shift ;;
        --scope)            SCOPE_ARG="${2:-}"; shift 2 ;;
        --scope=*)          SCOPE_ARG="${1#*=}"; shift ;;
        --only)             ONLY_SPEC="${2:-}"; shift 2 ;;
        --only=*)           ONLY_SPEC="${1#*=}"; shift ;;
        --skip)             SKIP_SPEC="${2:-}"; shift 2 ;;
        --skip=*)           SKIP_SPEC="${1#*=}"; shift ;;
        --keep-working)     KEEP_WORKING=1; shift ;;
        --list-stages)      LIST_STAGES=1; shift ;;
        --dns-wordlist)     DNS_WORDLIST="${2:-}"; shift 2 ;;
        --dns-wordlist=*)   DNS_WORDLIST="${1#*=}"; shift ;;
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

if [[ "$LIST_STAGES" -eq 1 ]]; then
    print_stage_help
    exit 0
fi

# ─── validação/seleção das etapas ──────────────────────────────────────────
if [[ "$MODE" != "normal" && -n "$ONLY_SPEC" ]]; then
    err "não combine --only com $LEGACY_FLAG_NAME"
    exit 1
fi

# monta ONLY_LIST
if [[ "$MODE" == "rediscover" ]]; then
    ONLY_LIST=(parsing subdomains validate)
elif [[ "$MODE" == "dashboard" || "$MODE" == "shodan" ]]; then
    ONLY_LIST=(dashboard)
elif [[ "$MODE" == "ai" ]]; then
    ONLY_LIST=(ai)
elif [[ -n "$ONLY_SPEC" ]]; then
    if ! parse_stage_spec "$ONLY_SPEC"; then
        err "$PARSE_ERROR_MSG (use --list-stages)"
        exit 1
    fi
    ONLY_LIST=("${PARSED_STAGE_LIST[@]}")
    if [[ ${#ONLY_LIST[@]} -eq 0 ]]; then
        err "--only está vazio (veja --list-stages)"
        exit 1
    fi
else
    ONLY_LIST=("${STAGE_IDS[@]}")
fi

# monta SKIP_LIST
if [[ -n "$SKIP_SPEC" ]]; then
    if ! parse_stage_spec "$SKIP_SPEC"; then
        err "$PARSE_ERROR_MSG (use --list-stages)"
        exit 1
    fi
    SKIP_LIST=("${PARSED_STAGE_LIST[@]}")
fi

# interseção: ordem canônica, ONLY_LIST menos SKIP_LIST
SELECTED_STAGES=()
for id in "${STAGE_IDS[@]}"; do
    want=0
    for x in "${ONLY_LIST[@]}"; do [[ "$x" == "$id" ]] && { want=1; break; }; done
    [[ "$want" -eq 1 ]] || continue
    for x in "${SKIP_LIST[@]}"; do [[ "$x" == "$id" ]] && { want=0; break; }; done
    [[ "$want" -eq 1 ]] && SELECTED_STAGES+=("$id")
done
if [[ ${#SELECTED_STAGES[@]} -eq 0 ]]; then
    err "nenhuma etapa restante após --only/--skip (veja --list-stages)"
    exit 1
fi

FULL_FLOW=0
if [[ "$MODE" == "normal" && -z "$ONLY_SPEC" && -z "$SKIP_SPEC" ]]; then
    FULL_FLOW=1
fi
STRICT_MODE=0
if [[ "$MODE" != "normal" || -n "$ONLY_SPEC" ]]; then
    STRICT_MODE=1
fi

# AI só é perguntada/executada se a etapa ai estiver selecionada
if selected_has ai; then
    if [[ "$MODE" == "ai" || -n "$ONLY_SPEC" ]]; then
        if [[ "$AI_MODE" == "no" ]]; then
            err "conflito: etapa [ai] selecionada com --no-ai"
            exit 1
        fi
        AI_MODE="yes"
    fi
else
    AI_MODE="no"
fi

if [[ "$STRICT_MODE" -eq 1 ]]; then
    if selected_has nuclei && [[ "$NO_NUCLEI" -eq 1 ]]; then
        err "conflito: etapa [nuclei] selecionada com --no-nuclei"
        exit 1
    fi
    if selected_has webchecks && [[ "$NO_WEBCHECKS" -eq 1 ]]; then
        err "conflito: etapa [webchecks] selecionada com --no-webchecks"
        exit 1
    fi
fi

# dashboard-only exige escopo manual (não usa target.txt)
if [[ ${#SELECTED_STAGES[@]} -eq 1 && "${SELECTED_STAGES[0]}" == "dashboard" ]]; then
    if [[ -z "$SCOPE_ARG" && -z "${BIRD_SCOPE_DOMAIN:-}" ]]; then
        err "Para gerar só o dashboard informe o escopo manualmente:"
        err "  ./BIRD-TOOL-WEB.sh --only dashboard --scope exemplo.com.br"
        err "  (o dashboard não lê target.txt para não confundir subdomínios com o escopo)"
        exit 1
    fi
fi

# ─── escopo ────────────────────────────────────────────────────────────────
recover_scope_from_out() {
    local first="$1" d name marker best=""
    [[ -d OUT-WEB-BIRD ]] || return 1
    for d in OUT-WEB-BIRD/*/; do
        [[ -d "$d" ]] || continue
        name="${d%/}"; name="${name##*/}"
        [[ -n "$name" ]] || continue
        [[ "$first" == "$name" || "$first" == *".$name" ]] || continue
        for marker in "$name-subdomains.json" "$name-scores.json" "$name-history.json" "$name-bird-ai-findings.json"; do
            if [[ -s "$d/$marker" && ${#name} -gt ${#best} ]]; then
                best="$name"
                break
            fi
        done
        if [[ -s "$d/.state/run-info" && ${#name} -gt ${#best} ]]; then
            best="$name"
        fi
    done
    [[ -n "$best" ]] && { echo "$best"; return 0; }
    return 1
}

load_scope() {
    local saved first scope candidate
    saved=$(normalize_domain "$(head -n 1 OUT-WEB-BIRD/.current-scope 2>/dev/null)")
    first=$(normalize_domain "$(head -n 1 target.txt 2>/dev/null)")

    if [[ -n "$SCOPE_ARG" ]]; then
        scope=$(normalize_domain "$SCOPE_ARG")
    elif [[ -n "${BIRD_SCOPE_DOMAIN:-}" ]]; then
        scope=$(normalize_domain "$BIRD_SCOPE_DOMAIN")
    elif [[ "$KEEP_WORKING" -eq 1 && -n "$saved" ]]; then
        scope="$saved"
        if [[ -n "$first" && "$first" != "$saved" && "$first" != *".$saved" ]]; then
            warn "target.txt aponta para '$first', fora do escopo salvo '$saved'; usando o escopo salvo (use --scope para trocar)"
        fi
    elif [[ -n "$saved" ]]; then
        if [[ -z "$first" || "$first" == "$saved" || "$first" == *".$saved" ]]; then
            scope="$saved"
        else
            scope="$first"
        fi
    else
        candidate=""
        [[ -n "$first" ]] && candidate=$(recover_scope_from_out "$first" 2>/dev/null || true)
        if [[ -n "$candidate" && "$candidate" != "$first" ]]; then
            scope="$candidate"
            warn "escopo recuperado das saídas: '$candidate' (target.txt começa em '$first')"
        else
            scope="$first"
        fi
    fi

    if [[ -z "$scope" ]]; then
        err "Nenhum domínio válido. Defina --scope DOMÍNIO ou preencha target.txt"
        exit 1
    fi
    if [[ ! "$scope" =~ ^[a-z0-9][a-z0-9.-]*$ ]]; then
        err "Escopo inválido: '$scope'"
        exit 1
    fi
    BIRD_SCOPE_DOMAIN="$scope"
    export BIRD_SCOPE_DOMAIN
    mkdir -p "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN"
    echo "$BIRD_SCOPE_DOMAIN" > OUT-WEB-BIRD/.current-scope
    ok "Escopo: $BIRD_SCOPE_DOMAIN"
}

# ─── estado de retomada ────────────────────────────────────────────────────
marker_get() {
    local file="$1" key="$2"
    [[ -f "$file" ]] || return 1
    sed -n "s/^${key}=//p" "$file" | head -n 1
}

write_marker() {
    local id="$1" status="${2:-done}" reason="${3:-}"
    mkdir -p "$STATE_DIR"
    {
        echo "id=$id"
        echo "status=$status"
        echo "reason=$reason"
        echo "scope=$BIRD_SCOPE_DOMAIN"
        echo "finished=$(date '+%Y-%m-%dT%H:%M:%S%z')"
    } > "$STATE_DIR/$id.done"
    printf '%s\n' "${TARGETS[@]}" > "$STATE_DIR/$id.targets"
    if [[ "$id" == "validate" && "$status" == "done" ]]; then
        targets_fingerprint > "$STATE_DIR/validate-target.sha"
    fi
}

reset_state() {
    rm -rf "$STATE_DIR"
    mkdir -p "$STATE_DIR"
    targets_fingerprint > "$STATE_DIR/seed-target.sha"
    effective_targets > "$STATE_DIR/seed-target.txt"
    {
        echo "scope=$BIRD_SCOPE_DOMAIN"
        echo "version=$TOOL_VERSION"
        echo "started=$(date '+%Y-%m-%dT%H:%M:%S%z')"
        echo "seed_sha=$(cat "$STATE_DIR/seed-target.sha" 2>/dev/null)"
    } > "$STATE_DIR/run-info"
}

state_consistent() {
    [[ -f "$STATE_DIR/run-info" && -f "$STATE_DIR/seed-target.sha" ]] || return 1
    local info_scope cur seed vt
    info_scope=$(marker_get "$STATE_DIR/run-info" scope)
    [[ "$info_scope" == "$BIRD_SCOPE_DOMAIN" ]] || return 1
    cur=$(targets_fingerprint)
    seed=$(cat "$STATE_DIR/seed-target.sha" 2>/dev/null)
    if [[ "$cur" == "$seed" ]]; then
        if [[ -f "$STATE_DIR/validate.done" && -f "$STATE_DIR/validate-target.sha" ]]; then
            vt=$(cat "$STATE_DIR/validate-target.sha" 2>/dev/null)
            [[ "$vt" == "$seed" ]] && return 0
            return 1   # validação já tinha mudado a lista e target.txt voltou ao seed
        fi
        return 0
    fi
    if [[ -f "$STATE_DIR/validate.done" && -f "$STATE_DIR/validate-target.sha" ]]; then
        vt=$(cat "$STATE_DIR/validate-target.sha" 2>/dev/null)
        [[ "$cur" == "$vt" ]] && return 0
    fi
    return 1
}

init_state() {
    STATE_DIR="OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/.state"
    if [[ "$KEEP_WORKING" -eq 1 ]]; then
        if [[ -f "$STATE_DIR/run-info" ]] && state_consistent; then
            RESUME_ENABLED=1
            info "Retomada: estado consistente encontrado em $STATE_DIR"
        else
            if [[ -f "$STATE_DIR/run-info" ]]; then
                warn "Estado de retomada inconsistente com o escopo/target.txt atual — começando do início"
            else
                info "Retomada: nenhuma execução anterior para $BIRD_SCOPE_DOMAIN — começando do início"
            fi
            reset_state
            RESUME_ENABLED=0
        fi
    elif [[ "$FULL_FLOW" -eq 1 ]]; then
        reset_state
    elif [[ ! -f "$STATE_DIR/run-info" ]]; then
        reset_state
    fi
    mkdir -p "$STATE_DIR"
}

remove_downstream_markers() {
    local id="$1" idx i
    idx=$(stage_index "$id")
    [[ "$idx" -lt 0 ]] && return 0
    for ((i = idx + 1; i < ${#STAGE_IDS[@]}; i++)); do
        rm -f "$STATE_DIR/${STAGE_IDS[$i]}.done" "$STATE_DIR/${STAGE_IDS[$i]}.targets"
    done
    if [[ "$idx" -lt $(stage_index validate) ]]; then
        rm -f "$STATE_DIR/validate-target.sha"
    fi
}

# ─── verificação de artefatos/dependências ─────────────────────────────────
file_ok() {
    local f="$1"
    [[ -s "$f" ]] || return 1
    [[ -z "$VERIFY_FRESH_SINCE" ]] && return 0
    local m
    m=$(stat -c %Y "$f" 2>/dev/null || echo 0)
    [[ "$m" -ge "$VERIFY_FRESH_SINCE" ]]
}

target_has_pattern() {  # verdadeiro se existir arquivo (e, na verificação pós-etapa, se for novo)
    local t="$1"; shift
    local d="OUT-WEB-BIRD/$t" f pat m
    for pat in "$@"; do
        while IFS= read -r f; do
            [[ -f "$f" ]] || continue
            if [[ -n "$VERIFY_FRESH_SINCE" ]]; then
                m=$(stat -c %Y "$f" 2>/dev/null || echo 0)
                [[ "$m" -ge "$VERIFY_FRESH_SINCE" ]] || continue
            fi
            return 0
        done < <(compgen -G "$d/$t-$pat" || true)
    done
    return 1
}

target_has_content_pattern() {
    local t="$1"; shift
    local d="OUT-WEB-BIRD/$t" f pat
    for pat in "$@"; do
        while IFS= read -r f; do
            [[ -s "$f" ]] && return 0
        done < <(compgen -G "$d/$t-$pat" || true)
    done
    return 1
}

target_has_urlsource() {
    target_has_content_pattern "$1" 'URL-*' 'katana.json' 'FULL-URLs' 'HARVEST-URLS'
}

target_has_katana_input() {
    target_has_content_pattern "$1" 'URL-*'
}

target_has_craftjs_input() {
    local t="$1" d="OUT-WEB-BIRD/$1"
    [[ -s "$d/$t-HARVEST-LIST" ]] && return 0
    target_has_urlsource "$t"
}

target_has_final_input() {
    target_has_urlsource "$1"
}

target_has_harvest() {
    local d="OUT-WEB-BIRD/$1"
    file_ok "$d/$1-harvest.json"
}

target_has_craftjs_json() {
    local d="OUT-WEB-BIRD/$1"
    file_ok "$d/$1-bird-craftjs.json"
}

target_has_final_json() {
    local d="OUT-WEB-BIRD/$1"
    file_ok "$d/$1-bird-final-findings.json"
}

any_tool_present() {
    local t
    for t in "$@"; do
        command -v "$t" >/dev/null 2>&1 && return 0
    done
    return 1
}

any_scope_nonempty() {
    local pattern file host
    for pattern in "$@"; do
        for file in OUT-WEB-BIRD/*/$pattern; do
            file_ok "$file" || continue
            host=$(basename "$(dirname "$file")")
            scope_host_match "$host" && return 0
        done
    done
    return 1
}

has_out_files() {
    local d name f
    for d in OUT-WEB-BIRD/*/; do
        [[ -d "$d" ]] || continue
        name="${d%/}"; name="${name##*/}"
        scope_host_match "$name" || continue
        f=$(find "$d" -maxdepth 1 -type f -size +0c -print -quit 2>/dev/null)
        [[ -n "$f" ]] && return 0
    done
    return 1
}

target_full_has_scope() {
    local line host
    [[ -s target-full.txt ]] || return 1
    while IFS= read -r line; do
        host=$(normalize_domain "$line")
        [[ -n "$host" ]] || continue
        scope_host_match "$host" && return 0
    done < target-full.txt
    return 1
}

target_full_has_subdomains() {
    local line host
    [[ -s target-full.txt ]] || return 1
    while IFS= read -r line; do
        host=$(normalize_domain "$line")
        [[ -n "$host" ]] || continue
        scope_host_match "$host" || continue
        [[ "$host" != "$BIRD_SCOPE_DOMAIN" ]] && return 0
    done < target-full.txt
    return 1
}

targets_have_subdomains() {
    local line
    while IFS= read -r line; do
        [[ -n "$line" && "$line" != "$BIRD_SCOPE_DOMAIN" ]] && return 0
    done < <(effective_targets)
    return 1
}

has_dashboard_data() {
    has_out_files || target_full_has_scope
}

has_ai_data() {
    local base="${BIRD_HARVEST_BASE:-/tmp/bird-tool-web}/$BIRD_SCOPE_DOMAIN"
    [[ -d "$base" ]] && return 0
    any_scope_nonempty '*-harvest.json' '*-HARVEST-LIST' '*-FULL-URLs' '*-bird-craftjs.json' '*-URL-*' && return 0
    has_out_files
}

validated_targets_ready() {
    [[ -f "$STATE_DIR/validate.done" ]] && return 0
    if targets_have_subdomains; then
        return 0
    fi
    # target-full com o escopo e sem subdomínios além do apex: não há o que validar
    if target_full_has_scope && ! target_full_has_subdomains; then
        return 0
    fi
    return 1
}

stage_deps_ready() {
    local id="$1" t found=0
    STAGE_DEP_MSG=""
    case "$id" in
        discovery|parsing|subdomains)
            return 0 ;;
        katana)
            for t in "${TARGETS[@]}"; do
                target_has_katana_input "$t" && return 0
            done
            STAGE_DEP_MSG="nenhuma URL descoberta para os alvos (rode discovery antes)"
            return 1 ;;
        validate)
            if target_full_has_scope; then return 0; fi
            STAGE_DEP_MSG="target-full.txt sem subdomínios do escopo (rode parsing/subdomains antes)"
            return 1 ;;
        secondary)
            if ! validated_targets_ready; then
                STAGE_DEP_MSG="subdomínios validados ausentes em target.txt (rode validate antes)"
                return 1
            fi
            return 0 ;;
        katana2)
            if ! validated_targets_ready; then
                STAGE_DEP_MSG="subdomínios validados ausentes em target.txt (rode validate antes)"
                return 1
            fi
            for t in "${TARGETS[@]}"; do
                target_has_katana_input "$t" && return 0
            done
            STAGE_DEP_MSG="sem URLs por subdomínio (rode secondary/katana antes)"
            return 1 ;;
        harvest)
            if target_full_has_scope; then return 0; fi
            for t in "${TARGETS[@]}"; do
                target_has_urlsource "$t" && return 0
            done
            STAGE_DEP_MSG="sem URLs/FULL-URLs nem target-full.txt do escopo (rode discovery/katana/parsing antes)"
            return 1 ;;
        craftjs)
            for t in "${TARGETS[@]}"; do
                target_has_craftjs_input "$t" && return 0
            done
            STAGE_DEP_MSG="sem entradas de URL/harvest para os alvos (rode discovery+katana ou harvest antes)"
            return 1 ;;
        final)
            for t in "${TARGETS[@]}"; do
                target_has_final_input "$t" && return 0
            done
            STAGE_DEP_MSG="sem URLs/FULL-URLs para os alvos (rode discovery+katana ou craftjs antes)"
            return 1 ;;
        nuclei)
            if any_scope_nonempty '*-bird-craftjs.json' '*-FULL-URLs' '*-HARVEST-URLS'; then return 0; fi
            STAGE_DEP_MSG="sem URLs inventariadas (rode craftjs/katana antes)"
            return 1 ;;
        webchecks)
            if any_scope_nonempty '*-bird-craftjs.json'; then return 0; fi
            STAGE_DEP_MSG="inventário do craftjs ausente (rode craftjs antes)"
            return 1 ;;
        score)
            if any_scope_nonempty '*-bird-craftjs.json' '*-bird-final-findings.json' '*-webchecks.json' '*-nuclei.json' '*-bird-ai-findings.json'; then return 0; fi
            STAGE_DEP_MSG="sem achados/inventário para pontuar (rode craftjs/final/webchecks antes)"
            return 1 ;;
        snapshot)
            if any_scope_nonempty '*-bird-craftjs.json' '*-bird-final-findings.json' '*-webchecks.json' '*-nuclei.json' '*-bird-ai-findings.json' '*-subdomains.json' '*-SUBDOMAINS' '*-URL-*' '*-katana.json' '*-harvest.json' '*-FULL-URLs' '*-HARVEST-LIST' '*-HARVEST-URLS'; then return 0; fi
            STAGE_DEP_MSG="sem dados no escopo (rode alguma etapa de coleta antes)"
            return 1 ;;
        export)
            if any_scope_nonempty '*-bird-final-findings.json' '*-webchecks.json' '*-nuclei.json' '*-bird-ai-findings.json'; then return 0; fi
            STAGE_DEP_MSG="sem achados para exportar (rode final/webchecks/nuclei antes)"
            return 1 ;;
        enrich)
            if any_scope_nonempty '*-bird-craftjs.json' '*-bird-ai-findings.json'; then return 0; fi
            STAGE_DEP_MSG="sem endpoints do craftjs/IA para enriquecer (rode craftjs antes)"
            return 1 ;;
        dashboard)
            if has_dashboard_data; then return 0; fi
            STAGE_DEP_MSG="nenhum dado do escopo em OUT-WEB-BIRD (rode discovery/craftjs/harvest antes)"
            return 1 ;;
        ai)
            if has_ai_data; then return 0; fi
            STAGE_DEP_MSG="sem harvest/arquivos do escopo para analisar (rode harvest/craftjs antes)"
            return 1 ;;
    esac
    return 0
}

stage_should_skip() {
    local id="$1"
    SKIP_REASON=""
    case "$id" in
        nuclei)
            if [[ "$NO_NUCLEI" -eq 1 ]]; then
                SKIP_REASON="no-nuclei"; SKIP_MSG="Nuclei desativado por --no-nuclei"; return 0
            fi
            if ! command -v nuclei >/dev/null 2>&1; then
                SKIP_REASON="tool-missing:nuclei"; SKIP_MSG="nuclei não encontrado (go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)"; return 0
            fi ;;
        webchecks)
            if [[ "$NO_WEBCHECKS" -eq 1 ]]; then
                SKIP_REASON="no-webchecks"; SKIP_MSG="WebChecks desativado por --no-webchecks"; return 0
            fi ;;
    esac
    return 1
}

skip_reason_still_valid() {
    local reason="$1"
    case "$reason" in
        no-nuclei) [[ "$NO_NUCLEI" -eq 1 ]] ;;
        no-webchecks) [[ "$NO_WEBCHECKS" -eq 1 ]] ;;
        tool-missing:nuclei) ! command -v nuclei >/dev/null 2>&1 ;;
        ai-disabled) [[ "$AI_MODE" != "yes" ]] ;;
        *) return 0 ;;
    esac
}

stage_verify_outputs() {
    local id="$1"; shift
    local -a targets=("$@")
    local t found
    case "$id" in
        discovery)
            any_tool_present assetfinder sublist3r subfinder urlfinder dnsrecon dnsenum fierce hakrawler waybackurls gau || return 1
            for t in "${targets[@]}"; do
                target_has_pattern "$t" 'assetfinder' 'sublist3r' 'subfinder' 'URL-*' 'dnsenum' 'dnsrecon' 'fierce' || return 1
            done
            return 0 ;;
        katana|katana2)
            found=0
            for t in "${targets[@]}"; do
                local d="OUT-WEB-BIRD/$t"
                if [[ -s "$d/$t-URL-imput-katana" ]]; then
                    found=1
                    file_ok "$d/$t-katana.json" || return 1
                fi
            done
            [[ "$found" -eq 1 ]] || return 1
            return 0 ;;
        parsing)
            file_ok target-full.txt ;;
        subdomains)
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-subdomains.json"
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-SUBDOMAINS" ;;
        validate)
            command -v host >/dev/null 2>&1 && [[ -s target.txt ]] ;;
        secondary)
            any_tool_present urlfinder dnsrecon dnsenum fierce hakrawler waybackurls gau || return 1
            for t in "${targets[@]}"; do
                target_has_pattern "$t" 'URL-urlfinder' 'URL-hakrawler' 'URL-s-hakrawler' 'URL-waybackurls' 'URL-gau' 'dnsrecon' 'dnsenum' 'fierce' || return 1
            done
            return 0 ;;
        harvest)
            for t in "${targets[@]}"; do target_has_harvest "$t" || return 1; done
            return 0 ;;
        craftjs)
            found=0
            for t in "${targets[@]}"; do
                target_has_craftjs_input "$t" || continue
                found=1
                target_has_craftjs_json "$t" || return 1
            done
            [[ "$found" -eq 1 ]] || return 1
            return 0 ;;
        final)
            found=0
            for t in "${targets[@]}"; do
                target_has_final_input "$t" || continue
                found=1
                target_has_final_json "$t" || return 1
            done
            [[ "$found" -eq 1 ]] || return 1
            return 0 ;;
        nuclei)
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-nuclei.json" ;;
        webchecks)
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-webchecks.json" ;;
        score)
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-scores.json" && file_ok dashboard/assets/scores.js ;;
        snapshot)
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-history.json" ;;
        export)
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/exports/$BIRD_SCOPE_DOMAIN.sarif" ;;
        enrich)
            file_ok "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-enrich.json" && file_ok dashboard/assets/enrich.js ;;
        dashboard)
            local f
            for f in index.html relatorio.html subdomains.html brid-craftjs.html final-findings.html ai-findings.html urls.html tree.html dns.html historico.html assets/style.css assets/script.js assets/ai-data.js assets/enrich.js assets/scores.js assets/scan-data.js; do
                file_ok "dashboard/$f" || return 1
            done
            return 0 ;;
        ai)
            local out="OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-bird-ai-findings.json"
            [[ -s "$out" ]] || return 1
            [[ "$(ai_output_status)" == "ready" ]] ;;
    esac
}

keep_stage_done() {
    local id="$1"
    local mf="$STATE_DIR/$id.done"
    [[ -f "$mf" ]] || return 1
    local status reason
    status=$(marker_get "$mf" status)
    if [[ "$status" == "skipped" ]]; then
        reason=$(marker_get "$mf" reason)
        skip_reason_still_valid "$reason"
        return $?
    fi
    [[ "$status" == "done" ]] || return 1
    local -a targets=()
    if [[ -s "$STATE_DIR/$id.targets" ]]; then
        mapfile -t targets < "$STATE_DIR/$id.targets"
    fi
    stage_verify_outputs "$id" "${targets[@]}"
}

# ─── dependências (preflight) ──────────────────────────────────────────────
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

tool_install_cmd() {
    local name="$1" entry n check install
    for entry in "${TOOL_CHECKS[@]}"; do
        IFS='|' read -r n check install <<< "$entry"
        [[ "$n" == "$name" ]] && { printf '%s\n' "$install"; return 0; }
    done
    case "$name" in
        nuclei) echo "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" ;;
        *) echo "instale '$name'" ;;
    esac
}

selected_required_tools() {
    REQ_ALL=()
    REQ_ANY=()
    local id
    for id in "${SELECTED_STAGES[@]}"; do
        case "$id" in
            discovery) REQ_ANY+=("assetfinder sublist3r subfinder urlfinder dnsrecon dnsenum fierce hakrawler waybackurls gau") ;;
            katana|katana2) REQ_ALL+=(katana) ;;
            parsing) REQ_ALL+=(curl) ;;
            subdomains) REQ_ALL+=(python3) ;;
            validate) REQ_ALL+=(host) ;;
            secondary) REQ_ANY+=("urlfinder dnsrecon dnsenum fierce hakrawler waybackurls gau") ;;
            harvest) REQ_ALL+=(python3 jq) ;;
            craftjs) REQ_ALL+=(python3 jq) ;;
            final) REQ_ALL+=(python3 jq) ;;
            nuclei) REQ_ALL+=(python3 nuclei) ;;
            webchecks|score|snapshot|export|enrich) REQ_ALL+=(python3) ;;
            dashboard) REQ_ALL+=(python3 jq host curl) ;;
            ai) REQ_ALL+=(python3) ;;
        esac
    done
}

check_tools_full() {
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
        check_tools_full
    fi
}

check_tools_selected() {
    selected_required_tools
    local t group ok_any install
    local -a missing=() missing_groups=() seen=()
    for t in "${REQ_ALL[@]}"; do
        [[ " ${seen[*]} " == *" $t "* ]] && continue
        seen+=("$t")
        command -v "$t" >/dev/null 2>&1 || missing+=("$t")
    done
    for group in "${REQ_ANY[@]}"; do
        ok_any=0
        for t in $group; do
            if command -v "$t" >/dev/null 2>&1; then ok_any=1; break; fi
        done
        [[ "$ok_any" -eq 1 ]] || missing_groups+=("$group")
    done

    if [[ ${#missing[@]} -eq 0 && ${#missing_groups[@]} -eq 0 ]]; then
        ok "Ferramentas necessárias às etapas selecionadas encontradas"
        return 0
    fi

    warn "Ferramentas ausentes para as etapas selecionadas:"
    for t in "${missing[@]}"; do
        install=$(tool_install_cmd "$t")
        echo "  • $t  →  $install"
    done
    for group in "${missing_groups[@]}"; do
        echo "  • ao menos uma de: $group"
        for t in $group; do
            command -v "$t" >/dev/null 2>&1 && continue
            install=$(tool_install_cmd "$t")
            echo "      $t  →  $install"
        done
    done
    echo ""
    if [[ "$NO_PROMPT" -eq 0 ]]; then
        echo "Cole os comandos acima em outro terminal e aguarde."
        read -r -p "Pressione ENTER para verificar novamente (ou 'n' para continuar sem elas): " answer || true
        if [[ "$answer" =~ ^[nN]$ ]]; then
            if [[ "$STRICT_MODE" -eq 1 ]]; then
                err "As etapas selecionadas exigem essas ferramentas; instale e execute novamente."
                exit 1
            fi
            return 0
        fi
        check_tools_selected
        return $?
    fi
    if [[ "$STRICT_MODE" -eq 1 ]]; then
        err "Ferramenta(s) obrigatória(s) ausente(s) para as etapas selecionadas; instale e execute novamente."
        exit 1
    fi
    return 0
}

check_tools() {
    [[ "$SKIP_CHECKS" -eq 1 ]] && return 0
    if [[ "$FULL_FLOW" -eq 1 ]]; then
        check_tools_full
    else
        check_tools_selected
    fi
}

# wordlists necessárias (o fuzzing de DNS usa a lista do seclists por padrão)
check_wordlists() {
    [[ "$SKIP_CHECKS" -eq 1 ]] && return 0
    selected_has subdomains || return 0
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
    selected_has dashboard || return 0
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

# ─── perguntas ─────────────────────────────────────────────────────────────
# ask "pergunta" → 0 = sim
ask() {
    [[ "$NO_PROMPT" -eq 1 ]] && return 1
    local answer=""
    read -r -p "$1 [s/N]: " answer || true
    [[ "$answer" =~ ^[sS]$ ]]
}

# ─── cache incremental ─────────────────────────────────────────────────────
cache_ok() {
    [[ "$FORCE" -eq 1 ]] && return 1
    [[ "$RESUME_ACTIVE" -eq 1 ]] && return 1
    [[ -f "$CACHE_DIR/$1.sha" && "$(cat "$CACHE_DIR/$1.sha" 2>/dev/null)" == "$2" ]]
}
cache_put() { mkdir -p "$CACHE_DIR"; echo "$2" > "$CACHE_DIR/$1.sha"; }

# ─── cabeçalho de etapa ────────────────────────────────────────────────────
stage() { echo ""; echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; echo "▶ $*"; echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; }

stage_header() {
    local id="$1" idx n
    idx=$(stage_index "$id")
    n=${#STAGE_IDS[@]}
    stage "[$((idx + 1))/$n] $id — ${STAGE_DESC[$id]}"
}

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
    load_targets
    run_parallel "${DISCOVERY[@]}" "${SECONDARY[@]}"
}

stage_katana_first() {
    load_targets
    ./tool-katana.sh "${TARGETS[@]}"
}

stage_parsing() {
    ./parsing-domains.sh
}

stage_subdomains() {
    local key
    key=$( { echo "$BIRD_SCOPE_DOMAIN"; cat target-full.txt 2>/dev/null; echo "$DNS_WORDLIST"; } | sha1sum | cut -c1-16)
    if cache_ok subdomains "$key" \
        && [[ -s "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-subdomains.json" ]] \
        && [[ -s "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-SUBDOMAINS" ]]; then
        STAGE_CACHE_HIT=1
        info "cache: descoberta de subdomínios já processada (use --force para refazer)"
        return 0
    fi
    BIRD_DNS_WORDLIST="$DNS_WORDLIST" ./tool-bird-subdomains.sh
    if [[ -s "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-subdomains.json" ]]; then
        cache_put subdomains "$key"
    fi
}

stage_validate() {
    ./domain-validator.sh
}

stage_secondary_round() {
    load_targets
    run_parallel "${SECONDARY[@]}"
}

stage_katana_second() {
    load_targets
    ./tool-katana.sh "${TARGETS[@]}"
}

stage_harvest() {
    load_targets
    local key
    key=$( { echo "$BIRD_SCOPE_DOMAIN"; for t in "${TARGETS[@]}"; do cat "OUT-WEB-BIRD/$t/$t-FULL-URLs" 2>/dev/null; done; cat target-full.txt 2>/dev/null; } | sha1sum | cut -c1-16)
    local cache_all=1 t
    for t in "${TARGETS[@]}"; do
        if [[ ! -s "OUT-WEB-BIRD/$t/$t-harvest.json" ]]; then cache_all=0; break; fi
    done
    if cache_ok harvest "$key" && [[ "$cache_all" -eq 1 ]]; then
        STAGE_CACHE_HIT=1
        info "cache: coleta já processada (use --force para refazer)"
        return 0
    fi
    ./tool-bird-harvest.sh "${TARGETS[@]}"
    for t in "${TARGETS[@]}"; do
        if [[ -s "OUT-WEB-BIRD/$t/$t-harvest.json" ]]; then
            cache_put harvest "$key"
            break
        fi
    done
}

stage_craftjs() {
    load_targets
    BIRD_SCOPE_DOMAIN="$BIRD_SCOPE_DOMAIN" ./tool-bird-craftjs.sh "${TARGETS[@]}"
}

stage_final() {
    load_targets
    BIRD_SCOPE_DOMAIN="$BIRD_SCOPE_DOMAIN" ./tool-bird-final-findings.sh "${TARGETS[@]}"
}

stage_nuclei() {
    python3 bird-nuclei.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
        --severity "${BIRD_NUCLEI_SEVERITY:-critical,high,medium}" || warn "Nuclei falhou (segue sem ele)"
}

stage_webchecks() {
    python3 bird-webchecks.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
        || warn "WebChecks falhou (segue sem ele)"
}

stage_score() {
    python3 bird-score.py --out-dir OUT-WEB-BIRD --dashboard-dir dashboard \
        --scope-domain "$BIRD_SCOPE_DOMAIN" || warn "score falhou"
}

stage_snapshot() {
    python3 bird-snapshot.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
        || warn "snapshot falhou"
}

stage_export() {
    python3 bird-export.py --out-dir OUT-WEB-BIRD --scope-domain "$BIRD_SCOPE_DOMAIN" \
        || warn "exportação falhou"
}

stage_enrich() {
    if [[ -f bird-enrich.py ]]; then
        python3 bird-enrich.py --out-dir OUT-WEB-BIRD --dashboard-dir dashboard \
            --scope-domain "$BIRD_SCOPE_DOMAIN" "${BIRD_ENRICH_ARGS[@]}" || warn "enriquecimento falhou (segue sem ele)"
    else
        warn "bird-enrich.py ausente; seguindo sem enriquecimento"
    fi
}

stage_dashboard() {
    BIRD_AI_ENABLED="$BIRD_AI_ENABLED" ./tool-web-dashboard.sh --scope "$BIRD_SCOPE_DOMAIN"
}

stage_execute() {
    case "$1" in
        discovery) stage_discovery ;;
        katana) stage_katana_first ;;
        parsing) stage_parsing ;;
        subdomains) stage_subdomains ;;
        validate) stage_validate ;;
        secondary) stage_secondary_round ;;
        katana2) stage_katana_second ;;
        harvest) stage_harvest ;;
        craftjs) stage_craftjs ;;
        final) stage_final ;;
        nuclei) stage_nuclei ;;
        webchecks) stage_webchecks ;;
        score) stage_score ;;
        snapshot) stage_snapshot ;;
        export) stage_export ;;
        enrich) stage_enrich ;;
        dashboard) stage_dashboard ;;
        *) warn "etapa sem implementação: $1"; return 1 ;;
    esac
}

# ─── IA ────────────────────────────────────────────────────────────────────
ai_output_file() {
    echo "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-bird-ai-findings.json"
}

ai_output_status() {
    local out
    out=$(ai_output_file)
    [[ -s "$out" ]] || { echo "missing"; return 0; }
    python3 - "$out" 2>/dev/null <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8", errors="replace"))
except Exception:
    print("invalid")
    raise SystemExit
if not isinstance(data, dict):
    print("invalid")
else:
    print(data.get("status") or "ready")
PY
}

ai_running() {
    pgrep -f "bird-ai-analysis.py.*--scope-domain ${BIRD_SCOPE_DOMAIN}" >/dev/null 2>&1
}

run_ai_stage() {
    local id=ai st rc
    if [[ "$KEEP_WORKING" -eq 1 && "$RESUME_ENABLED" -eq 1 && "$RESUME_ACTIVE" -eq 0 ]]; then
        st=$(ai_output_status)
        if [[ "$st" == "ready" ]]; then
            info "retomada: [ai] já concluída — pulando"
            return 0
        fi
        if [[ "$st" == "error" ]]; then
            warn "retomada: [ai] anterior terminou com erro — pulando (use --only ai para repetir)"
            return 0
        fi
        if ai_running; then
            info "retomada: [ai] já em execução — não iniciando outra"
            return 0
        fi
        if [[ "$BIRD_AI_ENABLED" != "1" ]] && keep_stage_done ai; then
            info "retomada: [ai] já tratada — pulando"
            return 0
        fi
        RESUME_ACTIVE=1
        info "retomada: continuando em [ai]"
    fi

    if [[ "$BIRD_AI_ENABLED" != "1" ]]; then
        if [[ "$FULL_FLOW" -eq 1 ]]; then
            ./tool-bird-harvest.sh --purge >/dev/null 2>&1 || true
            write_marker ai skipped ai-disabled
            info "[ai] pulando: análise IA desativada; coleta temporária removida"
        else
            write_marker ai skipped ai-disabled
            info "[ai] pulando: análise IA não está ativada"
        fi
        return 0
    fi

    if ai_running; then
        info "[ai] já existe uma análise IA em execução para $BIRD_SCOPE_DOMAIN — não iniciando outra"
        return 0
    fi
    load_targets
    if ! stage_deps_ready ai; then
        if [[ "$STRICT_MODE" -eq 1 ]]; then
            err "pré-requisito ausente para [ai]: $STAGE_DEP_MSG"
            INCOMPLETE_STAGES+=(ai)
            return 1
        fi
        warn "pré-requisito ausente para [ai]: $STAGE_DEP_MSG — etapa não executada"
        rm -f "$STATE_DIR/ai.done" "$STATE_DIR/ai.targets"
        INCOMPLETE_STAGES+=(ai)
        return 1
    fi
    stage_header ai
    EXECUTED_STAGES+=(ai)

    if [[ "$MODE" == "ai" || "$STRICT_MODE" -eq 1 ]]; then
        ./tool-web-ai-analysis.sh
        rc=$?
        st=$(ai_output_status)
        if [[ "$rc" -eq 0 && "$st" == "ready" ]]; then
            write_marker ai done
            ok "etapa [ai] concluída"
            return 0
        fi
        warn "etapa [ai] não foi concluída com sucesso (rc=$rc, status=$st)"
        rm -f "$STATE_DIR/ai.done" "$STATE_DIR/ai.targets"
        INCOMPLETE_STAGES+=(ai)
        return 1
    fi

    info "Iniciando análise IA em segundo plano..."
    nohup ./tool-web-ai-analysis.sh > "OUT-WEB-BIRD/$BIRD_SCOPE_DOMAIN/$BIRD_SCOPE_DOMAIN-bird-ai.log" 2>&1 &
    info "PID da análise IA: $!"
    info "A coleta temporária (${BIRD_HARVEST_BASE:-/tmp/bird-tool-web}) será apagada ao final da IA."
    write_marker ai started background
    return 0
}

# ─── execução de uma etapa ─────────────────────────────────────────────────
run_stage() {
    local id="$1"
    local skip_reason skip_msg

    if [[ "$id" == "ai" ]]; then
        run_ai_stage
        return $?
    fi

    if [[ "$KEEP_WORKING" -eq 1 && "$RESUME_ENABLED" -eq 1 && "$RESUME_ACTIVE" -eq 0 ]]; then
        if keep_stage_done "$id"; then
            info "retomada: [$id] já concluída — pulando"
            return 0
        fi
        RESUME_ACTIVE=1
        info "retomada: continuando a partir de [$id]"
    fi

    load_targets
    local -a snap=("${TARGETS[@]}")

    if stage_should_skip "$id"; then
        write_marker "$id" skipped "$SKIP_REASON"
        info "[$id] pulando: $SKIP_MSG"
        return 0
    fi

    if ! stage_deps_ready "$id"; then
        if [[ "$STRICT_MODE" -eq 1 ]]; then
            err "pré-requisito ausente para [$id]: $STAGE_DEP_MSG"
            err "Rode antes a(s) etapa(s) necessária(s) ou inclua-as no --only (ex.: --only discovery,katana,$id)."
            rm -f "$STATE_DIR/$id.done" "$STATE_DIR/$id.targets"
            INCOMPLETE_STAGES+=("$id")
            return 1
        fi
        warn "pré-requisito ausente para [$id]: $STAGE_DEP_MSG — etapa não executada"
        rm -f "$STATE_DIR/$id.done" "$STATE_DIR/$id.targets"
        INCOMPLETE_STAGES+=("$id")
        return 1
    fi

    stage_header "$id"
    EXECUTED_STAGES+=("$id")
    rm -f "$STATE_DIR/$id.done" "$STATE_DIR/$id.targets"
    [[ "$id" == "validate" ]] && rm -f "$STATE_DIR/validate-target.sha"
    STAGE_CACHE_HIT=0
    VERIFY_FRESH_SINCE=$(date +%s)
    stage_execute "$id"
    local rc=$?
    [[ "$STAGE_CACHE_HIT" -eq 1 ]] && VERIFY_FRESH_SINCE=""
    local verified=0
    if [[ "$rc" -eq 0 ]] && stage_verify_outputs "$id" "${snap[@]}"; then
        verified=1
    fi
    VERIFY_FRESH_SINCE=""

    if [[ "$verified" -eq 1 ]]; then
        write_marker "$id" done
        [[ "$STAGE_CACHE_HIT" -eq 0 ]] && remove_downstream_markers "$id"
        ok "etapa [$id] concluída"
        return 0
    fi

    warn "etapa [$id] não foi concluída com sucesso (rc=$rc)"
    rm -f "$STATE_DIR/$id.done" "$STATE_DIR/$id.targets"
    [[ "$id" == "validate" ]] && rm -f "$STATE_DIR/validate-target.sha"
    remove_downstream_markers "$id"
    INCOMPLETE_STAGES+=("$id")
    return 1
}

execute_stages() {
    RESUME_ACTIVE=0
    EXECUTED_STAGES=()
    INCOMPLETE_STAGES=()
    local id rc
    for id in "${SELECTED_STAGES[@]}"; do
        run_stage "$id"
        rc=$?
        if [[ "$rc" -ne 0 && "$STRICT_MODE" -eq 1 ]]; then
            return 1
        fi
    done
    return 0
}

# ─── banner ────────────────────────────────────────────────────────────────
show_banner() {
    [[ -n "${BIRD_NO_BANNER:-}" ]] && return
    echo ""
    echo "╔════════════════════════════════════════════════════╗"
    echo "║                 BIRD TOOL WEB                       ║"
    echo "║            Pentest Automation Suite                ║"
    echo "╚════════════════════════════════════════════════════╝"
    echo "  BIRD-TOOL-WEB v${TOOL_VERSION}   ·   IA: ${AI_MODE}   ·   escopo: ${BIRD_SCOPE_DOMAIN:-?}"
    if [[ "$FULL_FLOW" -eq 1 ]]; then
        if [[ "$KEEP_WORKING" -eq 1 ]]; then
            echo "  modo: fluxo completo · retomada ativada"
        else
            echo "  modo: fluxo completo"
        fi
    else
        echo "  modo: etapas selecionadas (${SELECTED_STAGES[*]})"
    fi
    echo ""
}

# ═══════════════════════════════════════════════════════════════════════════
# EXECUÇÃO
# ═══════════════════════════════════════════════════════════════════════════
load_scope
show_banner

trap 'echo ""; warn "Execução interrompida. Para retomar: ./BIRD-TOOL-WEB.sh --keep-working --scope ${BIRD_SCOPE_DOMAIN}"; exit 130' INT

init_state
check_tools
check_wordlists
check_shodan
if selected_has ai; then
    check_ai
else
    AI_MODE="no"
    export BIRD_AI_ENABLED=0
fi

if [[ "$MODE" == "shodan" ]]; then
    rm -rf "${BIRD_SHODAN_CACHE:-$HOME/.cache/bird-shodan}" 2>/dev/null
fi

execute_stages

open_dashboard() {
    [[ "$OPEN_BROWSER" -eq 1 && -f dashboard/index.html ]] || return 0
    xdg-open "dashboard/index.html" 2>/dev/null &
}

case "$MODE" in
    rediscover)
        ok "Subdomínios revalidados em target.txt: $(wc -l < target.txt 2>/dev/null | tr -d ' ')"
        [[ ${#INCOMPLETE_STAGES[@]} -gt 0 ]] && exit 1
        exit 0 ;;
    dashboard|shodan)
        open_dashboard
        [[ ${#INCOMPLETE_STAGES[@]} -gt 0 ]] && exit 1
        exit 0 ;;
    ai)
        [[ ${#INCOMPLETE_STAGES[@]} -gt 0 ]] && exit 1
        exit 0 ;;
esac

echo ""
echo "══════════════════════════════════════════════════════"
echo "            BIRD TOOL WEB — FINALIZADO"
echo "══════════════════════════════════════════════════════"
echo "  Data/Hora: $(date '+%d/%m/%Y %H:%M:%S')"
echo "  Resultados: OUT-WEB-BIRD/"
echo "  Relatório:  dashboard/"
[[ ${#EXECUTED_STAGES[@]} -gt 0 ]] && echo "  Etapas executadas: ${EXECUTED_STAGES[*]}"
[[ ${#INCOMPLETE_STAGES[@]} -gt 0 ]] && echo "  Etapas pendentes:  ${INCOMPLETE_STAGES[*]}"
if [[ "$KEEP_WORKING" -eq 1 && "$RESUME_ENABLED" -eq 1 && ${#EXECUTED_STAGES[@]} -eq 0 ]]; then
    echo "  Retomada: nada a executar — as etapas selecionadas já estavam concluídas."
fi
if selected_has ai && [[ "$BIRD_AI_ENABLED" == "1" ]] && [[ "$MODE" == "normal" && "$STRICT_MODE" -eq 0 ]]; then
    echo "  IA: em segundo plano — atualize a página ao terminar"
fi
if [[ ${#INCOMPLETE_STAGES[@]} -gt 0 ]]; then
    warn "Etapas pendentes: ${INCOMPLETE_STAGES[*]}"
    warn "Corrija o motivo acima e retome com: ./BIRD-TOOL-WEB.sh --keep-working --scope $BIRD_SCOPE_DOMAIN"
    open_dashboard
    exit 1
fi
open_dashboard
exit 0
