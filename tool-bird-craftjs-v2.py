#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-CraftJS: análise estática de páginas, bundles JS, JSON, XML, CSS e source maps em escopo.

Modelo de saída (v3.2):
  * a rota é a unidade primária ("/api/v1/orders/:id?expand=");
  * o host só é preenchido quando existe evidência no próprio código
    (URL absoluta ou baseURL declarada), nunca por dedução da origem do arquivo;
  * rotas sem host são reportadas como rotas relativas e o curl usa o marcador HOST;
  * links/rotas encontrados estaticamente em HTML, JSON, XML, CSS, robots e JS
    são inventariados separadamente dos endpoints.
"""

import argparse
import hashlib
import html as html_lib
import ipaddress
import json
import math
import random
import re
import shlex
import stat
import sys
import threading
import time
from bisect import bisect_right
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urljoin, urlparse, urlunparse

try:
    import requests
    import urllib3
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[ERRO] Instale a dependência: pip install requests", file=sys.stderr)
    raise SystemExit(1)

try:
    from bs4 import BeautifulSoup
except ImportError:
    print("[ERRO] Instale a dependência: pip install beautifulsoup4", file=sys.stderr)
    raise SystemExit(1)

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    class _NoColor:
        def __getattr__(self, _name):
            return ""
    Fore = Style = _NoColor()


TOOL_VERSION = "3.2"
DEFAULT_OUTPUT = "output-craftjs.txt"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_LINKS = 20000
BACKTICK = chr(96)
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

# ---------------------------------------------------------------------------
# Classificação de arquivos
# ---------------------------------------------------------------------------

# Mídia/visual: nunca analisado por padrão (não carrega rotas úteis).
MEDIA_EXTENSIONS = {
    ".avif", ".bmp", ".gif", ".ico", ".jpeg", ".jpg", ".png", ".svg", ".webp",
    ".tif", ".tiff", ".heic", ".mp3", ".mp4", ".m4a", ".m4v", ".avi", ".mov",
    ".mkv", ".webm", ".wav", ".ogg", ".oga", ".flac", ".aac", ".wmv", ".flv",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".map.gz",
}

# Binários/documentos compactados: sem texto analisável.
BINARY_EXTENSIONS = {
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar",
    ".jar", ".war", ".ear", ".exe", ".dll", ".so", ".dylib", ".bin", ".class",
    ".pyc", ".o", ".a", ".lib", ".msi", ".deb", ".rpm", ".apk", ".ipa", ".dmg",
    ".iso", ".wasm", ".swf", ".sqlite", ".db",
}

# Tudo o que costuma carregar rota, link ou configuração.
TEXT_EXTENSIONS = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".map", ".json", ".jsonld",
    ".webmanifest", ".html", ".htm", ".xhtml", ".shtml", ".php", ".asp",
    ".aspx", ".jsp", ".do", ".action", ".txt", ".md", ".markdown", ".xml",
    ".xsl", ".xslt", ".rss", ".atom", ".svgz", ".yml", ".yaml", ".ini",
    ".conf", ".cfg", ".config", ".properties", ".env", ".csv", ".tsv", ".sql",
    ".graphql", ".gql", ".proto", ".sh", ".py", ".rb", ".pl", ".log", ".bak",
    ".old", ".save", ".orig", ".sqlite3", ".lock", ".css", ".scss", ".sass",
    ".less", ".vue", ".svelte", ".astro", ".toml", ".htaccess",
}
TEXT_EXTENSIONS.update({".well-known", ".pem", ".crt", ".key"})

JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
TARGET_LIST_EXTENSIONS = {".list", ".lst", ".urls", ".targets"}
SOURCE_MAP_EXTENSIONS = {".map"}
DOCUMENT_EXTENSIONS = TEXT_EXTENSIONS

API_PREFIXES = (
    "/api", "/rest", "/graphql", "/gql", "/rpc", "/oauth", "/auth", "/session",
    "/openid", "/.well-known", "/swagger", "/api-docs", "/openapi", "/actuator",
    "/v1/", "/v2/", "/v3/", "/v4/", "/internal/", "/admin/api", "/backend/",
    "/service/", "/services/", "/gateway/",
)

# Rotas que valem como endpoint mesmo sem prefixo de API.
INTERESTING_ROUTE_MARKERS = (
    "admin", "login", "signin", "sign-in", "logout", "auth", "oauth", "openid",
    "token", "refresh", "session", "sso", "upload", "download", "export",
    "import", "internal", "private", "debug", "config", "settings", "graphql",
    "rest", "rpc", "billing", "payment", "order", "invoice", "webhook",
    "callback", "reset", "password", "register", "invite", "profile", "account",
    "subscription", "checkout", "license", "feature-flag", "metrics", "health",
    "status", "search", "query", "report", "permission", "role", "tenant",
)

# Extensões que não são endpoints nem links úteis (assets de código/estilo).
SCRIPT_STYLE_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".scss", ".sass", ".less", ".map"}

# Origens que representam uma requisição real observada no código: a rota é
# aceita mesmo sem prefixo de API (é um pedido HTTP concreto, não um palpite).
EXTRA_HOST_SKIP = {
    "www.w3.org", "w3.org", "www.sitemaps.org", "sitemaps.org", "purl.org",
    "schema.org", "ns.adobe.com", "www.w3.org/2000/svg",
}

REAL_REQUEST_KINDS = {
    "request-call", "xml-http-request", "jquery-ajax", "websocket",
    "eventsource", "server-route", "html-form",
}

URL_KEY_NAMES = {
    "url", "uri", "href", "link", "path", "route", "endpoint", "api",
    "apiurl", "api_url", "baseurl", "base_url", "action", "src", "to",
    "redirect", "callback", "webhook", "target", "dest", "destination",
    "next", "returnurl", "return_url", "location",
}

QUERY_SECRET_RE = re.compile(
    r"(?:^|_)(?:token|key|secret|pass|password|auth|session|sig|signature|jwt|access|refresh|code)(?:$|_)",
    re.I,
)

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
HOST_SOURCE_LABEL = {
    "explicit": "URL absoluta no código",
    "html-relative": "action/href relativo resolvido pela URL do documento (semântica HTML)",
    "declared-base": "baseURL declarada no cliente",
    "declared-base-relative": "baseURL relativa declarada no cliente",
    "source-document": "origem do documento (modo --assume-source-origin)",
    "unresolved": "host não determinado",
}

FINDING_GUIDANCE = {
    "AWS Access Key": "Confirme o proprietário e valide identidade/permissões somente no ambiente autorizado; depois rotacione a chave.",
    "Google API Key": "Verifique restrições de origem, APIs habilitadas e cotas; rotacione se a chave não deveria ser pública.",
    "Google OAuth Client ID": "Identificador público por natureza; confira se os domínios autorizados no console Google estão restritos ao escopo.",
    "GitHub Token": "Valide o escopo do token de forma autorizada e revogue-o imediatamente se estiver ativo.",
    "GitLab Token": "Valide o escopo do token de forma autorizada e revogue-o imediatamente se estiver ativo.",
    "Slack Token": "Confirme workspace e escopos sem enviar mensagens; revogue o token exposto.",
    "Stripe Secret Key": "Não realize transações; confirme ambiente e rotacione a credencial no painel autorizado.",
    "OpenAI/Anthropic Key": "Trate como comprometida; verifique consumo e rotacione no provedor.",
    "Hugging Face Token": "Confirme permissões do token e rotacione no provedor.",
    "Mapbox Token": "Confira restrições de URL/cotas e rotacione se não for destinada ao cliente.",
    "Database URI": "Não conecte sem autorização explícita; remova a URI do cliente e rotacione as credenciais.",
    "JDBC Connection": "Revise host, usuário e segredo expostos; valide conectividade apenas no escopo autorizado.",
    "Webhook": "Evite publicar mensagens de teste; confirme o destino e revogue o webhook exposto.",
    "Generic Credential": "Identifique o serviço consumidor, valide o escopo e rotacione o segredo.",
    "Bearer Token": "Decodifique localmente quando aplicável, confira expiração/escopos e não reutilize fora do teste autorizado.",
    "Basic Auth em URL": "Trate a credencial como comprometida, confirme o serviço e rotacione-a.",
    "Private Key": "Trate como comprometida, remova do bundle e substitua o par de chaves.",
    "Cloud Storage": "Verifique políticas de leitura/listagem sem alterar ou enviar objetos.",
    "Admin/Debug Route": "Teste acesso e exposição de metadados sem executar ações administrativas.",
    "Debug Parameter": "Compare a resposta com e sem o parâmetro e procure informações sensíveis adicionais.",
    "CI/CD Config": "Revise o arquivo e o histórico em busca de variáveis, tokens e permissões excessivas.",
    "Filesystem Path": "Use somente como evidência de exposição; não tente acessar o caminho fora do escopo.",
    "Subdomínio relacionado": "Valide resolução, propriedade e superfície exposta do hostname.",
}
PLACEHOLDER_MARKERS = {
    "xxx", "your_", "example", "sample", "placeholder", "change_me", "changeme",
    "replace_me", "todo", "undefined", "dummy", "fake",
}
COMMON_CLIENT_RE = re.compile(
    r"^(?:api|apiClient|client|http|httpClient|request|requester|service|sdk|restClient)[A-Za-z0-9_$]*$",
    re.IGNORECASE,
)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
]

# (categoria, regex, severidade, descrição, secreto, ruído)
FINDING_PATTERNS = [
    ("AWS Access Key", re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"), "critical", "Possível identificador de credencial AWS exposto.", True, False),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "high", "Possível chave de API Google exposta.", True, False),
    ("Google OAuth Client ID", re.compile(r"\b[0-9]{10,14}-[a-z0-9]{20,40}\.apps\.googleusercontent\.com\b"), "info", "Client ID OAuth público encontrado.", False, True),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b"), "critical", "Possível token GitHub exposto.", True, False),
    ("GitLab Token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "critical", "Possível token GitLab exposto.", True, False),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b"), "high", "Possível token Slack exposto.", True, False),
    ("Stripe Secret Key", re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{24,}\b"), "critical", "Possível chave secreta Stripe exposta.", True, False),
    ("SendGrid Key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), "critical", "Possível chave SendGrid exposta.", True, False),
    ("Twilio Key", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "high", "Possível chave de API Twilio exposta.", True, False),
    ("Telegram Bot Token", re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b"), "high", "Possível token de bot Telegram exposto.", True, False),
    ("OpenAI/Anthropic Key", re.compile(r"\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,})\b"), "high", "Possível chave de API de provedor LLM exposta.", True, False),
    ("Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), "high", "Possível token Hugging Face exposto.", True, False),
    ("Mapbox Token", re.compile(r"\bpk\.[A-Za-z0-9._-]{50,}\b"), "medium", "Possível token público Mapbox encontrado.", True, False),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_.+/=-]*\b"), "high", "Token JWT encontrado no cliente.", True, False),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), "critical", "Marcador de chave privada encontrado.", True, False),
    ("Database URI", re.compile(r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|mssql|sqlserver|clickhouse|amqp)://[^\s\"'<>]+", re.I), "critical", "String de conexão de banco de dados encontrada.", True, False),
    ("JDBC Connection", re.compile(r"\bjdbc:[a-z0-9]+:[^\s\"'<>]+", re.I), "high", "String de conexão JDBC encontrada.", True, False),
    ("Webhook", re.compile(r"https://(?:hooks\.slack\.com|discord(?:app)?\.com/api/webhooks|outlook\.office\.com/webhook)/?[^\s\"'<>]*", re.I), "high", "Webhook potencialmente utilizável encontrado.", True, False),
    ("Cloud Storage", re.compile(r"(?:https?://)?(?:[a-z0-9.-]+\.s3[.-][a-z0-9.-]*\.amazonaws\.com|[a-z0-9.-]+\.blob\.core\.windows\.net|[a-z0-9.-]+\.storage\.googleapis\.com)", re.I), "medium", "Endpoint de armazenamento em nuvem encontrado.", False, False),
    ("Basic Auth em URL", re.compile(r"\bhttps?://(?P<value>[^\s/:@\"'<>]{2,80}:[^\s/@\"'<>]{3,120}@[^\s\"'<>]+)", re.I), "high", "Credencial embutida em URL encontrada.", True, False),
    ("Generic Credential", re.compile(r"""(?ix)\b(?:password|passwd|secret|client_secret|api[_-]?key|auth[_-]?token|x-api-key)[\"']?\s*[:=]\s*[\"'](?P<value>[^\"'\r\n]{6,})[\"']"""), "high", "Valor semelhante a segredo hardcoded encontrado.", True, False),
    ("Bearer Token", re.compile(r"""(?ix)\bAuthorization[\"']?\s*[:=]\s*[\"']Bearer\s+(?P<value>[^\"'\s]{8,})"""), "high", "Bearer token hardcoded encontrado.", True, False),
    ("CI/CD Config", re.compile(r"(?:\.gitlab-ci\.ya?ml|Jenkinsfile|\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml|bitbucket-pipelines\.ya?ml)", re.I), "medium", "Referência a arquivo de pipeline encontrada.", False, True),
    ("Admin/Debug Route", re.compile(r"(?:/actuator(?:/[^\"'\s]*)?|/server-status|/console|/swagger-ui(?:/[^\"'\s]*)?|/graphql|/phpinfo\.php|/env)\b", re.I), "medium", "Rota administrativa, de documentação ou debug encontrada.", False, False),
    ("Debug Parameter", re.compile(r"[?&](?:debug=true|test=1|admin=1|show_errors=true)\b", re.I), "medium", "Parâmetro que pode alterar o fluxo ou habilitar debug.", False, False),
    ("Filesystem Path", re.compile(r"(?:/(?:var/www|home|usr/local)/[A-Za-z0-9_./-]+|[C-Z]:\\[A-Za-z0-9_ .\\-]+)"), "low", "Possível caminho absoluto do sistema de arquivos encontrado.", False, True),
    ("Email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "info", "Endereço de e-mail encontrado.", False, True),
    ("IPv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "info", "Endereço IPv4 encontrado.", False, True),
]
NOISE_CATEGORIES = {"Email", "Filesystem Path", "CI/CD Config", "Google OAuth Client ID", "Subdomínio relacionado"}


def is_noise_finding(category):
    return category in NOISE_CATEGORIES or category.startswith("IPv4")


# ---------------------------------------------------------------------------
# Modelos
# ---------------------------------------------------------------------------

@dataclass
class ScanItem:
    locator: str
    context_url: str | None = None
    depth: int = 0
    local: bool = False


@dataclass
class Endpoint:
    method: str
    url: str
    raw: str
    kind: str
    confidence: str
    source: str
    body_fields: tuple[str, ...] = ()
    auth_hint: bool = False
    dynamic: bool = False
    sources: set[str] = field(default_factory=set)
    route: str = ""
    host: str = ""
    scheme: str = ""
    host_source: str = ""
    query_params: tuple[str, ...] = ()
    path_params: tuple[str, ...] = ()
    headers_hint: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    group: str = ""
    schemes: set[str] = field(default_factory=set)
    status: int = 0

    def __post_init__(self):
        if not self.sources:
            self.sources.add(self.source)
        if not self.route:
            self.route = route_part_of(self.url)
        if not self.path_params:
            self.path_params = tuple(
                dict.fromkeys(re.findall(r":([A-Za-z0-9_]+)", self.route.split("?", 1)[0]))
            )
        if not self.query_params:
            query = self.route.split("?", 1)[1] if "?" in self.route else ""
            self.query_params = tuple(dict.fromkeys(parse_qs_keys(query)))
        if not self.references:
            self.references = (self.source,)
        if not self.group:
            self.group = "api" if (self.host or looks_like_api(self.route)) else "page"
        if self.host and self.scheme:
            self.schemes.add(self.scheme)


@dataclass
class LinkItem:
    value: str
    kind: str
    source: str
    external: bool = False
    sources: set[str] = field(default_factory=set)

    def __post_init__(self):
        if not self.sources:
            self.sources.add(self.source)


@dataclass
class Finding:
    category: str
    value: str
    severity: str
    description: str
    secret: bool
    sources: set[str] = field(default_factory=set)
    noise: bool = False
    references: tuple[str, ...] = ()

    def __post_init__(self):
        if not self.sources:
            self.sources.add("")


@dataclass
class FetchResult:
    text: str
    status: int
    final_url: str
    content_type: str
    truncated: bool
    size: int


@dataclass
class ScanTiming:
    source: str
    status: str
    download_seconds: float = 0.0
    analysis_seconds: float = 0.0
    discovery_seconds: float = 0.0
    total_seconds: float = 0.0
    size: int = 0


# ---------------------------------------------------------------------------
# Utilidades de texto e JS
# ---------------------------------------------------------------------------

def clean_whitespace(value):
    return re.sub(r"\s+", " ", value or "").strip()


def is_placeholder(value):
    lowered = value.lower()
    return (
        any(marker in lowered for marker in PLACEHOLDER_MARKERS)
        or len(set(value)) < 3
        or value in {"null", "true", "false"}
    )


def is_likely_secret(value):
    """Descarta rótulos de interface e mantém valores com formato de segredo."""
    value = clean_whitespace(value)
    lowered = value.lower()
    ui_markers = (
        "nova senha", "confirmar senha", "redefinir senha", "recuperar senha",
        "new password", "confirm password", "reset password", "forgot password",
        "contraseña", "mot de passe", "password originale", "password predefinita",
        "clique aqui", "click here", "verifique seu e-mail", "check your email",
    )
    if any(marker in lowered for marker in ui_markers):
        return False
    if len(value) < 6 or len(value) > 512 or len(value.split()) > 3:
        return False
    if re.fullmatch(r"[\wÀ-ÿ -]+", value) and not re.search(r"\d", value):
        return False
    counts = Counter(value)
    entropy = -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())
    token_shape = bool(re.search(r"[A-Z]", value) and re.search(r"[a-z]", value) and re.search(r"[0-9_./+=:@$!-]", value))
    return token_shape or entropy >= 3.2


def looks_secretish(value):
    if not value or len(value) < 12:
        return False
    if len(value) > 40:
        return True
    if re.fullmatch(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_./+=-]*", value):
        return True
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{28,}", value) and bool(re.search(r"[0-9]", value)) and bool(re.search(r"[A-Za-z]", value)):
        return True
    return False


def has_unresolved_url_syntax(value):
    decoded = unquote(unquote(value)).lower()
    return any(marker in decoded for marker in ("{{", "}}", "${", "'+", "\"+", ".concat(", "<%", "%7b%7b", "[object"))


def mask_secret(value):
    if len(value) <= 10:
        return value[:2] + "…" + value[-2:] if len(value) > 4 else "••••"
    return value[:5] + "…" + value[-4:]


def decode_js_string(value):
    value = re.sub(r"\\+/", "/", value)
    value = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)
    value = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), value)
    replacements = {
        r"\n": "\n", r"\r": "\r", r"\t": "\t", r"\'": "'", r'\"': '"',
        "\\\\" + BACKTICK: BACKTICK, r"\\": "\\",
    }
    for escaped, decoded in replacements.items():
        value = value.replace(escaped, decoded)
    return value


def extract_balanced(text, open_index, opener="(", closer=")"):
    if open_index >= len(text) or text[open_index] != opener:
        return None, open_index
    depth = 0
    quote = None
    escaped = False
    index = open_index
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif quote == BACKTICK and char == "$" and next_char == "{":
                nested, end = extract_balanced(text, index + 1, "{", "}")
                if nested is None:
                    return None, index
                index = end
                continue
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ('"', "'", BACKTICK):
            quote = char
        elif char == "/" and next_char == "/":
            newline = text.find("\n", index + 2)
            index = len(text) if newline == -1 else newline
            continue
        elif char == "/" and next_char == "*":
            end_comment = text.find("*/", index + 2)
            index = len(text) if end_comment == -1 else end_comment + 2
            continue
        elif char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return text[open_index + 1:index], index + 1
        index += 1
    return None, index


def split_top_level(text, delimiter=","):
    parts, stack = [], []
    start = index = 0
    quote = None
    escaped = False
    pairs = {"(": ")", "[": "]", "{": "}"}
    while index < len(text):
        char = text[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ('"', "'", BACKTICK):
            quote = char
        elif char in pairs:
            stack.append(pairs[char])
        elif stack and char == stack[-1]:
            stack.pop()
        elif not stack and text.startswith(delimiter, index):
            parts.append(text[start:index].strip())
            index += len(delimiter)
            start = index
            continue
        index += 1
    parts.append(text[start:].strip())
    return parts


def read_expression(text, start, delimiters=(";", "\n", ","), max_chars=8192):
    stack = []
    quote = None
    escaped = False
    pairs = {"(": ")", "[": "]", "{": "}"}
    index = start
    limit = min(len(text), start + max_chars)
    while index < limit:
        char = text[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ('"', "'", BACKTICK):
            quote = char
        elif char in pairs:
            stack.append(pairs[char])
        elif stack and char == stack[-1]:
            stack.pop()
        elif not stack and char in ")}]":
            break
        elif not stack and char in delimiters:
            break
        index += 1
    return text[start:index].strip(), index


def iter_js_strings(text, max_length=2048):
    """Itera strings JS em tempo linear com a posição inicial (base 0)."""
    index, text_length = 0, len(text)
    while index < text_length:
        quote = text[index]
        if quote not in ('"', "'", BACKTICK):
            index += 1
            continue
        start = index + 1
        index = start
        escaped = False
        while index < text_length:
            char = text[index]
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                if index - start <= max_length:
                    yield quote, text[start:index], start
                index += 1
                break
            elif char in "\r\n" and quote != BACKTICK:
                # Não é uma string válida; retome após a quebra para não
                # engolir o restante do bundle.
                index += 1
                break
            index += 1


def strip_wrapping_parentheses(expression):
    expression = expression.strip()
    while expression.startswith("(") and expression.endswith(")"):
        inner, end = extract_balanced(expression, 0)
        if inner is None or end != len(expression):
            break
        expression = inner.strip()
    return expression


_LINE_INDEX_CACHE: dict[int, tuple[str, list[int]]] = {}


def _line_positions(content):
    """Cacheia as posições de quebra de linha por objeto de conteúdo (evita O(n) por chamada)."""
    entry = _LINE_INDEX_CACHE.get(id(content))
    if entry is not None and entry[0] is content:
        return entry[1]
    positions = [match.start() for match in re.finditer("\n", content)]
    if len(_LINE_INDEX_CACHE) > 8:
        _LINE_INDEX_CACHE.clear()
    _LINE_INDEX_CACHE[id(content)] = (content, positions)
    return positions


def source_line(content, position):
    try:
        position = max(0, int(position))
    except (TypeError, ValueError):
        return 0
    return bisect_right(_line_positions(content), position) + 1


def source_reference(source, content, position):
    line = source_line(content, position)
    return f"{source}#L{line}" if line else source


# ---------------------------------------------------------------------------
# Rotas: normalização, limpeza e resolução de host
# ---------------------------------------------------------------------------

DYNAMIC_PATTERNS = (
    re.compile(r"\$\{[^{}]{0,200}\}"),
    re.compile(r"\{\{[^{}]{0,200}\}\}"),
    re.compile(r"\{[^{}]{0,200}\}"),
    re.compile(r"<[^<>]{1,60}>"),
)
MIME_LIKE_RE = re.compile(
    r"^(?:application|text|image|audio|video|font|multipart|message|model|charset)"
    r"\s*/\s*[a-z0-9.+\-]+\s*(?:;|$)",
    re.I,
)
# Caracteres/trechos que denunciam seletor CSS, expressão JS ou URL colada:
# nunca fazem parte de uma rota de API.
JUNK_PATH_RE = re.compile(
    r"""[(),;\[\]{}<>"'\\]|:\s*nth-|:\s*not\(|:\s*is\(|:\s*where\(|:\s*has\(|https?:/|\s"""
)
# Caminhos de infraestrutura/administração revelados por fuzz ou por configuração:
# são achados do fuzz, não endpoints da aplicação.
INFRA_PATH_RE = re.compile(
    r"^/*(?:"
    r"actuator(?:/|$)|server-status|server-info|phpinfo(?:\.php)?|php-fpm-status|nginx_status|"
    r"metrics|prometheus|healthz?|health/(?:live|ready)|livez|readyz|startup|diagnostics|"
    r"\.env(?:\.[a-z]+)?$|\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$)|\.DS_Store|"
    r"swagger(?:-ui)?(?:[./]|$)|v[23]/api-docs|api-docs|openapi(?:\.json|\.ya?ml)?$|redoc|"
    r"graphiql|jolokia|elmah\.axd|trace\.axd|web\.config|appsettings(?:\.\w+)?\.json|"
    r"package\.json|composer\.(?:json|lock)|requirements\.txt|Dockerfile|docker-compose\.ya?ml|"
    r"\.aws/|\.ssh/|id_rsa|id_dsa|server\.key|private\.key|cert\.pem|crossdomain\.xml|"
    r"wp-config\.php|\.htaccess|\.htpasswd|wp-json(?:/|$)|xmlrpc\.php|adminer(?:\.php)?|"
    r"phpmyadmin|pma(?:/|$)"
    r")",
    re.I,
)


def url_from_mirror_path(path_str):
    """Deriva a URL original de um arquivo dentro de <harvest>/mirror/<origem>/<host>/..."""
    parts = Path(str(path_str)).parts
    if "mirror" not in parts:
        return ""
    index = parts.index("mirror")
    rest = parts[index + 1:]
    if len(rest) < 2:
        return ""
    origin_dir, host_part = rest[0], unquote(rest[1])
    scheme = "https" if origin_dir.startswith("https") else "http"
    tail = "/".join(unquote(part) for part in rest[2:])
    if tail.endswith("index.html"):
        tail = tail[: -len("index.html")]
    return f"{scheme}://{host_part}/{tail}".rstrip("/")


def is_infra_path(route):
    """Verdadeiro para caminhos de infraestrutura/admin descobertos por fuzz ou config."""
    path = (route or "").split("?", 1)[0].lstrip("/")
    return bool(INFRA_PATH_RE.match(path))


BARE_BASE_RE = re.compile(
    r"^/(?:api|rest|graphql|gql|rpc|oauth|session|auth|backend|service|services|"
    r"gateway|internal|admin|v\d+)(?:/v\d+)?$",
    re.I,
)
TRAILING_PATH_RE = re.compile(r"[,;:=+&@!$|^~\]\[)(]+$")


def param_name(value):
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value or "")).strip("_")
    if not name or name.isdigit() or len(name) > 40:
        return "id"
    return name


def normalize_dynamic_segments(value):
    if not value:
        return value
    value = value.replace("%7B", "{").replace("%7b", "{").replace("%7D", "}").replace("%7d", "}")

    def replace(match):
        token = match.group(0)
        inner = token
        for opener, closer in (("${", "}"), ("{{", "}}"), ("{", "}"), ("<", ">")):
            if inner.startswith(opener) and inner.endswith(closer) and len(inner) >= len(opener) + len(closer):
                inner = inner[len(opener):len(inner) - len(closer)]
                break
        # usa o último segmento do identificador: ${user.profile.id} -> :id
        leaf = re.split(r"[.\s\[\]()]+", inner.strip())[-1] if inner.strip() else ""
        return ":" + param_name(leaf)

    for _ in range(3):
        previous = value
        for pattern in DYNAMIC_PATTERNS:
            value = pattern.sub(replace, value)
        if value == previous:
            break
    return value


def split_absolute(value):
    match = re.match(r"^(https?|wss?)://([^/?#]+)(.*)$", value, re.I)
    if match:
        return match.group(1).lower(), match.group(2).lower(), match.group(3) or "/"
    if value.startswith("//"):
        match = re.match(r"^//([^/?#]+)(.*)$", value)
        if match:
            return "https", match.group(1).lower(), match.group(2) or "/"
    return "", "", value


def clean_query(query, max_params=8):
    if not query:
        return ""
    pairs, seen = [], set()
    for chunk in query.split("&"):
        chunk = chunk.strip()
        if not chunk:
            continue
        key, _, value = chunk.partition("=")
        key = re.sub(r"[^A-Za-z0-9_.\[\]-]", "", unquote(key))
        if not key or key in seen:
            continue
        seen.add(key)
        value = value.split("#", 1)[0]
        if re.match(r"^[:$]|\$\{|\{\{", value):
            value = ""
        elif QUERY_SECRET_RE.search(key) or looks_secretish(value) or re.search(r"[<>{}\"'\\\s]", value):
            value = ""
        elif len(value) > 40:
            value = value[:40]
        pairs.append(f"{key}={value}" if value or "=" in chunk else key)
        if len(pairs) >= max_params:
            break
    return "&".join(pairs)


def normalize_path(path, allow_root=False):
    """Converte uma expressão já resolvida em rota limpa. Retorna None se inválida."""
    path = normalize_dynamic_segments(path)
    path = path.replace("\\", "/")
    path = path.split("#", 1)[0].split("?", 1)[0]
    if not path and allow_root:
        path = "/"
    path = re.sub(r";(?:jsessionid|phpsessid|sid)=[^/?#;]*", "", path, flags=re.I)
    path = re.sub(r"/{2,}", "/", path)
    if not path.startswith("/"):
        if "/" not in path:
            return None
        path = "/" + path.lstrip("./")
    path = TRAILING_PATH_RE.sub("", path)
    if path != "/":
        path = path.rstrip("/") or "/"
    if re.search(r"[{}\"'<>\\\s\x00-\x1f]", path):
        return None
    if "%" in path and not re.fullmatch(r"(?:[^%]|%[0-9A-Fa-f]{2})*", path):
        return None
    if len(path) > 700 or path.count("/") > 18:
        return None
    if path in {"/", ""}:
        if not allow_root:
            return None
        path = "/"
    if path.startswith("/.") or path.startswith("/@"):
        return None
    if JUNK_PATH_RE.search(path):
        return None
    return path


def clean_route(value, max_length=1024):
    """Limpa um candidato e devolve URL absoluta (com host) ou rota com host omitido."""
    if not value or not isinstance(value, str):
        return None
    value = html_lib.unescape(str(value))
    if len(value) > max_length * 3:
        return None
    value = value.strip()
    if not value:
        return None
    value = value.replace("\\/", "/")
    value = decode_js_string(value)
    value = value.strip().strip("\"'`")
    lowered = value.lower()
    if lowered.startswith(("data:", "javascript:", "mailto:", "tel:", "blob:", "about:", "chrome:", "file:", "#")):
        return None
    # Sintaxe de template não resolvida por outro motor (ex.: Python/JSP).
    if "<%" in value or "%>" in value or ".concat(" in value or "[object " in value:
        return None
    # Valores que parecem MIME/constante e não rota (application/json, text/html...).
    if MIME_LIKE_RE.match(value):
        return None
    # corta em caracteres que denunciam scraping (espaço, aspas, tags)
    value = re.split(r"[\s\"'`<>\\\x00-\x1f]", value)[0]
    if not value:
        return None
    scheme, host, rest = split_absolute(value)
    # A query é separada ANTES de converter placeholders: ${x} dentro de valor
    # de query não é parâmetro de rota.
    path_part, _, query = rest.split("#", 1)[0].partition("?")
    path = normalize_path(path_part, allow_root=bool(host))
    if path is None:
        return None
    query = clean_query(query)
    if host:
        if not re.fullmatch(r"[a-z0-9.\-:\[\]]+", host):
            return None
        return f"{scheme}://{host}{path}" + (f"?{query}" if query else "")
    return path + (f"?{query}" if query else "")


def route_part_of(value):
    scheme, host, rest = split_absolute(value or "")
    return rest or "/"


def parse_qs_keys(query):
    if not query:
        return []
    keys = []
    for chunk in query.split("&"):
        key = chunk.split("=", 1)[0]
        if key:
            keys.append(key)
    return keys


def join_route(base_route, route):
    base_route = (base_route or "").strip()
    if not base_route or base_route == "/":
        return route
    if not route.startswith("/"):
        route = "/" + route
    base = base_route.rstrip("/")
    if route == base or route.startswith(base + "/"):
        return route
    return base + route


def resolve_candidate(candidate, document_url=None, declared_base=None, assume_origin=False):
    """Resolve um candidato preservando a rota e sem inventar host.

    A rota final é validada (nunca sobra '/:param' isolado nem lixo de seletor),
    e o host só aparece quando o próprio código o revela.
    """
    route_value = clean_route(candidate)
    if not route_value and declared_base:
        bare = str(candidate or "").strip().strip("\"'`")
        if re.fullmatch(r"[A-Za-z0-9_.~-]{3,64}", bare):
            route_value = clean_route("/" + bare)
    if not route_value:
        return None
    scheme, host, path_part = split_absolute(route_value)
    if host:
        if not re.fullmatch(r"[a-z0-9.\-:\[\]]+", host):
            return None
        if is_dynamic_only(path_part):
            return None
        return {
            "route": path_part,
            "host": host,
            "scheme": scheme,
            "host_source": "explicit",
            "url": f"{scheme}://{host}{path_part}",
        }
    base_value = clean_route(declared_base) if declared_base else None
    if base_value:
        base_scheme, base_host, base_path = split_absolute(base_value)
        already_rooted = (
            path_part.startswith("/")
            and looks_like_api(path_part)
            and base_path not in {"", "/"}
            and not (path_part == base_path.rstrip("/") or path_part.startswith(base_path.rstrip("/") + "/"))
        )
        merged = path_part if already_rooted else join_route(base_path, path_part)
        if is_dynamic_only(merged):
            return None
        if base_host:
            return {
                "route": merged,
                "host": base_host,
                "scheme": base_scheme,
                "host_source": "declared-base",
                "url": f"{base_scheme}://{base_host}{merged}",
            }
        return {
            "route": merged,
            "host": "",
            "scheme": "",
            "host_source": "declared-base-relative",
            "url": merged,
        }
    if assume_origin and document_url:
        parsed = urlparse(document_url)
        if parsed.netloc:
            active = parsed.scheme if parsed.scheme in {"http", "https"} else "https"
            return {
                "route": path_part,
                "host": parsed.netloc.lower(),
                "scheme": active,
                "host_source": "source-document",
                "url": f"{active}://{parsed.netloc.lower()}{path_part}",
            }
    if is_dynamic_only(path_part):
        return None
    return {"route": path_part, "host": "", "scheme": "", "host_source": "unresolved", "url": path_part}


def looks_like_api(candidate, contextual=False):
    value = (candidate or "").strip()
    if not value or len(value) > 2048:
        return False
    lowered = value.lower()
    if lowered.startswith(("data:", "javascript:", "mailto:", "tel:", "#")):
        return False
    path = lowered.split("?", 1)[0]
    if not path:
        return False
    extension = Path(path).suffix.lower()
    if extension and (extension in MEDIA_EXTENSIONS or extension in BINARY_EXTENSIONS or extension in SCRIPT_STYLE_EXTENSIONS):
        return False
    if any(prefix in path for prefix in API_PREFIXES):
        return True
    if re.search(r"/v[1-9](?:/|$)", path):
        return True
    if contextual:
        if re.search(r"(?:https?|wss?)://", value, re.I):
            return True
        if re.search(r":(?:[a-z_][a-z0-9_]*)", path):
            return True
        return "/" in path
    return False


def enclosing_object(content, position, limit=4096):
    """Retorna o corpo do objeto literal que envolve a posição, se houver."""
    start = max(0, position - limit)
    open_index = content.rfind("{", start, position)
    if open_index == -1:
        return ""
    body, end = extract_balanced(content, open_index, "{", "}")
    if body is None or position > end:
        return ""
    return body


def link_is_worth_it(route):
    """Descarta fragmentos de string ('/ping', '/x') do inventário de links."""
    path = (route or "").split("?", 1)[0]
    segments = [segment for segment in path.split("/") if segment]
    if not segments:
        return False
    if JUNK_PATH_RE.search(path) or is_dynamic_only(path):
        return False
    if len(segments) >= 2:
        return True
    if "?" in route or re.search(r":(?:[A-Za-z0-9_]+)", path):
        return True
    return is_interesting_route(path)


# Parâmetros de rota que existem de fato em APIs. Serve de âncora: fora do léxico,
# o nome precisa parecer um parâmetro (curto, sem cara de função e não declarado
# como variável no próprio arquivo).
PARAM_LEXICON = {
    "id", "uuid", "guid", "slug", "key", "code", "hash", "token", "secret", "nonce",
    "name", "username", "email", "phone", "document", "cpf", "cnpj",
    "page", "pagesize", "limit", "offset", "size", "count", "index", "cursor",
    "type", "kind", "status", "state", "stage", "step", "action", "operation", "mode",
    "lang", "locale", "language", "version", "revision", "format", "encoding",
    "file", "filename", "path", "url", "uri", "host", "domain", "origin",
    "query", "q", "s", "search", "term", "keyword", "keywords", "filter", "sort", "order",
    "start", "end", "from", "to", "date", "time", "year", "month", "day", "since", "until",
    "after", "before", "range", "period", "interval", "timezone", "tz",
    "role", "roles", "group", "team", "tenant", "organization", "org", "company",
    "user", "account", "member", "owner", "author", "customer", "client", "agent",
    "project", "workspace", "space", "board", "list", "item", "entry", "record",
    "product", "sku", "category", "collection", "brand", "variant", "attribute",
    "order", "cart", "checkout", "payment", "invoice", "transaction", "subscription",
    "plan", "price", "coupon", "discount", "voucher", "promo", "currency",
    "report", "dashboard", "metric", "chart", "export", "import", "job", "task", "run",
    "build", "batch", "session", "device", "app", "site", "region", "zone", "node",
    "cluster", "environment", "env", "channel", "source", "medium", "campaign",
    "notification", "message", "comment", "post", "article", "page", "media", "asset",
    "attachment", "image", "video", "document", "folder", "directory", "file",
    "ticket", "case", "claim", "policy", "contract", "reservation", "booking",
    "patient", "clinic", "doctor", "student", "course", "class", "lesson", "exam",
}
MINIFIED_DENY = {
    "n", "e", "t", "i", "o", "r", "s", "a", "b", "c", "d", "f", "g", "h", "j", "k",
    "l", "m", "p", "q", "u", "v", "w", "x", "y", "z", "bi", "tr", "el", "fi", "si",
    "ti", "ni", "co", "re", "in", "ex", "fn", "cb", "ctx", "req", "res", "cfg", "opt",
    "obj", "val", "idx", "len", "tmp", "ref", "evt", "err", "doc", "win", "loc",
}
SYMBOL_RE = (
    re.compile(r"\bfunction\s+([A-Za-z_$][\w$]{2,})"),
    re.compile(r"\bclass\s+([A-Za-z_$][\w$]{2,})"),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{2,})\s*="),
    re.compile(r"\b([A-Za-z_$][\w$]{2,})\s*[:=]\s*(?:async\s*)?(?:function|\()"),
    re.compile(r"\bimport\s*\{([^}]{1,600})\}", re.I),
    re.compile(r"\bimport\s+\(?\s*\{[^}]{0,400}?\}\s*=\s*await", re.I),
)


def collect_symbols(content, limit=4000):
    """Identificadores declarados/importados no arquivo: se um 'param' é um deles,
    ele veio de código minificado, não de uma rota."""
    symbols = set()
    for pattern in SYMBOL_RE:
        for match in pattern.finditer(content):
            group = match.group(1)
            for piece in re.split(r"[,{}]", group):
                piece = piece.strip()
                if not piece:
                    continue
                name = piece.split(":")[0].strip().strip("\"'` ")
                if re.fullmatch(r"[A-Za-z_$][\w$]{1,40}", name):
                    symbols.add(name)
                alias = piece.split(":")[-1].strip().strip("\"'` ")
                if re.fullmatch(r"[A-Za-z_$][\w$]{1,40}", alias):
                    symbols.add(alias)
            if len(symbols) >= limit:
                return symbols
    return symbols


def is_plausible_param(name, symbols=()):
    """Decide se ':nome' pode ser parâmetro de rota ou é resíduo de minificação."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,39}", name):
        return False
    if name in PARAM_LEXICON:
        return True
    if name in MINIFIED_DENY or name.lower() in MINIFIED_DENY:
        return False
    if symbols and name in symbols:
        return False
    if len(name) <= 2:
        return False
    if len(name) > 10 and sum(1 for char in name if char.isupper()) >= 2:
        return False
    return True


def route_params_plausible(route, symbols=()):
    path = (route or "").split("?", 1)[0]
    for segment in path.split("/"):
        if not segment.startswith(":"):
            continue
        if not is_plausible_param(segment[1:], symbols):
            return False
    return True


def is_dynamic_only(route):
    """'/:id' isolado é ruído: não há segmento literal indicando um recurso."""
    path = (route or "").split("?", 1)[0]
    segments = [segment for segment in path.split("/") if segment]
    return len(segments) == 1 and segments[0].startswith(":")


def is_fuzzing_route(route):
    """Rota útil para wordlist de fuzzing: começa em /, sem asset, sem lixo."""
    path = (route or "").split("?", 1)[0]
    if not path.startswith("/") or len(path) > 300 or not is_analyzable_path(path):
        return False
    if path == "/" or is_dynamic_only(path) or path.startswith("/@") or JUNK_PATH_RE.search(path):
        return False
    if BARE_BASE_RE.match(path.rstrip("/")):
        return False
    return True


def fuzz_variant(route):
    """Troca cada :param por FUZZ para uso direto em ffuf/wfuzz."""
    return re.sub(r":[A-Za-z0-9_]+", "FUZZ", route or "")


def literal_is_endpoint(route):
    """Decide se uma rota encontrada como string isolada merece virar endpoint.

    Evita fragmentos de concatenação ('/orders', '/ping') e bases soltas ('/api/v1').
    """
    path = (route or "").split("?", 1)[0]
    segments = [segment for segment in path.split("/") if segment]
    if not segments:
        return False
    if not is_analyzable_path(path) or JUNK_PATH_RE.search(path) or is_dynamic_only(path):
        return False
    if BARE_BASE_RE.match(path.rstrip("/")):
        return False
    if looks_like_api(route) and len(segments) >= 2:
        return True
    if re.search(r":(?:[A-Za-z0-9_]+)", path) and len(segments) >= 2:
        return True
    if is_interesting_route(path) and len(segments) >= 2:
        return True
    return False


def is_interesting_route(path):
    lowered = (path or "").lower().split("?", 1)[0]
    return any(marker in lowered for marker in INTERESTING_ROUTE_MARKERS)


def is_analyzable_path(path):
    """Falso para mídia, binários e assets de código/estilo: não entram no inventário de links."""
    suffix = Path((path or "").split("?", 1)[0]).suffix.lower()
    if suffix in MEDIA_EXTENSIONS or suffix in BINARY_EXTENSIONS or suffix in SCRIPT_STYLE_EXTENSIONS:
        return False
    return True


# ---------------------------------------------------------------------------
# Avaliação de expressões JS
# ---------------------------------------------------------------------------

def template_value(template, constants, origin):
    def replace(match):
        expression = match.group(1).strip()
        resolved = evaluate_expression(expression, constants, origin, allow_placeholder=False)
        if resolved is not None:
            return resolved
        leaf = re.split(r"[.\s\[\]()]+", expression)[-1] if expression else ""
        return ":" + param_name(leaf)
    return re.sub(r"\$\{(.*?)\}", replace, template, flags=re.DOTALL)


def evaluate_expression(expression, constants, origin, allow_placeholder=True):
    expression = strip_wrapping_parentheses(clean_whitespace(expression))
    if not expression:
        return None
    plus_parts = split_top_level(expression, "+")
    if len(plus_parts) > 1:
        values = [evaluate_expression(part, constants, origin, True) for part in plus_parts]
        return "".join(values) if all(value is not None for value in values) else None
    fallback_parts = split_top_level(expression, "||")
    if len(fallback_parts) > 1:
        for part in fallback_parts:
            resolved = evaluate_expression(part, constants, origin, allow_placeholder=False)
            if resolved and not resolved.startswith(":"):
                return resolved
        return evaluate_expression(fallback_parts[-1], constants, origin, allow_placeholder)
    if len(expression) >= 2 and expression[0] in ('"', "'", BACKTICK) and expression[-1] == expression[0]:
        # A concatenação já foi tratada acima; sobrou uma string única.
        body = decode_js_string(expression[1:-1])
        return template_value(body, constants, origin) if expression[0] == BACKTICK else body
    if re.match(r"^new\s+URL\s*\(", expression):
        open_index = expression.find("(")
        arguments_text, end = extract_balanced(expression, open_index)
        if arguments_text is not None and not expression[end:].strip():
            arguments = split_top_level(arguments_text)
            route = evaluate_expression(arguments[0], constants, origin) if arguments else None
            base = evaluate_expression(arguments[1], constants, origin) if len(arguments) > 1 else origin
            if route and base:
                return urljoin(base.rstrip("/") + "/", route)
    concat_match = re.fullmatch(r"(.+)\.concat\((.*)\)", expression, re.DOTALL)
    if concat_match:
        base_value = evaluate_expression(concat_match.group(1), constants, origin, True)
        arguments = [
            evaluate_expression(part, constants, origin, True)
            for part in split_top_level(concat_match.group(2))
        ]
        if base_value is not None and all(value is not None for value in arguments):
            return base_value + "".join(arguments)
    join_match = re.fullmatch(r"\[(.*)\]\.join\(\s*([\"'])(.*?)\2\s*\)", expression, re.DOTALL)
    if join_match:
        values = [evaluate_expression(part, constants, origin) for part in split_top_level(join_match.group(1))]
        if all(value is not None for value in values):
            return join_match.group(3).join(values)
    if expression in {"window.location.origin", "location.origin", "document.location.origin"}:
        return origin
    if expression in constants:
        return constants[expression]
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expression):
        return ":" + param_name(expression) if allow_placeholder else None
    if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+", expression):
        if any(marker in expression for marker in ("process.env", "import.meta.env", "window.__ENV")):
            return None
        leaf = expression.rsplit(".", 1)[-1]
        return ":" + param_name(leaf) if allow_placeholder else None
    return None


def extract_constants(content, origin):
    assignments = []
    for match in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", content):
        expression, _ = read_expression(content, match.end(), delimiters=(";", "\n"))
        if expression:
            assignments.append((match.group(1), expression))
    constants = {}
    for _ in range(5):
        changed = False
        for name, expression in assignments:
            value = evaluate_expression(expression, constants, origin, False)
            if value is not None and constants.get(name) != value:
                constants[name] = value
                changed = True
        if not changed:
            break
    for match in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{", content):
        open_index = content.find("{", match.start())
        body, _ = extract_balanced(content, open_index, "{", "}")
        if body is None:
            continue
        for part in split_top_level(body):
            prop = re.match(r"\s*([A-Za-z_$][\w$]*)\s*:\s*(.*)", part, re.DOTALL)
            if prop:
                value = evaluate_expression(prop.group(2), constants, origin, False)
                if value is not None:
                    constants[f"{match.group(1)}.{prop.group(1)}"] = value
    return constants


def object_property(expression, names):
    expression = expression.strip()
    if expression.startswith("{"):
        object_body, end = extract_balanced(expression, 0, "{", "}")
        if object_body is not None and not expression[end:].strip():
            expression = object_body
    wanted = {name.lower() for name in names}
    for part in split_top_level(expression):
        match = re.match(r"\s*[\"']?([A-Za-z_$][\w$-]*)[\"']?\s*:\s*(.*)", part, re.DOTALL)
        if match and match.group(1).lower() in wanted:
            return match.group(2).strip()
    return None


def extract_object_body(expression):
    expression = expression.strip()
    if re.match(r"(?:JSON\.)?stringify\s*\(", expression):
        body, _ = extract_balanced(expression, expression.find("("))
        expression = body or expression
    open_index = expression.find("{")
    if open_index == -1:
        return ()
    body, _ = extract_balanced(expression, open_index, "{", "}")
    if body is None:
        return ()
    fields, ignored = [], {"headers", "method", "url", "params", "signal", "credentials", "mode"}
    for part in split_top_level(body):
        match = re.match(r"\s*[\"']?([A-Za-z_$][\w$-]*)[\"']?\s*(?::|,|$)", part)
        if match and match.group(1).lower() not in ignored:
            fields.append(match.group(1))
    return tuple(dict.fromkeys(fields[:15]))


def extract_header_hints(text):
    hints = []
    lowered = (text or "").lower()
    for name in ("authorization", "x-api-key", "x-csrf-token", "x-xsrf-token", "x-auth-token", "apikey", "x-tenant-id"):
        if name in lowered:
            hints.append(name)
    return tuple(dict.fromkeys(hints))


# ---------------------------------------------------------------------------
# Extrator JavaScript
# ---------------------------------------------------------------------------

class JavaScriptExtractor:
    CALL_PATTERN = re.compile(
        r"""(?ix)(?P<callee>
            fetch |
            axios(?:\.(?:get|post|put|patch|delete|head|options|request))? |
            ky(?:\.(?:get|post|put|patch|delete|head))? |
            (?:this\.)?\$?http\.(?:get|post|put|patch|delete|head|options) |
            request |
            [A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\??\.(?:get|post|put|patch|delete|head|options)
        )\s*\("""
    )
    ROUTER_PATTERN = re.compile(
        r"\b(?P<router>app|router|server|fastify)\.(?P<method>get|post|put|patch|delete|head|options|all)\s*\(",
        re.I,
    )
    XHR_PATTERN = re.compile(r"\.open\s*\(", re.I)
    AJAX_PATTERN = re.compile(r"(?:\$\.ajax|jQuery\.ajax)\s*\(", re.I)
    STREAM_PATTERN = re.compile(r"new\s+(?P<kind>WebSocket|EventSource)\s*\(", re.I)
    NAVIGATION_PATTERN = re.compile(
        r"""(?ix)(?:location\.(?:href|assign|replace)\s*[=(]|window\.open\s*\(|router\.(?:push|replace)\s*\(|
            \bnavigate\s*\(|\bredirect\s*\(|\bhistory\.pushState\s*\()\s*[\"'`](?P<url>[^\"'`\s]{1,512})""",
    )
    ABSOLUTE_URL_PATTERN = re.compile(r"(?:https?|wss?)://[^\s\"'<>`\\]{1,512}", re.I)

    def __init__(self, scope_domain=""):
        self.scope_domain = (scope_domain or "").lower().rstrip(".")

    # -- API pública -------------------------------------------------------
    def extract(self, content, source_url, document_url=None, assume_origin=False):
        document_url = document_url or source_url
        origin = self._origin(document_url)
        constants = extract_constants(content, origin) if re.search(r"\b(?:const|let|var)\s+[A-Za-z_$]", content) else {}
        clients, bases = self._extract_clients(content, constants, origin)
        symbols = collect_symbols(content)
        endpoints, links = [], []

        endpoints.extend(self._extract_calls(content, source_url, document_url, constants, clients, bases, assume_origin, symbols))
        if "router." in content or "app." in content or "server." in content:
            endpoints.extend(self._extract_routers(content, source_url, document_url, constants, assume_origin, symbols))
        if ".open" in content:
            endpoints.extend(self._extract_xhr(content, source_url, document_url, constants, assume_origin, symbols))
        if "$.ajax" in content or "jQuery.ajax" in content:
            endpoints.extend(self._extract_ajax(content, source_url, document_url, constants, assume_origin, symbols))
        if "WebSocket" in content or "EventSource" in content:
            endpoints.extend(self._extract_streams(content, source_url, document_url, constants, assume_origin, symbols))
        if re.search(r"\b(?:url|uri|endpoint|apiEndpoint|apiUrl|baseURL|baseUrl)\s*[=:]", content, re.I):
            endpoints.extend(self._extract_configured_routes(content, source_url, document_url, constants, bases, assume_origin))
        self._extract_string_routes(content, source_url, document_url, constants, bases, assume_origin, endpoints, links)
        self._extract_navigation(content, source_url, document_url, constants, assume_origin, endpoints, links)
        self._extract_absolute_urls(content, source_url, document_url, links)
        findings = self._extract_findings(content, source_url, document_url)
        return (
            self._dedup_endpoints(endpoints),
            self._dedup_findings(findings),
            self._dedup_links(links),
        )

    @staticmethod
    def _origin(url):
        if url and re.match(r"^https?://", url):
            parsed = urlparse(url)
            return f"{parsed.scheme}://{parsed.netloc}"
        return ""

    def _extract_clients(self, content, constants, origin):
        clients, bases = {}, []
        if "baseURL" in content or "baseUrl" in content or "base_url" in content:
            for match in re.finditer(r"\b(?:baseURL|baseUrl|base_url)\s*[:=]\s*", content, re.I):
                expression, _ = read_expression(content, match.end())
                value = evaluate_expression(expression, constants, origin, False)
                cleaned = clean_route(value) if value else None
                if cleaned:
                    bases.append(cleaned)

        create_re = re.compile(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*axios\.create\s*\(",
            re.I,
        )
        for match in create_re.finditer(content):
            body, _ = extract_balanced(content, content.find("(", match.start()))
            if body is None:
                continue
            object_body = body.strip()
            if object_body.startswith("{"):
                object_body, _ = extract_balanced(object_body, 0, "{", "}")
            expression = object_property(object_body or "", {"baseURL", "baseUrl", "base"})
            value = evaluate_expression(expression or "", constants, origin, False)
            cleaned = clean_route(value) if value else None
            if cleaned:
                clients[match.group(1)] = cleaned
                bases.append(cleaned)
        return clients, list(dict.fromkeys(bases))

    @staticmethod
    def _semantic_placeholders(candidate, content, call_position):
        """Recupera nomes de aliases minificados no escopo próximo da chamada."""
        placeholders = set(re.findall(r":([A-Za-z_$][\w$]*)", candidate))
        if not placeholders:
            return candidate
        nearby = content[max(0, call_position - 3000):call_position]
        destructurings = list(
            re.finditer(r"\b(?:const|let|var)\s*\{([^{}]{1,1000})\}\s*=", nearby)
        )
        for variable_name in placeholders:
            property_name = None
            for destructuring in reversed(destructurings):
                for part in split_top_level(destructuring.group(1)):
                    alias = re.match(
                        r"\s*[\"']?([A-Za-z_$][\w$-]*)[\"']?\s*"
                        r"(?::\s*([A-Za-z_$][\w$]*))?",
                        part,
                    )
                    if alias and (alias.group(2) or alias.group(1)) == variable_name:
                        property_name = alias.group(1)
                        break
                if property_name:
                    break
            if property_name:
                candidate = candidate.replace(":" + variable_name, ":" + param_name(property_name))
        return candidate

    def _make_endpoint(
        self, method, candidate, source, document_url, kind, confidence,
        declared_base=None, assume_origin=False, body_fields=(), auth_hint=False,
        headers_hint=(), references=(), symbols=(),
    ):
        resolved = resolve_candidate(candidate, document_url, declared_base, assume_origin)
        if not resolved:
            return None
        route = resolved["route"]
        if not route_params_plausible(route, symbols):
            return None
        if (
            not looks_like_api(route, contextual=False)
            and not is_interesting_route(route)
            and kind not in REAL_REQUEST_KINDS
        ):
            return None
        dynamic = bool(re.search(r":(?:[A-Za-z0-9_]+)", route.split("?", 1)[0]))
        return Endpoint(
            method=method,
            url=resolved["url"],
            raw=candidate,
            kind=kind,
            confidence=confidence,
            source=source,
            body_fields=body_fields,
            auth_hint=auth_hint,
            dynamic=dynamic,
            route=route,
            host=resolved["host"],
            scheme=resolved["scheme"],
            host_source=resolved["host_source"],
            headers_hint=headers_hint,
            references=references or (source,),
        )

    def _pick_base(self, bases):
        return bases[0] if len(bases) == 1 else None

    def _extract_calls(self, content, source, document_url, constants, clients, bases, assume_origin, symbols=()):
        endpoints = []
        origin = self._origin(document_url)
        for match in self.CALL_PATTERN.finditer(content):
            callee = match.group("callee")
            body, _ = extract_balanced(content, content.find("(", match.start()))
            if body is None:
                continue
            arguments = split_top_level(body)
            if not arguments:
                continue

            lowered = callee.lower()
            method, route_expression, options = "GET", arguments[0], ""
            api_base, body_fields = None, ()
            call_confidence = "high"
            headers_hint = extract_header_hints(body)
            auth_hint = bool(headers_hint)

            if "." in callee:
                client_name, method_name = callee.rsplit(".", 1)
                if method_name.upper() in HTTP_METHODS:
                    method = method_name.upper()
                api_base = clients.get(client_name)
                if api_base is None and client_name.lower() == "axios" and len(bases) == 1:
                    api_base = bases[0]
                if api_base is None and COMMON_CLIENT_RE.match(client_name) and len(bases) == 1:
                    api_base = bases[0]
                known_clients = {"axios", "ky", "http", "$http", "this.http"}
                if (
                    client_name.lower() not in known_clients
                    and not COMMON_CLIENT_RE.match(client_name)
                    and client_name not in clients
                ):
                    call_confidence = "medium"
            elif lowered in {"axios", "request", "fetch", "ky"}:
                options = arguments[1] if len(arguments) > 1 else ""

            if lowered.endswith(".request") or lowered in {"axios", "request"}:
                if arguments[0].strip().startswith("{"):
                    object_body, _ = extract_balanced(arguments[0], arguments[0].find("{"), "{", "}")
                    route_expression = object_property(object_body or "", {"url", "endpoint", "path"}) or ""
                    options = object_body or ""

            method_expression = object_property(options, {"method", "type"}) if options else None
            method_value = evaluate_expression(method_expression or "", constants, origin, False)
            if method_value and method_value.upper() in HTTP_METHODS:
                method = method_value.upper()

            if method in {"POST", "PUT", "PATCH"}:
                if lowered == "fetch":
                    payload = object_property(options, {"body", "data"}) or ""
                    body_fields = extract_object_body(payload)
                elif "." in callee and len(arguments) > 1:
                    body_fields = extract_object_body(arguments[1])
                else:
                    payload = object_property(options, {"body", "data"}) or ""
                    body_fields = extract_object_body(payload)

            candidate = evaluate_expression(route_expression, constants, origin)
            if not candidate:
                continue
            candidate = self._semantic_placeholders(candidate, content, match.start())
            if not looks_like_api(candidate, contextual=True) and not is_interesting_route(candidate):
                continue
            endpoint = self._make_endpoint(
                method, candidate, source, document_url, "request-call", call_confidence,
                declared_base=api_base or self._pick_base(bases),
                assume_origin=assume_origin,
                body_fields=body_fields,
                auth_hint=auth_hint,
                headers_hint=headers_hint,
                references=(source_reference(source, content, match.start()),),
                symbols=symbols,
            )
            if endpoint:
                endpoints.append(endpoint)
        return endpoints

    def _extract_routers(self, content, source, document_url, constants, assume_origin, symbols=()):
        endpoints, origin = [], self._origin(document_url)
        for match in self.ROUTER_PATTERN.finditer(content):
            body, _ = extract_balanced(content, content.find("(", match.start()))
            arguments = split_top_level(body or "")
            candidate = evaluate_expression(arguments[0], constants, origin) if arguments else None
            if not candidate:
                continue
            method = match.group("method").upper()
            method = "GET" if method == "ALL" else method
            endpoint = self._make_endpoint(
                method, candidate, source, document_url, "server-route", "high",
                assume_origin=assume_origin,
                references=(source_reference(source, content, match.start()),),
                symbols=symbols,
            )
            if endpoint:
                endpoints.append(endpoint)
        return endpoints

    def _extract_xhr(self, content, source, document_url, constants, assume_origin, symbols=()):
        endpoints, origin = [], self._origin(document_url)
        for match in self.XHR_PATTERN.finditer(content):
            body, _ = extract_balanced(content, content.find("(", match.start()))
            arguments = split_top_level(body or "")
            if len(arguments) < 2:
                continue
            method = (evaluate_expression(arguments[0], constants, origin, False) or "GET").upper()
            if method not in HTTP_METHODS:
                method = "GET"
            candidate = evaluate_expression(arguments[1], constants, origin)
            if not candidate:
                continue
            endpoint = self._make_endpoint(
                method, candidate, source, document_url, "xml-http-request", "high",
                assume_origin=assume_origin,
                references=(source_reference(source, content, match.start()),),
                symbols=symbols,
            )
            if endpoint:
                endpoints.append(endpoint)
        return endpoints

    def _extract_ajax(self, content, source, document_url, constants, assume_origin, symbols=()):
        endpoints, origin = [], self._origin(document_url)
        for match in self.AJAX_PATTERN.finditer(content):
            body, _ = extract_balanced(content, content.find("(", match.start()))
            if body is None:
                continue
            object_body = body.strip()
            if object_body.startswith("{"):
                object_body, _ = extract_balanced(object_body, 0, "{", "}")
            route_expression = object_property(object_body or "", {"url", "endpoint"})
            candidate = evaluate_expression(route_expression or "", constants, origin)
            if not candidate:
                continue
            method_expression = object_property(object_body or "", {"method", "type"})
            method = (evaluate_expression(method_expression or "", constants, origin, False) or "GET").upper()
            if method not in HTTP_METHODS:
                method = "GET"
            payload = object_property(object_body or "", {"data", "body"}) or ""
            endpoint = self._make_endpoint(
                method, candidate, source, document_url, "jquery-ajax", "high",
                assume_origin=assume_origin,
                body_fields=extract_object_body(payload),
                auth_hint="authorization" in (object_body or "").lower(),
                headers_hint=extract_header_hints(object_body or ""),
                references=(source_reference(source, content, match.start()),),
                symbols=symbols,
            )
            if endpoint:
                endpoints.append(endpoint)
        return endpoints

    def _extract_streams(self, content, source, document_url, constants, assume_origin, symbols=()):
        endpoints, origin = [], self._origin(document_url)
        for match in self.STREAM_PATTERN.finditer(content):
            body, _ = extract_balanced(content, content.find("(", match.start()))
            arguments = split_top_level(body or "")
            candidate = evaluate_expression(arguments[0], constants, origin) if arguments else None
            if not candidate:
                continue
            endpoint = self._make_endpoint(
                "WS" if match.group("kind").lower() == "websocket" else "GET",
                candidate, source, document_url, match.group("kind").lower(), "high",
                assume_origin=assume_origin,
                references=(source_reference(source, content, match.start()),),
                symbols=symbols,
            )
            if endpoint:
                endpoints.append(endpoint)
        return endpoints

    def _extract_configured_routes(self, content, source, document_url, constants, bases, assume_origin, symbols=()):
        endpoints, origin = [], self._origin(document_url)
        for match in re.finditer(r"\b(?:url|uri|endpoint|apiEndpoint|apiUrl)\s*:\s*", content, re.I):
            expression, _ = read_expression(content, match.end())
            candidate = evaluate_expression(expression, constants, origin)
            if not candidate:
                continue
            nearby = enclosing_object(content, match.start()) or content[match.start():match.end() + 200]
            method_match = re.search(
                r"\b(?:method|type)\s*[=:]\s*[\"'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']",
                nearby,
                re.I,
            )
            method = method_match.group(1).upper() if method_match else "GET"
            endpoint = self._make_endpoint(
                method, candidate, source, document_url, "endpoint-config", "medium",
                declared_base=self._pick_base(bases),
                assume_origin=assume_origin,
                headers_hint=extract_header_hints(nearby),
                references=(source_reference(source, content, match.start()),),
                symbols=symbols,
            )
            if endpoint:
                endpoints.append(endpoint)
        return endpoints

    def _extract_string_routes(self, content, source, document_url, constants, bases, assume_origin, endpoints, links, symbols=()):
        """Passada única sobre strings JS: alimenta endpoints (API) e links (tudo)."""
        base = self._pick_base(bases)
        base_paths = set()
        for declared in bases:
            cleaned = clean_route(declared)
            if cleaned:
                base_paths.add(split_absolute(cleaned)[2].rstrip("/") or "/")
        for quote, raw_body, position in iter_js_strings(content):
            if "/" not in raw_body:
                continue
            body = decode_js_string(raw_body)
            candidate = template_value(body, constants, "") if quote == BACKTICK else body
            route_value = clean_route(candidate)
            if not route_value:
                continue
            scheme, host, path_part = split_absolute(route_value)
            path_only = path_part.split("?", 1)[0]
            if not scheme and not host:
                if path_only.rstrip("/") in base_paths:
                    continue
                if not literal_is_endpoint(path_part):
                    if is_analyzable_path(path_part) and link_is_worth_it(path_part):
                        links.append(LinkItem(route_value, "literal-route", source))
                    continue
                endpoint = self._make_endpoint(
                    "GET", candidate, source, document_url, "route-literal",
                    "medium" if looks_like_api(path_part) else "low",
                    declared_base=base if not path_part.startswith("/") else None,
                    assume_origin=assume_origin,
                    references=(source_reference(source, content, position),),
                    symbols=symbols,
                )
                if endpoint:
                    endpoint.dynamic = bool(re.search(r":(?:[A-Za-z0-9_]+)", endpoint.route.split("?", 1)[0]))
                    endpoints.append(endpoint)
            if is_analyzable_path(path_part) and (host or link_is_worth_it(path_part)):
                links.append(LinkItem(route_value, "literal-route" if not host else "url-reference", source))

    def _extract_navigation(self, content, source, document_url, constants, assume_origin, endpoints, links, symbols=()):
        origin = self._origin(document_url)
        for match in self.NAVIGATION_PATTERN.finditer(content):
            candidate = match.group("url")
            resolved = resolve_candidate(candidate, document_url, None, assume_origin)
            if not resolved:
                continue
            links.append(LinkItem(resolved["url"] if resolved["host"] else resolved["route"], "navigation", source))
            if looks_like_api(resolved["route"]):
                endpoint = self._make_endpoint(
                    "GET", candidate, source, document_url, "navigation", "low",
                    assume_origin=assume_origin,
                    references=(source_reference(source, content, match.start()),),
                    symbols=symbols,
                )
                if endpoint:
                    endpoints.append(endpoint)

    def _extract_absolute_urls(self, content, source, document_url, links):
        if "://" not in content:
            return
        for match in self.ABSOLUTE_URL_PATTERN.finditer(content):
            resolved = resolve_candidate(match.group(0))
            if not resolved:
                continue
            value = resolved["url"] if resolved["host"] else resolved["route"]
            links.append(LinkItem(value, "url-reference", source))

    def _extract_findings(self, content, source, document_url):
        findings = []
        for category, regex, severity, description, secret, noise in FINDING_PATTERNS:
            for match in regex.finditer(content):
                value = match.groupdict().get("value") or match.group(0)
                value = clean_whitespace(decode_js_string(value)).rstrip(".,;)")
                if not value or (secret and is_placeholder(value)):
                    continue
                if category in {"Generic Credential", "Bearer Token", "Basic Auth em URL"} and not is_likely_secret(value):
                    continue
                current_category, current_description = category, description
                if category == "Email" and any(domain in value.lower() for domain in ("example.com", "test.com", "domain.com")):
                    continue
                if category == "IPv4":
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    scope = "privado/reservado" if not address.is_global else "público"
                    current_category = f"IPv4 {scope.title()}"
                    current_description = f"Endereço IPv4 {scope} encontrado no conteúdo."
                findings.append(
                    Finding(
                        current_category, value[:2048], severity, current_description, secret,
                        {source}, noise or is_noise_finding(category),
                        (source_reference(source, content, match.start()),),
                    )
                )

        scope_base = self.scope_domain
        if not scope_base:
            source_host = urlparse(document_url or source).hostname or ""
            parts = source_host.split(".")
            scope_base = ".".join(parts[-2:]) if len(parts) >= 2 else source_host
        if scope_base:
            domain_re = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b")
            source_host = (urlparse(document_url or source).hostname or "").lower()
            for match in domain_re.finditer(content):
                domain = match.group(0).lower()
                if domain.endswith("." + scope_base) and domain != source_host:
                    findings.append(
                        Finding(
                            "Subdomínio relacionado", domain, "info",
                            "Hostname relacionado ao escopo encontrado.", False,
                            {source}, True, (source_reference(source, content, match.start()),),
                        )
                    )
        return findings

    @staticmethod
    def _dedup_endpoints(endpoints):
        strong_urls = {
            endpoint.url for endpoint in endpoints if endpoint.confidence != "low"
        }
        strong_paths = {
            endpoint.route.split("?", 1)[0]
            for endpoint in endpoints
            if endpoint.confidence == "high"
        }
        unique = {}
        for endpoint in endpoints:
            if endpoint.confidence == "low" and endpoint.url in strong_urls:
                continue
            if endpoint.confidence == "low" and any(
                strong.startswith(endpoint.url.rstrip("/") + "/")
                for strong in strong_urls
            ):
                continue
            if endpoint.kind == "route-literal" and endpoint.confidence != "high":
                path = endpoint.route.split("?", 1)[0]
                if any(strong.endswith(path) and strong != path for strong in strong_paths):
                    continue
            key = (endpoint.method, endpoint.url)
            existing = unique.get(key)
            if existing is None:
                unique[key] = endpoint
                continue
            existing.sources.update(endpoint.sources)
            if CONFIDENCE_RANK[endpoint.confidence] > CONFIDENCE_RANK[existing.confidence]:
                existing.confidence, existing.kind, existing.raw = endpoint.confidence, endpoint.kind, endpoint.raw
            existing.body_fields = tuple(dict.fromkeys(existing.body_fields + endpoint.body_fields))
            existing.auth_hint = existing.auth_hint or endpoint.auth_hint
            existing.dynamic = existing.dynamic or endpoint.dynamic
            existing.headers_hint = tuple(dict.fromkeys(existing.headers_hint + endpoint.headers_hint))
            existing.references = tuple(dict.fromkeys(existing.references + endpoint.references))
        return list(unique.values())

    @staticmethod
    def _dedup_findings(findings):
        unique = {}
        for finding in findings:
            key = (finding.category, finding.value)
            if key in unique:
                unique[key].sources.update(finding.sources)
                unique[key].references = tuple(dict.fromkeys(unique[key].references + finding.references))
            else:
                unique[key] = finding
        return list(unique.values())

    @staticmethod
    def _dedup_links(links):
        unique = {}
        for link in links:
            existing = unique.get(link.value)
            if existing is None:
                unique[link.value] = link
                continue
            existing.sources.update(link.sources)
            if existing.kind != link.kind:
                existing.kind = f"{existing.kind}|{link.kind}"
        return list(unique.values())


# ---------------------------------------------------------------------------
# Extração estática de links/rotas em HTML, JSON, XML, CSS e texto
# ---------------------------------------------------------------------------

HTML_URL_ATTRIBUTES = (
    ("a", "href"), ("area", "href"), ("link", "href"), ("script", "src"),
    ("iframe", "src"), ("frame", "src"), ("embed", "src"), ("object", "data"),
    ("form", "action"), ("input", "formaction"), ("button", "formaction"),
    ("img", "src"), ("source", "src"), ("track", "src"), ("video", "src"),
    ("audio", "src"), ("use", "href"), ("image", "href"),
)
HREF_ATTR_RE = re.compile(
    r"""\b(?:href|src|action|formaction|data-url|data-href|data-endpoint|data-api|data-link|data-src|ng-href|poster)\s*=\s*["']([^"']{1,2048})["']""",
    re.I,
)
META_REFRESH_RE = re.compile(r"""http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']([^"']+)["']""", re.I)
CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')]{1,1024})["']?\s*\)""", re.I)
XML_LOC_RE = re.compile(r"<(?:loc|uri|url|href|guid)\b[^>]*>\s*([^<\s]{1,2048})\s*<", re.I)
ROBOTS_RE = re.compile(r"^\s*(?:Allow|Disallow|Sitemap|Host)\s*:\s*(.*?)\s*$", re.I | re.M)
WINDOW_LOCATION_RE = re.compile(r"""(?:location|window\.location)\s*(?:=|\.href\s*=|\.assign\s*\(|\.replace\s*\()\s*["']([^"']{1,512})""", re.I)
QUOTED_PATH_RE = re.compile(r"""["'](/(?![/\\])[^"'\s<>\\]{1,300})["']""")


def extract_json_urls(value, collector, key_name="", depth=0):
    """Percorre JSON arbitrário coletando valores de chaves de URL/rota."""
    if depth > 12:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            lowered = str(key).lower()
            if isinstance(child, str) and lowered in URL_KEY_NAMES and 1 < len(child) <= 2048:
                collector(child, lowered)
            else:
                extract_json_urls(child, collector, lowered, depth + 1)
    elif isinstance(value, list):
        for child in value:
            extract_json_urls(child, collector, key_name, depth + 1)


def extract_links(content, source, document_url, kind="text"):
    """Retorna (links, endpoints_extra) encontrados estaticamente no documento."""
    links, endpoints = [], []
    if not content:
        return links, endpoints

    def add_link(value, link_kind):
        resolved = resolve_candidate(value, document_url or source, None, False)
        if not resolved:
            return
        value_out = resolved["url"] if resolved["host"] else resolved["route"]
        if not is_analyzable_path(resolved["route"]):
            return
        links.append(LinkItem(value_out, link_kind, source))

    def add_discovered_route(value, route_kind, forced_method=None):
        """Rotas descobertas em robots/sitemap/OpenAPI só viram endpoint se forem de API."""
        resolved = resolve_candidate(value, document_url or source, None, False)
        if not resolved or not looks_like_api(resolved["route"]):
            return
        endpoints.append(
            Endpoint(
                forced_method or "GET", resolved["url"], value, route_kind, "low", source,
                route=resolved["route"], host=resolved["host"], scheme=resolved["scheme"],
                host_source=resolved["host_source"], references=(source,),
            )
        )

    def add_openapi_paths(data):
        """Expande OpenAPI/Swagger: paths, basePath e servers."""
        if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
            return
        base = ""
        if isinstance(data.get("basePath"), str) and data["basePath"]:
            base = data["basePath"]
        servers = data.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            base = str(servers[0].get("url") or base)
        for route, operations in data["paths"].items():
            if not isinstance(route, str) or not route.startswith("/"):
                continue
            methods = []
            if isinstance(operations, dict):
                methods = [
                    name.upper() for name in operations
                    if name.lower() in {"get", "post", "put", "patch", "delete", "head", "options"}
                ]
            target = join_route(clean_route(base) or "", route) if base else route
            for method in methods or ["GET"]:
                resolved = resolve_candidate(target, document_url or source, base or None, False)
                if not resolved:
                    continue
                endpoints.append(
                    Endpoint(
                        method, resolved["url"], target, "openapi-path", "high", source,
                        route=resolved["route"], host=resolved["host"], scheme=resolved["scheme"],
                        host_source=resolved["host_source"], references=(source,),
                    )
                )

    def add_form_endpoint(action, method):
        resolved = resolve_candidate(action, document_url or source, None, False)
        if not resolved:
            return
        endpoint = Endpoint(
            method=method if method in HTTP_METHODS else "POST",
            url=resolved["url"],
            raw=action,
            kind="html-form",
            confidence="medium",
            source=source,
            route=resolved["route"],
            host=resolved["host"],
            scheme=resolved["scheme"],
            host_source="html-relative" if resolved["host"] else resolved["host_source"],
            references=(source,),
        )
        endpoints.append(endpoint)

    if kind == "html":
        forms = []
        try:
            soup = BeautifulSoup(content, "html.parser")
            base_href = None
            base_tag = soup.find("base", href=True)
            if base_tag:
                base_href = urljoin(document_url or source, base_tag["href"].strip())
            resolution_base = base_href or document_url or source
            for tag_name, attribute in HTML_URL_ATTRIBUTES:
                for tag in soup.find_all(tag_name):
                    raw_value = tag.get(attribute)
                    if not raw_value or not isinstance(raw_value, str):
                        continue
                    value = html_lib.unescape(raw_value.strip())
                    if not value or value.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                        continue
                    target = value if re.match(r"^(?:https?:)?//", value, re.I) else urljoin(resolution_base, value)
                    if tag_name == "form":
                        method = str(tag.get("method") or "GET").upper()
                        forms.append((target, method))
                    if tag_name == "link" and "stylesheet" in {str(v).lower() for v in (tag.get("rel") or [])}:
                        continue
                    add_link(target, "html-anchor" if tag_name in {"a", "area"} else f"html-{tag_name}")
            for match in META_REFRESH_RE.finditer(content):
                value = match.group(1)
                url_match = re.search(r"url\s*=\s*([^\s;]+)", value, re.I)
                if url_match:
                    add_link(urljoin(resolution_base, url_match.group(1).strip("'\"")), "meta-refresh")
            # JSON embutido (Next/Nuxt/estado inicial, script type=application/json)
            for script in soup.find_all("script"):
                script_type = str(script.get("type") or "").lower()
                payload = script.string
                if not payload:
                    continue
                if "json" in script_type or payload.strip().startswith(("{", "[")):
                    try:
                        data = json.loads(payload.strip()[:2_000_000])
                    except (json.JSONDecodeError, ValueError):
                        continue
                    extract_json_urls(data, lambda value, key: add_link(value, "embedded-json"))
            for match in re.finditer(r"__NEXT_DATA__\s*=\s*(\{.*?\})\s*</script>", content, re.S):
                try:
                    data = json.loads(match.group(1))
                except (json.JSONDecodeError, ValueError):
                    continue
                extract_json_urls(data, lambda value, key: add_link(value, "next-data"))
        except Exception:
            for match in HREF_ATTR_RE.finditer(content):
                add_link(urljoin(document_url or source, match.group(1)), "html-attribute")
        for action, method in forms:
            add_form_endpoint(action, method)
    elif kind == "json":
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, ValueError):
            data = None
        if data is not None:
            def collect_link(value, key):
                add_link(value, "json")

            extract_json_urls(data, collect_link)

            add_openapi_paths(data)

            def collect_endpoint(value, key):
                resolved = resolve_candidate(value, document_url or source, None, False)
                if not resolved or not looks_like_api(resolved["route"]):
                    return
                endpoints.append(
                    Endpoint(
                        "GET", resolved["url"], value, "json-config", "low", source,
                        route=resolved["route"], host=resolved["host"], scheme=resolved["scheme"],
                        host_source=resolved["host_source"], references=(source,),
                    )
                )
            extract_json_urls(data, collect_endpoint)
    elif kind == "xml":
        for match in XML_LOC_RE.finditer(content):
            value = html_lib.unescape(match.group(1))
            add_link(value, "xml-loc")
            add_discovered_route(value, "sitemap-route", forced_method="GET")
    elif kind == "css":
        for match in CSS_URL_RE.finditer(content):
            add_link(match.group(1), "css-url")
    elif kind == "robots":
        for match in ROBOTS_RE.finditer(content):
            value = match.group(1).strip()
            if value and value != "/" and "*" not in value and "$" not in value:
                add_link(value, "robots")
                add_discovered_route(value, "robots-route")
    elif kind == "sourcemap-sources":
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, ValueError):
            data = None
        if isinstance(data, dict):
            for value in data.get("sources") or []:
                if isinstance(value, str):
                    add_link(value, "sourcemap-source")

    # Passadas genéricas: URLs absolutas, protocol-relative, caminhos entre aspas
    for match in re.finditer(r"(?:https?|wss?)://[^\s\"'<>`\\]{2,512}", content, re.I):
        candidate = match.group(0).rstrip(".,;)")
        if candidate.count("://") > 1:
            continue
        add_link(candidate, "url-reference")
    for match in re.finditer(r"[\"'(]//([A-Za-z0-9.-]+\.[A-Za-z]{2,})[^\s\"'<>`\\)]{0,300}", content):
        add_link("https://" + match.group(0)[1:].lstrip("('\""), "protocol-relative")
    if kind not in {"html"}:
        for match in QUOTED_PATH_RE.finditer(content):
            add_link(match.group(1), "quoted-path")
    if kind in {"html", "text"}:
        for match in WINDOW_LOCATION_RE.finditer(content):
            add_link(match.group(1), "js-navigation")

    return links, endpoints


# ---------------------------------------------------------------------------
# Cliente HTTP
# ---------------------------------------------------------------------------

class HTTPClient:
    def __init__(self, timeout, retries, max_bytes, verify_tls, delay):
        self.timeout = timeout
        self.retries = retries
        self.max_bytes = max_bytes
        self.verify_tls = verify_tls
        self.delay = delay
        self.local = threading.local()

    def _session(self):
        if not hasattr(self.local, "session"):
            session = requests.Session()
            retry = Retry(
                total=self.retries,
                connect=self.retries,
                read=self.retries,
                status=self.retries,
                backoff_factor=0.5,
                status_forcelist=(429, 500, 502, 503, 504),
                allowed_methods=frozenset({"GET"}),
                raise_on_status=False,
            )
            adapter = HTTPAdapter(max_retries=retry, pool_connections=20, pool_maxsize=20)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            self.local.session = session
        return self.local.session

    @staticmethod
    def _headers():
        return {
            "User-Agent": random.choice(USER_AGENTS),
            "Accept": "text/html,application/javascript,text/javascript,application/json,"
                      "application/xml,text/plain,text/css,application/source-map,*/*;q=0.5",
            "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.7",
            "DNT": "1",
        }

    def fetch(self, url, is_allowed=None):
        if self.delay:
            time.sleep(random.uniform(0, self.delay))
        started = time.monotonic()
        current_url = url
        response = None
        for _redirect in range(6):
            response = self._session().get(
                current_url,
                headers=self._headers(),
                timeout=(min(5.0, self.timeout), self.timeout),
                allow_redirects=False,
                verify=self.verify_tls,
                stream=True,
            )
            if response.status_code not in {301, 302, 303, 307, 308}:
                break
            location = response.headers.get("Location")
            if not location:
                break
            next_url = urljoin(current_url, location)
            response.close()
            if is_allowed and not is_allowed(next_url):
                raise requests.RequestException(f"redirecionamento fora do escopo bloqueado: {next_url}")
            current_url = next_url
        if response is None:
            raise requests.RequestException("resposta HTTP indisponível")
        chunks, size, truncated = [], 0, False
        try:
            for chunk in response.iter_content(chunk_size=65536):
                if time.monotonic() - started > self.timeout:
                    truncated = True
                    break
                if not chunk:
                    continue
                remaining = self.max_bytes - size
                if remaining <= 0:
                    truncated = True
                    break
                chunks.append(chunk[:remaining])
                size += min(len(chunk), remaining)
                if len(chunk) > remaining or size >= self.max_bytes:
                    truncated = True
                    break
            raw = b"".join(chunks)
            encoding = response.encoding or "utf-8"
            text = raw.decode(encoding, errors="replace")
            return FetchResult(
                text=text,
                status=response.status_code,
                final_url=current_url,
                content_type=response.headers.get("Content-Type", "").lower(),
                truncated=truncated,
                size=size,
            )
        finally:
            response.close()


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(
        self,
        threads=10,
        timeout=8,
        retries=0,
        max_bytes=DEFAULT_MAX_BYTES,
        verify_tls=False,
        delay=0.3,
        depth=2,
        max_assets=500,
        include_external=False,
        include_subdomains=False,
        base_url=None,
        scan_timeout=180,
        include_media=False,
        follow_chunks=False,
        scope_domain=None,
        follow_links=False,
        max_links=DEFAULT_MAX_LINKS,
        assume_origin=False,
        include_noise=False,
        skip_css=False,
        validate_endpoints=False,
        validate_limit=300,
    ):
        self.threads = threads
        self.depth = depth
        self.max_assets = max_assets
        self.include_external = include_external
        self.include_subdomains = include_subdomains
        self.base_url = base_url
        self.scan_timeout = scan_timeout
        self.include_media = include_media
        self.follow_chunks = follow_chunks
        self.verify_tls = verify_tls
        self.max_bytes = max_bytes
        self.follow_links = follow_links
        self.max_links = max_links
        self.assume_origin = assume_origin
        self.include_noise = include_noise
        self.skip_css = skip_css
        self.client = HTTPClient(timeout, retries, max_bytes, verify_tls, delay)
        parsed_scope = urlparse(scope_domain if scope_domain and "://" in scope_domain else f"https://{scope_domain or ''}")
        scope_host = (parsed_scope.hostname or "").lower().rstrip(".")
        self.scope_domain = scope_host
        self.extractor = JavaScriptExtractor(scope_host)
        self.lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.allowed_hosts = {scope_host} if scope_host else set()
        self.visited = set()
        self.endpoints = {}
        self.findings = {}
        self.links = {}
        self.external_hosts = {}
        self.timings = []
        self.stats = Counter(
            loaded=0, processed=0, remote_ok=0, errors=0, local_ok=0,
            bytes=0, truncated=0, assets_discovered=0, source_maps=0,
            deadline_reached=0, skipped=0, input_skipped=0,
            invalid_input=0, out_of_scope=0, duplicate_content=0, scan_seconds=0,
            media_skipped=0, binary_skipped=0, routes_cleaned=0, routes_without_host=0,
            links_found=0, links_suppressed=0, noise_suppressed=0,
            html_documents=0, json_documents=0, xml_documents=0, css_documents=0, js_documents=0,
            text_documents=0, forms_found=0, external_hosts=0,
        )
        self.content_fingerprints = set()
        self.url_map: dict[str, str] = {}
        self.harvest_status: dict[str, int] = {}
        self.should_validate = validate_endpoints
        self.validate_limit = validate_limit

    def _log(self, message):
        with self.print_lock:
            print(message, flush=True)

    def _record_timing(self, timing):
        with self.lock:
            self.timings.append(timing)

    @staticmethod
    def _normalize_url(value, default_scheme="https"):
        value = value.strip()
        main_part = value.split("?", 1)[0].split("#", 1)[0]
        if len(re.findall(r"https?://", main_part, re.I)) > 1:
            raise ValueError(f"duas URLs parecem estar concatenadas: {value}")
        if not re.match(r"^https?://", value, re.I):
            value = f"{default_scheme}://{value}"
        parsed = urlparse(value)
        if not parsed.hostname:
            raise ValueError(f"URL inválida: {value}")
        return urlunparse((parsed.scheme.lower(), parsed.netloc, parsed.path or "/", "", parsed.query, ""))

    def _document_context(self, url):
        if self.base_url:
            return self.base_url
        parsed = urlparse(url)
        next_marker = parsed.path.find("/_next/")
        if next_marker != -1:
            base_path = parsed.path[:next_marker].rstrip("/") + "/"
            return urlunparse((parsed.scheme, parsed.netloc, base_path, "", "", ""))
        if Path(parsed.path).suffix.lower() in {".js", ".mjs", ".cjs", ".map"}:
            return urlunparse((parsed.scheme, parsed.netloc, "/", "", "", ""))
        return url

    def _input_skipped_reason(self, url):
        suffix = Path((urlparse(url).path or "").split("?", 1)[0]).suffix.lower()
        if not suffix:
            return ""
        if suffix in MEDIA_EXTENSIONS and not self.include_media:
            return "mídia/visual"
        if suffix in BINARY_EXTENSIONS and not self.include_media:
            return "binário/compactado"
        if suffix == ".css" and self.skip_css:
            return "CSS (--skip-css)"
        return ""

    def load_harvest_index(self, path):
        """Mapeia arquivos baixados para a URL de origem e reaproveita os status HTTP."""
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return 0
        base = Path(payload.get("harvest_dir") or Path(path).parent).expanduser()
        mapped = 0
        for item in list(payload.get("files") or []) + list(payload.get("mirror_files") or []):
            file_name, url = item.get("file"), item.get("url")
            if not file_name or not url:
                continue
            absolute = (base / file_name) if not Path(file_name).is_absolute() else Path(file_name)
            try:
                self.url_map[str(absolute.resolve())] = url
                mapped += 1
            except OSError:
                continue
            if item.get("status"):
                self.harvest_status.setdefault(url, int(item["status"]))
                self.harvest_status.setdefault(
                    urlunparse((urlparse(url).scheme, urlparse(url).netloc, urlparse(url).path or "/", "", "", "")),
                    int(item["status"]),
                )
        for item in payload.get("entries") or []:
            url, status = item.get("url"), item.get("status")
            if url and status:
                self.harvest_status.setdefault(url, int(status))
        return mapped

    @staticmethod
    def _is_target_list_file(path):
        """Distingue uma lista de alvos de um documento textual de verdade."""
        if path.suffix.lower() in TARGET_LIST_EXTENSIONS:
            return True
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                lines = []
                for line in handle:
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    lines.append(stripped)
                    if len(lines) >= 60:
                        break
        except OSError:
            return False
        if len(lines) < 2:
            return False
        url_like = re.compile(
            r"^(?:https?://)?(?:localhost|[A-Za-z0-9._\[\]-]+)(?::\d+)?(?:/\S*)?$"
        )
        matches = sum(1 for line in lines if url_like.match(line) and ("/" in line or "." in line or line.count(":") <= 2))
        return matches >= max(2, int(round(len(lines) * 0.9)))

    def load_items(self, input_value, default_scheme="https"):
        source = Path(input_value).expanduser()
        items = []
        static_examples = []

        if source.is_file() and source.suffix.lower() in TEXT_EXTENSIONS and not self._is_target_list_file(source):
            items.append(ScanItem(str(source.resolve()), self.base_url, 0, True))
        elif source.is_file():
            base_dir = source.resolve().parent
            with source.open("r", encoding="utf-8", errors="replace") as target_file:
                for line_number, line in enumerate(target_file, start=1):
                    value = line.strip()
                    if not value or value.startswith("#"):
                        continue
                    local_candidate = (base_dir / value).resolve()
                    if local_candidate.is_file():
                        items.append(ScanItem(str(local_candidate), self.base_url, 0, True))
                        continue
                    try:
                        url = self._normalize_url(value, default_scheme)
                    except ValueError as error:
                        self._log(f"{Fore.YELLOW}[!] Linha {line_number} ignorada: {error}")
                        self.stats["invalid_input"] += 1
                        continue
                    if has_unresolved_url_syntax(url):
                        self.stats["invalid_input"] += 1
                        continue
                    hostname = (urlparse(url).hostname or "").lower()
                    if not self.allowed_hosts:
                        self.allowed_hosts.add(hostname)
                        self.scope_domain = hostname
                    if not self._in_scope(url):
                        self.stats["out_of_scope"] += 1
                        continue
                    reason = self._input_skipped_reason(url)
                    if reason:
                        if len(static_examples) < 3:
                            static_examples.append(f"linha {line_number}: {url}")
                        self.stats["input_skipped"] += 1
                        continue
                    items.append(ScanItem(url, self._document_context(url), 0, False))
        elif re.match(r"^https?://", input_value, re.I) or (
            source.suffix.lower() not in TEXT_EXTENSIONS
            and re.match(
                r"^(?:localhost|[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d+)?(?:/|$)",
                input_value,
            )
        ):
            url = self._normalize_url(input_value, default_scheme)
            hostname = (urlparse(url).hostname or "").lower()
            if not self.allowed_hosts:
                self.allowed_hosts.add(hostname)
                self.scope_domain = hostname
            if not self._in_scope(url):
                raise ValueError(f"alvo fora do escopo: {url}")
            items.append(ScanItem(url, self._document_context(url), 0, False))
        else:
            raise FileNotFoundError(input_value)

        dedup = {}
        for item in items:
            key = ("local:" if item.local else "url:") + item.locator
            dedup[key] = item
        self.stats["loaded"] = len(dedup)
        if self.stats["input_skipped"]:
            examples = " | ".join(static_examples)
            self._log(
                f"{Fore.YELLOW}[!] {self.stats['input_skipped']} entrada(s) de mídia/binário "
                f"ignorada(s). Exemplos: {examples}. Use --include-media para incluí-las."
            )
        if self.stats["out_of_scope"]:
            self._log(
                f"{Fore.YELLOW}[!] {self.stats['out_of_scope']} URL(s) externa(s) ignorada(s); "
                f"escopo ativo: {self.scope_domain or 'primeiro host válido'}."
            )
        return list(dedup.values())

    def _in_scope(self, url):
        if self.include_external:
            return True
        hostname = (urlparse(url).hostname or "").lower().rstrip(".")
        if hostname in self.allowed_hosts:
            return True
        return self.include_subdomains and any(
            hostname.endswith("." + allowed) for allowed in self.allowed_hosts if allowed
        )

    def _canonical(self, item):
        if item.local:
            return "file:" + str(Path(item.locator).resolve())
        parsed = urlparse(item.locator)
        return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", "", parsed.query, ""))

    def _claim(self, item):
        canonical = self._canonical(item)
        with self.lock:
            if canonical in self.visited or len(self.visited) >= self.max_assets:
                return False
            self.visited.add(canonical)
            if item.depth > 0:
                self.stats["assets_discovered"] += 1
            return True

    def _add_endpoint(self, endpoint):
        if endpoint.host:
            if not self._in_scope(f"{endpoint.scheme or 'https'}://{endpoint.host}/"):
                self._add_link(LinkItem(endpoint.url, "out-of-scope-endpoint", endpoint.source))
                return
        if is_infra_path(endpoint.route):
            # caminho de infraestrutura: inventariado como link, não como endpoint
            self._add_link(LinkItem(endpoint.url, "infra-route", endpoint.source))
            return
        # A mesma rota em http e https é o mesmo endpoint: um registro, dois esquemas.
        key = (endpoint.method, endpoint.host, endpoint.route)
        with self.lock:
            existing = self.endpoints.get(key)
            if existing is None:
                self.endpoints[key] = endpoint
                if not endpoint.host:
                    self.stats["routes_without_host"] += 1
                return
            existing.schemes.update(endpoint.schemes)
            if endpoint.host and endpoint.scheme == "https" and existing.scheme == "http":
                existing.scheme = "https"
                existing.url = endpoint.url
            existing.sources.update(endpoint.sources)
            if CONFIDENCE_RANK[endpoint.confidence] > CONFIDENCE_RANK[existing.confidence]:
                existing.confidence = endpoint.confidence
                existing.kind = endpoint.kind
                existing.raw = endpoint.raw
            existing.body_fields = tuple(dict.fromkeys(existing.body_fields + endpoint.body_fields))
            existing.auth_hint = existing.auth_hint or endpoint.auth_hint
            existing.dynamic = existing.dynamic or endpoint.dynamic
            existing.headers_hint = tuple(dict.fromkeys(existing.headers_hint + endpoint.headers_hint))
            existing.references = tuple(dict.fromkeys(existing.references + endpoint.references))

    @staticmethod
    def _link_key(value):
        parsed = urlparse(value)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            return urlunparse(("https", parsed.netloc.lower(), parsed.path or "/", "", parsed.query, ""))
        return value

    def _add_link(self, link):
        key = self._link_key(link.value)
        parsed = urlparse(link.value)
        if parsed.scheme in {"http", "https", "ws", "wss"} and parsed.netloc:
            if parsed.netloc.lower() in EXTRA_HOST_SKIP:
                return
            link.external = not self._in_scope(link.value)
        with self.lock:
            if len(self.links) >= self.max_links and key not in self.links:
                self.stats["links_suppressed"] += 1
                return
            existing = self.links.get(key)
            if existing is None:
                self.links[key] = link
                self.stats["links_found"] += 1
                if link.external:
                    host = urlparse(link.value).netloc.lower()
                    if host:
                        self.external_hosts[host] = self.external_hosts.get(host, 0) + 1
                return
            existing.sources.update(link.sources)
            existing.external = existing.external or link.external
            if link.value.startswith("https://") and existing.value.startswith("http://"):
                existing.value = link.value
            if link.kind not in existing.kind.split("|"):
                existing.kind = f"{existing.kind}|{link.kind}"

    def _add_finding(self, finding):
        if finding.noise and not self.include_noise:
            with self.lock:
                self.stats["noise_suppressed"] += 1
            return
        if finding.category == "Subdomínio relacionado" and not self._in_scope("https://" + finding.value):
            return
        key = (finding.category, finding.value)
        with self.lock:
            if key in self.findings:
                self.findings[key].sources.update(finding.sources)
                self.findings[key].references = tuple(
                    dict.fromkeys(self.findings[key].references + finding.references)
                )
            else:
                self.findings[key] = finding

    # -- análise -----------------------------------------------------------
    def _analyze(self, text, source, context_url, allow_endpoints=True):
        endpoints, findings, links = self.extractor.extract(
            text, source, context_url, assume_origin=self.assume_origin
        )
        for endpoint in endpoints:
            if not allow_endpoints:
                # corpo de erro ainda revela segredo/link, mas não é endpoint da app.
                self._add_link(LinkItem(endpoint.url, "erro-resposta", source))
                continue
            self._add_endpoint(endpoint)
        for finding in findings:
            self._add_finding(finding)
        for link in links:
            self._add_link(link)
        return len(endpoints), len(findings), len(links)

    def _analyze_source_map(self, text, source, context_url):
        try:
            source_map = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return
        if not isinstance(source_map, dict):
            return
        sources = source_map.get("sources") or []
        contents = source_map.get("sourcesContent") or []
        if not isinstance(contents, list):
            return
        with self.lock:
            self.stats["source_maps"] += 1
        links, _endpoints = extract_links(text, source, context_url, "sourcemap-sources")
        for link in links:
            self._add_link(link)
        for index, source_content in enumerate(contents):
            if not isinstance(source_content, str):
                continue
            source_name = sources[index] if index < len(sources) else f"source-{index}"
            self._analyze(source_content, f"{source}#{source_name}", context_url)

    def _analyze_document(self, text, source, context_url, kind):
        self._analyze(text, source, context_url)
        if kind != "javascript":
            # O extrator JS já inventaria rotas/URLs de bundles; nos demais
            # formatos (HTML/JSON/XML/CSS/robots/texto) varremos links aqui.
            links, endpoints = extract_links(text, source, context_url, kind)
            for link in links:
                self._add_link(link)
            for endpoint in endpoints:
                if endpoint.kind == "html-form":
                    self.stats["forms_found"] += 1
                self._add_endpoint(endpoint)
        if kind == "javascript":
            with self.lock:
                self.stats["js_documents"] += 1
        elif kind == "html":
            with self.lock:
                self.stats["html_documents"] += 1
        elif kind == "json":
            with self.lock:
                self.stats["json_documents"] += 1
        elif kind == "xml":
            with self.lock:
                self.stats["xml_documents"] += 1
        elif kind == "css":
            with self.lock:
                self.stats["css_documents"] += 1
        else:
            with self.lock:
                self.stats["text_documents"] += 1

    @staticmethod
    def _detect_kind(source, requested_suffix, content_type, text):
        lowered_ct = (content_type or "").lower()
        probe = text[:8192]
        if "source-map" in lowered_ct or requested_suffix in SOURCE_MAP_EXTENSIONS:
            return "sourcemap"
        if requested_suffix in JS_EXTENSIONS or "javascript" in lowered_ct or "ecmascript" in lowered_ct:
            return "javascript"
        if "html" in lowered_ct or re.search(r"<(?:!doctype|html|head|body)\b", probe, re.I):
            return "html"
        if requested_suffix in {".json", ".jsonld", ".webmanifest"} or "json" in lowered_ct:
            return "json"
        if requested_suffix in {".xml", ".xsl", ".xslt", ".rss", ".atom"} or "xml" in lowered_ct:
            return "xml"
        if re.match(r"^\s*<\?xml", probe, re.I):
            return "xml"
        if requested_suffix == ".css" or "text/css" in lowered_ct:
            return "css"
        if Path((urlparse(source).path or "").split("?", 1)[0]).name.lower() in {"robots.txt", "robots"}:
            return "robots"
        if probe.lstrip()[:1] in "{[" and re.search(r"^\s*[\{\[]", probe):
            try:
                json.loads(probe if len(text) <= 8192 else probe)
                return "json"
            except (json.JSONDecodeError, ValueError):
                return "text"
        return "text"

    def _discover_assets(self, text, source_url, context_url, content_type, depth):
        if depth >= self.depth:
            return []
        candidates = set()

        if "html" in content_type or re.search(r"<(?:html|script|head|body)\b", text[:5000], re.I):
            try:
                soup = BeautifulSoup(text, "html.parser")
                base_tag = soup.find("base", href=True)
                asset_base = source_url if urlparse(source_url).scheme == "file" else context_url
                resolution_base = urljoin(asset_base, base_tag["href"]) if base_tag else asset_base
                for tag in soup.find_all("script", src=True):
                    candidates.add(urljoin(resolution_base, tag["src"]))
                for tag in soup.find_all("link", href=True):
                    rel = {str(value).lower() for value in (tag.get("rel") or [])}
                    as_value = str(tag.get("as") or "").lower()
                    if "modulepreload" in rel or ("preload" in rel and as_value in {"script", "fetch"}):
                        candidates.add(urljoin(resolution_base, tag["href"]))
                if self.follow_links:
                    for tag in soup.find_all(["a", "area", "iframe", "frame"], href=True):
                        href = tag.get("href")
                        rel = {str(value).lower() for value in (tag.get("rel") or [])}
                        if not href or "nofollow" in rel:
                            continue
                        candidates.add(urljoin(resolution_base, href.strip()))
                    for tag in soup.find_all("iframe", src=True):
                        candidates.add(urljoin(resolution_base, tag["src"].strip()))
            except Exception:
                pass

        for match in re.finditer(r"(?://[#@]\s*sourceMappingURL=)([^\s\"']+)", text):
            candidates.add(urljoin(source_url, decode_js_string(match.group(1))))

        if self.follow_chunks:
            for match in re.finditer(
                r"""[\"']([^\"']+\.(?:js|mjs|cjs|map|json)(?:\?[^\"']*)?)[\"']""",
                text,
                re.I,
            ):
                value = decode_js_string(match.group(1))
                if len(value) < 1024:
                    candidates.add(urljoin(source_url, value))

        discovered = []
        for candidate in sorted(candidates):
            if len(candidate) > 2048 or has_unresolved_url_syntax(candidate):
                continue
            parsed = urlparse(candidate)
            if parsed.scheme == "file":
                local_path = Path(unquote(parsed.path))
                if local_path.is_file():
                    discovered.append(ScanItem(str(local_path.resolve()), context_url, depth + 1, True))
                continue
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            if not self._in_scope(candidate):
                continue
            if not self.follow_links and Path(parsed.path).suffix.lower() in MEDIA_EXTENSIONS:
                continue
            discovered.append(ScanItem(candidate, context_url, depth + 1, False))

        return discovered

    def _read_local(self, path):
        raw = Path(path).read_bytes()
        truncated = len(raw) > self.max_bytes
        raw = raw[:self.max_bytes]
        return raw.decode("utf-8", errors="replace"), truncated, len(raw)

    def _process(self, item):
        item_started = time.monotonic()
        download_seconds = 0.0
        if item.local:
            self._log(f"{Fore.YELLOW}[>] LEITURA: {item.locator}")
            download_started = time.monotonic()
            try:
                text, truncated, size = self._read_local(item.locator)
            except OSError as error:
                elapsed = time.monotonic() - item_started
                self._log(f"{Fore.RED}[-] Falha na LEITURA após {elapsed:.2f}s: {item.locator}: {error}")
                with self.lock:
                    self.stats["errors"] += 1
                self._record_timing(ScanTiming(item.locator, "erro-leitura", total_seconds=elapsed))
                return []
            download_seconds = time.monotonic() - download_started
            resolved_path = Path(item.locator).resolve()
            source = resolved_path.as_uri()
            context = item.context_url or self.base_url
            mapped_url = self.url_map.get(str(resolved_path)) or url_from_mirror_path(resolved_path)
            if mapped_url:
                source = mapped_url
                context = item.context_url or mapped_url
            content_type = ""
            status_label = "local"
            with self.lock:
                self.stats["local_ok"] += 1
        else:
            self._log(f"{Fore.YELLOW}[>] DOWNLOAD: {item.locator}")
            download_started = time.monotonic()
            try:
                result = self.client.fetch(item.locator, self._in_scope)
            except requests.RequestException as error:
                download_seconds = time.monotonic() - download_started
                self._log(
                    f"{Fore.RED}[-] Falha no DOWNLOAD após {download_seconds:.2f}s: "
                    f"{item.locator}: {error}"
                )
                with self.lock:
                    self.stats["errors"] += 1
                self._record_timing(
                    ScanTiming(
                        item.locator, "erro-download", download_seconds=download_seconds,
                        total_seconds=time.monotonic() - item_started,
                    )
                )
                return []
            download_seconds = time.monotonic() - download_started
            text, truncated, size = result.text, result.truncated, result.size
            source, content_type = result.final_url, result.content_type
            context = item.context_url or result.final_url
            status_label = str(result.status)
            with self.lock:
                self.stats["remote_ok"] += 1

        requested_suffix = Path(
            urlparse(item.locator).path if not item.local else item.locator
        ).suffix.lower()

        looks_html = "html" in content_type or bool(re.search(r"<(?:!doctype|html|head|body)\b", text[:4096], re.I))
        if requested_suffix in {".js", ".mjs", ".cjs", ".map"} and looks_html:
            with self.lock:
                self.stats["skipped"] += 1
            self._log(f"{Fore.YELLOW}[!] Asset ignorado: resposta HTML no lugar de JavaScript: {source}")
            return []

        # Filtro de binário por conteúdo (mesmo quando a extensão não denuncia).
        probe = text[:4096]
        if "\x00" in probe:
            with self.lock:
                self.stats["binary_skipped"] += 1
            self._log(f"{Fore.YELLOW}[!] Asset ignorado: conteúdo binário: {source}")
            return []

        if looks_html and not item.local:
            fingerprint = (urlparse(source).hostname or "", hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest())
            with self.lock:
                if fingerprint in self.content_fingerprints:
                    self.stats["duplicate_content"] += 1
                    return []
                self.content_fingerprints.add(fingerprint)

        kind = self._detect_kind(source, requested_suffix, content_type, text)
        if kind == "css" and self.skip_css and not item.local:
            with self.lock:
                self.stats["skipped"] += 1
            return []

        self._log(
            f"{Fore.BLUE}[>] ANÁLISE ({kind}, download {download_seconds:.2f}s, "
            f"{size} bytes): {source}"
        )
        analysis_started = time.monotonic()
        if kind == "sourcemap":
            self._analyze_source_map(text, source, context)
        else:
            self._analyze_document(text, source, context, kind)
        analysis_seconds = time.monotonic() - analysis_started

        discovery_started = time.monotonic()
        discovered = self._discover_assets(text, source, context or source, content_type, item.depth)
        discovery_seconds = time.monotonic() - discovery_started
        total_seconds = time.monotonic() - item_started

        with self.lock:
            self.stats["processed"] += 1
            self.stats["bytes"] += size
            self.stats["truncated"] += int(truncated)
        suffix = " [truncado]" if truncated else ""
        self._record_timing(
            ScanTiming(
                source, "concluído", download_seconds, analysis_seconds,
                discovery_seconds, total_seconds, size,
            )
        )
        self._log(
            f"{Fore.GREEN}[+] CONCLUÍDO ({status_label}) "
            f"[download {download_seconds:.2f}s | análise {analysis_seconds:.2f}s | "
            f"descoberta {discovery_seconds:.2f}s | total {total_seconds:.2f}s]: "
            f"{source}{suffix}"
        )
        return discovered

    def _probe(self, endpoint):
        started = time.monotonic()
        try:
            result = self.client.fetch(endpoint.url, self._in_scope)
        except requests.RequestException as error:
            endpoint.status = 0
            self._log(f"{Fore.YELLOW}[!] Validação falhou ({type(error).__name__}): {endpoint.url}")
            return
        endpoint.status = int(result.status)
        elapsed = time.monotonic() - started
        color = Fore.GREEN if result.status < 400 else Fore.YELLOW
        self._log(f"{color}[=] {result.status} {endpoint.url} ({elapsed:.2f}s)")

    def validate_endpoint_urls(self):
        """Confirma se a URL completa responde com dado ou é 404/erro."""
        candidates = [
            endpoint for endpoint in self.endpoints.values()
            if endpoint.host and not endpoint.status
        ]
        if not candidates:
            return
        for endpoint in candidates:
            known = self.harvest_status.get(endpoint.url)
            if not known:
                parsed = urlparse(endpoint.url)
                known = self.harvest_status.get(
                    urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", parsed.query, ""))
                )
            if not known:
                # mesmo host: tenta qualquer esquema/variação de barra final
                parsed = urlparse(endpoint.url)
                for candidate in (
                    urlunparse(("https", parsed.netloc, parsed.path or "/", "", parsed.query, "")),
                    urlunparse(("http", parsed.netloc, parsed.path or "/", "", parsed.query, "")),
                    urlunparse(("https", parsed.netloc, (parsed.path or "/").rstrip("/") or "/", "", "", "")),
                ):
                    if candidate in self.harvest_status:
                        known = self.harvest_status[candidate]
                        break
            if known:
                endpoint.status = known
        pending = [endpoint for endpoint in candidates if not endpoint.status]
        if not pending:
            self._log(f"{Fore.BLUE}[*] Status reaproveitado do harvest para {len(candidates)} endpoint(s)")
            return
        if not self.validate_limit or self.validate_limit <= 0:
            return
        pending = pending[: self.validate_limit]
        with self.lock:
            self.stats["validated_pending"] = len(pending)
        self._log(f"{Fore.BLUE}[*] Validando {len(pending)} endpoint(s) com host (GET)")
        with ThreadPoolExecutor(max_workers=max(1, min(self.threads, 20))) as executor:
            futures = [executor.submit(self._probe, endpoint) for endpoint in pending]
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception:
                    continue
        with self.lock:
            self.stats["validated"] = sum(1 for endpoint in pending if endpoint.status)
            self.stats["validated_404"] = sum(1 for endpoint in pending if endpoint.status >= 400)

    def run(self, initial_items):
        pending = list(initial_items)
        started = time.monotonic()
        while pending and len(self.visited) < self.max_assets:
            if self.scan_timeout and time.monotonic() - started >= self.scan_timeout:
                self.stats["deadline_reached"] = 1
                self.stats["skipped"] += len(pending)
                self._log(f"{Fore.YELLOW}[!] Prazo global atingido; {len(pending)} item(ns) não processado(s).")
                break

            batch = []
            while pending and len(batch) < self.threads:
                item = pending.pop(0)
                if self._claim(item):
                    batch.append(item)
            if not batch:
                continue

            discovered = []
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                future_map = {executor.submit(self._process, item): item for item in batch}
                for future in as_completed(future_map):
                    try:
                        discovered.extend(future.result())
                    except Exception as error:
                        item = future_map[future]
                        self._log(f"{Fore.RED}[!] Erro inesperado em {item.locator}: {error}")
                        with self.lock:
                            self.stats["errors"] += 1
            pending.extend(discovered)

        if pending and len(self.visited) >= self.max_assets:
            self.stats["skipped"] += len(pending)
            self._log(f"{Fore.YELLOW}[!] Limite de {self.max_assets} assets atingido; fila restante descartada.")

        self.stats["scan_seconds"] = round(time.monotonic() - started, 3)

        print(
            f"\n{Fore.CYAN}[*] Processados: {self.stats['processed']} | "
            f"Endpoints: {len(self.endpoints)} | Rotas/links: {len(self.links)} | "
            f"Achados complementares: {len(self.findings)} | "
            f"Tempo: {self.stats['scan_seconds']:.2f}s"
        )


# ---------------------------------------------------------------------------
# Relatórios
# ---------------------------------------------------------------------------

def curl_target(endpoint):
    if endpoint.host:
        return endpoint.url
    return "https://HOST" + endpoint.route


def build_curl(endpoint, insecure=True, timeout=15):
    method = endpoint.method.upper()
    target = curl_target(endpoint)
    command = ["curl", "--globoff", "-i", "-sS", "--max-time", str(timeout)]
    if insecure and target.startswith("https://"):
        command.append("-k")

    if method == "WS":
        command.extend(["-N", target])
        return shlex.join(command)

    if method == "HEAD":
        command.append("-I")
    else:
        command.extend(["-X", method])
    command.extend(["-H", "Accept: application/json"])

    if endpoint.auth_hint:
        command.extend(["-H", "Authorization: Bearer <TOKEN>"])
    for header in endpoint.headers_hint:
        lowered = header.lower()
        if lowered in {"authorization", "accept"}:
            continue
        if lowered == "x-api-key":
            command.extend(["-H", "X-API-Key: <API_KEY>"])
        elif lowered in {"x-csrf-token", "x-xsrf-token"}:
            command.extend(["-H", f"{header}: <CSRF_TOKEN>"])
        elif lowered in {"x-auth-token", "apikey"}:
            command.extend(["-H", f"{header}: <TOKEN>"])
        elif lowered == "x-tenant-id":
            command.extend(["-H", "X-Tenant-ID: <TENANT_ID>"])

    if method in {"POST", "PUT", "PATCH"}:
        command.extend(["-H", "Content-Type: application/json"])
        payload = {
            field_name: f"<{field_name}>"
            for field_name in endpoint.body_fields
        }
        command.extend([
            "--data",
            json.dumps(payload, ensure_ascii=False) if payload else "<PAYLOAD_JSON>",
        ])

    command.append(target)
    return shlex.join(command)


def endpoint_to_dict(endpoint, insecure=True, timeout=15):
    return {
        "method": endpoint.method,
        "url": endpoint.url,
        "route": endpoint.route,
        "host": endpoint.host,
        "scheme": endpoint.scheme,
        "host_source": endpoint.host_source,
        "raw": endpoint.raw,
        "kind": endpoint.kind,
        "confidence": endpoint.confidence,
        "dynamic": endpoint.dynamic,
        "group": endpoint.group,
        "path_params": list(endpoint.path_params),
        "query_params": list(endpoint.query_params),
        "body_fields": list(endpoint.body_fields),
        "headers_hint": list(endpoint.headers_hint),
        "schemes": sorted(endpoint.schemes) or ([endpoint.scheme] if endpoint.scheme else []),
        "status": endpoint.status,
        "validated": bool(endpoint.status),
        "auth_hint": endpoint.auth_hint,
        "sources": sorted(endpoint.sources),
        "references": list(endpoint.references),
        "curl": build_curl(endpoint, insecure, timeout),
    }


def link_to_dict(link):
    return {
        "value": link.value,
        "kind": link.kind,
        "external": link.external,
        "sources": sorted(link.sources)[:10],
    }


def finding_to_dict(finding, redact=False):
    return {
        "category": finding.category,
        "value": mask_secret(finding.value) if redact and finding.secret else finding.value,
        "severity": finding.severity,
        "description": finding.description,
        "recommendation": finding_guidance(finding.category),
        "secret": finding.secret,
        "noise": finding.noise,
        "sources": sorted(finding.sources),
        "references": list(finding.references),
    }


def finding_guidance(category):
    if category.startswith("IPv4"):
        return "Correlacione o endereço com o escopo e verifique se revela infraestrutura interna ou serviço público inesperado."
    if category == "Email":
        return "Confirme se o contato deveria estar público e evite qualquer uso fora da avaliação autorizada."
    return FINDING_GUIDANCE.get(category, "Valide o contexto e o impacto manualmente antes de classificar o achado.")


def collect_fuzz_routes(scanner):
    """Rotas sem esquema/host, prontas para wordlist de fuzzing."""
    routes = set()
    for endpoint in scanner.endpoints.values():
        if is_fuzzing_route(endpoint.route):
            routes.add(endpoint.route)
    for link in scanner.links.values():
        if link.external:
            continue
        resolved = resolve_candidate(link.value)
        if not resolved:
            continue
        if is_fuzzing_route(resolved["route"]):
            routes.add(resolved["route"])
    return sorted(routes)


def write_fuzz_hits(scanner, path):
    """Lista o que o mini-fuzz encontrou (caminhos, status e URL), fora do inventário."""
    if not path:
        return 0
    rows = []
    for endpoint in scanner.endpoints.values():
        if is_infra_path(endpoint.route):
            rows.append(f"{endpoint.status or 0}\t{endpoint.url}")
    for link in scanner.links.values():
        if "infra-route" in link.kind:
            rows.append(f"0\t{link.value}")
    rows = sorted(set(rows))
    if rows:
        write_private_text(path, "\n".join(rows) + "\n")
        print(f"{Fore.GREEN}[OK] Caminhos de infraestrutura ({len(rows)}): {path}")
    return len(rows)


def write_routes_report(scanner, routes_file, fuzz_file=None):
    routes = collect_fuzz_routes(scanner)
    if routes_file:
        write_private_text(routes_file, "\n".join(routes) + "\n")
        print(f"{Fore.GREEN}[OK] Rotas para fuzzing ({len(routes)}): {routes_file}")
    if fuzz_file:
        variants = sorted({fuzz_variant(route) for route in routes})
        write_private_text(fuzz_file, "\n".join(variants) + "\n")
        print(f"{Fore.GREEN}[OK] Variante FUZZ ({len(variants)}): {fuzz_file}")
    return routes


def endpoint_sort_key(endpoint):
    host_rank = 0 if endpoint.host else 1
    api_rank = 0 if looks_like_api(endpoint.route) else 1
    return (
        host_rank,
        -CONFIDENCE_RANK.get(endpoint.confidence, 0),
        api_rank,
        len(endpoint.route),
        endpoint.route,
        endpoint.method,
    )


def write_private_text(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as output:
        output.write(content)
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def generate_report(scanner, output_file, redact_secrets=False, timeout=15):
    endpoints = sorted(scanner.endpoints.values(), key=endpoint_sort_key)
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(
        scanner.findings.values(),
        key=lambda finding: (severity_order.get(finding.severity, 9), finding.category, finding.value),
    )
    with_host = [endpoint for endpoint in endpoints if endpoint.host]
    without_host = [endpoint for endpoint in endpoints if not endpoint.host]
    internal_links = sorted(
        (link for link in scanner.links.values() if not link.external),
        key=lambda item: item.value,
    )
    external_links = sorted(
        (link for link in scanner.links.values() if link.external),
        key=lambda item: item.value,
    )
    external_hosts = sorted(scanner.external_hosts.items(), key=lambda item: (-item[1], item[0]))
    external_by_host: dict[str, list[str]] = {}
    for link in external_links:
        host = urlparse(link.value).netloc.lower()
        if host and len(external_by_host.get(host, [])) < 3:
            external_by_host.setdefault(host, []).append(link.value)

    lines = [
        "BIRD-CRAFTJS — RELATÓRIO UNIFICADO",
        f"Versão: {TOOL_VERSION}",
        f"Gerado em: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Escopo: {scanner.scope_domain or '(não informado)'}",
        "=" * 88,
        "",
        "RESUMO",
        f"  Alvos carregados: {scanner.stats['loaded']}",
        f"  Entradas de mídia/binário ignoradas: {scanner.stats['input_skipped']}",
        f"  Entradas inválidas ignoradas: {scanner.stats['invalid_input']}",
        f"  Documentos/assets processados: {scanner.stats['processed']}",
        f"    HTML: {scanner.stats['html_documents']} | JS/map: {scanner.stats['source_maps']} source maps"
        f" | JSON: {scanner.stats['json_documents']} | XML: {scanner.stats['xml_documents']}"
        f" | CSS: {scanner.stats['css_documents']} | texto: {scanner.stats['text_documents']}",
        f"  Assets descobertos: {scanner.stats['assets_discovered']}",
        f"  Source maps analisados: {scanner.stats['source_maps']}",
        f"  Falhas de leitura/rede: {scanner.stats['errors']}",
        f"  Itens não processados: {scanner.stats['skipped']}",
        f"  Conteúdo binário ignorado por conteúdo: {scanner.stats['binary_skipped']}",
        f"  Prazo global atingido: {'sim' if scanner.stats['deadline_reached'] else 'não'}",
        f"  Conteúdo analisado: {scanner.stats['bytes']} bytes",
        f"  Respostas truncadas no limite: {scanner.stats['truncated']}",
        f"  Endpoints de API únicos: {len(endpoints)} "
        f"(com host: {len(with_host)} | rota relativa: {len(without_host)})",
        f"  Rotas/links estáticos: {len(internal_links)} internos | {len(external_links)} externos",
        f"  Hosts externos referenciados: {len(external_hosts)}",
        f"  Formulários HTML detectados: {scanner.stats['forms_found']}",
        f"  Indicadores de baixo sinal suprimidos: {scanner.stats['noise_suppressed']}",
        f"  Outros achados únicos: {len(findings)}",
        f"  Tempo total do scan: {scanner.stats['scan_seconds']:.2f} segundos",
        "",
        "NOTA DE USO",
        "  O host da API NÃO é deduzido a partir da origem do arquivo analisado.",
        "  * 'host determinado'  -> veio de URL absoluta ou baseURL declarada no próprio código;",
        "  * 'host não determinado' -> a rota é relativa; o curl usa https://HOST como marcador.",
        "  Substitua HOST, <TOKEN>, <API_KEY> e <...> antes de executar. Parâmetros dinâmicos",
        "  aparecem como :nome (ex.: /users/:id). Revise o JSON de payload antes de POST/PUT/PATCH.",
        "",
        "=" * 88,
        "ENDPOINTS DE API — HOST DETERMINADO NO CÓDIGO",
        "=" * 88,
    ]

    if not with_host:
        lines.append("\nNenhum endpoint com host determinado.")
    for index, endpoint in enumerate(with_host, start=1):
        lines.extend(
            [
                "",
                f"[{index}] {endpoint.method} {endpoint.url}",
                f"    Confiança: {endpoint.confidence} | Origem da detecção: {endpoint.kind}",
                f"    Host: {endpoint.host} ({HOST_SOURCE_LABEL.get(endpoint.host_source, endpoint.host_source)})"
                f" | Esquemas: {'/'.join(sorted(endpoint.schemes)) or endpoint.scheme or 'n/d'}"
                f" | HTTP: {endpoint.status if endpoint.status else 'não testado'}",
                f"    Expressão/rota original: {endpoint.raw}",
                f"    Dinâmico: {'sim' if endpoint.dynamic else 'não'}"
                f" | Path params: {', '.join(endpoint.path_params) if endpoint.path_params else 'nenhum'}",
                f"    Query params: {', '.join(endpoint.query_params) if endpoint.query_params else 'nenhum'}",
                f"    Campos de corpo inferidos: {', '.join(endpoint.body_fields) if endpoint.body_fields else 'nenhum'}",
                f"    Cabeçalhos observados: {', '.join(endpoint.headers_hint) if endpoint.headers_hint else 'nenhum'}",
                f"    Autenticação observada: {'sim' if endpoint.auth_hint else 'não/inconclusivo'}",
                "    Encontrado em:",
                *[f"      - {reference}" for reference in endpoint.references],
                "    CURL PARA TESTE:",
                f"      {build_curl(endpoint, not scanner.verify_tls, timeout)}",
                "-" * 88,
            ]
        )

    lines.extend(["", "=" * 88, "ROTAS DE API — HOST NÃO DETERMINADO (RELATIVAS)", "=" * 88])
    if not without_host:
        lines.append("\nNenhuma rota relativa reconstruída.")
    for index, endpoint in enumerate(without_host, start=1):
        lines.extend(
            [
                "",
                f"[{index}] {endpoint.method} {endpoint.route}",
                f"    Confiança: {endpoint.confidence} | Origem da detecção: {endpoint.kind}"
                f" | Host: {HOST_SOURCE_LABEL.get(endpoint.host_source, endpoint.host_source)}",
                f"    Expressão original: {endpoint.raw}",
                f"    Dinâmico: {'sim' if endpoint.dynamic else 'não'}"
                f" | Path params: {', '.join(endpoint.path_params) if endpoint.path_params else 'nenhum'}"
                f" | Query params: {', '.join(endpoint.query_params) if endpoint.query_params else 'nenhum'}",
                f"    Campos de corpo inferidos: {', '.join(endpoint.body_fields) if endpoint.body_fields else 'nenhum'}",
                f"    Autenticação observada: {'sim' if endpoint.auth_hint else 'não/inconclusivo'}",
                "    Encontrado em:",
                *[f"      - {reference}" for reference in endpoint.references],
                "    CURL PARA TESTE (defina HOST após confirmar o serviço real):",
                f"      {build_curl(endpoint, not scanner.verify_tls, timeout)}",
                "-" * 88,
            ]
        )

    lines.extend(["", "=" * 88, f"ROTAS E LINKS INTERNOS DESCOBERTOS ESTATICAMENTE ({len(internal_links)})", "=" * 88])
    if not internal_links:
        lines.append("\nNenhuma rota/link interno encontrado.")
    for index, link in enumerate(internal_links[:2000], start=1):
        lines.append(f"[{index}] {link.value}  [{link.kind}]")
    if len(internal_links) > 2000:
        lines.append(f"... {len(internal_links) - 2000} item(ns) adicionais no JSON.")

    lines.extend(["", "=" * 88, f"REFERÊNCIAS EXTERNAS ({len(external_hosts)} hosts)", "=" * 88])
    if not external_links:
        lines.append("\nNenhuma referência externa encontrada no código analisado.")
    for index, (host, count) in enumerate(external_hosts[:60], start=1):
        lines.append(f"[{index}] {host} — {count} referência(s)")
        lines.extend(f"      - {value}" for value in external_by_host.get(host, []))
    if len(external_hosts) > 60:
        lines.append(f"... {len(external_hosts) - 60} host(s) adicional(is) no JSON.")
    lines.append("  Referências externas são apenas inventário: não foram requisitadas.")

    slowest = sorted(scanner.timings, key=lambda timing: timing.total_seconds, reverse=True)[:15]
    lines.extend(["", "=" * 88, "DIAGNÓSTICO DE DESEMPENHO", "=" * 88])
    if not slowest:
        lines.append("\nNenhuma medição de desempenho disponível.")
    for index, timing in enumerate(slowest, start=1):
        lines.extend(
            [
                "",
                f"[{index}] {timing.source}",
                f"    Status: {timing.status} | Tamanho: {timing.size} bytes",
                f"    Download/leitura: {timing.download_seconds:.2f}s | "
                f"Análise: {timing.analysis_seconds:.2f}s | "
                f"Descoberta: {timing.discovery_seconds:.2f}s | "
                f"Total: {timing.total_seconds:.2f}s",
            ]
        )

    lines.extend(["", "=" * 88, "ACHADOS COMPLEMENTARES", "=" * 88])
    if not findings:
        lines.append("\nNenhum segredo, infraestrutura ou indicador complementar encontrado.")
    for index, finding in enumerate(findings, start=1):
        value = mask_secret(finding.value) if redact_secrets and finding.secret else finding.value
        lines.extend(
            [
                "",
                f"[{index}] {finding.category} [{finding.severity.upper()}]",
                f"    Valor: {value}",
                f"    Descrição: {finding.description}",
                f"    Validação sugerida: {finding_guidance(finding.category)}",
                "    Encontrado em:",
                *[f"      - {reference}" for reference in finding.references],
                "-" * 88,
            ]
        )

    write_private_text(output_file, "\n".join(lines) + "\n")
    print(f"{Fore.GREEN}[OK] Relatório salvo: {output_file}")


def generate_json_report(scanner, output_file, redact_secrets=False, timeout=15, routes=None):
    routes = routes if routes is not None else collect_fuzz_routes(scanner)
    payload = {
        "tool": "Bird-CraftJS",
        "version": TOOL_VERSION,
        "scope_domain": scanner.scope_domain,
        "generated_at": datetime.now().astimezone().isoformat(),
        "stats": dict(scanner.stats),
        "schema": {
            "endpoint": ["method", "url", "route", "host", "host_source", "kind", "confidence",
                         "path_params", "query_params", "body_fields", "headers_hint",
                         "sources", "references", "curl"],
            "host_policy": "host preenchido apenas com URL absoluta ou baseURL declarada; "
                           "rotas relativas usam url = rota e curl com marcador HOST",
        },
        "timings": [timing.__dict__ for timing in scanner.timings],
        "endpoints": [
            endpoint_to_dict(endpoint, not scanner.verify_tls, timeout)
            for endpoint in sorted(scanner.endpoints.values(), key=endpoint_sort_key)
        ],
        "links": [
            link_to_dict(link)
            for link in sorted(scanner.links.values(), key=lambda item: (item.external, item.value))
        ],
        "external_hosts": [
            {"host": host, "references": count}
            for host, count in sorted(scanner.external_hosts.items(), key=lambda item: (-item[1], item[0]))
        ],
        "findings": [
            finding_to_dict(finding, redact_secrets)
            for finding in scanner.findings.values()
        ],
        "routes": routes,
        "fuzz_routes": [fuzz_variant(route) for route in routes],
    }
    write_private_text(output_file, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    print(f"{Fore.GREEN}[OK] JSON salvo: {output_file}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="Analisa páginas, JavaScript, JSON, XML, CSS e source maps para reconstruir rotas e endpoints."
    )
    parser.add_argument("input", nargs="?", help="arquivo de alvos, arquivo textual ou URL")
    parser.add_argument("-f", "--file", dest="input_file", help="compatibilidade: arquivo de alvos ou fonte")
    parser.add_argument("-t", "--threads", type=int, default=10, help="threads simultâneas (padrão: 10)")
    parser.add_argument("-o", "--output", default=DEFAULT_OUTPUT, help=f"relatório TXT (padrão: {DEFAULT_OUTPUT})")
    parser.add_argument("--json-output", help="salva também um relatório JSON estruturado")
    parser.add_argument(
        "--routes-output",
        help="grava a lista de rotas (sem esquema/host, uma por linha) para wordlist de fuzzing",
    )
    parser.add_argument(
        "--fuzz-hits-output",
        help="grava os caminhos de infraestrutura encontrados (fora do inventário de endpoints)",
    )
    parser.add_argument(
        "--routes-fuzz-output",
        help="grava a mesma lista com :param trocado por FUZZ (pronto para ffuf/wfuzz)",
    )
    parser.add_argument(
        "--depth", type=int,
        help="profundidade de assets (automática: 0 para listas/JS, 2 para uma página)",
    )
    parser.add_argument("--max-assets", type=int, default=500, help="limite global de documentos/assets (padrão: 500)")
    parser.add_argument("--max-mb", type=float, default=5.0, help="máximo baixado por asset em MiB (padrão: 5)")
    parser.add_argument("--timeout", type=float, default=8, help="timeout HTTP por tentativa em segundos (padrão: 8)")
    parser.add_argument("--retries", type=int, default=0, help="repetições para erros transitórios (padrão: 0)")
    parser.add_argument("--delay", type=float, default=0.3, help="atraso aleatório máximo por request")
    parser.add_argument(
        "--scan-timeout", type=float, default=180,
        help="prazo global do scan em segundos; 0 desativa (padrão: 180)",
    )
    parser.add_argument("--default-scheme", choices=("https", "http"), default="https")
    parser.add_argument("--base-url", help="URL base para resolver rotas de arquivos locais")
    parser.add_argument("--scope-domain", help="domínio raiz autorizado; hosts externos são inventariados, não testados")
    parser.add_argument("--harvest-index", help="índice JSON do Bird-Harvest (mapeia arquivo local -> URL de origem)")
    parser.add_argument(
        "--validate-endpoints", dest="validate_endpoints", action="store_true",
        help="confirma por HTTP se cada URL completa responde (padrão: usa o status do harvest)",
    )
    parser.add_argument("--validate-limit", type=int, default=300, help="máximo de endpoints validados por HTTP")
    parser.add_argument("--verify-tls", action="store_true", help="valida certificados TLS")
    parser.add_argument("--include-external-assets", action="store_true", help="baixa scripts de hosts externos")
    parser.add_argument("--include-subdomains", action="store_true", help="permite assets em subdomínios dos alvos")
    parser.add_argument(
        "--include-media", dest="include_media", action="store_true",
        help="inclui CSS/imagens/fontes/mídia/binários na análise (desativado por padrão)",
    )
    parser.add_argument(
        "--skip-css", action="store_true", help="não baixa/analisa folhas de estilo CSS",
    )
    parser.add_argument(
        "--follow-links", action="store_true",
        help="segue links HTML internos (a, area, iframe) além de scripts, respeitando --max-assets",
    )
    parser.add_argument(
        "--assume-source-origin", action="store_true",
        help="preenche o host com a origem do documento (comportamento antigo); desativado por padrão",
    )
    parser.add_argument(
        "--include-noise", action="store_true",
        help="inclui indicadores de baixo sinal (e-mail, IPv4, caminhos locais) nos relatórios",
    )
    parser.add_argument("--max-links", type=int, default=DEFAULT_MAX_LINKS, help=f"limite de rotas/links (padrão: {DEFAULT_MAX_LINKS})")
    chunk_group = parser.add_mutually_exclusive_group()
    chunk_group.add_argument(
        "--follow-chunks", dest="follow_chunks", action="store_true",
        help="segue referências literais a outros chunks JS/map/json",
    )
    chunk_group.add_argument(
        "--no-follow-chunks", dest="follow_chunks", action="store_false",
        help="não expande referências literais a chunks (sourceMappingURL ainda é seguido)",
    )
    parser.set_defaults(follow_chunks=None)
    parser.add_argument("--redact-secrets", action="store_true", help="mascara segredos nos relatórios")
    return parser


def infer_default_depth(items):
    """Evita explosão de fila quando a entrada já é uma lista de assets."""
    asset_suffixes = {".js", ".mjs", ".cjs", ".map"}
    only_assets = all(
        Path(urlparse(item.locator).path if not item.local else item.locator).suffix.lower()
        in asset_suffixes
        for item in items
    )
    return 0 if len(items) > 1 or only_assets else 2


def main(argv=None):
    args = build_parser().parse_args(argv)
    input_value = args.input_file or args.input
    if not input_value:
        build_parser().error("informe INPUT ou use -f/--file")
    if args.input_file and args.input and args.input_file != args.input:
        build_parser().error("informe a entrada uma única vez")
    if not 1 <= args.threads <= 100:
        build_parser().error("--threads deve estar entre 1 e 100")
    if args.depth is not None and not 0 <= args.depth <= 5:
        build_parser().error("--depth deve estar entre 0 e 5")
    if (
        args.max_assets < 1 or args.max_mb <= 0 or args.timeout <= 0 or args.retries < 0
        or args.delay < 0 or args.scan_timeout < 0 or args.max_links < 1
    ):
        build_parser().error("limites, timeout, retries e delay devem usar valores válidos")

    if not args.verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    scanner = Scanner(
        threads=args.threads,
        timeout=args.timeout,
        retries=args.retries,
        max_bytes=int(args.max_mb * 1024 * 1024),
        verify_tls=args.verify_tls,
        delay=args.delay,
        depth=args.depth if args.depth is not None else 0,
        max_assets=args.max_assets,
        include_external=args.include_external_assets,
        include_subdomains=args.include_subdomains,
        base_url=args.base_url,
        scan_timeout=args.scan_timeout,
        include_media=args.include_media,
        follow_chunks=False,
        scope_domain=args.scope_domain,
        follow_links=args.follow_links,
        max_links=args.max_links,
        assume_origin=args.assume_source_origin,
        include_noise=args.include_noise,
        skip_css=args.skip_css,
        validate_endpoints=args.validate_endpoints,
        validate_limit=args.validate_limit,
    )
    if args.harvest_index:
        mapped = scanner.load_harvest_index(args.harvest_index)
        print(f"{Fore.BLUE}[*] Harvest: {mapped} arquivo(s) mapeado(s) para a URL de origem")

    try:
        items = scanner.load_items(input_value, args.default_scheme)
    except (FileNotFoundError, OSError) as error:
        print(f"{Fore.RED}[ERRO] Entrada não encontrada ou ilegível: {error}", file=sys.stderr)
        return 1
    if not items:
        print(f"{Fore.RED}[ERRO] Nenhum alvo válido encontrado.", file=sys.stderr)
        return 1

    if args.depth is None:
        scanner.depth = infer_default_depth(items)
    scanner.follow_chunks = args.follow_chunks if args.follow_chunks is not None else len(items) == 1

    print(f"\n{Fore.CYAN}BIRD-CRAFTJS v{TOOL_VERSION} — scanner unificado (rota-first)")
    depth_mode = f"{scanner.depth} ({'automática' if args.depth is None else 'manual'})"
    chunks_mode = "sim" if scanner.follow_chunks else "não (lista protegida contra expansão)"
    host_mode = "origem do documento (legado)" if scanner.assume_origin else "somente host evidenciado"
    print(
        f"{Fore.BLUE}[*] Alvos iniciais: {len(items)} | threads: {args.threads} | "
        f"profundidade: {depth_mode} | seguir chunks: {chunks_mode} | host: {host_mode}"
    )
    scanner.run(items)
    if scanner.should_validate or scanner.harvest_status:
        scanner.validate_endpoint_urls()
        print(
            f"{Fore.BLUE}[*] URLs completas: {scanner.stats.get('validated', 0)} testada(s), "
            f"{scanner.stats.get('validated_404', 0)} com erro/404"
        )
    generate_report(scanner, args.output, args.redact_secrets, int(args.timeout))
    routes = write_routes_report(scanner, args.routes_output, args.routes_fuzz_output)
    write_fuzz_hits(scanner, args.fuzz_hits_output)
    if args.json_output:
        generate_json_report(
            scanner, args.json_output, args.redact_secrets, int(args.timeout), routes=routes
        )
    if scanner.stats["processed"] == 0:
        print(f"{Fore.RED}[ERRO] Nenhum documento pôde ser analisado.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
