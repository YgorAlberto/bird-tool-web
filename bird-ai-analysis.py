#!/usr/bin/env python3
"""Análise complementar assíncrona dos outputs do W-BRID usando Ollama local."""

from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse, urlunparse

try:
    import requests
    import urllib3
except ImportError:
    print("[ERRO] Instale requests: pip install requests", file=sys.stderr)
    raise SystemExit(2)

try:
    import dns.query
    import dns.resolver
    import dns.zone
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    from ipwhois import IPWhois
    IPWHOIS_AVAILABLE = True
except ImportError:
    IPWHOIS_AVAILABLE = False


VERSION = "1.4.0"
CHUNK_CHARS = 14_000
MAX_RESPONSE_CHARS = 30_000
URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.I)
JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".map"}
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".bmp", ".ico", ".svg",
    ".tif", ".tiff", ".heic", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".m4a", ".avi", ".mov", ".mkv", ".webm", ".wav", ".ogg",
    ".flac", ".pdf", ".zip", ".gz", ".tgz", ".7z", ".rar", ".jar", ".war",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".msi", ".apk",
    ".wasm", ".swf", ".dmg", ".iso",
}
# Formatos textuais analisados mesmo quando não parecem HTML/JS.
TEXT_DOCUMENT_EXTENSIONS = {
    ".html", ".htm", ".xhtml", ".shtml", ".js", ".mjs", ".cjs", ".jsx", ".ts",
    ".tsx", ".map", ".json", ".jsonld", ".webmanifest", ".xml", ".xsl", ".xslt",
    ".rss", ".atom", ".txt", ".md", ".markdown", ".yml", ".yaml", ".ini",
    ".conf", ".cfg", ".config", ".properties", ".env", ".csv", ".tsv", ".sql",
    ".graphql", ".gql", ".proto", ".log", ".bak", ".old", ".css", ".scss",
    ".sass", ".less", ".vue", ".svelte", ".toml",
}
SCRIPT_STYLE_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".scss", ".sass", ".less", ".map"}
API_PREFIXES = (
    "/api", "/rest", "/graphql", "/gql", "/rpc", "/oauth", "/auth", "/session",
    "/openid", "/.well-known", "/swagger", "/api-docs", "/openapi", "/actuator",
    "/v1/", "/v2/", "/v3/", "/v4/", "/internal/", "/admin/api", "/backend/",
    "/service/", "/services/", "/gateway/",
)
URL_KEY_NAMES = {
    "url", "uri", "href", "link", "path", "route", "endpoint", "api",
    "apiurl", "api_url", "baseurl", "base_url", "action", "src", "to",
    "redirect", "callback", "webhook", "target", "dest", "destination",
    "next", "returnurl", "return_url", "location",
}
EXTRA_HOST_SKIP = {
    "www.w3.org", "w3.org", "www.sitemaps.org", "sitemaps.org", "purl.org",
    "schema.org", "ns.adobe.com",
}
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
JUNK_PATH_RE = re.compile(
    r"""[(),;\[\]{}<>"'\\]|:\s*nth-|:\s*not\(|:\s*is\(|:\s*where\(|:\s*has\(|https?:/|\s"""
)
BARE_BASE_RE = re.compile(
    r"^/(?:api|rest|graphql|gql|rpc|oauth|session|auth|backend|service|services|"
    r"gateway|internal|admin|v\d+)(?:/v\d+)?$",
    re.I,
)
DECLARED_BASE_RE = re.compile(
    r"""(?ix)\b(?:baseURL|baseUrl|base_url|apiUrl|api_url|apiBase|api_base|basePath|base_path|
        API_URL|API_BASE|API_BASE_URL)\b\s*[:=]\s*["'`]([^"'`]{1,300})["'`]""",
)
HREF_ATTR_RE = re.compile(
    r"""\b(?:href|src|action|formaction|data-url|data-href|data-endpoint|data-api|data-link|data-src|ng-href)\s*=\s*["']([^"']{1,2048})["']""",
    re.I,
)
FORM_RE = re.compile(r"<form\b([^>]*)>", re.I)
FORM_ACTION_RE = re.compile(r"""\baction\s*=\s*["']([^"']{1,2048})["']""", re.I)
FORM_METHOD_RE = re.compile(r"""\bmethod\s*=\s*["']?(get|post|put|patch|delete)["']?""", re.I)
META_REFRESH_RE = re.compile(r"""http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']([^"']+)["']""", re.I)
CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')]{1,1024})["']?\s*\)""", re.I)
XML_LOC_RE = re.compile(r"<(?:loc|uri|url|href|guid)\b[^>]*>\s*([^<\s]{1,2048})\s*<", re.I)
ROBOTS_DIRECTIVE_RE = re.compile(r"^\s*(?:Allow|Disallow|Sitemap|Host)\s*:\s*(.*?)\s*$", re.I | re.M)
LITERAL_PATH_RE = re.compile(r"""["'`](/(?![/\\])[^"'`\s<>\\]{1,300})["'`]""")

SENSITIVE_PATHS = {
    "/.env", "/.env.local", "/.env.production", "/.git/config", "/.git/HEAD",
    "/config.json", "/config.yml", "/config.yaml", "/settings.json", "/appsettings.json",
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/database.sql", "/dump.sql",
}
FUZZ_PATHS = [
    "/admin", "/admin/login", "/administrator", "/manage", "/management", "/backoffice",
    "/painel", "/dashboard", "/console", "/cpanel", "/wp-admin", "/user/login", "/login",
    "/phpmyadmin", "/adminer.php", "/jenkins", "/grafana", "/kibana", "/prometheus",
    "/signin", "/auth", "/auth/login", "/sso", "/oauth", "/oauth/callback",
    "/forgot-password", "/reset-password", "/api", "/api/v1", "/api/v2", "/api/v3",
    "/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger/index.html", "/swagger.json",
    "/openapi.json", "/openapi.yaml", "/openapi.yml", "/api/openapi.json", "/api/swagger.json",
    "/api-docs", "/api/docs", "/docs", "/redoc", "/v2/api-docs", "/v3/api-docs",
    "/graphql", "/api/graphql", "/graphiql", "/actuator", "/actuator/health", "/actuator/env",
    "/actuator/mappings", "/actuator/configprops", "/actuator/beans", "/actuator/loggers",
    "/health", "/healthz", "/api/health", "/api/status", "/api/system/status", "/metrics", "/server-status", "/phpinfo.php",
    "/debug", "/trace", "/status", "/info", "/version", "/build",
    "/.well-known/openid-configuration", "/robots.txt", "/sitemap.xml", "/sitemap_index.xml",
    "/sitemap-index.xml", "/sitemap.xml.gz",
] + sorted(SENSITIVE_PATHS)
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
API_MARKERS = ("/api", "/rest", "/graphql", "/gql", "/rpc", "/oauth", "/openid", "/swagger", "/v1/", "/v2/", "/v3/", "/internal/")
INTEREST_MARKERS = (
    "/api", "graphql", "swagger", "openapi", "api-docs", "redoc", "oauth", "openid",
    "login", "signin", "admin", "administrator", "manage", "dashboard", "console", "backoffice",
    "actuator", "metrics", "debug", "server-status", "phpinfo", ".env", ".git", "config", "backup",
    "upload", "download", "webhook", "callback", "internal", "private",
)
EDITORIAL_PATH_MARKERS = ("/blog/", "/news/", "/noticias/", "/article/", "/articles/", "/post/", "/posts/", "/category/", "/tag/")
API_CALL_RE = re.compile(
    r"(?P<call>(?:fetch|axios\.(?P<axios>get|post|put|patch|delete|head|options)|"
    r"\$\.(?P<jquery>get|post)|open|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\."
    r"(?P<generic>get|post|put|patch|delete|head|options)))"
    r"\s*\(\s*[\"'`](?P<url>https?://[^\"'`\s]+|/[^\"'`\s]+|\.\.?/[^\"'`\s]+)",
    re.I,
)
API_PATH_RE = re.compile(
    r"[\"'`](?P<url>(?:https?://[^\"'`\s]+|/[^\"'`\s]*?(?:api|rest|graphql|gql|rpc|oauth|openid|swagger|v[1-9])(?:[/?.#][^\"'`\s]*)?))[\"'`]",
    re.I,
)
HTTP_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.I)
XHR_OPEN_RE = re.compile(r"\.open\s*\(\s*[\"'](?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']\s*,\s*[\"'`](?P<url>[^\"'`\s]+)", re.I)
TRAVERSAL_PARAMETERS = {"file", "filename", "filepath", "path", "page", "template", "include", "folder", "dir", "document", "download", "view"}
SSRF_PARAMETERS = {"url", "uri", "link", "src", "source", "target", "dest", "destination", "redirect", "redirect_uri", "callback", "webhook", "feed", "proxy", "image_url"}
XSS_PARAMETERS = {"q", "query", "search", "s", "term", "keyword", "name", "message", "redirect", "return", "next", "url"}
SIGNAL_RE = re.compile(
    r"(?i)(?:/api\b|graphql|swagger|openapi|oauth|openid|login|signin|admin|dashboard|console|"
    r"password|passwd|secret|token|api[_-]?key|authorization|bearer|cookie|cors|origin|postmessage|"
    r"innerhtml|document\.write|\beval\s*\(|fetch\s*\(|axios|xmlhttprequest|webhook|callback|redirect|"
    r"\.env\b|\.git\b|bucket|amazonaws|storage\.googleapis|ssrf|traversal|include|template|upload|download|"
    r"permission|isadmin|user[_-]?role|feature[_-]?flag|price|discount|quota|rate[_-]?limit)"
)
TAKEOVER_PROVIDERS = {
    "github.io": ("GitHub Pages", "there isn't a github pages site here"),
    "herokudns.com": ("Heroku", "no such app"),
    "herokuapp.com": ("Heroku", "no such app"),
    "s3.amazonaws.com": ("AWS S3", "nosuchbucket"),
    "azurewebsites.net": ("Azure", "404 web site not found"),
    "trafficmanager.net": ("Azure", "the resource you are looking for"),
    "fastly.net": ("Fastly", "fastly error: unknown domain"),
    "netlify.app": ("Netlify", "not found - request id"),
    "vercel.app": ("Vercel", "deployment_not_found"),
    "pantheonsite.io": ("Pantheon", "the gods are wise"),
}
INFRA_CNAME_PROVIDERS = {
    "cloudfront.net": ("AWS CloudFront", "CDN/Cloud"),
    "amazonaws.com": ("AWS", "Cloud"),
    "azurefd.net": ("Azure Front Door", "CDN/Cloud"),
    "azurewebsites.net": ("Azure App Service", "Cloud"),
    "trafficmanager.net": ("Azure Traffic Manager", "Cloud"),
    "googlehosted.com": ("Google Cloud", "Cloud"),
    "appspot.com": ("Google App Engine", "Cloud"),
    "fastly.net": ("Fastly", "CDN"),
    "akamai.net": ("Akamai", "CDN/WAF"),
    "akamaiedge.net": ("Akamai", "CDN/WAF"),
    "edgesuite.net": ("Akamai", "CDN/WAF"),
    "cloudflare.net": ("Cloudflare", "CDN/WAF"),
    "cdn77.org": ("CDN77", "CDN"),
    "vercel-dns.com": ("Vercel", "Cloud/CDN"),
    "netlify.com": ("Netlify", "Cloud/CDN"),
}
CLOUD_ORG_PATTERNS = {
    "cloudflare": "Cloudflare",
    "amazon": "AWS",
    "amazon.com": "AWS",
    "google": "Google Cloud",
    "microsoft": "Microsoft Azure",
    "azure": "Microsoft Azure",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "digitalocean": "DigitalOcean",
    "oracle": "Oracle Cloud",
    "linode": "Akamai/Linode",
    "ovh": "OVHcloud",
    "vultr": "Vultr",
    "hetzner": "Hetzner",
}


def normalize_scope(value: str) -> str:
    parsed = urlparse(value if "://" in value else "https://" + value)
    return (parsed.hostname or "").lower().rstrip(".")


def in_scope_url(value: str, scope: str) -> bool:
    try:
        host = (urlparse(value).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return bool(host and (host == scope or host.endswith("." + scope)))


def in_scope_host(value: str, scope: str) -> bool:
    host = value.lower().rstrip(".")
    return host == scope or host.endswith("." + scope)


def extract_in_scope_hosts(text: str, scope: str) -> set[str]:
    pattern = re.compile(
        rf"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)*{re.escape(scope)}(?![A-Za-z0-9_.-])",
        re.I,
    )
    return {match.group(0).lower().rstrip(".") for match in pattern.finditer(text)}


def normalized_url(raw: str) -> str | None:
    raw = html.unescape(raw.strip().rstrip(".,;)]}"))
    try:
        parsed = urlparse(raw)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    decoded = unquote(unquote(raw)).lower()
    if any(marker in decoded for marker in ("{{", "}}", "${", "'+", '"+', ".concat(", "<%")):
        return None
    netloc = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return None
    if port:
        netloc += f":{port}"
    return urlunparse((parsed.scheme.lower(), netloc, parsed.path or "/", "", parsed.query, ""))


def is_interesting_path(path: str) -> bool:
    lowered = path.lower().split("?", 1)[0]
    if lowered in SENSITIVE_PATHS:
        return True
    if any(marker in lowered for marker in EDITORIAL_PATH_MARKERS):
        return False
    return any(marker in lowered for marker in INTEREST_MARKERS) or lowered in {"/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml"}


def fuzz_path_priority(path: str) -> tuple[int, int, str]:
    lowered = path.lower()
    if lowered in SENSITIVE_PATHS:
        rank = 0
    elif any(marker in lowered for marker in ("admin", "manage", "backoffice", "painel", "console", "login", "signin", "auth")):
        rank = 1
    elif any(marker in lowered for marker in ("swagger", "openapi", "api-docs", "graphql", "graphiql", "redoc", "/docs")):
        rank = 2
    elif any(marker in lowered for marker in ("actuator", "metrics", "debug", "server-status", "phpinfo", "trace")):
        rank = 3
    elif any(marker in lowered for marker in ("robots", "sitemap", "/api")):
        rank = 4
    else:
        rank = 5
    return rank, len(path), path


def param_name(value: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value or "")).strip("_")
    if not name or name.isdigit() or len(name) > 40:
        return "id"
    return name


def normalize_dynamic_segments(value: str) -> str:
    if not value:
        return value
    value = value.replace("%7B", "{").replace("%7b", "{").replace("%7D", "}").replace("%7d", "}")

    def replace(match: re.Match) -> str:
        token = match.group(0)
        inner = token
        for opener, closer in (("${", "}"), ("{{", "}}"), ("{", "}"), ("<", ">")):
            if inner.startswith(opener) and inner.endswith(closer) and len(inner) >= len(opener) + len(closer):
                inner = inner[len(opener):len(inner) - len(closer)]
                break
        leaf = re.split(r"[.\s\[\]()]+", inner.strip())[-1] if inner.strip() else ""
        return ":" + param_name(leaf)

    for _ in range(3):
        previous = value
        for pattern in DYNAMIC_PATTERNS:
            value = pattern.sub(replace, value)
        if value == previous:
            break
    return value


def split_absolute(value: str) -> tuple[str, str, str]:
    match = re.match(r"^(https?|wss?)://([^/?#]+)(.*)$", value, re.I)
    if match:
        return match.group(1).lower(), match.group(2).lower(), match.group(3) or "/"
    if value.startswith("//"):
        match = re.match(r"^//([^/?#]+)(.*)$", value)
        if match:
            return "https", match.group(1).lower(), match.group(2) or "/"
    return "", "", value


def clean_query(query: str, max_params: int = 8) -> str:
    if not query:
        return ""
    pairs: list[str] = []
    seen: set[str] = set()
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
        if len(value) > 40 or re.search(r"[<>{}\"'\\\s]", value):
            value = ""
        pairs.append(f"{key}={value}" if value or "=" in chunk else key)
        if len(pairs) >= max_params:
            break
    return "&".join(pairs)


def normalize_path(path: str, allow_root: bool = False) -> str | None:
    path = normalize_dynamic_segments(path).replace("\\", "/")
    path, _, query = path.split("#", 1)[0].partition("?")
    if not path and allow_root:
        path = "/"
    path = re.sub(r";(?:jsessionid|phpsessid|sid)=[^/?#;]*", "", path, flags=re.I)
    path = re.sub(r"/{2,}", "/", path)
    if not path.startswith("/"):
        if "/" not in path:
            return None
        path = "/" + path.lstrip("./")
    path = re.sub(r"[,;:=+&@!$|^~\]\[)(]+$", "", path)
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
    query = clean_query(query)
    return f"{path}?{query}" if query else path


def clean_route(value: str, max_length: int = 1024) -> str | None:
    """Limpa candidato: devolve URL absoluta (host evidenciado) ou rota sem host."""
    if not value or not isinstance(value, str):
        return None
    value = html.unescape(str(value)).strip()
    if not value or len(value) > max_length * 3:
        return None
    value = value.replace("\\/", "/")
    value = value.strip().strip("\"'`")
    lowered = value.lower()
    if lowered.startswith(("data:", "javascript:", "mailto:", "tel:", "blob:", "about:", "chrome:", "file:", "#")):
        return None
    if "<%" in value or "%>" in value or ".concat(" in value or "[object " in value:
        return None
    if MIME_LIKE_RE.match(value):
        return None
    value = normalize_dynamic_segments(value)
    value = re.split(r"[\s\"'`<>\\\x00-\x1f]", value)[0]
    if not value:
        return None
    scheme, host, rest = split_absolute(value)
    path = normalize_path(rest, allow_root=bool(host))
    if path is None:
        return None
    if host:
        if not re.fullmatch(r"[a-z0-9.\-:\[\]]+", host):
            return None
        return f"{scheme}://{host}{path}"
    return path


def route_skeleton(route: str) -> str:
    """Mantém a rota e reduz a query às chaves (?page=&limit=)."""
    path, _, query = (route or "").partition("?")
    if not query:
        return path or "/"
    keys = [key for key, _ in parse_qsl(query, keep_blank_values=True) if key]
    if not keys:
        return path or "/"
    return f"{path}?{'&'.join(f'{key}=' for key in dict.fromkeys(keys))}"


def join_route(base_route: str, route: str) -> str:
    base_route = (base_route or "").strip()
    if not base_route or base_route == "/":
        return route
    if not route.startswith("/"):
        route = "/" + route
    base = base_route.rstrip("/")
    if route == base or route.startswith(base + "/"):
        return route
    return base + route


def resolve_candidate(candidate: str, document_url: str | None = None,
                      declared_base: str | None = None, assume_origin: bool = False) -> dict[str, str] | None:
    """Resolve um candidato preservando a rota e sem inventar host."""
    route_value = clean_route(candidate)
    if not route_value and declared_base:
        bare = str(candidate or "").strip().strip("\"'`")
        if re.fullmatch(r"[A-Za-z0-9_.~-]{1,64}", bare):
            route_value = clean_route("/" + bare)
    if not route_value:
        return None
    scheme, host, path_part = split_absolute(route_value)
    if host:
        if is_dynamic_only(path_part):
            return None
        return {"route": path_part, "host": host, "scheme": scheme,
                "host_source": "explicit", "url": f"{scheme}://{host}{path_part}"}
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
            return {"route": merged, "host": base_host, "scheme": base_scheme,
                    "host_source": "declared-base", "url": f"{base_scheme}://{base_host}{merged}"}
        return {"route": merged, "host": "", "scheme": "",
                "host_source": "declared-base-relative", "url": merged}
    if assume_origin and document_url:
        parsed = urlparse(document_url)
        if parsed.netloc:
            active = parsed.scheme if parsed.scheme in {"http", "https"} else "https"
            return {"route": path_part, "host": parsed.netloc.lower(), "scheme": active,
                    "host_source": "source-document",
                    "url": f"{active}://{parsed.netloc.lower()}{path_part}"}
    if is_dynamic_only(path_part):
        return None
    return {"route": path_part, "host": "", "scheme": "", "host_source": "unresolved", "url": path_part}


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
    "attachment", "image", "video", "document", "folder", "directory",
    "ticket", "case", "claim", "policy", "contract", "reservation", "booking",
    "patient", "clinic", "doctor", "student", "course", "class", "lesson", "exam",
}
MINIFIED_DENY = {
    "n", "e", "t", "i", "o", "r", "s", "a", "b", "c", "d", "f", "g", "h", "j", "k",
    "l", "m", "p", "q", "u", "v", "w", "x", "y", "z", "bi", "tr", "el", "fi", "si",
    "ti", "ni", "co", "re", "in", "ex", "fn", "cb", "ctx", "req", "res", "cfg", "opt",
    "obj", "val", "idx", "len", "tmp", "ref", "evt", "err", "doc", "win", "loc",
}
SYMBOL_RES = (
    re.compile(r"\bfunction\s+([A-Za-z_$][\w$]{2,})"),
    re.compile(r"\bclass\s+([A-Za-z_$][\w$]{2,})"),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{2,})\s*="),
    re.compile(r"\b([A-Za-z_$][\w$]{2,})\s*[:=]\s*(?:async\s*)?(?:function|\()"),
    re.compile(r"\bimport\s*\{([^}]{1,600})\}", re.I),
)


def collect_symbols(content: str, limit: int = 4000) -> set[str]:
    """Identificadores declarados/importados: revelam resíduo de minificação."""
    symbols: set[str] = set()
    for pattern in SYMBOL_RES:
        for match in pattern.finditer(content):
            for piece in re.split(r"[,{}]", match.group(1)):
                piece = piece.strip()
                if not piece:
                    continue
                for name in (piece.split(":")[0].strip("\"'` "), piece.split(":")[-1].strip("\"'` ")):
                    if re.fullmatch(r"[A-Za-z_$][\w$]{1,40}", name):
                        symbols.add(name)
            if len(symbols) >= limit:
                return symbols
    return symbols


def is_plausible_param(name: str, symbols: set[str] | tuple = ()) -> bool:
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


def route_params_plausible(route: str, symbols=()) -> bool:
    path = (route or "").split("?", 1)[0]
    for segment in path.split("/"):
        if segment.startswith(":") and not is_plausible_param(segment[1:], symbols):
            return False
    return True


def is_dynamic_only(route: str) -> bool:
    """'/:id' isolado não identifica recurso: é ruído de código minificado."""
    path = (route or "").split("?", 1)[0]
    segments = [segment for segment in path.split("/") if segment]
    return len(segments) == 1 and segments[0].startswith(":")


def is_useful_path(route: str) -> bool:
    path = (route or "").split("?", 1)[0]
    suffix = Path(path).suffix.lower()
    return not (suffix and (suffix in SKIP_EXTENSIONS or suffix in SCRIPT_STYLE_EXTENSIONS))


def looks_like_api(value: str) -> bool:
    path = (value or "").lower().split("?", 1)[0]
    if not path:
        return False
    suffix = Path(path).suffix.lower()
    if suffix and (suffix in SKIP_EXTENSIONS or suffix in SCRIPT_STYLE_EXTENSIONS):
        return False
    if any(prefix in path for prefix in API_PREFIXES):
        return True
    return bool(re.search(r"/v[1-9](?:/|$)", path))


def detect_declared_base(text: str, limit: int = 400_000) -> str:
    """Extrai a baseURL declarada no próprio arquivo, quando houver apenas uma."""
    found: list[str] = []
    for match in DECLARED_BASE_RE.finditer(text[:limit]):
        value = clean_route(match.group(1))
        if value and value not in found:
            found.append(value)
        if len(found) > 2:
            return ""
    return found[0] if len(found) == 1 else ""


HTTP_METHOD_NAMES = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def add_api_endpoint(
    index: dict[tuple[str, str], dict[str, Any]],
    raw_url: str,
    method: str,
    source: str,
    scope: str,
    base_url: str = "",
    forced: bool = False,
    kind: str = "static",
    confidence: str = "medium",
    symbols: set[str] | tuple = (),
) -> dict[str, Any] | None:
    """Registra um endpoint. O host só é preenchido quando o próprio código o revela."""
    resolved = resolve_candidate(raw_url, None, base_url or None, False)
    if not resolved:
        return None
    if resolved["host"]:
        if not in_scope_url(f"{resolved['scheme']}://{resolved['host']}/", scope):
            return None
        route = resolved["route"]
    else:
        route = resolved["route"]
    route = route_skeleton(route)
    if route in {"", "/"}:
        return None
    if not route_params_plausible(route, symbols):
        return None
    if not forced and not looks_like_api(route):
        return None
    if not forced and BARE_BASE_RE.match(route.split("?", 1)[0].rstrip("/")):
        return None
    if not is_useful_path(route):
        return None
    url = f"{resolved['scheme']}://{resolved['host']}{route}" if resolved["host"] else route
    parameters = sorted({key for key, _ in parse_qsl(route.split("?", 1)[1] if "?" in route else "", keep_blank_values=True)})
    normalized_method = method.upper() if str(method).upper() in HTTP_METHOD_NAMES else "UNKNOWN"
    if normalized_method == "UNKNOWN":
        # Busca direta por método conhecido: mantém O(1) mesmo com milhares de rotas.
        for known_method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            known_row = index.get((known_method, url))
            if known_row is not None:
                known_row["sources"].add(source)
                return known_row
        unknown = None
    else:
        unknown = index.pop(("UNKNOWN", url), None)
    key = (normalized_method, f"{resolved['host']}|{route}") if resolved["host"] else (normalized_method, url)
    row = index.get(key)
    if row is None:
        row = {
            "method": normalized_method,
            "url": url,
            "route": route,
            "host": resolved["host"],
            "scheme": resolved["scheme"],
            "host_source": resolved["host_source"],
            "parameters": parameters,
            "sources": set(),
            "confidence": "high" if forced else confidence,
            "kind": kind,
        }
        index[key] = row
    if row.get("host") and resolved["scheme"] == "https" and row.get("scheme") == "http":
        row["scheme"] = "https"
        row["url"] = url
    if unknown:
        row["sources"].update(unknown.get("sources", []))
    row["sources"].add(source)
    if forced:
        row["confidence"] = "high"
        row["kind"] = kind
    return row


def add_link(
    links: dict[str, dict[str, Any]],
    value: str,
    kind: str,
    source: str,
    scope: str,
    external: bool | None = None,
) -> None:
    """Inventário de rotas/links (não testável, apenas evidência estática)."""
    resolved = resolve_candidate(value)
    if not resolved or not is_useful_path(resolved["route"]) or is_dynamic_only(resolved["route"]):
        return
    if resolved["host"] and resolved["host"] in EXTRA_HOST_SKIP:
        return
    key = resolved["url"]
    row = links.get(key)
    is_external = external
    if is_external is None:
        is_external = bool(resolved["host"]) and not in_scope_url(
            f"{resolved['scheme']}://{resolved['host']}/", scope
        )
    if row is None:
        row = {
            "value": key,
            "kinds": set(),
            "sources": set(),
            "external": bool(is_external),
            "host": resolved["host"],
        }
        links[key] = row
    else:
        row["external"] = row["external"] or bool(is_external)
    row["kinds"].add(kind)
    row["sources"].add(source)


def inferred_http_method(prefix: str) -> str:
    patterns = (
        r"(?i)\bmethod\s*[:=]\s*[\"']?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']?\s*[,;]?\s*$",
        r"(?i)(?:^|[\s([])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+$",
    )
    for pattern in patterns:
        match = re.search(pattern, prefix)
        if match:
            return match.group(1).upper()
    return "UNKNOWN"


def extract_api_endpoints(
    text: str,
    source: str,
    scope: str,
    base_url: str,
    index: dict[tuple[str, str], dict[str, Any]],
) -> None:
    """Extração determinística de endpoints com base na rota (v1.4)."""
    if not text:
        return
    declared = detect_declared_base(text) if not base_url else base_url
    symbols = collect_symbols(text)
    for match in URL_RE.finditer(text):
        method = inferred_http_method(text[max(0, match.start() - 100):match.start()])
        add_api_endpoint(index, match.group(0), method, source, scope, "", forced=False, kind="url-reference", symbols=symbols)
    for match in API_CALL_RE.finditer(text):
        call = match.group("call").lower()
        method = (
            match.groupdict().get("axios")
            or match.groupdict().get("jquery")
            or match.groupdict().get("generic")
            or ("GET" if call == "fetch" else "UNKNOWN")
        )
        if call == "fetch":
            call_tail = text[match.end():match.end() + 300].split(")", 1)[0]
            configured = re.search(r"(?i)\bmethod\s*:\s*[\"'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']", call_tail)
            if configured:
                method = configured.group(1)
        add_api_endpoint(index, match.group("url"), method or "UNKNOWN", source, scope,
                         declared, forced=True, kind="request-call", symbols=symbols)
    for match in XHR_OPEN_RE.finditer(text):
        add_api_endpoint(index, match.group("url"), match.group("method"), source, scope,
                         declared, forced=True, kind="xml-http-request", symbols=symbols)
    for match in API_PATH_RE.finditer(text):
        method = inferred_http_method(text[max(0, match.start() - 100):match.start()])
        add_api_endpoint(index, match.group("url"), method, source, scope, declared, kind="api-path")
    for match in LITERAL_PATH_RE.finditer(text):
        candidate = match.group(1)
        if ":" not in candidate and not looks_like_api(candidate):
            continue
        literal_base = "" if candidate.startswith("/") else declared
        add_api_endpoint(index, candidate, "GET", source, scope, literal_base, kind="route-literal")


def walk_json_routes(
    value: Any,
    source: str,
    scope: str,
    index: dict[tuple[str, str], dict[str, Any]],
    links: dict[str, dict[str, Any]],
    inherited_method: str = "UNKNOWN",
    key_name: str = "",
    depth: int = 0,
) -> None:
    if depth > 12:
        return
    if isinstance(value, dict):
        method = str(value.get("method") or value.get("http_method") or inherited_method).upper()
        for key, child in value.items():
            lowered = str(key).lower()
            if isinstance(child, str) and lowered in URL_KEY_NAMES and 1 < len(child) <= 2048:
                add_link(links, child, "json", source, scope)
                add_api_endpoint(index, child, method, source, scope, "",
                                 forced=looks_like_api(child), kind="json-config")
            else:
                walk_json_routes(child, source, scope, index, links, method, lowered, depth + 1)
    elif isinstance(value, list):
        for child in value:
            walk_json_routes(child, source, scope, index, links, inherited_method, key_name, depth + 1)
    elif isinstance(value, str) and key_name in {"endpoints", "routes", "apis"}:
        add_api_endpoint(index, value, inherited_method, source, scope, "", forced=True, kind="json-list")


def extract_openapi_paths(
    data: Any,
    source: str,
    scope: str,
    index: dict[tuple[str, str], dict[str, Any]],
    links: dict[str, dict[str, Any]],
) -> int:
    """Expande OpenAPI/Swagger (paths + basePath/servers) em endpoints."""
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        return 0
    base = ""
    if isinstance(data.get("basePath"), str) and data["basePath"]:
        base = data["basePath"]
        add_link(links, base, "openapi-base", source, scope)
    servers = data.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        base = str(servers[0].get("url") or base)
    added = 0
    for route, operations in data["paths"].items():
        if not isinstance(route, str) or not route.startswith("/"):
            continue
        methods = []
        if isinstance(operations, dict):
            methods = [name.upper() for name in operations if name.lower() in {m.lower() for m in HTTP_METHOD_NAMES}]
        target = join_route(clean_route(base) or "", route) if base else route
        for method in methods or ["GET"]:
            row = add_api_endpoint(index, target, method, source, scope, base or "",
                                   forced=True, kind="openapi-path", confidence="high")
            if row:
                added += 1
    return added


def extract_static_links(
    text: str,
    source: str,
    scope: str,
    kind: str,
    links: dict[str, dict[str, Any]],
    index: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> int:
    """Scraping estático de rotas/links em HTML, JSON, XML, CSS, robots e texto."""
    if not text:
        return 0
    added = 0
    index = index if index is not None else {}

    def form_endpoint(action: str, method: str) -> None:
        add_api_endpoint(index, action, method, source, scope, "",
                         forced=True, kind="html-form", confidence="medium")

    if kind == "html":
        for match in HREF_ATTR_RE.finditer(text):
            value = html.unescape(match.group(1).strip())
            if not value or value.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                continue
            add_link(links, value, "html-attribute", source, scope)
        for form in FORM_RE.finditer(text):
            attributes = form.group(1)
            action_match = FORM_ACTION_RE.search(attributes)
            if not action_match:
                continue
            method_match = FORM_METHOD_RE.search(attributes)
            method = (method_match.group(1) if method_match else "GET").upper()
            action = html.unescape(action_match.group(1).strip())
            add_link(links, action, "html-form", source, scope)
            if looks_like_api(action):
                form_endpoint(action, method)
        for match in META_REFRESH_RE.finditer(text):
            url_match = re.search(r"url\s*=\s*([^\s;]+)", match.group(1), re.I)
            if url_match:
                add_link(links, url_match.group(1).strip("'\""), "meta-refresh", source, scope)
        for match in re.finditer(r"__NEXT_DATA__\s*=\s*(\{.*?\})\s*</script>", text, re.S):
            try:
                data = json.loads(match.group(1))
            except (json.JSONDecodeError, ValueError):
                continue
            walk_json_routes(data, source, scope, index, links)
            added += 1
    elif kind == "json":
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            data = None
        if data is not None:
            walk_json_routes(data, source, scope, index, links)
            added += extract_openapi_paths(data, source, scope, index, links)
    elif kind == "xml":
        for match in XML_LOC_RE.finditer(text):
            value = html.unescape(match.group(1))
            add_link(links, value, "xml-loc", source, scope)
            if looks_like_api(value):
                add_api_endpoint(index, value, "GET", source, scope, "", forced=False, kind="sitemap-route", confidence="low")
    elif kind == "css":
        for match in CSS_URL_RE.finditer(text):
            add_link(links, match.group(1), "css-url", source, scope)
    elif kind == "robots":
        for match in ROBOTS_DIRECTIVE_RE.finditer(text):
            value = match.group(1).strip()
            if not value or value == "/" or "*" in value or "$" in value:
                continue
            add_link(links, value, "robots", source, scope)
            if looks_like_api(value):
                add_api_endpoint(index, value, "GET", source, scope, "", forced=False, kind="robots-route", confidence="low")

    for match in re.finditer(r"(?:https?|wss?)://[^\s\"'<>`\\]{2,512}", text, re.I):
        candidate = match.group(0).rstrip(".,;)")
        if candidate.count("://") > 1:
            continue
        add_link(links, candidate, "url-reference", source, scope)
    if kind not in {"html"}:
        for match in LITERAL_PATH_RE.finditer(text):
            add_link(links, match.group(1), "quoted-path", source, scope)
    return added


def serialized_api_endpoints(index: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    """Inventário final: só URL completa que responde (rotas relativas não são testáveis)."""
    # Quando a mesma rota aparece com e sem host, mantém a versão com host.
    hosted_routes = {
        (row["method"], row["route"])
        for row in index.values()
        if row.get("host")
    }
    rows = []
    urls_with_method = {
        row.get("url") or key
        for (method, key), row in index.items()
        if method != "UNKNOWN"
    }
    for (method, key), row in index.items():
        url = row.get("url") or key
        if method == "UNKNOWN" and url in urls_with_method:
            continue
        if not row.get("host") and (method, row.get("route")) in hosted_routes:
            continue
        status = int(row.get("status") or 0)
        if row.get("host") and status >= 400:
            # URL completa que não entrega dado (404/erro) não é endpoint válido
            continue
        sources = sorted(
            row.get("sources", []),
            key=lambda value: (not str(value).startswith(("http://", "https://")), str(value)),
        )
        web_sources = [value for value in sources if str(value).startswith(("http://", "https://"))]
        rows.append({
            "method": method,
            "url": url,
            "route": row.get("route", url),
            "host": row.get("host", ""),
            "host_source": row.get("host_source", "unresolved"),
            "parameters": row.get("parameters", []),
            "confidence": row.get("confidence", "medium"),
            "kind": row.get("kind", "static"),
            "status": int(row.get("status") or 0),
            "validated": bool(row.get("status")),
            "sources": web_sources or sources,
        })
    return sorted(
        rows,
        key=lambda row: (
            row["host"] or "~",
            row["route"],
            row["method"],
        ),
    )


def serialized_links(links: dict[str, dict[str, Any]], limit: int = 20000) -> list[dict[str, Any]]:
    rows = []
    for key, row in sorted(links.items(), key=lambda item: (item[1]["external"], item[0])):
        rows.append({
            "value": key,
            "kind": "|".join(sorted(row["kinds"])),
            "external": bool(row["external"]),
            "host": row.get("host", ""),
            "sources": sorted(row["sources"])[:5],
        })
        if len(rows) >= limit:
            break
    return rows


def serialized_external_hosts(links: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    counts: dict[str, int] = defaultdict(int)
    for key, row in links.items():
        if not row.get("external"):
            continue
        host = row.get("host") or urlparse(key).netloc.lower()
        if host:
            counts[host] += 1
    return [
        {"host": host, "references": count}
        for host, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]



# ---------------------------------------------------------------------------
# Análise profunda (segunda leitura de TODOS os arquivos textuais)
# ---------------------------------------------------------------------------
# O papel desta camada é dar uma visão diferente da do Bird-CraftJS: em vez de
# listar rotas, classifica cada arquivo por comportamento, tecnologia, sinks de
# cliente, superfície de configuração, lógica de negócio e risco agregado.

DEEP_DEFAULT_MAX_FILES = 400
DEEP_DEFAULT_MAX_CHARS = 400_000

TECH_FINGERPRINTS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Next.js", "framework", re.compile(r"__NEXT_DATA__|/_next/static/|next/dist", re.I)),
    ("Nuxt/Vue", "framework", re.compile(r"__NUXT__|nuxt-link|vue(?:\.runtime)?(?:\.min)?\.js|createApp\(", re.I)),
    ("React", "framework", re.compile(r"react(?:\.production\.min)?\.js|data-reactroot|useState\(", re.I)),
    ("Angular", "framework", re.compile(r"ng-version|angular(?:\.min)?\.js|@angular/", re.I)),
    ("Svelte/Astro", "framework", re.compile(r"svelte|astro-\w+|hydrate:", re.I)),
    ("jQuery", "lib", re.compile(r"jquery(?:-[\d.]+)?(?:\.min)?\.js|\$\(document\)\.ready", re.I)),
    ("axios", "lib", re.compile(r"axios(?:\.create)?\s*[(:]|axios/", re.I)),
    ("GraphQL", "api", re.compile(r"\bquery\s+\w+\s*\(|\bmutation\s+\w+\s*\(|\bgraphql\b|__schema|introspectionQuery", re.I)),
    ("OpenAPI/Swagger", "docs", re.compile(r'"openapi"\s*:|"swagger"\s*:|swagger-ui|redoc', re.I)),
    ("Spring Boot", "backend", re.compile(r"Whitelabel Error Page|org\.springframework|actuator/health", re.I)),
    ("Django", "backend", re.compile(r"csrfmiddlewaretoken|django|__admin_media_prefix__", re.I)),
    ("Laravel/PHP", "backend", re.compile(r"laravel_session|_token\"\s+value|artisan", re.I)),
    ("WordPress", "cms", re.compile(r"wp-content/|wp-includes/|wp-json", re.I)),
    ("Shopify", "commerce", re.compile(r"cdn\.shopify\.com|shopify-section|myshopify\.com", re.I)),
    ("Firebase", "cloud", re.compile(r"firebaseio\.com|firebase\.initializeApp|firebaseapp\.com", re.I)),
    ("Supabase", "cloud", re.compile(r"supabase\.co|supabaseKey", re.I)),
    ("Stripe", "payments", re.compile(r"js\.stripe\.com|stripe\.com/v1|pk_(?:live|test)_", re.I)),
    ("Auth0/Okta", "auth", re.compile(r"auth0\.com|okta\.com|/oauth2/default|authorize\?client_id", re.I)),
    ("Keycloak", "auth", re.compile(r"keycloak|/realms/[A-Za-z0-9_-]+/protocol/openid-connect", re.I)),
    ("Sentry", "observability", re.compile(r"sentry\.io|Sentry\.init|dsn\s*:\s*[\"']https://[0-9a-f]{32}", re.I)),
    ("Datadog/GTM", "observability", re.compile(r"datadoghq|googletagmanager\.com|gtag\(", re.I)),
)

SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\.innerHTML\s*(?:\+?=)")),
    ("outerHTML", re.compile(r"\.outerHTML\s*(?:\+?=)")),
    ("insertAdjacentHTML", re.compile(r"insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"document\.write(?:ln)?\s*\(")),
    ("eval/Function", re.compile(r"\beval\s*\(|new\s+Function\s*\(")),
    ("setTimeout(string)", re.compile(r"setTimeout\s*\(\s*[\"'`]")),
    ("postMessage", re.compile(r"postMessage\s*\(")),
    ("location dinâmico", re.compile(r"(?:location\.href|window\.location)\s*=\s*[^\"'`\s]")),
    ("template literal em HTML", re.compile(r"innerHTML\s*=\s*`")),
)

CLIENT_STORAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("localStorage", re.compile(r"\blocalStorage\.(?:get|set)Item\s*\(\s*[\"'][^\"']{0,40}", re.I)),
    ("sessionStorage", re.compile(r"\bsessionStorage\.(?:get|set)Item\s*\(", re.I)),
    ("Cookie", re.compile(r"document\.cookie\s*=", re.I)),
    ("IndexedDB", re.compile(r"indexedDB\.open\s*\(", re.I)),
)

AUTH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OAuth2/OIDC", re.compile(r"\boauth2?\b|openid|authorization_code|client_credentials|implicit flow", re.I)),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("Basic Auth", re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}")),
    ("Bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{8,}", re.I)),
    ("API key em header", re.compile(r"(?:x-api-key|x-auth-token|apikey|api[_-]?key)\s*[:=]", re.I)),
    ("CSRF token", re.compile(r"(?:csrf|xsrf)[_-]?token", re.I)),
    ("MFA/OTP", re.compile(r"\b(?:mfa|2fa|otp|totp)\b", re.I)),
    ("SAML", re.compile(r"\bsaml(?:response|request|assertion)?\b", re.I)),
)

BUSINESS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("feature flag", re.compile(r"feature[_-]?flag|isEnabled\s*\(|toggle[_-]?flag|experiments?\b", re.I)),
    ("papéis/permissões", re.compile(
        r"""\b(?:isAdmin|is_superuser|can[A-Z]\w+)\b|\b(?:roles?|permissions?|scopes?|authorities|privileges?)["']?\s*[:=]"""
    )),
    ("preço/desconto", re.compile(r"\b(?:price|discount|coupon|voucher|amount|total|subtotal|unit_amount)\b", re.I)),
    ("quota/limite", re.compile(
        r"""\b(?:quota|rate[_-]?limit|throttle|max[_-]?(?:items|requests|attempts))\b|\b(?:limits?|max)["']?\s*[:=]""",
        re.I,
    )),
    ("estado/pagamento", re.compile(r"""\b(?:status["']?\s*[:=]\s*["'](?:paid|pending|refunded|cancelled|approved)|checkout|payment[_-]?intent)\b""", re.I)),
    ("tenant/multi-org", re.compile(r"\b(?:tenant|organization|workspace|account[_-]?id|company[_-]?id)\b", re.I)),
)


SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("AWS Access Key", "critical", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b")),
    ("Google API Key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("JWT", "medium", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.+/=-]*")),
    ("GitHub/GitLab Token", "critical", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|glpat-[A-Za-z0-9_-]{20,})\b")),
    ("Stripe/LLM Key", "critical", re.compile(r"\b(?:sk_(?:live|test)_[0-9A-Za-z]{16,}|sk-(?:proj|ant)-[A-Za-z0-9_-]{20,})\b")),
    ("Slack/Telegram Token", "high", re.compile(r"\b(?:xox[baprs]-[0-9A-Za-z-]{20,}|[0-9]{8,10}:[A-Za-z0-9_-]{35})\b")),
    ("Chave privada", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("DSN/connection string", "high", re.compile(r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|mssql)://[^\s\"'<>]{8,}", re.I)),
    ("Segredo em atribuição", "medium", re.compile(r"""(?ix)\b(?:password|passwd|secret|client_secret|api[_-]?key|auth[_-]?token)\b\s*[:=]\s*["']([^"'\r\n]{8,})["']""")),
    ("Basic Auth em URL", "high", re.compile(r"\bhttps?://[^\s/:@\"'<>]{2,80}:[^\s/@\"'<>]{3,120}@[^\s\"'<>]+", re.I)),
)

COMMENT_RE = re.compile(
    r"(?://|#|/\*|<!--|--)\s*(.{0,140}?(?:TODO|FIXME|HACK|XXX|SECURITY|VULN|BUG|senha|password|token|chave|api[ _-]?key|n[aã]o remover|tempor[aá]rio|debug only).{0,140})",
    re.I,
)
GRAPHQL_OP_RE = re.compile(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{2,60})")
ENV_KEY_RE = re.compile(r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,48})\s*=")
SOURCE_MAP_WEBPACK_RE = re.compile(r"^webpack://(?:/[^/]+)?/?(.+)$")
RISK_BANDS = ((70, "crítico"), (45, "alto"), (25, "médio"), (1, "baixo"), (0, "informativo"))
CONFIG_KINDS = {"json", "xml", "text", "css"}
CONFIG_SUFFIXES = {
    ".env", ".yml", ".yaml", ".ini", ".conf", ".cfg", ".config", ".properties",
    ".toml", ".json", ".jsonld", ".webmanifest", ".xml", ".csv", ".sql", ".lock",
}
API_OPERATION_RE = re.compile(r"(?:^|[\s\"'`(])((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/[A-Za-z0-9_\-./{}:?=&]*)")
DEEP_THEME_LABELS = {
    "api": "superfície de API",
    "client": "comportamento no cliente",
    "config": "configuração e segredos",
    "business": "lógica de negócio",
    "docs": "documentação de API",
    "infra": "infraestrutura e terceiros",
    "geral": "correlação geral",
}
THEME_ORDER = ("api", "config", "client", "business", "docs", "infra", "geral")


def _samples(values: list[str], limit: int = 3, mask: bool = False) -> list[str]:
    out: list[str] = []
    for value in values:
        value = re.sub(r"\s+", " ", str(value)).strip()
        if not value:
            continue
        if mask:
            value = safe_excerpt(value, 120)
        if value not in out:
            out.append(value[:160])
        if len(out) >= limit:
            break
    return out


def _count_matches(patterns, text: str, keep: int = 3, min_len: int = 0):
    """Conta ocorrências por rótulo e devolve contagem + amostras."""
    hits: dict[str, int] = {}
    samples: dict[str, list[str]] = {}
    for label, regex in patterns:
        found = list(regex.finditer(text))
        if not found:
            continue
        hits[label] = len(found)
        for match in found[:keep]:
            value = match.group(0) if match.groups() == () else (match.group(1) or match.group(0))
            value = re.sub(r"\s+", " ", value).strip()
            if len(value) >= max(3, min_len):
                samples.setdefault(label, [])
                if value not in samples[label]:
                    samples[label].append(value[:160])
    return hits, samples


def deep_scan_file(path_label: str, text: str, kind: str, scope: str, endpoint_count: int = 0,
                   max_chars: int = DEEP_DEFAULT_MAX_CHARS) -> dict[str, Any]:
    """Classifica um arquivo textual: tecnologia, sinks, config, negócio, segredos e risco."""
    sample = text[:max_chars]
    truncated = len(text) > max_chars
    lowered = sample.lower()

    technologies: dict[str, str] = {}
    for name, category, regex in TECH_FINGERPRINTS:
        if regex.search(sample):
            technologies[name] = category

    sink_hits, sink_samples = _count_matches(SINK_PATTERNS, sample)
    storage_hits, _storage_samples = _count_matches(CLIENT_STORAGE_PATTERNS, sample)
    auth_hits, auth_samples = _count_matches(AUTH_PATTERNS, sample)
    business_hits, business_samples = _count_matches(BUSINESS_PATTERNS, sample)

    secrets: list[dict[str, Any]] = []
    for name, severity, regex in SECRET_PATTERNS:
        for match in regex.finditer(sample):
            value = (match.group(1) if regex.groups else match.group(0)) or match.group(0)
            value = value.strip()
            if name == "Segredo em atribuição" and len(value) < 8:
                continue
            secrets.append({"category": name, "severity": severity, "sample": safe_excerpt(value, 80)})
            if len(secrets) >= 12:
                break
        if len(secrets) >= 12:
            break

    comments = []
    for match in COMMENT_RE.finditer(sample):
        snippet = re.sub(r"\s+", " ", match.group(1)).strip()
        if snippet and snippet not in comments:
            comments.append(snippet[:160])
        if len(comments) >= 6:
            break

    graphql_ops: list[str] = []
    for match in GRAPHQL_OP_RE.finditer(sample):
        name = match.group(1)
        if name not in graphql_ops:
            graphql_ops.append(name)
        if len(graphql_ops) >= 20:
            break

    config_keys: list[str] = []
    if kind in CONFIG_KINDS or Path(path_label).suffix.lower() in CONFIG_SUFFIXES or Path(path_label).name.startswith(".env"):
        for match in ENV_KEY_RE.finditer(sample):
            key = match.group(1)
            if key not in config_keys:
                config_keys.append(key)
            if len(config_keys) >= 40:
                break

    declared_hosts = sorted({
        host.lower()
        for host in re.findall(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", sample)
        if host.lower() not in EXTRA_HOST_SKIP
    })
    external_hosts = [host for host in declared_hosts if not in_scope_host(host, scope)]
    internal_hosts = [host for host in declared_hosts if in_scope_host(host, scope)]

    source_paths: list[str] = []
    if path_label.lower().endswith(".map"):
        try:
            payload = json.loads(sample)
        except (json.JSONDecodeError, ValueError):
            payload = None
        if isinstance(payload, dict):
            for value in (payload.get("sources") or [])[:200]:
                if not isinstance(value, str):
                    continue
                match = SOURCE_MAP_WEBPACK_RE.match(value)
                cleaned = re.sub(r"^(?:webpack|ng|node)://[^/]*/?", "", value)
                cleaned = re.sub(r"^\.\./", "", cleaned)
                if cleaned and cleaned not in source_paths and "node_modules" not in cleaned:
                    source_paths.append(cleaned[:200])

    operations = sorted({match.group(1) for match in API_OPERATION_RE.finditer(sample)})[:30]

    # --- risco agregado (heurístico, sem executar nada) -------------------
    risk = 0
    reasons: list[str] = []
    critical_secrets = sum(1 for item in secrets if item["severity"] == "critical")
    if critical_secrets:
        risk += 35
        reasons.append(f"{critical_secrets} credencial(is) crítica(s) no arquivo")
    elif secrets:
        risk += 18
        reasons.append(f"{len(secrets)} segredo(s)/token(s) no arquivo")
    if sink_hits:
        total_sinks = sum(sink_hits.values())
        risk += min(18, 6 + total_sinks * 2)
        reasons.append(f"{total_sinks} sink(s) de DOM (ex.: {', '.join(list(sink_hits)[:3])})")
    if storage_hits:
        risk += 10
        reasons.append("credencial/estado em storage do cliente")
    if Path(path_label).name.startswith(".env") or lowered.startswith("_next/"):
        risk += 20
        reasons.append("arquivo de configuração/ambiente")
    elif Path(path_label).suffix.lower() in {".yml", ".yaml", ".ini", ".conf", ".cfg", ".properties", ".toml"}:
        risk += 8
        reasons.append("arquivo de configuração")
    if config_keys:
        risk += min(10, 2 + len(config_keys) // 5)
        reasons.append(f"{len(config_keys)} chave(s) de configuração")
    if graphql_ops:
        risk += 6
        reasons.append("operações GraphQL declaradas")
    if external_hosts:
        risk += min(8, len(external_hosts))
        reasons.append(f"{len(external_hosts)} host(s) externo(s) referenciado(s)")
    if comments:
        risk += 4
        reasons.append("comentários com indício de dívida/segurança")
    if business_hits and kind in {"javascript", "json"}:
        risk += 4
        reasons.append("lógica de negócio no cliente")
    risk = max(0, min(100, risk))

    band = next(label for threshold, label in RISK_BANDS if risk >= threshold)

    highlights: list[str] = []
    if endpoint_count:
        highlights.append(f"{endpoint_count} endpoint(s) de API")
    if secrets:
        highlights.append(f"{len(secrets)} segredo(s) detectado(s)")
    if sink_hits:
        highlights.append("sinks de DOM: " + ", ".join(list(sink_hits)[:3]))
    if storage_hits:
        highlights.append("storage do cliente: " + ", ".join(list(storage_hits)[:3]))
    if technologies:
        highlights.append("tecnologias: " + ", ".join(list(technologies)[:4]))
    if graphql_ops:
        highlights.append(f"{len(graphql_ops)} operação(ões) GraphQL")
    if config_keys:
        highlights.append(f"{len(config_keys)} chave(s) de configuração")
    if external_hosts:
        highlights.append("terceiros: " + ", ".join(external_hosts[:3]))
    if comments:
        highlights.append(f"{len(comments)} comentário(s) relevantes")
    if truncated:
        highlights.append(f"análise limitada aos primeiros {max_chars} caracteres")

    return {
        "path": path_label,
        "kind": kind,
        "bytes": len(text.encode("utf-8", errors="replace")),
        "lines": text.count("\n") + 1,
        "truncated": truncated,
        "endpoints": endpoint_count,
        "risk": risk,
        "risk_band": band,
        "risk_reasons": reasons[:8],
        "technology": technologies,
        "sinks": sink_hits,
        "sink_samples": {key: _samples(values, 2) for key, values in sink_samples.items()},
        "client_storage": storage_hits,
        "auth": auth_hits,
        "auth_samples": {key: _samples(values, 2, mask=True) for key, values in auth_samples.items()},
        "business": business_hits,
        "business_samples": {key: _samples(values, 2) for key, values in business_samples.items()},
        "secrets": secrets,
        "comments": comments,
        "graphql_operations": graphql_ops,
        "config_keys": config_keys,
        "api_operations": operations,
        "internal_hosts": internal_hosts[:20],
        "external_hosts": external_hosts[:20],
        "source_map_sources": source_paths[:60],
        "highlights": highlights[:10],
    }


def deep_file_theme(insight: dict[str, Any]) -> str:
    """Define o ângulo de análise (tema) mais produtivo para o arquivo."""
    kind = insight.get("kind", "text")
    path_label = str(insight.get("path", "")).lower()
    if kind in {"javascript", "sourcemap"}:
        return "client"
    if insight.get("secrets") or Path(path_label).name.startswith(".env"):
        return "config"
    if Path(path_label).suffix.lower() in {".yml", ".yaml", ".ini", ".conf", ".cfg", ".properties", ".toml"}:
        return "config"
    if "OpenAPI/Swagger" in insight.get("technology", {}) or insight.get("graphql_operations"):
        return "docs"
    if insight.get("sinks") or insight.get("client_storage") or kind in {"javascript", "sourcemap"}:
        return "client"
    if insight.get("business"):
        return "business"
    if insight.get("external_hosts") or insight.get("source_map_sources"):
        return "infra"
    return "api"


def build_deep_summary(files: list[dict[str, Any]], endpoints: int, links: int) -> dict[str, Any]:
    """Consolida a visão por arquivo em números acionáveis."""
    by_kind: dict[str, int] = defaultdict(int)
    by_band: dict[str, int] = defaultdict(int)
    by_theme: dict[str, int] = defaultdict(int)
    technologies: dict[str, int] = defaultdict(int)
    signals = Counter()
    for item in files:
        by_kind[item["kind"]] += 1
        by_band[item["risk_band"]] += 1
        by_theme[item.get("theme", "geral")] += 1
        for name in item.get("technology", {}):
            technologies[name] += 1
        for label in item.get("sinks", {}):
            signals[f"sink:{label}"] += 1
        for label in item.get("client_storage", {}):
            signals[f"storage:{label}"] += 1
        for label in item.get("auth", {}):
            signals[f"auth:{label}"] += 1
        for label in item.get("business", {}):
            signals[f"business:{label}"] += 1
        if item.get("secrets"):
            signals["secrets"] += 1
        if item.get("config_keys"):
            signals["config_keys"] += 1
        if item.get("external_hosts"):
            signals["external_hosts"] += 1
        if item.get("source_map_sources"):
            signals["source_maps"] += 1
    def host_of(path_label):
        text = str(path_label or "")
        if text.startswith(("http://", "https://")):
            return (urlparse(text).hostname or "?").lower()
        first = text.split("/", 1)[0]
        return first.lower() if "." in first else "?"

    by_host: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "files": 0, "endpoints": 0, "risco_max": 0, "kind": Counter(),
        "tecnologias": Counter(), "sinais": Counter(), "segredos": 0,
    })
    for item in files:
        bucket = by_host[host_of(item.get("path"))]
        bucket["files"] += 1
        bucket["endpoints"] += int(item.get("endpoints") or 0)
        bucket["risco_max"] = max(bucket["risco_max"], int(item.get("risk") or 0))
        bucket["kind"][item.get("kind", "?")] += 1
        for name in item.get("technology", {}):
            bucket["tecnologias"][name] += 1
        for label, count in list(item.get("sinks", {}).items()) + list(item.get("auth", {}).items()):
            bucket["sinais"][label] += int(count)
        if item.get("secrets"):
            bucket["segredos"] += len(item["secrets"])

    ranked = sorted(files, key=lambda item: (-item["risk"], -item["endpoints"], item["path"]))
    return {
        "files": len(files),
        "endpoints": endpoints,
        "links": links,
        "by_kind": dict(sorted(by_kind.items())),
        "by_risk_band": {band: by_band.get(band, 0) for _threshold, band in RISK_BANDS},
        "by_theme": dict(sorted(by_theme.items(), key=lambda item: (-item[1], item[0]))),
        "technologies": dict(sorted(technologies.items(), key=lambda item: (-item[1], item[0]))[:15]),
        "signals": dict(sorted(signals.items(), key=lambda item: (-item[1], item[0]))[:20]),
        "highest_risk": [
            {"path": item["path"], "risk": item["risk"], "risk_band": item["risk_band"],
             "kind": item["kind"], "highlights": item["highlights"][:4]}
            for item in ranked[:10]
        ],
        "average_risk": round(sum(item["risk"] for item in files) / len(files), 1) if files else 0,
        "by_host": {
            host: {
                "files": data["files"],
                "endpoints": data["endpoints"],
                "risk": data["risco_max"],
                "kinds": dict(data["kind"].most_common()),
                "technologies": dict(data["tecnologias"].most_common(8)),
                "signals": dict(data["sinais"].most_common(8)),
                "secrets": data["segredos"],
            }
            for host, data in sorted(by_host.items())
        },
    }


def add_technology(
    index: dict[tuple[str, str, str], dict[str, Any]],
    host: str,
    name: str,
    version: str,
    source: str,
    evidence: str,
) -> None:
    name = re.sub(r"\s+", " ", name).strip()[:100]
    version = re.sub(r"[^A-Za-z0-9._+-]", "", version).strip()[:60]
    if not host or not name:
        return
    key = (host.lower(), name.lower(), version.lower())
    row = index.setdefault(key, {"host": host.lower(), "name": name, "version": version, "sources": set(), "evidence": set()})
    if source:
        row["sources"].add(source)
    if evidence:
        row["evidence"].add(evidence[:300])


def detect_technologies(
    url: str,
    headers: dict[str, str],
    text: str,
    index: dict[tuple[str, str, str], dict[str, Any]],
) -> None:
    host = urlparse(url).hostname or ""
    lowered_headers = {str(key).lower(): str(value) for key, value in headers.items()}
    for header_name in ("server", "x-powered-by", "x-generator"):
        value = lowered_headers.get(header_name, "").strip()
        if not value:
            continue
        match = re.match(r"\s*([^/;,(]+?)(?:[/ ](\d[\w.+-]*))?(?:[;,(]|$)", value.split()[0])
        if match:
            add_technology(index, host, match.group(1), match.group(2) or "", url, f"{header_name}: {value}")
    cookie = lowered_headers.get("set-cookie", "")
    for marker, name in (("laravel_session", "Laravel"), ("phpsessid", "PHP"), ("jsessionid", "Java Servlet"), ("asp.net_sessionid", "ASP.NET")):
        if marker in cookie.lower():
            add_technology(index, host, name, "", url, f"cookie: {marker}")
    sample = text[:500_000]
    generator = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", sample, re.I)
    if generator:
        value = generator.group(1).strip()
        match = re.match(r"(.+?)(?:\s+|/)(\d[\w.+-]*)$", value)
        add_technology(index, host, match.group(1) if match else value, match.group(2) if match else "", url, f"meta generator: {value}")
    signatures = [
        (r"ng-version=[\"']([^\"']+)", "Angular"),
        (r"wp-(?:content|includes)/[^\"']+?[?&]ver=([0-9][\w.-]+)", "WordPress"),
        (r"Drupal\.settings|/sites/default/files/", "Drupal"),
        (r"__NEXT_DATA__|/_next/static/", "Next.js"),
        (r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__", "React"),
    ]
    for pattern, name in signatures:
        match = re.search(pattern, sample, re.I)
        if match:
            version = match.group(1) if match.lastindex else ""
            add_technology(index, host, name, version, url, f"assinatura HTML/JS: {name}")


def collect_llm_technologies(
    result: dict[str, Any],
    scope: str,
    index: dict[tuple[str, str, str], dict[str, Any]],
) -> None:
    for item in result.get("technologies") or []:
        if isinstance(item, str):
            match = re.match(r"(.+?)(?:[/ ](\d[\w.+-]*))?$", item.strip())
            name, version, source_url = (match.group(1), match.group(2) or "", "") if match else (item, "", "")
        elif isinstance(item, dict):
            name = str(item.get("name") or "")
            version = str(item.get("version") or "")
            source_url = str(item.get("source_url") or "")
        else:
            continue
        normalized_source = normalized_url(source_url)
        if not normalized_source or not in_scope_url(normalized_source, scope):
            continue
        add_technology(index, urlparse(normalized_source).hostname or scope, name, version, normalized_source, "identificação semântica em conteúdo")


def serialized_technologies(index: dict[tuple[str, str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(({
        "host": row["host"],
        "name": row["name"],
        "version": row["version"],
        "sources": sorted(row["sources"]),
        "evidence": sorted(row["evidence"]),
    } for row in index.values()), key=lambda row: (row["host"], row["name"].lower(), row["version"]))


# Relatórios gerados pela própria suíte: são derivados da evidência, não evidência.
# Reanalisá-los duplica achados e injeta ruído (ex.: a palavra "Total" do resumo de
# desempenho virava sinal de "preço/desconto").
DERIVED_OUTPUT_SUFFIXES = (
    "-bird-craftjs",
    "-bird-craftjs.json",
    "-bird-final-findings.json",
    "-bird-ai-findings.json",
    "-bird-ai-manifest.json",
    "-bird-ai.log",
    "-ROUTES",
    "-ROUTES-FUZZ",
    "-harvest.json",
    "-HARVEST-LIST",
    "-HARVEST-URLS",
    "-FUZZ-HITS",
)


def is_derived_output(name: str) -> bool:
    return any(name.endswith(suffix) for suffix in DERIVED_OUTPUT_SUFFIXES)


def load_harvest_index(path: Path) -> tuple[dict[str, str], dict[str, int]]:
    """Mapa arquivo local -> URL de origem e URL -> status HTTP, a partir do harvest."""
    mapping: dict[str, str] = {}
    status: dict[str, int] = {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return mapping, status
    base = Path(payload.get("harvest_dir") or path.parent).expanduser()
    for item in list(payload.get("files") or []) + list(payload.get("mirror_files") or []):
        file_name, url = item.get("file"), item.get("url")
        if not file_name or not url:
            continue
        absolute = Path(file_name) if Path(file_name).is_absolute() else base / file_name
        try:
            mapping[str(absolute.resolve())] = url
        except OSError:
            continue
        if item.get("status"):
            status.setdefault(url, int(item["status"]))
    for item in payload.get("entries") or []:
        if item.get("url") and item.get("status"):
            status.setdefault(item["url"], int(item["status"]))
    return mapping, status


def validate_endpoint_status(
    index: dict[tuple[str, str], dict[str, Any]],
    scope: str,
    known: dict[str, int],
    timeout: float,
    workers: int,
    limit: int,
) -> int:
    """Confirma por HTTP se a URL completa responde (as rotas relativas não são testáveis)."""
    pending = [row for row in index.values() if row.get("host") and not row.get("status")]
    for row in pending:
        if known.get(row["url"]):
            row["status"] = int(known[row["url"]])
    pending = [row for row in pending if not row.get("status")]
    if limit > 0:
        pending = pending[:limit]
    if not pending:
        return 0

    def probe(row: dict[str, Any]) -> None:
        try:
            result = request_in_scope(requests.Session(), row["url"], scope, timeout, 64 * 1024)
            row["status"] = int(result["status"])
        except Exception:
            row["status"] = 0

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 20))) as executor:
        futures = [executor.submit(probe, row) for row in pending]
        for future in as_completed(futures):
            future.result()
    return sum(1 for row in pending if row.get("status"))


def purge_harvest(base: Path | None, legacy: list[Path]) -> None:
    """Remove a pasta temporária da coleta (não fica no diretório sincronizado)."""
    removed = 0
    targets = ([base] if base else []) + list(legacy)
    for target in targets:
        if not target or not target.exists():
            continue
        try:
            shutil.rmtree(target)
            removed += 1
        except OSError as exc:
            print(f"[!] não foi possível remover {target}: {exc}", file=sys.stderr, flush=True)
    if removed:
        print(f"[AI] coleta temporária removida ({removed} pasta(s))", flush=True)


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


def is_text_file(path: Path) -> tuple[bool, str]:
    """Aceita todo arquivo textual com dado útil; rejeita mídia e binários."""
    suffix = path.suffix.lower()
    if suffix in SKIP_EXTENSIONS:
        return False, "extensão de mídia/binário ignorada"
    mime, _ = mimetypes.guess_type(path.name)
    if mime and mime.startswith(("image/", "audio/", "video/", "font/")):
        return False, f"MIME {mime} ignorado"
    try:
        sample = path.read_bytes()[:8192]
    except OSError as exc:
        return False, f"leitura falhou: {exc}"
    if b"\x00" in sample:
        return False, "conteúdo binário ignorado"
    return True, ""


def detect_document_kind(path: Path, text: str) -> str:
    suffix = path.suffix.lower()
    probe = (text or "")[:8192]
    if suffix == ".map":
        return "sourcemap"
    if suffix in JS_EXTENSIONS:
        return "javascript"
    if suffix in {".html", ".htm", ".xhtml", ".shtml"} or re.search(r"<(?:!doctype|html|head|body)\b", probe, re.I):
        return "html"
    if suffix in {".json", ".jsonld", ".webmanifest"} or (probe.lstrip()[:1] in "{[" and probe.strip()[:1] in "{["):
        return "json"
    if suffix in {".xml", ".xsl", ".xslt", ".rss", ".atom"} or re.match(r"^\s*<\?xml", probe, re.I):
        return "xml"
    if suffix in {".css", ".scss", ".sass", ".less"}:
        return "css"
    if path.name.lower() in {"robots.txt", "robots"}:
        return "robots"
    return "text"


def extract_json(text: str) -> dict[str, Any]:
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.I | re.S)
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return {}


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout: float) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.session = requests.Session()

    def check(self) -> None:
        response = self.session.get(self.base_url + "/api/tags", timeout=5)
        response.raise_for_status()

    def generate(self, prompt: str) -> dict[str, Any]:
        last_error: Exception | None = None
        for attempt in range(2):
            try:
                response = self.session.post(
                    self.base_url + "/api/generate",
                    json={
                        "model": self.model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"temperature": 0.1, "num_ctx": 16384, "num_predict": 1400},
                    },
                    timeout=self.timeout,
                )
                response.raise_for_status()
                raw = response.json().get("response", "")[:MAX_RESPONSE_CHARS]
                return extract_json(raw)
            except Exception as exc:
                last_error = exc
                if attempt < 1:
                    time.sleep(1.5)
        raise RuntimeError(f"Ollama falhou após 2 tentativas: {last_error}")


THEME_INSTRUCTIONS: dict[str, str] = {
    "api": (
        "Ângulo: SUPERFÍCIE DE API. Correlacione as rotas, os métodos e os parâmetros do pacote "
        "para apontar operações sensíveis (escrita, exclusão, exportação, admin, pagamentos), "
        "ausência de autenticação/autorização aparente, versionamento divergente, "
        "objetos referenciados por identificador (indício de IDOR/BOLA), paginação e filtros "
        "que podem expor dados de terceiros. Só reporte o que as rotas e parâmetros sustentam."
    ),
    "client": (
        "Ângulo: COMPORTAMENTO NO CLIENTE. Avalie sinks de DOM (innerHTML, eval, document.write, "
        "postMessage, location dinâmico), armazenamento de token em localStorage/cookie, "
        "validação de permissão feita só no frontend, segredos embutidos e lógica que o "
        "servidor precisa revalidar. Não reporte XSS confirmado sem reflexão/execução observada: "
        "descreva o sink e o caminho até ele."
    ),
    "config": (
        "Ângulo: CONFIGURAÇÃO E SEGREDOS. Avalie chaves de ambiente, defaults perigosos, "
        "debug/verbose ligado, CORS permissivo, endpoints internos expostos em config, "
        "credenciais e tokens (mascarados). Diferencie chave pública esperada de segredo real. "
        "Reporte o nome da chave e o arquivo, nunca o valor completo."
    ),
    "business": (
        "Ângulo: LÓGICA DE NEGÓCIO. Procure regras que possam ser contornadas pelo cliente: "
        "preço/desconto/cupom calculado no frontend, troca de papel/permissão, feature flag "
        "libertando função administrativa, limite de quota contornável, mudança de estado "
        "(pagamento, aprovação) feita sem revalidação. Exija evidência concreta da regra."
    ),
    "docs": (
        "Ângulo: DOCUMENTAÇÃO DE API. Em OpenAPI/Swagger/GraphQL, identifique operações sem "
        "security scheme, parâmetros sem validação declarada, servers internos, "
        "versões obsoletas e operações de escrita expostas. Indique o caminho e o método."
    ),
    "infra": (
        "Ângulo: INFRAESTRUTURA E TERCEIROS. Correlacione hosts externos, webhooks, buckets, "
        "CDNs, provedores de identidade e collectors. Aponte risco de confiança implícita em "
        "terceiro, webhook sem assinatura, bucket previsível e origem de conteúdo não "
        "controlada. Não faça requisição a host fora do escopo."
    ),
    "geral": (
        "Ângulo: CORRELAÇÃO GERAL. Una os arquivos do pacote para apontar encadeamentos "
        "entre rota, parâmetro, segredo e configuração. Evite listar arquivo por arquivo."
    ),
}


def analysis_prompt(scope: str, source: str, part: int, total: int, content: str, theme: str = "geral") -> str:
    angle = THEME_INSTRUCTIONS.get(theme, THEME_INSTRUCTIONS["geral"])
    label = DEEP_THEME_LABELS.get(theme, theme)
    return f"""Pentest autorizado de {scope}. Analise o pacote de evidências {part}/{total} ({source}).
Você está na SEGUNDA leitura dos arquivos já coletados (HTML, JS/TS, chunks, source maps, JSON/JSON-LD, XML, sitemap, robots, CSS, YAML, INI, CSV, SQL, GraphQL, .env, logs). O inventário de rotas já foi feito por outra ferramenta: aqui o objetivo é uma visão diferente, interpretativa e correlacionada.
{angle}
Regras: no máximo 8 achados adicionais de alto sinal; exija evidência literal; elimine duplicações; mascare segredos; não confunda palavra-chave com vulnerabilidade; não transforme blog, conteúdo editorial, URL isolada ou resposta 404 em finding; URLs fora do escopo não são alvo.
Para regra de negócio, reporte apenas lógica concreta de autorização, papéis, preços, estados, limites ou feature flags que possa alterar segurança. Não declare takeover, bucket público, AXFR ou exploração confirmada sem a evidência específica do teste.
Responda SOMENTE JSON:
{{"findings":[{{"title":"...","category":"Segredos|Autenticação|OAuth/OIDC|Arquivos Sensíveis|Painéis|Regra de Negócio|Configuração|XSS|SSRF|Path Traversal|Correlação","severity":"critical|high|medium|low|info","confidence":"high|medium|low","target":"host ou URL","source_url":"URL exata onde a evidência foi encontrada","description":"...","evidence":"trecho curto e mascarado","recommendation":"...","urls":["..."]}}],"api_endpoints":[{{"method":"GET|POST|PUT|PATCH|DELETE|UNKNOWN","route":"/api/... com :param nas partes dinâmicas","host":"somente se o código declarar o host; senão vazio","url":"URL absoluta apenas quando o host veio do próprio código","source_url":"JS ou página onde foi encontrado","evidence":"trecho curto"}}],"files":[{{"path":"arquivo analisado","note":"o que este arquivo revela em uma frase","risk":"crítico|alto|médio|baixo|informativo"}}],"fuzz_paths":["/caminho"],"technologies":[{{"name":"...","version":"... ou vazio","source_url":"..."}}]}}
NUNCA invente o domínio da API. A origem do arquivo .js não prova quem responde a API: se a rota for relativa, devolva apenas a rota.
TEMA: {label} ({theme}).

CONTEÚDO:
{content}"""


def safe_excerpt(value: str, limit: int = 1200) -> str:
    value = re.sub(r"(?i)(password|passwd|secret|token|api[_-]?key)(\s*[:=]\s*)[^\s,;]+", r"\1\2[REDACTED]", value)
    value = re.sub(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_.+/=-]*\b", "[JWT REDACTED]", value)
    return value[:limit]


def normalize_finding(raw: dict[str, Any], source: str, scope: str) -> dict[str, Any] | None:
    title = re.sub(r"\s+", " ", str(raw.get("title") or "")).strip()
    description = re.sub(r"\s+", " ", str(raw.get("description") or "")).strip()
    evidence = safe_excerpt(str(raw.get("evidence") or ""))
    if not title or not description or len(title) < 5 or len(evidence.strip()) < 5:
        return None
    severity = str(raw.get("severity") or "info").lower()
    confidence = str(raw.get("confidence") or "low").lower()
    if severity not in SEVERITY_RANK:
        severity = "info"
    if confidence not in {"high", "medium", "low"}:
        confidence = "low"
    urls = []
    for value in raw.get("urls") or []:
        url = normalized_url(str(value))
        if url and in_scope_url(url, scope) and url not in urls:
            urls.append(url)
    target = str(raw.get("target") or (urls[0] if urls else scope))
    sources = []
    supplied_sources = list(raw.get("sources") or []) + [raw.get("source_url") or ""]
    for value in supplied_sources:
        value = str(value).strip()
        if not value or value in sources:
            continue
        normalized_source = normalized_url(value)
        if normalized_source and in_scope_url(normalized_source, scope):
            sources.append(normalized_source)
        elif not value.startswith(("http://", "https://")):
            sources.append(value[:500])
    if not sources:
        sources.append(source)
    return {
        "title": title[:220],
        "category": str(raw.get("category") or "Correlação")[:80],
        "severity": severity,
        "confidence": confidence,
        "target": target[:500],
        "description": description[:1800],
        "evidence": evidence,
        "recommendation": str(raw.get("recommendation") or "Valide manualmente no escopo autorizado.")[:1200],
        "urls": urls[:50],
        "sources": sources[:20],
        "validation": "llm-analysis",
    }


def collect_llm_api_endpoints(
    result: dict[str, Any],
    source: str,
    scope: str,
    base_url: str,
    index: dict[tuple[str, str], dict[str, Any]],
) -> None:
    for item in result.get("api_endpoints") or []:
        if not isinstance(item, dict):
            continue
        raw_url = str(item.get("url") or item.get("route") or item.get("endpoint") or "").strip()
        evidence = str(item.get("evidence") or "").strip()
        if not raw_url or len(evidence) < 3:
            continue
        host_hint = str(item.get("host") or "").strip().lower()
        declared = clean_route(host_hint) if host_hint else None
        if declared and not re.match(r"^(?:https?|wss?)://", declared, re.I):
            declared = None
        source_url = normalized_url(str(item.get("source_url") or ""))
        endpoint_source = source_url if source_url and in_scope_url(source_url, scope) else source + " (LLM)"
        row = add_api_endpoint(
            index, raw_url, str(item.get("method") or "UNKNOWN"), endpoint_source, scope,
            declared or base_url or "", forced=True, kind="llm-analysis", confidence="low",
        )
        if row is not None:
            row["confidence"] = "low"


def high_signal_excerpt(text: str, max_chars: int) -> str:
    if not text or max_chars <= 0:
        return ""
    snippets: list[str] = []
    seen: set[str] = set()
    used = 0
    for match in SIGNAL_RE.finditer(text):
        start = max(0, match.start() - 180)
        end = min(len(text), match.end() + 260)
        snippet = re.sub(r"\s+", " ", text[start:end]).strip()
        key = hashlib.sha1(snippet.encode(errors="ignore")).hexdigest()
        if not snippet or key in seen:
            continue
        seen.add(key)
        remaining = max_chars - used
        if remaining <= 0:
            break
        snippet = snippet[:remaining]
        snippets.append(snippet)
        used += len(snippet) + 1
    return "\n".join(snippets)[:max_chars]


def build_semantic_batches(
    evidence: list[dict[str, Any]],
    max_calls: int,
    batch_chars: int,
    source_chars: int,
    max_per_theme: int = 2,
) -> tuple[list[tuple[str, str]], int]:
    """Monta lotes por tema para que a segunda leitura tenha ângulos distintos.

    Retorna [(tema, texto), ...] e quantas fontes entraram.
    """
    if max_calls <= 0:
        return [], 0

    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in sorted(evidence, key=lambda row: (row.get("priority", 9), row.get("source", ""))):
        theme = str(item.get("theme") or "geral")
        buckets[theme].append(item)

    order = [theme for theme in THEME_ORDER if buckets.get(theme)]
    order += [theme for theme in buckets if theme not in order]

    batches: list[tuple[str, str]] = []
    cursors = {theme: 0 for theme in order}
    per_theme: dict[str, int] = defaultdict(int)
    seen: set[tuple[str, str]] = set()
    selected = 0

    while len(batches) < max_calls:
        progressed = False
        for theme in order:
            if len(batches) >= max_calls:
                break
            if per_theme[theme] >= max_per_theme:
                continue
            items = buckets[theme]
            blocks: list[str] = []
            size = 0
            while cursors[theme] < len(items):
                item = items[cursors[theme]]
                source = str(item.get("source") or "unknown")
                excerpt = str(item.get("excerpt") or "")[:source_chars].strip()
                cursors[theme] += 1
                if not excerpt:
                    continue
                fingerprint = hashlib.sha1(excerpt.encode(errors="ignore")).hexdigest()
                if (source, fingerprint) in seen:
                    continue
                block = f"[SOURCE: {source} | BASE: {item.get('base_url', '')}]\n{excerpt}\n"
                if blocks and size + len(block) > batch_chars:
                    cursors[theme] -= 1
                    break
                seen.add((source, fingerprint))
                blocks.append(block)
                size += len(block)
                selected += 1
            if blocks:
                batches.append((theme, "\n".join(blocks)))
                per_theme[theme] += 1
                progressed = True
        if not progressed:
            break
    return batches, selected


def body_fingerprint(body: str) -> str:
    normalized = re.sub(r"[0-9a-f]{8,}", "<dynamic>", body.lower())
    normalized = re.sub(r"\s+", " ", normalized).strip()[:100_000]
    return hashlib.sha256(normalized.encode()).hexdigest()


def request_in_scope(session: requests.Session, url: str, scope: str, timeout: float, max_bytes: int = 2 * 1024 * 1024):
    current = url
    for _ in range(5):
        if not in_scope_url(current, scope):
            raise ValueError("URL fora do escopo")
        response = session.get(current, timeout=timeout, verify=False, allow_redirects=False, stream=True, headers={"User-Agent": "W-BRID-AI/1.0"})
        if response.status_code in {301, 302, 303, 307, 308} and response.headers.get("Location"):
            next_url = urljoin(current, response.headers["Location"])
            response.close()
            if not in_scope_url(next_url, scope):
                raise ValueError("redirecionamento externo bloqueado")
            current = next_url
            continue
        data = bytearray()
        for chunk in response.iter_content(65536):
            if not chunk:
                continue
            data.extend(chunk[: max_bytes - len(data)])
            if len(data) >= max_bytes:
                break
        encoding = response.encoding or "utf-8"
        text = bytes(data).decode(encoding, errors="replace")
        result = {"url": current, "status": response.status_code, "headers": dict(response.headers), "text": text, "bytes": len(data)}
        response.close()
        return result
    raise ValueError("excesso de redirecionamentos")


def classify_page(url: str, status: int, headers: dict[str, str], text: str, baseline_hash: str) -> dict[str, Any] | None:
    if status not in range(200, 400) or not text:
        return None
    if baseline_hash and body_fingerprint(text) == baseline_hash:
        return None
    lowered = text[:200_000].lower()
    path = urlparse(url).path.lower()
    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:120] if title_match else ""
    category, severity, confidence = "Página Descoberta", "low", "medium"
    description = f"O caminho retornou HTTP {status}" + (f" com título '{title}'." if title else ".")
    if path in SENSITIVE_PATHS:
        env = len(re.findall(r"(?m)^[A-Z_][A-Z0-9_]{2,}\s*=", text)) >= 2
        git = "[core]" in lowered and "repositoryformatversion" in lowered
        config = path.startswith("/config.") and not re.search(r"<(?:html|body)\b", text[:2000], re.I) and bool(re.search(r"(?i)(api[_-]?key|client[_-]?secret|password|database[_-]?(?:url|host)|oauth|endpoint)\s*[\"']?\s*[:=]", text[:200_000]))
        archive = path.endswith(".zip") and (text.startswith("PK\x03\x04") or "zip" in headers.get("Content-Type", "").lower())
        sql_dump = path.endswith(".sql") and bool(re.search(r"(?im)^\s*(?:CREATE\s+TABLE|INSERT\s+INTO|--\s+(?:MySQL|PostgreSQL))", text[:200_000]))
        if not (env or git or config or archive or sql_dump):
            return None
        category, severity, confidence = "Arquivos Sensíveis", "critical" if env else "high", "high"
        signature = "arquivo .env" if env else "repositório Git" if git else "configuração" if config else "arquivo ZIP" if archive else "dump SQL"
        description = f"Conteúdo compatível com {signature} foi confirmado por assinatura, sem expor valores no relatório."
    elif "index of /" in lowered or "directory listing for" in lowered:
        category, severity, confidence = "Index Listing", "medium", "high"
        description = "A resposta apresenta assinatura de listagem de diretório."
    elif any(marker in path for marker in ("login", "signin", "auth", "sso", "oauth", "reset-password", "forgot-password")) or "type=\"password\"" in lowered:
        category, severity, confidence = "Autenticação", "info", "high"
        description = "Página ou fluxo de autenticação identificado."
    elif any(marker in path for marker in ("admin", "administrator", "manage", "backoffice", "painel", "dashboard", "console", "cpanel", "wp-admin", "phpmyadmin", "adminer", "jenkins", "grafana", "kibana")):
        category, severity = "Painéis", "medium" if status < 300 else "low"
        description = "Painel administrativo ou operacional acessível sem autenticação prévia observável nesta requisição."
    elif any(marker in path for marker in ("swagger", "openapi", "api-docs", "graphql", "graphiql", "redoc", "/api/docs", "/docs")):
        category, severity = "Documentação/API", "medium"
        description = "Documentação ou interface de API exposta foi identificada."
    elif any(marker in path for marker in ("actuator", "metrics", "debug", "server-status", "phpinfo", "trace")):
        category, severity = "Debug/Monitoramento", "high" if any(x in lowered for x in ("environment", "server variables", "php version")) else "medium"
        description = "Endpoint de debug, status ou monitoramento respondeu com conteúdo distinto do baseline."
    else:
        return None
    return {
        "title": f"{category}: {path or '/'}",
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "target": url,
        "description": description,
        "evidence": f"GET {url}\nHTTP {status}\nContent-Type: {headers.get('Content-Type', '')}\nTítulo: {title or '(ausente)'}",
        "recommendation": "Revise a necessidade de exposição, autenticação, autorização e conteúdo retornado.",
        "urls": [url],
        "sources": ["ai-fuzzing"],
        "validation": "http-confirmed",
    }


def discover_robots_and_sitemaps(
    session: requests.Session,
    origins: set[str],
    scope: str,
    timeout: float,
    url_inventory: set[str],
    fuzz_paths: set[str],
    api_index: dict[tuple[str, str], dict[str, Any]],
    sitemap_limit: int,
    sitemap_url_limit: int,
    workers: int,
) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    robots_rows: list[dict[str, Any]] = []
    sitemap_rows: list[dict[str, Any]] = []
    documents: list[tuple[str, str]] = []
    sitemap_queue: list[str] = []
    queued: set[str] = set()

    origin_list = sorted(origins)
    for origin in origin_list:
        sitemap_queue.append(origin.rstrip("/") + "/sitemap.xml")

    def fetch_robots(origin: str):
        robots_url = origin.rstrip("/") + "/robots.txt"
        try:
            return request_in_scope(requests.Session(), robots_url, scope, timeout, 2 * 1024 * 1024)
        except Exception:
            if origin.startswith("https://") and urlparse(origin).port in {None, 443}:
                try:
                    return request_in_scope(requests.Session(), "http://" + origin[8:].rstrip("/") + "/robots.txt", scope, timeout, 2 * 1024 * 1024)
                except Exception:
                    pass
            return None

    robot_results = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as executor:
        futures = [executor.submit(fetch_robots, origin) for origin in origin_list]
        for future in as_completed(futures):
            result = future.result()
            if result:
                robot_results.append(result)

    for result in robot_results:
        text = result["text"]
        if result["status"] >= 400 or not text or re.search(r"<(?:html|body)\b", text[:2000], re.I):
            continue
        directives: list[dict[str, str]] = []
        for line in text.splitlines():
            match = re.match(r"\s*(Allow|Disallow|Sitemap)\s*:\s*(.*?)\s*$", line, re.I)
            if not match or not match.group(2):
                continue
            name, value = match.group(1).title(), match.group(2).strip()
            directives.append({"directive": name, "value": value})
            if name == "Sitemap":
                candidate = normalized_url(urljoin(result["url"], value))
                if candidate and in_scope_url(candidate, scope):
                    sitemap_queue.append(candidate)
            elif value.startswith("/") and "*" not in value and "$" not in value and len(value) < 300:
                path_value = value.split("?", 1)[0]
                if is_interesting_path(path_value):
                    fuzz_paths.add(path_value)
                candidate = normalized_url(urljoin(result["url"], value))
                if candidate:
                    url_inventory.add(candidate)
                    add_api_endpoint(api_index, candidate, "UNKNOWN", result["url"], scope, result["url"])
        robots_rows.append({"url": result["url"], "status": result["status"], "directives": directives})
        documents.append((result["url"], text[:CHUNK_CHARS]))
        extract_api_endpoints(text, result["url"], scope, result["url"], api_index)

    processed = 0
    discovered_urls = 0
    while sitemap_queue and processed < sitemap_limit and discovered_urls < sitemap_url_limit:
        sitemap_url = sitemap_queue.pop(0)
        normalized = normalized_url(sitemap_url)
        if not normalized or not in_scope_url(normalized, scope) or normalized in queued:
            continue
        queued.add(normalized)
        try:
            result = request_in_scope(session, normalized, scope, timeout, 5 * 1024 * 1024)
        except Exception:
            parsed_sitemap = urlparse(normalized)
            if parsed_sitemap.scheme == "https" and parsed_sitemap.port in {None, 443}:
                sitemap_queue.append(urlunparse(("http", parsed_sitemap.hostname or "", parsed_sitemap.path, parsed_sitemap.params, parsed_sitemap.query, "")))
            continue
        text = result["text"]
        if result["status"] >= 400 or not text or "<loc" not in text.lower():
            if urlparse(result["url"]).path == "/sitemap.xml":
                origin = f"{urlparse(result['url']).scheme}://{urlparse(result['url']).netloc}"
                sitemap_queue.extend(origin + path for path in ("/sitemap_index.xml", "/sitemap-index.xml", "/sitemap.xml.gz"))
            continue
        processed += 1
        # O XML inteiro já foi processado deterministicamente; uma amostra estrutural
        # é suficiente para a correlação sem transformar sitemaps massivos em milhares de prompts.
        documents.append((result["url"], text[:CHUNK_CHARS]))
        extract_api_endpoints(text, result["url"], scope, result["url"], api_index)
        root_tag = ""
        locations: list[str] = []
        try:
            root = ET.fromstring(text)
            root_tag = root.tag.rsplit("}", 1)[-1].lower()
            locations = [(node.text or "").strip() for node in root.iter() if node.tag.rsplit("}", 1)[-1].lower() == "loc"]
        except ET.ParseError:
            locations = [html.unescape(item.strip()) for item in re.findall(r"<loc[^>]*>(.*?)</loc>", text, re.I | re.S)]
        accepted = 0
        for location in locations:
            if discovered_urls >= sitemap_url_limit:
                break
            candidate = normalized_url(urljoin(result["url"], location))
            if not candidate or not in_scope_url(candidate, scope):
                continue
            if root_tag == "sitemapindex" or urlparse(candidate).path.lower().endswith((".xml", ".xml.gz")):
                sitemap_queue.append(candidate)
                continue
            if candidate in url_inventory:
                continue
            url_inventory.add(candidate)
            parsed = urlparse(candidate)
            origins.add(f"{parsed.scheme}://{parsed.netloc}")
            accepted += 1
            discovered_urls += 1
            if 1 < len(parsed.path) < 300 and not Path(parsed.path).suffix and is_interesting_path(parsed.path):
                fuzz_paths.add(parsed.path)
            add_api_endpoint(api_index, candidate, "GET", result["url"], scope, result["url"])
        sitemap_rows.append({"url": result["url"], "status": result["status"], "urls_discovered": accepted})

    return {
        "robots": robots_rows,
        "sitemaps": sitemap_rows,
        "robots_processed": len(robots_rows),
        "sitemaps_processed": len(sitemap_rows),
        "sitemap_urls_discovered": discovered_urls,
    }, documents


def resolve_cname(host: str) -> str:
    if not DNS_AVAILABLE:
        return ""
    try:
        answers = dns.resolver.resolve(host, "CNAME", lifetime=5)
        return str(next(iter(answers)).target).lower().rstrip(".")
    except Exception:
        return ""


def dns_target_resolves(host: str) -> bool:
    if not DNS_AVAILABLE:
        return True
    for record_type in ("A", "AAAA"):
        try:
            if dns.resolver.resolve(host, record_type, lifetime=5):
                return True
        except Exception:
            continue
    return False


def header_infrastructure(headers: dict[str, str]) -> list[tuple[str, str, str]]:
    lowered = {str(key).lower(): str(value) for key, value in headers.items()}
    server = lowered.get("server", "").lower()
    checks = [
        ("Cloudflare", "CDN/WAF", "cf-ray", "cf-ray" in lowered or "cloudflare" in server),
        ("AWS CloudFront", "CDN/Cloud", "x-amz-cf-id", "x-amz-cf-id" in lowered or "cloudfront" in lowered.get("via", "").lower()),
        ("Akamai", "CDN/WAF", "AkamaiGHost/x-akamai-*", "akamai" in server or any(key.startswith("x-akamai") for key in lowered)),
        ("Fastly", "CDN", "x-served-by/x-timer", "x-served-by" in lowered and "x-timer" in lowered),
        ("Azure Front Door", "CDN/Cloud", "x-azure-ref", "x-azure-ref" in lowered),
        ("AWS", "Cloud", "x-amzn-requestid/x-amz-apigw-id", "x-amzn-requestid" in lowered or "x-amz-apigw-id" in lowered),
        ("Google Cloud", "Cloud/CDN", "gfe/x-cloud-trace-context", server in {"gfe", "google frontend"} or "x-goog-generation" in lowered or "x-cloud-trace-context" in lowered),
        ("Vercel", "Cloud/CDN", "x-vercel-id", "x-vercel-id" in lowered),
        ("Netlify", "Cloud/CDN", "x-nf-request-id", "x-nf-request-id" in lowered),
        ("Fly.io", "Cloud", "fly-request-id", "fly-request-id" in lowered),
        ("Imperva", "WAF/CDN", "x-iinfo", "x-iinfo" in lowered),
        ("Sucuri", "WAF/CDN", "x-sucuri-id", "x-sucuri-id" in lowered),
    ]
    return [(name, kind, evidence) for name, kind, evidence, matched in checks if matched]


def resolve_host_ips(host: str) -> set[str]:
    values: set[str] = set()
    if not DNS_AVAILABLE:
        return values
    for record_type in ("A", "AAAA"):
        try:
            values.update(str(answer) for answer in dns.resolver.resolve(host, record_type, lifetime=5))
        except Exception:
            continue
    return values


def inspect_ip_ownership(hosts: set[str], scope: str, workers: int, limit: int) -> tuple[list[dict[str, str]], int]:
    if not IPWHOIS_AVAILABLE or limit <= 0:
        return [], 0
    ip_hosts: dict[str, set[str]] = defaultdict(set)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as executor:
        futures = {executor.submit(resolve_host_ips, host): host for host in hosts if in_scope_host(host, scope)}
        for future in as_completed(futures):
            host = futures[future]
            for ip in future.result():
                try:
                    if ipaddress.ip_address(ip).is_global:
                        ip_hosts[ip].add(host)
                except ValueError:
                    continue
    selected_ips = sorted(ip_hosts)[:limit]

    def lookup(ip: str):
        try:
            data = IPWhois(ip).lookup_rdap(depth=0, retry_count=0, rate_limit_timeout=5)
        except Exception:
            return ip, "", "", ""
        description = str(data.get("asn_description") or "").strip()
        asn = str(data.get("asn") or "").strip()
        network = data.get("network") or {}
        organization = str(network.get("name") or description or "").strip()
        haystack = f"{description} {organization}".lower()
        provider = next((label for marker, label in CLOUD_ORG_PATTERNS.items() if marker in haystack), organization or description)
        return ip, provider, asn, description or organization

    rows: list[dict[str, str]] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 8))) as executor:
        futures = [executor.submit(lookup, ip) for ip in selected_ips]
        for future in as_completed(futures):
            ip, provider, asn, description = future.result()
            if not provider:
                continue
            for host in sorted(ip_hosts[ip]):
                rows.append({
                    "host": host,
                    "ip": ip,
                    "provider": provider,
                    "type": "Cloud/ASN" if provider in set(CLOUD_ORG_PATTERNS.values()) else "Rede/ASN",
                    "evidence": f"IP {ip} · AS{asn or '?'} · {description}",
                })
    return sorted(rows, key=lambda row: (row["host"], row["provider"], row["ip"])), len(selected_ips)


def inspect_infrastructure_and_takeover(
    hosts: set[str],
    scope: str,
    timeout: float,
    workers: int,
) -> tuple[list[dict[str, str]], list[dict[str, Any]], int]:
    selected_hosts = sorted(item for item in hosts if in_scope_host(item, scope))

    def inspect_one(host: str):
        local_infra: list[dict[str, str]] = []
        local_findings: list[dict[str, Any]] = []
        cname = resolve_cname(host)
        response = None
        for scheme in ("https", "http"):
            try:
                response = request_in_scope(requests.Session(), f"{scheme}://{host}/", scope, timeout, 512 * 1024)
                break
            except Exception:
                continue
        if cname:
            for suffix, (provider, kind) in INFRA_CNAME_PROVIDERS.items():
                if cname == suffix or cname.endswith("." + suffix):
                    local_infra.append({"host": host, "provider": provider, "type": kind, "evidence": f"CNAME → {cname}"})
        if response:
            for provider, kind, signal in header_infrastructure(response["headers"]):
                local_infra.append({"host": host, "provider": provider, "type": kind, "evidence": f"HTTP header: {signal}"})
        if not cname:
            return local_infra, local_findings
        for suffix, (provider, fingerprint) in TAKEOVER_PROVIDERS.items():
            if cname != suffix and not cname.endswith("." + suffix):
                continue
            body = response["text"].lower() if response else ""
            signature = bool(fingerprint and fingerprint in body)
            dangling = not dns_target_resolves(cname)
            if not signature and not dangling:
                continue
            evidence = f"CNAME {host} → {cname}; provedor {provider}; " + (f"assinatura HTTP '{fingerprint}' confirmada" if signature else "destino CNAME sem A/AAAA")
            local_findings.append({
                "title": f"Possível subdomain takeover em {host}",
                "category": "Subdomain Takeover",
                "severity": "high",
                "confidence": "high" if signature else "medium",
                "target": host,
                "description": "O subdomínio aponta para um recurso de terceiro com evidência de recurso ausente. A possibilidade de reivindicação não foi executada.",
                "evidence": evidence,
                "recommendation": "Remova o CNAME órfão ou recrie e vincule o recurso no provedor; valide a reivindicação apenas com autorização específica.",
                "urls": [response["url"]] if response else [],
                "sources": ["dns-takeover-check"],
                "validation": "dns-and-provider-signature" if signature else "dns-dangling-cname",
            })
            break
        return local_infra, local_findings

    infrastructure: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []
    seen_infra: set[tuple[str, str, str]] = set()
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as executor:
        futures = [executor.submit(inspect_one, host) for host in selected_hosts]
        for future in as_completed(futures):
            local_infra, local_findings = future.result()
            for item in local_infra:
                key = (item["host"], item["provider"], item["type"])
                if key not in seen_infra:
                    seen_infra.add(key)
                    infrastructure.append(item)
            findings.extend(local_findings)
    infrastructure.sort(key=lambda item: (item["host"], item["provider"], item["type"]))
    return infrastructure, findings, len(selected_hosts)


def check_zone_transfer(scope: str, timeout: float) -> tuple[list[dict[str, Any]], int, str]:
    if not DNS_AVAILABLE:
        return [], 0, "dnspython não instalado"
    checked = 0
    try:
        nameservers = sorted({str(answer.target).rstrip(".") for answer in dns.resolver.resolve(scope, "NS", lifetime=timeout)})
    except Exception as exc:
        return [], 0, f"consulta NS falhou: {type(exc).__name__}"
    for nameserver in nameservers:
        addresses: list[str] = []
        for record_type in ("A", "AAAA"):
            try:
                addresses.extend(str(answer) for answer in dns.resolver.resolve(nameserver, record_type, lifetime=timeout))
            except Exception:
                continue
        for address in addresses:
            checked += 1
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(address, scope, lifetime=timeout))
            except Exception:
                continue
            nodes = sorted(str(name) for name in zone.nodes.keys())
            finding = {
                "title": f"Transferência de zona DNS permitida por {nameserver}",
                "category": "DNS/Zone Transfer",
                "severity": "high",
                "confidence": "high",
                "target": nameserver,
                "description": f"O nameserver permitiu AXFR da zona {scope}, expondo {len(nodes)} nome(s) DNS.",
                "evidence": f"AXFR @{address} {scope} concluído. Amostra: {', '.join(nodes[:10])}",
                "recommendation": "Restrinja AXFR aos servidores secundários autorizados por ACL e TSIG.",
                "urls": [],
                "sources": ["dns-axfr-check"],
                "validation": "dns-axfr-confirmed",
            }
            return [finding], checked, ""
    return [], checked, ""


def replace_query_parameter(url: str, parameter: str, value: str) -> str:
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    replaced = [(key, value if key == parameter else current) for key, current in pairs]
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(replaced), parsed.fragment))


def active_parameter_checks(
    urls: set[str],
    scope: str,
    timeout: float,
    request_limit: int,
) -> tuple[list[dict[str, Any]], int]:
    if request_limit <= 0:
        return [], 0
    findings: list[dict[str, Any]] = []
    requests_made = 0
    tested_schema: set[tuple[str, str, str, tuple[str, ...]]] = set()
    for url in sorted(urls):
        if requests_made >= request_limit:
            break
        parsed = urlparse(url)
        parameters = [key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        if not parameters or Path(parsed.path).suffix.lower() in SKIP_EXTENSIONS:
            continue
        schema = (parsed.scheme, parsed.netloc, parsed.path, tuple(sorted(set(parameters))))
        if schema in tested_schema:
            continue
        tested_schema.add(schema)
        try:
            baseline = request_in_scope(requests.Session(), url, scope, timeout, 512 * 1024)
            requests_made += 1
        except Exception:
            continue
        baseline_lower = baseline["text"].lower()
        content_type = str(baseline["headers"].get("Content-Type", "")).lower()
        for parameter in sorted(set(parameters)):
            if requests_made >= request_limit:
                break
            lowered_parameter = parameter.lower()
            marker = "wbrid" + hashlib.sha1(f"{url}:{parameter}".encode()).hexdigest()[:10]
            if (lowered_parameter in XSS_PARAMETERS or "html" in content_type) and requests_made < request_limit:
                xss_value = f"'><{marker}>"
                try:
                    result = request_in_scope(requests.Session(), replace_query_parameter(url, parameter, xss_value), scope, timeout, 512 * 1024)
                    requests_made += 1
                except Exception:
                    result = None
                if result and xss_value in result["text"] and xss_value not in baseline["text"] and "html" in str(result["headers"].get("Content-Type", "")).lower():
                    findings.append({
                        "title": f"Reflexão HTML não codificada no parâmetro {parameter}",
                        "category": "XSS",
                        "severity": "medium",
                        "confidence": "medium",
                        "target": url,
                        "description": "Um marcador inerte com delimitadores HTML foi refletido sem codificação. Isso indica contexto potencial para XSS, mas nenhum JavaScript foi executado.",
                        "evidence": f"GET com parâmetro {parameter}; HTTP {result['status']}; marcador inerte {xss_value} refletido literalmente.",
                        "recommendation": "Valide o contexto de saída e aplique codificação contextual, sanitização e CSP adequada.",
                        "urls": [url],
                        "sources": ["active-parameter-check"],
                        "validation": "raw-html-reflection",
                    })
            if lowered_parameter in TRAVERSAL_PARAMETERS:
                signatures = [
                    ("../../../../../../etc/passwd", ("root:x:0:0:", "root:*:0:0:"), "Unix /etc/passwd"),
                    (r"..\..\..\..\windows\win.ini", ("[extensions]", "for 16-bit app support"), "Windows win.ini"),
                ]
                for payload_value, expected, label in signatures:
                    if requests_made >= request_limit:
                        break
                    try:
                        result = request_in_scope(requests.Session(), replace_query_parameter(url, parameter, payload_value), scope, timeout, 512 * 1024)
                        requests_made += 1
                    except Exception:
                        continue
                    result_lower = result["text"].lower()
                    if any(signature in result_lower and signature not in baseline_lower for signature in expected):
                        findings.append({
                            "title": f"Path traversal confirmado no parâmetro {parameter}",
                            "category": "Path Traversal",
                            "severity": "high",
                            "confidence": "high",
                            "target": url,
                            "description": f"A resposta apresentou assinatura do arquivo de sistema {label} após uma sequência de traversal.",
                            "evidence": f"Parâmetro {parameter}; HTTP {result['status']}; assinatura de {label} confirmada (conteúdo omitido).",
                            "recommendation": "Restrinja caminhos a uma allowlist, normalize o caminho canônico e impeça acesso fora do diretório esperado.",
                            "urls": [url],
                            "sources": ["active-parameter-check"],
                            "validation": "system-file-signature",
                        })
                        break
            if lowered_parameter in SSRF_PARAMETERS and requests_made < request_limit:
                canary = f"http://127.0.0.1:1/{marker}"
                try:
                    result = request_in_scope(requests.Session(), replace_query_parameter(url, parameter, canary), scope, timeout, 512 * 1024)
                    requests_made += 1
                except Exception:
                    result = None
                ssrf_signatures = ("connection refused", "econnrefused", "dial tcp", "failed to connect", "no route to host", "connectexception")
                if result:
                    result_lower = result["text"].lower()
                    matched = next((signature for signature in ssrf_signatures if signature in result_lower and signature not in baseline_lower), "")
                    if matched:
                        findings.append({
                            "title": f"Indício forte de SSRF no parâmetro {parameter}",
                            "category": "SSRF",
                            "severity": "high",
                            "confidence": "medium",
                            "target": url,
                            "description": "O backend aparenta ter tentado acessar um canário local não sensível. Endpoints de metadados de nuvem não foram consultados.",
                            "evidence": f"Parâmetro {parameter}; canário 127.0.0.1:1; resposta contém assinatura '{matched}'.",
                            "recommendation": "Implemente allowlist de destinos, bloqueie endereços privados/link-local após resolução DNS e valide redirecionamentos.",
                            "urls": [url],
                            "sources": ["active-parameter-check"],
                            "validation": "controlled-ssrf-canary",
                        })
    return findings, requests_made


def bucket_candidates(scope: str, hosts: set[str], limit: int) -> list[str]:
    if limit <= 0:
        return []
    root_label = scope.split(".", 1)[0]
    values = {scope.replace(".", "-"), scope.replace(".", ""), root_label}
    for host in hosts:
        if not in_scope_host(host, scope):
            continue
        prefix = host[:-len(scope)].strip(".")
        compact = host.replace(".", "-")
        values.add(compact)
        if prefix:
            normalized_prefix = prefix.replace(".", "-")
            values.update({f"{root_label}-{normalized_prefix}", f"{normalized_prefix}-{root_label}", f"{scope.replace('.', '-')}-{normalized_prefix}"})
    cleaned = []
    for value in values:
        value = re.sub(r"[^a-z0-9-]", "-", value.lower()).strip("-")
        value = re.sub(r"-+", "-", value)
        if 3 <= len(value) <= 63 and value not in cleaned:
            cleaned.append(value)
    return sorted(cleaned, key=lambda value: (len(value), value))[:limit]


def check_public_buckets(
    scope: str,
    hosts: set[str],
    timeout: float,
    limit: int,
    workers: int,
) -> tuple[list[dict[str, Any]], int]:
    candidates = bucket_candidates(scope, hosts, limit)
    if not candidates:
        return [], 0

    def check(provider: str, bucket: str, url: str):
        try:
            response = requests.get(url, timeout=timeout, allow_redirects=False, headers={"User-Agent": "W-BRID-AI/1.0"})
        except Exception:
            return None
        body = response.text[:2_000_000]
        if response.status_code != 200 or not re.search(r"<(?:\w+:)?ListBucketResult\b", body, re.I):
            return None
        listed_name = re.search(r"<(?:\w+:)?Name>\s*([^<]+?)\s*</(?:\w+:)?Name>", body, re.I)
        if not listed_name or html.unescape(listed_name.group(1)).strip().lower() != bucket.lower():
            return None
        object_count = len(re.findall(r"<(?:\w+:)?Key>", body, re.I))
        return {
            "title": f"Bucket público derivado do escopo: {bucket}",
            "category": "Cloud Storage",
            "severity": "medium",
            "confidence": "medium",
            "target": url,
            "description": f"O serviço {provider} permitiu listagem pública do bucket derivado de nomes do domínio/subdomínios. A associação do bucket ao proprietário do escopo é nominal e deve ser confirmada.",
            "evidence": f"GET {url}; HTTP 200; assinatura ListBucketResult; {object_count} objeto(s) na amostra.",
            "recommendation": "Desative listagem/acesso público quando não intencional e aplique políticas de menor privilégio e Public Access Block equivalente.",
            "urls": [url],
            "sources": ["public-bucket-check"],
            "validation": "public-listing-confirmed",
        }

    jobs = []
    for bucket in candidates:
        jobs.append(("AWS S3", bucket, f"https://{bucket}.s3.amazonaws.com/?list-type=2&max-keys=5"))
        jobs.append(("Google Cloud Storage", bucket, f"https://storage.googleapis.com/{bucket}?max-keys=5"))
    findings = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as executor:
        futures = [executor.submit(check, *job) for job in jobs]
        for future in as_completed(futures):
            finding = future.result()
            if finding:
                findings.append(finding)
    return findings, len(jobs)


def atomic_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def publish_dashboard(dashboard: Path, payload: dict[str, Any], status: str, error: str = "") -> None:
    assets = dashboard / "assets"
    data = dict(payload)
    data["status"] = status
    if error:
        data["error"] = error
    serialized = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    atomic_text(assets / "ai-data.js", "window.WBRID_AI_DATA=" + serialized + ";\n")
    atomic_text(assets / "ai-status.js", "window.WBRID_AI_STATUS=" + json.dumps({"status": status}, ensure_ascii=False) + ";\n")


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in findings:
        key = (
            re.sub(r"\W+", " ", item.get("title", "").lower()).strip(),
            item.get("category", "").lower(),
            urlparse(item.get("target", "")).hostname or item.get("target", ""),
        )
        current = groups.get(key)
        if current is None:
            groups[key] = item
            continue
        current["urls"] = sorted(set(current.get("urls", []) + item.get("urls", [])))[:100]
        current["sources"] = sorted(set(current.get("sources", []) + item.get("sources", [])))
        if SEVERITY_RANK.get(item.get("severity", "info"), 9) < SEVERITY_RANK.get(current.get("severity", "info"), 9):
            current["severity"] = item["severity"]
    return sorted(groups.values(), key=lambda row: (SEVERITY_RANK.get(row.get("severity", "info"), 9), row.get("category", ""), row.get("title", "")))


def validate_finding_urls(
    findings: list[dict[str, Any]],
    known_status: dict[str, int],
    scope: str,
    timeout: float,
    workers: int,
    limit: int = 120,
) -> dict[str, int]:
    candidates: set[str] = set()
    for finding in findings:
        values = list(finding.get("urls") or []) + list(finding.get("sources") or []) + [finding.get("target") or ""]
        for value in values:
            normalized = normalized_url(str(value))
            if normalized and in_scope_url(normalized, scope) and normalized not in known_status:
                candidates.add(normalized)
    selected = sorted(candidates, key=lambda url: (not any(marker in url.lower() for marker in INTEREST_MARKERS), url))[:limit]

    def fetch_status(url: str):
        try:
            result = request_in_scope(requests.Session(), url, scope, timeout, 128 * 1024)
            return url, int(result["status"])
        except Exception:
            return url, 0

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as executor:
        futures = [executor.submit(fetch_status, url) for url in selected]
        for future in as_completed(futures):
            url, status = future.result()
            known_status[url] = status
    return known_status


def filter_relevant_findings(findings: list[dict[str, Any]], status_by_url: dict[str, int]) -> list[dict[str, Any]]:
    relevant: list[dict[str, Any]] = []
    strong_categories = {
        "segredos", "autenticação", "oauth/oidc", "arquivos sensíveis", "painéis", "documentação/api",
        "debug/monitoramento", "index listing", "regra de negócio", "configuração", "xss", "ssrf",
        "path traversal", "subdomain takeover", "dns/zone transfer", "cloud storage",
    }
    for item in findings:
        category = str(item.get("category") or "").strip().lower()
        title = str(item.get("title") or "").lower()
        evidence = str(item.get("evidence") or "").lower()
        confirmed_active = item.get("validation") in {"system-file-signature", "controlled-ssrf-canary", "raw-html-reflection", "public-listing-confirmed", "dns-axfr-confirmed", "dns-and-provider-signature"}
        if category in {"página descoberta", "blog", "conteúdo", "seo", "tecnologia", "endpoints"}:
            continue
        urls = []
        had_scoped_urls = False
        for value in item.get("urls") or []:
            normalized = normalized_url(str(value))
            if not normalized:
                continue
            had_scoped_urls = True
            if status_by_url.get(normalized) == 404 and not confirmed_active:
                continue
            urls.append(normalized)
        target_url = normalized_url(str(item.get("target") or ""))
        target_status = status_by_url.get(target_url, 0) if target_url else 0
        if target_status == 404 and not urls and not confirmed_active:
            continue
        if had_scoped_urls and not urls and not confirmed_active:
            continue
        if re.search(r"(?:http(?:/\d(?:\.\d)?)?\s*[:=]?\s*404|status\s*[:=]\s*404)", evidence) and not urls:
            continue
        paths = [urlparse(url).path.lower() for url in urls]
        if target_url:
            paths.append(urlparse(target_url).path.lower())
        editorial_only = bool(paths) and all(any(marker in path for marker in EDITORIAL_PATH_MARKERS) for path in paths)
        if editorial_only and category not in {"segredos", "arquivos sensíveis", "regra de negócio", "configuração", "xss", "ssrf", "path traversal"}:
            continue
        if category not in strong_categories and item.get("validation") == "llm-analysis":
            signal_text = f"{title} {evidence}"
            if not SIGNAL_RE.search(signal_text):
                continue
        sources = []
        had_web_sources = False
        live_web_sources = False
        for value in item.get("sources") or []:
            normalized_source = normalized_url(str(value))
            if normalized_source:
                had_web_sources = True
                if status_by_url.get(normalized_source) != 404:
                    live_web_sources = True
                    sources.append(normalized_source)
            elif value:
                sources.append(str(value))
        if had_web_sources and not live_web_sources and item.get("validation") == "llm-analysis":
            continue
        item["urls"] = sorted(set(urls))[:50]
        item["sources"] = list(dict.fromkeys(sources))[:20]
        if target_status == 404 and item["urls"]:
            item["target"] = item["urls"][0]
        relevant.append(item)
    return relevant


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analisa integralmente outputs textuais e JS em escopo com Ollama local.")
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--dashboard-dir", default="dashboard")
    parser.add_argument("--scope-domain", required=True)
    parser.add_argument("--input-dir", help="diretório do harvest a analisar (padrão: OUTPUT do alvo)")
    parser.add_argument("--harvest-base", help="base temporária do harvest (ex.: /tmp/bird-tool-web/<escopo>)")
    parser.add_argument("--purge-harvest", action="store_true", help="apaga a pasta temporária ao terminar")
    parser.add_argument("--harvest-index", help="índice JSON do Bird-Harvest (arquivo -> URL de origem)")
    parser.add_argument("--validate-limit", type=int, default=200, help="máximo de URLs completas validadas por HTTP")
    parser.add_argument("--model", default=os.environ.get("BIRD_AI_MODEL", "deepseek-r1:14b"))
    parser.add_argument("--ollama-url", default=os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434"))
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--http-timeout", type=float, default=7)
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--fuzz-limit", type=int, default=100)
    parser.add_argument("--page-limit", type=int, default=1500, help="Máximo de páginas priorizadas para nova requisição HTTP; 0 remove o limite.")
    parser.add_argument("--sitemap-limit", type=int, default=60, help="Máximo de documentos sitemap processados.")
    parser.add_argument("--sitemap-url-limit", type=int, default=50_000, help="Máximo de URLs incorporadas a partir de sitemaps.")
    parser.add_argument("--active-web-limit", type=int, default=400, help="Orçamento total de requisições para probes de parâmetros.")
    parser.add_argument("--bucket-limit", type=int, default=50, help="Máximo de nomes derivados testados em cada provedor.")
    parser.add_argument("--rdap-limit", type=int, default=80, help="Máximo de IPs únicos enriquecidos por RDAP.")
    parser.add_argument("--dns-timeout", type=float, default=8)
    parser.add_argument("--llm-max-calls", type=int, default=int(os.environ.get("BIRD_AI_MAX_CALLS", "6")), help="Máximo de prompts semânticos enviados ao Ollama.")
    parser.add_argument("--llm-batch-chars", type=int, default=12_000)
    parser.add_argument("--llm-source-chars", type=int, default=600)
    parser.add_argument(
        "--deep-max-files", type=int, default=DEEP_DEFAULT_MAX_FILES,
        help="Máximo de arquivos com análise profunda detalhada no JSON (0 = sem limite). O resumo sempre cobre todos.",
    )
    parser.add_argument(
        "--deep-max-chars", type=int, default=DEEP_DEFAULT_MAX_CHARS,
        help="Caracteres por arquivo considerados na análise profunda.",
    )
    parser.add_argument(
        "--no-llm", action="store_true",
        help="Executa apenas a extração determinística (sem Ollama); útil para testes e máquinas sem LLM.",
    )
    parser.add_argument(
        "--assume-source-origin", action="store_true",
        help="Preenche o host com a origem do arquivo quando o código não declara base (comportamento antigo).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    scope = normalize_scope(args.scope_domain)
    out_dir = Path(args.out_dir).resolve()
    dashboard = Path(args.dashboard_dir).resolve()
    scope_dir = out_dir / scope
    input_root = Path(args.input_dir).resolve() if args.input_dir else None
    scope_dir.mkdir(parents=True, exist_ok=True)
    output = scope_dir / f"{scope}-bird-ai-findings.json"
    manifest_output = scope_dir / f"{scope}-bird-ai-manifest.json"
    payload: dict[str, Any] = {"scope_domain": scope, "findings": [], "coverage": {}}
    publish_dashboard(dashboard, payload, "processing")
    started = time.monotonic()
    client = OllamaClient(args.ollama_url, args.model, args.timeout)
    llm_budget = 0 if args.no_llm else args.llm_max_calls
    if args.no_llm:
        print(f"[AI] v{VERSION} · modo determinístico (LLM desativada por --no-llm)", flush=True)
    else:
        try:
            client.check()
        except Exception as exc:
            message = f"Ollama indisponível: {type(exc).__name__}: {exc}"
            publish_dashboard(dashboard, payload, "error", message)
            atomic_text(output, json.dumps(dict(payload, status="error", error=message), ensure_ascii=False, indent=2) + "\n")
            print(f"[ERRO] {message}", file=sys.stderr)
            if args.purge_harvest and harvest_base is not None:
                purge_harvest(harvest_base, [])
            return 2
        print(f"[AI] v{VERSION} · modo rápido · limite de {llm_budget} chamada(s) Ollama", flush=True)

    manifest: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    fuzz_paths = set(FUZZ_PATHS)
    urls: set[str] = set()
    origins: set[str] = set()
    hosts: set[str] = {scope}
    api_index: dict[tuple[str, str], dict[str, Any]] = {}
    link_index: dict[str, dict[str, Any]] = {}
    technology_index: dict[tuple[str, str, str], dict[str, Any]] = {}
    semantic_evidence: list[dict[str, Any]] = []
    files_processed = files_eligible = bytes_processed = chunks_processed = chunks_expected = 0
    llm_failures = 0
    routes_without_host = 0
    declared_bases_found = 0
    deep_files: list[dict[str, Any]] = []
    llm_file_notes: list[dict[str, Any]] = []

    candidates = []
    harvest_base = Path(args.harvest_base).expanduser().resolve() if args.harvest_base else None
    if harvest_base is not None and harvest_base.is_dir():
        roots = [harvest_base]
        for child in sorted(harvest_base.iterdir()):
            if child.is_dir():
                hosts.add(child.name.lower().rstrip("."))
    elif input_root is not None and input_root.is_dir():
        # --input-dir aceita um harvest isolado OU a raiz OUT-WEB-BIRD: no segundo
        # caso entram os harvests de todos os subdomínios do escopo.
        scope_dirs = [
            child for child in sorted(input_root.iterdir())
            if child.is_dir() and in_scope_host(child.name, scope)
        ] if any(child.is_dir() and in_scope_host(child.name, scope) for child in input_root.iterdir()) else []
        if scope_dirs:
            roots = []
            for target_dir in scope_dirs:
                hosts.add(target_dir.name.lower().rstrip("."))
                harvest = target_dir / ".harvest"
                if harvest.is_dir():
                    roots.append(harvest)
                roots.append(target_dir)
        else:
            roots = [input_root]
    elif input_root is not None:
        roots = []
    else:
        roots = [
            target_dir for target_dir in sorted(out_dir.iterdir() if out_dir.is_dir() else [])
            if target_dir.is_dir() and in_scope_host(target_dir.name, scope)
        ]
        for target_dir in roots:
            hosts.add(target_dir.name.lower().rstrip("."))
    for root in roots:
        # Dentro de um harvest, só o material baixado é evidência: o índice,
        # a lista e o log ficam de fora.
        subdirs = [root / name for name in ("responses", "mirror") if (root / name).is_dir()]
        if not subdirs:
            # base do escopo: cada subpasta é um alvo com responses/mirror dentro
            nested = [
                child / name
                for child in sorted(root.iterdir())
                if child.is_dir()
                for name in ("responses", "mirror")
                if (child / name).is_dir()
            ]
            subdirs = nested or [root]
        for path in sorted(p for base in subdirs for p in base.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            if path.name.endswith(("-bird-ai-findings.json", "-bird-ai-manifest.json", "-bird-ai.log")):
                continue
            candidates.append(path)

    harvest_mapping: dict[str, str] = {}
    harvest_status: dict[str, int] = {}
    index_paths: list[Path] = []
    if args.harvest_index:
        index_paths.append(Path(args.harvest_index).expanduser())
    else:
        index_paths.append(scope_dir / ".harvest" / "harvest.json")
        for target_dir in sorted(out_dir.iterdir() if out_dir.is_dir() else []):
            if target_dir.is_dir() and in_scope_host(target_dir.name, scope):
                index_paths.extend(sorted(target_dir.glob("*-harvest.json")))
    for index_path in dict.fromkeys(path for path in index_paths if path.is_file()):
        part_mapping, part_status = load_harvest_index(index_path)
        harvest_mapping.update(part_mapping)
        for url, status in part_status.items():
            harvest_status.setdefault(url, status)
    if harvest_mapping:
        print(f"[AI] harvest: {len(harvest_mapping)} arquivo(s) mapeado(s) para URL de origem", flush=True)

    for index, path in enumerate(candidates, 1):
        allowed, reason = is_text_file(path)
        try:
            entry_path = str(path.relative_to(out_dir))
        except ValueError:
            entry_path = str(path)
        entry = {"path": entry_path, "bytes": path.stat().st_size, "processed": False, "reason": reason, "semantic_candidate": False}
        source_label = harvest_mapping.get(str(path.resolve())) or url_from_mirror_path(path) or entry_path
        if is_derived_output(path.name):
            # Saída da própria suíte: não é evidência (a IA analisa o harvest).
            entry["derived"] = True
            entry["reason"] = "relatório da própria suíte; não é evidência"
            manifest.append(entry)
            continue
        manifest.append(entry)
        if not allowed:
            continue
        files_eligible += 1
        try:
            raw = path.read_bytes()
            text = raw.decode("utf-8", errors="replace")
        except OSError as exc:
            entry["reason"] = f"leitura falhou: {exc}"
            continue
        hosts.update(extract_in_scope_hosts(text, scope))
        kind = detect_document_kind(path, text)
        declared_base = detect_declared_base(text)
        if args.assume_source_origin and not declared_base and in_scope_host(path.parent.name, scope):
            declared_base = f"https://{path.parent.name.lower().rstrip('.')}/"
        if declared_base:
            declared_bases_found += 1
        entry["kind"] = kind
        entry["declared_base"] = declared_base
        endpoints_before = len(api_index)
        links_before = len(link_index)
        # Independência total: a IA extrai as rotas do zero, direto do conteúdo
        # baixado/clonado. Nada vem pronto do Bird-CraftJS.
        extract_api_endpoints(text, source_label, scope, declared_base, api_index)
        extract_static_links(text, source_label, scope, kind, link_index, api_index)
        for match in URL_RE.finditer(text):
            url = normalized_url(match.group(0))
            if url and in_scope_url(url, scope):
                urls.add(url)
                parsed = urlparse(url)
                hosts.add(parsed.hostname or scope)
                origins.add(f"{parsed.scheme}://{parsed.netloc}")
                path_value = parsed.path
                if 1 < len(path_value) < 180 and not Path(path_value).suffix and is_interesting_path(path_value):
                    fuzz_paths.add(path_value)
        # --- segunda leitura: classifica o arquivo por comportamento e risco ---
        insight = deep_scan_file(
            source_label, text, kind, scope,
            endpoint_count=max(0, len(api_index) - endpoints_before),
            max_chars=args.deep_max_chars,
        )
        insight["links"] = max(0, len(link_index) - links_before)
        insight["theme"] = deep_file_theme(insight)
        insight["origin"] = "disco"
        deep_files.append(insight)
        entry["risk"] = insight["risk"]
        entry["risk_band"] = insight["risk_band"]
        entry["theme"] = insight["theme"]
        excerpt = high_signal_excerpt(text, args.llm_source_chars)
        if excerpt:
            priority = 0 if any(marker in entry["path"].lower() for marker in ("bird-craftjs", "final-findings", ".js", ".map")) else 1
            if insight["risk"] >= 45:
                priority = 0
            semantic_evidence.append({
                "priority": priority,
                "source": source_label,
                "base_url": declared_base,
                "excerpt": excerpt,
                "theme": insight["theme"],
            })
            entry["semantic_candidate"] = True
        entry["processed"] = True
        entry["reason"] = ""
        files_processed += 1
        bytes_processed += len(raw)
        print(f"[{index}/{len(candidates)}] {entry['path']} · triagem concluída", flush=True)

    session = requests.Session()
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    if not origins:
        origins.update({f"https://{scope}", f"http://{scope}"})
    origin_hosts = {urlparse(origin).hostname for origin in origins}
    origins.update(f"https://{host}" for host in hosts if host not in origin_hosts)
    discovery, discovery_documents = discover_robots_and_sitemaps(
        session,
        origins,
        scope,
        args.http_timeout,
        urls,
        fuzz_paths,
        api_index,
        args.sitemap_limit,
        args.sitemap_url_limit,
        args.workers,
    )
    network_documents_analyzed = 0
    for source, text in discovery_documents:
        network_kind = "xml" if source.lower().endswith(".xml") else ("robots" if "robots" in source.lower() else "text")
        insight = deep_scan_file(source, text, network_kind, scope, 0, args.deep_max_chars)
        insight["theme"] = deep_file_theme(insight)
        insight["origin"] = "rede"
        deep_files.append(insight)
        excerpt = high_signal_excerpt(text, args.llm_source_chars)
        if excerpt:
            semantic_evidence.append({
                "priority": 1, "source": source, "base_url": source,
                "excerpt": excerpt, "theme": insight["theme"],
            })
        network_documents_analyzed += 1
    for url in urls:
        parsed = urlparse(url)
        if parsed.hostname:
            hosts.add(parsed.hostname)
    baseline_by_origin: dict[str, str] = {}
    reachable_origins: set[str] = set()

    def fetch_baseline(origin: str):
        try:
            baseline = request_in_scope(requests.Session(), origin + "/.wbrid-not-found-6e2a9f", scope, args.http_timeout, 256 * 1024)
            return True, body_fingerprint(baseline["text"]) if baseline["status"] == 200 else ""
        except Exception:
            return False, ""

    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 16))) as executor:
        futures = {executor.submit(fetch_baseline, origin): origin for origin in sorted(origins)}
        for future in as_completed(futures):
            origin = futures[future]
            reachable, fingerprint = future.result()
            baseline_by_origin[origin] = fingerprint
            if reachable:
                reachable_origins.add(origin)

    page_by_key: dict[tuple[Any, ...], str] = {}
    for url in sorted(urls):
        parsed = urlparse(url)
        suffix = Path(parsed.path).suffix.lower()
        if suffix in JS_EXTENSIONS or suffix in SKIP_EXTENSIONS:
            continue
        query_keys = tuple(sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)}))
        key = (parsed.scheme, parsed.netloc, parsed.path or "/", query_keys)
        page_by_key.setdefault(key, url)

    def page_priority(url: str):
        parsed = urlparse(url)
        value = (parsed.path + "?" + parsed.query).lower()
        if parsed.path in SENSITIVE_PATHS:
            score = 0
        elif any(marker in value for marker in INTEREST_MARKERS):
            score = 1
        elif parsed.query:
            score = 2
        elif Path(parsed.path).suffix.lower() in {".json", ".xml", ".yml", ".yaml"}:
            score = 3
        elif any(marker in parsed.path.lower() for marker in EDITORIAL_PATH_MARKERS):
            score = 9
        else:
            score = 4
        return score, url

    all_page_candidates = sorted(page_by_key.values(), key=page_priority)
    page_candidates = all_page_candidates[:args.page_limit] if args.page_limit > 0 else all_page_candidates

    def fetch_page(url: str):
        try:
            result = request_in_scope(requests.Session(), url, scope, args.http_timeout, 1024 * 1024)
            result["requested_url"] = url
            return url, result
        except Exception:
            return url, None

    page_results = []
    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 16))) as executor:
        futures = [executor.submit(fetch_page, url) for url in page_candidates]
        for future in as_completed(futures):
            _url, result = future.result()
            if result:
                page_results.append(result)

    page_documents_analyzed = 0
    status_by_url: dict[str, int] = {}
    seen_page_bodies: set[tuple[str, str]] = set()
    for result in page_results:
        status_by_url[result["url"]] = int(result["status"])
        status_by_url[result.get("requested_url", result["url"])] = int(result["status"])
        content_type = str(result["headers"].get("Content-Type", "")).lower()
        if content_type.startswith(("image/", "audio/", "video/", "font/")):
            continue
        page_base = detect_declared_base(result["text"])
        page_kind = (
            "html" if "html" in content_type or re.search(r"<(?:html|head|body)\b", result["text"][:4096], re.I)
            else "json" if "json" in content_type
            else "xml" if "xml" in content_type
            else "css" if "css" in content_type
            else "text"
        )
        endpoints_before = len(api_index)
        extract_api_endpoints(result["text"], result["url"], scope, page_base, api_index)
        extract_static_links(result["text"], result["url"], scope, page_kind, link_index, api_index)
        detect_technologies(urlparse(result["url"]).hostname or result["url"], result["headers"], result["text"], technology_index)
        page_insight = deep_scan_file(
            result["url"], result["text"], page_kind, scope,
            endpoint_count=max(0, len(api_index) - endpoints_before),
            max_chars=args.deep_max_chars,
        )
        page_insight["theme"] = deep_file_theme(page_insight)
        page_insight["origin"] = "rede"
        deep_files.append(page_insight)
        origin = f"{urlparse(result['url']).scheme}://{urlparse(result['url']).netloc}"
        classified = classify_page(result["url"], result["status"], result["headers"], result["text"], baseline_by_origin.get(origin, ""))
        if classified:
            findings.append(classified)
        if "html" in content_type or re.search(r"<(?:html|head|body|script)\b", result["text"][:5000], re.I):
            for match in re.finditer(r"<script[^>]+src\s*=\s*[\"']([^\"']+)", result["text"], re.I):
                script_url = normalized_url(urljoin(result["url"], html.unescape(match.group(1))))
                if script_url and in_scope_url(script_url, scope) and Path(urlparse(script_url).path).suffix.lower() in JS_EXTENSIONS:
                    urls.add(script_url)
                    if urlparse(script_url).hostname:
                        hosts.add(urlparse(script_url).hostname or scope)
        fingerprint = (origin, body_fingerprint(result["text"]))
        if not result["text"] or fingerprint in seen_page_bodies:
            continue
        seen_page_bodies.add(fingerprint)
        excerpt = high_signal_excerpt(result["text"], args.llm_source_chars)
        if excerpt:
            semantic_evidence.append({
                "priority": 2, "source": result["url"], "base_url": page_base,
                "excerpt": excerpt, "theme": page_insight["theme"],
            })
        page_documents_analyzed += 1

    js_urls = sorted(url for url in urls if Path(urlparse(url).path).suffix.lower() in JS_EXTENSIONS)
    js_analyzed = 0
    for index, url in enumerate(js_urls, 1):
        try:
            result = request_in_scope(session, url, scope, args.http_timeout, 5 * 1024 * 1024)
        except Exception:
            continue
        content_type = str(result["headers"].get("Content-Type", "")).lower()
        if "text/html" in content_type or re.search(r"<(?:html|body|head)\b", result["text"][:3000], re.I):
            continue
        js_analyzed += 1
        js_base = detect_declared_base(result["text"])
        endpoints_before = len(api_index)
        extract_api_endpoints(result["text"], url, scope, js_base, api_index)
        extract_static_links(result["text"], url, scope, "javascript", link_index, api_index)
        detect_technologies(urlparse(url).hostname or url, result["headers"], result["text"], technology_index)
        js_insight = deep_scan_file(
            url, result["text"], "javascript", scope,
            endpoint_count=max(0, len(api_index) - endpoints_before),
            max_chars=args.deep_max_chars,
        )
        js_insight["theme"] = deep_file_theme(js_insight)
        js_insight["origin"] = "rede"
        deep_files.append(js_insight)
        excerpt = high_signal_excerpt(result["text"], args.llm_source_chars)
        if excerpt:
            semantic_evidence.append({
                "priority": 0, "source": url, "base_url": js_base,
                "excerpt": excerpt, "theme": js_insight["theme"],
            })
        print(f"[JS {index}/{len(js_urls)}] {url} · triagem concluída", flush=True)

    # Pacotes agregados: dão à segunda leitura uma visão que nenhum arquivo isolado tem.
    if api_index:
        surface = [
            f"{row['method']} {row['url']}" + (f"  [{row['kind']}]" if row.get("kind") else "")
            for row in sorted(api_index.values(), key=lambda item: (item["method"], item["url"]))[:150]
        ]
        semantic_evidence.append({
            "priority": 0, "source": "inventario-de-api", "base_url": "", "theme": "api",
            "excerpt": "Rotas reconstruídas de todos os arquivos (método rota, com host somente quando evidenciado):\n"
                       + "\n".join(surface),
        })
    if link_index:
        external = serialized_external_hosts(link_index)
        if external:
            semantic_evidence.append({
                "priority": 1, "source": "hosts-externos-referenciados", "base_url": "", "theme": "infra",
                "excerpt": "Domínios de terceiros citados no código (apenas inventário, sem requisição):\n"
                           + "\n".join(f"{row['host']} ({row['references']} referência(s))" for row in external[:80]),
            })
    if deep_files:
        risky = sorted(deep_files, key=lambda item: -item["risk"])[:40]
        semantic_evidence.append({
            "priority": 0, "source": "mapa-de-risco-por-arquivo", "base_url": "", "theme": "config",
            "excerpt": "Arquivos com maior risco heurístico:\n" + "\n".join(
                f"{item['path']} · {item['risk_band']} ({item['risk']}) · " + "; ".join(item["highlights"][:3])
                for item in risky
            ),
        })
        business = [item for item in deep_files if item.get("business")]
        if business:
            semantic_evidence.append({
                "priority": 1, "source": "sinais-de-regra-de-negocio", "base_url": "", "theme": "business",
                "excerpt": "Arquivos com sinais de regra de negócio no cliente:\n" + "\n".join(
                    f"{item['path']}: " + "; ".join(f"{label}×{count}" for label, count in list(item["business"].items())[:4])
                    for item in business[:30]
                ),
            })

    semantic_batches, semantic_sources_selected = build_semantic_batches(
        semantic_evidence,
        llm_budget,
        args.llm_batch_chars,
        args.llm_source_chars,
    )
    chunks_expected = len(semantic_batches)
    themes_used: set[str] = set()
    for part_index, (theme, batch) in enumerate(semantic_batches, 1):
        themes_used.add(theme)
        try:
            llm_result = client.generate(
                analysis_prompt(scope, f"LEITURA 2 · {DEEP_THEME_LABELS.get(theme, theme)}", part_index, len(semantic_batches), batch, theme)
            )
        except Exception as exc:
            llm_failures += 1
            print(f"[LLM {part_index}/{len(semantic_batches)} · {theme}] falhou: {type(exc).__name__}", file=sys.stderr, flush=True)
            continue
        chunks_processed += 1
        collect_llm_api_endpoints(llm_result, f"semantic-batch-{part_index}", scope, "", api_index)
        collect_llm_technologies(llm_result, scope, technology_index)
        for raw_finding in llm_result.get("findings") or []:
            if isinstance(raw_finding, dict):
                finding = normalize_finding(raw_finding, f"semantic-batch-{part_index}", scope)
                if finding:
                    findings.append(finding)
        for raw_file in llm_result.get("files") or []:
            if not isinstance(raw_file, dict):
                continue
            file_path = str(raw_file.get("path") or "").strip()
            note = re.sub(r"\s+", " ", str(raw_file.get("note") or "")).strip()
            if not file_path or len(note) < 5:
                continue
            llm_file_notes.append({
                "path": file_path[:300],
                "note": note[:400],
                "risk": str(raw_file.get("risk") or "").lower(),
                "theme": theme,
                "batch": part_index,
            })
        for path_value in llm_result.get("fuzz_paths") or []:
            path_value = str(path_value).strip()
            if path_value.startswith("/") and len(path_value) < 180 and ".." not in path_value and is_interesting_path(path_value):
                fuzz_paths.add(path_value)
        print(f"[LLM {part_index}/{len(semantic_batches)} · {theme}] concluído", flush=True)

    selected_paths = sorted(fuzz_paths, key=fuzz_path_priority)[:args.fuzz_limit]
    fuzz_tested = 0

    def fuzz_one(origin: str, path_value: str):
        url = origin.rstrip("/") + "/" + path_value.lstrip("/")
        try:
            result = request_in_scope(requests.Session(), url, scope, args.http_timeout, 512 * 1024)
        except Exception:
            return None
        return classify_page(result["url"], result["status"], result["headers"], result["text"], baseline_by_origin.get(origin, ""))

    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 16))) as executor:
        futures = [executor.submit(fuzz_one, origin, path_value) for origin in sorted(reachable_origins) for path_value in selected_paths]
        for future in as_completed(futures):
            fuzz_tested += 1
            finding = future.result()
            if finding:
                findings.append(finding)

    zone_findings, zone_nameservers_checked, zone_diagnostic = check_zone_transfer(scope, args.dns_timeout)
    findings.extend(zone_findings)
    infrastructure, takeover_findings, infrastructure_hosts_checked = inspect_infrastructure_and_takeover(
        hosts, scope, args.http_timeout, args.workers
    )
    ip_infrastructure, rdap_ips_checked = inspect_ip_ownership(hosts, scope, args.workers, args.rdap_limit)
    infrastructure.extend(ip_infrastructure)
    infrastructure = sorted({
        (item.get("host", ""), item.get("ip", ""), item.get("provider", ""), item.get("type", ""), item.get("evidence", ""))
        for item in infrastructure
    })
    infrastructure = [
        {"host": host, "ip": ip, "provider": provider, "type": kind, "evidence": evidence}
        for host, ip, provider, kind, evidence in infrastructure
    ]
    findings.extend(takeover_findings)
    parameter_findings, active_parameter_requests = active_parameter_checks(
        urls, scope, args.http_timeout, args.active_web_limit
    )
    findings.extend(parameter_findings)
    bucket_findings, bucket_requests = check_public_buckets(
        scope, hosts, args.http_timeout, args.bucket_limit, args.workers
    )
    findings.extend(bucket_findings)

    status_by_url = validate_finding_urls(findings, status_by_url, scope, args.http_timeout, args.workers)
    findings = deduplicate_findings(filter_relevant_findings(findings, status_by_url))
    validated = validate_endpoint_status(
        api_index, scope, harvest_status, args.http_timeout, args.workers, args.validate_limit
    )
    if validated:
        print(f"[AI] {validated} URL(s) completa(s) validada(s) por HTTP", flush=True)
    api_endpoints = serialized_api_endpoints(api_index)
    endpoint_links = serialized_links(link_index)
    deep_summary = build_deep_summary(deep_files, len(api_endpoints), len(endpoint_links))
    deep_selected = sorted(deep_files, key=lambda item: (-item["risk"], -item["endpoints"], item["path"]))
    if args.deep_max_files > 0:
        deep_selected = deep_selected[: args.deep_max_files]
    external_hosts = serialized_external_hosts(link_index)
    endpoints_without_host = sum(1 for row in api_endpoints if not row.get("host"))
    technologies = serialized_technologies(technology_index)
    coverage = {
        "files_total": len(candidates),
        "text_files_total": files_eligible,
        "files_processed": files_processed,
        "files_skipped": sum(1 for item in manifest if not item["processed"]),
        "bytes_processed": bytes_processed,
        "chunks_expected": chunks_expected,
        "chunks_processed": chunks_processed,
        "analysis_complete": files_processed == files_eligible,
        "urls_discovered": len(urls),
        "page_links_discovered": len(all_page_candidates),
        "page_links_selected": len(page_candidates),
        "page_links_fetched": len(page_results),
        "page_documents_analyzed": page_documents_analyzed,
        "js_discovered": len(js_urls),
        "js_analyzed": js_analyzed,
        "api_endpoints_discovered": len(api_endpoints),
        "api_endpoints_without_host": endpoints_without_host,
        "api_endpoints_validated": sum(1 for row in api_endpoints if row.get("validated")),
        "api_endpoints_404": sum(1 for row in api_endpoints if row.get("status", 0) >= 400),
        "declared_bases_found": declared_bases_found,
        "links_discovered": len(endpoint_links),
        "links_external": sum(1 for row in endpoint_links if row.get("external")),
        "external_hosts_discovered": len(external_hosts),
        "llm_enabled": not args.no_llm,
        "deep_files_scanned": len(deep_files),
        "deep_files_reported": len(deep_selected),
        "deep_average_risk": deep_summary["average_risk"],
        "deep_signals": sum(len(item.get("sinks", {})) + len(item.get("business", {})) for item in deep_files),
        "deep_themes_available": sorted({item.get("theme", "geral") for item in deep_files}),
        "deep_themes_used": sorted(themes_used),
        "llm_file_notes": len(llm_file_notes),
        "robots_processed": discovery["robots_processed"],
        "sitemaps_processed": discovery["sitemaps_processed"],
        "sitemap_urls_discovered": discovery["sitemap_urls_discovered"],
        "network_documents_analyzed": network_documents_analyzed,
        "origins_discovered": len(origins),
        "origins_fuzzed": len(reachable_origins),
        "fuzz_requests": fuzz_tested,
        "active_parameter_requests": active_parameter_requests,
        "infrastructure_hosts_checked": infrastructure_hosts_checked,
        "infrastructure_signals": len(infrastructure),
        "rdap_ips_checked": rdap_ips_checked,
        "technologies_detected": len(technologies),
        "validated_404_urls": sum(1 for status in status_by_url.values() if status == 404),
        "zone_nameservers_checked": zone_nameservers_checked,
        "bucket_requests": bucket_requests,
        "semantic_evidence_candidates": len(semantic_evidence),
        "semantic_sources_selected": semantic_sources_selected,
        "llm_calls_planned": chunks_expected,
        "llm_calls_completed": chunks_processed,
        "llm_failures": llm_failures,
        "duration_seconds": round(time.monotonic() - started, 3),
    }
    payload = {
        "schema_version": 1,
        "tool": "W-BRID AI Analysis",
        "version": VERSION,
        "status": "ready",
        "scope_domain": scope,
        "model": args.model,
        "generated_at": datetime.now().astimezone().isoformat(),
        "coverage": coverage,
        "discovery": discovery,
        "deep_analysis": {
            "summary": deep_summary,
            "themes": {theme: DEEP_THEME_LABELS.get(theme, theme) for theme in THEME_ORDER},
            "files": deep_selected,
            "llm_notes": llm_file_notes[:200],
        },
        "api_endpoints": api_endpoints,
        "links": endpoint_links,
        "external_hosts": external_hosts,
        "host_policy": (
            "url absoluta apenas quando o host veio do próprio código (URL absoluta ou baseURL "
            "declarada); rotas relativas são exportadas sem host e sem domínio inferido"
        ),
        "infrastructure": infrastructure,
        "technologies": technologies,
        "diagnostics": (
            ([{"module": "zone_transfer", "message": zone_diagnostic}] if zone_diagnostic else [])
            + ([{"module": "ollama", "message": f"{llm_failures} lote(s) sem resposta após duas tentativas"}] if llm_failures else [])
        ),
        "findings": findings,
    }
    atomic_text(output, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    atomic_text(manifest_output, json.dumps({"scope_domain": scope, "coverage": coverage, "files": manifest}, ensure_ascii=False, indent=2) + "\n")
    publish_dashboard(dashboard, payload, "ready")
    print(f"[OK] {len(findings)} achado(s) adicionais · {files_processed}/{files_eligible} arquivo(s) textual(is) · {chunks_processed}/{chunks_expected} chamada(s) LLM · {output}")
    if args.purge_harvest:
        legacy = sorted(scope_dir.glob("*/.harvest")) if scope_dir.is_dir() else []
        if harvest_base is None and input_root is not None and (input_root / "responses").is_dir():
            legacy.append(input_root)
        purge_harvest(harvest_base, legacy)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        fallback_args = parse_args()
        fallback_scope = normalize_scope(fallback_args.scope_domain)
        if getattr(fallback_args, "purge_harvest", False):
            base = getattr(fallback_args, "harvest_base", None)
            purge_harvest(Path(base).expanduser().resolve() if base else None, [])
        message = f"Falha não tratada: {type(exc).__name__}: {exc}"
        fallback_payload = {
            "schema_version": 1,
            "tool": "W-BRID AI Analysis",
            "version": VERSION,
            "status": "error",
            "scope_domain": fallback_scope,
            "coverage": {},
            "api_endpoints": [],
            "infrastructure": [],
            "technologies": [],
            "findings": [],
            "error": message,
        }
        fallback_output = Path(fallback_args.out_dir).resolve() / fallback_scope / f"{fallback_scope}-bird-ai-findings.json"
        atomic_text(fallback_output, json.dumps(fallback_payload, ensure_ascii=False, indent=2) + "\n")
        publish_dashboard(Path(fallback_args.dashboard_dir).resolve(), fallback_payload, "error", message)
        print(f"[ERRO] {message}", file=sys.stderr)
        raise SystemExit(1)
