#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-Harvest: coleta a superfície web em uma pasta temporária para análise.

Etapas (nesta ordem):
  1. mini-fuzzing de caminhos conhecidos na superfície encontrada;
  2. download das respostas de todos os links coletados pelas ferramentas;
  3. mirror da aplicação com wget (quando disponível).

O resultado é um diretório temporário (--harvest-dir) com `responses/`, `mirror/`
e um índice JSON que mapeia arquivo local -> URL de origem. É esse diretório que o
Bird-CraftJS e a análise IA leem; os arquivos das ferramentas voltam a ser apenas
listas de links.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import random
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse, urlunparse

try:
    import requests
    import urllib3
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[ERRO] Instale a dependência: pip install requests", file=sys.stderr)
    raise SystemExit(1)

VERSION = "1.0.0"
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_THREADS = 12
DEFAULT_TIMEOUT = 12
DEFAULT_DELAY = 0.15

USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
)

# ---------------------------------------------------------------------------
# Classificação de conteúdo
# ---------------------------------------------------------------------------
MEDIA_EXTENSIONS = {
    ".avif", ".bmp", ".gif", ".ico", ".jpeg", ".jpg", ".png", ".svg", ".webp",
    ".tif", ".tiff", ".heic", ".mp3", ".mp4", ".m4a", ".m4v", ".avi", ".mov",
    ".mkv", ".webm", ".wav", ".ogg", ".flac", ".aac", ".woff", ".woff2",
    ".ttf", ".otf", ".eot",
}
BINARY_EXTENSIONS = {
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".jar",
    ".war", ".ear", ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc",
    ".msi", ".deb", ".rpm", ".apk", ".ipa", ".dmg", ".iso", ".wasm", ".sqlite", ".db",
}
TEXT_EXTENSIONS = {
    ".html", ".htm", ".js", ".mjs", ".cjs", ".json", ".xml", ".txt", ".css",
    ".yml", ".yaml", ".ini", ".conf", ".csv", ".sql", ".map", ".php", ".asp",
    ".aspx", ".jsp", ".sh", ".env", ".md", ".log", ".bak", ".old", ".properties",
}
SKIP_SCHEMES = {"data", "javascript", "mailto", "tel", "blob", "about", "file"}

OUT_OF_SCOPE_MARKERS = ("www.w3.org", "www.sitemaps.org", "schemas.", "purl.org")


# ---------------------------------------------------------------------------
# Mini-fuzzing: caminhos conhecidos de software atual
# ---------------------------------------------------------------------------
CURATED_PATHS = (
    # documentação / specs
    "/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger-ui/index.html", "/swagger/index.html",
    "/swagger.json", "/swagger.yaml", "/swagger.yml", "/swagger/v1/swagger.json",
    "/swagger-resources", "/v2/api-docs", "/v3/api-docs", "/v3/api-docs/swagger-config",
    "/api-docs", "/api-docs.json", "/api/docs", "/api/swagger.json", "/api/swagger-ui.html",
    "/openapi", "/openapi.json", "/openapi.yaml", "/openapi.yml", "/api/openapi.json",
    "/redoc", "/docs", "/api-docs/swagger-ui.html", "/graphiql", "/graphql",
    # spring / actuator
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/info", "/actuator/metrics",
    "/actuator/mappings", "/actuator/beans", "/actuator/configprops", "/actuator/loggers",
    "/actuator/threaddump", "/actuator/heapdump", "/actuator/auditevents", "/actuator/scheduledtasks",
    "/actuator/httptrace", "/actuator/jolokia", "/actuator/prometheus", "/actuator/health/liveness",
    "/jolokia", "/jolokia/list", "/env", "/health", "/healthz", "/healthcheck", "/readyz",
    "/info", "/metrics", "/prometheus", "/status", "/system/status", "/api/health",
    "/api/status", "/api/info", "/api/metrics", "/api/v1/health", "/api/v1/status",
    # painéis / admin
    "/admin", "/admin/", "/admin/login", "/admin/dashboard", "/admin/home", "/admin/index",
    "/administrator", "/administrator/", "/administrator/index.php", "/adminpanel", "/admin-panel",
    "/admin_area", "/adminarea", "/admin1", "/admin2", "/admin-console", "/adminer",
    "/adminer.php", "/admin.php", "/admin/login.php", "/admin/index.php", "/admin/config",
    "/manage", "/management", "/manager", "/manager/html", "/backoffice", "/back-office",
    "/painel", "/painel/", "/painel/login", "/paineladmin", "/dashboard", "/console",
    "/cpanel", "/webmail", "/webadmin", "/siteadmin", "/app", "/app/", "/portal",
    "/staff", "/staff/login", "/internal", "/internal/", "/intranet", "/private",
    "/restricted", "/superadmin", "/sysadmin", "/root", "/login", "/login/",
    "/signin", "/sign-in", "/auth", "/auth/login", "/sso", "/sso/login", "/cas", "/cas/login",
    "/oauth", "/oauth2", "/oidc", "/user/login", "/users/sign_in", "/session/new",
    # api / versões
    "/api", "/api/", "/api/v1", "/api/v1/", "/api/v2", "/api/v2/", "/api/v3", "/api/v3/",
    "/api/v4", "/api/v4/", "/api/v1/users", "/api/v1/user", "/api/v1/auth", "/api/v1/login",
    "/api/v1/admin", "/api/v1/config", "/api/v1/settings", "/api/v1/status", "/api/v1/version",
    "/rest", "/rest/", "/rest/api", "/services", "/service", "/ws", "/soap", "/rpc",
    # arquivos sensíveis
    "/.env", "/.env.local", "/.env.dev", "/.env.development", "/.env.prod", "/.env.production",
    "/.env.staging", "/.env.test", "/.env.backup", "/.env.example", "/.env.sample",
    "/.git", "/.git/", "/.git/config", "/.git/HEAD", "/.git/index", "/.git/logs/HEAD",
    "/.gitignore", "/.gitlab-ci.yml", "/.travis.yml", "/.htaccess", "/.htpasswd",
    "/.svn", "/.svn/entries", "/.hg", "/.DS_Store", "/.well-known/security.txt",
    "/.well-known/openid-configuration", "/.well-known/jwks.json",
    "/config.json", "/config.yml", "/config.yaml", "/config.xml", "/config.php", "/config.js",
    "/configuration.php", "/settings.json", "/settings.py", "/appsettings.json",
    "/appsettings.Development.json", "/web.config", "/application.yml", "/application.properties",
    "/application-prod.yml", "/bootstrap.yml", "/parameters.yml", "/local.settings.json",
    "/package.json", "/composer.json", "/composer.lock", "/package-lock.json", "/yarn.lock",
    "/Gemfile", "/Gemfile.lock", "/requirements.txt", "/Dockerfile", "/docker-compose.yml",
    "/docker-compose.yaml", "/Makefile", "/Procfile", "/server-status", "/server-info",
    "/phpinfo.php", "/info.php", "/test.php", "/phpmyadmin", "/phpMyAdmin", "/pma",
    "/adminer-4.php", "/db.php", "/database.php", "/dump.sql", "/backup.sql", "/database.sql",
    "/backup.zip", "/backup.tar.gz", "/backup.tar", "/backup.rar", "/backup.7z",
    "/site.zip", "/www.zip", "/html.zip", "/files.zip", "/db.zip", "/db.sql.gz",
    "/backup", "/backups", "/bak", "/old", "/temp", "/tmp", "/test", "/testing", "/debug",
    "/trace", "/api/debug", "/api/_debug", "/elmah.axd", "/trace.axd", "/logs", "/log",
    "/error.log", "/access.log", "/debug.log", "/app.log", "/laravel.log",
    "/storage/logs/laravel.log", "/var/log", "/.aws/credentials", "/.ssh/id_rsa",
    "/id_rsa", "/id_dsa", "/private.key", "/server.key", "/ssl.key", "/cert.pem",
    "/crossdomain.xml", "/clientaccesspolicy.xml", "/security.txt", "/humans.txt",
    "/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml",
    "/manifest.json", "/manifest.webmanifest", "/service-worker.js", "/sw.js",
    # CMS / frameworks
    "/wp-admin", "/wp-admin/", "/wp-admin/admin-ajax.php", "/wp-login.php", "/wp-json",
    "/wp-json/wp/v2/users", "/wp-json/wp/v2/posts", "/wp-json/wp/v2/pages", "/wp-json/",
    "/wp-config.php", "/wp-config.php.bak", "/wp-config.txt", "/wp-content/", "/wp-content/debug.log",
    "/wp-includes/", "/xmlrpc.php", "/wp-cron.php", "/wp-setup-config.php", "/wp-signup.php",
    "/wp-json/wp/v2/settings", "/wp-json/wp/v2/comments", "/wp-json/wp/v2/media",
    "/administrator/manifests/files/joomla.xml", "/joomla", "/configuration.php-dist",
    "/typo3", "/typo3/", "/typo3conf/", "/drupal", "/CHANGELOG.txt", "/core/CHANGELOG.txt",
    "/user/login?_format=json", "/jsonapi", "/jsonapi/node/page", "/sites/default/settings.php",
    "/magento", "/admin/admin", "/downloader", "/index.php/admin", "/app/etc/local.xml",
    "/skin/", "/media/", "/catalogsearch/", "/checkout/cart", "/customer/account",
    "/shopify", "/cart", "/cart.json", "/products.json", "/collections.json", "/admin/api",
    "/shop.json", "/orders.json", "/checkouts", "/account/login", "/account/register",
    "/prestashop", "/ps-admin", "/index.php?controller=adminlogin", "/modules/",
    "/ghost", "/ghost/api/v3/content/settings", "/ghost/api/admin/site",
    "/strapi", "/strapi/admin", "/api/users-permissions", "/content-manager",
    "/n8n", "/n8n/", "/rest/login", "/rest/settings", "/workflows",
    "/jenkins", "/jenkins/", "/jenkins/login", "/script", "/manage", "/cli",
    "/gitlab", "/gitlab/", "/users/sign_in", "/explore", "/grafana", "/grafana/login",
    "/grafana/api/health", "/kibana", "/app/kibana", "/elasticsearch", "/_cat/indices",
    "/_cluster/health", "/_nodes", "/solr", "/solr/admin", "/zabbix", "/zabbix.php",
    "/nagios", "/nagios/cgi-bin/status.cgi", "/cacti", "/munin", "/prometheus/targets",
    "/portainer", "/portainer/", "/api/endpoints", "/rancher", "/traefik", "/api/rawdata",
    "/consul", "/consul/ui", "/v1/kv/", "/vault", "/v1/sys/health", "/minio", "/minio/login",
    "/docker", "/containers/json", "/version", "/_ping", "/images/json",
    "/sentry", "/sentry/api/0/projects", "/harbor", "/api/v2.0/projects",
    "/jupyter", "/jupyter/tree", "/api/contents", "/notebooks",
    "/airflow", "/admin/airflow", "/flower", "/celery",
    "/.aws/config", "/.azure", "/.kube/config", "/k8s", "/api/v1/pods", "/api/v1/namespaces",
    # mobile / integrações
    "/apple-app-site-association", "/.well-known/apple-app-site-association",
    "/assetlinks.json", "/.well-known/assetlinks.json", "/firebase-messaging-sw.js",
    "/google-services.json", "/GoogleService-Info.plist",
    # backups e dumps por nome de projeto
    "/wwwroot.zip", "/public.zip", "/src.zip", "/source.zip", "/code.zip", "/app.zip",
    "/site.tar.gz", "/public_html.zip", "/htdocs.zip", "/www.tar.gz", "/backup.old",
    "/backup_old.zip", "/backup-2024.zip", "/backup-2023.zip", "/dump.tar.gz",
    # endpoints de teste comuns
    "/test-api", "/api/test", "/api/ping", "/ping", "/api/v1/ping", "/echo", "/api/echo",
    "/api/upload", "/upload", "/uploadfile", "/fileupload", "/api/files", "/files",
    "/download", "/api/download", "/export", "/api/export", "/import", "/api/import",
    "/user", "/users", "/account", "/accounts", "/profile", "/me", "/whoami",
    "/register", "/signup", "/password", "/forgot", "/reset", "/reset-password",
    "/verify", "/activate", "/invite", "/token", "/refresh", "/session", "/sessions",
    "/roles", "/permissions", "/groups", "/teams", "/organizations", "/tenants",
    "/billing", "/payments", "/invoices", "/orders", "/products", "/catalog", "/search",
    "/api/search", "/api/users/me", "/api/me", "/api/v1/me", "/api/account",
)

FUZZ_SUFFIXES = ("", "/", "/index.html", "/index.php", "/index.jsp", "/login", "/api", "/list", "/all")
CMS_VARIANTS = (
    "/wp-admin", "/wp-login.php", "/wp-json/wp/v2", "/xmlrpc.php", "/wp-content", "/wp-includes",
)
API_VERSIONS = ("v1", "v2", "v3", "v4")
COMMON_ACTIONS = (
    "users", "user", "accounts", "account", "auth", "login", "logout", "register", "token",
    "refresh", "session", "sessions", "admin", "roles", "permissions", "config", "settings",
    "health", "status", "version", "info", "search", "upload", "download", "export", "import",
    "files", "file", "orders", "order", "products", "product", "customers", "customer",
    "invoices", "payments", "reports", "report", "metrics", "logs", "audit", "webhooks",
    "integrations", "notifications", "messages", "comments", "posts", "pages", "media",
    "categories", "tags", "tenants", "organizations", "teams", "projects", "tasks",
)


def build_fuzz_wordlist(limit: int = 2000) -> list[str]:
    """Monta a lista focada de caminhos (curada + derivada), sem duplicatas."""
    paths: list[str] = []

    def add(value: str) -> None:
        value = value.strip()
        if not value:
            return
        if not value.startswith("/"):
            value = "/" + value
        if value not in seen:
            seen.add(value)
            paths.append(value)

    seen: set[str] = set()
    for path in CURATED_PATHS:
        add(path)

    # versões de API com recursos comuns
    for version in API_VERSIONS:
        for action in COMMON_ACTIONS:
            add(f"/api/{version}/{action}")
    # recursos na raiz e sob /api
    for action in COMMON_ACTIONS:
        add(f"/{action}")
        add(f"/api/{action}")
    # CMS
    for base in CMS_VARIANTS:
        for suffix in ("", "/", "/setup", "/install", "/config", "/backup"):
            add(base + suffix)
    # variantes de arquivos sensíveis
    for name in ("env", "config", "settings", "secrets", "credentials", "database", "db"):
        for suffix in (".bak", ".old", ".save", ".swp", ".orig", ".txt", ".json", ".yml", ".zip", ".tar.gz"):
            add(f"/.{name}{suffix}")
            add(f"/{name}{suffix}")
    # painéis com sufixos de path
    for base in ("/admin", "/administrator", "/manage", "/painel", "/dashboard", "/console", "/api/admin"):
        for suffix in ("", "/", "/login", "/index", "/home", "/users", "/settings", "/config", "/api"):
            add(base + suffix)
    # backups por ano
    for year in range(2019, 2027):
        for name in ("backup", "dump", "site", "www", "db"):
            add(f"/{name}-{year}.zip")
            add(f"/{name}_{year}.sql")
            add(f"/{name}-{year}.tar.gz")
    # recursos com sufixos de ação (REST comum)
    for action in COMMON_ACTIONS:
        for suffix in ("/new", "/list", "/all", "/search", "/export", "/{id}", "/{id}/edit"):
            add(f"/api/{action}{suffix}")
            add(f"/{action}{suffix}")
    # JSON/XML por recurso (APIs de baixo acoplamento)
    for action in COMMON_ACTIONS:
        for extension in (".json", ".xml"):
            add(f"/{action}{extension}")
            add(f"/api/{action}{extension}")
    # WordPress REST por recurso
    for resource in ("users", "posts", "pages", "media", "comments", "categories", "tags",
                     "settings", "types", "taxonomies", "statuses", "blocks", "widgets",
                     "menus", "templates", "plugins", "themes", "search", "oembed"):
        add(f"/wp-json/wp/v2/{resource}")
        add(f"/wp-json/{resource}")
    # arquivos de configuração por extensão
    for name in ("config", "settings", "secrets", "credentials", "database", "app", "application",
                 "params", "parameters", "local", "production", "development", "test", "env"):
        for extension in (".json", ".xml", ".txt", ".bak", ".old", ".zip", ".sql", ".yml",
                          ".yaml", ".env", ".log", ".ini", ".conf", ".properties", ".php"):
            add(f"/{name}{extension}")
    # painéis adicionais e status de servidor
    for path in ("/server-status?auto", "/php-fpm-status", "/nginx_status", "/fpm-status",
                 "/rails/info/properties", "/rails/info/routes", "/sidekiq", "/resque",
                 "/delayed_job", "/dj/dashboard", "/admin/jobs", "/api/internal", "/internal/health",
                 "/livez", "/health/live", "/health/ready", "/ready", "/startup", "/diagnostics"):
        add(path)
    # rotas em português comuns em SaaS brasileiros
    for path in ("/painel", "/painel/login", "/painel/dashboard", "/admin-painel", "/cadastro",
                 "/entrar", "/senha", "/recuperar-senha", "/clientes", "/cliente", "/pedidos",
                 "/pedido", "/produtos", "/produto", "/relatorios", "/relatorio", "/financeiro",
                 "/configuracoes", "/usuarios", "/usuario", "/perfil", "/conta", "/planos",
                 "/assinatura", "/checkout", "/carrinho", "/orcamento", "/agenda", "/pacientes",
                 "/consultas", "/prontuario", "/estoque", "/fornecedores", "/notas", "/nf-e"):
        add(path)
        add(f"/api{path}")
    return paths[:limit] if limit > 0 else paths


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
def clean_url(value: str, default_scheme: str = "https") -> str | None:
    value = (value or "").strip()
    if not value or value.startswith("#"):
        return None
    if not re.match(r"^https?://", value, re.I):
        value = f"{default_scheme}://" + value.lstrip("/")
    try:
        parsed = urlparse(value)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    if parsed.hostname.lower() in OUT_OF_SCOPE_MARKERS:
        return None
    return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", "", parsed.query, ""))


def in_scope(url: str, scope: str) -> bool:
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    return bool(host) and (host == scope or host.endswith("." + scope))


def origin_of(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def safe_name(url: str, content_type: str = "", suffix_hint: str = "") -> str:
    digest = hashlib.sha1(url.encode("utf-8")).hexdigest()[:12]
    parsed = urlparse(url)
    path = unquote(parsed.path or "/").strip("/")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", path)[-70:] or "root"
    if parsed.query:
        slug += "_q" + hashlib.sha1(parsed.query.encode()).hexdigest()[:6]
    extension = Path(parsed.path).suffix.lower()
    if extension not in TEXT_EXTENSIONS and extension not in BINARY_EXTENSIONS:
        extension = ""
    if not extension:
        extension = suffix_hint or mimetypes.guess_extension((content_type or "").split(";")[0].strip()) or ".txt"
        extension = extension.lower()
    if extension in {".bin", ".octet-stream", ""}:
        extension = ".txt"
    return f"{digest}__{slug}{extension}"


def fingerprint(body: bytes) -> str:
    normalized = re.sub(rb"[0-9a-f]{8,}", b"<d>", body[:200_000].lower())
    normalized = re.sub(rb"\s+", b" ", normalized)
    return hashlib.sha256(normalized).hexdigest()


def should_keep_body(content_type: str, url: str, body: bytes) -> bool:
    lowered = (content_type or "").lower()
    if lowered.startswith(("image/", "audio/", "video/", "font/")):
        return False
    if b"\x00" in body[:2048]:
        return False
    suffix = Path(urlparse(url).path).suffix.lower()
    if suffix in MEDIA_EXTENSIONS or suffix in BINARY_EXTENSIONS:
        return _looks_textual(lowered)
    return True


def _looks_textual(content_type: str) -> bool:
    return any(token in content_type for token in ("json", "xml", "text", "javascript", "html", "yaml", "csv"))


# ---------------------------------------------------------------------------
# Cliente HTTP
# ---------------------------------------------------------------------------
class Fetcher:
    def __init__(self, timeout: float, threads: int, max_bytes: int, delay: float, verify: bool = False):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.delay = delay
        self.verify = verify
        self.local = threading.local()

    def _session(self) -> requests.Session:
        if not hasattr(self.local, "session"):
            session = requests.Session()
            retry = Retry(total=1, connect=1, read=1, backoff_factor=0.3,
                          status_forcelist=(429, 500, 502, 503), allowed_methods=frozenset({"GET"}))
            adapter = HTTPAdapter(max_retries=retry, pool_connections=8, pool_maxsize=8)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            self.local.session = session
        return self.local.session

    def fetch(self, url: str, scope: str) -> dict:
        if self.delay:
            time.sleep(random.uniform(0, self.delay))
        started = time.monotonic()
        headers = {"User-Agent": random.choice(USER_AGENTS), "Accept": "*/*", "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.7"}
        current = url
        try:
            for _ in range(5):
                response = self._session().get(
                    current, headers=headers, timeout=(min(6.0, self.timeout), self.timeout),
                    allow_redirects=False, verify=self.verify, stream=True,
                )
                if response.status_code in {301, 302, 303, 307, 308} and response.headers.get("Location"):
                    nxt = urljoin(current, response.headers["Location"])
                    response.close()
                    if not in_scope(nxt, scope):
                        return {"url": current, "status": response.status_code, "error": "redirect fora do escopo",
                                "seconds": round(time.monotonic() - started, 3)}
                    current = nxt
                    continue
                break
            chunks, size, truncated = [], 0, False
            for chunk in response.iter_content(65536):
                if not chunk:
                    continue
                remaining = self.max_bytes - size
                if remaining <= 0:
                    truncated = True
                    break
                chunks.append(chunk[:remaining])
                size += len(chunk[:remaining])
                if size >= self.max_bytes:
                    truncated = True
                    break
            body = b"".join(chunks)
            content_type = response.headers.get("Content-Type", "")
            try:
                text = body.decode(response.encoding or "utf-8", errors="replace")
            except (LookupError, UnicodeError):
                text = body.decode("utf-8", errors="replace")
            return {
                "url": current, "status": response.status_code, "content_type": content_type,
                "body": body, "text": text, "size": size, "truncated": truncated,
                "headers": {k.lower(): v for k, v in response.headers.items()},
                "seconds": round(time.monotonic() - started, 3),
            }
        except requests.RequestException as exc:
            return {"url": url, "status": 0, "error": f"{type(exc).__name__}: {exc}",
                    "seconds": round(time.monotonic() - started, 3)}
        finally:
            try:
                response.close()  # type: ignore[name-defined]
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Harvest
# ---------------------------------------------------------------------------
class Harvest:
    def __init__(self, scope: str, harvest_dir: Path, threads: int, timeout: float,
                 max_bytes: int, delay: float, verify: bool, mirror: bool,
                 mirror_depth: int, mirror_quota: str, fuzz_wordlist: list[str],
                 fuzz_limit: int, fuzz_method: str, keep_binary: bool):
        self.scope = scope
        self.harvest_dir = harvest_dir
        self.responses_dir = harvest_dir / "responses"
        self.mirror_dir = harvest_dir / "mirror"
        self.threads = threads
        self.fetcher = Fetcher(timeout, threads, max_bytes, delay, verify)
        self.mirror = mirror
        self.mirror_depth = mirror_depth
        self.mirror_quota = mirror_quota
        self.fuzz_wordlist = fuzz_wordlist
        self.fuzz_limit = fuzz_limit
        self.fuzz_method = fuzz_method
        self.keep_binary = keep_binary
        self.lock = threading.Lock()
        self.mirror_origins: dict[str, str] = {}
        self.seen_urls: set[str] = set()
        self.entries: list[dict] = []
        self.fuzz_hits: list[dict] = []
        self.stats = Counter()
        self.baseline: dict[str, str] = {}

    # -- infraestrutura ---------------------------------------------------
    def _prepare(self) -> None:
        self.responses_dir.mkdir(parents=True, exist_ok=True)
        if self.mirror:
            self.mirror_dir.mkdir(parents=True, exist_ok=True)

    def _write_response(self, result: dict) -> dict | None:
        url = result.get("url") or ""
        body = result.get("body") or b""
        content_type = result.get("content_type", "")
        entry = {
            "url": url,
            "status": int(result.get("status") or 0),
            "content_type": content_type,
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest() if body else "",
            "file": "",
            "error": result.get("error", ""),
            "truncated": bool(result.get("truncated")),
        }
        if body and (self.keep_binary or should_keep_body(content_type, url, body)):
            name = safe_name(url, content_type)
            target = self.responses_dir / name
            try:
                target.write_bytes(body)
                entry["file"] = str(target.relative_to(self.harvest_dir))
            except OSError as exc:
                entry["error"] = f"gravação falhou: {exc}"
        return entry

    def _add_entry(self, entry: dict) -> None:
        with self.lock:
            key = entry.get("url", "")
            if key and key in self.seen_urls:
                return
            if key:
                self.seen_urls.add(key)
            self.entries.append(entry)
            self.stats["responses"] += 1
            if entry["status"] and entry["status"] < 400:
                self.stats["ok"] += 1
            elif entry["status"]:
                self.stats["http_error"] += 1
            else:
                self.stats["failed"] += 1
            if entry["file"]:
                self.stats["files"] += 1
                self.stats["bytes"] += entry["size"]

    # -- 1) baseline + mini-fuzz -----------------------------------------
    def _baseline_for(self, origin: str) -> str:
        if origin in self.baseline:
            return self.baseline[origin]
        probe = origin.rstrip("/") + "/.bird-not-found-" + hashlib.sha1(origin.encode()).hexdigest()[:10]
        result = self.fetcher.fetch(probe, self.scope)
        digest = fingerprint(result.get("body") or b"") if result.get("status") == 200 else ""
        self.baseline[origin] = digest
        return digest

    def run_fuzzing(self, origins: list[str]) -> None:
        if not self.fuzz_wordlist or not origins:
            return
        print(f"[*] Mini-fuzzing: {len(self.fuzz_wordlist)} caminhos × {len(origins)} origem(ns)", flush=True)
        jobs = [(origin, path) for origin in origins for path in self.fuzz_wordlist]
        if self.fuzz_limit > 0:
            jobs = jobs[: self.fuzz_limit]

        def worker(origin: str, path: str) -> dict | None:
            url = origin.rstrip("/") + path
            result = self.fetcher.fetch(url, self.scope)
            status = int(result.get("status") or 0)
            body = result.get("body") or b""
            if status == 0:
                return None
            if status in {404, 410}:
                return None
            baseline = self._baseline_for(origin)
            if status == 200 and baseline and fingerprint(body) == baseline:
                return None  # soft-404: mesma página para qualquer caminho
            if status >= 500:
                return None
            entry = self._write_response(result)
            entry["path"] = path
            entry["kind"] = "fuzz"
            return entry

        with ThreadPoolExecutor(max_workers=max(1, self.threads)) as executor:
            futures = [executor.submit(worker, origin, path) for origin, path in jobs]
            for future in as_completed(futures):
                entry = future.result()
                if not entry:
                    continue
                with self.lock:
                    self.fuzz_hits.append(entry)
                self._add_entry(entry)
        print(f"[+] Fuzz: {len(self.fuzz_hits)} caminho(s) com resposta relevante", flush=True)

    # -- 2) download das respostas ---------------------------------------
    def run_downloads(self, urls: list[str]) -> None:
        if not urls:
            return
        print(f"[*] Download de {len(urls)} link(s) coletado(s)", flush=True)

        def worker(url: str) -> dict | None:
            result = self.fetcher.fetch(url, self.scope)
            entry = self._write_response(result)
            entry["kind"] = "link"
            return entry

        with ThreadPoolExecutor(max_workers=max(1, self.threads)) as executor:
            futures = [executor.submit(worker, url) for url in urls]
            for future in as_completed(futures):
                entry = future.result()
                if entry:
                    self._add_entry(entry)

    # -- 3) mirror com wget ----------------------------------------------
    def run_mirror(self, origins: list[str]) -> None:
        if not self.mirror or not origins:
            return
        wget = shutil.which("wget")
        if not wget:
            self.stats["mirror_skipped"] += 1
            print("[!] wget não encontrado; mirror ignorado (respostas continuam válidas)", file=sys.stderr, flush=True)
            return
        for origin in origins:
            target_dir = self.mirror_dir / re.sub(r"[^A-Za-z0-9.-]+", "_", origin_of(origin))
            target_dir.mkdir(parents=True, exist_ok=True)
            self.mirror_origins[target_dir.name] = origin_of(origin)
            command = [
                wget, "--mirror", "--page-requisites", "--adjust-extension", "--convert-links",
                "--no-parent", f"--level={self.mirror_depth}", "--no-check-certificate",
                "--tries=2", f"--timeout={max(5, int(self.fetcher.timeout))}",
                f"--quota={self.mirror_quota}", "-e", "robots=off", "--no-verbose",
                f"--user-agent={USER_AGENTS[0]}", "-P", str(target_dir), origin.rstrip("/") + "/",
            ]
            try:
                completed = subprocess.run(command, capture_output=True, text=True, timeout=900)
                self.stats["mirror_runs"] += 1
                if completed.returncode not in (0, 8):  # 8 = erros de servidor, mas baixou o que pôde
                    self.stats["mirror_errors"] += 1
            except subprocess.TimeoutExpired:
                self.stats["mirror_errors"] += 1
            except OSError as exc:
                self.stats["mirror_errors"] += 1
                print(f"[!] mirror falhou em {origin}: {exc}", file=sys.stderr, flush=True)
        mirrored = sum(1 for _ in self.mirror_dir.rglob("*") if _.is_file())
        self.stats["mirror_files"] = mirrored
        print(f"[+] Mirror: {mirrored} arquivo(s) em {self.mirror_dir}", flush=True)

    # -- índice ------------------------------------------------------------
    def index(self, generated_at: str) -> dict:
        files = [
            {"file": entry["file"], "url": entry["url"], "content_type": entry["content_type"]}
            for entry in self.entries
            if entry.get("file")
        ]
        mirrored_files = []
        if self.mirror and self.mirror_dir.exists():
            for path in sorted(self.mirror_dir.rglob("*")):
                if not path.is_file():
                    continue
                relative = path.relative_to(self.mirror_dir)
                origin = self.mirror_origins.get(relative.parts[0], "")
                rest = "/".join(relative.parts[1:])
                # o wget repete o host dentro do diretório de destino
                host_part = origin.split("://")[-1] if origin else ""
                if host_part and rest.startswith(host_part + "/"):
                    rest = rest[len(host_part) + 1:]
                if rest.endswith("index.html"):
                    rest = rest[: -len("index.html")]
                url = f"{origin}/{rest}".rstrip("/") if origin else ""
                mirrored_files.append({"file": str(path.relative_to(self.harvest_dir)), "url": url})
        return {
            "tool": "Bird-Harvest",
            "version": VERSION,
            "scope_domain": self.scope,
            "generated_at": generated_at,
            "harvest_dir": str(self.harvest_dir),
            "stats": dict(self.stats),
            "origins": sorted({origin_of(url) for url in [entry["url"] for entry in self.entries] if url}),
            "entries": sorted(self.entries, key=lambda item: item["url"]),
            "fuzz": sorted(self.fuzz_hits, key=lambda item: item["url"]),
            "files": files,
            "mirror_files": mirrored_files,
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def read_links(paths: list[str], scope: str) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        candidate = Path(raw).expanduser()
        lines: list[str] = []
        if candidate.is_file():
            try:
                lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
        else:
            lines = [raw]
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            url = clean_url(line)
            if not url or url in seen:
                continue
            if not in_scope(url, scope):
                continue
            seen.add(url)
            urls.append(url)
    return urls


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Coleta respostas, mirror e mini-fuzzing em diretório temporário.")
    parser.add_argument("-f", "--file", action="append", default=[], help="arquivo de links (pode repetir)")
    parser.add_argument("--scope-domain", required=True)
    parser.add_argument("--harvest-dir", required=True)
    parser.add_argument("--json-output", help="índice JSON (padrão: <harvest-dir>/harvest.json)")
    parser.add_argument("--list-output", help="lista de arquivos locais para o Bird-CraftJS")
    parser.add_argument("--urls-output", help="URLs que responderam")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--max-mb", type=float, default=DEFAULT_MAX_BYTES / 1024 / 1024)
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY)
    parser.add_argument("--verify-tls", action="store_true")
    parser.add_argument("--no-fuzz", action="store_true")
    parser.add_argument("--fuzz-limit", type=int, default=2000, help="máximo de requisições de fuzzing (0 = sem limite)")
    parser.add_argument("--fuzz-wordlist", help="arquivo com caminhos adicionais (um por linha)")
    parser.add_argument("--fuzz-method", choices=("GET", "HEAD"), default="GET")
    parser.add_argument("--no-mirror", action="store_true")
    parser.add_argument("--mirror-depth", type=int, default=3)
    parser.add_argument("--mirror-quota", default="200m")
    parser.add_argument("--keep-binary", action="store_true", help="grava também imagens/mídia (padrão: só texto)")
    parser.add_argument("--clean", action="store_true", help="apaga o diretório temporário antes de começar")
    parser.add_argument("--purge", action="store_true", help="apaga o diretório temporário e sai")
    parser.add_argument("--extra-urls", default="", help="URLs extras separadas por vírgula (ex.: achados do fuzz)")
    args = parser.parse_args(argv)

    scope = (args.scope_domain or "").lower().strip()
    for prefix in ("https://", "http://"):
        if scope.startswith(prefix):
            scope = scope[len(prefix):]
    scope = scope.split("/")[0].split(":")[0].rstrip(".")
    if not scope:
        print("[ERRO] --scope-domain inválido", file=sys.stderr)
        return 2

    harvest_dir = Path(args.harvest_dir).expanduser().resolve()
    if args.purge:
        if harvest_dir.exists():
            shutil.rmtree(harvest_dir, ignore_errors=True)
            print(f"[OK] Diretório temporário removido: {harvest_dir}")
        return 0
    if args.clean and harvest_dir.exists():
        shutil.rmtree(harvest_dir, ignore_errors=True)

    if not args.verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    started = time.monotonic()
    urls = read_links(args.file, scope)
    if args.extra_urls:
        for value in args.extra_urls.split(","):
            url = clean_url(value.strip())
            if url and in_scope(url, scope) and url not in urls:
                urls.append(url)
    if not urls:
        print("[!] Nenhum link no escopo informado; ainda assim o fuzzing e o mirror rodam", file=sys.stderr, flush=True)

    wordlist: list[str] = []
    if not args.no_fuzz:
        wordlist = build_fuzz_wordlist(0)
        if args.fuzz_wordlist and Path(args.fuzz_wordlist).is_file():
            extra = [line.strip() for line in Path(args.fuzz_wordlist).read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
            wordlist.extend(path if path.startswith("/") else "/" + path for path in extra)
        wordlist = list(dict.fromkeys(wordlist))

    origins = sorted({origin_of(url) for url in urls})
    if not origins:
        origins = [f"https://{scope}", f"http://{scope}"]

    harvest = Harvest(
        scope=scope, harvest_dir=harvest_dir, threads=max(1, min(args.threads, 50)),
        timeout=args.timeout, max_bytes=int(args.max_mb * 1024 * 1024), delay=args.delay,
        verify=args.verify_tls, mirror=not args.no_mirror, mirror_depth=args.mirror_depth,
        mirror_quota=args.mirror_quota, fuzz_wordlist=wordlist, fuzz_limit=args.fuzz_limit,
        fuzz_method=args.fuzz_method, keep_binary=args.keep_binary,
    )
    harvest._prepare()
    print(f"[*] Bird-Harvest v{VERSION} · escopo {scope} · {len(urls)} link(s) · {len(origins)} origem(ns)", flush=True)

    # ordem importante: fuzz ANTES do download, para que os caminhos descobertos
    # também sejam baixados e entrem no mirror.
    harvest.run_fuzzing(origins)
    discovered = [entry["url"] for entry in harvest.fuzz_hits if entry.get("status", 0) < 400]
    harvest.run_downloads(list(dict.fromkeys(urls + discovered)))
    harvest.run_mirror(origins)

    generated_at = datetime.now().astimezone().isoformat()
    payload = harvest.index(generated_at)
    payload["stats"]["seconds"] = round(time.monotonic() - started, 3)
    payload["stats"]["links_in"] = len(urls)
    payload["stats"]["fuzz_paths"] = len(wordlist)

    # Índice completo (com todas as entradas) fica na pasta temporária.
    full_index = harvest_dir / "harvest.json"
    full_index.parent.mkdir(parents=True, exist_ok=True)
    full_index.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Índice compacto no OUT: só o necessário (arquivos, status resumido e caminho do
    # harvest), para não pesar na sincronização com a nuvem.
    if args.json_output:
        compact = {
            key: payload.get(key)
            for key in ("tool", "version", "scope_domain", "generated_at", "harvest_dir")
        }
        compact["stats"] = payload.get("stats", {})
        compact["files"] = payload.get("files", [])
        compact["mirror_files"] = payload.get("mirror_files", [])
        compact["fuzz_hits"] = len(payload.get("fuzz") or [])
        compact["origins"] = payload.get("origins", [])
        compact["full_index"] = str(full_index)
        compact_path = Path(args.json_output)
        if compact_path.resolve() != full_index.resolve():
            compact_path.parent.mkdir(parents=True, exist_ok=True)
            compact_path.write_text(json.dumps(compact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    json_output = full_index

    if args.list_output:
        files = [str(harvest_dir / item["file"]) for item in payload["files"]]
        if payload.get("mirror_files"):
            files.extend(str(harvest_dir / item["file"]) for item in payload["mirror_files"])
        Path(args.list_output).write_text("\n".join(dict.fromkeys(files)) + "\n", encoding="utf-8")
    if args.urls_output:
        urls_ok = [entry["url"] for entry in payload["entries"] if entry.get("status") and entry["status"] < 400]
        Path(args.urls_output).write_text("\n".join(dict.fromkeys(urls_ok)) + "\n", encoding="utf-8")

    print(
        f"[OK] {payload['stats'].get('files', 0)} arquivo(s) · "
        f"{payload['stats'].get('fuzz_paths', 0)} caminhos testados · "
        f"{len(payload['fuzz'])} achado(s) de fuzz · índice: {json_output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
