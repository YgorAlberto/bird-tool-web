#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-Subdomains: descoberta complementar de subdomínios.

Junta o que as ferramentas já coletaram com:
  * Certificate Transparency (crt.name, com fallback para crt.sh);
  * dnsdumpster (fluxo CSRF padrão, com fallback para HostSearch);
  * brute-force de uma lista focada (<=1000 rótulos: staging, hml, dev, prd, prod, ...).

Tudo é filtrado para o domínio autorizado, deduplicado e gravado em target-full.txt
(usado pelo domain-validator e pela segunda rodada do fluxo) e em
OUT-WEB-BIRD/<escopo>/<escopo>-SUBDOMAINS.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

try:
    import requests
    import urllib3
except ImportError:
    print("[ERRO] Instale a dependência: pip install requests", file=sys.stderr)
    raise SystemExit(1)

VERSION = "1.0.0"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

# Rótulos de ambiente mais usados (o usuário pediu explicitamente staging/hml/dev/prd/prod)
ENV_LABELS = (
    "staging", "stage", "stg", "hml", "hmg", "homolog", "homologacao", "homologação",
    "dev", "desenvolvimento", "development", "prd", "prod", "production", "producao",
    "pro", "qa", "test", "tests", "teste", "testing", "uat", "preprod", "pre-prod",
    "pre", "sandbox", "sbox", "demo", "beta", "alpha", "canary", "internal", "int",
    "local", "lab", "poc", "tmp", "temp", "old", "legacy", "backup", "dr", "disaster",
)

# Rótulos de serviço/infra comuns
SERVICE_LABELS = (
    "api", "api1", "api2", "apiv1", "apiv2", "api-internal", "api-int", "api-dev", "api-stg",
    "api-prod", "gateway", "gw", "proxy", "cdn", "static", "assets", "media", "img", "images",
    "files", "file", "upload", "uploads", "download", "downloads", "docs", "doc", "documentation",
    "help", "support", "suporte", "status", "monitor", "monitoring", "metrics", "grafana",
    "kibana", "prometheus", "alertmanager", "nagios", "zabbix", "logs", "log", "elk", "splunk",
    "admin", "admin2", "administrator", "adm", "backoffice", "painel", "panel", "manage",
    "manager", "console", "portal", "dashboard", "dash", "internal", "intranet", "corp",
    "webmail", "mail", "mail2", "smtp", "imap", "pop", "calendar", "exchange", "owa",
    "vpn", "remote", "rdp", "ssh", "jump", "bastion", "jumpbox", "proxy2", "squid",
    "www", "www2", "web", "web1", "web2", "app", "app2", "aplicativo", "site", "m", "mobile",
    "wap", "pwa", "h5", "spa", "front", "frontend", "back", "backend", "bff", "micro",
    "auth", "sso", "login", "oauth", "oidc", "id", "identity", "idp", "cas", "ldap", "ad",
    "keycloak", "auth0", "okta", "accounts", "account", "conta", "contas", "user", "users",
    "cliente", "clientes", "customer", "customers", "parceiro", "parceiros", "partner",
    "partners", "b2b", "b2c", "crm", "erp", "sap", "salesforce", "hubspot", "vendas",
    "financeiro", "financial", "billing", "pagamentos", "payment", "pay", "checkout", "loja",
    "shop", "store", "ecommerce", "commerce", "carrinho", "cart", "catalog", "catalogo",
    "estoque", "inventory", "wms", "tms", "logistica", "frota", "fleet", "rh", "hr",
    "folha", "ponto", "ponto2", "intranet2", "wiki", "confluence", "jira", "git", "gitlab",
    "github", "bitbucket", "svn", "repo", "registry", "docker", "harbor", "k8s", "kube",
    "kubernetes", "rancher", "openshift", "vmware", "vcenter", "esxi", "hyperv", "ovirt",
    "db", "db1", "db2", "database", "mysql", "postgres", "postgresql", "mongo", "mongodb",
    "redis", "memcached", "elastic", "elasticsearch", "clickhouse", "oracle", "sqlserver",
    "mssql", "mariadb", "backup2", "bak", "dump", "s3", "minio", "storage", "nas", "nfs",
    "ftp", "sftp", "ftps", "gitlab-ci", "ci", "cd", "jenkins", "build", "jenkins2",
    "argo", "drone", "circle", "codebuild", "deploy", "release", "artifact", "maven", "nexus",
    "npm", "pypi", "pkg", "packages", "mirror", "repositorio", "repositorio2",
    "queue", "rabbit", "rabbitmq", "kafka", "zookeeper", "activemq", "mq", "amqp",
    "ws", "wss", "socket", "sockets", "push", "notify", "notificacao", "notifications",
    "sms", "email", "mailer", "newsletter", "campaign", "marketing", "site2", "blog",
    "cms", "content", "conteudo", "wordpress", "wp", "drupal", "joomla", "magento", "loja2",
    "search", "busca", "elastic2", "solr", "algolia", "recommendation", "recomendacao",
    "analytics", "bi", "dw", "data", "dados", "lake", "databricks", "snowflake", "airflow",
    "etl", "spark", "hadoop", "hive", "ml", "ai", "ia", "model", "inference", "training",
    "ocr", "vision", "nlp", "chat", "bot", "bots", "voice", "voz", "audio",
    "video", "stream", "streaming", "live", "tv", "radio", "podcast", "cdn2", "edge",
    "geo", "maps", "mapas", "geo2", "gps", "tracking", "track", "rastreio", "rastreamento",
    "iot", "device", "devices", "dispositivo", "telemetria", "telemetry", "edge2",
    "partner-api", "api-partner", "api-b2b", "api-pub", "public-api", "api-gateway",
    "sandbox-api", "staging-api", "homolog-api", "hml-api", "dev-api", "prod-api",
    "ws-api", "rest", "soap", "rpc", "grpc", "graphql", "gql", "bff2",
    "mobile-api", "app-api", "backend-api", "frontend-api", "web-api",
    "dev1", "dev2", "dev3", "hml1", "hml2", "hml3", "stg1", "stg2", "stg3",
    "prd1", "prd2", "prod1", "prod2", "test1", "test2", "test3", "qa1", "qa2",
    "homolog1", "homolog2", "staging1", "staging2", "preprod1", "preprod2",
    "app-dev", "app-stg", "app-hml", "app-prod", "web-dev", "web-stg", "web-prod",
    "api-v1", "api-v2", "api-v3", "api-old", "api-new", "api-legacy",
)

# Rótulos de aplicação/nomes comuns
APP_LABELS = (
    "painel", "portal", "app", "apps", "sistema", "system", "sistemas", "servico", "servicos",
    "service", "services", "plataforma", "platform", "produto", "product", "produtos",
    "solucao", "solution", "core", "main", "home", "site", "web", "www", "links", "link",
    "url", "redirect", "go", "short", "encurtador", "billing2", "invoice", "nf", "nfe",
    "fiscal", "nota", "pedido", "pedidos", "order", "orders", "cliente2", "atendimento",
    "helpdesk", "ticket", "tickets", "sac", "suporte2", "chat2", "whatsapp", "telegram",
    "voz", "call", "callcenter", "pabx", "voip", "sip", "meet", "conferencia", "zoom",
    "teams", "video2", "stream2", "classes", "curso", "cursos", "ead", "aluno", "alunos",
    "professor", "professores", "escola", "educacao", "academico", "colegio", "universidade",
    "saude", "health", "clinica", "hospital", "medico", "paciente", "pacientes", "agenda",
    "consulta", "exame", "prontuario", "farmacia", "laboratorio", "oficina", "oficina2",
    "oficinas", "mecanica", "veiculo", "veiculos", "carro", "frota2", "reserva", "reservas",
    "booking", "hotel", "viagem", "viagens", "voo", "voos", "turismo", "imovel", "imoveis",
    "imobiliaria", "corretor", "leilao", "leiloes", "assinatura", "assinaturas", "contrato",
    "contratos", "documento", "documentos", "doc2", "assinador", "certificado", "certidao",
    "protocolo", "processo", "processos", "juridico", "advocacia", "tribunal", "cartorio",
    "governo", "gov", "prefeitura", "estado", "municipio", "transparencia", "licitacao",
    "licitacoes", "fornecedor", "fornecedores", "compras", "suprimentos", "almoxarifado",
    "patrimonio", "ativo", "ativos", "manutencao", "chamado", "chamados", "os", "ordem",
    "producao", "fabrica", "industrial", "mes", "erp2", "wms2", "ponto3", "ponto4",
    "ponto5", "ponto6", "ponto7", "ponto8", "ponto9", "ponto10",
)

# Prefixos comuns de ambiente combinados com rótulos de serviço (ex.: api-dev, dev-api)
ENV_PREFIXES = ("dev", "hml", "stg", "staging", "qa", "uat", "test", "prd", "prod", "homolog", "preprod", "sandbox", "beta", "demo", "old", "legacy")
ENV_SUFFIXES = ("dev", "hml", "stg", "staging", "qa", "uat", "test", "prd", "prod", "homolog", "preprod", "sandbox", "internal", "int")
CORE_SERVICES = ("api", "app", "web", "www", "admin", "portal", "painel", "auth", "sso", "static", "assets", "cdn", "files", "img", "mail", "vpn", "db", "ws", "gateway")


def build_labels(limit: int = 1000) -> list[str]:
    """Lista focada de rótulos (<=1000): ambientes, serviços, apps e combinações."""
    labels: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        value = re.sub(r"[^a-z0-9-]", "", str(value).lower()).strip("-")
        if value and value not in seen:
            seen.add(value)
            labels.append(value)

    for value in ENV_LABELS + SERVICE_LABELS + APP_LABELS:
        add(value)
    for service in CORE_SERVICES:
        for env in ENV_SUFFIXES:
            add(f"{service}-{env}")
            add(f"{env}-{service}")
    for prefix in ENV_PREFIXES:
        for value in ("app", "api", "web", "admin", "portal", "painel", "db", "auth", "files", "cdn", "static", "assets", "mail", "vpn"):
            add(f"{prefix}-{value}")
            add(f"{value}-{prefix}")
    for index in range(1, 21):
        for base in ("dev", "hml", "stg", "api", "app", "web", "test", "prod", "prd", "qa"):
            add(f"{base}{index}")
    return labels[:limit] if limit > 0 else labels


# ---------------------------------------------------------------------------
# Fontes externas
# ---------------------------------------------------------------------------
def normalize_host(value: str) -> str:
    value = (value or "").strip().lower()
    value = re.sub(r"^[a-z]+://", "", value)
    value = value.split("/")[0].split(":")[0].strip(".")
    if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?", value):
        return ""
    if "." not in value:
        return ""
    return value


def in_scope(host: str, scope: str) -> bool:
    return host == scope or host.endswith("." + scope)


def accepted_svg_names(text: str) -> set[str]:
    return set(re.findall(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", text or ""))


def from_crt_name(scope: str, timeout: float, session: requests.Session) -> set[str]:
    hosts: set[str] = set()
    try:
        response = session.get(
            "https://crt.name/v1/search", params={"apex": scope},
            timeout=timeout, headers={"User-Agent": USER_AGENT}, verify=False,
        )
        if response.status_code == 200:
            for line in response.text.splitlines():
                host = normalize_host(line)
                if host and in_scope(host, scope):
                    hosts.add(host)
    except Exception:
        pass
    return hosts


def from_crt_sh(scope: str, timeout: float, session: requests.Session) -> set[str]:
    """Fallback: crt.sh JSON (certificados emitidos para *.scope)."""
    hosts: set[str] = set()
    try:
        response = session.get(
            "https://crt.sh/", params={"q": f"%.{scope}", "output": "json"},
            timeout=timeout, headers={"User-Agent": USER_AGENT}, verify=False,
        )
        if response.status_code != 200 or not response.text.strip():
            return hosts
        data = response.json()
        for row in data if isinstance(data, list) else []:
            for name in str(row.get("name_value") or "").splitlines():
                host = normalize_host(name.lstrip("*."))
                if host and in_scope(host, scope):
                    hosts.add(host)
    except Exception:
        pass
    return hosts


def from_dnsdumpster(scope: str, timeout: float, session: requests.Session) -> set[str]:
    """Fluxo padrão do dnsdumpster (CSRF) com extração da tabela de subdomínios."""
    hosts: set[str] = set()
    try:
        entry = session.get("https://dnsdumpster.com/", timeout=timeout, headers={"User-Agent": USER_AGENT}, verify=False)
        if entry.status_code != 200:
            return hosts
        token = None
        match = re.search(r'name=["\']csrfmiddlewaretoken["\']\s+value=["\']([^"\']+)', entry.text)
        if match:
            token = match.group(1)
        token = token or entry.cookies.get("csrftoken")
        if not token:
            return hosts
        response = session.post(
            "https://dnsdumpster.com/",
            data={"csrfmiddlewaretoken": token, "targetip": scope, "useragree": "on"},
            headers={
                "User-Agent": USER_AGENT,
                "Referer": "https://dnsdumpster.com/",
                "Origin": "https://dnsdumpster.com",
            },
            timeout=timeout, verify=False,
        )
        if response.status_code != 200:
            return hosts
        for raw in re.findall(r'class=["\']subdomain["\'][^>]*>([^<]+)<', response.text):
            host = normalize_host(raw)
            if host and in_scope(host, scope):
                hosts.add(host)
        for raw in re.findall(r'<td[^>]*>([a-z0-9][a-z0-9.-]{3,})</td>', response.text.lower()):
            host = normalize_host(raw)
            if host and in_scope(host, scope):
                hosts.add(host)
    except Exception:
        pass
    return hosts


def from_hostsearch(scope: str, timeout: float, session: requests.Session) -> set[str]:
    """Fallback do dnsdumpster: API pública HostSearch."""
    hosts: set[str] = set()
    try:
        response = session.get(
            "https://api.hackertarget.com/hostsearch/", params={"q": scope},
            timeout=timeout, headers={"User-Agent": USER_AGENT}, verify=False,
        )
        if response.status_code == 200 and "error" not in response.text.lower()[:80]:
            for line in response.text.splitlines():
                host = normalize_host(line.split(",")[0])
                if host and in_scope(host, scope):
                    hosts.add(host)
    except Exception:
        pass
    return hosts


# ---------------------------------------------------------------------------
# Resolução DNS + brute-force
# ---------------------------------------------------------------------------
def resolves(host: str) -> set[str]:
    addresses: set[str] = set()
    try:
        for info in socket.getaddrinfo(host, None):
            address = info[4][0]
            if address:
                addresses.add(address)
    except (socket.gaierror, UnicodeError, OSError):
        pass
    return addresses


def wildcard_ips(scope: str, timeout: float, workers: int) -> set[str]:
    """Se *.scope resolve, guarda os IPs para não confundir wildcard com subdomínio real."""
    probes = [f"bird-nx-{random.randint(100000, 999999)}.{scope}" for _ in range(2)]
    found: set[str] = set()
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(resolves, probe) for probe in probes]
        for future in as_completed(futures, timeout=timeout):
            try:
                found.update(future.result())
            except Exception:
                pass
    return found


def brute_force(scope: str, labels: list[str], extra_hosts: list[str], timeout: float,
                threads: int, limit: int, wildcard: set[str]) -> dict[str, set[str]]:
    """Resolve <label>.<scope> (e <label>.<sub> para os subdomínios informados)."""
    apex_candidates = [f"{label}.{scope}" for label in labels]
    sub_candidates: list[str] = []
    # prefixa também os subdomínios já encontrados (hml.api, dev.app, ...)
    for host in extra_hosts[:40]:
        if host == scope:
            continue
        for label in env_labels_small():
            sub_candidates.append(f"{label}.{host}")
    # orçamento 3:1 (apex:prefixo em subdomínio) para o brute não ficar só no apex
    budget = limit if limit > 0 else len(apex_candidates) + len(sub_candidates)
    candidates: list[str] = []
    index_apex = index_sub = 0
    while len(candidates) < budget and (index_apex < len(apex_candidates) or index_sub < len(sub_candidates)):
        for _ in range(3):
            if index_apex < len(apex_candidates) and len(candidates) < budget:
                candidates.append(apex_candidates[index_apex])
                index_apex += 1
        if index_sub < len(sub_candidates) and len(candidates) < budget:
            candidates.append(sub_candidates[index_sub])
            index_sub += 1
    candidates = list(dict.fromkeys(candidates))

    found: dict[str, set[str]] = {}
    started = time.monotonic()

    def probe(host: str):
        try:
            return host, resolves(host)
        except Exception:
            return host, set()

    with ThreadPoolExecutor(max_workers=max(1, min(threads, 100))) as executor:
        futures = [executor.submit(probe, host) for host in candidates]
        try:
            iterator = as_completed(futures, timeout=max(20.0, timeout * 25))
        except Exception:
            iterator = as_completed(futures)
        for future in iterator:
            try:
                host, addresses = future.result()
            except Exception:
                continue
            if not addresses or not in_scope(host, scope):
                continue
            if wildcard and addresses.issubset(wildcard):
                continue
            found[host] = addresses
            if len(found) and time.monotonic() - started > timeout * 30:
                break
    return found


def env_labels_small() -> tuple[str, ...]:
    return ("staging", "stg", "hml", "homolog", "homologacao", "dev", "prd", "prod", "qa",
            "test", "uat", "preprod", "api", "app", "web", "admin", "portal", "painel",
            "internal", "int")


# ---------------------------------------------------------------------------
# Coleta das saídas das ferramentas já executadas
# ---------------------------------------------------------------------------
def from_out_dir(out_dir: Path, scope: str) -> set[str]:
    hosts: set[str] = set()
    pattern = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")
    for target_dir in sorted(out_dir.iterdir() if out_dir.is_dir() else []):
        if not target_dir.is_dir() or not in_scope(target_dir.name.lower(), scope):
            continue
        hosts.add(target_dir.name.lower())
        for path in sorted(target_dir.rglob("*")):
            if not path.is_file() or path.name.endswith((".json", ".html", ".js", ".css", ".map")):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for match in pattern.finditer(text.lower()):
                host = normalize_host(match.group(0))
                if host and in_scope(host, scope):
                    hosts.add(host)
    return hosts


def collect_sources(args) -> tuple[dict[str, set[str]], list[str]]:
    scope = args.scope
    session = requests.Session()
    sources: dict[str, set[str]] = {}

    print("[*] Lendo saídas das ferramentas já executadas...", flush=True)
    sources["ferramentas"] = from_out_dir(Path(args.out_dir).resolve(), scope)

    existing: set[str] = set()
    full_list = Path(args.full_list)
    if full_list.is_file():
        for line in full_list.read_text(encoding="utf-8", errors="replace").splitlines():
            host = normalize_host(line)
            if host and in_scope(host, scope):
                existing.add(host)
    sources["lista_atual"] = existing
    print(f"    {len(sources['ferramentas'])} host(s) nas saídas; {len(existing)} na lista atual", flush=True)

    if not args.no_crt:
        print("[*] crt.name (Certificate Transparency)...", flush=True)
        found = from_crt_name(scope, args.timeout, session)
        if not found:
            print("[!] crt.name sem resposta; tentando crt.sh", file=sys.stderr, flush=True)
            found = from_crt_sh(scope, args.timeout, session)
        sources["crt"] = found
        print(f"    {len(found)} host(s)", flush=True)

    if not args.no_dnsdumpster:
        print("[*] dnsdumpster...", flush=True)
        found = from_dnsdumpster(scope, args.timeout, session)
        if not found:
            print("[!] dnsdumpster sem resposta; tentando HostSearch", file=sys.stderr, flush=True)
            found = from_hostsearch(scope, args.timeout, session)
        sources["dnsdumpster"] = found
        print(f"    {len(found)} host(s)", flush=True)

    if not args.no_brute:
        labels = build_labels(args.brute_labels)
        known = set().union(*sources.values())
        print(f"[*] Brute-force: {len(labels)} rótulo(s) × escopo (+ prefixos em {min(40, len(known))} subdomínio(s))", flush=True)
        wildcard = wildcard_ips(scope, args.timeout, args.threads)
        if wildcard:
            print(f"[!] wildcard DNS detectado ({len(wildcard)} IP(s)); correspondências serão ignoradas", flush=True)
        brute = brute_force(scope, labels, sorted(known), args.timeout, args.threads, args.brute_limit, wildcard)
        sources["brute"] = set(brute)
        print(f"    {len(brute)} host(s) resolvido(s)", flush=True)

    return sources, sorted(labels if not args.no_brute else [])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Descoberta complementar de subdomínios (CT, dnsdumpster e brute-force).")
    parser.add_argument("--scope-domain", required=True)
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--full-list", default="target-full.txt")
    parser.add_argument("--json-output", default="")
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--threads", type=int, default=40)
    parser.add_argument("--brute-limit", type=int, default=1000, help="máximo de consultas DNS do brute-force (0 = sem limite)")
    parser.add_argument("--brute-labels", type=int, default=1000, help="máximo de rótulos na lista")
    parser.add_argument("--no-crt", action="store_true")
    parser.add_argument("--no-dnsdumpster", action="store_true")
    parser.add_argument("--no-brute", action="store_true")
    args = parser.parse_args(argv)

    scope = (args.scope_domain or "").strip().lower()
    scope = re.sub(r"^[a-z]+://", "", scope).split("/")[0].split(":")[0].strip(".")
    if not scope:
        print("[ERRO] --scope-domain inválido", file=sys.stderr)
        return 2
    args.scope = scope
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    started = time.monotonic()
    sources, labels = collect_sources(args)
    merged: set[str] = set()
    for values in sources.values():
        merged.update(values)
    merged.add(scope)
    merged = {host for host in merged if in_scope(host, scope)}
    print(f"[OK] {len(merged)} subdomínio(s) único(s) no escopo", flush=True)

    # grava a lista completa (merge com o que já existia)
    full_list = Path(args.full_list)
    full_list.parent.mkdir(parents=True, exist_ok=True)
    existing = set()
    if full_list.is_file():
        for line in full_list.read_text(encoding="utf-8", errors="replace").splitlines():
            host = normalize_host(line)
            if host and in_scope(host, scope):
                existing.add(host)
    all_hosts = sorted(existing | merged)
    full_list.write_text("\n".join(all_hosts) + "\n", encoding="utf-8")

    # lista por escopo dentro de OUT
    out_dir = Path(args.out_dir).resolve()
    scope_dir = out_dir / scope
    scope_dir.mkdir(parents=True, exist_ok=True)
    scope_list = scope_dir / f"{scope}-SUBDOMAINS"
    scope_list.write_text("\n".join(sorted(merged)) + "\n", encoding="utf-8")

    payload = {
        "tool": "Bird-Subdomains",
        "version": VERSION,
        "scope_domain": scope,
        "generated_at": datetime.now().astimezone().isoformat(),
        "total": len(merged),
        "by_source": {name: sorted(values) for name, values in sources.items()},
        "scope_list": str(scope_list),
        "full_list": str(full_list),
        "seconds": round(time.monotonic() - started, 3),
    }
    json_output = Path(args.json_output) if args.json_output else scope_dir / f"{scope}-subdomains.json"
    json_output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(
        "[OK] fontes: " + " · ".join(f"{name}={len(values)}" for name, values in sources.items())
        + f" · total {len(all_hosts)} em {full_list.name}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
