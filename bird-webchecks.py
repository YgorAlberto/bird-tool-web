#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-WebChecks: checagens determinísticas guiadas pelo inventário de endpoints.

  * CORS: envia Origin de terceiro e verifica reflecção (com/sem credenciais);
  * open redirect: troca o valor de redirect_uri/next/url/... por um domínio canário
    e verifica se o Location aponta para ele;
  * OAuth/OIDC: identifica endpoints de autorização/token/documento de descoberta.

  OUT-WEB-BIRD/<escopo>/<escopo>-webchecks.json
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

try:
    import requests
    import urllib3
except ImportError:
    print("[ERRO] Instale a dependência: pip install requests", file=sys.stderr)
    raise SystemExit(1)

VERSION = "1.0.0"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
CORS_ORIGIN = "https://bird-cors.invalid"
REDIRECT_CANARY = "https://bird-redirect.invalid/"
REDIRECT_PARAMS = {"redirect", "redirect_uri", "redirect_url", "url", "uri", "next", "return",
                   "returnurl", "return_url", "continue", "dest", "destination", "target", "go", "out", "callback"}
OAUTH_MARKERS = ("/authorize", "/oauth", "/oauth2", "/token", "/openid-configuration", "/.well-known/openid-configuration")


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def in_scope(url: str, scope: str) -> bool:
    host = host_of(url)
    return bool(host) and (host == scope or host.endswith("." + scope))


def collect_endpoints(out_dir: Path, scope: str) -> list[dict]:
    endpoints: dict[str, dict] = {}
    for path in sorted(out_dir.glob("*/**/*-bird-craftjs.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        for item in payload.get("endpoints") or []:
            url = str(item.get("url") or "")
            if not url.startswith(("http://", "https://")) or not in_scope(url, scope):
                continue
            endpoints.setdefault(url, {"url": url, "method": str(item.get("method") or "GET"),
                                       "kind": str(item.get("kind") or ""),
                                       "sources": item.get("sources") or []})
    return list(endpoints.values())


def finding(category: str, title: str, severity: str, target: str, description: str,
            evidence: str, recommendation: str, url: str, confidence: str = "medium") -> dict:
    return {
        "id": "WEB-" + "".join(ch if ch.isalnum() else "-" for ch in title.upper())[:60],
        "merge_key": f"webcheck|{title}|{url}",
        "category": category,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "target": target,
        "description": description,
        "evidence": evidence[:1500],
        "impact": "",
        "recommendation": recommendation,
        "urls": [url],
        "occurrences": 1,
        "reproduce": f"curl -s -i -H 'Origin: {CORS_ORIGIN}' '{url}'",
        "cli_transcript": "",
        "source": "webchecks",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CORS, open redirect e OAuth a partir do inventário.")
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--scope-domain", required=True)
    parser.add_argument("--timeout", type=float, default=8)
    parser.add_argument("--max-endpoints", type=int, default=250)
    parser.add_argument("--json-output", default="")
    args = parser.parse_args(argv)

    scope = args.scope_domain.lower().strip()
    out_dir = Path(args.out_dir).resolve()
    out_file = Path(args.json_output) if args.json_output else out_dir / scope / f"{scope}-webchecks.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    endpoints = collect_endpoints(out_dir, scope)[: args.max_endpoints]
    session = requests.Session()
    session.verify = False
    findings: list[dict] = []
    print(f"[*] WebChecks: {len(endpoints)} endpoint(s)", flush=True)

    for item in endpoints:
        url = item["url"]
        path = urlparse(url).path.lower()
        try:
            response = session.get(url, timeout=args.timeout, allow_redirects=False,
                                   headers={"User-Agent": USER_AGENT, "Origin": CORS_ORIGIN})
        except requests.RequestException:
            continue
        headers = {k.lower(): v for k, v in response.headers.items()}
        allow_origin = headers.get("access-control-allow-origin", "")
        allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
        if allow_origin in {CORS_ORIGIN, "*"} and response.status_code < 500:
            severity = "high" if allow_credentials and allow_origin == CORS_ORIGIN else "medium"
            findings.append(finding(
                "CORS", "CORS permissivo reflete origem de terceiro", severity, url,
                "A resposta reflete a origem enviada no cabeçalho Origin"
                + (" e permite credenciais" if allow_credentials else "") + ".",
                f"Origin: {CORS_ORIGIN}\nAccess-Control-Allow-Origin: {allow_origin}\n"
                f"Access-Control-Allow-Credentials: {allow_credentials}",
                "Restrinja Access-Control-Allow-Origin a origens conhecidas e não combine '*' com credenciais.", url,
                confidence="high",
            ))
        if any(marker in path for marker in OAUTH_MARKERS):
            findings.append(finding(
                "OAuth/OIDC", "Endpoint OAuth/OIDC exposto", "info", url,
                "Caminho com marcador de autorização/token/OIDC encontrado no inventário.",
                f"GET {url} -> HTTP {response.status_code}",
                "Confirme se o endpoint exige autenticação e valide state, PKCE e redirect_uri.", url,
                confidence="low",
            ))
        query = parse_qsl(urlparse(url).query, keep_blank_values=True)
        if any(key.lower() in REDIRECT_PARAMS for key, _ in query):
            replaced = [(key, REDIRECT_CANARY if key.lower() in REDIRECT_PARAMS else value) for key, value in query]
            probe = urlunparse((urlparse(url)._replace(query=urlencode(replaced))))
            try:
                redirect_response = session.get(probe, timeout=args.timeout, allow_redirects=False,
                                                headers={"User-Agent": USER_AGENT})
            except requests.RequestException:
                continue
            location = redirect_response.headers.get("Location", "")
            if REDIRECT_CANARY.rstrip("/") in location:
                findings.append(finding(
                    "Open Redirect", "Redirecionamento aberto por parâmetro de URL", "medium", url,
                    "O parâmetro de redirecionamento aceitou um domínio externo de canário.",
                    f"GET {probe} -> {redirect_response.status_code}\nLocation: {location}",
                    "Valide destinos por allowlist e evite refletir URLs externas no Location.", probe,
                    confidence="medium",
                ))

    payload = {"tool": "Bird-WebChecks", "version": VERSION, "scope_domain": scope,
               "generated_at": datetime.now().astimezone().isoformat(), "findings": findings}
    out_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] WebChecks: {len(findings)} achado(s) → {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
