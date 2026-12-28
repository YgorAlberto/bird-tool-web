#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-Enrich: enriquece as URLs do relatório com status HTTP, tamanho, favicon e screenshot.

Lê os JSON do Bird-CraftJS (endpoints + links) e da análise IA (api_endpoints),
consulta cada URL e grava:

  dashboard/assets/enrich.js   window.WBRID_ENRICH = {"<url>": {...}}
  OUT-WEB-BIRD/<escopo>/<escopo>-enrich.json
  dashboard/assets/favicons/*  favicons dos hosts
  dashboard/assets/shots/*     screenshots (quando o Playwright está disponível)

Nenhuma URL fora do escopo é consultada. Falhas são registradas e não interrompem.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urlunparse

try:
    import requests
    import urllib3
except ImportError:
    print("[ERRO] Instale a dependência: pip install requests", file=sys.stderr)
    raise SystemExit(1)

VERSION = "1.0.0"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".pdf", ".zip"}
SHOT_MAX_BYTES = 200_000


def in_scope(url: str, scope: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return bool(host) and (host == scope or host.endswith("." + scope))


def collect_urls(out_dir: Path, scope: str) -> list[str]:
    """URLs completas dos relatórios (craftjs endpoints/links + IA api_endpoints)."""
    urls: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        value = (value or "").strip()
        if not value.startswith(("http://", "https://")) or "://" not in value:
            return
        try:
            parsed = urlparse(value)
        except ValueError:
            return
        if not parsed.netloc or not in_scope(value, scope):
            return
        clean = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", parsed.query, ""))
        if clean in seen:
            return
        if Path(parsed.path).suffix.lower() in MEDIA_EXT:
            return
        seen.add(clean)
        urls.append(clean)

    for target_dir in sorted(out_dir.iterdir() if out_dir.is_dir() else []):
        if not target_dir.is_dir():
            continue
        for path in target_dir.glob("*-bird-craftjs.json"):
            try:
                payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            for item in payload.get("endpoints") or []:
                add(item.get("url") or "")
            for item in payload.get("links") or []:
                add(item.get("value") or "")
        for path in target_dir.glob("*-bird-ai-findings.json"):
            try:
                payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            for item in payload.get("api_endpoints") or []:
                add(item.get("url") or "")
    return urls


def probe(session: requests.Session, url: str, timeout: float, max_bytes: int = 262_144) -> dict:
    started = time.monotonic()
    try:
        response = session.get(url, timeout=(min(5.0, timeout), timeout), stream=True,
                               headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        size = int(response.headers.get("Content-Length") or 0)
        if size <= 0:
            chunks = 0
            for chunk in response.iter_content(65536):
                if not chunk:
                    continue
                chunks += len(chunk)
                if chunks >= max_bytes:
                    break
            size = chunks if chunks < max_bytes else size or chunks
        result = {
            "status": response.status_code,
            "size": size,
            "type": (response.headers.get("Content-Type") or "").split(";")[0].strip().lower(),
            "seconds": round(time.monotonic() - started, 2),
        }
        response.close()
        return result
    except requests.RequestException as exc:
        return {"status": 0, "size": 0, "error": type(exc).__name__, "seconds": round(time.monotonic() - started, 2)}


def favicon_path(assets: Path, host: str) -> str:
    return f"assets/favicons/{hashlib.sha1(host.encode()).hexdigest()[:12]}.ico"


def fetch_favicon(session: requests.Session, host: str, assets: Path, timeout: float) -> str:
    for scheme in ("https", "http"):
        try:
            response = session.get(f"{scheme}://{host}/favicon.ico", timeout=timeout, verify=False,
                                   headers={"User-Agent": USER_AGENT})
            content = response.content
            if response.status_code == 200 and content and 40 < len(content) < 200_000:
                ext = Path(urlparse(response.url).path).suffix.lower() or ".ico"
                if ext not in {".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"}:
                    ext = ".ico"
                relative = favicon_path(assets, host)
                target = assets.parent / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                return relative
        except requests.RequestException:
            continue
    return ""


def screenshot(url: str, shots_dir: Path, timeout: float) -> str:
    """Tenta capturar a página com Playwright (Chromium headless)."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:
        return ""
    name = hashlib.sha1(url.encode()).hexdigest()[:16] + ".png"
    target = shots_dir / name
    try:
        shots_dir.mkdir(parents=True, exist_ok=True)
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--ignore-certificate-errors"])
            page = browser.new_page(viewport={"width": 1280, "height": 720}, ignore_https_errors=True)
            page.set_default_timeout(max(5, int(timeout)) * 1000)
            page.goto(url, wait_until="domcontentloaded", timeout=max(5, int(timeout)) * 1000)
            page.screenshot(path=str(target), full_page=False)
            browser.close()
        return f"assets/shots/{name}"
    except Exception:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Status HTTP, tamanho, favicon e screenshot das URLs do relatório.")
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--dashboard-dir", default="dashboard")
    parser.add_argument("--scope-domain", required=True)
    parser.add_argument("--timeout", type=float, default=8)
    parser.add_argument("--threads", type=int, default=12)
    parser.add_argument("--max-urls", type=int, default=400)
    parser.add_argument("--shots", type=int, default=15, help="máximo de screenshots (0 = sem screenshots)")
    parser.add_argument("--json-output", default="")
    args = parser.parse_args(argv)

    scope = args.scope_domain.lower().strip()
    out_dir = Path(args.out_dir).resolve()
    dashboard = Path(args.dashboard_dir).resolve()
    assets = dashboard / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    urls = collect_urls(out_dir, scope)
    if args.max_urls > 0:
        urls = urls[: args.max_urls]
    print(f"[*] Bird-Enrich: {len(urls)} URL(s) no escopo", flush=True)

    session = requests.Session()
    session.verify = False
    results: dict[str, dict] = {}
    favicons: dict[str, str] = {}

    def worker(url: str):
        return url, probe(session, url, args.timeout)

    with ThreadPoolExecutor(max_workers=max(1, min(args.threads, 30))) as executor:
        for future in as_completed([executor.submit(worker, url) for url in urls]):
            try:
                url, data = future.result()
            except Exception:
                continue
            results[url] = data

    hosts = sorted({(urlparse(url).hostname or "").lower() for url in urls if urlparse(url).hostname})
    for host in hosts[:120]:
        icon = fetch_favicon(session, host, assets, args.timeout)
        if icon:
            favicons[host] = icon

    shots = 0
    if args.shots > 0:
        # prioriza endpoints 2xx que são HTML
        ordered = sorted(
            urls, key=lambda u: (results.get(u, {}).get("status", 0) >= 400,
                                 not str(results.get(u, {}).get("type", "")).startswith("text/html"))
        )
        for url in ordered[: args.shots]:
            if results.get(url, {}).get("status", 0) == 0:
                continue
            shot = screenshot(url, assets / "shots", args.timeout)
            if shot:
                results[url]["shot"] = shot
                shots += 1

    for url, data in results.items():
        host = (urlparse(url).hostname or "").lower()
        if favicons.get(host):
            data["favicon"] = favicons[host]

    payload = {
        "tool": "Bird-Enrich",
        "version": VERSION,
        "scope_domain": scope,
        "generated_at": datetime.now().astimezone().isoformat(),
        "stats": {
            "urls": len(results),
            "ok": sum(1 for d in results.values() if 0 < d.get("status", 0) < 400),
            "errors": sum(1 for d in results.values() if d.get("status", 0) >= 400 or not d.get("status")),
            "favicons": len(favicons),
            "shots": shots,
            "playwright": shots > 0,
        },
        "entries": results,
    }
    out_path = Path(args.json_output) if args.json_output else out_dir / scope / f"{scope}-enrich.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    (assets / "enrich.js").write_text(
        "window.WBRID_ENRICH=" + json.dumps(results, ensure_ascii=False).replace("</", "<\\/") + ";\n",
        encoding="utf-8",
    )
    print(
        f"[OK] {payload['stats']['ok']} ok · {payload['stats']['errors']} erro(s) · "
        f"{len(favicons)} favicon(s) · {shots} screenshot(s) · {out_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
