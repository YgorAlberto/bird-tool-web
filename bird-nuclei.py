#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-Nuclei: roda o Nuclei sobre as URLs já coletadas e converte para o schema
dos demais achados.

  OUT-WEB-BIRD/<escopo>/<escopo>-nuclei.json

Sem o binário nuclei o passo termina com aviso (nada é quebrado).
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"
SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".pdf", ".zip")


def collect_urls(out_dir: Path, scope: str, limit: int) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    candidates: list[Path] = []
    for pattern in ("*-FULL-URLs", "*-HARVEST-URLS"):
        candidates.extend(out_dir.glob(f"*/{pattern}"))
    for path in candidates:
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                value = line.strip()
                if not value.startswith(("http://", "https://")) or value in seen:
                    continue
                if Path(value.split("?", 1)[0]).suffix.lower() in SKIP_EXT:
                    continue
                host = value.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
                if not (host == scope or host.endswith("." + scope)):
                    continue
                seen.add(value)
                urls.append(value)
        except OSError:
            continue
    for path in out_dir.glob("*/**/*-bird-craftjs.json"):
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        for item in payload.get("endpoints") or []:
            value = item.get("url") or ""
            if value.startswith(("http://", "https://")) and value not in seen:
                seen.add(value)
                urls.append(value)
    return urls[:limit] if limit > 0 else urls


def to_finding(item: dict) -> dict | None:
    info = item.get("info") or {}
    template = str(item.get("template-id") or item.get("templateID") or "")
    if not template:
        return None
    matched = str(item.get("matched-at") or item.get("host") or "")
    return {
        "id": f"NUCLEI-{template}"[:80],
        "merge_key": f"nuclei|{template}|{item.get('host','')}",
        "category": "Nuclei",
        "title": str(info.get("name") or template)[:200],
        "severity": str(info.get("severity") or "info").lower(),
        "confidence": "high",
        "target": str(item.get("host") or matched)[:300],
        "description": str(info.get("description") or "Template Nuclei acionado.")[:1800],
        "evidence": (matched + "\n" + json.dumps(item.get("extracted-results") or [], ensure_ascii=False))[:1500],
        "impact": "",
        "recommendation": str(info.get("remediation") or "Revise o template, confirme o achado e corrija a exposição.")[:1200],
        "urls": [matched] if matched.startswith(("http://", "https://")) else [],
        "occurrences": 1,
        "reproduce": f"nuclei -u {matched} -template-id {template}",
        "cli_transcript": "",
        "source": "nuclei",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Executa o Nuclei sobre as URLs coletadas.")
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--scope-domain", required=True)
    parser.add_argument("--severity", default="critical,high,medium")
    parser.add_argument("--templates", default="")
    parser.add_argument("--max-urls", type=int, default=400)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--json-output", default="")
    args = parser.parse_args(argv)

    scope = args.scope_domain.lower().strip()
    out_dir = Path(args.out_dir).resolve()
    out_file = Path(args.json_output) if args.json_output else out_dir / scope / f"{scope}-nuclei.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {"tool": "Bird-Nuclei", "version": VERSION, "scope_domain": scope,
               "generated_at": datetime.now().astimezone().isoformat(), "findings": []}

    binary = shutil.which("nuclei")
    if not binary:
        out_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("[!] nuclei não instalado — etapa ignorada (instale: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)")
        return 0

    urls = collect_urls(out_dir, scope, args.max_urls)
    if not urls:
        out_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("[!] nenhuma URL no escopo para o Nuclei")
        return 0

    tmp_in = Path(tempfile.mkstemp(prefix="bird-nuclei-urls-", suffix=".txt")[1])
    tmp_in.write_text("\n".join(urls) + "\n", encoding="utf-8")
    tmp_out = Path(tempfile.mkstemp(prefix="bird-nuclei-out-", suffix=".jsonl")[1])
    command = [binary, "-l", str(tmp_in), "-jsonl", "-o", str(tmp_out), "-silent", "-nc",
               "-severity", args.severity, "-timeout", str(int(args.timeout)), "-retries", "1"]
    if args.templates:
        command += ["-t", args.templates]
    print(f"[*] Nuclei: {len(urls)} URL(s), severidade {args.severity}", flush=True)
    try:
        subprocess.run(command, capture_output=True, text=True, timeout=max(120.0, args.timeout * 60))
    except subprocess.TimeoutExpired:
        print("[!] Nuclei excedeu o tempo limite")
    except OSError as exc:
        print(f"[!] falha ao executar o Nuclei: {exc}")

    findings = []
    try:
        for line in tmp_out.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                finding = to_finding(json.loads(line))
            except json.JSONDecodeError:
                continue
            if finding:
                findings.append(finding)
    except OSError:
        pass
    finally:
        tmp_in.unlink(missing_ok=True)
        tmp_out.unlink(missing_ok=True)

    payload["findings"] = findings
    out_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Nuclei: {len(findings)} achado(s) → {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
