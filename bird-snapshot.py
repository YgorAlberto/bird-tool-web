#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-Snapshot: guarda um retrato da execução e calcula o diff com a anterior.

Lê os artefatos do escopo (subdomínios, endpoints do Bird-Craft, achados do Final
Findings, da IA, do Nuclei e do WebChecks) e grava:

  OUT-WEB-BIRD/<escopo>/snapshots/<timestamp>.json   retrato completo
  OUT-WEB-BIRD/<escopo>/<escopo>-history.json        histórico + último diff

O diff é o que o dashboard mostra na página Histórico: o que apareceu, o que sumiu
e o que mudou de severidade entre execuções.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"
MAX_KEEP = 30


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def collect_scope_files(scope_dir: Path) -> list[Path]:
    return sorted(scope_dir.glob("*")) if scope_dir.is_dir() else []


def findings_of(payload) -> list[dict]:
    """Aceita {"findings":[...]} ou uma lista."""
    if isinstance(payload, dict):
        value = payload.get("findings")
        return value if isinstance(value, list) else []
    if isinstance(payload, list):
        return payload
    return []


def collect(out_dir: Path, scope: str) -> dict:
    snap = {"subdomains": [], "endpoints": [], "findings": [], "urls": 0}
    hosts: set[str] = set()
    endpoints: set[str] = set()
    findings: dict[str, dict] = {}
    urls: set[str] = set()

    for target_dir in sorted(out_dir.iterdir() if out_dir.is_dir() else []):
        if not target_dir.is_dir():
            continue
        name = target_dir.name.lower()
        if not (name == scope or name.endswith("." + scope)):
            continue
        sub_file = target_dir / f"{target_dir.name}-SUBDOMAINS"
        if sub_file.is_file():
            for line in sub_file.read_text(encoding="utf-8", errors="replace").splitlines():
                host = line.strip().lower()
                if host:
                    hosts.add(host)
        full = target_dir / f"{target_dir.name}-FULL-URLs"
        if full.is_file():
            for line in full.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith(("http://", "https://")):
                    urls.add(line)
        for path in target_dir.glob("*-bird-craftjs.json"):
            payload = load_json(path)
            if isinstance(payload, dict):
                for item in payload.get("endpoints") or []:
                    key = f"{item.get('method','GET')} {item.get('url') or item.get('route')}"
                    endpoints.add(key)
                for item in payload.get("links") or []:
                    value = str(item.get("value") or "")
                    if value.startswith(("http://", "https://")):
                        urls.add(value)
        for path in target_dir.glob("*-bird-final-findings.json"):
            for item in findings_of(load_json(path)):
                key = item.get("merge_key") or f"{item.get('category')}|{item.get('title')}|{item.get('target')}"
                findings[key] = item
        for path in target_dir.glob("*-bird-ai-findings.json"):
            for item in findings_of(load_json(path)):
                key = f"AI|{item.get('title')}|{item.get('target')}"
                findings.setdefault(key, item)
        for path in target_dir.glob("*-webchecks.json"):
            for item in findings_of(load_json(path)):
                key = item.get("merge_key") or f"{item.get('category')}|{item.get('title')}|{item.get('target')}"
                findings[key] = item
        for path in target_dir.glob("*-nuclei.json"):
            for item in findings_of(load_json(path)):
                key = item.get("merge_key") or f"{item.get('category')}|{item.get('title')}|{item.get('target')}"
                findings[key] = item

    snap["subdomains"] = sorted(hosts)
    snap["endpoints"] = sorted(endpoints)
    snap["findings"] = sorted(findings.values(), key=lambda f: str(f.get("title") or ""))
    snap["urls"] = len(urls)
    return snap


def diff(previous: dict | None, current: dict) -> dict:
    if not previous:
        return {
            "first_run": True,
            "subdomains": {"added": current["subdomains"], "removed": []},
            "endpoints": {"added": current["endpoints"], "removed": []},
            "urls": {"now": current["urls"], "was": 0},
            "findings": {"added": [str(f.get("title")) for f in current["findings"]], "removed": []},
        }
    prev_subs, cur_subs = set(previous.get("subdomains") or []), set(current["subdomains"])
    prev_eps, cur_eps = set(previous.get("endpoints") or []), set(current["endpoints"])
    prev_findings = {f"{f.get('category')}|{f.get('title')}|{f.get('target')}": f for f in previous.get("findings") or []}
    cur_findings = {f"{f.get('category')}|{f.get('title')}|{f.get('target')}": f for f in current["findings"]}

    upgraded = []
    for key, item in cur_findings.items():
        old = prev_findings.get(key)
        if old and old.get("severity") != item.get("severity"):
            upgraded.append({
                "title": str(item.get("title")),
                "from": old.get("severity"),
                "to": item.get("severity"),
            })

    return {
        "first_run": False,
        "subdomains": {"added": sorted(cur_subs - prev_subs)[:200], "removed": sorted(prev_subs - cur_subs)[:200]},
        "endpoints": {"added": sorted(cur_eps - prev_eps)[:200], "removed": sorted(prev_eps - cur_eps)[:200]},
        "urls": {"now": current["urls"], "was": int(previous.get("urls") or 0)},
        "findings": {
            "added": [str(v.get("title")) for k, v in cur_findings.items() if k not in prev_findings][:200],
            "removed": [str(v.get("title")) for k, v in prev_findings.items() if k not in cur_findings][:200],
            "severity_changed": upgraded[:100],
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Retrato da execução e diff com a anterior.")
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--scope-domain", required=True)
    args = parser.parse_args(argv)

    scope = args.scope_domain.lower().strip()
    out_dir = Path(args.out_dir).resolve()
    scope_dir = out_dir / scope
    scope_dir.mkdir(parents=True, exist_ok=True)
    snapshots_dir = scope_dir / "snapshots"
    snapshots_dir.mkdir(parents=True, exist_ok=True)

    current = collect(out_dir, scope)
    previous = None
    existing = sorted(snapshots_dir.glob("*.json"))
    if existing:
        payload = load_json(existing[-1])
        if isinstance(payload, dict) and "subdomains" in payload:
            previous = payload

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    snapshot = {"version": VERSION, "scope_domain": scope, "timestamp": stamp,
                "generated_at": datetime.now().astimezone().isoformat(), **current}
    (snapshots_dir / f"{stamp}.json").write_text(json.dumps(snapshot, ensure_ascii=False) + "\n", encoding="utf-8")

    # mantém um histórico curto (evita crescer sem limite)
    for old in existing[:-MAX_KEEP]:
        try:
            old.unlink()
        except OSError:
            pass

    delta = diff(previous, current)
    history_file = scope_dir / f"{scope}-history.json"
    history = load_json(history_file) or {"scope_domain": scope, "runs": []}
    runs = history.get("runs") or []
    runs.append({
        "timestamp": stamp,
        "generated_at": snapshot["generated_at"],
        "subdomains": len(current["subdomains"]),
        "endpoints": len(current["endpoints"]),
        "findings": len(current["findings"]),
        "urls": current["urls"],
        "diff": delta,
    })
    history["runs"] = runs[-MAX_KEEP:]
    history["latest"] = runs[-1]
    history["previous"] = runs[-2] if len(runs) > 1 else None
    history_file.write_text(json.dumps(history, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"[OK] snapshot {stamp} · {len(current['subdomains'])} subdomínio(s) · "
          f"{len(current['endpoints'])} endpoint(s) · {len(current['findings'])} achado(s)")
    if not delta.get("first_run"):
        print(f"    diff vs anterior: +{len(delta['subdomains']['added'])} subdomínio(s), "
              f"+{len(delta['endpoints']['added'])} endpoint(s), +{len(delta['findings']['added'])} achado(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
