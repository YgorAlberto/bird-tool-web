#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-Score: score de exposição por subdomínio.

Combina achados do Final Findings/WebChecks/Nuclei acima de nível informativo,
o risco da leitura profunda da IA e a quantidade de endpoints para produzir um
número de 0 a 100 por host, com os motivos que o compuseram.

  OUT-WEB-BIRD/<escopo>/<escopo>-scores.json
  dashboard/assets/scores.js   window.WBRID_SCORES = {host: {score, band, reasons}}
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"
SEVERITY_WEIGHT = {"critical": 30, "high": 20, "medium": 10, "low": 4, "info": 1}


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def host_of(value: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        from urllib.parse import urlparse
        return (urlparse(text).hostname or "").lower()
    if "|" in text:
        text = text.split("|")[-1]
    return text.split("/")[0].split(":")[0]


def in_scope(host: str, scope: str) -> bool:
    return host == scope or host.endswith("." + scope)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score de exposição por subdomínio.")
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--dashboard-dir", default="dashboard")
    parser.add_argument("--scope-domain", required=True)
    args = parser.parse_args(argv)

    scope = args.scope_domain.lower().strip()
    out_dir = Path(args.out_dir).resolve()
    dashboard = Path(args.dashboard_dir).resolve()
    scores: dict[str, dict] = {}

    for target_dir in sorted(out_dir.iterdir() if out_dir.is_dir() else []):
        if not target_dir.is_dir():
            continue
        name = target_dir.name.lower()
        if not in_scope(name, scope):
            continue
        entry = scores.setdefault(name, {"score": 0, "band": "informativo", "reasons": [],
                                        "findings": 0, "endpoints": 0})
        weights: dict[str, int] = defaultdict(int)
        for pattern in ("*-bird-final-findings.json", "*-webchecks.json", "*-nuclei.json"):
            for path in target_dir.glob(pattern):
                payload = load_json(path)
                findings = payload.get("findings") if isinstance(payload, dict) else payload
                for item in findings or []:
                    if not isinstance(item, dict):
                        continue
                    sev = str(item.get("severity") or "info").lower()
                    w = SEVERITY_WEIGHT.get(sev, 0)
                    if not w:
                        continue
                    host = host_of(item.get("target") or "") or host_of(item.get("url") or "")
                    if host and in_scope(host, scope):
                        target = scores.setdefault(host, {"score": 0, "band": "informativo", "reasons": [],
                                                          "findings": 0, "endpoints": 0})
                        target["findings"] += 1
                        target["_w"] = target.get("_w", 0) + w
                        label = f"{sev}: {item.get('title')}"
                        if label not in target["reasons"]:
                            target["reasons"].append(label)
        for path in target_dir.glob("*-bird-craftjs.json"):
            payload = load_json(path)
            if isinstance(payload, dict):
                entry["endpoints"] += len(payload.get("endpoints") or [])
        if path_exists := (target_dir / f"{target_dir.name}-bird-ai-findings.json"):
            payload = load_json(path_exists)
            if isinstance(payload, dict):
                by_host = ((payload.get("deep_analysis") or {}).get("summary") or {}).get("by_host") or {}
                for host, data in by_host.items():
                    host = str(host).lower()
                    if not in_scope(host, scope):
                        continue
                    target = scores.setdefault(host, {"score": 0, "band": "informativo", "reasons": [],
                                                      "findings": 0, "endpoints": 0})
                    target["_w"] = target.get("_w", 0) + int(data.get("risk") or 0) // 2
                    for signal in list((data.get("signals") or {}).keys())[:3]:
                        label = f"IA: {signal}"
                        if label not in target["reasons"]:
                            target["reasons"].append(label)

    for host, data in scores.items():
        score = min(100, int(data.pop("_w", 0)) + min(10, data.get("endpoints", 0) // 20))
        data["score"] = score
        data["band"] = ("crítico" if score >= 70 else "alto" if score >= 45 else
                        "médio" if score >= 25 else "baixo" if score > 0 else "informativo")
        data["reasons"] = data["reasons"][:8]

    payload = {"tool": "Bird-Score", "version": VERSION, "scope_domain": scope,
               "generated_at": datetime.now().astimezone().isoformat(), "scores": scores}
    out = out_dir / scope / f"{scope}-scores.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    assets = dashboard / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    (assets / "scores.js").write_text(
        "window.WBRID_SCORES=" + json.dumps(scores, ensure_ascii=False).replace("</", "<\\/") + ";\n",
        encoding="utf-8",
    )
    print(f"[OK] score de {len(scores)} host(s) · {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
