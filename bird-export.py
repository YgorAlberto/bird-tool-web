#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bird-Export: exporta os achados para SARIF 2.1.0 e para JSON compatível com ZAP.

Fontes: Final Findings, WebChecks, Nuclei e IA (findings). Saída:

  OUT-WEB-BIRD/<escopo>/exports/<escopo>.sarif
  OUT-WEB-BIRD/<escopo>/exports/<escopo>-zap.json
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

VERSION = "1.0.0"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
ZAP_RISK = {"critical": 3, "high": 3, "medium": 2, "low": 1, "info": 0}


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def collect(out_dir: Path, scope: str) -> list[dict]:
    findings: list[dict] = []
    seen: set[str] = set()
    for target_dir in sorted(out_dir.iterdir() if out_dir.is_dir() else []):
        if not target_dir.is_dir():
            continue
        for pattern in ("*-bird-final-findings.json", "*-webchecks.json", "*-nuclei.json"):
            for path in target_dir.glob(pattern):
                payload = load_json(path)
                for item in (payload.get("findings") if isinstance(payload, dict) else payload) or []:
                    if not isinstance(item, dict):
                        continue
                    key = f"{item.get('category')}|{item.get('title')}|{item.get('target')}"
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(item)
        for path in target_dir.glob("*-bird-ai-findings.json"):
            payload = load_json(path)
            if isinstance(payload, dict):
                for item in payload.get("findings") or []:
                    if not isinstance(item, dict):
                        continue
                    title = str(item.get("title") or "Achado IA")
                    key = f"{item.get('category')}|{title}|{item.get('target')}"
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(item)
    return findings


def to_sarif(findings: list[dict], scope: str) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for item in findings:
        title = str(item.get("title") or "Achado")
        rule_id = "WBRID-" + "".join(ch if ch.isalnum() else "-" for ch in title.upper())[:60]
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": title[:120],
            "shortDescription": {"text": str(item.get("category") or "Achado")},
            "fullDescription": {"text": str(item.get("description") or title)[:1000]},
            "help": {"text": str(item.get("recommendation") or "Valide manualmente.")[:1000]},
            "properties": {"severity": str(item.get("severity") or "info")},
        })
        urls = [str(u) for u in (item.get("urls") or []) if str(u).startswith(("http://", "https://"))]
        target = str(item.get("target") or "")
        if not urls and target.startswith(("http://", "https://")):
            urls = [target]
        locations = [{"physicalLocation": {"artifactLocation": {"uri": url}}} for url in urls[:20]]
        result = {
            "ruleId": rule_id,
            "level": LEVEL.get(str(item.get("severity") or "info").lower(), "note"),
            "message": {"text": f"{title} — {item.get('target','')}"},
            "locations": locations,
            "properties": {"severity": item.get("severity"), "confidence": item.get("confidence"),
                           "category": item.get("category")},
        }
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "W-BRID Bird Tool Web", "version": VERSION,
                                "informationUri": "https://github.com/YgorAlberto/bird-tool-web",
                                "rules": list(rules.values())}},
            "automationDetails": {"id": f"wbrid/{scope}"},
            "results": results,
            "invocations": [{"executionSuccessful": True, "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}],
        }],
    }


def to_zap(findings: list[dict], scope: str) -> dict:
    sites: dict[str, dict] = {}
    for item in findings:
        urls = [str(u) for u in (item.get("urls") or []) if str(u).startswith(("http://", "https://"))]
        target = str(item.get("target") or "")
        if not urls and target.startswith(("http://", "https://")):
            urls = [target]
        if not urls:
            urls = [f"https://{scope}/"]
        for url in urls[:10]:
            parsed = urlparse(url)
            site = f"{parsed.scheme}://{parsed.netloc}"
            bucket = sites.setdefault(site, {})
            alert_name = str(item.get("title") or "Achado")
            alert = bucket.setdefault(alert_name, {
                "alert": alert_name[:200],
                "pluginid": "",
                "riskdesc": f"{str(item.get('severity') or 'info').capitalize()} (Medium)",
                "riskcode": ZAP_RISK.get(str(item.get("severity") or "info").lower(), 0),
                "confidence": "Medium",
                "desc": str(item.get("description") or "")[:1500],
                "solution": str(item.get("recommendation") or "")[:1500],
                "reference": "",
                "instances": [],
            })
            alert["instances"].append({
                "uri": url,
                "method": "GET",
                "evidence": str(item.get("evidence") or "")[:500],
            })
    return {
        "@version": "1.0.0",
        "@generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "site": [
            {"@name": site, "@host": urlparse(site).netloc, "@port": str(urlparse(site).port or ""),
             "alerts": list(alerts.values())}
            for site, alerts in sites.items()
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Exporta achados para SARIF e ZAP.")
    parser.add_argument("--out-dir", default="OUT-WEB-BIRD")
    parser.add_argument("--scope-domain", required=True)
    args = parser.parse_args(argv)
    scope = args.scope_domain.lower().strip()
    out_dir = Path(args.out_dir).resolve()
    findings = collect(out_dir, scope)

    exports = out_dir / scope / "exports"
    exports.mkdir(parents=True, exist_ok=True)
    (exports / f"{scope}.sarif").write_text(json.dumps(to_sarif(findings, scope), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (exports / f"{scope}-zap.json").write_text(json.dumps(to_zap(findings, scope), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] exportados {len(findings)} achado(s) → {exports}/{scope}.sarif e -zap.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
