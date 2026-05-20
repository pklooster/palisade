"""SARIF 2.1.0 reporter — output is uploadable to GitHub Code Scanning."""

from __future__ import annotations

import json
from typing import IO

from palisade.models import ScanRun
from palisade.version import __version__

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_RANK = {
    "critical": 100.0,
    "high": 80.0,
    "medium": 50.0,
    "low": 20.0,
    "info": 0.0,
}


class SARIFReporter:
    name = "sarif"

    def render(self, run: ScanRun, sink: IO[str]) -> None:
        rules: dict[str, dict] = {}
        results: list[dict] = []
        for f in run.findings:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            rule_id = f.rule_id
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": rule_id.replace(".", "_"),
                    "shortDescription": {"text": f.title[:200]},
                    "fullDescription": {"text": f.description[:1000] or f.title[:200]},
                    "help": {
                        "text": f.remediation or "See references for remediation guidance.",
                        "markdown": _markdown_help(f),
                    },
                    "defaultConfiguration": {"level": _LEVEL.get(sev, "warning")},
                    "properties": {
                        "tags": ["security", "palisade", f.scanner],
                        "security-severity": str(_RANK.get(sev, 0.0)),
                    },
                }
            location = _location(f)
            result: dict = {
                "ruleId": rule_id,
                "level": _LEVEL.get(sev, "warning"),
                "message": {"text": f.title},
                "fingerprints": {"palisade/v1": f.fingerprint},
                "properties": {"severity": sev, "scanner": f.scanner},
            }
            if location is not None:
                result["locations"] = [location]
            results.append(result)
        payload = {
            "$schema": SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Palisade",
                            "version": __version__,
                            "informationUri": "https://github.com/pklooster/palisade",
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                    "invocations": [
                        {
                            "executionSuccessful": not run.errors,
                            "toolExecutionNotifications": [
                                {"message": {"text": e}, "level": "warning"} for e in run.errors
                            ],
                        }
                    ],
                }
            ],
        }
        json.dump(payload, sink, indent=2, sort_keys=True, default=str)
        sink.write("\n")


def _location(f) -> dict | None:
    target = f.target if isinstance(f.target, dict) else f.target.model_dump()
    kind = target.get("kind") if isinstance(target, dict) else None
    if kind == "file":
        loc: dict = {
            "physicalLocation": {
                "artifactLocation": {"uri": target.get("path", "")},
            }
        }
        if target.get("line"):
            loc["physicalLocation"]["region"] = {
                "startLine": int(target["line"]),
                "startColumn": int(target.get("column") or 1),
            }
        return loc
    if kind == "package":
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": target.get("lockfile", "package-lock.json")},
            },
            "logicalLocations": [
                {
                    "name": f"{target.get('name')}@{target.get('version')}",
                    "kind": "package",
                }
            ],
        }
    return None


def _markdown_help(f) -> str:
    parts = [f.description or f.title]
    if f.remediation:
        parts.append(f"\n**Remediation**: {f.remediation}")
    if f.references:
        refs = "\n".join(f"- {r.url if hasattr(r, 'url') else r['url']}" for r in f.references[:6])
        parts.append(f"\n**References**:\n{refs}")
    return "\n".join(parts)
