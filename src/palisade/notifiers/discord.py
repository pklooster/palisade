"""Discord notifier — uses an incoming webhook URL."""

from __future__ import annotations

import os
from typing import Any

import httpx

from palisade.models import ScanRun, Severity

_COLOR = {
    "critical": 0xE03E2F,
    "high": 0xE67E22,
    "medium": 0xF1C40F,
    "low": 0x3498DB,
    "info": 0x95A5A6,
}


class DiscordNotifier:
    name = "discord"

    async def notify(self, run: ScanRun, config: Any) -> None:
        cfg = _cfg(config)
        if not cfg.get("enabled"):
            return
        url = cfg.get("webhook_url") or os.environ.get("PALISADE_DISCORD_WEBHOOK")
        if not url:
            return
        threshold = Severity(cfg.get("severity_threshold", "high"))
        findings = run.filter(threshold)
        if not findings:
            return
        counts = run.by_severity()
        top_sev = next((s.value for s in Severity if counts[s.value]), "info")
        embeds = [
            {
                "title": "Palisade scan results",
                "color": _COLOR.get(top_sev, 0x95A5A6),
                "description": ", ".join(
                    f"{counts[s.value]} {s.value}" for s in Severity if counts[s.value]
                ),
                "fields": [
                    {
                        "name": (
                            f.severity if isinstance(f.severity, str) else f.severity.value
                        ).upper()
                        + " — "
                        + f.rule_id,
                        "value": (f.title[:200] or "—"),
                        "inline": False,
                    }
                    for f in findings[:8]
                ],
            }
        ]
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(url, json={"embeds": embeds})


def _cfg(config: Any) -> dict:
    if hasattr(config, "model_dump"):
        return config.model_dump()
    if isinstance(config, dict):
        return config
    return {}
