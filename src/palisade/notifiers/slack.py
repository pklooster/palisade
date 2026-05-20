"""Slack notifier — uses an incoming webhook URL (no bot token required)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from palisade.models import ScanRun, Severity

_EMOJI = {
    "critical": ":rotating_light:",
    "high": ":warning:",
    "medium": ":mag:",
    "low": ":memo:",
    "info": ":information_source:",
}


class SlackNotifier:
    name = "slack"

    async def notify(self, run: ScanRun, config: Any) -> None:
        cfg = _cfg(config)
        if not cfg.get("enabled"):
            return
        url = cfg.get("webhook_url") or os.environ.get("PALISADE_SLACK_WEBHOOK")
        if not url:
            return
        threshold = Severity(cfg.get("severity_threshold", "high"))
        findings = run.filter(threshold)
        if not findings:
            return
        counts = run.by_severity()
        summary = ", ".join(f"{counts[s.value]} {s.value}" for s in Severity if counts[s.value])
        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": "Palisade scan results"},
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Summary*: {summary}"}},
        ]
        for f in findings[:10]:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            blocks.append(
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"{_EMOJI.get(sev, ':grey_exclamation:')} "
                            f"*{sev.upper()}* — `{f.rule_id}` — {f.title}"
                        ),
                    },
                }
            )
        if len(findings) > 10:
            blocks.append(
                {
                    "type": "context",
                    "elements": [{"type": "mrkdwn", "text": f"…and {len(findings) - 10} more."}],
                }
            )
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(url, json={"blocks": blocks})


def _cfg(config: Any) -> dict:
    if hasattr(config, "model_dump"):
        return config.model_dump()
    if isinstance(config, dict):
        return config
    return {}
