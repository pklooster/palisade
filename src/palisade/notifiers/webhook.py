"""Generic webhook notifier — POSTs the full ScanRun JSON to a URL.

Optional shared secret for HMAC signing: configure `secret: <string>` to add
an `X-Palisade-Signature: sha256=<hex>` header so the receiver can verify origin.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any

import httpx

from palisade.models import ScanRun, Severity


class WebhookNotifier:
    name = "webhook"

    async def notify(self, run: ScanRun, config: Any) -> None:
        cfg = _cfg(config)
        if not cfg.get("enabled"):
            return
        url = cfg.get("url") or os.environ.get("PALISADE_WEBHOOK_URL")
        if not url:
            return
        threshold = Severity(cfg.get("severity_threshold", "high"))
        findings = run.filter(threshold)
        if not findings:
            return
        body = json.dumps(run.model_dump(mode="json"), default=str).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "palisade-scanner"}
        secret = cfg.get("secret") or os.environ.get("PALISADE_WEBHOOK_SECRET")
        if secret:
            sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Palisade-Signature"] = f"sha256={sig}"
        async with httpx.AsyncClient(timeout=15.0) as client:
            await client.post(url, content=body, headers=headers)


def _cfg(config: Any) -> dict:
    if hasattr(config, "model_dump"):
        return config.model_dump()
    if isinstance(config, dict):
        return config
    return {}
