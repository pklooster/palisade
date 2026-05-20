"""CISA Known Exploited Vulnerabilities catalog."""

from __future__ import annotations

import time
from typing import Any

import httpx

from palisade.models import RefreshResult

ENDPOINT = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KEVFeed:
    name = "kev"

    def refresh(self, cache: Any, ctx: dict[str, Any]) -> RefreshResult:
        if ctx.get("offline"):
            return RefreshResult(feed=self.name, errors=["offline mode"])
        start = time.monotonic()
        result = RefreshResult(feed=self.name)
        timeout = ctx.get("timeout", 30)
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True) as client:
                r = client.get(ENDPOINT)
                r.raise_for_status()
                result.bytes_downloaded = len(r.content)
                body = r.json()
                for entry in body.get("vulnerabilities", []):
                    cache.upsert_kev(entry)
                    result.advisories_added += 1
        except httpx.HTTPStatusError as e:
            result.errors.append(f"http {e.response.status_code}: {e.response.text[:200]}")
        cache.set_feed_state(self.name)
        result.duration_seconds = time.monotonic() - start
        return result
