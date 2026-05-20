"""GitHub Security Advisories feed (REST API).

Reads $GITHUB_TOKEN if set. Without a token, GHSA API is heavily rate-limited.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

from palisade.intel.normalize import normalize_ghsa
from palisade.models import RefreshResult
from palisade.utils.github_api import _headers


class GHSAFeed:
    name = "ghsa"

    def refresh(self, cache: Any, ctx: dict[str, Any]) -> RefreshResult:
        if ctx.get("offline"):
            return RefreshResult(feed=self.name, errors=["offline mode"])
        start = time.monotonic()
        result = RefreshResult(feed=self.name)
        timeout = ctx.get("timeout", 30)
        state = cache.feed_state(self.name)
        params: dict[str, Any] | None = {"per_page": 100}
        if state["last_modified"]:
            params["modified"] = f">{state['last_modified']}"
        url: str | None = "https://api.github.com/advisories"
        last_modified_seen: str | None = None
        try:
            with httpx.Client(timeout=timeout, headers=_headers()) as client:
                while url:
                    r = client.get(url, params=params if params else None)
                    r.raise_for_status()
                    result.bytes_downloaded += len(r.content)
                    for record in r.json():
                        last_modified_seen = record.get("updated_at") or last_modified_seen
                        for adv in normalize_ghsa(record):
                            if cache.upsert_advisory(adv):
                                result.advisories_added += 1
                            else:
                                result.advisories_updated += 1
                    url = r.links.get("next", {}).get("url")
                    params = None  # subsequent pages encode params in the URL
        except httpx.HTTPStatusError as e:
            result.errors.append(f"http {e.response.status_code}: {e.response.text[:200]}")
        cache.set_feed_state(self.name, last_modified=last_modified_seen)
        result.duration_seconds = time.monotonic() - start
        return result
