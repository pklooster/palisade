"""NVD CVE 2.0 API feed.

The NVD API allows pulling all CVEs modified since a date. We page through results
and store them in the cache; ecosystem="*" because NVD records aren't package-tied.
"""

from __future__ import annotations

import os
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from palisade.intel.normalize import normalize_nvd
from palisade.models import RefreshResult

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000


class NVDFeed:
    name = "nvd"

    def refresh(self, cache: Any, ctx: dict[str, Any]) -> RefreshResult:
        if ctx.get("offline"):
            return RefreshResult(feed=self.name, errors=["offline mode"])
        start = time.monotonic()
        result = RefreshResult(feed=self.name)
        timeout = ctx.get("timeout", 60)
        state = cache.feed_state(self.name)
        last = state.get("last_modified")
        params: dict[str, Any] = {"resultsPerPage": PAGE_SIZE, "startIndex": 0}
        if last:
            params["lastModStartDate"] = last
            params["lastModEndDate"] = datetime.now(UTC).isoformat()
        else:
            params["lastModStartDate"] = (datetime.now(UTC) - timedelta(days=30)).isoformat()
            params["lastModEndDate"] = datetime.now(UTC).isoformat()
        headers: dict[str, str] = {"User-Agent": "palisade-scanner"}
        if api_key := os.environ.get("NVD_API_KEY"):
            headers["apiKey"] = api_key
        latest_modified = last
        try:
            with httpx.Client(timeout=timeout, headers=headers) as client:
                while True:
                    r = client.get(ENDPOINT, params=params)
                    if r.status_code == 403:
                        result.errors.append("rate limited — set NVD_API_KEY for higher quota")
                        break
                    r.raise_for_status()
                    body = r.json()
                    result.bytes_downloaded += len(r.content)
                    for v in body.get("vulnerabilities", []):
                        adv = normalize_nvd(v)
                        if adv is None:
                            continue
                        latest_modified = (
                            adv.modified.isoformat() if adv.modified else latest_modified
                        )
                        if cache.upsert_advisory(adv):
                            result.advisories_added += 1
                        else:
                            result.advisories_updated += 1
                    params["startIndex"] += body.get("resultsPerPage", 0)
                    if params["startIndex"] >= body.get("totalResults", 0):
                        break
        except httpx.HTTPStatusError as e:
            result.errors.append(f"http {e.response.status_code}: {e.response.text[:200]}")
        cache.set_feed_state(self.name, last_modified=latest_modified)
        result.duration_seconds = time.monotonic() - start
        return result
