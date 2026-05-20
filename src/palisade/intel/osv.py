"""OSV.dev feed.

OSV publishes per-ecosystem ZIP dumps at https://osv-vulnerabilities.storage.googleapis.com/.
For the MVP we sync `npm/all.zip` and `PyPI/all.zip` (configurable). Each ZIP contains
one JSON file per vulnerability.

The OSV.dev API at https://api.osv.dev/v1/query is used for ad-hoc lookups elsewhere;
for bulk sync we prefer the ZIP dumps to avoid rate limits.
"""

from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

import httpx

from palisade.intel.normalize import normalize_osv
from palisade.models import RefreshResult

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
DEFAULT_ECOSYSTEMS = ("npm", "PyPI")


class OSVFeed:
    name = "osv"

    def refresh(self, cache: Any, ctx: dict[str, Any]) -> RefreshResult:
        if ctx.get("offline"):
            return RefreshResult(feed=self.name, errors=["offline mode"])
        start = time.monotonic()
        result = RefreshResult(feed=self.name)
        timeout = ctx.get("timeout", 30)
        ecosystems = ctx.get("osv_ecosystems", DEFAULT_ECOSYSTEMS)
        for eco in ecosystems:
            try:
                self._sync_ecosystem(cache, eco, timeout, result)
            except Exception as e:
                result.errors.append(f"{eco}: {type(e).__name__}: {e}")
        cache.set_feed_state(self.name)
        result.duration_seconds = time.monotonic() - start
        return result

    def _sync_ecosystem(
        self, cache: Any, ecosystem: str, timeout: int, result: RefreshResult
    ) -> None:
        url = f"{BUCKET}/{ecosystem}/all.zip"
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            r = client.get(url)
            r.raise_for_status()
            result.bytes_downloaded += len(r.content)
            with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                for name in zf.namelist():
                    if not name.endswith(".json"):
                        continue
                    payload = json.loads(zf.read(name))
                    for adv in normalize_osv(payload):
                        if cache.upsert_advisory(adv):
                            result.advisories_added += 1
                        else:
                            result.advisories_updated += 1
