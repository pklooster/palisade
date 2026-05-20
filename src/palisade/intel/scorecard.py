"""OpenSSF Scorecard feed.

We don't bulk-sync Scorecard; instead the github_config scanner asks for scores
on-demand and we cache the result. This module exposes a feed entry-point so
`palisade list-feeds` shows it, and a refresh() that's a no-op stub.
"""

from __future__ import annotations

from typing import Any

import httpx

from palisade.models import RefreshResult

ENDPOINT = "https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}"


class ScorecardFeed:
    name = "scorecard"

    def refresh(self, cache: Any, ctx: dict[str, Any]) -> RefreshResult:
        # On-demand only; no bulk sync.
        return RefreshResult(feed=self.name)

    @classmethod
    def fetch(cls, owner: str, repo: str, cache: Any, timeout: int = 15) -> dict | None:
        with httpx.Client(timeout=timeout) as client:
            r = client.get(ENDPOINT.format(owner=owner, repo=repo))
            if r.status_code != 200:
                return None
            data = r.json()
        cache.upsert_scorecard(f"{owner}/{repo}", float(data.get("score", 0.0)), data)
        return data
