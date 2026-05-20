"""Intel feed plugin contract.

Implement this protocol to add a new vulnerability/threat-intel source.
Feeds populate the shared SQLite cache; scanners only read from it via IntelLookup.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from palisade.models import RefreshResult


@runtime_checkable
class IntelFeed(Protocol):
    name: str

    def refresh(self, cache: Any, ctx: dict[str, Any]) -> RefreshResult:
        """Pull the latest advisories from this feed and upsert into the cache."""
        ...
