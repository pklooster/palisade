"""Notifier plugin contract.

Notifiers run after a scan finishes when the configured severity threshold is met.
They are async — feel free to fan out to multiple endpoints.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from palisade.models import ScanRun


@runtime_checkable
class Notifier(Protocol):
    name: str

    async def notify(self, run: ScanRun, config: Any) -> None: ...
