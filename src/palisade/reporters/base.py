"""Reporter plugin contract."""

from __future__ import annotations

from typing import IO, Protocol, runtime_checkable

from palisade.models import ScanRun


@runtime_checkable
class Reporter(Protocol):
    name: str

    def render(self, run: ScanRun, sink: IO[str]) -> None: ...
