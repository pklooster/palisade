"""JSON reporter — emits the canonical ScanRun document."""

from __future__ import annotations

import json
from typing import IO

from palisade.models import ScanRun


class JSONReporter:
    name = "json"

    def render(self, run: ScanRun, sink: IO[str]) -> None:
        payload = run.model_dump(mode="json")
        json.dump(payload, sink, indent=2, sort_keys=True, default=str)
        sink.write("\n")
