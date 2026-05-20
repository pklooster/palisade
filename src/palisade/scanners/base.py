"""Scanner plugin contract + shared rule-loading helpers.

A Scanner is anything with the matching attributes and a scan() method:

    class MyScanner:
        name = "my-scanner"
        target_kinds = {"repo"}

        def scan(self, target, ctx):
            yield Finding(...)

target_kinds restricts which targets the orchestrator will pass to this scanner.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import yaml

from palisade.models import Finding, ScanContext, Target

RULES_DIR = Path(__file__).parent / "rules"


@runtime_checkable
class Scanner(Protocol):
    name: str
    target_kinds: set[str]

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]: ...


def load_rules(filename: str) -> list[dict[str, Any]]:
    path = RULES_DIR / filename
    if not path.is_file():
        return []
    data = yaml.safe_load(path.read_text()) or []
    if not isinstance(data, list):
        raise ValueError(f"rule file {path} must be a YAML list")
    return data


def load_all_rules() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in sorted(RULES_DIR.glob("*.yaml")):
        rules = yaml.safe_load(f.read_text()) or []
        if isinstance(rules, list):
            out.extend(rules)
    return out
