"""Dockerfile static analysis."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from palisade.models import Confidence, FileTarget, Finding, ScanContext, Severity, Target
from palisade.scanners.base import load_rules
from palisade.utils.fingerprint import fingerprint


class DockerfileScanner:
    name = "dockerfile"
    target_kinds = {"repo"}

    def __init__(self) -> None:
        self._rules = [_compile(r) for r in load_rules("dockerfile.yaml")]

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        if not hasattr(target, "path"):
            return
        root = Path(target.path)
        for dockerfile in _find_dockerfiles(root):
            rel = str(dockerfile.relative_to(root))
            try:
                contents = dockerfile.read_text(errors="replace")
            except OSError:
                continue
            instructions = list(_iter_instructions(contents))
            user_set = any(i.command.upper() == "USER" for i in instructions)
            for instr in instructions:
                for rule in self._rules:
                    if rule.get("pattern") and rule["regex"].search(instr.raw):
                        yield _make_finding(rule, rel, instr.lineno, instr.raw)
                    elif rule["id"] == "dockerfile.no-user-set" and not user_set:
                        if instr is instructions[-1]:
                            yield _make_finding(rule, rel, instr.lineno, instr.raw)


def _find_dockerfiles(root: Path) -> Iterable[Path]:
    for p in root.rglob("*"):
        if p.is_file() and (p.name == "Dockerfile" or p.name.startswith("Dockerfile.")):
            if "node_modules" in p.parts or ".git" in p.parts:
                continue
            yield p


class _Instr:
    __slots__ = ("command", "lineno", "raw")

    def __init__(self, command: str, raw: str, lineno: int) -> None:
        self.command = command
        self.raw = raw
        self.lineno = lineno


def _iter_instructions(text: str) -> Iterable[_Instr]:
    buffer: list[str] = []
    start_line = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not buffer:
            start_line = lineno
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].rstrip())
            continue
        buffer.append(stripped)
        joined = " ".join(buffer).strip()
        command = joined.split(None, 1)[0].upper() if joined else ""
        yield _Instr(command=command, raw=joined, lineno=start_line)
        buffer = []
    if buffer:
        joined = " ".join(buffer).strip()
        command = joined.split(None, 1)[0].upper() if joined else ""
        yield _Instr(command=command, raw=joined, lineno=start_line)


def _compile(raw: dict) -> dict:
    out = dict(raw)
    out["regex"] = re.compile(raw["pattern"], re.IGNORECASE) if raw.get("pattern") else None
    return out


def _make_finding(rule: dict, rel_path: str, lineno: int, line: str) -> Finding:
    return Finding(
        rule_id=rule["id"],
        scanner="dockerfile",
        severity=Severity(rule["severity"]),
        confidence=Confidence.HIGH,
        title=rule["description"],
        description=rule["description"],
        target=FileTarget(path=rel_path, line=lineno),
        evidence=[line[:200]],
        remediation=rule["remediation"],
        fingerprint=fingerprint(rule["id"], rel_path, str(lineno)),
    )
