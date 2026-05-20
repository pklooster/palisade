"""Regex + entropy secret scanner."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from palisade.models import (
    Confidence,
    FileTarget,
    Finding,
    Reference,
    ScanContext,
    Severity,
    Target,
)
from palisade.scanners.base import load_rules
from palisade.utils.fingerprint import fingerprint
from palisade.utils.redact import redact_line, redact_secret

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "venv", ".tox", "__pycache__"}
TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".rb",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".cs",
    ".sh",
    ".bash",
    ".zsh",
    ".env",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".md",
    ".txt",
    ".html",
    ".htm",
    ".sql",
    ".tf",
    ".tfvars",
    ".properties",
    ".gradle",
    ".dockerfile",
    ".css",
    ".scss",
    ".pem",
    ".key",
    ".crt",
    ".cer",
    ".pfx",
}
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB


class SecretScanner:
    name = "secrets"
    target_kinds = {"repo"}

    def __init__(self) -> None:
        self._rules = [
            _CompiledRule.from_yaml(r) for r in load_rules("secrets.yaml") if "pattern" in r
        ]

    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        if not hasattr(target, "path"):
            return
        root = Path(target.path)
        exclude = set(ctx.config.get("scanners", {}).get("secrets", {}).get("exclude_paths", []))
        for file_path in _walk(root, exclude):
            yield from self._scan_file(file_path, root)

    def _scan_file(self, path: Path, root: Path) -> Iterable[Finding]:
        try:
            data = path.read_bytes()
        except OSError:
            return
        if len(data) > MAX_FILE_BYTES or b"\x00" in data[:1024]:
            return
        text = data.decode("utf-8", errors="replace")
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule in self._rules:
                for match in rule.pattern.finditer(line):
                    secret = match.group(rule.group) if rule.group else match.group(0)
                    if rule.min_entropy and _entropy(secret) < rule.min_entropy:
                        continue
                    yield Finding(
                        rule_id=rule.id,
                        scanner=self.name,
                        severity=Severity(rule.severity),
                        confidence=Confidence.HIGH if rule.min_entropy else Confidence.MEDIUM,
                        title=rule.description,
                        description=f"Detected {rule.description.lower()} in {rel}:{lineno}",
                        target=FileTarget(path=rel, line=lineno, column=match.start() + 1),
                        evidence=[redact_line(line.strip()[:200], secret)],
                        references=[Reference(url=u) for u in rule.references],
                        remediation=rule.remediation,
                        cwe=rule.cwe,
                        fingerprint=fingerprint(rule.id, rel, str(lineno), redact_secret(secret)),
                    )


class _CompiledRule:
    __slots__ = (
        "cwe",
        "description",
        "group",
        "id",
        "min_entropy",
        "pattern",
        "references",
        "remediation",
        "severity",
    )

    @classmethod
    def from_yaml(cls, raw: dict) -> _CompiledRule:
        self = cls.__new__(cls)
        self.id = raw["id"]
        self.severity = raw.get("severity", "medium")
        self.description = raw.get("description", "")
        self.remediation = raw.get("remediation", "")
        self.pattern = re.compile(raw["pattern"])
        self.group = raw.get("group")
        self.min_entropy = float(raw["min_entropy"]) if "min_entropy" in raw else None
        self.cwe = list(raw.get("cwe", []))
        self.references = list(raw.get("references", []))
        return self


def _walk(root: Path, exclude_globs: set[str]) -> Iterable[Path]:
    import fnmatch

    for p in root.rglob("*"):
        if p.is_dir():
            continue
        rel = str(p.relative_to(root)) if p.is_relative_to(root) else str(p)
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if any(fnmatch.fnmatch(rel, glob) for glob in exclude_globs):
            continue
        if p.suffix.lower() not in TEXT_EXTENSIONS and p.name.lower() not in {
            "dockerfile",
            "makefile",
            ".env",
            "procfile",
        }:
            continue
        yield p


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())
