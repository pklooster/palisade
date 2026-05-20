"""Canonical data models for findings, advisories, targets, and scan runs."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class TargetKind(StrEnum):
    REPO = "repo"
    IMAGE = "image"
    GITHUB = "github"
    FILE = "file"
    PACKAGE = "package"


class _Base(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", use_enum_values=True)


class FileTarget(_Base):
    kind: Literal["file"] = "file"
    path: str
    line: int | None = None
    column: int | None = None


class PackageTarget(_Base):
    kind: Literal["package"] = "package"
    ecosystem: str
    name: str
    version: str | None = None
    lockfile: str | None = None


class ImageTarget(_Base):
    kind: Literal["image"] = "image"
    reference: str
    digest: str | None = None
    layer: str | None = None
    os_package: str | None = None
    os_package_version: str | None = None


class GitHubTarget(_Base):
    kind: Literal["github"] = "github"
    owner: str
    repo: str
    path: str | None = None
    ref: str | None = None


class RepoTarget(_Base):
    kind: Literal["repo"] = "repo"
    path: str


Target = Annotated[
    FileTarget | PackageTarget | ImageTarget | GitHubTarget | RepoTarget,
    Field(discriminator="kind"),
]


class CVSS(_Base):
    version: str
    vector: str
    score: float


class Exploitability(_Base):
    kev: bool = False
    epss: float | None = None
    has_public_exploit: bool = False


class Reference(_Base):
    url: str
    title: str | None = None
    source: str | None = None


class Finding(_Base):
    id: str = Field(default_factory=lambda: uuid4().hex)
    rule_id: str
    scanner: str
    severity: Severity
    confidence: Confidence = Confidence.HIGH
    title: str
    description: str = ""
    target: Target
    evidence: list[str] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)
    remediation: str = ""
    exploitability: Exploitability = Field(default_factory=Exploitability)
    cwe: list[str] = Field(default_factory=list)
    cvss: CVSS | None = None
    fingerprint: str = ""
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("fingerprint", mode="before")
    @classmethod
    def _default_fingerprint(cls, v: str, info: Any) -> str:
        if v:
            return v
        data = info.data
        target = data.get("target")
        target_repr = ""
        if target is not None:
            target_repr = repr(sorted(dict(target).items()) if isinstance(target, dict) else target)
        seed = f"{data.get('rule_id', '')}|{target_repr}|{data.get('title', '')}"
        return sha256(seed.encode()).hexdigest()[:32]


class AffectedRange(_Base):
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    limit: str | None = None


class Advisory(_Base):
    """Normalized vulnerability/malware advisory record (canonical internal format)."""

    id: str
    aliases: list[str] = Field(default_factory=list)
    ecosystem: str
    package: str
    summary: str = ""
    details: str = ""
    severity: Severity = Severity.MEDIUM
    cvss: CVSS | None = None
    affected: list[AffectedRange] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)
    published: datetime | None = None
    modified: datetime | None = None
    source: str = ""
    exploitability: Exploitability = Field(default_factory=Exploitability)
    cwe: list[str] = Field(default_factory=list)
    withdrawn: bool = False


class ScanContext(_Base):
    workspace: Path
    config: dict[str, Any] = Field(default_factory=dict)
    offline: bool = False
    intel_lookup: Any | None = None  # IntelLookup — typed loosely to avoid circular import

    model_config = ConfigDict(frozen=False, arbitrary_types_allowed=True, extra="allow")


class ScanRun(_Base):
    id: str = Field(default_factory=lambda: uuid4().hex)
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    scanners_run: list[str] = Field(default_factory=list)
    targets: list[Target] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    model_config = ConfigDict(frozen=False, extra="forbid", use_enum_values=True)

    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            counts[sev] += 1
        return counts

    def filter(self, min_severity: Severity) -> list[Finding]:
        out: list[Finding] = []
        for f in self.findings:
            sev_value = f.severity if isinstance(f.severity, str) else f.severity.value
            if Severity(sev_value).rank >= min_severity.rank:
                out.append(f)
        return out


class RefreshResult(_Base):
    feed: str
    advisories_added: int = 0
    advisories_updated: int = 0
    bytes_downloaded: int = 0
    duration_seconds: float = 0.0
    errors: list[str] = Field(default_factory=list)

    model_config = ConfigDict(frozen=False, extra="forbid", use_enum_values=True)


__all__ = [
    "CVSS",
    "Advisory",
    "AffectedRange",
    "Confidence",
    "Exploitability",
    "FileTarget",
    "Finding",
    "GitHubTarget",
    "ImageTarget",
    "PackageTarget",
    "Reference",
    "RefreshResult",
    "RepoTarget",
    "ScanContext",
    "ScanRun",
    "Severity",
    "Target",
    "TargetKind",
]
