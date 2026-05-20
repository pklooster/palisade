"""Configuration loading and merging.

Order of precedence (highest wins): CLI flags > env vars > project config > user config > defaults.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from palisade.errors import ConfigError


class ScannersConfig(BaseModel):
    model_config = ConfigDict(extra="allow")
    enabled: list[str] = Field(
        default_factory=lambda: ["npm", "secrets", "dockerfile", "image", "github"]
    )


class IntelConfig(BaseModel):
    model_config = ConfigDict(extra="allow")
    feeds: list[str] = Field(default_factory=lambda: ["osv", "ghsa", "kev"])
    cache_dir: str = "~/.palisade"
    offline: bool = False
    timeout_seconds: int = 30


class ReportersConfig(BaseModel):
    model_config = ConfigDict(extra="allow")
    format: str = "text"
    output: str | None = None


class NotifierConfig(BaseModel):
    model_config = ConfigDict(extra="allow")
    enabled: bool = False
    severity_threshold: str = "high"


class NotifiersConfig(BaseModel):
    model_config = ConfigDict(extra="allow")
    github_issue: NotifierConfig = Field(default_factory=NotifierConfig)
    slack: NotifierConfig = Field(default_factory=NotifierConfig)
    discord: NotifierConfig = Field(default_factory=NotifierConfig)
    webhook: NotifierConfig = Field(default_factory=NotifierConfig)


class Config(BaseModel):
    model_config = ConfigDict(extra="allow")
    scanners: ScannersConfig = Field(default_factory=ScannersConfig)
    intel: IntelConfig = Field(default_factory=IntelConfig)
    reporters: ReportersConfig = Field(default_factory=ReportersConfig)
    notifiers: NotifiersConfig = Field(default_factory=NotifiersConfig)
    severity_threshold: str = "info"
    fail_on: str = "none"

    def cache_path(self) -> Path:
        return Path(os.path.expanduser(self.intel.cache_dir)).resolve()


_SEARCH_NAMES = ("palisade.yaml", "palisade.yml", ".palisade.yaml", ".palisade.yml")


def find_project_config(start: Path) -> Path | None:
    start = start.resolve()
    for d in (start, *start.parents):
        for name in _SEARCH_NAMES:
            candidate = d / name
            if candidate.is_file():
                return candidate
    return None


def load_config(explicit_path: Path | None = None, workspace: Path | None = None) -> Config:
    raw: dict[str, Any] = {}
    if explicit_path is not None:
        raw = _read_yaml(explicit_path)
    else:
        user = Path.home() / ".palisade" / "config.yaml"
        if user.is_file():
            raw = _merge(raw, _read_yaml(user))
        if workspace is not None:
            project = find_project_config(workspace)
            if project is not None:
                raw = _merge(raw, _read_yaml(project))
    raw = _apply_env_overrides(raw)
    try:
        return Config.model_validate(raw)
    except Exception as e:  # pydantic ValidationError
        raise ConfigError(f"invalid configuration: {e}") from e


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"failed to parse {path}: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping at the top level")
    return data


def _merge(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    out = dict(a)
    for k, v in b.items():
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def _apply_env_overrides(raw: dict[str, Any]) -> dict[str, Any]:
    if os.environ.get("PALISADE_OFFLINE", "").lower() in ("1", "true", "yes"):
        raw.setdefault("intel", {})["offline"] = True
    if cache := os.environ.get("PALISADE_CACHE_DIR"):
        raw.setdefault("intel", {})["cache_dir"] = cache
    if threshold := os.environ.get("PALISADE_SEVERITY_THRESHOLD"):
        raw["severity_threshold"] = threshold
    if fail_on := os.environ.get("PALISADE_FAIL_ON"):
        raw["fail_on"] = fail_on
    return raw
