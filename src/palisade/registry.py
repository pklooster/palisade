"""Plugin discovery via importlib.metadata entry points.

External packages can register plugins via these entry-point groups:
  palisade.scanners, palisade.intel, palisade.reporters, palisade.notifiers
"""

from __future__ import annotations

from importlib.metadata import EntryPoint, entry_points
from typing import Any

from palisade.errors import PluginError

GROUPS = (
    "palisade.scanners",
    "palisade.intel",
    "palisade.reporters",
    "palisade.notifiers",
)


def _load_group(group: str) -> dict[str, type[Any]]:
    plugins: dict[str, type[Any]] = {}
    for ep in entry_points(group=group):
        plugins[ep.name] = _load_ep(ep)
    return plugins


def _load_ep(ep: EntryPoint) -> type[Any]:
    try:
        return ep.load()
    except Exception as e:
        raise PluginError(f"failed to load plugin {ep.group}:{ep.name} ({ep.value}): {e}") from e


def load_scanners() -> dict[str, type[Any]]:
    return _load_group("palisade.scanners")


def load_intel_feeds() -> dict[str, type[Any]]:
    return _load_group("palisade.intel")


def load_reporters() -> dict[str, type[Any]]:
    return _load_group("palisade.reporters")


def load_notifiers() -> dict[str, type[Any]]:
    return _load_group("palisade.notifiers")


def all_plugins() -> dict[str, dict[str, type[Any]]]:
    return {
        "scanners": load_scanners(),
        "intel": load_intel_feeds(),
        "reporters": load_reporters(),
        "notifiers": load_notifiers(),
    }
