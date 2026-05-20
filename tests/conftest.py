from __future__ import annotations

import json
from pathlib import Path

import pytest

from palisade.config import Config
from palisade.intel.cache import IntelCache
from palisade.intel.normalize import normalize_osv
from palisade.models import ScanContext

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def empty_cache(tmp_path: Path) -> IntelCache:
    return IntelCache(tmp_path / "cache")


@pytest.fixture
def seeded_cache(tmp_path: Path) -> IntelCache:
    cache = IntelCache(tmp_path / "cache")
    record = json.loads((FIXTURES / "osv_sample.json").read_text())
    for adv in normalize_osv(record):
        cache.upsert_advisory(adv)
    return cache


@pytest.fixture
def default_config(tmp_path: Path) -> Config:
    cfg = Config()
    cfg.intel.cache_dir = str(tmp_path / "palisade")
    cfg.intel.offline = True
    return cfg


@pytest.fixture
def scan_ctx(tmp_path: Path, seeded_cache: IntelCache) -> ScanContext:
    return ScanContext(
        workspace=tmp_path,
        config={"scanners": {"secrets": {"exclude_paths": []}}},
        offline=True,
        intel_lookup=seeded_cache.lookup(),
    )
